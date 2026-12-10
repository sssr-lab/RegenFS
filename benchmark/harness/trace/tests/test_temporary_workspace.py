"""The opt-in namespace is preserved, required and bounded to the workspace."""
import json
import hashlib
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

TRACE = Path(__file__).resolve().parents[1]
ROOT=TRACE.parents[2]
sys.path[:0] = [str(TRACE),str(ROOT/'benchmark/harness'), str(ROOT / 'baseline/harness')]
import temporary_state
from temporary_workspace import (PROFILE_ID, temporary_profile, prepare_temporary_workspace,
    validate_live_aliases, configure_temporary_namespace, image_labels, validate_image_profile,
    profile_dockerfile)
from common import oracle, compare_oracles, collect_storage
from adapter_agentsfs import RegenFS
from temporary_seed_fixture import with_empty_tmp, root_tmp_ownership
from temporary_state import prepare_spec,validate_copied_workspace_symlinks,live_proof,helpers


def sandbox(backing_root='.tox/.agentsfs-tmp'):
    return {'workdir': '/testbed', 'image_id': 'sha256:' + 'd' * 64,
        'temporary_state_profile': {'id': PROFILE_ID, 'backing_root': backing_root,
                                    'base_image_id': 'sha256:' + 'a' * 64}}


class TemporaryWorkspaceTests(unittest.TestCase):
    def test_payload_left_after_the_agent_is_recorded_but_fails_before_it_and_a_stopped_container_is_named(self):
        payload = RuntimeError('temporary profile forbids uncheckpointed payload in /dev/shm: [{"path": "/dev/shm/x"}]')
        aliases = SimpleNamespace(validate_live_aliases=lambda *args, **kwargs: dict(strict_empty_paths=['/dev/shm', '/run']))
        inspected = dict(State=dict(Pid=os.getpid()))
        def strict(root, name):
            if name == '/dev/shm':
                raise payload
            return []
        with patch.object(temporary_state, 'helpers', return_value=aliases), \
             patch.object(temporary_state, 'validate_strict_temporary_path', side_effect=strict):
            with self.assertRaises(RuntimeError):
                live_proof('/root', '/w', {}, inspected)
            proof = live_proof('/root', '/w', {}, inspected, record_payload=True)
        self.assertFalse(proof['strict_empty_paths_verified'])
        self.assertEqual([row['path'] for row in proof['uncheckpointed_payload']], ['/dev/shm'])
        with self.assertRaisesRegex(RuntimeError, 'not running'):
            live_proof('/root', '/w', {}, dict(State=dict(Pid=0)), record_payload=True)

    def test_the_terminal_and_restore_proof_records_backing_changes_only_after_the_agent(self):
        calls = []
        def aliases(*args, **kwargs):
            calls.append(kwargs)
            return dict(strict_empty_paths=[], **({'temporary_backing_changed': [dict(destination='/var/tmp')]}
                                                  if kwargs.get('record_changes') else {}))
        inspected = dict(State=dict(Pid=os.getpid()))
        with patch.object(temporary_state, 'helpers', return_value=SimpleNamespace(validate_live_aliases=aliases)):
            before = live_proof('/root', '/w', {}, inspected)
            after = live_proof('/root', '/w', {}, inspected, record_payload=True)
        self.assertEqual(calls, [{}, {'record_changes': True}])
        self.assertNotIn('temporary_backing_changed', before)
        self.assertEqual(after['temporary_backing_changed'], [dict(destination='/var/tmp')])

    def test_the_container_worker_writes_backing_changes_to_its_proof_and_events(self):
        import json as _json
        from events import EventLog
        from methods.container_worker import ContainerWorker
        with tempfile.TemporaryDirectory() as temp:
            worker = object.__new__(ContainerWorker)
            worker.root, worker.temporary_workspace, worker.output = ROOT, Path(temp) / 'w', Path(temp)
            worker.temporary_namespace = dict(task_state=None)
            worker.events = EventLog(Path(temp) / 'events.jsonl', {'run': 'r'})
            worker.inspect = lambda: dict(State=dict(Pid=os.getpid()))
            change = dict(destination='/var/tmp', workspace_relative_path='.agentsfs-tmp/var-tmp',
                          literal_target='/testbed/.agentsfs-tmp/var-tmp', error_type='FileNotFoundError', failure='gone')
            proof = dict(id=PROFILE_ID, qualified=True, aliases=[], temporary_backing_changed=[change])
            with patch('temporary_state.live_proof', return_value=proof) as observed:
                self.assertEqual(worker.validate_temporary(record_payload=True)['temporary_backing_changed'], [change])
            self.assertTrue(observed.call_args.kwargs['record_payload'])
            records = [_json.loads(line) for line in (Path(temp) / 'events.jsonl').read_text().splitlines()]
            self.assertEqual([record['event'] for record in records], ['temporary-backing-changed', 'temporary-namespace-verified'])
            self.assertEqual(records[0]['changes'][0]['destination'], '/var/tmp')
            self.assertEqual(records[0]['changes'][0]['workspace_relative_path'], '.agentsfs-tmp/var-tmp')
            self.assertEqual(_json.loads((Path(temp) / 'temporary-namespace.json').read_text())['temporary_backing_changed'], [change])

    def test_only_empty_root_owned_run_mount_bookkeeping_is_ignored(self):
        check = getattr(temporary_state, 'validate_strict_temporary_path', None)
        self.assertTrue(callable(check), 'shared temporary payload guard is missing')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); (root/'run').mkdir()
            mount = root/'run/mount'; mount.mkdir(mode=0o755); mount.chmod(0o755)
            original = Path.lstat
            def metadata(path):
                info = original(path)
                if path == mount:
                    return SimpleNamespace(**{**{key: getattr(info, key) for key in dir(info) if key.startswith('st_')},
                        'st_uid': 0, 'st_gid': 0, 'st_nlink': 2})
                return info
            with patch.object(Path, 'lstat', metadata):
                proof = check(root, '/run')
                self.assertEqual(proof[0]['path'], '/run/mount')
                self.assertEqual(proof[0]['type'], 'directory')
                self.assertEqual((proof[0]['uid'], proof[0]['gid'], proof[0]['mode']), (0, 0, 0o755))
                self.assertIn('empty', proof[0]['reason'])
                self.assertTrue(mount.is_dir(), 'guard must preserve bookkeeping state')
                (root/'dev/shm').mkdir(parents=True)
                namespace = helpers(ROOT)
                class ProcRoot:
                    def __truediv__(self, value):
                        return self if value == '42' else root
                def namespace_path(value):
                    return ProcRoot() if value == '/proc' else Path(value)
                with patch.object(namespace, 'validate_live_aliases', return_value=dict(strict_empty_paths=['/run','/dev/shm'])), \
                        patch.object(temporary_state, 'Path', side_effect=namespace_path):
                    live = live_proof(ROOT, '/fixture', sandbox(), {'State': {'Pid': 42}})
                self.assertTrue(live['strict_empty_paths_verified'])
                self.assertEqual(live['ignored_empty_runtime_bookkeeping'], proof)
                (mount/'utab').write_text('must remain rejected')
                with self.assertRaisesRegex(RuntimeError, r'/run/mount/utab.*file'):
                    check(root, '/run')

    def test_temporary_bookkeeping_exception_rejects_links_files_metadata_and_other_roots(self):
        check = getattr(temporary_state, 'validate_strict_temporary_path', None)
        self.assertTrue(callable(check), 'shared temporary payload guard is missing')
        for case in ('file', 'symlink', 'wrong-mode', 'wrong-uid', 'wrong-gid', 'wrong-nlink', 'wrong-device', 'unknown', 'shm'):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary); name = '/dev/shm' if case == 'shm' else '/run'
                directory = root/name.lstrip('/'); directory.mkdir(parents=True)
                entry = directory/('other' if case == 'unknown' else 'mount')
                if case == 'file': entry.write_bytes(b'')
                elif case == 'symlink': entry.symlink_to(directory, target_is_directory=True)
                else: entry.mkdir(mode=0o755); entry.chmod(0o700 if case == 'wrong-mode' else 0o755)
                original = Path.lstat
                def metadata(path):
                    info = original(path)
                    if path == entry:
                        values = {key: getattr(info, key) for key in dir(info) if key.startswith('st_')}
                        values.update(st_uid=0, st_gid=0, st_nlink=2)
                        for label, key in (('wrong-uid','st_uid'), ('wrong-gid','st_gid'),
                                ('wrong-nlink','st_nlink'), ('wrong-device','st_dev')):
                            if case == label: values[key] += 1
                        return SimpleNamespace(**values)
                    return info
                with patch.object(Path, 'lstat', metadata), self.assertRaisesRegex(RuntimeError, 'uncheckpointed payload.*'+entry.name):
                    check(root, name)

    def install_sandbox(self, paths=None):
        spec = sandbox('.agentsfs-tmp')
        spec['task_state_profile'] = dict(id='workspace-home-alias-v1', backing_root='.agentsfs-state',
            install_roots=dict(schema_version=1, paths=paths or ['/usr/local/bin', '/usr/local/lib/public-packages']))
        spec['task_state_source'] = dict(identity='public-suite:original-task',
            base_image_id=spec['temporary_state_profile']['base_image_id'],
            execution_contract_sha256='c' * 64, source=dict(source_artifact_sha256='d' * 64,
                instruction_sha256='e' * 64, definition_checksums={'environment/Dockerfile': 'f' * 64}))
        return spec

    def test_explicit_install_roots_share_original_routes_seed_metadata_and_full_oracle(self):
        from temporary_workspace import plan_task_state, seal_task_seed
        import io, tarfile
        spec = self.install_sandbox(['/usr/local'])
        state = plan_task_state(spec, dict(User='', Env=['HOME=/root', 'PATH=/usr/local/bin:/usr/bin']),
                                'root:x:0:0::/root:/bin/sh\n', '')
        self.assertEqual(state['source_binding'], spec['task_state_source'])
        self.assertEqual(state['roots'], [dict(path='/root', relative='.agentsfs-state/home'),
            dict(path='/usr/local', relative='.agentsfs-state/install-0')])
        self.assertNotIn('PATH', state['environment'])
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); archives = {}
            for entry in state['roots']:
                prefix = Path(entry['path']).name
                payload = io.BytesIO()
                with tarfile.open(fileobj=payload, mode='w') as archive:
                    member = tarfile.TarInfo(prefix); member.type = tarfile.DIRTYPE
                    member.uid, member.gid, member.mode = os.getuid(), os.getgid(), 0o750; archive.addfile(member)
                    if entry['path'] == '/usr/local':
                        member = tarfile.TarInfo(prefix + '/public-tool'); member.size = 6
                        member.uid, member.gid, member.mode = os.getuid(), os.getgid(), 0o751
                        archive.addfile(member, io.BytesIO(b'public'))
                        member = tarfile.TarInfo(prefix + '/hard-tool'); member.type = tarfile.LNKTYPE
                        member.linkname = prefix + '/public-tool'; member.uid, member.gid, member.mode = os.getuid(), os.getgid(), 0o751
                        archive.addfile(member)
                        member = tarfile.TarInfo(prefix + '/route'); member.type = tarfile.SYMTYPE
                        member.uid, member.gid = os.getuid(), os.getgid()
                        member.linkname = '/usr/local/public-tool'; archive.addfile(member)
                archives[entry['path']] = payload.getvalue()
            state = seal_task_seed(state, with_empty_tmp(state, archives), root / 'seed.tar')
            spec['task_state'] = state
            workspace = root / 'workspace'; workspace.mkdir()
            previous_umask = os.umask(0o077)
            try:
                with root_tmp_ownership(workspace, state['temporary_aliases']):
                    prepare_temporary_workspace(workspace, spec, seed_archive=root / 'seed.tar')
            finally:
                os.umask(previous_umask)
            self.assertEqual(stat.S_IMODE((workspace / '.agentsfs-state').stat().st_mode), 0o755)
            target = workspace / '.agentsfs-state/install-0'
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o750)
            for path in (target, target / 'public-tool'):
                self.assertEqual((path.stat().st_uid, path.stat().st_gid), (os.getuid(), os.getgid()))
            self.assertEqual(stat.S_IMODE((target / 'public-tool').stat().st_mode), 0o751)
            self.assertEqual((target / 'public-tool').stat().st_ino, (target / 'hard-tool').stat().st_ino)
            self.assertEqual(os.readlink(target / 'route'), '/usr/local/public-tool')
            profile = temporary_profile(spec)
            self.assertEqual(profile['aliases']['/usr/local'], '.agentsfs-state/install-0')
            self.assertEqual(profile['required_persistent_paths'], ['.agentsfs-tmp'])
            self.assertEqual(profile['required_recoverable_paths'],
                ['.agentsfs-tmp', '.agentsfs-state/install-0'])
            self.assertIn('ln -s /testbed/.agentsfs-state/install-0 /usr/local',
                profile_dockerfile(spec, base_ref='agentsfs-temporary-base:' + 'a' * 32))
            captured = oracle(workspace)
            (target / 'public-tool').write_bytes(b'broken')
            self.assertIn('.agentsfs-state/install-0/public-tool', compare_oracles(captured, oracle(workspace))['changed'])

    def test_caches_inside_an_install_root_live_in_its_alias(self):
        from temporary_workspace import plan_task_state
        # The official rust image (swe-marathon wasm-simd) sets both under /usr/local.
        env = ['HOME=/root', 'CARGO_HOME=/usr/local/cargo', 'RUSTUP_HOME=/usr/local/rustup', 'XDG_CACHE_HOME=/root/.cache']
        state = plan_task_state(self.install_sandbox(['/usr/local']), dict(User='', Env=env), 'root:x:0:0::/root:/bin/sh\n', '')
        self.assertEqual(state['roots'], [dict(path='/root', relative='.agentsfs-state/home'),
                                          dict(path='/usr/local', relative='.agentsfs-state/install-0')])
        self.assertEqual({path: state['managed_paths'][path] for path in ('/usr/local/cargo', '/usr/local/rustup', '/root/.cache')},
                         {'/usr/local/cargo': '.agentsfs-state/install-0/cargo',
                          '/usr/local/rustup': '.agentsfs-state/install-0/rustup', '/root/.cache': '.agentsfs-state/home/.cache'})
        self.assertEqual(state['environment']['CARGO_HOME'], '/usr/local/cargo')
        # A cache that contains an install root still conflicts with it.
        with self.assertRaisesRegex(ValueError, 'install'):
            plan_task_state(self.install_sandbox(['/usr/local']), dict(User='', Env=['HOME=/root', 'GOPATH=/usr']),
                            'root:x:0:0::/root:/bin/sh\n', '')

    def test_install_roots_reject_namespace_ancestors_duplicates_and_image_volumes(self):
        from temporary_workspace import plan_task_state
        invalid = [['/usr/local', '/usr/local/bin'], ['/usr/local/bin', '/usr/local/bin'],
            ['/'], ['/testbed'], ['/testbed/subdir'], ['/testbed/../usr'], ['/tmp/installed'],
            ['/root/toolchain'], ['/pi-control/tool'], ['/opt'], ['/opt/agentsfs-pi/tools'], ['/proc/tools']]
        for paths in invalid:
            with self.subTest(paths=paths), self.assertRaisesRegex(ValueError, 'install'):
                plan_task_state(self.install_sandbox(paths), dict(User='', Env=[]), 'root:x:0:0::/root:/bin/sh\n', '')
        for volume in ('/usr/local', '/usr/local/bin', '/usr/local/bin/cache'):
            with self.subTest(volume=volume), self.assertRaisesRegex(ValueError, 'VOLUME'):
                plan_task_state(self.install_sandbox(), dict(User='', Env=[], Volumes={volume: {}}),
                                'root:x:0:0::/root:/bin/sh\n', '')

    def test_install_roots_require_exact_version_and_original_source_image_binding(self):
        from temporary_workspace import plan_task_state
        import copy
        spec = self.install_sandbox()
        invalid = []
        for declaration in ({'paths': ['/usr/local/bin']}, {'schema_version': 2, 'paths': ['/usr/local/bin']},
                            {'schema_version': True, 'paths': ['/usr/local/bin']},
                            {'schema_version': 1, 'paths': []}, {'schema_version': 1, 'paths': ['/usr/local/bin'], 'extra': True}):
            changed = copy.deepcopy(spec); changed['task_state_profile']['install_roots'] = declaration; invalid.append(changed)
        for field in ('task_state_source',):
            changed = copy.deepcopy(spec); changed.pop(field); invalid.append(changed)
        changed = copy.deepcopy(spec); changed['task_state_source']['base_image_id'] = 'sha256:' + 'b' * 64; invalid.append(changed)
        for changed in invalid:
            with self.subTest(spec=changed), self.assertRaisesRegex(ValueError, 'install'):
                plan_task_state(changed, dict(User='', Env=[]), 'root:x:0:0::/root:/bin/sh\n', '')

    def test_install_seed_rejects_absent_or_symlink_directory_without_publication(self):
        from temporary_workspace import plan_task_state, seal_task_seed
        import io, tarfile
        spec = self.install_sandbox(['/usr/local/bin'])
        state = plan_task_state(spec, dict(User='', Env=['HOME=/testbed']), 'root:x:0:0::/root:/bin/sh\n', '')
        for kind in ('absent', 'symlink', 'file'):
            payload = io.BytesIO()
            with tarfile.open(fileobj=payload, mode='w') as archive:
                if kind != 'absent':
                    member = tarfile.TarInfo('bin')
                    if kind == 'symlink':
                        member.type, member.linkname = tarfile.SYMTYPE, '/outside/bin'
                    archive.addfile(member)
            with tempfile.TemporaryDirectory() as temporary:
                output = Path(temporary) / 'seed.tar'
                with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, 'real image directory'):
                    seal_task_seed(state, with_empty_tmp(state, {'/usr/local/bin': payload.getvalue()}), output)
                self.assertFalse(output.exists())

    def test_pax_long_paths_and_links_survive_pax_seal_and_restore(self):
        from temporary_workspace import SEED_PAX_FIELDS, plan_task_state, seal_task_seed
        import io, tarfile
        spec = self.install_sandbox(['/usr/local'])
        state = plan_task_state(spec, dict(User='', Env=['HOME=/root']), 'root:x:0:0::/root:/bin/sh\n', '')
        target = ('/usr/local/lib/node_modules/@openai/codex/node_modules/@openai/codex-linux-x64/'
                  'vendor/x86_64-unknown-linux-musl/codex/codex')
        link = 'root/.codex/tmp/arg0/codex-arg0edHUPC/apply_patch'
        content = b'original public executable bytes\n'
        archives = {}
        for row in state['roots']:
            prefix = Path(row['path']).name
            payload = io.BytesIO()
            with tarfile.open(fileobj=payload, mode='w', format=tarfile.PAX_FORMAT) as archive:
                directory = tarfile.TarInfo(prefix); directory.type = tarfile.DIRTYPE
                directory.uid, directory.gid, directory.mode = os.getuid(), os.getgid(), 0o750
                archive.addfile(directory)
                member = tarfile.TarInfo(link if prefix == 'root' else target[len('/usr/'):])
                member.uid, member.gid, member.mtime = os.getuid(), os.getgid(), 1776377710
                if prefix == 'root':
                    member.type, member.linkname, member.mode = tarfile.SYMTYPE, target, 0o777
                    archive.addfile(member)
                else:
                    member.size, member.mode = len(content), 0o751
                    archive.addfile(member, io.BytesIO(content))
                    hardlink = tarfile.TarInfo('local/hard-codex'); hardlink.type = tarfile.LNKTYPE
                    hardlink.linkname = member.name
                    hardlink.uid, hardlink.gid, hardlink.mode = member.uid, member.gid, member.mode
                    hardlink.mtime = member.mtime; archive.addfile(hardlink)
            archives[row['path']] = payload.getvalue()
        with tarfile.open(fileobj=io.BytesIO(archives['/root'])) as archive:
            self.assertEqual(archive.getmembers()[1].pax_headers.get('linkpath'), target)
        with tarfile.open(fileobj=io.BytesIO(archives['/usr/local'])) as archive:
            self.assertEqual(archive.getmembers()[1].pax_headers.get('path'), target[len('/usr/'):])
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); seed = root / 'seed.tar'
            spec['task_state'] = seal_task_seed(state, with_empty_tmp(state, archives), seed)
            with tarfile.open(seed) as archive:
                members = archive.getmembers()
                # The seal keeps PAX records only for fields tarfile writes back unchanged.
                self.assertTrue(all(set(member.pax_headers) <= set(SEED_PAX_FIELDS) for member in members))
                sealed_link = next(member for member in members if member.issym())
                self.assertEqual(sealed_link.linkname, target)
                self.assertEqual((sealed_link.uid, sealed_link.gid, sealed_link.mode, sealed_link.mtime),
                                 (os.getuid(), os.getgid(), 0o777, 1776377710))
            workspace = root / 'workspace'; workspace.mkdir()
            # macOS applies umask to symlink mode; Linux creates it as 0777.
            previous_umask = os.umask(0)
            try:
                with root_tmp_ownership(workspace, state['temporary_aliases']):
                    prepare_temporary_workspace(workspace, spec, seed_archive=seed)
            finally:
                os.umask(previous_umask)
            restored_link = workspace / '.agentsfs-state/home' / link[len('root/'):]
            restored_target = workspace / '.agentsfs-state/install-0' / target[len('/usr/local/'):]
            self.assertEqual(os.fsencode(os.readlink(restored_link)), os.fsencode(target))
            self.assertEqual(restored_target.read_bytes(), content)
            self.assertEqual(restored_target.stat().st_ino,
                             (workspace / '.agentsfs-state/install-0/hard-codex').stat().st_ino)
            for path, mode in ((restored_link, 0o777), (restored_target, 0o751)):
                info = path.lstat()
                self.assertEqual((info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode), info.st_mtime),
                                 (os.getuid(), os.getgid(), mode, 1776377710))

    def test_seed_pax_rejects_unknown_or_lossy_metadata_and_unsafe_members(self):
        from temporary_workspace import _seed_members
        import io, tarfile
        from types import SimpleNamespace
        for key in ('atime', 'SCHILY.acl.access', 'SCHILY.xattr.user.test', 'unknown'):
            with self.subTest(key=key):
                payload = io.BytesIO()
                with tarfile.open(fileobj=payload, mode='w', format=tarfile.PAX_FORMAT) as archive:
                    member = tarfile.TarInfo('root/file'); member.pax_headers = {key: '0'}
                    archive.addfile(member)
                with tarfile.open(fileobj=io.BytesIO(payload.getvalue())) as archive:
                    with self.assertRaisesRegex(ValueError, 'path/type/metadata'):
                        _seed_members(archive)
        # Records that tarfile maps onto member fields and writes back are kept as is.
        directory = tarfile.TarInfo('root/' + 'd' * 120); directory.type = tarfile.DIRTYPE
        directory.pax_headers = {'path': directory.name + '/'}
        self.assertEqual(_seed_members(SimpleNamespace(getmembers=lambda: [directory])), [directory])
        for key in ('mtime', 'uid', 'gid', 'size'):
            member = tarfile.TarInfo('root/file'); member.pax_headers = {key: '0'}
            with self.subTest(preserved=key):
                self.assertEqual(_seed_members(SimpleNamespace(getmembers=lambda: [member])), [member])
        for key, value in (('path', 'root/other'), ('linkpath', '/different'), ('uid', '7'), ('mtime', 'x')):
            member = tarfile.TarInfo('root/link'); member.type = tarfile.SYMTYPE
            member.linkname = '/usr/local/tool'; member.pax_headers = {key: value}
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'path/type/metadata'):
                _seed_members(SimpleNamespace(getmembers=lambda: [member]))
        member = tarfile.TarInfo('root/file'); member.pax_headers = {'linkpath': ''}
        with self.assertRaisesRegex(ValueError, 'path/type/metadata'):
            _seed_members(SimpleNamespace(getmembers=lambda: [member]))
        for name in ('', '/root/file', 'root/../file', './root/file', 'root//file'):
            member = tarfile.TarInfo(name); member.pax_headers = {'path': name}
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'path/type/metadata'):
                _seed_members(SimpleNamespace(getmembers=lambda: [member]))
        duplicate = [tarfile.TarInfo('root/file'), tarfile.TarInfo('root/file')]
        fifo = tarfile.TarInfo('root/fifo'); fifo.type = tarfile.FIFOTYPE
        for members in (duplicate, [fifo]):
            with self.subTest(members=members), self.assertRaisesRegex(ValueError, 'path/type/metadata'):
                _seed_members(SimpleNamespace(getmembers=lambda: members))

    def test_public_home_seed_preserves_toolchain_metadata_without_blanket_pin(self):
        from temporary_workspace import plan_task_state, seal_task_seed
        import io, tarfile
        spec = sandbox('.agentsfs-tmp')
        spec['task_state_profile'] = {'id': 'workspace-home-alias-v1', 'backing_root': '.agentsfs-state'}
        state = plan_task_state(spec, {'User': 'dev', 'Env': ['HOME=/home/dev', 'CARGO_HOME=/home/dev/.cargo',
            'XDG_CACHE_HOME=/cache']}, 'dev:x:1000:1001::/home/dev:/bin/sh\n', '')
        self.assertEqual([r['path'] for r in state['roots']], ['/cache', '/home/dev'])
        self.assertEqual(state['environment']['CARGO_HOME'], '/home/dev/.cargo')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            archives = {}
            for path, mode in (('/cache', 0o750), ('/home/dev', 0o700)):
                payload = io.BytesIO()
                with tarfile.open(fileobj=payload, mode='w') as archive:
                    info = tarfile.TarInfo(Path(path).name); info.type = tarfile.DIRTYPE
                    info.uid, info.gid, info.mode = os.getuid(), os.getgid(), mode
                    archive.addfile(info)
                    if path == '/home/dev':
                        info = tarfile.TarInfo('dev/.cargo'); info.type = tarfile.DIRTYPE; info.mode = 0o755
                        info.uid, info.gid = os.getuid(), os.getgid(); archive.addfile(info)
                        info = tarfile.TarInfo('dev/.cargo/config.toml'); info.size = 6; info.mode = 0o640
                        info.uid, info.gid = os.getuid(), os.getgid(); archive.addfile(info, io.BytesIO(b'public'))
                        for directory in ('.cargo/bin', '.rustup', '.rustup/toolchains', '.rustup/toolchains/public', '.rustup/toolchains/public/bin'):
                            info = tarfile.TarInfo('dev/' + directory); info.type = tarfile.DIRTYPE
                            info.uid, info.gid, info.mode = os.getuid(), os.getgid(), 0o755; archive.addfile(info)
                        content = b'#!/bin/sh\nprintf "PUBLIC_TOOLCHAIN\\n"\n'
                        info = tarfile.TarInfo('dev/.rustup/toolchains/public/bin/rustc'); info.size = len(content)
                        info.uid, info.gid, info.mode = os.getuid(), os.getgid(), 0o755; archive.addfile(info, io.BytesIO(content))
                        info = tarfile.TarInfo('dev/.cargo/bin/cargo'); info.type = tarfile.SYMTYPE
                        info.uid, info.gid = os.getuid(), os.getgid(); info.linkname = '../../.rustup/toolchains/public/bin/rustc'; archive.addfile(info)
                archives[path] = payload.getvalue()
            state = seal_task_seed(state, with_empty_tmp(state, archives), root / 'seed.tar')
            spec['task_state'] = state
            workspace = root / 'workspace'; workspace.mkdir()
            workspace.chmod(0o751)
            previous_umask = os.umask(0o077)
            try:
                with root_tmp_ownership(workspace, state['temporary_aliases']):
                    prepare_temporary_workspace(workspace, spec, seed_archive=root / 'seed.tar')
            finally:
                os.umask(previous_umask)
            self.assertEqual(stat.S_IMODE((workspace / '.agentsfs-state').stat().st_mode), 0o755)
            self.assertEqual(stat.S_IMODE(workspace.stat().st_mode), 0o751)
            self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o700)
            cache = workspace / '.agentsfs-state/root-0'
            self.assertEqual(stat.S_IMODE(cache.stat().st_mode), 0o750)
            for path in (cache, workspace / '.agentsfs-state/home'):
                self.assertEqual((path.stat().st_uid, path.stat().st_gid), (os.getuid(), os.getgid()))
            home = workspace / '.agentsfs-state/home'
            self.assertEqual((home / '.cargo/config.toml').read_bytes(), b'public')
            self.assertEqual(stat.S_IMODE(home.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE((home / '.cargo/config.toml').stat().st_mode), 0o640)
            self.assertEqual(os.readlink(home / '.cargo/bin/cargo'), '../../.rustup/toolchains/public/bin/rustc')
            self.assertEqual(subprocess.check_output([str(home / '.cargo/bin/cargo')]), b'PUBLIC_TOOLCHAIN\n')
            profile = temporary_profile(spec)
            self.assertEqual(profile['aliases']['/home/dev'], '.agentsfs-state/home')
            self.assertEqual(profile['required_persistent_paths'], ['.agentsfs-tmp'])
            self.assertEqual(state['identity']['uid'], 1000)
            failed = root / 'failed'; failed.mkdir()
            real_chmod = Path.chmod
            def denied_bridge(path, mode, **kwargs):
                if path == failed.resolve() / '.agentsfs-state':
                    raise PermissionError('bridge mode denied')
                return real_chmod(path, mode, **kwargs)
            with patch.object(Path, 'chmod', denied_bridge), self.assertRaisesRegex(PermissionError, 'bridge mode denied'):
                with root_tmp_ownership(failed, state['temporary_aliases']):
                    prepare_temporary_workspace(failed, spec, seed_archive=root / 'seed.tar')

    def test_home_overlap_reuses_workspace_and_ancestor_is_unsupported(self):
        from temporary_workspace import plan_task_state
        spec = sandbox(); spec['task_state_profile'] = {'id': 'workspace-home-alias-v1', 'backing_root': '.agentsfs-state'}
        state = plan_task_state(spec, {'User': '', 'Env': ['HOME=/testbed']}, 'root:x:0:0::/root:/bin/sh\n', '')
        self.assertEqual(state['roots'], [])
        self.assertEqual(state['managed_paths']['/testbed'], '.')
        with self.assertRaisesRegex(ValueError, 'ancestor'):
            plan_task_state(dict(spec, workdir='/root/project'), {'User': '', 'Env': []}, 'root:x:0:0::/root:/bin/sh\n', '')
        external = plan_task_state(dict(spec, task_state_environment={'CARGO_HOME': '/public-cargo'}),
            {'User': '', 'Env': ['HOME=/root']}, 'root:x:0:0::/root:/bin/sh\n', '')
        self.assertIn('/public-cargo', [row['path'] for row in external['roots']])
        self.assertEqual(external['environment']['CARGO_HOME'], '/public-cargo')

    def tmp_payload_fixture(self, host_target=None):
        from temporary_workspace import plan_task_state
        import io, tarfile
        spec = sandbox('.agentsfs-tmp')
        spec['task_state_profile'] = dict(id='workspace-home-alias-v1', backing_root='.agentsfs-state')
        state = plan_task_state(spec, dict(User='', Env=['HOME=/root']), 'root:x:0:0::/root:/bin/sh\n', '')
        archives = {}
        rows = [*state['roots'], *[dict(path=path, relative=relative) for path, relative in state['temporary_aliases'].items()]]
        for row in rows:
            payload = io.BytesIO(); temporary = row['path'] in ('/tmp', '/var/tmp')
            with tarfile.open(fileobj=payload, mode='w', format=tarfile.GNU_FORMAT) as archive:
                prefix = Path(row['path']).name
                member = tarfile.TarInfo(prefix); member.type = tarfile.DIRTYPE
                member.mode = 0o1777 if temporary else 0o750
                member.uid, member.gid = (0, 0) if temporary else (os.getuid(), os.getgid())
                archive.addfile(member)
                if row['path'] == '/tmp':
                    member = tarfile.TarInfo('tmp/node-compile-cache'); member.type = tarfile.DIRTYPE
                    member.uid, member.gid, member.mode = os.getuid(), os.getgid(), 0o750; archive.addfile(member)
                    member = tarfile.TarInfo('tmp/node-compile-cache/compiled'); member.size = 5
                    member.uid, member.gid, member.mode = os.getuid(), os.getgid(), 0o640
                    archive.addfile(member, io.BytesIO(b'cache'))
                    member = tarfile.TarInfo('tmp/.5ff7f79e0adf57ff-00000000.so'); member.size = 6
                    member.uid, member.gid, member.mode = os.getuid(), os.getgid(), 0o751
                    archive.addfile(member, io.BytesIO(b'ELF-so'))
                    member = tarfile.TarInfo('tmp/uv-setuptools-1b56f43790fcb4c8.lock')
                    member.uid, member.gid, member.mode = os.getuid(), os.getgid(), 0o600; archive.addfile(member)
                    if host_target is not None:
                        member = tarfile.TarInfo('tmp/host-route'); member.type = tarfile.SYMTYPE
                        member.linkname = str(host_target); member.uid, member.gid = os.getuid(), os.getgid()
                        archive.addfile(member)
            archives[row['path']] = payload.getvalue()
        return spec, state, archives

    def test_declarative_seed_views_are_unknown_and_cannot_authorize_restore_or_build(self):
        from temporary_workspace import seal_task_seed, prepare_task_workspace
        from auditing.evidence import public_task_layout
        import copy
        spec, state, archives = self.tmp_payload_fixture()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); seed = root / 'seed.tar'
            spec['task_state'] = seal_task_seed(state, archives, seed)
            self.assertFalse(temporary_profile(spec)['seed']['empty'])
            projected = public_task_layout(spec)
            self.assertEqual(set(projected['task_state']), {'roots', 'managed_paths'})
            self.assertNotIn('inventory', json.dumps(projected))
            summary = copy.deepcopy(spec)
            summary['task_state']['seed'].pop('inventory')
            for name, view in (('public', projected), ('observer', summary)):
                with self.subTest(view=name):
                    profile = temporary_profile(view)
                    self.assertIsNone(profile['seed']['empty'])
                    self.assertEqual(profile['seed']['mode'], 0o1777)
                    self.assertEqual((profile['seed']['uid'], profile['seed']['gid']), (0, 0))
                    # Matching labels cannot promote an observation view into a
                    # complete source-bound image/restore input.
                    image = dict(Id=spec['image_id'], Config=dict(Labels=image_labels(profile)))
                    with self.assertRaisesRegex(ValueError, 'complete.*seed'):
                        validate_image_profile(dict(view, image_id=spec['image_id']), image)
                    with self.assertRaisesRegex(ValueError, 'complete.*seed'):
                        profile_dockerfile(view, base_ref='agentsfs-temporary-base:' + 'b' * 32)
                    workspace = root / name; workspace.mkdir()
                    with self.assertRaisesRegex(ValueError, 'complete.*seed'):
                        prepare_task_workspace(workspace, view, seed)
                    self.assertEqual(list(workspace.iterdir()), [])
            self.assertIn('inventory', spec['task_state']['seed'])

    def test_original_tmp_payload_restores_before_alias_roots_and_records_nonempty(self):
        from temporary_workspace import seal_task_seed
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); sentinel = root / 'host-target'; sentinel.write_bytes(b'host stays private')
            before = sentinel.stat()
            spec, state, archives = self.tmp_payload_fixture(sentinel)
            seed = root / 'seed.tar'; spec['task_state'] = seal_task_seed(state, archives, seed)
            self.assertEqual([row['path'] for row in spec['task_state']['roots']], ['/root'])
            profile = temporary_profile(spec)
            self.assertFalse(profile['seed']['empty'])
            dockerfile = profile_dockerfile(spec, base_ref='agentsfs-temporary-base:' + 'b' * 32)
            self.assertNotIn('find /tmp', dockerfile)
            self.assertIn('rm -rf -- /tmp && ln -s /testbed/.agentsfs-tmp/tmp /tmp', dockerfile)
            workspace = root / 'workspace'; workspace.mkdir(); workspace = workspace.resolve()
            with root_tmp_ownership(workspace, state['temporary_aliases']):
                prepare_temporary_workspace(workspace, spec, seed_archive=seed)
                for name in ('tmp', 'var-tmp'):
                    info = (workspace / '.agentsfs-tmp' / name).lstat()
                    self.assertEqual((info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)), (0, 0, 0o1777))
            target = workspace / '.agentsfs-tmp/tmp'
            self.assertEqual((target / 'node-compile-cache/compiled').read_bytes(), b'cache')
            self.assertEqual((target / '.5ff7f79e0adf57ff-00000000.so').read_bytes(), b'ELF-so')
            self.assertEqual(stat.S_IMODE((target / '.5ff7f79e0adf57ff-00000000.so').stat().st_mode), 0o751)
            self.assertTrue((target / 'uv-setuptools-1b56f43790fcb4c8.lock').is_file())
            self.assertEqual(os.readlink(target / 'host-route'), str(sentinel))
            self.assertEqual(list((workspace / '.agentsfs-tmp/var-tmp').iterdir()), [])
            self.assertEqual(sentinel.read_bytes(), b'host stays private')
            after = sentinel.stat()
            self.assertEqual((after.st_uid, after.st_gid, after.st_mode, after.st_mtime_ns, after.st_ctime_ns),
                             (before.st_uid, before.st_gid, before.st_mode, before.st_mtime_ns, before.st_ctime_ns))

    def test_original_tmp_seed_missing_partial_metadata_and_inventory_fail_closed(self):
        from temporary_workspace import seal_task_seed, prepare_task_workspace
        import copy, io, tarfile
        spec, state, archives = self.tmp_payload_fixture()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for missing in (('/tmp',), ('/var/tmp',), ('/tmp', '/var/tmp')):
                with self.subTest(missing=missing), self.assertRaisesRegex(ValueError, 'temporary'):
                    seal_task_seed(state, {key: value for key, value in archives.items() if key not in missing}, root / 'bad.tar')
            for field, value in (('mode', 0o777), ('uid', 1000), ('gid', 1000), ('type', tarfile.SYMTYPE)):
                output = io.BytesIO()
                with tarfile.open(fileobj=output, mode='w') as archive:
                    member = tarfile.TarInfo('tmp'); member.type = tarfile.DIRTYPE
                    member.mode = 0o1777; setattr(member, field, value); archive.addfile(member)
                with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'temporary|real image directory'):
                    seal_task_seed(state, dict(archives, **{'/tmp': output.getvalue()}), root / 'bad.tar')
            output = io.BytesIO()
            with tarfile.open(fileobj=output, mode='w', format=tarfile.PAX_FORMAT) as archive:
                member = tarfile.TarInfo('tmp'); member.type = tarfile.DIRTYPE
                member.mode = 0o1777; member.pax_headers = {'SCHILY.xattr.user.test': 'unrepresented'}
                archive.addfile(member)
            with self.assertRaisesRegex(ValueError, 'path/type/metadata'):
                seal_task_seed(state, dict(archives, **{'/tmp': output.getvalue()}), root / 'bad.tar')
            seed = root / 'good.tar'; sealed = seal_task_seed(state, archives, seed)
            outside = root / 'outside'; outside.mkdir()
            sentinel = outside / 'keep'; sentinel.write_bytes(b'unchanged')
            before = sentinel.stat()
            workspace = root / 'linked-workspace'; workspace.mkdir()
            (workspace / '.agentsfs-tmp').symlink_to(outside, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, 'temporary seed parent'):
                prepare_task_workspace(workspace, dict(spec, task_state=sealed), seed)
            self.assertEqual(sentinel.read_bytes(), b'unchanged')
            self.assertEqual(sentinel.stat().st_mtime_ns, before.st_mtime_ns)
            self.assertEqual(sorted(path.name for path in outside.iterdir()), ['keep'])
            changed = copy.deepcopy(sealed)
            changed['seed']['inventory'] = [row for row in changed['seed']['inventory'] if not row['path'].startswith('.agentsfs-tmp/')]
            for operation in ('profile', 'restore'):
                with self.subTest(operation=operation), self.assertRaisesRegex(ValueError, 'temporary'):
                    if operation == 'profile':
                        profile_dockerfile(dict(spec, task_state=changed), base_ref='agentsfs-temporary-base:' + 'b' * 32)
                    else:
                        workspace = root / 'bad-workspace'; workspace.mkdir()
                        prepare_task_workspace(workspace, dict(spec, task_state=changed), seed)
            # No-taskseed fixtures retain strict empty-only build admission.
            legacy = profile_dockerfile(sandbox(), base_ref='agentsfs-temporary-base:' + 'b' * 32)
            self.assertIn('test -z "$(find /tmp', legacy)
            self.assertIn('rmdir /tmp', legacy)

    def test_original_image_seed_links_preserve_namespace_without_touching_host_targets(self):
        from temporary_workspace import plan_task_state, seal_task_seed
        import io, tarfile
        spec = self.install_sandbox(['/usr/local'])
        spec['workdir'] = '/app'
        state = plan_task_state(spec, dict(User='', Env=['HOME=/root']), 'root:x:0:0::/root:/bin/sh\n', '')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            sentinel = root / 'host-target'; sentinel.write_bytes(b'private host bytes')
            sentinel.chmod(0o640); os.utime(sentinel, (1234567890, 1234567890))
            def host_metadata():
                info = sentinel.lstat()
                return info.st_uid, info.st_gid, info.st_mode, info.st_mtime_ns, info.st_ctime_ns, info.st_ino
            before = host_metadata()
            links = {'agent': '/opt/cursor-agent/2026.04.15-dccdccd/cursor-agent',
                     'node': '/opt/node-v22.22.2-linux-x64/bin/node', 'host-sentinel': str(sentinel)}
            archives = {}
            for row in state['roots']:
                prefix = Path(row['path']).name
                payload = io.BytesIO()
                with tarfile.open(fileobj=payload, mode='w', format=tarfile.PAX_FORMAT) as archive:
                    names = [prefix] + (['local/bin'] if prefix == 'local' else [])
                    for name in names:
                        member = tarfile.TarInfo(name); member.type = tarfile.DIRTYPE
                        member.uid, member.gid, member.mode = os.getuid(), os.getgid(), 0o750
                        archive.addfile(member)
                    if prefix == 'local':
                        for name, target in links.items():
                            member = tarfile.TarInfo('local/bin/' + name); member.type = tarfile.SYMTYPE
                            member.linkname, member.mode, member.mtime = target, 0o777, 1776377710
                            member.uid, member.gid = os.getuid(), os.getgid(); archive.addfile(member)
                archives[row['path']] = payload.getvalue()
            seed = root / 'seed.tar'; spec['task_state'] = seal_task_seed(state, with_empty_tmp(state, archives), seed)
            self.assertEqual(host_metadata(), before)
            workspace = root / 'workspace'; workspace.mkdir()
            previous_umask = os.umask(0)  # Match Linux 0777 symlinks on macOS.
            try:
                with root_tmp_ownership(workspace, state['temporary_aliases']):
                    prepare_temporary_workspace(workspace, spec, seed_archive=seed)
            finally:
                os.umask(previous_umask)
            for name, target in links.items():
                path = workspace / '.agentsfs-state/install-0/bin' / name
                self.assertEqual(os.fsencode(os.readlink(path)), os.fsencode(target))
                info = path.lstat()
                self.assertEqual((info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode), info.st_mtime),
                                 (os.getuid(), os.getgid(), 0o777, 1776377710))
                # Mutable public-copy validation retains its original boundary.
                public = root / ('public-' + name); public.mkdir()
                (public / name).symlink_to(target)
                with self.assertRaisesRegex(ValueError, 'outside container workdir'):
                    validate_copied_workspace_symlinks(public, '/app')
            self.assertEqual(sentinel.read_bytes(), b'private host bytes')
            self.assertEqual(host_metadata(), before)

    def test_seed_restore_keeps_structural_symlink_and_hardlink_guards(self):
        from temporary_workspace import plan_task_state, seal_task_seed, prepare_task_workspace
        import io, tarfile
        spec = sandbox('.agentsfs-tmp')
        spec['task_state_profile'] = dict(id='workspace-home-alias-v1', backing_root='.agentsfs-state')
        state = plan_task_state(spec, dict(User='', Env=[]), 'root:x:0:0::/root:/bin/sh\n', '')
        def payload(rows):
            output = io.BytesIO()
            with tarfile.open(fileobj=output, mode='w', format=tarfile.GNU_FORMAT) as archive:
                for name, kind, target in rows:
                    member = tarfile.TarInfo(name); member.type = kind; member.linkname = target
                    member.mode = 0o750 if kind == tarfile.DIRTYPE else 0o777 if kind == tarfile.SYMTYPE else 0o640
                    member.uid, member.gid = os.getuid(), os.getgid(); archive.addfile(member)
            return output.getvalue()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            unsafe = [('root', tarfile.DIRTYPE, ''), ('root/route', tarfile.SYMTYPE, '/opt/tool'),
                      ('root/route/child', tarfile.REGTYPE, '')]
            seed = root / 'unsafe.tar'
            with self.assertRaisesRegex(ValueError, 'traverses a symlink'):
                seal_task_seed(state, with_empty_tmp(state, {'/root': payload(unsafe)}), seed)
            self.assertFalse(seed.exists())
            foreign_root = [('root', tarfile.DIRTYPE, ''), ('root/foreign', tarfile.LNKTYPE, 'other/file')]
            with self.assertRaisesRegex(ValueError, 'hardlink escapes coalesced root'):
                seal_task_seed(state, with_empty_tmp(state, {'/root': payload(foreign_root)}), seed)
            self.assertFalse(seed.exists())
            # Exercise restore's own prevalidation independently of seal.
            names = [(name.replace('root', '.agentsfs-state/home', 1), kind, target) for name, kind, target in unsafe]
            names += [(relative, tarfile.DIRTYPE, '') for relative in state['temporary_aliases'].values()]
            seed.write_bytes(payload(names))
            forged = dict(state, seed=dict(sha256=hashlib.sha256(seed.read_bytes()).hexdigest(),
                inventory=[dict(path=name, type='directory', uid=0, gid=0, mode=0o1777) for name, _, _ in names]))
            workspace = root / 'unsafe-workspace'; workspace.mkdir()
            with self.assertRaisesRegex(ValueError, 'traverses a symlink'):
                prepare_task_workspace(workspace, dict(spec, task_state=forged), seed)
            self.assertFalse((workspace / '.agentsfs-state').exists())
            foreign = [('root', tarfile.DIRTYPE, ''), ('root/foreign', tarfile.LNKTYPE, 'root/missing')]
            seed = root / 'foreign.tar'
            sealed = seal_task_seed(state, with_empty_tmp(state, {'/root': payload(foreign)}), seed)
            workspace = root / 'foreign-workspace'; workspace.mkdir()
            with self.assertRaisesRegex(ValueError, 'forward/foreign task seed hardlink'):
                prepare_task_workspace(workspace, dict(spec, task_state=sealed), seed)
            self.assertFalse((workspace / '.agentsfs-state/home/foreign').exists())

    def test_profile_is_opt_in_normalized_reserved_and_exact(self):
        self.assertIsNone(temporary_profile({}))
        for root in ('/tmp', '../.agentsfs-tmp', '.tox/../.agentsfs-tmp', 'tmp', '.tox//.agentsfs-tmp'):
            with self.subTest(root=root), self.assertRaises(ValueError):
                temporary_profile(sandbox(root))
        self.assertEqual(temporary_profile(sandbox())['required_persistent_paths'], ['.tox/.agentsfs-tmp'])

    def test_reserved_seed_collision_and_parent_link_rejected_without_removal(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            prepare_temporary_workspace(root, sandbox())
            payload = root / '.tox/.agentsfs-tmp/tmp/required'
            payload.write_text('must survive')
            with self.assertRaisesRegex(ValueError, 'already exists'):
                prepare_temporary_workspace(root, sandbox())
            self.assertEqual(payload.read_text(), 'must survive')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / '.tox').symlink_to('/tmp')
            with self.assertRaisesRegex(ValueError, 'real workspace'):
                prepare_temporary_workspace(root, sandbox())

    def test_required_temp_payload_and_literal_links_are_in_full_oracle_and_storage(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            original, copy = root / 'original', root / 'copy'
            original.mkdir()
            previous_umask = os.umask(0o077)
            try:
                prepare_temporary_workspace(original, sandbox())
                private = root / 'private'; private.mkdir(); (private / '.tox').mkdir()
                prepare_temporary_workspace(private, sandbox())
            finally:
                os.umask(previous_umask)
            self.assertEqual(stat.S_IMODE((original / '.tox').stat().st_mode), 0o755)
            self.assertEqual(stat.S_IMODE((private / '.tox').stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(private.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o700)
            for name in ('tmp', 'var-tmp'):
                self.assertEqual(stat.S_IMODE((original / '.tox/.agentsfs-tmp' / name).stat().st_mode), 0o1777)
            directory = original / '.tox/.agentsfs-tmp/tmp'
            (directory / 'trace_plugin.py').write_text('required bytes\n')
            (directory / 'current').symlink_to('/tmp/trace_plugin.py')
            checkpoint = oracle(original)
            accounting = collect_storage([original])
            shutil.copytree(original, copy, symlinks=True)
            self.assertTrue(compare_oracles(checkpoint, oracle(copy))['passed'])
            self.assertGreater(accounting['apparent_bytes_inode_dedup'], len('required bytes\n'))
            (copy / '.tox/.agentsfs-tmp/tmp/trace_plugin.py').write_text('corruption')
            negative = compare_oracles(checkpoint, oracle(copy))
            self.assertFalse(negative['passed'])
            self.assertIn('.tox/.agentsfs-tmp/tmp/trace_plugin.py', negative['changed'])
            (copy / '.tox/.agentsfs-tmp/tmp/trace_plugin.py').unlink()
            self.assertFalse(compare_oracles(checkpoint, oracle(copy))['passed'])

    def test_guest_temp_route_requires_searchable_workdir_without_widening_private_paths(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); root.chmod(0o700)
            workspace = root / 'workspace'; workspace.mkdir(); workspace.chmod(0o700)
            container = root / 'container'; container.mkdir(); (container / 'var').mkdir()
            spec = sandbox('.agentsfs-tmp'); profile = temporary_profile(spec)
            prepare_temporary_workspace(workspace, spec)
            guest = container / 'testbed'; shutil.copytree(workspace, guest); guest.chmod(0o755)
            for destination, relative in profile['aliases'].items():
                (container / destination.lstrip('/')).symlink_to('/testbed/' + relative)
            info = {'HostConfig': {'Tmpfs': {'/run': 'rw'}}, 'Mounts': []}
            real_lstat = Path.lstat
            def guest_metadata(path):
                value = real_lstat(path)
                return type('Metadata', (), dict(st_mode=value.st_mode, st_uid=0, st_gid=0))()
            with patch('temporary_workspace.Path.lstat', guest_metadata):
                initial = dict(schema_version=1,image_id=spec['temporary_state_profile']['base_image_id'],workdir='/testbed',uid=0,gid=0,mode=0o755)
                spec['workspace_metadata'] = initial
                self.assertTrue(validate_live_aliases(workspace, spec, info, container)['qualified'])
                guest.chmod(0o775)
                final = validate_live_aliases(workspace, spec, info, container)
                self.assertEqual(final['workspace_metadata']['mode'],0o775)
                self.assertEqual(spec['workspace_metadata'],initial)
                guest.chmod(0o755)
                for inaccessible in (guest, guest / '.agentsfs-tmp', container / 'var'):
                    inaccessible.chmod(0o700)
                    with self.subTest(path=inaccessible), self.assertRaisesRegex(ValueError, 'searchable'):
                        validate_live_aliases(workspace, spec, info, container)
                    self.assertEqual(inaccessible.stat().st_mode & 0o7777, 0o700)
                    inaccessible.chmod(0o755)
            self.assertEqual(root.stat().st_mode & 0o7777, 0o700)
            self.assertEqual(workspace.stat().st_mode & 0o7777, 0o700)

    def test_backing_root_mode_owner_symlink_and_removal_fail_closed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); container = root / 'container'; workspace = root / 'workspace'
            container.mkdir(); workspace.mkdir(); (container / 'var').mkdir()
            spec = sandbox('.agentsfs-tmp'); profile = temporary_profile(spec)
            prepare_temporary_workspace(workspace, spec)
            shutil.copytree(workspace, container / 'testbed'); (container / 'testbed').chmod(0o755)
            for destination, relative in profile['aliases'].items():
                (container / destination.lstrip('/')).symlink_to('/testbed/' + relative)
            info = {'HostConfig': {'Tmpfs': {'/run': 'rw'}}, 'Mounts': []}
            directory = workspace / '.agentsfs-tmp/tmp'
            directory.chmod(0o755)
            with self.assertRaisesRegex(ValueError, 'ownership|mode'):
                validate_live_aliases(workspace, spec, info, container)
            directory.rmdir(); directory.symlink_to('/tmp')
            with self.assertRaisesRegex(ValueError, 'symlink'):
                validate_live_aliases(workspace, spec, info, container)
            directory.unlink()
            with self.assertRaises(OSError):
                validate_live_aliases(workspace, spec, info, container)

    def test_after_the_agent_a_removed_or_changed_backing_is_recorded_but_alias_links_stay_strict(self):
        # w1-medium 36: the agent's own git stash -u, then git stash drop, removed
        # /testbed/.agentsfs-tmp/var-tmp; the terminal check raised FileNotFoundError and the row
        # became an infrastructure error with the ledger paused.
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); container = root / 'container'; workspace = root / 'workspace'
            container.mkdir(); workspace.mkdir(); (container / 'var').mkdir()
            spec = sandbox('.agentsfs-tmp'); profile = temporary_profile(spec)
            prepare_temporary_workspace(workspace, spec)
            guest = container / 'testbed'; shutil.copytree(workspace, guest); guest.chmod(0o755)
            for destination, relative in profile['aliases'].items():
                (container / destination.lstrip('/')).symlink_to('/testbed/' + relative)
            info = {'HostConfig': {'Tmpfs': {'/run': 'rw'}}, 'Mounts': []}
            real_lstat = Path.lstat
            def guest_metadata(path):
                value = real_lstat(path)
                return type('Metadata', (), dict(st_mode=value.st_mode, st_uid=0, st_gid=0))()
            with patch('temporary_workspace.Path.lstat', guest_metadata):
                self.assertNotIn('temporary_backing_changed', validate_live_aliases(workspace, spec, info, container))
                self.assertEqual(validate_live_aliases(workspace, spec, info, container,
                                                       record_changes=True)['temporary_backing_changed'], [])
                for view in (workspace, guest):  # one directory, seen from the host and from the guest
                    (view / '.agentsfs-tmp/var-tmp').rmdir()
                with self.assertRaises(FileNotFoundError):
                    validate_live_aliases(workspace, spec, info, container)
                proof = validate_live_aliases(workspace, spec, info, container, record_changes=True)
                self.assertTrue(proof['qualified'])
                self.assertEqual([row['destination'] for row in proof['aliases']], ['/tmp'])
                [change] = proof['temporary_backing_changed']
                self.assertEqual((change['destination'], change['workspace_relative_path'], change['literal_target'],
                                  change['error_type']),
                                 ('/var/tmp', '.agentsfs-tmp/var-tmp', '/testbed/.agentsfs-tmp/var-tmp', 'FileNotFoundError'))
                # A later write recreates it as a plain directory: a mode change, recorded too.
                for view in (workspace, guest):
                    (view / '.agentsfs-tmp/var-tmp').mkdir(); (view / '.agentsfs-tmp/var-tmp').chmod(0o755)
                [change] = validate_live_aliases(workspace, spec, info, container, record_changes=True)['temporary_backing_changed']
                self.assertEqual((change['destination'], change['error_type']), ('/var/tmp', 'ValueError'))
                self.assertIn('mode', change['failure'])
                # The alias links, the tmpfs set and the mounts stay fail-closed after the agent too.
                (container / 'tmp').unlink(); (container / 'tmp').symlink_to('/tmp/foreign')
                with self.assertRaisesRegex(ValueError, 'symlink differs'):
                    validate_live_aliases(workspace, spec, info, container, record_changes=True)
                (container / 'tmp').unlink(); (container / 'tmp').symlink_to('/testbed/.agentsfs-tmp/tmp')
                with self.assertRaisesRegex(ValueError, 'tmpfs'):
                    validate_live_aliases(workspace, spec, {'HostConfig': {'Tmpfs': {}}, 'Mounts': []}, container,
                                          record_changes=True)
                with self.assertRaisesRegex(ValueError, 'overmounted'):
                    validate_live_aliases(workspace, spec, {'HostConfig': {'Tmpfs': {'/run': 'rw'}},
                                                            'Mounts': [{'Destination': '/tmp'}]}, container, record_changes=True)

    def test_config_never_creates_a_checkpoint_pinning_subdirectory_bind(self):
        config = {'binds': ['/owned/control:/agentfs-scope-control:rw']}
        configure_temporary_namespace(config, sandbox())
        self.assertEqual(config['tmpfs'], ['/run'])
        self.assertEqual(config['binds'], ['/owned/control:/agentfs-scope-control:rw'])
        dockerfile = profile_dockerfile(sandbox(), '1000:1000', base_ref='agentsfs-temporary-base:' + 'b' * 32)
        self.assertIn('find /tmp -mindepth 1', dockerfile)
        self.assertIn('stat -c %a:%u:%g', dockerfile)
        self.assertIn('rmdir /tmp && ln -s /testbed/.tox/.agentsfs-tmp/tmp /tmp', dockerfile)
        self.assertIn('USER 1000:1000', dockerfile)
        self.assertNotIn('rm -rf', dockerfile)

    def test_derived_provenance_and_original_scorer_routing_require_exact_match(self):
        spec = sandbox(); profile = temporary_profile(spec)
        image = {'Id': spec['image_id'], 'Config': {'Labels': image_labels(profile)}}
        proof = validate_image_profile(spec, image)
        with tempfile.TemporaryDirectory() as directory:
            receipt=Path(directory)/'derived-image.json'
            receipt.write_text(json.dumps(dict(derived_image_id=spec['image_id'],sandbox=spec,
                base_execution_contract_preserved=True,rootfs_provenance=dict(complete_base_prefix_verified=True))))
            common=dict(image=spec['image_id'],workdir=spec['workdir'],temporary_state_profile=spec['temporary_state_profile'],
                temporary_image_receipt=dict(path=str(receipt),sha256=hashlib.sha256(receipt.read_bytes()).hexdigest()))
            prepared=prepare_spec(ROOT,common,Path(directory)/'unused',setup=False)
            self.assertEqual(prepared['verifier_image'],profile['base_image_id'])
            with self.assertRaisesRegex(ValueError,'official scorer requires'):
                prepare_spec(ROOT,{**common,'verifier_image':spec['image_id']},Path(directory)/'unused',setup=False)
        image['Config']['Labels'][next(iter(image['Config']['Labels']))] = 'forged'
        with self.assertRaisesRegex(ValueError, 'provenance'):
            validate_image_profile(spec, image)

    def test_native_root_is_required_even_if_enclosing_regenerable_path_declared(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            adapter = RegenFS({'required_persistent_paths': ['.tox/.agentsfs-tmp'],
                                'approved_regenerable_paths': ['.tox']}, root / 'native')
            self.assertEqual(adapter.environment()['AGENTFS_PIN_ROOTS'], '.tox/.agentsfs-tmp')
            adapter.points['checkpoint'] = 1
            (adapter.state / 'generations').mkdir(parents=True)
            (adapter.state / 'generations/1.json').write_text(json.dumps({'committed_routes': []}))
            expected = {'entries': {'.tox/.agentsfs-tmp/tmp/required': {'type': 'file'}}}
            result = adapter.recovery_oracle('checkpoint', expected, {'entries': {}})
            self.assertFalse(result['passed'])
            self.assertEqual(result['independent_recovery_correctness']['unexpected_missing'], list(expected['entries']))

    def test_native_actual_generation_pin_is_required_and_add_conflict_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            adapter = RegenFS({'required_persistent_paths': ['.tox/.agentsfs-tmp']}, Path(temp) / 'native')
            (adapter.state / 'generations').mkdir(parents=True)
            (adapter.state / 'controller.json').write_text(json.dumps({'mode': 'dynamic'}))
            adapter.metrics.parent.mkdir(exist_ok=True)
            adapter.metrics.write_text(json.dumps({'checkpoint_events': [{'stats_available': True}]}))
            manifest = adapter.state / 'generations/1.json'
            pin = {'operation': 'pin', 'path': '.tox/.agentsfs-tmp', 'scope': 'subtree'}
            manifest.write_text(json.dumps({'committed_routes': [pin]}))
            proof = adapter.validate_policy_evidence()['required_persistent_state']
            self.assertTrue(proof['qualified'])
            self.assertEqual(proof['generation_proofs'][0]['actual_pin_routes'], [pin])
            for routes in ([], [{**pin, 'scope': 'exact'}], [pin, {'operation': 'add',
                    'path': '.tox/.agentsfs-tmp/tmp/program', 'scope': 'exact'}]):
                with self.subTest(routes=routes):
                    manifest.write_text(json.dumps({'committed_routes': routes}))
                    with self.assertRaisesRegex(RuntimeError, 'subtree PIN|ADD conflict'):
                        adapter.validate_policy_evidence()

    def test_copied_absolute_temp_links_use_alias_namespace_and_reject_foreign_chain(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); spec = sandbox()
            prepare_temporary_workspace(root, spec)
            aliases = temporary_profile(spec)['aliases']
            (root / '.tox/.agentsfs-tmp/tmp/required').write_text('temporary checkpoint payload')
            (root / 'literal').symlink_to('/tmp/required')
            (root / '.tox/.agentsfs-tmp/var-tmp/chain').symlink_to('/testbed/literal')
            before = oracle(root)
            proof = validate_copied_workspace_symlinks(root, '/testbed', namespace_aliases=aliases)
            self.assertTrue(proof['passed'])
            self.assertTrue(compare_oracles(before, oracle(root))['passed'])
            (root / '.tox/.agentsfs-tmp/tmp/required').unlink()
            (root / '.tox/.agentsfs-tmp/tmp/required').symlink_to('/etc/foreign')
            with self.assertRaisesRegex(ValueError, 'outside'):
                validate_copied_workspace_symlinks(root, '/testbed', namespace_aliases=aliases)

    def test_nonempty_run_or_shared_memory_remains_a_hard_teardown_failure(self):
        spec = sandbox()
        inspected = {'Id': 'owned', 'State': {'Pid': 42}, 'HostConfig': {'Tmpfs': {'/run': 'rw'}}}
        original=Path.iterdir
        namespace=helpers(ROOT)
        with tempfile.TemporaryDirectory() as temporary:
            payload = Path(temporary)/'required'; payload.write_text('required state')
            for nonempty in ('/run', '/dev/shm'):
                with self.subTest(path=nonempty):
                    def inventory(path):
                        if str(path) in ('/proc/42/root/run','/proc/42/root/dev/shm'):
                            return iter([payload] if str(path).endswith(nonempty) else [])
                        return original(path)
                    with patch.object(namespace,'validate_live_aliases',return_value=dict(qualified=True,strict_empty_paths=['/run','/dev/shm'])) as aliases, \
                         patch.object(Path,'iterdir',inventory),self.assertRaisesRegex(RuntimeError,'uncheckpointed payload'):
                        live_proof(ROOT,'/fixture',spec,inspected)
                    aliases.assert_called_once_with('/fixture',spec,inspected,Path('/proc/42/root'))


if __name__ == '__main__':
    unittest.main()
