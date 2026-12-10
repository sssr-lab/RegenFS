"""Declared package closure and PATH invariants; no Docker/network installation."""
import copy
from contextlib import contextmanager, ExitStack
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / 'benchmark/harness'))
sys.path.insert(0, str(ROOT / 'benchmark/harness/trace/tests'))
from temporary_seed_fixture import with_empty_tmp
import execution_dependencies as dependencies
import temporary_state


def component(name, path):
    definition = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(definition)
    definition.loader.exec_module(module)
    return module


BASE = 'sha256:' + 'a' * 64
IMAGE = 'sha256:' + 'b' * 64
CID = 'c' * 64


class ExecutionDependencyTests(unittest.TestCase):
    def payload(self, entries):
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode='w') as archive:
            for name, kind in entries:
                member = tarfile.TarInfo(name)
                member.type = kind
                if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                    member.linkname = '/elsewhere'
                if kind == tarfile.REGTYPE:
                    member.size = 5
                archive.addfile(member, io.BytesIO(b'added') if member.isfile() else None)
        return stream.getvalue()

    def payload_reader(self, payload, *, status=0):
        # Debian's reader is the only external boundary doubled here. The real
        # streaming tar parser, lock hashes, planner, seed and admission run.
        readers = []
        def start(argv, **kwargs):
            self.assertEqual(argv[:2], ['dpkg-deb', '--fsys-tarfile'])
            self.assertEqual(argv[2], '-')
            self.assertTrue(Path(kwargs['stdin'].name).is_file())
            self.assertTrue(kwargs['start_new_session'])
            process = SimpleNamespace(stdout=io.BytesIO(payload), killed=False, pid=10000 + len(readers))
            def wait(timeout):
                process.reaped = True
                return status
            process.wait = wait
            readers.append(process)
            return process
        def kill(pid, signal):
            next(process for process in readers if process.pid == pid).killed = True
        @contextmanager
        def reader():
            with patch.object(dependencies.subprocess, 'Popen', side_effect=start), \
                    patch.object(dependencies.os, 'killpg', side_effect=kill):
                yield
        return reader(), readers

    def test_payload_overlap_rejects_equal_descendant_and_nondirectory_ancestors(self):
        with tempfile.TemporaryDirectory() as temporary:
            reference, _ = self.lock(Path(temporary))
            path, lock = dependencies.load(reference, BASE)
            roots = dict(install_roots=dict(schema_version=1, paths=['/usr/share/doc']))
            for name, kind in (('./usr/share/doc', tarfile.DIRTYPE),
                               ('./usr/share/doc/new', tarfile.REGTYPE),
                               ('./usr/share/doc/subdir', tarfile.DIRTYPE),
                               ('./usr/share', tarfile.SYMTYPE),
                               ('./usr', tarfile.LNKTYPE), ('./usr', tarfile.REGTYPE)):
                with self.subTest(name=name, kind=kind):
                    reader, processes = self.payload_reader(self.payload([(name, kind)]))
                    with reader, self.assertRaisesRegex(ValueError, 'payload overlaps install root'):
                        dependencies.reject_install_overlap(path, lock, roots)
                    self.assertTrue(processes[0].stdout.closed)
                    self.assertTrue(processes[0].killed)

    def test_nonoverlap_allows_parent_directories_and_preserves_locked_inventory(self):
        with tempfile.TemporaryDirectory() as temporary:
            reference, row = self.lock(Path(temporary))
            path, lock = dependencies.load(reference, BASE)
            expected = copy.deepcopy(lock)
            payload = self.payload([('./', tarfile.DIRTYPE), ('./usr', tarfile.DIRTYPE),
                ('./usr/local', tarfile.DIRTYPE), ('./usr/bin/gcc', tarfile.REGTYPE),
                ('./usr/share/doc/gcc/readme', tarfile.REGTYPE)])
            reader, processes = self.payload_reader(payload)
            with reader:
                dependencies.reject_install_overlap(path, lock,
                    dict(install_roots=dict(schema_version=1, paths=['/usr/local/bin'])))
            self.assertEqual(lock, expected)
            self.assertEqual(lock['packages'], [row])
            self.assertTrue(processes[0].stdout.closed)
            self.assertFalse(processes[0].killed)

    def test_payload_reader_malformed_archive_path_type_and_failure_fail_closed(self):
        with tempfile.TemporaryDirectory() as temporary:
            reference, _ = self.lock(Path(temporary))
            path, lock = dependencies.load(reference, BASE)
            roots = dict(install_roots=dict(schema_version=1, paths=['/usr/local/bin']))
            for payload in (b'not a tar archive', self.payload([('../escape', tarfile.REGTYPE)]),
                            self.payload([('/absolute', tarfile.REGTYPE)]),
                            self.payload([('./usr/device', tarfile.CHRTYPE)])):
                reader, processes = self.payload_reader(payload)
                with reader, self.assertRaisesRegex(ValueError, 'dependency payload'):
                    dependencies.reject_install_overlap(path, lock, roots)
                self.assertTrue(processes[0].stdout.closed)
                self.assertTrue(processes[0].killed)
            reader, _ = self.payload_reader(self.payload([('./usr', tarfile.DIRTYPE)]), status=2)
            with reader, self.assertRaisesRegex(ValueError, 'dependency payload reader'):
                dependencies.reject_install_overlap(path, lock, roots)
            with patch.object(dependencies.subprocess, 'Popen', side_effect=FileNotFoundError), \
                    self.assertRaisesRegex(ValueError, 'dependency payload reader'):
                dependencies.reject_install_overlap(path, lock, roots)

    def test_default_dependency_path_does_not_require_an_archive_reader(self):
        with patch.object(dependencies.subprocess, 'Popen') as reader:
            dependencies.reject_install_overlap(None, None, None)
            dependencies.reject_install_overlap(None, None, dict(id='workspace-home-alias-v1'))
            reader.assert_not_called()

    def test_payload_scan_rechecks_actual_archive_bytes_before_starting_reader(self):
        with tempfile.TemporaryDirectory() as temporary:
            reference, row = self.lock(Path(temporary))
            path, lock = dependencies.load(reference, BASE)
            (path.parent / 'debs' / row['filename']).write_bytes(b'changed after lock validation')
            with patch.object(dependencies.subprocess, 'Popen') as reader, \
                    self.assertRaisesRegex(ValueError, 'package changed before payload check'):
                dependencies.reject_install_overlap(path, lock,
                    dict(install_roots=dict(schema_version=1, paths=['/usr/local/bin'])))
            reader.assert_not_called()

    def test_payload_reader_timeout_kills_closes_and_reaps_without_installation(self):
        with tempfile.TemporaryDirectory() as temporary:
            reference, _ = self.lock(Path(temporary))
            path, lock = dependencies.load(reference, BASE)
            reader, processes = self.payload_reader(self.payload([('./usr', tarfile.DIRTYPE)]))
            timers = []
            def timer(seconds, callback):
                self.assertEqual(seconds, 60)
                value = SimpleNamespace(start=callback, cancel=lambda: timers.append('cancelled'),
                    join=lambda timeout: None)
                return value
            with reader, patch.object(dependencies.threading, 'Timer', side_effect=timer), \
                    self.assertRaisesRegex(ValueError, 'reader failed or timed out'):
                dependencies.reject_install_overlap(path, lock,
                    dict(install_roots=dict(schema_version=1, paths=['/usr/local/bin'])))
            self.assertTrue(processes[0].killed)
            self.assertTrue(processes[0].stdout.closed)
            self.assertTrue(processes[0].reaped)
            self.assertEqual(timers, ['cancelled'])

    def alias_seed(self, spec, directory, root='/usr/share/doc'):
        from auditing.shared import _module
        profile = _module('temporary_workspace')
        spec['task_state_profile'] = dict(id='workspace-home-alias-v1', backing_root='.agentsfs-state',
            install_roots=dict(schema_version=1, paths=[root]))
        spec['execution_contract'] = dict(identity='public-suite:public-task',
            image=dict(id=BASE), contract_sha256='f' * 64, source=dict(instruction_sha256='e' * 64))
        declared = temporary_state.sandbox(spec)
        state = profile.plan_task_state(declared, dict(User='', Env=['HOME=/app']),
            'root:x:0:0::/root:/bin/sh\n', '')
        archives = {row['path']: self.payload([(Path(row['path']).name, tarfile.DIRTYPE)])
                    for row in state['roots']}
        state = profile.seal_task_seed(state, with_empty_tmp(state, archives), directory / 'task-state.tar')
        return profile, declared, state

    def test_combined_preinstall_seed_payload_loss_is_refused_before_build_or_receipt(self):
        builder = component('pi_overlap_temp_builder', ROOT / 'benchmark/harness/live/prepare_temporary_image.py')
        with tempfile.TemporaryDirectory() as temporary, patch('task_preparation.execution_policy', return_value={}):
            directory = Path(temporary)
            reference, _ = self.lock(directory)
            spec = dict(image=BASE, workdir='/app', execution_dependencies=reference,
                temporary_state_profile=dict(id='workspace-temp-alias-v1', backing_root='.agentsfs-tmp', base_image_id=BASE))
            profile, declared, state = self.alias_seed(spec, directory)
            dockerfile = profile.profile_dockerfile(dict(declared, task_state=state), '',
                base_ref='agentsfs-temporary-base:' + 'd' * 32)
            dockerfile = dockerfile.replace('\nUSER 0\n', '\nUSER 0\n' + dependencies.install_dockerfile(reference), 1)
            self.assertLess(dockerfile.index('apt-get'), dockerfile.index('rm -rf -- /usr/share/doc'))
            self.assertEqual([entry['path'] for entry in state['seed']['inventory']],
                             ['.agentsfs-state/install-0', *state['temporary_aliases'].values()])
            payload = self.payload([('./usr', tarfile.DIRTYPE), ('./usr/share', tarfile.DIRTYPE),
                ('./usr/share/doc/gcc/added', tarfile.REGTYPE)])
            reader, _ = self.payload_reader(payload)
            output = directory / 'prepared'
            with reader, patch.object(builder, 'dependency_module', return_value=dependencies), \
                    patch.object(builder.subprocess, 'check_output') as docker_read, \
                    patch.object(builder.subprocess, 'run') as docker_write, \
                    self.assertRaisesRegex(ValueError, 'payload overlaps install root'):
                builder.prepare_image(dict(spec, sandbox=declared), output)
            docker_read.assert_not_called()
            docker_write.assert_not_called()
            self.assertFalse((output / 'profile.json').exists())
            self.assertFalse((output / 'Dockerfile').exists())

    def test_combined_receipt_admission_rejects_overlap_and_accepts_nonoverlap(self):
        with tempfile.TemporaryDirectory() as temporary, patch('task_preparation.execution_policy', return_value={}):
            directory = Path(temporary)
            spec, receipt, path = self.spec(directory)
            _, _, state = self.alias_seed(spec, directory, root='/usr/local')
            spec['task_state'] = state
            receipt.update(sandbox=temporary_state.sandbox(spec), task_state=state,
                           scoring_image_id=BASE)
            control = directory / 'control-python/python'
            control.parent.mkdir(mode=0o755)
            control.parent.chmod(0o755)
            content = b'public control interpreter fixture'
            control.write_bytes(content)
            control.chmod(0o555)
            declaration = dict(schema_version=1, source_image_id=BASE,
                source_executable='/usr/bin/python3', sha256=dependencies.digest(control),
                flags=['-S', '-B'])
            receipt['control_python'] = dict(declaration=declaration, artifact=dict(
                path='control-python/python', sha256=declaration['sha256'],
                bytes=len(content), mode=0o555))
            path.write_text(json.dumps(receipt))
            spec['temporary_image_receipt']['sha256'] = dependencies.digest(path)
            for name, rejected in (('./usr/local/gcc/added', True), ('./usr/bin/gcc', False)):
                reader, _ = self.payload_reader(self.payload([('./usr', tarfile.DIRTYPE), (name, tarfile.REGTYPE)]))
                with self.subTest(name=name), reader:
                    if rejected:
                        with self.assertRaisesRegex(ValueError, 'payload overlaps install root'):
                            temporary_state.prepare_spec(ROOT, spec, directory / 'unused')
                    else:
                        prepared = temporary_state.prepare_spec(ROOT, spec, directory / 'unused')
                        self.assertEqual(prepared['execution_dependencies'], spec['execution_dependencies'])
                        profile = temporary_state.helpers(ROOT).temporary_profile(temporary_state.sandbox(prepared))
                        self.assertIn('.agentsfs-state/install-0', profile['required_recoverable_paths'])
                        self.assertEqual(prepared['verifier_image'], BASE)
            self.assertFalse((directory / 'unused').exists())

    def lock(self, directory):
        (directory / 'debs').mkdir()
        package = directory / 'debs/gcc_1_amd64.deb'
        package.write_bytes(b'exact downloaded Debian package fixture')
        row = dict(filename=package.name, package='gcc', version='1', architecture='amd64',
                   bytes=package.stat().st_size, sha256=dependencies.digest(package))
        path = directory / 'dependencies.json'
        path.write_text(json.dumps(dict(schema_version=1, base_image_id=BASE,
                                       requested_packages=['gcc'], packages=[row])))
        return dict(manifest=str(path), sha256=dependencies.digest(path)), row

    def spec(self, directory):
        reference, package = self.lock(directory)
        inventory = directory / 'execution-installed.tsv'
        inventory.write_text('gcc\t1\tamd64\tii \n')
        spec = dict(image=IMAGE, workdir='/app', workspace_bin='.local/bin',
                    execution_dependencies=reference, temporary_state_profile=dict(
                        id='workspace-temp-alias-v1', backing_root='.agentsfs-tmp', base_image_id=BASE))
        receipt = dict(derived_image_id=IMAGE, sandbox=temporary_state.sandbox(spec),
            base_execution_contract_preserved=True, rootfs_provenance=dict(complete_base_prefix_verified=True),
            execution_dependencies=dict(input=reference, downloaded_packages=[package],
                exact_downloaded_versions_verified=True,
                installed_inventory=dict(path=inventory.name, sha256=dependencies.digest(inventory))),
            workspace_bin=dict(relative='.local/bin', original_path='/usr/bin:/bin',
                path='/usr/bin:/bin:/app/.local/bin', executable_seeded=False))
        profile = directory / 'profile.json'
        profile.write_text(json.dumps(receipt))
        spec['temporary_image_receipt'] = dict(path=str(profile), sha256=dependencies.digest(profile))
        return spec, receipt, profile

    def test_downloaded_bytes_or_original_base_mismatch_fail_closed(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            reference, row = self.lock(directory)
            dependencies.load(reference, BASE)
            with self.assertRaisesRegex(ValueError, 'original image'):
                dependencies.load(reference, IMAGE)
            (directory / 'debs' / row['filename']).write_bytes(b'changed archive')
            with self.assertRaisesRegex(ValueError, 'package bytes'):
                dependencies.load(reference, BASE)

    def test_lock_hash_symlink_and_path_traversal_are_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            reference, _ = self.lock(directory)
            path = Path(reference['manifest'])
            with self.assertRaisesRegex(ValueError, 'lock differs'):
                dependencies.load(dict(reference, sha256='0' * 64), BASE)
            value = json.loads(path.read_text()); value['packages'][0]['filename'] = '../outside.deb'
            path.write_text(json.dumps(value))
            with self.assertRaisesRegex(ValueError, 'package bytes'):
                dependencies.load(dict(reference, sha256=dependencies.digest(path)), BASE)
            path.unlink(); path.symlink_to(directory / 'missing')
            with self.assertRaisesRegex(ValueError, 'lock differs'):
                dependencies.load(reference, BASE)

    @contextmanager
    def python3_docker(self, output, *, probe=(0, 'present\n'), cleanup=True, lock='python3-dependencies'):
        """Only Docker is doubled; probes, cleanup and dependency locks are real."""
        containers, commands = {}, []
        def create(argv, **kwargs):
            self.assertEqual(argv[1], 'create')
            name = argv[argv.index('--name') + 1]
            self.assertEqual(argv[argv.index('--label') + 1], dependencies.OWNER_LABEL + '=' + name)
            self.assertIn(BASE, argv)
            if not name.startswith('pi-dependency-prepare-'):
                self.assertEqual(argv[argv.index('--network') + 1], 'none')
                self.assertIn('--read-only', argv)
            containers[CID] = name
            commands.append(argv)
            return CID
        def run(argv, **kwargs):
            commands.append(argv)
            if argv[1:3] == ['start', '--attach']:
                name = containers[argv[3]]
                if name.startswith('pi-dependency-prepare-'):
                    directory = output / lock
                    (directory / 'debs/python3_1_amd64.deb').write_bytes(b'locked Python package')
                    (directory / 'debs/libpython3_2_amd64.deb').write_bytes(b'locked dependency')
                    (directory / 'package-metadata.tsv').write_text('libpython3_2_amd64.deb\tlibpython3\t2\tamd64\npython3_1_amd64.deb\tpython3\t1\tamd64\n')
                    (directory / 'base-packages.tsv').write_text('original-base\t1\tamd64\n')
                    return SimpleNamespace(returncode=0, stdout='', stderr='')
                return SimpleNamespace(returncode=probe[0], stdout=probe[1], stderr='probe diagnostic')
            if argv[1:3] == ['container', 'inspect']:
                if not cleanup:
                    return SimpleNamespace(returncode=2, stdout='', stderr='daemon unavailable')
                name = next((name for cid, name in containers.items() if argv[3] in (cid, name)), None)
                if name is not None:
                    return SimpleNamespace(returncode=0, stdout=json.dumps([dict(Id=CID, Name='/'+name,
                        Config=dict(Labels={dependencies.OWNER_LABEL:name}))]), stderr='')
                return SimpleNamespace(returncode=1, stdout='', stderr='error: no such object')
            if argv[1:3] == ['rm', '--force']:
                del containers[argv[3]]
                return SimpleNamespace(returncode=0, stdout='', stderr='')
            self.fail('unexpected Docker operation: ' + repr(argv))
        with patch.object(dependencies.subprocess, 'check_output', side_effect=create), \
                patch.object(dependencies.subprocess, 'run', side_effect=run):
            yield commands

    def test_python3_present_requires_no_package_resolution_even_offline(self):
        self.assertTrue(callable(getattr(dependencies, 'prepare_python3', None)), 'setup Python probe absent')
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            with self.python3_docker(output) as commands:
                self.assertIsNone(dependencies.prepare_python3(BASE, output, offline=True))
            self.assertFalse((output / 'python3-dependencies').exists())
            self.assertEqual(json.loads((output / 'python3-probe.json').read_text())['python3_present'], True)
            self.assertTrue(json.loads((output / 'python3-probe-cleanup.json').read_text())['absent'])
            self.assertEqual(sum(argv[1] == 'create' for argv in commands), 1)

    def test_missing_python3_setup_downloads_hash_bound_closure_for_original_image(self):
        self.assertTrue(callable(getattr(dependencies, 'prepare_python3', None)), 'setup Python probe absent')
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            with self.python3_docker(output, probe=(127, 'absent\n')):
                reference = dependencies.prepare_python3(BASE, output)
            _, lock = dependencies.load(reference, BASE)
            self.assertEqual(lock['requested_packages'], ['python3'])
            self.assertEqual([row['package'] for row in lock['packages']], ['libpython3', 'python3'])
            self.assertEqual(lock['base_image_id'], BASE)
            self.assertTrue(lock['resolver_cleanup']['absent'])
            self.assertFalse(json.loads((output / 'python3-probe.json').read_text())['python3_present'])
            (output / 'python3-dependencies/debs/python3_1_amd64.deb').write_bytes(b'tampered')
            with self.assertRaisesRegex(ValueError, 'package bytes'):
                dependencies.load(reference, BASE)

    def test_image_without_python3_or_apt_get_takes_the_layer_python_without_resolution(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            with self.python3_docker(output, probe=(127, 'unmanaged\n')) as commands:
                self.assertEqual(dependencies.prepare_python3(BASE, output, offline=True), 'image-layer')
            self.assertIn('command -v apt-get', next(argv for argv in commands if argv[1] == 'create')[-1])
            self.assertFalse((output / 'python3-dependencies').exists())
            probe = json.loads((output / 'python3-probe.json').read_text())
            self.assertEqual((probe['python3_present'], probe['apt_get_present']), (False, False))

    def test_python3_offline_protocol_and_uncertain_cleanup_never_resolve_packages(self):
        self.assertTrue(callable(getattr(dependencies, 'prepare_python3', None)), 'setup Python probe absent')
        cases = [((127, 'absent\n'), True, True), ((125, ''), False, True),
                 ((126, ''), False, True), ((127, 'loader error\n'), False, True),
                 ((0, 'absent\n'), False, True), ((0, 'present\n'), False, False)]
        for probe, offline, cleanup in cases:
            with self.subTest(probe=probe, offline=offline, cleanup=cleanup), tempfile.TemporaryDirectory() as temporary:
                output = Path(temporary)
                with self.python3_docker(output, probe=probe, cleanup=cleanup), \
                        self.assertRaises((ValueError, RuntimeError)):
                    dependencies.prepare_python3(BASE, output, offline=offline)
                self.assertFalse((output / 'python3-dependencies').exists())
                self.assertTrue((output / 'python3-probe-cleanup.json').is_file())

    def test_declared_packages_join_python3_in_one_closure_or_form_it_alone(self):
        for probe, requested in (((127, 'absent\n'), ['python3', 'gcc', 'make']), ((0, 'present\n'), ['gcc', 'make'])):
            with self.subTest(probe=probe), tempfile.TemporaryDirectory() as temporary:
                output = Path(temporary)
                with self.python3_docker(output, probe=probe, lock='execution-dependencies') as commands:
                    reference = dependencies.prepare_python3(BASE, output, packages=('gcc', 'make'))
                _, lock = dependencies.load(reference, BASE)
                self.assertEqual(lock['requested_packages'], requested)
                self.assertEqual(Path(reference['manifest']).parent, output / 'execution-dependencies')
                self.assertFalse((output / 'python3-dependencies').exists())
                resolver = next(argv for argv in commands if argv[1] == 'create' and
                                argv[argv.index('--name') + 1].startswith('pi-dependency-prepare-'))
                self.assertIn('install ' + ' '.join(requested) + '\n', resolver[-1])

    def test_declared_packages_never_resolve_offline_or_without_apt_get(self):
        for probe, offline, message in (((127, 'unmanaged\n'), False, 'apt-get'), ((127, 'absent\n'), True, 'online'),
                                        ((0, 'present\n'), True, 'online')):
            with self.subTest(probe=probe, offline=offline), tempfile.TemporaryDirectory() as temporary:
                output = Path(temporary)
                with self.python3_docker(output, probe=probe) as commands, self.assertRaisesRegex(ValueError, message):
                    dependencies.prepare_python3(BASE, output, offline=offline, packages=('gcc',))
                self.assertEqual(sum(argv[1] == 'create' for argv in commands), 1)
                self.assertFalse((output / 'execution-dependencies').exists())

    def test_declared_packages_come_only_from_the_exact_registered_declaration(self):
        identity = 'terminal-bench:fixture-task'
        valid = dict(schema_version=1, identity=identity, packages=['gcc', 'g++', 'libc6-dev'], decision='plan entry')
        with tempfile.TemporaryDirectory() as temporary:
            hooks = Path(temporary); (hooks / 'terminal-bench').mkdir()
            path = hooks / 'terminal-bench/fixture-task.execution-packages.json'
            self.assertEqual(dependencies.declared_packages(identity, hooks), ())
            path.write_text(json.dumps(valid))
            self.assertEqual(dependencies.declared_packages(identity, hooks), ('gcc', 'g++', 'libc6-dev'))
            for change in (dict(identity='terminal-bench:other'), dict(schema_version=2), dict(packages=[]),
                           dict(packages=['gcc', 'gcc']), dict(packages=['gcc;id']), dict(packages=['gcc=1']),
                           dict(packages=['python3']), dict(extra=True)):
                with self.subTest(change=change):
                    path.write_text(json.dumps(dict(valid, **change)))
                    with self.assertRaisesRegex(ValueError, 'declaration'):
                        dependencies.declared_packages(identity, hooks)
            path.unlink(); path.symlink_to(hooks / 'elsewhere.json')
            with self.assertRaisesRegex(ValueError, 'regular file'):
                dependencies.declared_packages(identity, hooks)
            with self.assertRaisesRegex(ValueError, 'identity'):
                dependencies.declared_packages('terminal-bench:../x', hooks)

    def test_registered_package_declarations_load_for_their_tasks_only(self):
        hooks = ROOT / 'benchmark/harness/vm-scripts/task-hooks.d'
        found = {}
        for path in sorted(hooks.glob('*/*' + dependencies.PACKAGE_DECLARATION_SUFFIX)):
            identity = path.parent.name + ':' + path.name[:-len(dependencies.PACKAGE_DECLARATION_SUFFIX)]
            found[identity] = dependencies.declared_packages(identity, hooks)
        self.assertEqual(found, {'terminal-bench:pytorch-model-cli': ('gcc', 'g++', 'libc6-dev'),
                                 'terminal-bench:sqlite-with-gcov': ('gcc', 'libc6-dev', 'make')})
        self.assertEqual(dependencies.declared_packages('terminal-bench:build-cython-ext', hooks), ())

    def test_non_swe_setup_binds_python_lock_before_derivation_without_changing_original_contract(self):
        import task_preparation as preparation
        cases = [(True, False, False, ()), (True, False, True, ()), (False, False, True, ()), (True, True, False, ()),
                 (True, False, False, ('gcc',)), (True, True, False, ('gcc',)), (True, True, False, ('make',))]
        for setup, explicit, found, declared in cases:
            with self.subTest(setup=setup, explicit=explicit, found=found, declared=declared), \
                    tempfile.TemporaryDirectory() as temporary, ExitStack() as stack:
                directory = Path(temporary).resolve(); artifact = directory / 'image'; artifact.mkdir()
                reference, _ = self.lock(directory)
                output = directory / 'prepared'
                identity = 'terminal-bench:public-fixture'
                contract = dict(image=dict(id=BASE, config=dict(User='1001:1002', Env=['PATH=/usr/bin:/bin'])),
                    phases=dict(scorer=dict(effective=dict(network=dict(mode='public')))))
                def materialize(name, destination, **kwargs):
                    public = destination / 'public'; public.mkdir(parents=True)
                    (public / 'instruction.md').write_text('Original public instruction')
                    manifest = destination / 'task.json'; manifest.write_text('{}')
                    return dict(environment_dir=str(destination / 'environment'), task_manifest_path=str(manifest),
                        public_dir=str(public), source_artifact_sha256='a'*64, source_version='public', declared_workdir='/app')
                stack.enter_context(patch.dict(sys.modules, materialize=SimpleNamespace(materialize=materialize,
                    hash_file=lambda path: dependencies.digest(path)), scoring_contract=SimpleNamespace(
                    require_supported_scoring=lambda *a, **k:None, validate_public_execution_source=lambda data:{},
                    load_runner_contract=lambda suite:{}, resolve_execution_contract=lambda *a, **k:copy.deepcopy(contract))))
                def stage(args):
                    args.baseline_root.mkdir(); return dict(image_id=BASE, workdir='/app', workspace_metadata={})
                builder = SimpleNamespace(context_hash=lambda path:'context')
                stager = SimpleNamespace(read_metadata=lambda path:dict(identity=identity, source_artifact_sha256='a'*64,
                    context_hash='context', archive_sha256='b'*64), stage=stage)
                stack.enter_context(patch.object(preparation, 'component', side_effect=lambda name,path: stager if 'stager' in name else builder))
                for name, value in [('inspect_task_image', {}), ('execution_policy', dict(declared_resources={}, resources={})),
                        ('resource_gate', {}), ('execution_capability_rows', []), ('public_contract', None), ('bind_original_grader_runtime', None)]:
                    stack.enter_context(patch.object(preparation, name, return_value=value))
                stack.enter_context(patch.object(preparation, 'capture_runtime_reference', side_effect=lambda policy,image,path:path.write_text('{}')))
                def python(image, destination, **kwargs):
                    self.assertTrue(setup and not explicit, 'runtime or explicit dependency must not trigger Python setup')
                    self.assertEqual((image, destination, kwargs.get('packages')), (BASE, output, declared))
                    return None if found else reference
                def registered(name, hooks):
                    self.assertEqual((name, hooks), (identity, ROOT / 'benchmark/harness/vm-scripts/task-hooks.d'))
                    return declared
                stack.enter_context(patch.object(dependencies, 'declared_packages', side_effect=registered))
                stack.enter_context(patch.object(dependencies, 'prepare_python3', side_effect=python, create=True))
                def managed(root, spec, destination, **kwargs):
                    expected = reference if explicit or setup and not found else None
                    self.assertEqual(spec.get('execution_dependencies'), expected)
                    self.assertEqual(spec['execution_contract'], contract)
                    return dict(spec, image=IMAGE, temporary_image_receipt={'path':'setup-only'})
                stack.enter_context(patch('temporary_state.prepare_spec', side_effect=managed))
                template = dict(environment={'PATH':'/usr/bin:/bin'})
                if explicit: template['execution_dependencies'] = reference
                original_template = copy.deepcopy(template)
                if explicit and set(declared) - {'gcc'}:
                    with self.assertRaisesRegex(ValueError, 'registered packages'):
                        preparation.prepare_task(ROOT, suite='terminal-bench', task='public-fixture', template=template,
                            output=output, image_artifact=artifact, setup=setup)
                    continue
                result = preparation.prepare_task(ROOT, suite='terminal-bench', task='public-fixture', template=template,
                    output=output, image_artifact=artifact, setup=setup)
                self.assertEqual(result['verifier_image'], BASE)
                self.assertEqual(result['execution_contract'], contract)
                self.assertEqual(result['environment'], {'PATH':'/usr/bin:/bin'})
                self.assertEqual(template, original_template)
                self.assertEqual(json.loads((output / 'spec.json').read_text()), result)
                self.assertEqual(json.loads((output / 'preparation-receipt.json').read_text())['image_id'], BASE)

    def test_resolution_requires_explicit_network_and_safe_unique_packages(self):
        with tempfile.TemporaryDirectory() as temporary, patch.object(dependencies.subprocess, 'run') as command:
            output = Path(temporary) / 'new'
            with self.assertRaisesRegex(ValueError, 'allow-network'):
                dependencies.prepare(BASE, ['gcc'], output)
            for packages in (['gcc', 'gcc'], ['gcc;id'], ['--allow-unauthenticated']):
                with self.assertRaisesRegex(ValueError, 'package names'):
                    dependencies.prepare(BASE, packages, output, allow_network=True)
            self.assertFalse(output.exists()); command.assert_not_called()

    def test_setup_resolver_locks_full_download_closure_and_requires_absence(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / 'download'
            calls, timeouts = [], {}
            def run(argv, **kwargs):
                calls.append(argv)
                if argv[1] == 'start':
                    timeouts['start'] = kwargs.get('timeout')
                    (output / 'debs/gcc_1_amd64.deb').write_bytes(b'downloaded gcc')
                    (output / 'debs/libgcc_2_amd64.deb').write_bytes(b'downloaded transitive dependency')
                    (output / 'package-metadata.tsv').write_text('gcc_1_amd64.deb\tgcc\t1\tamd64\nlibgcc_2_amd64.deb\tlibgcc\t2\tamd64\n')
                    (output / 'base-packages.tsv').write_text('base\t1\tamd64\n')
                return SimpleNamespace(returncode=1 if argv[1:3] == ['container', 'inspect'] else 0,
                                       stderr='Error: No such container: ' + CID)
            with patch.object(dependencies.subprocess, 'check_output', return_value=CID) as create, \
                 patch.object(dependencies.subprocess, 'run', side_effect=run), \
                 patch.dict(dependencies.os.environ, {'AGENTSFS_BUILD_HTTP_PROXY': 'http://172.17.0.1:3142'}):
                reference = dependencies.prepare(BASE, ['gcc'], output, allow_network=True)
            # The download container gets the guest's apt cache and the preparation bound, as image builds do.
            self.assertIn('http_proxy=http://172.17.0.1:3142', create.call_args.args[0])
            self.assertEqual(timeouts['start'], dependencies.PREPARATION_TIMEOUT)
            _, lock = dependencies.load(reference, BASE)
            self.assertEqual([row['package'] for row in lock['packages']], ['gcc', 'libgcc'])
            self.assertEqual(lock['base_image_id'], BASE)
            self.assertTrue(lock['resolver_cleanup']['absent'])
            argv = create.call_args.args[0]
            self.assertEqual(argv[argv.index('--cpus') + 1], '1')
            self.assertEqual(argv[argv.index('--memory') + 1], '2g')
            self.assertIn('--download-only', argv[-1])
            self.assertNotIn('sqlite', argv[-1])
            # Parse the actual resolver shell without executing any package command.
            subprocess.run(['/bin/sh', '-n', '-c', argv[-1]], check=True)

    def test_parallel_resolvers_run_one_at_a_time(self):
        # Task preparation resolves in parallel threads. Two resolvers through the
        # guest's apt cache at once left noble's apt waiting until the 1800 s bound
        #  a second resolver must not start
        # while the first one's container is running.
        with tempfile.TemporaryDirectory() as temporary:
            outputs, active, peak, guard, overlap = {}, [0], [0], threading.Lock(), threading.Event()
            def create(argv, **kwargs):
                source = Path(argv[argv.index('--mount') + 1].split(',')[1].removeprefix('src='))
                with guard:
                    container = '%064x' % (len(outputs) + 1)
                    outputs[container] = source
                return container
            def run(argv, **kwargs):
                if argv[1] == 'start':
                    with guard:
                        active[0] += 1
                        peak[0] = max(peak[0], active[0])
                        second = active[0] > 1
                    if second:
                        overlap.set()
                    else:
                        overlap.wait(1)  # long enough for an unserialized second resolver to start
                    output = outputs[argv[-1]]
                    (output / 'debs/gcc_1_amd64.deb').write_bytes(b'downloaded gcc')
                    (output / 'package-metadata.tsv').write_text('gcc_1_amd64.deb\tgcc\t1\tamd64\n')
                    (output / 'base-packages.tsv').write_text('base\t1\tamd64\n')
                    with guard:
                        active[0] -= 1
                return SimpleNamespace(returncode=1 if argv[1:3] == ['container', 'inspect'] else 0,
                                       stderr='Error: No such container: ' + CID)
            references, errors = [], []
            def resolve(index):
                try:
                    references.append(dependencies.prepare(BASE, ['gcc'], Path(temporary) / str(index), allow_network=True))
                except BaseException as error:
                    errors.append(error)
            with patch.object(dependencies.subprocess, 'check_output', side_effect=create), \
                 patch.object(dependencies.subprocess, 'run', side_effect=run):
                threads = [threading.Thread(target=resolve, args=(index,)) for index in range(2)]
                for thread in threads:
                    thread.start()
                for thread in threads:
                    thread.join()
            self.assertEqual(errors, [])
            self.assertEqual(len(references), 2)
            self.assertEqual(peak[0], 1)

    def test_warm_profile_binds_dependencies_and_appends_path_without_seeding_answer(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            spec, _, _ = self.spec(directory)
            prepared = temporary_state.prepare_spec(ROOT, spec, directory / 'unused')
            self.assertEqual(prepared['image'], IMAGE)
            self.assertEqual(prepared['verifier_image'], BASE)
            self.assertEqual(prepared['environment'], {'PATH': '/usr/bin:/bin:/app/.local/bin'})
            self.assertEqual(temporary_state.scorer_environment(prepared), prepared['environment'])
            self.assertFalse((directory / '.local/bin/sqlite3').exists())
            self.assertNotIn('environment', spec)
            wrong = copy.deepcopy(spec); wrong['environment'] = dict(PATH='/app/.local/bin:/usr/bin:/bin')
            with self.assertRaisesRegex(ValueError, 'PATH differs'):
                temporary_state.prepare_spec(ROOT, wrong, directory / 'unused')
            prepared['environment']['SECRET_TOKEN'] = 'host-only-not-forwarded'
            self.assertEqual(temporary_state.scorer_environment(prepared), {'PATH': '/usr/bin:/bin:/app/.local/bin'})

    def test_undeclared_dependency_receipt_and_missing_scorer_receipt_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            spec, receipt, profile = self.spec(directory)
            absent = copy.deepcopy(spec); absent.pop('execution_dependencies')
            with self.assertRaisesRegex(ValueError, 'undeclared execution'):
                temporary_state.prepare_spec(ROOT, absent, directory / 'unused')
            with self.assertRaisesRegex(ValueError, 'temporary image receipt'):
                temporary_state.scorer_environment(dict(spec, temporary_image_receipt={}))

    def test_offline_install_dockerfile_uses_local_locked_debs_only(self):
        text = dependencies.install_dockerfile(dict(sha256='d' * 64))
        self.assertIn('--no-download', text)
        self.assertIn('-o Dir::Cache::archives=/opt/agentsfs-execution-debs/ install /opt/agentsfs-execution-debs/*.deb', text)
        self.assertNotIn('apt-get update', text)
        self.assertNotIn('sqlite', text)
        self.assertIn('execution-installed.tsv', text)

    def test_actual_image_version_inspection_mismatch_rejects_after_owned_cleanup(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            reference, _ = self.lock(directory)
            _, lock = dependencies.load(reference, BASE)
            for version in ('1', '2'):
                with self.subTest(version=version):
                    outputs = [CID, reference['sha256'] + '\ngcc\t' + version + '\tamd64\tii \n']
                    with patch.object(dependencies.subprocess, 'check_output', side_effect=outputs), \
                         patch.object(dependencies.subprocess, 'run', return_value=SimpleNamespace(returncode=1, stderr='Error: No such container: ' + CID)) as command:
                        if version == '1':
                            result = dependencies.installed_receipt(IMAGE, reference, lock, directory)
                            self.assertTrue(result['exact_downloaded_versions_verified'])
                        else:
                            with self.assertRaisesRegex(ValueError, 'installed dependency version'):
                                dependencies.installed_receipt(IMAGE, reference, lock, directory)
                        self.assertEqual(command.call_args_list[0].args[0][1:3], ['container', 'inspect'])

    def test_real_temp_builder_seals_exact_debs_offline_and_preserves_original_scorer(self):
        self.build_locked_fixture(install_alias=False)

    def test_real_temp_builder_accepts_nonoverlapping_locked_payload_and_install_seed(self):
        self.build_locked_fixture(install_alias=True)

    def build_locked_fixture(self, *, install_alias):
        builder = component('pi_dependency_temp_builder', ROOT / 'benchmark/harness/live/prepare_temporary_image.py')
        from auditing.shared import _module
        profile = _module('temporary_workspace')
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            reference, package = self.lock(directory)
            spec = dict(workdir='/app', workspace_bin='.local/bin', execution_dependencies=reference,
                sandbox=dict(workdir='/app', image_id=BASE, temporary_state_profile=dict(
                    id='workspace-temp-alias-v1', backing_root='.agentsfs-tmp', base_image_id=BASE)))
            state = None
            if install_alias:
                spec.update(image=BASE, temporary_state_profile=spec['sandbox']['temporary_state_profile'])
                with patch('task_preparation.execution_policy', return_value={}):
                    _, declared, state = self.alias_seed(spec, directory, '/usr/local/bin')
                spec['sandbox'] = dict(declared, task_state=state)
            base = dict(Id=BASE, Config=dict(User='', Env=['PATH=/usr/bin:/bin'], WorkingDir='/app'),
                        RootFS=dict(Type='layers', Layers=['sha256:' + '1' * 64]))
            derived = copy.deepcopy(base); derived['Id'] = IMAGE
            derived['Config']['Labels'] = profile.image_labels(profile.temporary_profile(spec['sandbox']))
            derived['RootFS']['Layers'].append('sha256:' + '2' * 64)
            builds = []
            def check_output(argv, **kwargs):
                if argv[1:3] == ['image', 'ls']: return ''
                return json.dumps([derived if argv[-1] == IMAGE else base])
            def run(argv, **kwargs):
                if argv[1] == 'build':
                    builds.append(argv)
                    self.assertEqual(argv[argv.index('--network') + 1], 'none')
                    with tarfile.open(fileobj=io.BytesIO(kwargs['input'])) as archive:
                        self.assertEqual(archive.extractfile('execution-debs/' + package['filename']).read(),
                                         (directory / 'debs' / package['filename']).read_bytes())
                        dockerfile = archive.extractfile('Dockerfile').read().decode()
                    self.assertIn('--no-download', dockerfile)
                    self.assertNotIn('apt-get update', dockerfile)
                    self.assertNotIn('sqlite3', dockerfile)
                    Path(argv[argv.index('--iidfile') + 1]).write_text(IMAGE)
                return SimpleNamespace(returncode=0)
            with patch.object(builder, 'dependency_module', return_value=dependencies), \
                 self.payload_reader(self.payload([('./usr', tarfile.DIRTYPE),
                     ('./usr/bin/gcc', tarfile.REGTYPE)]))[0], \
                 patch.object(builder, 'collect_task_seed', return_value=state), \
                 patch.object(builder.subprocess, 'check_output', side_effect=check_output), \
                 patch.object(builder.subprocess, 'run', side_effect=run), \
                 patch.object(dependencies, 'installed_receipt', return_value=dict(exact_downloaded_versions_verified=True)):
                result = builder.prepare_image(spec, directory / 'prepared')
            self.assertEqual(len(builds), 1)
            self.assertEqual(result['scoring_image_id'], BASE)
            self.assertTrue(result['rootfs_provenance']['complete_base_prefix_verified'])
            self.assertTrue(result['base_execution_contract_preserved'])
            self.assertEqual(result['workspace_bin']['path'], '/usr/bin:/bin:/app/.local/bin')
            self.assertFalse(result['workspace_bin']['executable_seeded'])
            if install_alias:
                self.assertEqual(result['task_state'], state)
                self.assertEqual(result['sandbox']['task_state_source'], declared['task_state_source'])
                self.assertTrue((directory / 'prepared/profile.json').is_file())

    def uncertain_create(self, directory, *, inspection):
        reference, _ = self.lock(directory)
        _, lock = dependencies.load(reference, BASE)
        created = {}
        calls = []
        missing = SimpleNamespace(returncode=1, stderr='Error: No such container')
        primary = subprocess.TimeoutExpired(['docker', 'create'], 30)
        def create(argv, **kwargs):
            created['name'] = argv[argv.index('--name') + 1]
            self.assertEqual(argv[argv.index('--label') + 1], dependencies.OWNER_LABEL + '=' + created['name'])
            raise primary  # Daemon created the resource; local ID response was lost.
        def run(argv, **kwargs):
            calls.append(argv)
            if len(calls) == 1:
                return SimpleNamespace(returncode=0, stdout=json.dumps([dict(Id=CID, Name='/' + created['name'],
                    Config=dict(Labels={dependencies.OWNER_LABEL: created['name']}))]))
            return SimpleNamespace(returncode=0) if argv[1] == 'rm' else missing
        with patch.object(dependencies.subprocess, 'check_output', side_effect=create), \
             patch.object(dependencies.subprocess, 'run', side_effect=run):
            with self.assertRaises(subprocess.TimeoutExpired) as observed:
                if inspection:
                    dependencies.installed_receipt(IMAGE, reference, lock, directory)
                else:
                    dependencies.prepare(BASE, ['gcc'], directory / 'resolver', allow_network=True)
        self.assertIs(observed.exception, primary)
        self.assertEqual(calls[1], ['docker', 'rm', '--force', CID])
        filename = 'dependency-inspection-cleanup.json' if inspection else 'resolver/resolver-cleanup.json'
        receipt = json.loads((directory / filename).read_text())
        self.assertTrue(receipt['owner_label_verified'])
        self.assertTrue(receipt['absent'])
        self.assertEqual(receipt['primary_error_type'], 'TimeoutExpired')

    def test_uncertain_resolver_or_inspection_create_cleans_owned_name_and_preserves_timeout(self):
        for inspection in (False, True):
            with self.subTest(inspection=inspection), tempfile.TemporaryDirectory() as temporary:
                self.uncertain_create(Path(temporary), inspection=inspection)

    def test_uncertain_create_lookup_never_deletes_foreign_owner(self):
        name = 'pi-dependency-prepare-' + 'd' * 32
        foreign = dict(Id=CID, Name='/' + name, Config=dict(Labels={dependencies.OWNER_LABEL: 'other'}))
        with patch.object(dependencies.subprocess, 'run', return_value=SimpleNamespace(returncode=0, stdout=json.dumps([foreign]))) as run:
            receipt = dependencies.cleanup_container('docker', name)
        self.assertFalse(receipt['absent'])
        self.assertIn('ownership differs', receipt['error'])
        self.assertEqual(run.call_count, 1)

    def test_official_verifier_path_validation_rejects_arbitrary_environment(self):
        sys.path.insert(0, str(ROOT / 'benchmark/tasks'))
        try:
            verifier = component('pi_dependencies_original_verifier', ROOT / 'benchmark/tasks/run_verifier.py')
        finally:
            sys.path.pop(0)
        image = dict(Config=dict(Env=['PATH=/usr/bin:/bin']))
        expected = {'PATH': '/usr/bin:/bin:/app/.local/bin'}
        self.assertEqual(verifier.public_execution_environment(image, expected), expected)
        self.assertIsNone(verifier.public_execution_environment(image, None))
        for bad in ({'API_KEY': 'host'}, dict(expected, TOKEN='secret'), {'PATH': '/app/.local/bin:/usr/bin:/bin'}):
            with self.assertRaisesRegex(ValueError, 'only accepts'):
                verifier.public_execution_environment(image, bad)


if __name__ == '__main__':
    unittest.main()
