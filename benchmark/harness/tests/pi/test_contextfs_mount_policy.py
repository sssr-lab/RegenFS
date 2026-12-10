"""First-party native mount admission; actual multi-UID FUSE proof is separate."""
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from methods import contextfs


class NativeMountPolicyTests(unittest.TestCase):
    @contextmanager
    def fixture(self, *, wrapped=False, daemon_exit=None, status_error=False, bootstrap=(False,)):
        with tempfile.TemporaryDirectory(prefix='cfs-mount-') as temporary:
            root = Path(temporary).resolve()
            repo = root / 'repository'; repo.mkdir(mode=0o755); repo.chmod(0o755)
            trial = root / 'trial'; trial.mkdir(mode=0o700)
            source = root / 'input'; source.mkdir(); (source / 'public.txt').write_text('original public input\n')
            build = repo / 'baseline/contextfs/build-ebpf-on'; build.mkdir(parents=True)
            for name in ('agentvfs', 'agentvfs-ctl'):
                (build / name).write_bytes(b'verified native fixture')
                (build / name).chmod(0o755)
            patched = repo / 'baseline/contextfs'
            (patched / 'extensions/pi/src').mkdir(parents=True)
            (patched / 'extensions/pi/src/index.ts').write_text('// original extension\n')
            (build / 'setup.json').write_text(json.dumps(dict(ready=True, build_dir=str(build), bin_dir=str(build),
                source=str(patched), source_tree='fixed-tree', ebpf=True, build_profile='ebpf-on', patched=['0001.patch'])))
            launches, controls, emitted, registered = [], [], [], []
            resources = SimpleNamespace(
                launch_command=lambda role, argv: ['/owned/resource-launch', role, *argv],
                register_process=lambda *args, **kw: registered.append((args, kw))) if wrapped else None
            events = SimpleNamespace(emit=lambda name, **kw: emitted.append((name, kw)), resources=resources)
            original_exists = Path.exists
            def exists(path): return str(path) == '/dev/fuse' or original_exists(path)
            with ExitStack() as stack:
                stack.enter_context(patch.object(contextfs, 'series_receipt', return_value=dict(source=str(patched), source_commit='fixed', source_tree='fixed-tree')))
                driver = contextfs.ContextFS(repo, trial, events, build)
                driver.socket_directory = root / 'control'
                driver.socket = driver.socket_directory / 'control.sock'
                def launch(argv, **kwargs):
                    launches.append((argv, kwargs))
                    driver.socket.touch()
                    return SimpleNamespace(pid=4321, poll=lambda: daemon_exit)
                pending = list(bootstrap)
                def control(argv, **kwargs):
                    controls.append((argv, kwargs))
                    if status_error: raise subprocess.CalledProcessError(1, argv)
                    # The original status reply: bootstrap_pending until the source walk ends.
                    value = pending.pop(0) if len(pending) > 1 else pending[0]
                    return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(dict(ok=True, bootstrap_pending=value)), stderr='')
                stack.enter_context(patch.object(contextfs.platform, 'system', return_value='Linux'))
                stack.enter_context(patch.object(Path, 'exists', exists))
                stack.enter_context(patch.object(contextfs, 'validate_control'))
                stack.enter_context(patch.object(contextfs.subprocess, 'Popen', side_effect=launch))
                stack.enter_context(patch.object(contextfs.subprocess, 'run', side_effect=control))
                stack.enter_context(patch.object(contextfs.os.path, 'ismount', side_effect=lambda path: path == driver.mount))
                try:
                    yield SimpleNamespace(root=root, repo=repo, trial=trial, source=source, build=build,
                        driver=driver, launches=launches, controls=controls, emitted=emitted, registered=registered)
                finally:
                    if driver.log: driver.log.close()

    def assert_no_side_effects(self, f):
        self.assertEqual(f.launches, [])
        self.assertEqual(f.controls, [])
        self.assertFalse(f.driver.socket_directory.exists())
        self.assertIsNone(f.driver.log)

    def test_actual_launch_admits_helpers_with_fixed_options_and_records_native_limits(self):
        for wrapped in (False, True):
            with self.subTest(wrapped=wrapped), self.fixture(wrapped=wrapped) as f:
                self.assertEqual(f.driver.prepare(f.source), f.driver.mount)
                expected = [str(f.build / 'agentvfs'), '--source', str(f.trial / 'contextfs-source'),
                    '--mountpoint', str(f.trial / 'contextfs-mount'), '--store', str(f.trial / 'contextfs-store'),
                    '--control-sock', str(f.driver.socket), '--telemetry=none', '-f', '-o', 'allow_other,default_permissions']
                if wrapped: expected = ['/owned/resource-launch', 'native_daemon', *expected]
                self.assertEqual(f.launches[0][0], expected)
                self.assertTrue(f.launches[0][1]['start_new_session'])
                self.assertEqual(len(f.launches), 1)
                self.assertEqual([v[0] for v in f.controls], [[str(f.build / 'agentvfs-ctl'), '--sock', str(f.driver.socket), '--json', 'status']])
                self.assertEqual(f.driver.scope, 'filesystem+pi-session')
                self.assertEqual(f.driver.policy, 'native-session-start/pre-tool/turn-end')
                ready = [v for name, v in f.emitted if name == 'native-backend-ready']
                self.assertEqual(len(ready), 1)
                self.assertEqual(ready[0]['mount_options'], ['allow_other', 'default_permissions'])
                boundary = ready[0]['private_host_boundary']
                self.assertEqual(boundary['trial'], dict(path=str(f.trial), uid=os.geteuid(), mode=0o700))
                self.assertEqual(boundary['socket_directory']['mode'], 0o700)
                self.assertEqual(boundary['socket_directory']['uid'], os.geteuid())
                self.assertEqual(ready[0]['mount_identity']['path'], str(f.driver.mount))
                self.assertIn('caller-relative', ready[0]['native_uid_limitation'])
                self.assertIn('0700/0600', ready[0]['native_uid_limitation'])
                self.assertIn('checkpoint ioctl', ready[0]['native_uid_limitation'])
                self.assertEqual(stat.S_IMODE(f.trial.stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE(f.repo.stat().st_mode), 0o755)
                self.assertEqual((f.driver.source / 'public.txt').read_text(), 'original public input\n')
                self.assertEqual(len(f.registered), int(wrapped))
                if wrapped: self.assertEqual(f.registered[0][0], ('native_daemon', 4321))

    def test_trial_modes_are_rejected_before_any_control_or_mount_side_effect(self):
        for mode in (0o755, 0o750, 0o770, 0o1700):
            with self.subTest(mode=oct(mode)), self.fixture() as f:
                f.trial.chmod(mode)
                with self.assertRaisesRegex(ValueError, 'private.*trial|trial.*private'): f.driver.prepare(f.source)
                self.assert_no_side_effects(f)
                self.assertEqual(stat.S_IMODE(f.trial.stat().st_mode), mode)

    def test_foreign_trial_owner_is_rejected_without_chmod(self):
        with self.fixture() as f, patch.object(contextfs.os, 'geteuid', return_value=os.geteuid() + 1):
            before = f.trial.stat()
            with self.assertRaisesRegex(ValueError, 'private.*trial|trial.*private'): f.driver.prepare(f.source)
            self.assert_no_side_effects(f)
            self.assertEqual((f.trial.stat().st_uid, stat.S_IMODE(f.trial.stat().st_mode)), (before.st_uid, 0o700))

    def test_symlinked_trial_or_ancestor_is_rejected_before_side_effects(self):
        for ancestor in (False, True):
            with self.subTest(ancestor=ancestor), self.fixture() as f:
                if ancestor:
                    (f.root / 'indirect').symlink_to(f.root, target_is_directory=True)
                    indirect = f.root / 'indirect' / 'trial'
                else:
                    indirect = f.root / 'indirect'; indirect.symlink_to(f.trial, target_is_directory=True)
                with patch.object(contextfs, 'series_receipt', return_value=dict(source=str(f.repo / 'baseline/contextfs'), source_commit='fixed', source_tree='fixed-tree')):
                    f.driver.trial = indirect
                    for key in ('source', 'mount', 'store', 'state'): setattr(f.driver, key, indirect / ('contextfs-' + key))
                with self.assertRaisesRegex(ValueError, 'private.*trial|trial.*private'): f.driver.prepare(f.source)
                self.assert_no_side_effects(f)

    def test_each_managed_child_must_be_fresh_and_stay_in_the_trial(self):
        for name in ('source', 'mount', 'store', 'state'):
            for kind in ('existing', 'dangling_symlink', 'outside'):
                with self.subTest(name=name, kind=kind), self.fixture() as f:
                    child = getattr(f.driver, name)
                    if kind == 'existing': child.mkdir()
                    elif kind == 'dangling_symlink': child.symlink_to(f.root / 'absent')
                    else: setattr(f.driver, name, f.root / 'foreign')
                    with self.assertRaises((ValueError, FileExistsError)): f.driver.prepare(f.source)
                    self.assert_no_side_effects(f)
                    self.assertFalse((f.root / 'foreign').exists())

    def test_original_daemon_exit_remains_an_error_without_ready_or_status(self):
        with self.fixture(daemon_exit=1) as f:
            with self.assertRaisesRegex(RuntimeError, 'ContextFS daemon exited'): f.driver.prepare(f.source)
            self.assertEqual(len(f.launches), 1)
            self.assertEqual(f.controls, [])
            self.assertEqual(f.emitted, [])

    def test_readiness_waits_for_the_original_source_bootstrap(self):
        # Until the daemon's background source walk ends, a directory lists only the
        # entries it has ingested (Bootstrap::walk_bg; readdir lists wt.list_dir):
        # W4b 19 read the seeded HOME as empty right after readiness.
        with self.fixture(bootstrap=[True, True, False]) as f:
            self.assertEqual(f.driver.prepare(f.source), f.driver.mount)
            self.assertEqual(len(f.controls), 3)
            ready = [v for name, v in f.emitted if name == 'native-backend-ready']
            self.assertEqual(len(ready), 1)
            self.assertEqual(ready[0]['bootstrap'], dict(pending=False, status_polls=3))

    def test_a_bootstrap_that_never_ends_is_a_readiness_timeout(self):
        for reply in (True, None):  # still pending, or a status without the field
            with self.subTest(reply=reply), self.fixture(bootstrap=[reply]) as f:
                clock = iter(range(0, 10 ** 6, 50))
                with patch.object(contextfs.time, 'monotonic', side_effect=lambda: next(clock)), \
                        patch.object(contextfs.time, 'sleep'):
                    with self.assertRaisesRegex(TimeoutError, 'bootstrap'): f.driver.prepare(f.source)
                self.assertGreater(len(f.controls), 1)
                self.assertEqual(f.emitted, [])

    def test_status_failure_is_not_relabelled_as_readiness(self):
        with self.fixture(status_error=True) as f:
            with self.assertRaises(subprocess.CalledProcessError): f.driver.prepare(f.source)
            self.assertEqual(len(f.controls), 1)
            self.assertEqual(f.emitted, [])


if __name__ == '__main__': unittest.main()
