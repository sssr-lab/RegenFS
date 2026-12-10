"""Portable construction/reap checks; no Docker, native IO or fixture workload."""
import ast
import importlib.util
from pathlib import Path
import subprocess
import sys
import unittest


class CrossFdConstructionTests(unittest.TestCase):
    def test_original_image_pack_and_finite_control_protocol(self):
        path = Path(__file__).resolve().parents[3] / 'scripts/qualification/contextfs_cross_fd.py'
        spec = importlib.util.spec_from_file_location('contextfs_cross_fd_fixture', path)
        fixture = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fixture)
        compile(ast.parse(fixture.PROGRAM), 'original-image-cross-fd-program', 'exec')
        self.assertEqual(fixture.IMAGE, 'sha256:b2a41c10dde020d36fbea4643794d8791118afb77db125e61837f21a02c1a3af')
        self.assertEqual(fixture.PACK_BYTES, 5885)
        self.assertEqual(fixture.PACK_SHA256, '24c4b4804df8959f562733e8be9c859267028a941712269e1091d5d18e6abfe4')
        argv = fixture.docker_argv('ctx-cross-public', Path('/owned/control'), Path('/owned/mount'))
        for flag in ('--pull=never', '--rm', '--read-only', '-i'):
            self.assertIn(flag, argv)
        self.assertEqual(argv[argv.index('--network') + 1], 'none')
        self.assertNotIn('--user', argv)
        self.assertIn('type=bind,src=/owned/control,dst=/control,readonly', argv)
        self.assertIn('type=bind,src=/owned/mount,dst=/work', argv)
        self.assertEqual(argv[argv.index('--entrypoint') + 2], fixture.IMAGE)
        self.assertEqual(argv[-1], fixture.PROGRAM)
        self.assertEqual(fixture.GATES, ('ready', 'checkpoint-ready', 'rollback-ready', 'verified'))
        for gate in fixture.GATES:
            self.assertIn(repr(gate), fixture.PROGRAM)
        for operation in ('os.pread', 'os.pwrite', 'os.ftruncate', 'os.truncate', 'os.O_TRUNC',
                          'os.rename', 'os.unlink', 'mmap.MAP_SHARED', 'errno.ESTALE'):
            self.assertIn(operation, fixture.PROGRAM)
        self.assertIn("'index-pack', '--threads=2', '--stdin'", fixture.PROGRAM)
        self.assertNotIn('pack-objects', fixture.PROGRAM)
        self.assertNotIn("'generate'", fixture.PROGRAM)
        self.assertIn("detached=b'DETACHED-OLD-TARGET-LONG'", fixture.PROGRAM)
        self.assertIn('os.fstat(old_target).st_size,len(detached)', fixture.PROGRAM)

    def test_post_ready_failure_reap_preserves_real_child_diagnostics(self):
        path = Path(__file__).resolve().parents[3] / 'scripts/qualification/contextfs_cross_fd.py'
        spec = importlib.util.spec_from_file_location('contextfs_cross_fd_reap', path)
        fixture = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fixture)
        # The child writes the rest only after the parent has read the ready
        # line: otherwise readline() may buffer that output on the Python side,
        # where the reap's communicate() (reading the descriptor) never sees it.
        code = ("import sys; print('ready',flush=True); sys.stdin.read(1); sys.stdout.write('o'*5000); "
                "sys.stderr.write('e'*5000+'ACTUAL_FAILURE'); sys.exit(7)")
        child = subprocess.Popen([sys.executable, '-c', code], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, text=True)
        try:
            self.assertEqual(child.stdout.readline(), 'ready\n')
            child.stdin.write('go'); child.stdin.close()
            child.wait(timeout=5)
            original = dict(exit_code=0, stderr='earlier-success', trailing_stdout='earlier-stdout',
                            error=dict(type='OriginalError', message='original failure'))
            container = dict(original)
            captured = fixture.record_client_reap(container, child)
            self.assertEqual(captured['exit_code'], 7)
            self.assertFalse(captured['partial'])
            self.assertEqual(len(captured['stdout']), 2048)
            self.assertEqual(len(captured['stderr']), 2048)
            self.assertTrue(captured['stderr'].endswith('ACTUAL_FAILURE'))
            self.assertEqual({key: container[key] for key in original}, original)
            self.assertEqual(container['client_reap'], captured)
        finally:
            if child.poll() is None: child.kill()
            child.communicate(timeout=5)
        class Partial:
            def communicate(self, timeout):
                raise subprocess.TimeoutExpired('owned-client', timeout, output=b'partial-out', stderr=b'e'*5000)
            def poll(self): return None
        captured = fixture.record_client_reap({}, Partial(), timeout=.01)
        self.assertTrue(captured['partial'])
        self.assertIsNone(captured['exit_code'])
        self.assertEqual(captured['stdout'], 'partial-out')
        self.assertEqual(len(captured['stderr']), 2048)


if __name__ == '__main__':
    unittest.main()
