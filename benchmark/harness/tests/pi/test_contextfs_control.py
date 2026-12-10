"""Original CLI protocol probes; Linux native acceptance is separate."""
import ast
import io
import json
from pathlib import Path
import queue
import re
import sys
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from methods.contextfs import ContextFS
from audited_runner import method_driver
import worker_client

ROOT = Path(__file__).resolve().parents[4]


def settled_prompt_timeout(driver, remaining=600.0):
    """The runner's wait for the settled prompt (run_trial), for a driver and the remaining wall time."""
    source = ROOT / 'benchmark/harness/audited_runner.py'
    run = next(x for x in ast.parse(source.read_text()).body if isinstance(x, ast.FunctionDef) and x.name == 'run_trial')
    assign = next(x for x in ast.walk(run) if isinstance(x, ast.Assign) and
                  any(isinstance(t, ast.Name) and t.id == 'timeout' for t in x.targets) and
                  'remaining_seconds' in ast.unparse(x.value))
    from goal import AGENT_SETTLE_GRACE_S  # the runner imports it from goal
    env = dict(budget=SimpleNamespace(remaining_seconds=remaining, wall_seconds=7200.0),
               shared=SimpleNamespace(remaining_s=lambda: remaining + 300), driver=driver,
               AGENT_SETTLE_GRACE_S=AGENT_SETTLE_GRACE_S)
    exec(compile(ast.Module(body=[assign], type_ignores=[]), str(source), 'exec'), env)
    return env['timeout']


class SettledPromptDeadlineTests(unittest.TestCase):
    def test_runner_waits_for_the_turn_end_checkpoint_after_the_wall_deadline(self):
        # w2-rollback row 90: the wall deadline interrupted a
        # tool, the original extension's turn_end checkpoint then ran agentvfs-ctl to
        # its 30 s bound, and Pi settled 30.081 s after the deadline; the runner had
        # stopped waiting at deadline + 30 s and paused the ledger with
        # "worker command deadline: prompt". Simulated clock: the settled response
        # arrives when the hook has taken its whole bound.
        hook_s = 30
        core = ROOT / 'baseline/contextfs/extensions/pi/src/core.ts'
        if core.is_file():
            hook_s = int(re.search(r'const CTL_TIMEOUT_MS = ([0-9]+);', core.read_text()).group(1)) / 1000
        remaining = 600.0
        arrives = remaining + hook_s + 0.081

        class SimulatedQueue:
            def put(self, value):
                pass

            def get(self, timeout=None):
                if timeout is not None and arrives > timeout:
                    raise queue.Empty
                return dict(ok=True, result=dict(settled=True))

        client = object.__new__(worker_client.WorkerClient)
        client.lock, client.failure, client.responses = threading.Lock(), None, {}
        client.process = SimpleNamespace(stdin=io.StringIO())
        timeout = settled_prompt_timeout(object.__new__(ContextFS), remaining)
        with patch.object(worker_client.queue, 'Queue', SimulatedQueue):
            self.assertEqual(client.call('prompt', dict(text='task'), timeout=timeout), dict(settled=True))

    def test_declared_bound_covers_the_extension_control_timeout(self):
        core = ROOT / 'baseline/contextfs/extensions/pi/src/core.ts'
        if core.is_file():
            ms = int(re.search(r'const CTL_TIMEOUT_MS = ([0-9]+);', core.read_text()).group(1))
            self.assertEqual(ContextFS.extension_control_timeout_s * 1000, ms)
        self.assertGreater(ContextFS.boundary_save_bound_s, ContextFS.extension_control_timeout_s)
        self.assertEqual(settled_prompt_timeout(object.__new__(ContextFS)) - 600.0, 30 + ContextFS.boundary_save_bound_s)


class ContextControlProbeTests(unittest.TestCase):
    def test_task_namespace_probe_uses_functional_status_and_explicit_owned_socket(self):
        driver = object.__new__(ContextFS)
        driver.build, driver.socket, driver.events = Path('/owned/native-build'), Path('/tmp/owned.sock'), Mock()
        worker = Mock(name='worker')
        worker.name = 'exact-owned-container'
        worker.command.return_value = SimpleNamespace(stdout=json.dumps(dict(ok=True, branch='main')))
        receipt = driver.verify_worker_control(worker)
        worker.command.assert_called_once_with(['docker', 'exec', worker.name, '/pi-contextfs/bin/agentvfs-ctl',
            '--sock', '/pi-contextfs-control/control.sock', '--json', 'status'], timeout=30)
        self.assertFalse(receipt['extra_native_save'])
        self.assertEqual(receipt['status'], dict(ok=True, branch='main'))

    def test_method_bridge_and_original_cli_share_control_path_outside_managed_aliases(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            workspace = root / 'source'
            workspace.mkdir()
            # Keep the actual platform temporary directory and explicitly cover
            # Linux /tmp, /var/tmp and managed HOME without creating host roots.
            for host_root in (root, Path('/tmp/contextfs-stage'), Path('/var/tmp/contextfs-stage'), Path('/root/contextfs-stage')):
                with self.subTest(host_root=host_root):
                    driver = object.__new__(ContextFS)
                    driver.build, driver.socket, driver.state = host_root / 'build', Path('/tmp/owned.sock'), host_root / 'state'
                    driver.socket_directory = driver.socket.parent
                    native_source = host_root / 'baseline/contextfs'
                    driver.receipt, driver.events = dict(source=str(native_source)), Mock()
                    driver.prepare = Mock(return_value=workspace)
                    spec = dict(system='contextfs', workspace=str(workspace), workdir='/app')
                    with patch('methods.contextfs.ContextFS', return_value=driver):
                        _, _, options, mounts, environment, _, _ = method_driver(root, root/'trial', spec, {}, driver.events)
                    target = environment['AGENTVFS_SOCK']
                    self.assertEqual(target, '/pi-contextfs-control/control.sock')
                    self.assertEqual(mounts, [(str(native_source), '/pi-contextfs/source', 'ro'),
                        (str(driver.build), '/pi-contextfs/bin', 'ro'), (str(driver.state), '/pi-contextfs/state', 'rw'),
                        (str(driver.socket_directory), '/pi-contextfs-control', 'ro'), (str(workspace), '/app', 'rw')])
                    self.assertEqual(options['extensions'], ['/pi-contextfs/source/extensions/pi/src/index.ts'])
                    self.assertEqual(environment['XDG_STATE_HOME'], '/pi-contextfs/state')
                    self.assertEqual(str(driver.worker_build), '/pi-contextfs/bin')
                    self.assertFalse(any(destination.startswith(('/tmp/', '/var/tmp/', '/root/')) for _, destination, _ in mounts))
                    worker = Mock(name='worker')
                    worker.name = 'exact-owned-container'
                    worker.command.return_value = SimpleNamespace(stdout='{"ok":true}')
                    driver.verify_worker_control(worker)
                    self.assertEqual(worker.command.call_args.args[0][3:], ['/pi-contextfs/bin/agentvfs-ctl',
                        '--sock', target, '--json', 'status'])
                    self.assertEqual(driver.environment()['AGENTVFS_SOCK'], '/tmp/owned.sock')
                    self.assertEqual(driver.environment()['XDG_STATE_HOME'], str(driver.state))
                    self.assertTrue(driver.environment()['PATH'].startswith(str(driver.build) + ':'))
                    self.assertEqual(driver.worker_options()['extensions'], [str(native_source / 'extensions/pi/src/index.ts')])

    def test_malformed_or_unsuccessful_status_does_not_qualify_container_control(self):
        driver = object.__new__(ContextFS)
        driver.build, driver.socket, driver.events = Path('/owned/native-build'), Path('/tmp/owned.sock'), Mock()
        worker = Mock()
        for output in ('usage text with exit 2', '[]', '{"ok": false}'):
            with self.subTest(output=output), self.assertRaises((ValueError, RuntimeError)):
                worker.command.return_value = SimpleNamespace(stdout=output)
                driver.verify_worker_control(worker)
        driver.events.emit.assert_not_called()


if __name__ == '__main__':
    unittest.main()
