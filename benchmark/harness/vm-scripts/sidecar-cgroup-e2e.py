#!/usr/bin/env python3
"""Per-tool cgroup scope and sidecar admission through the resident owner.

The production adapter prepares the workspace and starts the resident
controller service, as in an RegenFS row. This script plays the Pi bridge:
it registers the container, and for each tool sends tool_start, runs the
command in the container behind the production scope bootstrap, sends
tool_end and waits for the save. Outcomes are read from the kernel policy,
the backing directories and the generation manifests.
"""
import ast
import json
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import uuid

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / 'baseline/harness'))
from adapter_agentsfs import RegenFS  # noqa: E402
from agentfs_checkpoint import read_metrics  # noqa: E402

SESSION = 'cgroup-e2e'
KNOWN = 'gcc -c /app/input.c -o /app/build/a.o'


def run(*args):
    return subprocess.run(list(map(str, args)), check=True, capture_output=True, text=True).stdout.strip()


def scope_bootstrap():
    """The bridge's SCOPE_BOOTSTRAP lines, read from the production module."""
    text = (REPO / 'benchmark/harness/agentsfs/scope-bootstrap.mjs').read_text()
    body = text.split('export const SCOPE_BOOTSTRAP = [', 1)[1].split('].join', 1)[0]
    body = re.sub(r'^\s*//.*$', '', body, flags=re.M)
    return '\n'.join(ast.literal_eval(item) for item in re.findall(r"'(?:[^'\\]|\\.)*'", body))


def main(image):
    bootstrap = scope_bootstrap()
    image_id = run('docker', 'image', 'inspect', '--format', '{{.Id}}', image)
    work = Path(tempfile.mkdtemp(prefix='agentfs-cgroup-e2e.'))
    source = work / 'source'
    source.mkdir()
    (source / 'input.c').write_text('int answer(void) { return 42; }\n')
    adapter = RegenFS(dict(agentfs_schedule='base', agentfs_policy_mode='dynamic', image_id=image_id,
                            container_workspace='/app', timeout_s=120), work / 'agentsfs')
    container = 'agentfs-cgroup-e2e-' + uuid.uuid4().hex[:8]
    timings = {}
    try:
        mount = adapter.prepare(source)
        # Written outside any tool scope, as a harness or a user would.
        (mount / 'build').mkdir()
        (mount / 'unknown').mkdir()
        (mount / 'build/keep.txt').write_text('persistent sibling\n')
        # The identity labels container_worker gives a native-controlled sandbox.
        run('docker', 'run', '-d', '--name', container, '--read-only', '-v', f'{mount}:/app',
            '--label', 'agentsfs.runId=' + adapter.run_id, '--label', 'openclaw.sessionKey=' + SESSION,
            '-v', f'{adapter.root / "scope-control"}:/agentfs-scope-control:rw', image, 'sleep', 'infinity')
        run('docker', 'exec', container, '/bin/sh', '-c', 'command -v gcc >/dev/null && command -v as >/dev/null')
        adapter._rpc('register_incarnation', session_id=SESSION, container_name=container,
                     workspace_root=str(mount), container_workspace='/app')
        session = str(json.loads(run('agentfs-policy', 'status', mount))['session_id'])

        def owner(path):
            return json.loads(run('agentfs-policy', 'query', '--file', path, '--session', session, mount))['physical_owner']

        def generation():
            # The owner journals each save's metrics until its close.
            event = read_metrics(adapter.metrics)['checkpoint_events'][-1]
            manifest = json.loads((adapter.state / 'generations' / f"{event['generation']}.json").read_text())
            return Path(event['frozen_upper_path']), {(route['operation'], route['scope'], route['path'])
                                                      for route in manifest['committed_routes']}

        def tool(call_id, observed, actual, before_end=None):
            started = time.monotonic_ns()
            directive = adapter._rpc('tool_start', call_id=call_id, tool_name='exec', session_id=SESSION,
                                     sandbox_container=container, workspace_root=str(mount),
                                     container_workspace='/app',
                                     params={'command': observed, 'workdir': '/app'})['directive']
            timings[call_id + '.tool_start_ns'] = time.monotonic_ns() - started
            # scopedCommand(): the bootstrap attaches this shell, then execs the command.
            command = bootstrap + '\nexec /bin/bash -c ' + shlex.quote(actual)
            result = subprocess.run(['docker', 'exec',
                                     '-e', 'AGENTFS_SCOPE_CONTROL_DIR=/agentfs-scope-control/' + directive['scope_control_key'],
                                     '-e', 'AGENTFS_SCOPE_CONTROL_TOKEN=' + directive['scope_control_token'],
                                     container, '/bin/bash', '-c', command], capture_output=True, text=True)
            assert result.returncode == 0, result
            if before_end is not None:
                before_end()
            ended = time.monotonic_ns()
            adapter._rpc('tool_end', call_id=call_id, tool_name='exec', session_id=SESSION,
                         success=True, exit_code=0)
            adapter._rpc('flush')
            timings[call_id + '.tool_end_and_save_ns'] = time.monotonic_ns() - ended

        # A registered producer's exact output moves to the sidecar and leaves
        # the next checkpoint; its persistent sibling stays.
        tool('foreground', KNOWN, KNOWN)
        frozen, routes = generation()
        assert owner('build/a.o') == 'sidecar'
        assert (adapter.base / 'sidecar/build/a.o').is_file()
        assert ('add', 'file', 'build/a.o') in routes, routes
        assert not (frozen / 'build/a.o').exists() and (frozen / 'build/keep.txt').is_file()

        # Rebuilding the admitted file updates its sidecar bytes without a new route.
        tool('repeat-producer', KNOWN, KNOWN)
        assert owner('build/a.o') == 'sidecar' and generation()[1] == routes

        # A producer-like command line is only a candidate: an unregistered
        # shell writing in the same scope admits nothing.
        tool('unknown-candidate', 'gcc -c /app/input.c -o /app/unknown/a.o',
             "/bin/sh -c 'printf foreign > /app/unknown/value'")
        assert generation()[1] == routes
        assert owner('unknown/value') != 'sidecar' and not (adapter.base / 'sidecar/unknown').exists()

        # An unknown writer to the admitted file pins it back to the upper
        # with its new bytes before the checkpoint.
        tool('foreign-admitted', KNOWN, "/bin/sh -c 'printf foreign > /app/build/a.o'")
        frozen, routes = generation()
        # The resident save applies the PIN and checkpoints at once, so the file
        # is already in the frozen upper and no longer owned by the live layers.
        assert routes == {('pin', 'file', 'build/a.o')}, routes
        assert owner('build/a.o') != 'sidecar'
        assert not (adapter.base / 'sidecar/build/a.o').exists()
        assert (frozen / 'build/a.o').read_text() == 'foreign'
        assert (mount / 'build/a.o').read_text() == 'foreign'

        # A background descendant stays in the tool's cgroup; the drain kills
        # it before the save and it admits nothing.
        observed = {}

        def still_attached():
            relative = json.loads((adapter.state / 'scope-background.json').read_text())['scope_cgroup_relative']
            observed['cgroup'] = Path('/sys/fs/cgroup') / relative
            assert (observed['cgroup'] / 'cgroup.procs').read_text().split(), 'background descendant escaped its scope'

        tool('background', KNOWN, "/bin/sh -c 'sleep 30 </dev/null >/dev/null 2>&1 &'", before_end=still_attached)
        assert not observed['cgroup'].exists()
        assert 'sleep 30' not in run('docker', 'top', container, '-eo', 'pid,args')
        assert generation()[1] == routes and owner('build/a.o') != 'sidecar'
    finally:
        subprocess.run(['docker', 'rm', '-f', container], capture_output=True)
        adapter.close()
        shutil.rmtree(work, ignore_errors=True)
    print('resident sidecar timings: ' + ' '.join(f'{key}={value}' for key, value in timings.items()))
    print('per-tool cgroup E2E (resident owner): PASS')


if __name__ == '__main__':
    main(sys.argv[1])
