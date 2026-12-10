"""Finite direct-CLI patched probes, before the Pi bridge is started."""
from __future__ import annotations
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import tempfile
import time
from events import atomic_json
from methods import branchfs

class DirectBranchCLI:
    """Own one daemon/mount; issue real public CLI operations without an adapter."""
    oracle_excludes = ('@*', '.branchfs_ctl')

    def __init__(self, root, output, events, setup_receipt):
        self.output = Path(output)
        self.output.mkdir(parents=True)
        self.binary = setup_receipt['branchfs_bin']
        self.native_root = Path(tempfile.mkdtemp(prefix='pi-bfc-', dir='/var/tmp')).resolve()
        self.store = self.native_root / 'store'
        self.workspace = self.native_root / 'mnt'
        self.seed = self.native_root / 'seed'
        self.store.mkdir(); self.workspace.mkdir()
        self.snapshots = {}
        self.sequence = self.command_count = 0
        self.process = None
        self.log = None
        atomic_json(self.output / 'native-root.json', dict(root=str(self.native_root), retained=True, setup=setup_receipt,
            transport='direct original CLI + public daemon protocol; no filesystem adapter'))

    def command(self, *arguments):
        argv = [self.binary, *map(str, arguments)]
        completed = subprocess.run(argv, capture_output=True, text=True, timeout=60)
        self.command_count += 1
        atomic_json(self.output / f'command-{self.command_count:04d}.json', dict(argv=argv,
            exit_code=completed.returncode, stdout=completed.stdout, stderr=completed.stderr))
        if completed.returncode:
            raise RuntimeError('direct native CLI failed: ' + completed.stderr)

    def _current(self):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(30)
            client.connect(str(self.store / 'daemon.sock'))
            client.sendall((json.dumps(dict(cmd='get_mount_branch', mountpoint=str(self.workspace))) + '\n').encode())
            with client.makefile('rb') as stream:
                line = stream.readline(1024 * 1024 + 1)
        if not line.endswith(b'\n') or len(line) > 1024 * 1024:
            raise RuntimeError('invalid native current-branch response')
        response = json.loads(line)
        if response.get('ok') is not True or not isinstance(response.get('data'), str):
            raise RuntimeError('native current-branch query failed: ' + repr(response))
        return response['data']

    def prepare(self, source):
        shutil.copytree(source, self.seed, symlinks=True)
        self.log = (self.output / 'daemon.log').open('wb')
        self.process = subprocess.Popen([self.binary, 'run-daemon', '--base', str(self.seed), '--storage', str(self.store)],
            stdout=self.log, stderr=subprocess.STDOUT, start_new_session=True)
        deadline = time.monotonic() + 30
        while not (self.store / 'daemon.sock').is_socket():
            if self.process.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError('owned patched daemon did not become ready')
            time.sleep(.02)
        self.command('mount', self.workspace, '--base', self.seed, '--storage', self.store)
        if not os.path.ismount(self.workspace) or self._current() != 'main':
            raise RuntimeError('direct native mount/current-branch readiness failed')
        return self.workspace

    def child(self, parent):
        self.sequence += 1
        name = f'patched_probe_{self.sequence:04d}'
        self.command('create', name, self.workspace, '--parent', parent, '--storage', self.store)
        if self._current() != name:
            raise RuntimeError('direct native branch create did not switch the mount')
        return name

    def checkpoint(self, identifier):
        saved = self._current()
        self.child(saved)
        self.snapshots[identifier] = saved
        return dict(identifier=identifier, saved_branch=saved)

    def restore(self, point):
        identifier = point['identifier'] if isinstance(point, dict) else point
        return dict(identifier=identifier, current_branch=self.child(self.snapshots[identifier]))

    def inspect(self):
        return dict(transport='direct-original-cli', current_branch=self._current(), snapshots=dict(self.snapshots),
            native_root=str(self.native_root), daemon_pid=self.process.pid if self.process else None, restart_persistence=False)

    def close(self):
        try:
            if os.path.ismount(self.workspace):
                self.command('unmount', self.workspace, '--storage', self.store)
        finally:
            if self.process:
                try:
                    self.process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    os.killpg(self.process.pid, signal.SIGTERM)
                    try:
                        self.process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        os.killpg(self.process.pid, signal.SIGKILL)
                        self.process.wait(timeout=5)
            if self.log:
                self.log.close()


def patched_native_semantic_probes(root, output, events, selected):
    """Fresh invocation only: select ready paths, four direct cases, cleanup."""
    current = branchfs.inspect_setup(root)
    if (not current.get('ready') or not selected or selected.get('ready') is not True or
            selected.get('branchfs_bin') != current['branchfs_bin']):
        raise RuntimeError('selected BranchFS executable path differs from current setup')
    from .external_fs_acceptance import branch_semantic_probes
    rows = branch_semantic_probes(root, output, events, current, patched=True, driver_type=DirectBranchCLI)
    atomic_json(Path(output) / 'native-phase.json', dict(passed=all(row['passed'] for row in rows),
        source_setup=current, cases=rows, transport='direct original CLI + public daemon query; no filesystem adapter',
        bridge_started=False, fresh_invocation=True))
    return rows
