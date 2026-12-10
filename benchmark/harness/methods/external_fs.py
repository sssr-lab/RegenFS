"""Awaited caller-driven native FS boundaries; no synthetic session points."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import secrets
import socketserver
import subprocess
import tempfile
import threading
import time

from events import append_jsonl, atomic_json, read_jsonl, seal_jsonl
from workspace_metadata import root_metadata

# How the native side reports a refused operation (command() and the BranchFS adapter).
NATIVE_REFUSALS = ('native CLI failed', 'BranchFS control failed')

POLICY = 'caller-driven completed mutating-tool boundary; public session paired only at settled turn'

# The driver's growing records, in its output directory (see ExternalFS._record).
TIMELINE, POINTS = 'native-schedule-timeline', 'native-checkpoints'


def recorded(output, name):
    """A record as it is on disk: its append journal while the run is open
    (a torn last line ignored), else the sealed .json; None if neither exists.
    Points come back keyed by identifier, as in native-checkpoints.json."""
    journal, path = Path(output) / (name + '.jsonl'), Path(output) / (name + '.json')
    if journal.is_file():
        rows = read_jsonl(journal)
        return {row['identifier']: row for row in rows} if name == POINTS else rows
    return json.loads(path.read_text()) if path.is_file() else None


def drained_violation(receipt):
    """An attached tool scope whose escaped writers were killed and drained.

    Recorded as a background-writer violation (receipt complete stays false) and
    the save proceeds, as RegenFS does for the same agent behaviour.
    """
    return (receipt.get('drained') is True and receipt.get('scope') == 'cgroup' and
            receipt.get('attached') is True and receipt.get('attach_error') is None and
            receipt.get('background_violation') is True)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def kernel_identity():
    notes = Path('/sys/kernel/notes')
    return dict(release=os.uname().release, notes_sha256=sha(notes) if notes.is_file() else None)


class ExternalFS:
    """Serial native operations with an irreversible fence on uncertain saves."""
    # The bound of one native command or daemon request of this method.
    native_command_timeout_s = 120
    # The tool-result hook of Pi (external_checkpoint.ts) awaits every save, also
    # the save of a tool the wall deadline aborted, over external_rpc.mjs, whose
    # socket bound (environment) exceeds the method's own bound on that save: the
    # driver answers every save, and a save still running then fences the run.
    # A lower bound in Pi fenced saves the driver still awaited and completed
    #.
    boundary_save_bound_s = native_command_timeout_s + 30

    def __init__(self, root, output, events, setup_receipt=None, container_workspace="/app"):
        self.root, self.output, self.events = Path(root).resolve(), Path(output).resolve(), events
        self.output.mkdir(parents=True, exist_ok=False)
        self.setup_receipt = setup_receipt
        if not Path(container_workspace).is_absolute() or '..' in Path(container_workspace).parts or container_workspace == '/':
            raise ValueError('external container workspace must be an absolute task directory')
        self.container_workspace = container_workspace
        self.points = {}
        self.sequence = 0
        self.fenced = None
        self.checkpoint_refusal = None
        self.checkpoint_bound_exceeded = None
        self.lock = threading.RLock()
        self.proxy = None
        self.proxy_thread = None
        self.control = None
        self.token = secrets.token_hex(24)
        self.timeline = []
        self.records_sealed = False
        self.scopes = {}
        self.completed_calls = set()
        self.container = None

    def emit(self, name, **data):
        row = dict(event=name, monotonic_ns=time.monotonic_ns(), system=self.system, **data)
        self.timeline.append(row)
        self._record(TIMELINE, row, self.timeline)
        if self.events:
            self.events.emit(name, system=self.system, **data)

    def _record(self, name, row, whole):
        """One row of a growing record. During the run each row is appended to
        <name>.jsonl, a constant amount a save; rewriting the whole <name>.json
        on every row grew with the run (a DeltaFS-core receipt carries its
        whole lower chain: 24 MB a save at depth 200, flushed by the method's
        own fsync on the same disk). close() seals the .json once."""
        if self.records_sealed:
            atomic_json(self.output / (name + '.json'), whole)
        else:
            append_jsonl(self.output / (name + '.jsonl'), row)

    def seal_records(self):
        """The timeline and points as the .json files reports, exports and the
        resource hashes read, byte for byte what the per-row rewrite left;
        written once, durably, after the method's last operation. Without a
        row a record never existed, as before. Every close() ends with this."""
        started, written = time.monotonic_ns(), {}
        for name, whole in ((TIMELINE, self.timeline), (POINTS, self.points)):
            if whole:
                seal_jsonl(self.output / (name + '.jsonl'), self.output / (name + '.json'), whole)
                written[name + '.json'] = (self.output / (name + '.json')).stat().st_size
        self.records_sealed = True
        if self.events and written:
            # Its cost, at close: after the method's last save or restore,
            # outside every save and restore window (not a timeline row: the
            # timeline is what was just sealed).
            self.events.emit('external-records-sealed', system=self.system, started_monotonic_ns=started,
                             finished_monotonic_ns=time.monotonic_ns(), bytes=written)

    def command(self, argv, *, record_stdout=True):
        """record_stdout=False keeps the size and digest of a successful
        command's output instead of its text; a failure keeps it all."""
        start = time.monotonic_ns()
        result = subprocess.run(list(map(str, argv)), capture_output=True, text=True,
                                timeout=self.native_command_timeout_s)
        # The command's own process interval. elapsed_ns below also covers the
        # harness writing this record and the timeline after it.
        self.last_command = dict(started_monotonic_ns=start, exited_monotonic_ns=time.monotonic_ns())
        path = self.output / ('command-' + str(len(self.timeline)).zfill(6) + '.json')
        if record_stdout or result.returncode:
            output = dict(stdout=result.stdout)
        else:
            encoded = result.stdout.encode()
            output = dict(stdout_bytes=len(encoded), stdout_sha256=hashlib.sha256(encoded).hexdigest())
        atomic_json(path, dict(argv=list(map(str, argv)), exit_code=result.returncode, **output,
                              stderr=result.stderr, elapsed_ns=time.monotonic_ns() - start, **self.last_command))
        self.emit('external-cli-completed', argv=list(map(str, argv)), exit_code=result.returncode,
                  elapsed_ns=time.monotonic_ns() - start, raw=str(path), **self.last_command)
        if result.returncode:
            raise RuntimeError('native CLI failed; preserved ' + str(path) + ': ' + result.stderr[-2000:])
        return result.stdout

    def checkpoint(self, identifier):
        with self.lock:
            if self.fenced:
                raise RuntimeError('external native run fenced: ' + self.fenced)
            if not isinstance(identifier, str) or not identifier or identifier in self.points:
                raise ValueError('native checkpoint ID must be new and nonempty')
            self.emit('external-save-started', identifier=identifier, policy=POLICY,
                      session_pair_committed=False, continuous_worker=True)
            saving = False
            try:
                root = root_metadata(self.workspace)
                if getattr(self, 'checkpoint_storage', None):
                    from checkpoint_storage import observe
                    observe(self.checkpoint_storage, dict(identifier=identifier, sequence=self.sequence,
                        transport='common-external-native-save'))
                saving = True
                receipt = self._save(identifier)
                saving = False
                if root_metadata(self.workspace) != root:
                    raise RuntimeError('native checkpoint changed workspace root metadata')
                self.points[identifier] = dict(identifier=identifier, native=receipt, scope=self.scope,
                                                workspace_root_metadata=root,
                                                session_pair_committed=False, policy=POLICY)
                self._record(POINTS, self.points[identifier], self.points)
                self.emit('external-save-completed', **self.points[identifier])
                return self.points[identifier]
            except Exception as error:
                self.fenced = str(error)
                diagnostic = {}
                if isinstance(error, subprocess.CalledProcessError):
                    # CalledProcessError.__str__ includes argv but omits stderr.
                    self.fenced = 'native CLI failed (returncode ' + str(error.returncode) + ')'
                    diagnostic['native_cli_returncode'] = error.returncode
                    environment = getattr(self.events, 'environment', None)
                    stderr = error.stderr.decode('utf-8', errors='replace') if isinstance(error.stderr, bytes) else error.stderr
                    if environment is not None and isinstance(stderr, str):
                        # emit writes the native timeline before forwarding events.
                        diagnostic['native_cli_stderr'] = environment.redact(stderr)[:2000]
                if self.fenced.startswith(NATIVE_REFUSALS):
                    # The DeltaFS-core CLI or the BranchFS daemon itself refused the save.
                    self.checkpoint_refusal = self.checkpoint_refusal or self.fenced
                elif saving and isinstance(error, (subprocess.TimeoutExpired, TimeoutError)):
                    # The method's own save outlasted the bound the framework gives one native
                    # command or daemon request: its result, as a refusal is.
                    self.fenced = 'native save exceeded the framework bound of %s s: %s' % (
                        self.native_command_timeout_s, error)
                    self.checkpoint_bound_exceeded = self.fenced
                self.emit('external-native-fenced', identifier=identifier, error=self.fenced, uncertain_outcome=True,
                          **diagnostic)
                raise

    def native_checkpoint_failure(self):
        """The method's own failed save that fenced this run, if any.

        refused: the DeltaFS-core CLI or the BranchFS daemon said no.
        exceeded_bound: the save outlasted the framework's bound on one
        native command or daemon request. Both are the method's result. Any other fence
        is a framework check (root metadata changed during the save, a tool's cgroup
        drain unproved, ...): an infrastructure error, not reported here.
        """
        if not self.fenced:
            return None
        if self.checkpoint_refusal:
            return dict(kind='refused', error=self.checkpoint_refusal)
        if self.checkpoint_bound_exceeded:
            return dict(kind='exceeded_bound', error=self.checkpoint_bound_exceeded, bound_s=self.native_command_timeout_s)
        return None

    def restore(self, receipt, drained=None):
        """Caller must stop the exact old worker/container before this call, or,
        for an in-place restore, prove that same container drained (drained: the
        receipt of ContainerWorker.drain_for_restore)."""
        with self.lock:
            if self.fenced:
                raise RuntimeError('external native run fenced: ' + self.fenced)
            identifier = receipt['identifier'] if isinstance(receipt, dict) else receipt
            if identifier not in self.points:
                raise ValueError('unknown native checkpoint ID')
            if isinstance(receipt, dict) and (receipt.get('native') != self.points[identifier]['native'] or
                    receipt.get('workspace_root_metadata') != self.points[identifier].get('workspace_root_metadata')):
                raise ValueError('native restore receipt differs from recorded filesystem point')
            if drained is not None:
                if (not self.container or drained.get('container_id') != self.container['id'] or
                        drained.get('init_pid') != self.container['pid'] or
                        drained.get('init_start_ticks') != self.container['start_ticks'] or
                        drained.get('mountpoint') != str(self.workspace)):
                    raise RuntimeError('in-place restore drain belongs to another container or mount')
            elif self.container:
                check = subprocess.run(['docker', 'inspect', self.container['id']], capture_output=True, text=True, timeout=10)
                if check.returncode == 0:
                    raise RuntimeError('restore requires the exact old owned container to be removed')
                removal_error = check.stderr.casefold()
                if 'no such object' not in removal_error and 'no such container' not in removal_error:
                    raise RuntimeError('Docker removal proof unavailable: ' + check.stderr)
                process = Path('/proc', str(self.container['pid']), 'stat')
                if process.exists() and int(process.read_text().rsplit(')', 1)[1].split()[19]) == self.container['start_ticks']:
                    raise RuntimeError('old container PID incarnation still exists; restore drain unproved')
            self.emit('external-restore-started', identifier=identifier, required_precondition=(
                'registered worker/container drained in place: no other process, no handle below the root'
                if drained is not None else 'old worker/container removed; no descendant handles'))
            try:
                expected_root = self.points[identifier].get('workspace_root_metadata')
                if expected_root is None:
                    raise RuntimeError('native restore lacks paired workspace root metadata')
                try:
                    result = self._restore(identifier)
                except RuntimeError as error:
                    # Only the native side's own refusal is the method's result:
                    # the DeltaFS-core CLI or the BranchFS daemon said no.
                    if not str(error).startswith(NATIVE_REFUSALS):
                        raise
                    from native_restore import NativeRestoreFailed
                    raise NativeRestoreFailed(self.system, error) from error
                if root_metadata(self.workspace) != expected_root:
                    raise RuntimeError('native restore workspace root metadata differs from checkpoint')
                self.emit('external-restore-completed', identifier=identifier, native=result)
                return dict(identifier=identifier, native=result, scope=self.scope, process_restore=False)
            except Exception as error:
                self.fenced = str(error)
                self.emit('external-native-fenced', identifier=identifier, error=str(error), uncertain_outcome=True)
                raise

    def start_proxy(self):
        # sockaddr_un is short; only this fresh owned directory is bound into
        # the worker. It remains as evidence after shutdown.
        self.control = Path(tempfile.mkdtemp(prefix='pi-fs-', dir='/tmp')).resolve()
        atomic_json(self.control / 'owner.json', dict(owner='agentsfs-pi-external-fs', output=str(self.output)))
        driver = self
        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                request = None
                self.request.settimeout(125)
                try:
                    raw = self.rfile.readline(65537)
                    if len(raw) > 65536 or not raw.endswith(b'\n'):
                        raise ValueError('invalid external native RPC framing')
                    request = json.loads(raw)
                    if request.get('token') != driver.token:
                        raise ValueError('external native RPC authority differs')
                    with driver.lock:
                        if request.get('op') == 'bash-started':
                            if not driver.container:
                                raise RuntimeError('native cgroup drain lacks a registered owned container')
                            from agentsfs.scope_proxy import PersistentScope
                            key = secrets.token_hex(16)
                            scope = PersistentScope(key, driver.container['name'], driver.workspace, driver.container_workspace,
                                                    driver.container['image'], driver.control)
                            driver.scopes[key] = scope
                            result = dict(ok=True, key=key, **scope.directive())
                        elif request.get('op') == 'bash-finished':
                            key = request.get('key')
                            if key not in driver.scopes:
                                raise ValueError('unknown external native cgroup scope')
                            result = dict(ok=True, receipt=driver._finish_scope(key))
                            driver.emit('external-bash-cgroup-drained', receipt=result['receipt'])
                        elif request.get('op') == 'tool-completed':
                            call = request.get('toolCallId')
                            if request.get('toolName') not in ('bash', 'write', 'edit') or not isinstance(call, str):
                                raise ValueError('external native RPC tool identity differs')
                            if driver.fenced or call in driver.completed_calls:
                                raise RuntimeError('external native run fenced or duplicate tool result')
                            driver.completed_calls.add(call)
                            driver.sequence += 1
                            point = driver.checkpoint('tool-' + str(driver.sequence).zfill(6))
                            result = dict(ok=True, toolCallId=call, checkpoint=point)
                        else:
                            raise ValueError('unsupported external native RPC operation')
                    self.wfile.write((json.dumps(result) + '\n').encode())
                except Exception as error:
                    if request and request.get('op') in ('bash-started', 'bash-finished'):
                        driver.fenced = driver.fenced or str(error)
                    self.wfile.write((json.dumps(dict(ok=False, error=str(error))) + '\n').encode())
        self.proxy = socketserver.ThreadingUnixStreamServer(str(self.control / 'socket'), Handler)
        self.proxy.daemon_threads = True
        os.chmod(self.control / 'socket', 0o600)
        self.proxy_thread = threading.Thread(target=self.proxy.serve_forever, daemon=True)
        self.proxy_thread.start()

    def bind_worker(self, container, image_id=None):
        actual = json.loads(subprocess.check_output(['docker', 'inspect', container], text=True, timeout=10))[0]
        if not actual.get('State', {}).get('Running') or (image_id and actual.get('Image') != image_id):
            raise RuntimeError('external worker image/running identity differs')
        if not self.events or actual.get('Config', {}).get('Labels', {}).get('agentsfs.pi.owner') != self.events.identity['runId']:
            raise RuntimeError('external worker lacks the exact trial ownership label')
        if not any(m.get('Source') == str(self.workspace) and m.get('Destination') == self.container_workspace for m in actual.get('Mounts', [])):
            raise RuntimeError('external worker mount identity differs')
        pid = actual['State']['Pid']
        start = int(Path('/proc', str(pid), 'stat').read_text().rsplit(')', 1)[1].split()[19])
        self.container = dict(name=container, id=actual['Id'], image=actual['Image'], pid=pid, start_ticks=start)
        self.emit('external-worker-bound', container=self.container)

    def worker_options(self):
        return dict(extensions=[str(self.root / 'benchmark/harness/methods/external_checkpoint.ts')],
                    processBoundary=dict(modulePath='/opt/agentsfs-pi/external/external_boundary.mjs', requireCgroupDrain=True))

    def environment(self):
        return dict(AGENTFS_EXTERNAL_FS_JSON=json.dumps(dict(socket='/external-fs/socket', token=self.token, system=self.system,
                                                             timeoutMs=int(self.boundary_save_bound_s * 1000))))

    def bind_mounts(self):
        return [(str(self.workspace), self.container_workspace, 'rw'), (str(self.control), '/external-fs', 'rw')]

    def _finish_scope(self, key):
        try:
            receipt = self.scopes[key].finish()
            if receipt.get('drained') is not True:
                raise RuntimeError('external native cgroup drain remains unproved')
        except Exception as error:
            self.fenced = self.fenced or str(error)
            raise
        self.scopes.pop(key)
        if not receipt.get('complete') and not drained_violation(receipt):
            self.fenced = self.fenced or 'native cgroup tool did not complete cleanly'
        return receipt

    def close_proxy(self):
        from resource_collection import close_runtime

        def join():
            self.proxy_thread.join(timeout=5)
            if self.proxy_thread.is_alive():
                raise RuntimeError('external native RPC server did not stop')
        def finish(key):
            # A scope still open at close never reached its tool boundary: unchanged, it fails.
            if not self._finish_scope(key).get('complete'):
                self.fenced = self.fenced or 'native cgroup tool did not complete cleanly'
                raise RuntimeError('native cgroup tool did not complete cleanly')
        def drain():
            with self.lock:
                receipt = close_runtime((('scope ' + key, lambda key=key: finish(key)) for key in list(self.scopes)))
            if receipt['errors']:
                error = RuntimeError('external cgroup cleanup failed: ' + '; '.join(
                    row['resource'] + ': ' + row['error'] for row in receipt['errors']))
                error.runtime_cleanup = receipt
                raise error
        operations = []
        if self.proxy:
            operations = [('RPC shutdown', self.proxy.shutdown), ('RPC server close', self.proxy.server_close),
                ('RPC thread', join)]
        rpc_operations = [name for name, _ in operations]
        receipt = close_runtime((*operations, ('scope drain', drain)))
        if all(name in receipt['completed_operations'] for name in rpc_operations):
            self.proxy = None
        if receipt['errors']:
            error = RuntimeError('external native cleanup failed: ' + '; '.join(
                row['resource'] + ': ' + row['error'] for row in receipt['errors']))
            error.runtime_cleanup = receipt
            raise error
