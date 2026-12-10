"""Durability of the resident RegenFS controller across one tool call.

A trace drives the real controller, checkpoint owner and resident save through
three exec calls against the fake evidence kernel. Every fsync, rename, unlink
and kernel call is a crash point. At each point three crash images are built:

* process: every write is visible (page cache survives a controller crash);
* system-min: only fsynced bytes and fsynced directory entries survive;
* system-meta: every entry survives, but unsynced bytes are lost.

Process images are replayed on the live kernel; system images on a fresh mount
session, as a guest crash leaves. A system-crash outcome must equal the outcome
of a fully durable image at some point since the last durable kernel effect
(checkpoint ioctl or policy migration): exactly what a write-through
controller could also leave. Published generations must stay restorable.
"""
import copy
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from test_agentfs_recovery_controller import RecoveryKernel

SCRIPTS = Path(__file__).resolve().parents[1] / 'vm-scripts'
IGNORED = {'service-events.jsonl'}  # Diagnostic append log, never recovery input.
# The owner's metrics publication, by its metrics worker off the tool path:
# kept out of the tool and save fsync budgets and protocols below.
METRICS = ('fsync:metrics', 'fsync:dir:native')


def start_owner(controller, mount):
    """The controller's part of an owner start, as serve() runs it: since
     its startup snapshot also reserves the first tool's scope ID."""
    controller.recover_mount(mount)
    controller.ensure_evidence(mount, reserve_scope=True)


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


READER = load('durability_metrics_reader', SCRIPTS / 'agentfs_checkpoint.py')


class TraceKernel(RecoveryKernel):
    """Evidence fake plus the routing table, policy epoch and disk migrations."""
    def __init__(self, session=91, epoch=1):
        super().__init__()
        self.session, self.epoch = session, epoch
        self.policy_epoch = 0
        self.rules = {}
        self.migrated = {}  # Durable: request ID -> destination owner.

    def call(self, args, mount=None, **kwargs):
        result = super().call(args, mount, **kwargs)
        if isinstance(result, dict) and 'session_id' in result:
            result['session_id'] = self.session
        return result

    def policy_status(self, mount=None):
        return dict(session_id=self.session, policy_epoch=self.policy_epoch,
                    nr_rules=len(self.rules), recovery_required=0, pending_entries=0)

    def batch(self, argv):
        entries, index = [], argv.index('--entry')
        while index < len(argv) and argv[index] == '--entry':
            operation, scope, path, _seq, _root, request = argv[index + 1:index + 7]
            entries.append((operation, scope.lstrip('-'), path, request))
            index += 7
        self.policy_epoch += 1
        results = []
        for operation, scope, path, request in entries:
            self.rules[path] = operation
            owner = 'sidecar' if operation == 'add' else 'upper'
            self.migrated[request] = owner
            record = self.records.get(path)
            if record is not None:
                record.update(routing_state=1 if operation == 'add' else 2,
                              physical_owner=2 if operation == 'add' else 1)
            results.append(dict(request_id=request, path=path, operation=operation, result=1))
        return dict(session_id=self.session, policy_epoch=self.policy_epoch,
                    migrated=sum(op == 'add' for op, *_ in entries), rejected=0, results=results)

    def recover(self, manifest, migrated):
        routes = manifest['committed_routes']
        results = [dict(path=r['path'], result='installed',
                        physical_owner='upper' if r['operation'] == 'pin' else r['owner'])
                   for r in routes]
        for intent in manifest['unresolved_intents']:
            moved = intent['request_id'] in migrated
            owner = ('sidecar' if intent['operation'] == 'add' else 'upper') if moved else \
                ('upper' if intent['operation'] == 'add' else 'sidecar')
            results.append(dict(path=intent['path'], physical_owner=owner,
                                result='destination_present' if moved else 'source_present'))
        self.policy_epoch = manifest['epoch'] + 1
        self.rules = {r['path']: r['operation'] for r in routes}
        # Moved intents become routes; an unmoved PIN keeps its ADD route.
        rules = len(routes) + sum(
            (intent['request_id'] in migrated) or intent['operation'] == 'pin'
            for intent in manifest['unresolved_intents'])
        return dict(session_id=self.session, policy_epoch=self.policy_epoch,
                    nr_rules=rules, results=results)

    def restore(self):
        """The persistent rewind: run-local routes go and a new observation epoch starts."""
        self.rules, self.policy_epoch = {}, 0
        self.epoch += 1
        self.status = self.scope = 0


class Recorder:
    """Durability model of the tracked trees, fed by os.fsync and renames."""
    def __init__(self, roots, on_point):
        self.roots = [Path(root) for root in roots]
        self.on_point = on_point
        self.content = {}   # inode -> bytes as of its last fsync
        self.entries = {}   # directory -> {name: (inode, is_dir)} as of its fsync
        self.held = []      # Replaced/unlinked inodes stay allocated, never reused.
        self.fsyncs = []    # (category, phase, call)
        self.phase = self.call = None
        self.lock = threading.RLock()
        self.real = dict(fsync=os.fsync, replace=os.replace, unlink=os.unlink)

    def tracked(self, path):
        path = Path(path)
        return any(path == root or root in path.parents for root in self.roots)

    @staticmethod
    def listing(directory):
        result = {}
        for entry in os.scandir(directory):
            if entry.name not in IGNORED:
                result[entry.name] = (entry.inode(), entry.is_dir(follow_symlinks=False))
        return result

    def baseline(self):
        for root in self.roots:
            for directory, _dirs, files in os.walk(root):
                self.entries[directory] = self.listing(directory)
                for name in files:
                    path = Path(directory, name)
                    self.content[os.lstat(path).st_ino] = path.read_bytes()

    def category(self, path, is_dir):
        name = Path(path).name
        if is_dir:
            return 'dir:' + name
        if name == 'controller.tmp':
            return 'state'
        if name == 'controller.journal':
            return 'journal'
        if name.startswith('.scope-'):
            return 'observation'
        if Path(path).parent.name == 'generations':
            return 'manifest'
        if name.startswith('service-completion'):
            return 'completion'
        if name.startswith('..agentfs-state'):
            return 'pointer'
        if name in ('metrics.jsonl',) or name.startswith('.metrics.json.') or Path(path).parent.name == 'native':
            return 'metrics'
        return 'other:' + name

    def fsync(self, fd):
        with self.lock:
            path = os.readlink(f'/proc/self/fd/{fd}').removesuffix(' (deleted)')
            is_dir = stat.S_ISDIR(os.fstat(fd).st_mode)
            if self.tracked(path):
                self.on_point('fsync:' + self.category(path, is_dir))
            self.real['fsync'](fd)
            if not self.tracked(path):
                return  # Metrics JSON: written by the metrics worker, off the tool path.
            self.fsyncs.append((self.category(path, is_dir), self.phase, self.call))
            if is_dir:
                self.entries[path] = self.listing(path)
            else:
                with open(f'/proc/self/fd/{fd}', 'rb') as stream:
                    self.content[os.fstat(fd).st_ino] = stream.read()

    def hold(self, path):
        try:
            if self.tracked(path) and stat.S_ISREG(os.lstat(path).st_mode):
                self.held.append(os.open(path, os.O_RDONLY))
        except FileNotFoundError:
            pass

    def replace(self, source, target, **kwargs):
        with self.lock:
            if not kwargs and self.tracked(target):
                self.on_point('replace:' + Path(target).name)
                self.hold(target)
            return self.real['replace'](source, target, **kwargs)

    def unlink(self, path, **kwargs):
        with self.lock:
            if not kwargs and self.tracked(path):
                self.on_point('unlink:' + Path(path).name)
                self.hold(path)
            return self.real['unlink'](path, **kwargs)

    def patches(self):
        return [mock.patch.object(os, 'fsync', self.fsync),
                mock.patch.object(os, 'fdatasync', self.fsync),  # file data, as fsync models it
                mock.patch.object(os, 'replace', self.replace),
                mock.patch.object(os, 'unlink', self.unlink)]

    def image(self, mode):
        """Return {relative path: bytes} for one crash model."""
        result = {}

        def visit(root, directory, durable_entries):
            entries = durable_entries if durable_entries is not None else self.listing(directory)
            for name, (inode, is_dir) in sorted(entries.items()):
                path = Path(directory, name)
                if is_dir:
                    child = self.entries.get(str(path), {}) if mode == 'system-min' else None
                    if mode != 'system-min' and not path.is_dir():
                        continue
                    visit(root, path, child)
                    continue
                relative = str(path.relative_to(root.parent))
                if mode == 'process':
                    result[relative] = path.read_bytes() if path.exists() else b''
                else:
                    result[relative] = self.content.get(inode, b'')
        for root in self.roots:
            visit(root, root, self.entries.get(str(root), {}) if mode == 'system-min' else None)
        return result

    def close(self):
        for fd in self.held:
            os.close(fd)
        self.held.clear()


class Trace:
    """Three exec calls through the real owner, controller and resident save."""
    SESSION = 'agent:main:main'
    CALLS = (None, None, 'build/out.o')  # Mutation per call; the last one is admitted.

    def __init__(self, root):
        self.root = Path(root)
        self.m = load('durability_controller_%x' % id(self), SCRIPTS / 'agentfs-sidecar-controller.py')
        self.service = load('durability_service_%x' % id(self), SCRIPTS / 'agentfs_controller_service.py')
        self.save_module = load('durability_checkpoint_%x' % id(self), SCRIPTS / 'agentfs_checkpoint.py')
        self.points = []
        self.effects = self.durable_effects = 0
        self.completed = []  # (generation, committed routes) once each save completed

    # Fixture -----------------------------------------------------------------
    def fixture(self):
        root = self.root
        self.state, self.base, self.mount = root / 'state', root / 'base', root / 'mount'
        # The owner's metrics, as adapter_agentsfs prepares them: a crash image holds them too.
        self.native = root / 'native'
        self.metrics = self.native / 'metrics.json'
        self.native.mkdir()
        self.metrics.write_text('{}\n')
        self.proc, self.cgroups, self.control = root / 'proc', root / 'cgroups', root / 'control'
        for directory in (self.state, self.base / 'u0'):
            directory.mkdir(parents=True)
        (self.base / '.agentfs-state').write_text(str(self.base / 'u0') + '\n')
        self.container = dict(
            Id='container-one', Image='sha256:test', State=dict(Pid=123, StartedAt='first-start'),
            HostConfig=dict(ReadonlyRootfs=True, Tmpfs={}),
            Config=dict(Env=['PATH=/usr/bin'], Labels={'openclaw.sessionKey': self.SESSION,
                                                        'agentsfs.runId': 'run'}),
            Mounts=[dict(Type='bind', Source=os.path.realpath(self.mount), Destination='/app',
                         RW=True, Propagation='rprivate')])
        self.env = {'AGENTFS_MNT': str(self.mount),
                    'AGENTFS_EXPECTED_IMAGE_ID': 'sha256:test', 'AGENTFS_CONTROLLER_RUN_ID': 'run',
                    'AGENTFS_CHECKPOINT_SIZE_METRICS': '0', 'AGENTFS_POLICY_TOOL': 'agentfs-policy'}
        for directory in (self.mount, self.control, self.cgroups / 'docker/sandbox'):
            directory.mkdir(parents=True)
        (self.cgroups / 'docker/sandbox/cgroup.procs').write_text('123\n')
        proc = self.proc / '123'
        (proc / 'ns').mkdir(parents=True)
        (proc / 'ns/mnt').touch()
        (proc / 'root/usr/bin').mkdir(parents=True)
        for name in ('make', 'gcc', 'as'):
            executable = proc / 'root/usr/bin' / name
            executable.write_bytes(b'fixture executable')
            executable.chmod(0o755)
        (proc / 'stat').write_text('123 (container init) ' + ' '.join(['0'] * 19 + ['100']))
        (proc / 'status').write_text('Name:\tinit\nNSpid:\t123\n')
        (proc / 'cgroup').write_text('0::/docker/sandbox\n')
        (proc / 'mountinfo').write_text('42 1 0:99 / /app rw - overlay overlay rw,upperdir=/u0\n')

    def controller(self, state, kernel, *, resident=True):
        c = self.m.Controller(state, mode='dynamic', resident=resident,
                              proc_root=self.proc, cgroup_root=self.cgroups,
                              scope_control_root=self.control)
        c._evidence_call = self.kernel_call(kernel)
        c._policy_status = lambda mount: kernel.policy_status()
        c._inspect_container = lambda name: copy.deepcopy(self.container)
        return c

    def kernel_call(self, kernel):
        def call(args, mount=None, **kwargs):
            if kernel is not self.kernel:  # A recovery's own kernel is not traced.
                return kernel.call(args, mount, **kwargs)
            return self.effect('kernel:' + args[0], lambda: kernel.call(args, mount, **kwargs))
        return call

    def effect(self, label, operation, *, durable=False):
        """Crash points just before and just after one kernel effect."""
        self.point(label)
        try:
            return operation()
        finally:
            self.effects += 1
            self.durable_effects += durable
            self.point('after:' + label)

    def run_tool(self, kernel):
        def run(args, **kwargs):
            if args[0] == 'agentfs-checkpoint':
                generation = len(kernel.snapshots) + 1
                self.effect('kernel:checkpoint', lambda: kernel.publish(generation), durable=True)
                return subprocess.CompletedProcess(args, 0, f'{generation}\n', '')
            if args[:2] == ['agentfs-policy', 'batch']:
                result = self.effect('kernel:batch', lambda: kernel.batch(args), durable=True)
                return subprocess.CompletedProcess(args, 0, json.dumps(result), '')
            raise AssertionError(f'unexpected tool {args}')
        return run

    # Points ------------------------------------------------------------------
    def point(self, label):
        if self.recorder is None:
            return
        with self.recorder.lock:
            self.points.append(dict(
                index=len(self.points), label=label, phase=self.recorder.phase,
                effects=self.effects, durable_effects=self.durable_effects,
                completed=list(self.completed), kernel=copy.deepcopy(self.kernel),
                images={mode: self.recorder.image(mode)
                        for mode in ('process', 'system-min', 'system-meta')}))

    def phase(self, name):
        self.recorder.phase = name

    # Run ---------------------------------------------------------------------
    def run(self):
        self.recorder = None
        self.fixture()
        self.kernel = TraceKernel()
        with mock.patch.dict(os.environ, self.env):
            self.c = self.controller(self.state, self.kernel)
            self.c.ensure_mount_session = lambda mount: True
            # The trace attaches synchronously, in place of the resident worker thread.
            self.c._start_attach_worker = lambda call_id: None
            start_owner(self.c, str(self.mount))
            self.checkpoint = self.save_module.ResidentCheckpoint(
                self.c, self.base, self.mount, self.metrics, timeout=30,
                checkpoint_tool='agentfs-checkpoint', policy_tool='agentfs-policy')
            self.checkpoint._run = self.run_tool(self.kernel)
            self.owner = self.service.CheckpointOwner(self.c, self.checkpoint, self.state, 'run', 30)
            self.owner.prefetch_stop.set()
            self.owner.prefetcher.join(5)
            try:
                self.request('register_incarnation', session_id=self.SESSION, spawner_session_id=None,
                             container_name='sandbox', workspace_root=str(self.mount),
                             container_workspace='/app')
                self.recorder = Recorder([self.state, self.base, self.native], self.point)
                self.recorder.baseline()
                patches = self.recorder.patches()
                for patch in patches:
                    patch.start()
                try:
                    self.wrap_phases()
                    for index, mutate in enumerate(self.CALLS, 1):
                        self.call(f'call-{index}', mutate)
                    self.after_calls()
                finally:
                    for patch in reversed(patches):
                        patch.stop()
                self.point('end')
            finally:
                self.owner.close()
                if self.recorder is not None:
                    self.recorder.close()
        return self

    def after_calls(self):
        """Extension point inside the recorded window, after the last call."""

    def recover_tool(self, kernel, migrated, *, traced=False):
        """`agentfs-policy recover` on one kernel; traced, it is a durable effect."""
        def run(args, **kwargs):
            if args[:2] != ['agentfs-policy', 'recover']:
                raise AssertionError(f'unexpected recovery tool {args}')
            manifest = json.loads(Path(args[args.index('--manifest') + 1]).read_text())
            operation = lambda: kernel.recover(manifest, migrated)
            result = self.effect('kernel:recover', operation, durable=True) if traced else operation()
            return subprocess.CompletedProcess(args, 0, json.dumps(result), '')
        return run

    def wrap_phases(self):
        end, save = self.c.observe_tool_end, self.checkpoint.save

        def observe_tool_end(*args, **kwargs):
            self.phase('tool_end')
            return end(*args, **kwargs)

        def checkpoint_save(*args, **kwargs):
            self.phase('save')
            return save(*args, **kwargs)
        self.c.observe_tool_end = observe_tool_end
        self.checkpoint.save = checkpoint_save

    def request(self, op, **data):
        result = self.owner.request(dict(v=1, run_id='run', op=op, **data))
        self.point('rpc:' + op)
        return result

    def call(self, call_id, mutate):
        self.recorder.call = call_id
        self.phase('tool_start')
        result = self.request('tool_start', call_id=call_id, tool_name='exec',
                              params={'command': 'make'}, workspace_root=str(self.mount),
                              container_workspace='/app', sandbox_container='sandbox',
                              session_id=self.SESSION)
        directive = result['directive']
        self.phase('attach')
        (self.control / directive['scope_control_key'] / 'pid').write_text(
            '123 ' + directive['scope_control_token'] + '\n')
        if not self.c.attach_tool_scope(call_id, timeout_ms=2000):
            raise AssertionError('scope attach failed')
        self.phase('tool')
        if mutate:
            self.kernel.mutate(mutate)
        observation = json.loads(self.c._scope_path(call_id).read_text())
        (self.cgroups / observation['scope_cgroup_relative'] / 'cgroup.procs').write_text('')
        self.phase('tool_end')
        self.request('tool_end', call_id=call_id, tool_name='exec', success=True, exit_code=0)
        status = self.request('flush')
        if self.owner.failure:
            raise AssertionError(self.owner.failure)
        generation = len(self.kernel.snapshots)
        manifest = json.loads((self.state / 'generations' / f'{generation}.json').read_text())
        self.completed.append((generation, manifest['committed_routes']))
        self.phase(None)
        self.point('completed')
        return status

    def fsync_counts(self, call=None):
        counts = {}
        for category, phase, owner in self.recorder.fsyncs:
            if call is not None and owner != call or 'fsync:' + category in METRICS:
                continue
            counts.setdefault(phase, {}).setdefault(category, 0)
            counts[phase][category] += 1
        return counts


def write_image(image, root):
    for relative, data in image.items():
        path = Path(root, relative)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    (Path(root) / 'state').mkdir(parents=True, exist_ok=True)


def normalized_state(path):
    try:
        state = json.loads(Path(path).read_text())
    except (OSError, ValueError) as error:
        return {'unreadable': type(error).__name__}
    for field in ('controller_analysis_ns_total', 'controller_analysis_ns_max'):
        state.get('telemetry', {}).pop(field, None)
    return state


def recover(trace, point, image, kernel_mode, *, replayed=False):
    """Restart the owner on one crash image as serve() does; return its outcome.

    ``live`` keeps the mount (controller process crash); ``fresh`` is the new
    random session and empty in-memory evidence a guest crash leaves.
    """
    with tempfile.TemporaryDirectory(dir=trace.root) as directory:
        write_image(point['images'][image], directory)
        state = Path(directory) / 'state'
        if kernel_mode == 'live':
            kernel = copy.deepcopy(point['kernel'])
        else:
            kernel = TraceKernel(session=92, epoch=7)
        migrated = point['kernel'].migrated
        calls = len(kernel.calls)
        outcome = {}
        with mock.patch.dict(os.environ, trace.env):
            try:
                stage = 'load'
                if replayed:
                    outcome['replayed'] = replayed_state(trace, state)
                c = trace.controller(state, kernel)

                run = trace.recover_tool(kernel, migrated)
                with mock.patch.object(trace.m.subprocess, 'run', side_effect=run):
                    stage = 'owner_start'
                    start_owner(c, str(trace.mount))
                stage = 'recovered'
                outcome['manifest'] = c.recovery_manifest()
                outcome['pending'] = [c.pending_boundary_generation, c.pending_restore_generation]
                outcome['sealed'] = c.sealed_scope
            except Exception as error:  # Equal failures are equal outcomes.
                outcome['error'] = [stage, type(error).__name__, str(error)]
        outcome['kernel_calls'] = [args[0] for args in kernel.calls[calls:]]
        outcome['state'] = normalized_state(state / 'controller.json')
        outcome['markers'] = sorted(p.name for p in state.glob('scope-*.json'))
        outcome['metrics'] = metrics_view(Path(directory) / 'native/metrics.json')
        return json.dumps(outcome, sort_keys=True, default=str)


def metrics_view(path):
    """The checkpoints a reader of the owner's metrics sees on an image (index,
    generation, success); their timings differ from run to run."""
    try:
        events = READER.read_metrics(path).get('checkpoint_events', [])
    except (OSError, ValueError) as error:
        return ['unreadable', type(error).__name__]
    return [[event.get('index'), event.get('generation'), event.get('hot_success')] for event in events]


def restorable(trace, point, mode, generation, routes):
    """A published generation can still begin its restore from this image."""
    with tempfile.TemporaryDirectory(dir=trace.root) as directory:
        write_image(point['images'][mode], directory)
        pointer = Path(point['images'][mode].get('base/.agentfs-state', b'').decode().strip())
        if pointer.parent != trace.base or int(pointer.name[1:] or -1) < generation:
            return 'pointer %r' % str(pointer)  # Upper u<g> is published by generation g.
        with mock.patch.dict(os.environ, trace.env):
            try:
                c = trace.controller(Path(directory) / 'state', TraceKernel(session=92))
                manifest = c.begin_restore(generation)
            except Exception as error:
                return f'{type(error).__name__}: {error}'
        return None if manifest['committed_routes'] == routes else 'routes differ'


def system_outcomes(trace, points=None, recover_fn=recover):
    """Per point: write-through reference and both system-crash outcomes."""
    return [dict(point=point, write_through=recover_fn(trace, point, 'process', 'fresh'),
                 **{mode: recover_fn(trace, point, mode, 'fresh')
                    for mode in ('system-min', 'system-meta')})
            for point in (trace.points if points is None else points)]


def system_violations(trace, outcomes=None, generations=None):
    """System-crash outcomes no write-through crash since the last durable effect has.

    ``generations`` limits the restorability check (default: every completed one).
    """
    reference = {}
    violations = []
    for row in outcomes or system_outcomes(trace):
        point = row['point']
        window = reference.setdefault(point['durable_effects'], set())
        window.add(row['write_through'])
        for mode in ('system-min', 'system-meta'):
            if row[mode] not in window:
                violations.append((point['index'], point['label'], mode, row[mode]))
            for generation, routes in point['completed']:
                if generations is not None and generation not in generations:
                    continue
                problem = restorable(trace, point, mode, generation, routes)
                if problem:
                    violations.append((point['index'], point['label'], mode, generation, problem))
    return violations


def per_call(counts):
    return {phase: sum(categories.values()) for phase, categories in counts.items() if phase}


BARRIERS = ('kernel:scope-begin', 'kernel:scope-end', 'kernel:batch', 'kernel:checkpoint',
            'kernel:boundary-ack', 'kernel:scope-ack')


class ControllerDurabilityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.trace = Trace(cls.tmp.name).run()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def protocol(self, call):
        """Every fsync and ordering-relevant kernel effect of one call, in order."""
        labels, active = [], False
        for point in self.trace.points:
            if point['label'] == 'completed':
                active = len(point['completed']) == call - 1
                if len(point['completed']) == call:
                    return labels
            elif active and (point['label'].startswith('fsync:') or point['label'] in BARRIERS) and point['label'] not in METRICS:
                labels.append(point['label'].split(':', 1)[1])
        return labels

    def test_exec_call_fsync_budget(self):
        # The write-through controller spent, on this trace, 40 fsyncs per call:
        # tool_start 13 (marker 8), scope attach 2, tool_end 10 (marker 4) and
        # save 15 (pointer 2, completion 2); 44 with an ADD batch (save 19).
        #  17 (tool_start 4, tool_end 4, save 9). The previous ACK
        # snapshot now reserves the scope ID, so tool start, on the agent's
        # critical path, does not commit one (4 -> 2) and the save ends with
        # its last snapshot committed (9 -> 10). The scope-begin audit record
        # is fsynced by tool end's first snapshot and the snapshot after it is
        # gone (tool_start 2 -> 0, tool_end 4 -> 5).
        #  the owner's startup snapshot reserves the first call's
        # scope ID too, so the first call's tool start commits none (2 -> 0).
        self.assertNotIn('tool_start', per_call(self.trace.fsync_counts('call-1')))
        self.assertEqual(per_call(self.trace.fsync_counts('call-2')),
                         {'tool_end': 5, 'save': 10})
        self.assertEqual(per_call(self.trace.fsync_counts('call-3')),
                         {'tool_end': 5, 'save': 14})
        categories = {name for phase in self.trace.fsync_counts().values() for name in phase}
        self.assertFalse(categories & {'observation', 'completion'})

    def test_durability_barriers_keep_their_order(self):
        self.assertEqual(self.protocol(2), [
            # Scope ID committed by call 1's ACK snapshot; its audit record is
            # committed with tool end's first snapshot.
            'scope-begin',
            # Seal, then tool end's committed snapshot before the checkpoint.
            'scope-end', 'journal', 'state', 'journal', 'state', 'dir:state', 'checkpoint',
            # Pointer and generation manifest, then the ACK snapshot (with the
            # next scope ID), then ACKs and the committed boundary snapshot.
            'pointer', 'dir:base', 'manifest', 'dir:generations', 'journal', 'state',
            'dir:state', 'boundary-ack', 'scope-ack', 'journal', 'state', 'dir:state'])
        routed = self.protocol(3)
        batch = routed.index('batch')
        self.assertEqual(routed[batch - 1:batch + 5],
                         ['journal', 'batch', 'journal', 'state', 'dir:state', 'checkpoint'])

    def test_every_system_crash_image_recovers_like_a_write_through_crash(self):
        self.assertGreater(len(self.trace.points), 150)
        self.assertEqual(system_violations(self.trace), [])

    def test_process_crash_images_load_and_recover_on_the_live_kernel(self):
        failures = []
        for point in self.trace.points:
            outcome = json.loads(recover(self.trace, point, 'process', 'live'))
            if 'error' in outcome:
                failures.append((point['index'], point['label'], outcome['error']))
        self.assertEqual(failures, [])

    def test_a_restarted_controller_never_reuses_a_begun_scope_id(self):
        # A controller crash keeps the kernel session, which refuses a scope
        # ID at or below the last one begun (ESTALE). A restarted owner holds
        # no reservation and allocates past its durable high-water mark.
        begun = []
        for point in self.trace.points:
            with tempfile.TemporaryDirectory(dir=self.trace.root) as directory:
                write_image(point['images']['process'], directory)
                with mock.patch.dict(os.environ, self.trace.env):
                    c = self.trace.controller(Path(directory) / 'state', copy.deepcopy(point['kernel']))
                if point['kernel'].scope >= c.next_scope_id + 1:
                    begun.append((point['index'], point['label'], point['kernel'].scope, c.next_scope_id))
        self.assertEqual(begun, [])
        self.assertEqual(self.trace.kernel.scope, 3)

    def test_trace_publishes_three_generations_and_one_route(self):
        completed = [p for p in self.trace.points if p['label'] == 'completed']
        self.assertEqual([len(p['completed']) for p in completed], [1, 2, 3])
        routes = completed[-1]['completed'][-1][1]
        self.assertEqual([(r['operation'], r['path']) for r in routes], [('add', 'build/out.o')])



class RestoreTrace(Trace):
    """The three calls, then `agentfs-managed restore` of generation 2, in process.

    The owner stops first, as the adapter requires. One non-resident Controller
    opened on the state directory runs restore-begin, the persistent rewind and
    the generation recovery in managed's order; the rewind and the policy
    recovery are the durable kernel effects of this window.
    """
    TARGET = 2

    def after_calls(self):
        self.owner.close()
        self.restore_from = len(self.points)
        self.recorder.call, self.recorder.phase = 'restore', 'restore'
        c = self.controller(self.state, self.kernel, resident=False)
        c.begin_restore(self.TARGET)
        self.effect('kernel:restore', self.kernel.restore, durable=True)
        with mock.patch.object(self.m.subprocess, 'run',
                               side_effect=self.recover_tool(self.kernel, self.kernel.migrated, traced=True)):
            c.recover_mount(str(self.mount), generation=self.TARGET)
        self.restored = c.recovery_manifest()
        self.recorder.phase = None
        self.point('restored')

    def window(self):
        """Every point since the last durable effect before the restore."""
        start = self.points[self.restore_from]['durable_effects']
        return [point for point in self.points if point['durable_effects'] >= start]


class RestartTrace(RestoreTrace):
    """The restore, then the owner's restart as serve() runs it, its bridge's
    registration and the first tool after the restore (an exec or a write)."""

    def __init__(self, root, *, first='exec'):
        super().__init__(root)
        self.first = first

    def after_calls(self):
        super().after_calls()
        self.restart_from = len(self.points)
        self.recorder.call, self.recorder.phase = 'restart', 'owner_start'
        c = self.controller(self.state, self.kernel)
        c.ensure_mount_session = lambda mount: True
        c._start_attach_worker = lambda call_id: None
        start_owner(c, str(self.mount))
        checkpoint = self.save_module.ResidentCheckpoint(
            c, self.base, self.mount, self.metrics, timeout=30,
            checkpoint_tool='agentfs-checkpoint', policy_tool='agentfs-policy')
        checkpoint._run = self.run_tool(self.kernel)
        owner = self.service.CheckpointOwner(c, checkpoint, self.state, 'run', 30)
        owner.prefetch_stop.set()
        owner.prefetcher.join(5)
        self.c, self.checkpoint, self.owner = c, checkpoint, owner
        self.wrap_phases()
        self.recorder.phase = 'register'
        self.request('register_incarnation', session_id=self.SESSION, spawner_session_id=None,
                     container_name='sandbox', workspace_root=str(self.mount), container_workspace='/app')
        self.recorder.phase = None
        self.point('restarted')
        if self.first == 'exec':
            self.call('call-4', None)
        else:
            self.write('call-4')

    def write(self, call_id):
        self.recorder.call = call_id
        self.phase('tool_start')
        self.request('tool_start', call_id=call_id, tool_name='write', params={'path': 'notes.txt'},
                     workspace_root=str(self.mount), container_workspace='/app', sandbox_container='sandbox',
                     session_id=self.SESSION)
        self.phase('tool')
        self.kernel.mutate('notes.txt', producer=False)
        self.phase('tool_end')
        self.request('tool_end', call_id=call_id, tool_name='write', success=True)
        self.request('flush')
        if self.owner.failure:
            raise AssertionError(self.owner.failure)
        generation = len(self.kernel.snapshots)
        manifest = json.loads((self.state / 'generations' / f'{generation}.json').read_text())
        self.completed.append((generation, manifest['committed_routes']))
        self.phase(None)
        self.point('completed')

    def window(self):
        """Every point since the last durable effect before the restart."""
        start = self.points[self.restart_from]['durable_effects']
        return [point for point in self.points if point['durable_effects'] >= start]


def replayed_state(trace, state):
    """The snapshot a restarted controller holds after replay, written to a copy."""
    with tempfile.TemporaryDirectory(dir=trace.root) as directory:
        copy_dir = Path(directory) / 'state'
        shutil.copytree(state, copy_dir)
        with mock.patch.dict(os.environ, trace.env):
            c = trace.controller(copy_dir, TraceKernel(), resident=False)
            c._save(durable=False)
        return normalized_state(copy_dir / 'controller.json')


def recover_restore(trace, point, image, kernel_mode, *, replayed=False):
    """Restart after a crash in the restore window as the harness does.

    A pending restore is run again with managed's calls (restore-begin of the
    same generation is idempotent), then the owner starts. A guest crash keeps
    the published layers on disk, so a fresh kernel still knows their snapshots.
    """
    with tempfile.TemporaryDirectory(dir=trace.root) as directory:
        write_image(point['images'][image], directory)
        state = Path(directory) / 'state'
        if kernel_mode == 'live':
            kernel = copy.deepcopy(point['kernel'])
        else:
            kernel = TraceKernel(session=92, epoch=7)
            kernel.snapshots = copy.deepcopy(point['kernel'].snapshots)
        run = trace.recover_tool(kernel, point['kernel'].migrated)
        calls = len(kernel.calls)
        outcome = {}
        with mock.patch.dict(os.environ, trace.env), \
                mock.patch.object(trace.m.subprocess, 'run', side_effect=run):
            try:
                stage = 'load'
                if replayed:
                    outcome['replayed'] = replayed_state(trace, state)
                c = trace.controller(state, kernel, resident=False)
                if c.pending_restore_generation is not None:
                    stage = 'restore'
                    generation = c.pending_restore_generation
                    c.begin_restore(generation)
                    kernel.restore()
                    c.recover_mount(str(trace.mount), generation=generation)
                stage = 'owner'
                owner = trace.controller(state, kernel)
                start_owner(owner, str(trace.mount))
                stage = 'recovered'
                outcome['manifest'] = owner.recovery_manifest()
                outcome['pending'] = [owner.pending_boundary_generation, owner.pending_restore_generation]
                outcome['sealed'] = owner.sealed_scope
            except Exception as error:  # Equal failures are equal outcomes.
                outcome['error'] = [stage, type(error).__name__, str(error)]
        outcome['kernel_calls'] = [args[0] for args in kernel.calls[calls:]]
        outcome['state'] = normalized_state(state / 'controller.json')
        outcome['markers'] = sorted(p.name for p in state.glob('scope-*.json'))
        outcome['metrics'] = metrics_view(Path(directory) / 'native/metrics.json')
        return json.dumps(outcome, sort_keys=True, default=str)


class RestoreDurabilityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.trace = RestoreTrace(cls.tmp.name).run()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def restore_protocol(self):
        points = self.trace.points[self.trace.restore_from:]
        return [p['label'].split(':', 1)[1] for p in points
                if (p['label'].startswith('fsync:') or p['label'] in ('kernel:restore', 'kernel:recover')) and p['label'] not in METRICS]

    def test_restore_fsyncs_only_what_its_recovery_reads(self):
        # In two controller processes the restore made 12 fsyncs: restore-begin
        # journal, state, dir; recover's repeated state and dir, the routing
        # manifest handed to the policy CLI, journal, state, dir, the import
        # baseline journal, state, dir. One process does not repeat a snapshot
        # it wrote; the manifest is read once from the page cache; the routing
        # snapshot's rename commits with the import's final snapshot.
        self.assertEqual(self.restore_protocol(), [
            'journal', 'state', 'dir:state', 'restore', 'recover', 'journal', 'state',
            'journal', 'state', 'dir:state'])

    def test_restore_reaches_the_target_generation_routes(self):
        manifest = json.loads((self.trace.state / 'generations' / '2.json').read_text())
        self.assertEqual(self.trace.restored['committed_routes'], manifest['committed_routes'])
        self.assertTrue(self.trace.restored['complete'])

    def test_every_system_crash_image_in_the_restore_recovers_like_a_write_through_crash(self):
        window = self.trace.window()
        self.assertGreater(len(window), 20)
        outcomes = system_outcomes(self.trace, window, recover_restore)
        self.assertEqual(system_violations(self.trace, outcomes, {RestoreTrace.TARGET}), [])

    def test_process_crash_images_in_the_restore_recover_on_the_live_kernel(self):
        failures = []
        for point in self.trace.window():
            outcome = json.loads(recover_restore(self.trace, point, 'process', 'live'))
            if 'error' in outcome:
                failures.append((point['index'], point['label'], outcome['error']))
        self.assertEqual(failures, [])


class RestartDurabilityTests(unittest.TestCase):
    """: the owner restarted after a restore, then the first tool."""
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = Path(cls.tmp.name)
        cls.traces = {}
        for first in ('exec', 'write'):
            (root / first).mkdir()
            cls.traces[first] = RestartTrace(root / first, first=first).run()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_the_first_tool_start_after_a_restore_commits_nothing(self):
        # Its scope ID comes reserved by the owner's startup snapshot, and the
        # cold incarnation's revalidation (manifest, journal, snapshot) is done
        # at the bridge's registration, inside the restore's resumption.
        for first, trace in self.traces.items():
            with self.subTest(first=first):
                self.assertNotIn('tool_start', trace.fsync_counts('call-4'))
                self.assertEqual(trace.fsync_counts('restart').get('register'),
                                 {'journal': 1, 'state': 1, 'dir:state': 1})

    def test_a_crash_after_the_restore_with_the_journal_unsealed_recovers_every_save(self):
        # f4: the stopped owner leaves the metrics journal for its
        # successor; the restarted owner appends to it. A crash in between, or
        # after the next save, recovers every checkpoint a reader saw before.
        trace = self.traces['exec']
        restored = next(point for point in trace.points if point['label'] == 'restored')
        image = restored['images']['process']
        self.assertIn('native/metrics.jsonl', image)
        self.assertEqual(image['native/metrics.json'], b'{}\n')
        for mode in ('process', 'system-min', 'system-meta'):
            outcome = json.loads(recover_restore(trace, restored, mode, 'fresh'))
            self.assertEqual([row[:2] for row in outcome['metrics']], [[1, 1], [2, 2], [3, 3]], mode)
        last = trace.points[-1]
        self.assertEqual([row[:2] for row in metrics_view(trace.metrics)], [[1, 1], [2, 2], [3, 3], [4, 4]])
        self.assertEqual(json.loads(recover_restore(trace, last, 'system-min', 'fresh'))['metrics'][-1][:2], [4, 4])

    def test_the_startup_reservation_adds_no_fsync_to_the_owner_start(self):
        trace = self.traces['exec']
        point = trace.points[trace.restart_from]
        counts = {}
        for reserve in (False, True):
            with tempfile.TemporaryDirectory(dir=trace.root) as directory:
                write_image(point['images']['process'], directory)
                synced = []
                with mock.patch.dict(os.environ, trace.env), \
                        mock.patch.object(os, 'fsync', side_effect=lambda fd: synced.append(fd)):
                    c = trace.controller(Path(directory) / 'state', copy.deepcopy(point['kernel']))
                    c.recover_mount(str(trace.mount))
                    c.ensure_evidence(str(trace.mount), reserve_scope=reserve)
                counts[reserve] = (len(synced), c.next_scope_id, c._reserved_scope_id)
        self.assertEqual(counts[True][0], counts[False][0])
        self.assertEqual(counts[True][1:], (counts[False][1] + 1, counts[False][1] + 1))
        self.assertIsNone(counts[False][2])

    def test_every_system_crash_image_of_the_restart_recovers_like_a_write_through_crash(self):
        for first, trace in self.traces.items():
            with self.subTest(first=first):
                window = trace.window()
                self.assertGreater(len(window), 10)
                outcomes = system_outcomes(trace, window, recover_restore)
                self.assertEqual(system_violations(trace, outcomes, {RestoreTrace.TARGET}), [])

    def test_process_crash_images_of_the_restart_recover_on_the_live_kernel(self):
        for first, trace in self.traces.items():
            failures = []
            for point in trace.window():
                outcome = json.loads(recover_restore(trace, point, 'process', 'live'))
                if 'error' in outcome:
                    failures.append((point['index'], point['label'], outcome['error']))
            self.assertEqual(failures, [], first)

    def test_an_owner_restarted_from_any_crash_image_never_reuses_a_begun_scope_id(self):
        # The kernel refuses a scope ID at or below the last one begun. An owner
        # started on any image of the window allocates its first ID past it,
        # with the startup reservation as without it.
        trace = self.traces['exec']
        begun = []
        for point in trace.points[trace.restart_from:]:  # the restore completed
            with tempfile.TemporaryDirectory(dir=trace.root) as directory:
                write_image(point['images']['process'], directory)
                kernel = copy.deepcopy(point['kernel'])
                with mock.patch.dict(os.environ, trace.env), \
                        mock.patch.object(trace.m.subprocess, 'run', side_effect=trace.recover_tool(kernel, kernel.migrated)):
                    c = trace.controller(Path(directory) / 'state', kernel)
                    start_owner(c, str(trace.mount))
                    first = c._allocate_scope_id()
                if first <= point['kernel'].scope:
                    begun.append((point['index'], point['label'], point['kernel'].scope, first))
        self.assertEqual(begun, [])
        self.assertGreater(trace.kernel.scope, 0)


if __name__ == '__main__':
    unittest.main()
