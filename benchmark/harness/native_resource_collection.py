"""Read-only accounting for actual CRAB/runc task cgroups and restore segments."""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import stat
import sys
import threading
import time

from events import atomic_json
from resource_collection import original_sampler

COUNTERS = ('cpu_usage_usec', 'cpu_user_usec', 'cpu_system_usec', 'memory_peak_bytes')
CPU_FIELDS = {'cpu_seconds': 'cpu_usage_usec', 'cpu_user_seconds': 'cpu_user_usec',
              'cpu_system_seconds': 'cpu_system_usec'}
SCOPE = 'native runc task cgroup including descendants and transient native checkpoint/CRIU helpers; not pure agent CPU'


def observed_cgroup_mount(cgroups, mountinfo):
    matches = []
    for line in mountinfo.read_text().splitlines():
        before, separator, after = line.partition(' - ')
        fields, filesystem = before.split(), after.split()
        if not separator or len(fields) < 6 or not filesystem or filesystem[0] != 'cgroup2':
            continue
        unescape = lambda value: re.sub(r'\\([0-7]{3})', lambda match: chr(int(match[1], 8)), value)
        if Path(unescape(fields[4])).resolve() == cgroups:
            matches.append(dict(root=unescape(fields[3]), mount_id=fields[0], device=fields[2]))
    if len(matches) != 1:
        raise ValueError('native resource cgroup root is not one observed cgroup-v2 mount')
    info = cgroups.stat()
    if matches[0]['device'] != str(os.major(info.st_dev)) + ':' + str(os.minor(info.st_dev)):
        raise ValueError('cgroup mount device differs from observed directory')
    return matches[0]


def observed_process_cgroup(pid, *, proc_root, cgroups, mount, allow_root=False):
    rows = [line[3:] for line in (proc_root / str(pid) / 'cgroup').read_text().splitlines() if line.startswith('0::')]
    if len(rows) != 1:
        raise ValueError('init process lacks an exact unified cgroup membership')
    logical, mount_root = PurePosixPath(rows[0]), PurePosixPath(mount['root'])
    if not logical.is_absolute() or '..' in logical.parts or not logical.is_relative_to(mount_root):
        raise ValueError('init cgroup is outside the observed cgroup mount')
    path = cgroups / str(logical.relative_to(mount_root))
    if path.resolve() != path or not path.is_relative_to(cgroups) or (path == cgroups and not allow_root):
        raise ValueError('refusing a global, escaping or symlinked cgroup resource domain')
    return path


def observed_pid_identity(pid, *, proc_root, read_processes):
    rows, errors = read_processes(proc_root, [pid])
    if errors or pid not in rows or rows[pid]['start'] <= 0:
        raise ValueError('native init PID/starttime unavailable')
    return dict(pid=pid, starttime_ticks=rows[pid]['start'])


class NativeTaskResources:
    """Use the original sampler's public begin/end API for each live segment.

    All native identity comes from public runtime describe/inspect_runtime plus
    procfs/cgroupfs. No Docker identity or lifetime registration is fabricated.
    """

    def __init__(self, root, output, events, *, proc_root='/proc', cgroup_root='/sys/fs/cgroup',
                 mountinfo='/proc/self/mountinfo', interval_sec=.25, parent_receipt=None, enabled=True):
        self.parent_receipt = parent_receipt
        self.enabled = enabled
        self.output, self.events = Path(output), events
        self.output.mkdir(parents=True, exist_ok=True)
        self.proc, self.cgroups = Path(proc_root), Path(cgroup_root).resolve()
        self.mountinfo = Path(mountinfo)
        self.sampler_type = original_sampler(root)
        self.generic = sys.modules[self.sampler_type.__module__]
        self.interval = self.generic.sampling_interval(interval_sec)
        self.segments, self.restore_intervals = [], []
        self.active = self.finished = None
        self.quiescence = None
        self.runtime = self.sandbox_id = self.runtime_root = None
        self._stop, self._thread = threading.Event(), None
        self._identity_errors, self._lock = [], threading.Lock()

    def _mount(self):
        return observed_cgroup_mount(self.cgroups, self.mountinfo)

    def _process_cgroup(self, pid, mount, *, allow_root=False):
        return observed_process_cgroup(pid, proc_root=self.proc, cgroups=self.cgroups, mount=mount, allow_root=allow_root)

    def _pid_identity(self, pid):
        return observed_pid_identity(pid, proc_root=self.proc, read_processes=self.generic.read_processes)

    def _counters(self, path):
        raw = dict(line.split() for line in (path / 'cpu.stat').read_text().splitlines())
        values = {}
        for field, key in (('cpu_usage_usec', 'usage_usec'), ('cpu_user_usec', 'user_usec'), ('cpu_system_usec', 'system_usec')):
            value = int(raw[key]) if key in raw else None
            if value is not None and value < 0:
                raise ValueError('negative native cumulative counter')
            values[field] = value
        if (all(values[name] is not None for name in ('cpu_usage_usec','cpu_user_usec','cpu_system_usec'))
                and values['cpu_user_usec']+values['cpu_system_usec']>values['cpu_usage_usec']):
            # Same native cpu.stat contract as the original sampler: retain
            # valid total CPU; inconsistent optional split fields are unknown.
            values['cpu_user_usec']=values['cpu_system_usec']=None
        value = int((path / 'memory.peak').read_text().strip())
        if value < 0:
            raise ValueError('negative native memory.peak')
        values['memory_peak_bytes'] = value
        return values

    def _binding(self, runtime, sandbox_id, runtime_root):
        if platform.system() != 'Linux':
            raise RuntimeError('native runc resources require Linux procfs and cgroup-v2')
        sid = str(sandbox_id)
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,199}', sid):
            raise ValueError('invalid native sandbox identity')
        owned = Path(runtime_root).absolute()
        if owned.resolve() != owned or not owned.is_dir() or owned in (Path('/'), Path('/tmp'), Path('/var/tmp'), Path('/var/lib')):
            raise ValueError('native runtime root is not an exact owned directory')
        bundle = owned / 'bundles' / sid
        # RuntimeProxy deliberately exposes no private RuncRuntime paths. The
        # public engine-owned runtime_root and independently observed bundle,
        # rootfs and OCI root must all agree instead.
        description = runtime.describe(sandbox_id)
        state = runtime.inspect_runtime(sandbox_id)
        payload = state.metadata.get('payload') or {}
        if (getattr(description, 'runtime_name', None) != 'runc' or getattr(state, 'runtime_name', None) != 'runc'
                or str(description.sandbox_id) != sid or str(state.sandbox_id) != sid or payload.get('id') != sid
                or state.status not in ('running', 'paused', 'created') or payload.get('status') != state.status
                or type(state.pid) is not int or state.pid <= 1 or state.pid == os.getpid() or payload.get('pid') != state.pid
                or Path(description.metadata.get('bundle_path', '')) != bundle
                or Path(state.bundle_path or '') != bundle or Path(payload.get('bundle', '')) != bundle
                or bundle.resolve() != bundle or not bundle.is_dir()):
            raise ValueError('public runc state PID/id/bundle differs from owned sandbox')
        rootfs = bundle / 'rootfs'
        if (Path(description.metadata.get('rootfs_path', '')) != rootfs or rootfs.resolve() != rootfs or not rootfs.is_dir()):
            raise ValueError('native rootfs escapes the exact owned runc bundle')
        config = json.loads((bundle / 'config.json').read_text())
        configured_root = Path(config.get('root', {}).get('path', ''))
        if not configured_root.is_absolute():
            configured_root = bundle / configured_root
        if configured_root.resolve() != rootfs:
            raise ValueError('actual OCI root does not match the described owned rootfs')
        mount = self._mount()
        first = self._pid_identity(state.pid)
        path = self._process_cgroup(state.pid, mount)
        # A broad ancestor must never become an isolated task domain. runc's
        # default ID path and systemd runc-ID.scope paths are both explicit.
        parent_token = None
        parent_task_leaf = None
        if self.parent_receipt and self.parent_receipt.get('status') == 'observing':
            parent = validate_parent_receipt(self.parent_receipt, self.cgroups, mount)
            expected = parent / ('task-' + sid)
            configured = parent_task_cgroups_path(self.parent_receipt, sid)
            if config.get('linux', {}).get('cgroupsPath') != configured or not path.is_relative_to(expected):
                raise ValueError('native init/OCI config escapes the explicit owned parent task leaf')
            parent_token = self.parent_receipt['owner_token']
            leaf_info = expected.lstat()
            parent_task_leaf = dict(path=str(expected), identity=[leaf_info.st_dev,leaf_info.st_ino])
        elif not any(part in (sid, 'runc-' + sid + '.scope') for part in path.relative_to(self.cgroups).parts):
            raise ValueError('cgroup path is not specific to this native sandbox ID')
        members = self.generic.cgroup_pids(path)
        if state.pid not in members or os.getpid() in members:
            raise ValueError('native cgroup omits init or contains the collector')
        own_path = self._process_cgroup(os.getpid(), mount, allow_root=True)
        if path == own_path or path in own_path.parents:
            raise ValueError('native resource domain is an ancestor of instrumentation')
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or first != self._pid_identity(state.pid):
            raise ValueError('native process or cgroup identity raced during resource binding')
        return dict(sandbox_id=sid, runtime_root=str(owned), bundle=str(bundle), rootfs=str(rootfs),
                    init=first, parent_owner_token=parent_token, parent_task_leaf=parent_task_leaf, cgroup_path=str(path), cgroup_identity=[info.st_dev, info.st_ino], mount=mount,
                    observed_monotonic_ns=time.monotonic_ns(), counters=self._counters(path))

    def _verify_init(self, binding):
        path = Path(binding['cgroup_path'])
        if binding.get('parent_owner_token'):
            validate_parent_receipt(self.parent_receipt, self.cgroups, binding['mount'])
        info = path.lstat()
        if [info.st_dev, info.st_ino] != binding['cgroup_identity']:
            raise ValueError('native cgroup inode changed inside a live resource segment')
        if self._pid_identity(binding['init']['pid']) != binding['init']:
            raise ValueError('native init PID identity changed inside a live resource segment')
        if self._process_cgroup(binding['init']['pid'], binding['mount']) != path:
            raise ValueError('native init moved outside its bound resource cgroup')
        members = self.generic.cgroup_pids(path)
        if binding['init']['pid'] not in members or os.getpid() in members:
            raise ValueError('native cgroup membership no longer excludes instrumentation or includes init')

    def boundary_snapshot(self):
        """Observe one execution endpoint without changing the lifetime sampler."""
        if self.active is None:
            raise ValueError('native active counter endpoint unavailable')
        binding = self.active['begin']
        self._verify_init(binding)
        counters = self._counters(Path(binding['cgroup_path']))
        native = {name:self.generic.metric(value, 'microseconds' if name.startswith('cpu_') else 'bytes',
            None if value is not None else 'native cumulative counter unavailable') for name,value in counters.items()}
        try:
            devices = self.generic.read_block_io(Path(binding['cgroup_path']), binding['cgroup_identity'])
            reason = None
        except (OSError, ValueError, KeyError) as error:
            devices, reason = None, type(error).__name__ + ': ' + str(error)
        block_io = {name:self.generic.metric(sum(row[name] for row in devices.values()) if devices is not None else None,
            'bytes' if name.endswith('bytes') else 'operations', reason) for name in ('rbytes','wbytes','rios','wios')}
        block_io['devices'] = devices
        self._verify_init(binding)
        return dict(native_counters=native, block_io=block_io, sampled_monotonic_ns=time.monotonic_ns(),
            domain=dict(path=binding['cgroup_path'], identity=list(binding['cgroup_identity']),
                **{name:copy.deepcopy(binding[name]) for name in ('sandbox_id','runtime_root','bundle','rootfs',
                    'mount','parent_owner_token','parent_task_leaf')}),
            basis='existing native owned cgroup cumulative counters; same-domain restore gaps included')

    def _guard(self, binding):
        while not self._stop.wait(self.interval):
            try:
                self._verify_init(binding)
            except (OSError, ValueError) as error:
                with self._lock:
                    self._identity_errors.append(type(error).__name__ + ': ' + str(error))
                return

    def bind(self, runtime, sandbox_id, runtime_root, *, phase='fresh'):
        if self.finished is not None or self.active is not None:
            raise RuntimeError('resource binding requires a new inactive segment')
        if phase not in ('fresh', 'restored') or (not self.segments) != (phase == 'fresh'):
            raise ValueError('native resource binding must explicitly distinguish creation and restore')
        if self.segments and self.segments[-1]['boundary'] != 'before_restore':
            raise ValueError('restored resource binding lacks its pre-restore endpoint')
        try:
            binding = self._binding(runtime, sandbox_id, runtime_root)
        except (OSError, ValueError, RuntimeError) as error:
            if self.parent_receipt and self.parent_receipt.get('status') == 'observing':
                self.parent_receipt.setdefault('binding_errors', []).append(type(error).__name__+': '+str(error))
            raise
        if binding.get('parent_owner_token'):
            self.parent_receipt.setdefault('task_bindings', []).append(copy.deepcopy(binding))
        if self.segments:
            if binding['sandbox_id'] != self.segments[0]['begin']['sandbox_id'] or binding['runtime_root'] != self.segments[0]['begin']['runtime_root']:
                raise ValueError('restore attempted to change the native sandbox resource owner')
            previous = self.segments[-1]['end']
            same = (previous['sandbox_id'] == binding['sandbox_id'] and previous['runtime_root'] == binding['runtime_root']
                    and previous['cgroup_path'] == binding['cgroup_path'] and previous['cgroup_identity'] == binding['cgroup_identity'])
            monotonic = {name: binding['counters'][name] is not None and previous['counters'][name] is not None
                         and binding['counters'][name]>=previous['counters'][name] for name in COUNTERS}
            total_continuous = same and monotonic['cpu_usage_usec']
            self.restore_intervals.append(dict(from_segment=len(self.segments), to_segment=len(self.segments)+1,
                qualified=total_continuous, reason=None if total_continuous else 'cgroup replaced or total CPU counter unavailable/regressed across restore',
                memory_peak_continuous=same and monotonic['memory_peak_bytes'],
                scope=SCOPE, counters_delta={name: binding['counters'][name]-previous['counters'][name]
                    if same and monotonic[name] else None for name in COUNTERS if name.startswith('cpu_')},
                process_detail_coverage='unavailable between sealed segments; native cumulative cgroup counters only'))
        sampler = self.sampler_type({'task': dict(root_pids=[binding['init']['pid']],
            cgroup_paths=[binding['cgroup_path']], isolated=True)}, proc_root=self.proc, cgroup_root=self.cgroups,
            interval_sec=self.interval, **({"enabled": False} if not self.enabled else {}))
        sampler.begin()
        self.runtime, self.sandbox_id, self.runtime_root = runtime, sandbox_id, runtime_root
        self.active = dict(index=len(self.segments)+1, phase=phase, begin=binding, sampler=sampler)
        self._identity_errors = []
        self._stop.clear()
        self._thread = threading.Thread(target=self._guard,args=(binding,),name='native-resource-identity',daemon=True)
        self._thread.start()
        self.events.emit('native-task-resource-bound', segment=self.active['index'], phase=phase, binding=binding, scope=SCOPE)
        return binding

    def _seal(self, boundary):
        if self.active is None:
            return self.segments[-1] if self.segments else None
        active = self.active
        self._stop.set()
        self._thread.join(timeout=3)
        errors = list(self._identity_errors)
        if self._thread.is_alive():
            errors.append('native identity observer did not stop')
        # Seal the original sampler first, then read the endpoint counters.
        # Interval/gap totals use these SAME native endpoints, so the work
        # between a sampler's begin/end and our binding probes is never counted
        # twice or silently lost across a restore boundary.
        try:
            self._verify_init(active['begin'])
            closing_counters=self._counters(Path(active['begin']['cgroup_path']))
        except (OSError,ValueError) as error:
            errors.append(type(error).__name__+': '+str(error))
            closing_counters=dict.fromkeys(COUNTERS)
        report = active['sampler'].end()
        try:
            self._verify_init(active['begin'])
            endpoint = self._binding(self.runtime, self.sandbox_id, self.runtime_root)
            if endpoint['init'] != active['begin']['init'] or endpoint['cgroup_identity'] != active['begin']['cgroup_identity']:
                raise ValueError('native init or cgroup identity changed before resource segment seal')
        except (OSError, ValueError, RuntimeError) as error:
            errors.append(type(error).__name__ + ': ' + str(error))
            endpoint = copy.deepcopy(active['begin'])
            endpoint['counters'] = dict.fromkeys(COUNTERS)
        task = report['scopes']['task']
        valid = not errors and task['cgroup_cpu_seconds']['status'] == 'ok'
        intervals = {}
        for name,counter in CPU_FIELDS.items():
            before,after = active['begin']['counters'][counter],endpoint['counters'][counter]
            observed = task['cgroup_'+name]
            last=closing_counters[counter]
            known = (valid and observed['status']=='ok' and before is not None and after is not None
                     and last is not None and after>=last>=before and (after-before)/1e6>=observed['value'])
            intervals[name] = self.generic.metric((after-before)/1e6 if known else None,'seconds',
                None if known else 'native segment identity/cumulative counter unavailable or regressed')
        valid = valid and intervals['cpu_seconds']['status']=='ok'
        peaks = [row['memory_peak_bytes'] for row in task['cgroups'].values()]
        peak_before=active['begin']['counters']['memory_peak_bytes']
        peak_after=endpoint['counters']['memory_peak_bytes']
        peak_valid = (valid and len(peaks)==1 and peaks[0]['status']=='ok'
                      and peak_after is not None and peak_before is not None
                      and closing_counters['memory_peak_bytes'] is not None
                      and peak_after>=closing_counters['memory_peak_bytes']>=peak_before
                      and peak_after>=peaks[0]['value'])
        peak = self.generic.metric(endpoint['counters']['memory_peak_bytes'] if peak_valid else None,
                                  reason=None if peak_valid else 'native memory.peak unavailable or reset')
        if errors and self.parent_receipt and self.parent_receipt.get('status') == 'observing':
            self.parent_receipt.setdefault('binding_errors', []).extend(errors)
        segment = dict(index=active['index'],phase=active['phase'],boundary=boundary,begin=active['begin'],end=endpoint,
            qualified=valid,identity_errors=errors,metrics=report,scope=SCOPE,closing_counters=closing_counters,
            cpu_interval=intervals,memory_peak=peak)
        self.segments.append(segment)
        self.active = None
        atomic_json(self.output / ('native-resource-segment-'+str(segment['index'])+'.json'),segment)
        self.events.emit('native-task-resource-sealed', segment=segment['index'], boundary=boundary, qualified=valid, scope=SCOPE)
        return segment

    def before_restore(self):
        return self._seal('before_restore')

    def before_stop(self, *, quiescence=None):
        if quiescence is not None:
            if not isinstance(quiescence,dict) or type(quiescence.get('qualified')) is not bool:
                raise ValueError('native resource final quiescence needs an explicit boolean-qualified receipt')
            if self.finished is not None:
                raise RuntimeError('cannot replace final resource quiescence after publication')
            self.quiescence=copy.deepcopy(quiescence)
        return self._seal('before_stop')

    def end(self):
        if self.finished is not None:
            return self.finished
        self.before_stop()
        complete_chain = (bool(self.segments) and self.segments[-1]['boundary']=='before_stop'
                          and len(self.restore_intervals)==len(self.segments)-1
                          and all(row['boundary']=='before_restore' for row in self.segments[:-1]))
        continuous = (complete_chain and all(row['qualified'] for row in self.segments)
                      and all(row['qualified'] for row in self.restore_intervals)
                      and (self.quiescence is None or self.quiescence['qualified']))
        totals = {}
        for field,counter in CPU_FIELDS.items():
            valid = (continuous and all(row['cpu_interval'][field]['status']=='ok' for row in self.segments)
                     and all(row['counters_delta'][counter] is not None for row in self.restore_intervals))
            value = (sum(row['cpu_interval'][field]['value'] for row in self.segments) +
                     sum(row['counters_delta'][counter]/1e6 for row in self.restore_intervals)) if valid else None
            totals[field] = self.generic.metric(value,'seconds',None if valid else 'native resource segments are unavailable or discontinuous')
        peak = (self.segments[-1]['memory_peak']['value'] if continuous and
                all(row['memory_peak']['status']=='ok' for row in self.segments)
                and all(row['memory_peak_continuous'] for row in self.restore_intervals) else None)
        totals['memory_peak_bytes'] = self.generic.metric(peak,reason=None if peak is not None else 'no single continuous native cgroup lifetime peak')
        self.finished = dict(schema_version=1, scope=SCOPE, segments=self.segments, restore_intervals=self.restore_intervals,
            final_quiescence=copy.deepcopy(self.quiescence) if self.quiescence is not None else
                dict(qualified=None,reason='caller did not provide a shutdown/quiescence receipt; measured interval only'),
            task_observed_interval=dict(qualified=continuous,metrics=totals,
                complete_restore_segment_chain=complete_chain,
                qualification_basis='native identity and cumulative total CPU continuity; each metric retains its own availability status',
                cpu_basis='sum of disjoint measured segments plus verified same-domain restore counter gaps; no rebaseline on reset',
                memory_basis='native cgroup lifetime memory.peak including charged page cache/kernel memory; not RSS'),
            whole_trial_totals=dict(status='unavailable',value=None,reason='sampling begins after native initialization; host/controller/auditor/verifier domains are separate'),
            other_domains={name:dict(status='unavailable',value=None,reason='not registered by this task cgroup collector')
                           for name in ('native_controller','native_daemon','auditor','public_verifier')})
        atomic_json(self.output / 'task-resources.json',self.finished)
        self.events.emit('native-task-resource-summary', artifact=str(self.output/'task-resources.json'),
                         qualified=continuous, scope=SCOPE, whole_trial_totals=self.finished['whole_trial_totals'])
        return self.finished


PARENT_SCOPE = 'owned-runtime-task-domain'


def validate_parent_receipt(receipt, cgroups, mount):
    """Validate the explicit runtime owner, never relax generic task guards."""
    if receipt.get('status') != 'observing' or receipt.get('scope') != PARENT_SCOPE:
        raise ValueError('owned parent receipt is not an active runtime owner')
    path = Path(receipt['cgroup_path'])
    if (not path.is_absolute() or path.resolve() != path or path == cgroups
            or not path.is_relative_to(cgroups) or receipt.get('mount') != mount):
        raise ValueError('owned parent mount/path identity differs')
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or [info.st_dev, info.st_ino] != receipt['cgroup_identity']:
        raise ValueError('owned parent cgroup identity changed')
    persisted = json.loads(Path(receipt['ownership_receipt']).read_text())
    if any(persisted.get(key) != receipt.get(key) for key in
           ('owner_token', 'cgroup_path', 'cgroup_identity', 'mount', 'scope')):
        raise ValueError('owned parent runtime ownership token/identity differs')
    return path


def parent_task_cgroups_path(receipt, sandbox_id):
    sid = str(sandbox_id)
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,199}', sid):
        raise ValueError('invalid owned parent sandbox ID')
    # runc uses cgroupfs absolute logical paths, relative to the observed mount root.
    return str(PurePosixPath(receipt['mount']['root']) /
               Path(receipt['cgroup_path']).relative_to(receipt['cgroup_root']) / ('task-' + sid))


def inspect_crab_delegation(delegated_parent, *, cgroups=Path('/sys/fs/cgroup'), mountinfo=Path('/proc/self/mountinfo')):
    """Read-only proof for an explicitly configured non-root owned delegation."""
    try:
        if not delegated_parent:
            raise ValueError('explicit resource_accounting.delegated_parent absent')
        if platform.system() != 'Linux':
            raise ValueError('explicit Linux cgroup-v2 delegation required')
        cgroups, mountinfo = Path(cgroups).resolve(), Path(mountinfo)
        mount = observed_cgroup_mount(cgroups, mountinfo)
        delegated = Path(delegated_parent)
        if (not delegated.is_absolute() or delegated.resolve() != delegated or
                delegated == cgroups or not delegated.is_relative_to(cgroups)):
            raise ValueError('explicit delegation must be an exact non-root cgroup-v2 path')
        info = delegated.lstat()
        owner = info.st_uid
        # Root can write unrelated system slices. Kernel delegation ownership
        # of the directory and migration/controller files must independently
        # agree on a non-root uid; no os.access-only inference under sudo.
        if owner == 0 or not stat.S_ISDIR(info.st_mode):
            raise ValueError('explicit delegation requires observed non-root ownership')
        for name in ('cgroup.procs', 'cgroup.subtree_control'):
            path = delegated/name
            if path.is_symlink() or path.stat().st_uid != owner or not os.access(path, os.W_OK):
                raise ValueError('delegation control-file owner/writability is not proven')
        available = set((delegated/'cgroup.subtree_control').read_text().split())
        if not {'cpu','memory','pids'} <= available or not os.access(delegated, os.W_OK):
            raise ValueError('explicit writable delegation lacks enabled cpu/memory/pids controllers')
        return dict(status='available', path=str(delegated), owner_uid=owner,
            identity=[info.st_dev,info.st_ino], controllers=sorted(available), mount=mount,
            proof='explicit path; matching non-root owner of cgroup directory/procs/subtree_control; existing child controllers')
    except (OSError, ValueError, KeyError) as error:
        return dict(status='unavailable', reason=type(error).__name__+': '+str(error))


class RuntimeParentReceipt(dict):
    """One live owner shared through spec copies; JSON remains an ordinary receipt.

    This runtime handle carries actual binding evidence back to its outer owner.
    Other spec/environment data still deep-copies normally. Loaded historical
    JSON is plain data and is replaced by a new owned context before any run.
    """
    def __deepcopy__(self, memo):
        memo[id(self)] = self
        return self


class OwnedCrabResources:
    """One fresh, stable parent spanning daemon startup through final drain.

    Child resource collectors only reference its runtime receipt. They never
    own, remove, rebase or add their diagnostic totals to this parent domain.
    """
    def __init__(self, root, output, events, *, delegated_parent, proc_root='/proc',
                 cgroup_root='/sys/fs/cgroup', mountinfo='/proc/self/mountinfo', interval_sec=.25, enabled=True):
        import uuid
        self.root, self.output, self.events = Path(root), Path(output), events
        self.probe = NativeTaskResources(root, output, events, proc_root=proc_root,
            cgroup_root=cgroup_root, mountinfo=mountinfo, interval_sec=interval_sec, enabled=enabled)
        self.generic = self.probe.generic
        self.delegated_parent = delegated_parent
        self.sampler = self.finished = self.path = None
        self.leaves = {}
        self.receipt = RuntimeParentReceipt(schema_version=1, scope=PARENT_SCOPE, status='unavailable',
            owner_token=uuid.uuid4().hex, ownership_receipt=str(self.output/'owned-crab-parent.json'),
            cgroup_root=str(self.probe.cgroups), reason='explicit resource_accounting.delegated_parent absent',
            included_roles=['owned daemon', 'Inspector', 'engine', 'runc', 'CRIU', 'task and tools'],
            excluded_roles=['host auditor/verifier', 'shared ZFS/Docker', 'wrapper before cgroup attachment', 'whole OS'])

    def __enter__(self):
        try:
            proof = inspect_crab_delegation(self.delegated_parent, cgroups=self.probe.cgroups,
                mountinfo=self.probe.mountinfo)
            self.receipt['delegation'] = proof
            if proof['status'] != 'available':
                raise ValueError(proof['reason'])
            delegated = Path(proof['path'])
            mount, available = proof['mount'], set(proof['controllers'])
            self.sampler = self.probe.sampler_type({'owned_runtime': {}}, proc_root=self.probe.proc,
                cgroup_root=self.probe.cgroups, interval_sec=self.probe.interval,
                **({"enabled": False} if not self.probe.enabled else {}))
            self.sampler.begin()
            self.path = self.sampler.create_cgroup_scope('owned_runtime', delegated)
            if (self.path/'cgroup.procs').read_text().strip():
                raise ValueError('owned parent must have no direct processes')
            controllers = sorted(available & {'cpu', 'memory', 'pids', 'io'})
            if not set(controllers) <= set((self.path/'cgroup.controllers').read_text().split()):
                raise ValueError('fresh parent did not inherit explicit delegated controllers')
            # Only our new empty P is mutated. Never enable shared ancestors.
            (self.path/'cgroup.subtree_control').write_text(' '.join('+'+key for key in controllers))
            helper = self.path/'native-helpers'
            helper.mkdir()
            info, helper_info = self.path.lstat(), helper.lstat()
            self.leaves[helper] = [helper_info.st_dev, helper_info.st_ino]
            self.receipt.update(status='observing', reason=None, cgroup_path=str(self.path),
                cgroup_identity=[info.st_dev, info.st_ino], mount=mount, controllers=controllers,
                delegated_parent=str(delegated), begin_monotonic_ns=time.monotonic_ns(),
                initial_counters=self.probe._counters(self.path), zero_origin_qualified=True)
        except (OSError, ValueError, RuntimeError, KeyError) as error:
            self.receipt.update(status='unavailable', reason=type(error).__name__+': '+str(error))
        atomic_json(self.output/'owned-crab-parent.json', self.receipt)
        self.events.emit('owned-crab-parent-begin', receipt=self.receipt)
        return self

    def task_cgroups_path(self, sandbox_id):
        if self.receipt['status'] != 'observing':
            return None
        validate_parent_receipt(self.receipt, self.probe.cgroups, self.probe._mount())
        return parent_task_cgroups_path(self.receipt, sandbox_id)

    def helper_command(self, argv):
        if self.receipt['status'] != 'observing':
            return list(argv)
        validate_parent_receipt(self.receipt, self.probe.cgroups, self.probe._mount())
        return [sys.executable, str(self.root/'benchmark/harness/trace/resource_metrics.py'),
                'exec-in-cgroup', str(self.path/'native-helpers'), '--', *map(str, argv)]

    def observe_daemon(self, pid):
        if self.receipt['status'] != 'observing':
            return
        try:
            validate_parent_receipt(self.receipt, self.probe.cgroups, self.probe._mount())
            first = self.probe._pid_identity(pid)
            path = self.probe._process_cgroup(pid, self.receipt['mount'])
            if not path.is_relative_to(self.path/'native-helpers') or pid not in self.generic.cgroup_pids(path):
                raise ValueError('owned daemon is outside its explicit parent helper domain')
            if first != self.probe._pid_identity(pid):
                raise ValueError('owned daemon PID identity changed during binding')
            previous = self.receipt.get('daemon_binding')
            if previous and previous['init'] != first:
                raise ValueError('owned daemon starttime changed before final native shutdown')
            info = path.lstat()
            self.receipt['daemon_binding'] = dict(init=first, cgroup_path=str(path),
                cgroup_identity=[info.st_dev,info.st_ino], observed_monotonic_ns=time.monotonic_ns())
        except (OSError, ValueError, KeyError) as error:
            self.receipt.setdefault('binding_errors', []).append(type(error).__name__+': '+str(error))

    def finish(self, status, cleanup_errors):
        if self.finished is not None:
            return self.finished
        errors, final = list(self.receipt.get('binding_errors', [])), None
        counter_diagnostic_error = None
        if self.receipt['status'] == 'observing':
            try:
                validate_parent_receipt(self.receipt, self.probe.cgroups, self.probe._mount())
                task_leaves = {Path(row['parent_task_leaf']['path']):row['parent_task_leaf']['identity']
                    for row in self.receipt.get('task_bindings', [])}
                for leaf, identity in {**self.leaves, **task_leaves}.items():
                    if leaf not in self.leaves and not leaf.exists():
                        continue
                    info = leaf.lstat()
                    if leaf.resolve() != leaf or [info.st_dev,info.st_ino] != identity:
                        raise ValueError('owned native helper/task leaf identity changed')
                if any(child.is_dir() and child not in self.leaves and child not in task_leaves for child in self.path.iterdir()):
                    raise ValueError('unregistered child inside owned parent domain')
                drain_deadline = time.monotonic()+5
                while True:
                    validate_parent_receipt(self.receipt, self.probe.cgroups, self.probe._mount())
                    if (self.path/'cgroup.procs').read_text().strip():
                        raise ValueError('owned parent has direct processes')
                    if not self.generic.cgroup_pids(self.path):
                        break
                    if time.monotonic() >= drain_deadline:
                        raise ValueError('owned parent daemon/task/helpers are not drained')
                    time.sleep(.025)  # Observe natural owned helper exit; never kill or migrate.
                if self.receipt.get('runc_controller_guard_required'):
                    from runc_controller_guard import finish_guard
                    integrity = finish_guard(self.receipt)
                    self.receipt['runc_controller_guard']['final'] = integrity
                    if not integrity['qualified']:
                        raise ValueError('runc ancestor controller protection/final integrity unavailable: '+integrity['reason'])
                if cleanup_errors:
                    raise ValueError('owned runtime cleanup was not proven')
                try:
                    final = self.probe._counters(self.path)
                except (OSError, ValueError, KeyError) as error:
                    # The original sampler independently qualifies each native
                    # counter; a missing peak/split cannot erase valid CPU.
                    counter_diagnostic_error = type(error).__name__+': '+str(error)
                if not self.receipt.get('daemon_binding') or not self.receipt.get('task_bindings'):
                    raise ValueError('actual owned daemon and task membership bindings are required for the claimed runtime/task domain')
                if self.receipt.get('daemon_shutdown', {}).get('qualified') is not True:
                    raise ValueError('owned daemon normal shutdown and actual final exit are not proven')
            except (OSError, ValueError, KeyError) as error:
                errors.append(type(error).__name__+': '+str(error))
        else:
            errors.append(self.receipt['reason'])
        raw = self.sampler.end() if self.sampler else None
        scope = raw['scopes']['owned_runtime'] if raw else {}
        reason = '; '.join(errors) or None
        totals = {}
        for field in CPU_FIELDS:
            observation = scope.get('cgroup_'+field, {})
            why = reason or observation.get('reason') or (None if observation.get('status') == 'ok' else 'parent CPU unavailable')
            totals[field] = self.generic.metric(observation.get('value'), 'seconds', why)
        domains = list(scope.get('cgroups', {}).values())
        observed_peak = domains[0]['memory_peak_bytes'] if len(domains) == 1 else {}
        why = reason or observed_peak.get('reason') or (None if observed_peak.get('status') == 'ok' else 'single parent lifetime peak unavailable')
        totals['memory_peak_bytes'] = self.generic.metric(observed_peak.get('value'), reason=why)
        totals['block_io'] = scope.get('cgroup_block_io') or {key:self.generic.metric(None,
            'bytes' if key.endswith('bytes') else 'operations', reason or 'parent io.stat unavailable')
            for key in ('rbytes','wbytes','rios','wios')}
        if reason:
            totals['block_io'] = {key:self.generic.metric(None, 'bytes' if key.endswith('bytes') else 'operations', reason)
                for key in ('rbytes','wbytes','rios','wios')}
        self.finished = dict(self.receipt, status='finalized' if not errors else 'unavailable',
            qualified=totals['cpu_seconds']['status']=='ok' and totals['memory_peak_bytes']['status']=='ok',
            reason=reason, trial_status=status, final_monotonic_ns=time.monotonic_ns(),
            final_counters=final, final_counter_diagnostic_error=counter_diagnostic_error, metrics=totals, raw_metrics=raw,
            final_membership_empty=not errors, cleanup_errors=list(cleanup_errors),
            task_membership_qualified=bool(self.receipt.get('task_bindings')) and not errors,
            additive_with_task_segments=False, coverage='partial',
            whole_trial_totals=self.generic.metric(None, reason='host auditor/verifier and shared OS services excluded'))
        # Sample before removing exact owned empty directories. Never unlink a
        # replaced parent, a populated subtree, or kernel control files.
        removal_errors = []
        if not errors:
            try:
                validate_parent_receipt(self.receipt, self.probe.cgroups, self.probe._mount())
                descendants = sorted((p for p in self.path.rglob('*') if p.is_dir()), key=lambda p:len(p.parts), reverse=True)
                for path in descendants:
                    if self.generic.cgroup_pids(path):
                        raise ValueError('owned descendant repopulated during cleanup')
                    path.rmdir()
                self.path.rmdir()
            except (OSError, ValueError) as error:
                removal_errors.append(type(error).__name__+': '+str(error))
        self.finished['removal_errors'] = removal_errors
        self.finished['cleanup_qualified'] = not errors and not removal_errors
        atomic_json(self.output/'owned-crab-parent.json', self.finished)
        self.events.emit('owned-crab-parent-finalized', qualified=self.finished['qualified'],
                         cleanup_qualified=self.finished['cleanup_qualified'], scope=PARENT_SCOPE)
        return self.finished

    def __exit__(self, kind, error, traceback):
        self.finish('failed' if error else 'completed', [str(error)] if error else [])
