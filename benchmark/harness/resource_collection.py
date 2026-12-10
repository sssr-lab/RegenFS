"""Real task-container accounting through the unchanged original collector."""
from __future__ import annotations

from contextlib import nullcontext
import importlib
import json
import os
from pathlib import Path
import subprocess
import sys
import threading

from events import atomic_json


def original_sampler(root):
    trace = Path(root).resolve() / "benchmark/harness/trace"
    if str(trace) not in sys.path:
        sys.path.insert(0, str(trace))
    return importlib.import_module("resource_metrics").ResourceSampler


class TaskResources:
    """Bind one fresh Docker incarnation before Pi or any tool starts.

    Native cgroup counters include nested tool groups. Host daemons, auditor,
    controller and verifier are separate domains and are not inferred here.
    """

    def __init__(self, root, output, events, *, sampler_factory=None, command=None, execution=None):
        self.output, self.events = Path(output), events
        self.command = command or self._command
        options = ({"interval_sec": execution["resource_sampling_interval_s"], "enabled": execution["collection_enabled"]}
                   if execution else {})
        self.sampler = (sampler_factory or original_sampler(root))({"task": {}}, **options)
        self.registration = None
        self.finalization = None
        self.finished = None
        self.sampler.begin()

    @staticmethod
    def _command(argv):
        return subprocess.check_output(argv, text=True, timeout=30)

    def bind(self, name, session_key):
        if self.registration is not None:
            raise RuntimeError("task resources may bind exactly one Docker incarnation")
        # This is an independent complete discovery by the exact authenticated
        # session label, never an ID list copied from docker inspect.
        matches = self.command(["docker", "ps", "--all", "--quiet", "--no-trunc", "--filter",
                                "label=openclaw.sessionKey=" + session_key]).splitlines()
        inspected = json.loads(self.command(["docker", "inspect", name]))
        if len(inspected) != 1:
            raise RuntimeError("task resource ownership requires one actual Docker inspect record")
        self.registration = self.sampler.register_owned_container(
            "task", inspected[0], session_key, matching_container_ids=matches)
        self.events.emit("task-resource-registration", registration=self.registration,
                         scope="actual Docker cgroup including nested task tool cgroups")
        return self.registration

    def before_remove(self, *, quiescent):
        if self.finalization is not None or not self.registration:
            return
        if not quiescent:
            self.finalization = dict(status="unavailable", reason="worker shutdown and tool drain were not proven")
        else:
            self.finalization = self.sampler.finalize_owned_container(self.registration["container_id"])
        self.events.emit("task-resource-finalization", finalization=self.finalization)

    def end(self):
        if self.finished is not None:
            return self.finished
        metrics = self.sampler.end()
        self.finished = dict(schema_version=1, scope="task container only; native counters include nested cgroups",
            registration=self.registration, finalization=self.finalization, metrics=metrics,
            other_domains={name: dict(status="unavailable", value=None, reason="not registered in this collector")
                           for name in ("native_controller", "native_daemon", "auditor", "public_verifier")},
            whole_trial_totals=dict(status="unavailable", value=None,
                                    reason="separate host/controller/verifier domains are not all measured"))
        atomic_json(self.output / "task-resources.json", self.finished)
        self.events.emit("task-resource-summary", artifact=str(self.output / "task-resources.json"),
                         registration=self.registration, finalization=self.finalization,
                         whole_trial_totals=self.finished["whole_trial_totals"])
        return self.finished


def window_counter_deltas(row):
    """Subtract only monotonic cumulative counters from the same owned source.

    Memory peaks retain their lifetime scope and are never subtracted. Parent
    cgroup/combined/process observations are separate, nonadditive projections.
    """
    import math
    from resource_metrics import metric, block_io_counter_reason, NO_ATTRIBUTED_IO
    def delta(a, b, unit='seconds', *, source_unit=None, reason=None, integer=False):
        valid = (isinstance(a, dict) and isinstance(b, dict) and a.get('status') == b.get('status') == 'ok'
            and a.get('reason') is None and b.get('reason') is None
            and a.get('unit') == b.get('unit') == (source_unit or unit)
            and type(a.get('value')) in (int, float) and type(b.get('value')) in (int, float)
            and (not integer or type(a['value']) is type(b['value']) is int)
            and math.isfinite(a['value']) and math.isfinite(b['value']) and 0 <= a['value'] <= b['value'])
        return metric(b['value']-a['value'], unit) if valid and not reason else metric(unit=unit,
            reason=reason or 'same-source cumulative counter missing, incomplete, wrong unit or regressed')

    def io_endpoint(record, field):
        value = record.get(field)
        if (record.get('devices_initial') == record.get('devices_final') == {} and
                isinstance(value, dict) and value.get('status') == 'unavailable' and value.get('value') is None and
                value.get('reason') == NO_ATTRIBUTED_IO):
            return metric(0, value.get('unit'))  # Retained empty baseline; the pair still needs device evidence.
        return value

    def same_domains(before, after, *, sampled=False):
        if not isinstance(before, dict) or not isinstance(after, dict) or not before or before.keys() != after.keys():
            return 'retained cgroup domain set missing or changed'
        paths = []
        for key, start in before.items():
            end = after[key]
            if not isinstance(start, dict) or not isinstance(end, dict):
                return 'retained cgroup domain record malformed'
            for record in (start, end):
                identity = record.get('cgroup_identity')
                if (any(not isinstance(record.get(field), str) or not record[field]
                        for field in ('path','domain_key','origin'))
                        or record['domain_key'] != key or not Path(record['path']).is_absolute()
                        or '..' in Path(record['path']).parts
                        or not isinstance(identity, (list, tuple)) or len(identity) != 2
                        or any(type(value) is not int or value < 0 for value in identity) or identity[1] == 0):
                    return 'retained cgroup identity/origin proof incomplete'
                if sampled and (type(record.get('cpu_origin_usec')) is not int or record['cpu_origin_usec'] < 0):
                    return 'retained sampled cumulative counter origin unavailable'
            if any(start.get(field) != end.get(field) for field in ('path','domain_key','origin','cgroup_identity')):
                return 'retained cgroup incarnation or counter origin changed'
            if sampled and start['cpu_origin_usec'] != end['cpu_origin_usec']:
                return 'retained sampled cumulative counter origin changed'
            paths.append(Path(start['path']))
        if any(a == b or a in b.parents or b in a.parents for index,a in enumerate(paths) for b in paths[index+1:]):
            return 'retained cgroup domains overlap; not additive'
        return None
    def owned_pairs(a, b, scope):
        before,after=a.get('owned_container_lifetime'),b.get('owned_container_lifetime')
        if not isinstance(before,dict) or not isinstance(after,dict):
            return [], 'proven owned container endpoints absent'
        before,after=before.get('containers'),after.get('containers')
        if not isinstance(before,dict) or not isinstance(after,dict) or not before or before.keys() != after.keys():
            return [], 'owned container incarnation set missing or changed; no zero origin or restart stitching inferred'
        identities=('container_id','path','domain_key','cgroup_identity','init_pid','init_start',
                    'scope','expected_session','created_wall_ns')
        paths=[]
        for key, starting in before.items():
            ending=after[key]
            for record in (starting,ending):
                if not isinstance(record,dict):
                    return [], 'owned container identity record malformed'
                cid=record.get('container_id');identity=record.get('cgroup_identity')
                strings=all(isinstance(record.get(name),str) and record[name]
                    for name in ('path','domain_key','scope','expected_session'))
                counters=all(type(record.get(name)) is int and record[name] > 0
                    for name in ('init_pid','init_start','created_wall_ns'))
                if (not isinstance(cid,str) or len(cid)!=64 or any(c not in '0123456789abcdef' for c in cid)
                        or not strings or not counters or not Path(record['path']).is_absolute()
                        or '..' in Path(record['path']).parts
                        or not isinstance(identity,(list,tuple)) or len(identity)!=2
                        or any(type(value) is not int or value < 0 for value in identity) or identity[1]==0
                        or record.get('reason') is not None
                        or record.get('completion') not in ('observing','final_sample_preserved')
                        or (scope!='combined' and record['scope']!=scope)):
                    return [], 'owned container identity/origin proof incomplete or unqualified'
            if any(starting.get(name)!=ending.get(name) for name in identities):
                return [], 'owned container incarnation identity changed'
            paths.append(Path(starting['path']))
        if any(a==b or a in b.parents or b in a.parents for index,a in enumerate(paths) for b in paths[index+1:]):
            return [], 'owned container cgroup roots overlap; not additive'
        return [(before[key],after[key]) for key in before], None

    def scopes(begin, end, prefix):
        result = {}
        for name in set(begin) | set(end):
            a, b = begin.get(name, {}), end.get(name, {})
            pairs, owned_reason=owned_pairs(a,b,name)
            def observed(field, unit='seconds', *, io=False):
                source='trial-resources.json#'+prefix+'.scopes.'+name
                context=dict(scope=name+' cgroup counters at retained boundary snapshots; sampling offsets are not exact wall coverage',
                    boundary=str(row.get('phase','phase'))+' boundary snapshots; window status '+str(row.get('status','unknown')),
                    inclusion='scope aliases such as task/combined may duplicate the same cgroups; do not add')
                values=[]
                expected_unit='seconds'
                if io:
                    expected_unit='bytes' if field.endswith('bytes') else 'operations'
                for starting,ending in pairs:
                    endpoints=[]
                    for record in (starting,ending):
                        fields=record.get('block_io') if io else record
                        endpoints.append((io_endpoint(fields,field) if io else fields.get(field)) if isinstance(fields,dict) else None)
                    if any(not isinstance(value,dict) or value.get('unit')!=expected_unit
                            or (io and type(value.get('value')) is not int) for value in endpoints):
                        values.append(metric(unit=unit,reason='owned endpoint field missing or invalid unit/type'))
                    else:
                        empty = io and starting['block_io'].get('devices_final') == ending['block_io'].get('devices_final') == {}
                        values.append(delta(*endpoints,unit,source_unit=expected_unit,reason=NO_ATTRIBUTED_IO if empty else None))
                reason=owned_reason or next((v['reason'] for v in values if v['status']!='ok'),None)
                if reason is None:
                    return dict(metric(sum(v['value'] for v in values),unit),
                        source=source+'.owned_container_lifetime.containers',
                        basis='same proven incarnation set; native cumulative endpoint difference, not whole lifetime',**context)
                generic='cgroup_block_io' if io else 'cgroup_cpu_seconds'
                x,y=(a.get(generic,{}),b.get(generic,{})) if io else (a,b)
                # An actual owned contract cannot be superseded by unrelated
                # monotonic numbers. A legacy sampled endpoint needs its own
                # retained incarnation/origin proof before subtraction.
                owned = [scope.get('owned_container_lifetime') for scope in (a,b)]
                has_owned = any(value is not None and (not isinstance(value,dict) or value.get('containers'))
                                for value in owned)
                fallback_reason = reason if has_owned else same_domains(a.get('cgroups'),b.get('cgroups'),sampled=not io)
                if io and fallback_reason is None:
                    for key in a['cgroups']:
                        before_io,after_io=(scope['cgroups'][key].get('block_io',{}) for scope in (a,b))
                        if (before_io.get('devices_initial') is None or
                                before_io.get('devices_initial') != after_io.get('devices_initial')):
                            fallback_reason = 'retained sampled block IO origin missing or changed'
                        else:
                            fallback_reason = block_io_counter_reason(before_io.get('devices_final'),after_io.get('devices_final'))
                            if before_io.get('devices_final') == after_io.get('devices_final') == {}:
                                fallback_reason = fallback_reason or NO_ATTRIBUTED_IO
                        if fallback_reason:
                            break
                first = x.get(field if io else generic)
                if io and fallback_reason is None and isinstance(first,dict) and first.get('reason') == NO_ATTRIBUTED_IO:
                    origins = [io_endpoint(domain.get('block_io',{}),field) for domain in a['cgroups'].values()]
                    if all(isinstance(value,dict) and value.get('status') == 'ok' and value.get('unit') == expected_unit
                           and type(value.get('value')) is int and value['value'] >= 0 for value in origins):
                        first = metric(sum(value['value'] for value in origins),expected_unit)
                fallback=delta(first,y.get(field if io else generic),unit,
                    source_unit=expected_unit,reason=fallback_reason,integer=io)
                if fallback['status']!='ok':
                    fallback['reason'] += '; owned endpoints: '+reason
                return dict(fallback,source=source+'.'+generic,
                    basis='retained sampled cgroup endpoint difference; same incarnation/origin proof required',**context)
            result[name] = dict(cpu_seconds=observed('cpu_seconds'),
                sampled_process_cpu_seconds=delta(a.get('sampled_process_cpu_seconds'), b.get('sampled_process_cpu_seconds')),
                block_io={field:observed(field,'bytes' if field.endswith('bytes') else 'count',io=True)
                    for field in ('rbytes','wbytes','rios','wios')},
                owned_container_reason=owned_reason,
                memory_peaks=dict(status='not_a_phase_peak', source='end_sample.scopes.'+name,
                    reason='RSS and cgroup lifetime peaks remain in raw snapshots; cumulative peaks cannot be subtracted'))
        return result
    def raw(number, unit='seconds'):
        return dict(status='ok', value=number, unit=unit) if type(number) in (int, float) else {}
    host_a, host_b = row.get('host_begin') or {}, row.get('host_end') or {}
    host = dict(cpu_seconds=delta(raw(host_a.get('cpu_seconds')), raw(host_b.get('cpu_seconds'))),
        io={field:delta(raw(host_a.get('io',{}).get(field),'bytes' if field.endswith('bytes') else 'count'),
            raw(host_b.get('io',{}).get(field),'bytes' if field.endswith('bytes') else 'count'),
            'bytes' if field.endswith('bytes') else 'count') for field in set(host_a.get('io',{})) | set(host_b.get('io',{}))},
        scope='observed harness PID interval only; children/shared services excluded')
    begin_tasks = {entry['key']:entry for entry in row.get('task_begin', [])}
    tasks = []
    for ending in row.get('task_end', []):
        starting = begin_tasks.get(ending['key'], {})
        begin_time,end_time=starting.get('sampled_monotonic_ns'),ending.get('sampled_monotonic_ns')
        timed=type(begin_time) is int and type(end_time) is int and 0 < begin_time <= end_time
        timing = dict(sample_begin_monotonic_ns=begin_time,sample_end_monotonic_ns=end_time,
            sample_interval=dict(metric(end_time-begin_time if timed else None,'ns',
                None if timed else 'same-source sample timestamps absent or invalid'),
                source='retained task boundary event monotonic_ns',clock='task sampler monotonic_ns'))
        if 'native_counters' in ending:
            domain = ending.get('domain') or {}
            proof = {domain.get('path'):dict(path=domain.get('path'),domain_key=domain.get('path'),
                cgroup_identity=domain.get('identity'),origin=ending.get('basis'))}
            same_reason = same_domains(proof,proof) or (
                'native cgroup incarnation identity changed or missing' if not starting.get('domain')
                    or starting['domain'] != domain else None)
            boundary_reason = same_reason or (None if timed else 'same-source sample timestamps absent or invalid')
            counters = {}
            for field, key in (('cpu_seconds','cpu_usage_usec'),('cpu_user_seconds','cpu_user_usec'),('cpu_system_seconds','cpu_system_usec')):
                value = delta(starting.get('native_counters',{}).get(key), ending['native_counters'].get(key),
                    'seconds',source_unit='microseconds',reason=boundary_reason)
                if value['status'] == 'ok':
                    value['value'] /= 1e6
                counters[field] = value
            before_io,after_io=starting.get('block_io') or {},ending.get('block_io') or {}
            io_reason = boundary_reason or block_io_counter_reason(before_io.get('devices'),after_io.get('devices'))
            if before_io.get('devices') == after_io.get('devices') == {}:
                io_reason = io_reason or NO_ATTRIBUTED_IO
            tasks.append(dict(key=ending['key'], metrics=counters, domain=ending['domain'], basis=ending['basis'],
                block_io={field:delta(before_io.get(field),after_io.get(field),
                    'bytes' if field.endswith('bytes') else 'operations',reason=io_reason,integer=True)
                    for field in ('rbytes','wbytes','rios','wios')}, **timing))
        else:
            tasks.append(dict(key=ending['key'], roles=scopes(starting.get('scopes',{}),ending.get('scopes',{}),'task_begin/task_end'),
                **timing,
                scope='retained execution-boundary snapshot differences; sampling offsets are not exact wall-window coverage',
                reason=None if starting else 'collector first observed after phase start; no zero origin invented'))
    result = dict(roles=scopes((row.get('begin_sample') or {}).get('scopes',{}),(row.get('end_sample') or {}).get('scopes',{}),
                            'begin_sample/end_sample'),
        host_process=host, task=tasks, additive=False, coverage='partial',window_status=row.get('status'),
        reason='only owned matching counter domains; missing task/helper/shared service coverage remains unavailable')
    if row.get('phase') == 'execution':
        from resource_metrics import working_disk_io_delta, whole_guest_delta
        result['working_disk_io'] = working_disk_io_delta(row.get('working_disk_begin'), row.get('working_disk_end'),
            begin_ns=row.get('begin_monotonic_ns'), end_ns=row.get('end_monotonic_ns'))
        result['whole_guest'] = whole_guest_delta((row.get('begin_sample') or {}).get('whole_guest'),
                                                  (row.get('end_sample') or {}).get('whole_guest'))
    return result


def execution_totals(windows):
    """One row's resources over its agent execution windows (attempts are disjoint).

    Each part keeps its own counter source. The guest includes every other
    part, so parts are reported side by side and never added or subtracted;
    the NoCP row is the reference for the guest and harness parts.
    """
    from resource_metrics import metric
    deltas = [row.get('counter_deltas') or {} for row in windows]

    def total(values, unit):
        values = list(values)
        reason = 'no execution window' if not values else next((value.get('reason') or 'unavailable'
            if isinstance(value, dict) else 'not observed' for value in values
            if not isinstance(value, dict) or value.get('status') != 'ok'), None)
        return metric(None if reason else round(sum(value['value'] for value in values), 6), unit, reason)

    def task_counter(entry, field):
        # Native runc entries carry metrics/block_io; Docker entries a task role.
        part = (entry.get('roles') or {}).get('task', entry)
        return (part.get('metrics') or part).get(field) if field == 'cpu_seconds' else (part.get('block_io') or {}).get(field)

    io_fields = (('read_bytes', 'rbytes'), ('write_bytes', 'wbytes'))
    tasks = [entry for delta in deltas for entry in delta.get('task') or [{}]]
    peaks = [delta.get('whole_guest', {}).get('memory', {}).get('sampled_peak_total_minus_available_bytes')
             for delta in deltas]
    peak = total(peaks, 'bytes')
    if peak['status'] == 'ok':
        peak = metric(max(value['value'] for value in peaks), 'bytes')
    method = {}
    for role in ('native_controller', 'native_daemon'):
        present = [delta['roles'][role] for delta in deltas if role in (delta.get('roles') or {})]
        if not present:
            continue
        cpu = dict(total((value.get('cpu_seconds') for value in present), 'seconds'), basis='owned cgroup cpu.stat')
        if cpu['status'] != 'ok':
            cpu = dict(total((value.get('sampled_process_cpu_seconds') for value in present), 'seconds'),
                       basis='sampled process tree; short-lived children between samples are missed',
                       cgroup_reason=cpu['reason'])
        method[role] = dict(cpu_seconds=cpu, **{name: total(((value.get('block_io') or {}).get(field)
                            for value in present), 'bytes') for name, field in io_fields})
    return dict(windows=len(windows),
        wall_seconds=total((metric((row['end_monotonic_ns'] - row['begin_monotonic_ns']) / 1e9, 'seconds')
                            for row in windows), 'seconds'),
        guest=dict({name: total((delta.get('whole_guest', {}).get('cpu', {}).get(name) for delta in deltas), 'seconds')
                    for name in ('busy_seconds', 'user_seconds', 'system_seconds', 'iowait_seconds')},
                   sampled_peak_memory_bytes=peak,
                   scope='entire guest: task, method processes and kernel work, harness, background'),
        working_disk={name: total((delta.get('working_disk_io', {}).get(name) for delta in deltas), 'bytes')
                      for name in ('read_bytes', 'write_bytes')},
        task=dict(cpu_seconds=total((task_counter(entry, 'cpu_seconds') for entry in tasks), 'seconds'),
                  **{name: total((task_counter(entry, field) for entry in tasks), 'bytes') for name, field in io_fields},
                  scope='task container cgroup, including Pi, tool processes and any in-container method controller'),
        method=method or dict(status='not_applicable', reason='no method process registered (none, or in-kernel work)'),
        harness=dict(cpu_seconds=total((delta.get('host_process', {}).get('cpu_seconds') for delta in deltas), 'seconds'),
                     scope='harness Python process only, including in-process method driver work'),
        additive=False)


class TrialResources:
    """Observe owned userspace roles on one host clock; never invent an OS total.

    The HTTP gate, controller, auditor and verifier run in this Python process.
    Their costs are inseparable and are published as one measured role. Task
    collectors retain their own native cgroup/restore identity contracts.
    """

    def __init__(self, root, output, events, *, host_pid=None, proc_root='/proc', cgroup_root='/sys/fs/cgroup',
                 system=None, interval_sec=0.25, clock_ticks=None, page_size=None, method=None, parent_receipt=None, execution=None):
        import os
        import platform
        from collection import ResourceCollector
        self.execution = execution
        self.collection_enabled = execution["collection_enabled"] if execution else True
        if execution:
            interval_sec = execution["resource_sampling_interval_s"]
        self.root, self.output, self.events = Path(root), Path(output), events
        self.proc, self.system = Path(proc_root), system or platform.system()
        self._lock = threading.RLock()
        self.sampler_type = original_sampler(root)
        from resource_metrics import WorkingDiskIO
        self.working_disk_io = WorkingDiskIO(system=self.system, proc_root=self.proc) if self.collection_enabled else None
        self.sampler = self.sampler_type({'owned_processes': {}}, proc_root=self.proc, cgroup_root=cgroup_root,
                                        interval_sec=interval_sec, clock_ticks=clock_ticks, page_size=page_size,
                                        **({"enabled": self.collection_enabled} if execution else {}))
        self.sampler.begin()
        self.host = ResourceCollector(host_pid or os.getpid(), interval_sec, proc_root=self.proc,
            system=self.system, clock_ticks=clock_ticks, page_size=page_size)
        if self.collection_enabled:
            self.host.start()
        self.processes, self.domains, self.domain_failures = {}, {}, {}
        self.windows, self.open_windows, self.native_records = [], {}, []
        self.finished = None
        self.current_segment = None
        self.method = method
        self.parent_receipt = parent_receipt
        self.storage_sampler = self.storage_result = self.storage_driver = None
        self.storage_collection_attempt = None
        self.scorer_started = False
        self.storage_identity = {}
        self.storage_layout = {}
        self.storage_paired_records = []
        self.storage_workspace = self.storage_worker = None
        self.task_window_collectors = []
        # PublicEvents already redacts before its underlying EventLog emits.
        events.resources = self
        self.event_log = getattr(events, 'events', events)
        self.event_log.observers.append(self.observe)
        self._interval, self._ticks, self._pages = interval_sec, clock_ticks, page_size

    def owned_domain(self, role):
        """Create below our existing delegated cgroup; never enable controllers.

        A missing delegation is a coverage limitation, not a request to move the
        harness or change the VM's cgroup configuration.
        """
        import re
        if role in self.domains:
            return self.domains[role]
        if role in self.domain_failures:
            return None
        try:
            if self.system != 'Linux':
                raise ValueError('Linux delegated cgroup-v2 required')
            membership = [line[3:] for line in (self.proc/'self/cgroup').read_text().splitlines() if line.startswith('0::')]
            mounts = []
            for line in (self.proc/'self/mountinfo').read_text().splitlines():
                before, separator, after = line.partition(' - ')
                fields = before.split()
                if separator and after.split()[0] == 'cgroup2' and len(fields) >= 6:
                    decode = lambda value: re.sub(r'\\([0-7]{3})', lambda match: chr(int(match[1], 8)), value)
                    mounts.append((Path(decode(fields[3])), Path(decode(fields[4]))))
            if len(membership) != 1 or len(mounts) != 1:
                raise ValueError('one actual unified membership/mount required')
            logical = Path(membership[0])
            mount_root, mounted = mounts[0]
            if not logical.is_absolute() or '..' in logical.parts or not logical.is_relative_to(mount_root):
                raise ValueError('observer cgroup membership escapes observed mount')
            parent = mounted / logical.relative_to(mount_root)
            if parent.resolve() != parent or mounted.resolve() != self.sampler.cgroup_root:
                raise ValueError('observer delegated cgroup mount identity differs')
            # Occupied systemd login scopes commonly have no controllers
            # delegated to children. An owned fresh child of the observed root
            # can use controllers ALREADY enabled there; never enable or move
            # anything in the user's/session's cgroup hierarchy.
            controllers = set((parent/'cgroup.subtree_control').read_text().split())
            if not {'cpu', 'memory'} <= controllers:
                parent = mounted
                controllers = set((parent/'cgroup.subtree_control').read_text().split())
            if not {'cpu', 'memory'} <= controllers:
                raise ValueError('neither current delegation nor observed root has existing cpu/memory child controllers')
            path = self.sampler.create_cgroup_scope(role, parent)
            self.domains[role] = str(path)
            return str(path)
        except (OSError, ValueError, RuntimeError, KeyError) as error:
            self.domain_failures[role] = type(error).__name__ + ': ' + str(error)
            return None

    def docker_options(self, role, docker='docker'):
        """Charge a fresh Docker subtree to its existing owned parent domain.

        systemd Docker requires delegated slice ownership, which this harness
        does not manufacture. Preserve that limitation rather than attach a
        shared system slice or relabel the Docker CLI as grader CPU.
        """
        try:
            driver = subprocess.check_output([docker, 'info', '--format', '{{.CgroupDriver}}'], text=True, timeout=10).strip()
            if driver != 'cgroupfs':
                raise ValueError('Docker ' + driver + ' driver requires an independently delegated systemd slice')
            path = self.owned_domain(role)
            if path is None:
                return []
            return ['--cgroup-parent', '/' + str(Path(path).relative_to(self.sampler.cgroup_root))]
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            self.domain_failures[role] = type(error).__name__ + ': ' + str(error)
            return []

    def launch_command(self, role, command):
        path = self.owned_domain(role)
        if path is None:
            return list(command)
        return [sys.executable, str(self.root/'benchmark/harness/trace/resource_metrics.py'),
                'exec-in-cgroup', path, '--', *map(str, command)]

    def register_process(self, role, pid, *, owner_reference, expected_identity=None):
        """Only caller-owned process handles/receipts, never process-name search."""
        from collection import ResourceCollector
        if not self.collection_enabled:
            return
        key = (role, pid)
        if key in self.processes:
            return
        collector = ResourceCollector(pid, self._interval, proc_root=self.proc, system=self.system,
            clock_ticks=self._ticks, page_size=self._pages).start()
        first = collector.samples[0]
        if expected_identity is not None and collector.identity != expected_identity:
            collector.stop()
            self.domain_failures[role] = 'owned PID/starttime changed since its launch receipt'
            return
        self.processes[key] = dict(collector=collector, owner_reference=owner_reference,
            parent_pid=None, identity=collector.identity, cgroup_membership=first.get('cgroup_membership'))
        try:
            rows, _ = sys.modules[self.sampler_type.__module__].read_processes(self.proc, [pid])
            self.processes[key]['parent_pid'] = rows[pid]['ppid']
        except KeyError:
            pass
        self.sampler.update_scopes({role: dict(root_pids=[pid])})

    def bind_driver(self, driver):
        if driver is None:
            return
        self.storage_driver = driver
        adapter = getattr(driver, 'adapter', None)
        for owner, attribute, role, reference in ((driver, 'daemon', 'native_daemon', 'ContextFS.daemon'),
                (adapter, 'process', 'native_controller', 'AgentSfsDriver.adapter.process'),
                (adapter, '_process', 'native_daemon', 'BranchFS.adapter._process')):
            process = getattr(owner, attribute, None)
            if process is not None and type(getattr(process, 'pid', None)) is int:
                self.register_process(role, process.pid, owner_reference=reference)

    def _storage_purposes(self, layout, worker_roots, *, retain_previous=True):
        """Rebind current purpose views while preserving retained session history."""
        import copy
        purposes={name:dict(current_status='not_applicable',retained_status='not_applicable') for name in
            ('task_state.project','agent_state','native_checkpoint_payload.filesystem',
             'native_checkpoint_payload.process','native_metadata.current','native_metadata.history','base_runtime_dependencies')}
        purposes.update(copy.deepcopy(layout.get('purpose_groups',{})))
        purposes['task_state.project']['current']=list(layout['logical_roots'][:1])
        purposes['task_state.project']['retained_status']='unavailable'
        purposes['task_state.project']['scope']='effective project files including existing inputs and tool-created outputs; HOME/cache/tmp subgroups may overlap'
        agent=purposes['agent_state']
        previous=(getattr(self.storage_sampler,'purpose_groups',{}) or {}).get('agent_state',{}) if retain_previous else {}
        sessions=[path for path in worker_roots if path in getattr(self,'storage_worker_session_roots',())]
        agent['current']=list(dict.fromkeys([*agent.get('current',[]),*sessions]))
        agent['retained']=list(dict.fromkeys([*previous.get('retained',[]),*agent.get('retained',[]),*sessions]))
        agent_metadata=purposes.setdefault('agent_state.metadata',{})
        previous_metadata=(getattr(self.storage_sampler,'purpose_groups',{}) or {}).get('agent_state.metadata',{}) if retain_previous else {}
        agent_metadata['current']=list(dict.fromkeys([*agent_metadata.get('current',[]),*self.storage_metadata_roots,
            *[path for path in worker_roots if path not in sessions]]))
        agent_metadata['retained']=list(dict.fromkeys([*previous_metadata.get('retained',[]),
            *agent_metadata.get('retained',[]),*agent_metadata['current']]))
        metadata=purposes['native_metadata.current']
        metadata['current']=list(dict.fromkeys(metadata.get('current',[])))
        metadata['retained']=list(dict.fromkeys([*metadata.get('retained',[]),*metadata['current']]))
        # Reuse the sealed managed-state mapping. These are nonadditive views
        # within the project, not new storage locations or origin attribution.
        project=Path(layout['logical_roots'][0])
        for name,relative in getattr(self,'storage_task_subgroups',{}).items():
            purposes['task_state.'+name]=dict(current=[project/path for path in relative],
                scope='declared managed task-state subgroup; nonadditive with project')
        if layout.get('no_history'):
            purposes['task_state.project']['retained']=list(layout['allocated_roots'])
        dependency=purposes['base_runtime_dependencies']
        dependency.setdefault('scope',layout.get('shared_dependencies','shared immutable image/runtime/build excluded from trial checkpoint storage'))
        if dependency.get('current_status') == 'not_applicable':
            dependency.update(current_status='shared_dependency_excluded',retained_status='shared_dependency_excluded')
        for declaration in purposes.values():
            for membership in ('current','retained'):
                if declaration.get(membership):
                    declaration.pop(membership+'_status',None)
        return purposes

    def begin_storage(self, driver, *, worker, workspace, spec, manifest, metadata_roots=(), aggregate_only=True):
        """Prepared current state, before agent tools; no checkpoint or barrier."""
        if self.storage_sampler is not None or self.storage_result is not None:
            return
        if self.execution and not self.execution["collection_enabled"]:
            self.storage_identity = dict(evaluation_execution=self.execution)
            return
        from storage_metrics import StorageSampler
        self.storage_workspace, self.storage_worker = Path(workspace), worker
        self.storage_private_rootfs_uncovered=bool((getattr(worker,'execution_policy',None) or {}).get('writable_rootfs'))
        self._bind_task_window_collector(worker)
        self.bind_driver(driver)
        layout = (driver.storage_layout() if driver is not None else
                  dict(logical_roots=[workspace], allocated_roots=[workspace], task_roots=[workspace], no_history=True, isolated_domain=True))
        layout = dict(layout)
        live, retained = list(layout['logical_roots']), list(layout['allocated_roots'])
        live.extend(metadata_roots)
        retained.extend(metadata_roots)
        self.storage_metadata_roots = tuple(metadata_roots)
        self.storage_layout_agent_roots = tuple(layout.get('agent_roots', ()))
        self.storage_harness_exclude_paths=list(layout.get('harness_exclude_paths',[]))
        if getattr(worker,'layout',None) is not None:
            self.storage_harness_exclude_paths.append(worker.layout)
        self.storage_worker_session_roots=tuple([worker.sessions] if getattr(worker,'sessions',None) is not None else [])
        self.storage_task_subgroups={}
        task_state=spec.get('task_state') or {}
        for row in task_state.get('roots',[]):
            name='home' if row.get('path') == task_state.get('identity',{}).get('effective_home') else 'cache_config_data'
            self.storage_task_subgroups.setdefault(name,[]).append(row['relative'])
        managed=task_state.get('managed_paths',{})
        for key,path in task_state.get('environment',{}).items():
            if key == 'HOME' or path not in managed:
                continue
            name='cache' if 'CACHE' in key.upper() else 'config_data'
            self.storage_task_subgroups.setdefault(name,[]).append(managed[path])
        temporary=spec.get('temporary_state_profile') or {}
        if temporary.get('backing_root'):
            self.storage_task_subgroups['tmp']=[temporary['backing_root']]
        self.storage_method_live_roots = tuple(live)
        self.storage_method_retained_roots = tuple(retained)
        excluded = list(layout.get('exclude_paths', ()))
        # Public Pi session/Goal JSONL and worker config are real persistent
        # state. Controller logs/mailboxes and scorer copies are instrumentation.
        for attribute in ('sessions',):
            path = getattr(worker, attribute, None)
            if path is not None:
                live.append(path)
                retained.append(path)
        state = getattr(worker, 'state', None)
        if state is not None:
            config = Path(state)/'worker-config.json'
            live.append(config)
            retained.append(config)
        control = getattr(worker, 'control', None)
        if control is not None:
            epoch = Path(control)/'epoch.json'
            live.append(epoch)
            retained.append(epoch)
        self.storage_worker_live_roots = tuple(path for path in live if path not in self.storage_method_live_roots)
        model = spec.get('model') or {}
        adapter = getattr(driver, 'adapter', None)
        actual = getattr(adapter, 'config', {})
        configuration = (getattr(driver,'build_configuration',None) or getattr(driver,'setup_receipt',None) or {})
        import platform
        self.storage_identity = dict(run_id=manifest.get('run_id', self.events.identity.get('runId')),
            trial_id=self.events.identity.get('trialId'),
            method=self.method, arm=getattr(driver, 'arm', spec.get('arm')),
            actual_configuration=dict({key: actual[key] for key in ('agentfs_policy_mode','agentfs_schedule',
                'agentfs_replacement_policy','agentfs_route_limit',
                'required_persistent_paths','approved_regenerable_paths') if key in actual},
                **{key:configuration[key] for key in ('build_profile','control_profile','ebpf') if key in configuration}),
            execution_configuration={key:spec[key] for key in ('temporary_state_profile','required_persistent_paths',
                'approved_regenerable_paths','resources','runtime_profile','max_continuations',
                'max_tools','wall_seconds') if key in spec},
            calibration_profile=manifest.get('calibration_profile'),
            model={key:model[key] for key in ('provider','id','reasoning','fixture','contextWindow') if key in model},
            budget={key:spec[key] for key in ('max_attempts','max_model_requests','max_total_output_tokens',
                'max_requests','max_tokens','max_seconds') if key in spec},
            actual_budget_configuration=manifest.get('budget_configuration',{}),
            task=manifest.get('task',{}), image=spec.get('image'),
            source_policy=manifest.get('source_policy'), patched=manifest.get('patched'),
            runtime_artifact_id=manifest.get('runtime_artifact_id'),
            kernel=layout.get('kernel_identity') or dict(system=platform.system(),release=platform.release()),
            configuration_scope='actual selected method arm and adapter configuration; labels do not imply an implemented ablation')
        declaration = {key:value for key,value in layout.items() if key not in ('logical_roots','allocated_roots')}
        self.storage_layout = json.loads(json.dumps(declaration,default=str))
        arguments = {key:value for key,value in layout.items() if key in ('zfs_dataset','isolated_domain','no_history',
            'current_view_allocation_basis','current_view_allocation_real','task_roots','logical_root_excludes','storage_partitions',
            'coverage_reason','current_scope','retained_scope','comparison_kind','native_accounting','logical_current_scope')}
        if layout.get('no_history'):
            arguments['current_native_roots'] = live
        # A ZFS boundary first syncs the pool, writing back what preparation left
        # dirty (CRAB's copied rootfs); on a slow disk that can take minutes. It is
        # outside the measured window and gets the preparation bound shared with
        # worker readiness and the owned container lifecycle. Every method's begin
        # boundary flushes its own filesystems the same way, under the same bound
        # (syncfs; the copied task tree of NoCP, BranchFS, ContextFS, DeltaFS-core
        # and RegenFS was otherwise written back inside their measured tools),
        # and records its storage configuration (mount options, ZFS properties).
        from worker_client import READINESS_TIMEOUT_S
        self.storage_sampler = StorageSampler(live,retained,exclude_paths=excluded,
            identity=self.storage_identity,zfs_sync_timeout_s=READINESS_TIMEOUT_S,
            boundary_flush_timeout_s=READINESS_TIMEOUT_S,record_configuration=True,
            aggregate_only=aggregate_only,
            purpose_groups={} if aggregate_only else self._storage_purposes(layout,self.storage_worker_live_roots,retain_previous=False),**arguments)
        self.storage_sampler.agent_roots = tuple(dict.fromkeys([*self.storage_layout_agent_roots, *self.storage_worker_live_roots]))
        with (self.window('pre_run_storage_collection', roles=['combined_host_harness']) if self.execution else nullcontext()):
            self.storage_sampler.begin(dict(phase='prepared-before-agent-tools', run_id=self.storage_identity['run_id']))
            self.storage_disk_begin = self._work_disk_observation()

    def _work_disk_observation(self):
        """Used bytes of the filesystem holding the trial output, and the
        output's files outside the declared storage domain (harness records,
        method runtime files), for the final whole-disk reconciliation."""
        from storage_metrics import collect_tree
        from resource_metrics import metric
        sampler = self.storage_sampler
        try:
            info = os.statvfs(self.output)
            output = self.output.resolve()
            # Mounts below the output (FUSE views, a ZFS rootfs) are other filesystems.
            with open('/proc/self/mountinfo') as table:
                mounts = [Path(line.split()[4].encode().decode('unicode_escape')) for line in table]
            mounts = [path for path in mounts if output in path.parents]
            outside = collect_tree([output], exclude_paths=[*sampler.logical_roots, *sampler.allocated_roots, *mounts],
                                   include_inode_membership=False)['inode_allocated_bytes']
            observation = dict(device=os.stat(self.output).st_dev, used_bytes=metric((info.f_blocks - info.f_bfree) * info.f_frsize),
                               output_outside_domain_bytes=outside)
        except OSError as error:
            return dict(device=None, used_bytes=metric(reason=str(error)), output_outside_domain_bytes=metric(reason=str(error)))
        if sampler.native_accounting:
            observation['pool_allocated_bytes'] = self._pool_allocated(sampler.zfs_dataset)
        return observation

    @staticmethod
    def _pool_allocated(dataset):
        """The ZFS pool's own allocated bytes (`zpool get allocated`)."""
        from resource_metrics import metric
        pool = dataset.split('/', 1)[0] if isinstance(dataset, str) and dataset else None
        if pool is None:
            return metric(reason='no ZFS dataset declared')
        try:
            result = subprocess.run(['zpool', 'get', '-Hp', '-o', 'value', 'allocated', pool],
                                    capture_output=True, text=True, timeout=30, check=True)
            return metric(int(result.stdout.strip()))
        except (OSError, subprocess.SubprocessError, ValueError) as error:
            return metric(reason='ZFS pool allocation unavailable: ' + str(error))

    def _work_disk_check(self, begin, end):
        """Whole work-disk growth minus the output's non-domain files minus the
        declared domain's growth: writes the storage accounting did not see.
        A native ZFS pool reconciles its ZFS and external parts separately."""
        from resource_metrics import metric
        growth = self.storage_result.get('per_run_growth', {}).get('total_retained_bytes') or metric(reason='domain growth unavailable')
        parts = [begin['used_bytes'], end['used_bytes'], begin['output_outside_domain_bytes'], end['output_outside_domain_bytes'], growth]
        reason = next((part['reason'] for part in parts if part['status'] != 'ok'), None)
        if reason is None and begin['device'] != end['device']:
            reason = 'trial output moved to another filesystem'
        result = dict(begin=begin, end=end, domain_growth_bytes=growth,
                      native_zfs_pool=bool(self.storage_sampler.native_accounting),
                      scope='statvfs of the filesystem holding the trial output; residual = disk growth - output non-domain growth - domain growth')
        if reason is not None:
            return dict(result, residual_bytes=metric(reason=reason), qualified=False)
        disk = ((end['used_bytes']['value'] - begin['used_bytes']['value'])
                - (end['output_outside_domain_bytes']['value'] - begin['output_outside_domain_bytes']['value']))
        if not result['native_zfs_pool']:
            residual, tolerance = disk - growth['value'], max(8 << 20, abs(growth['value']) // 100)
            return dict(result, residual_bytes=metric(residual), tolerance_bytes=metric(tolerance), qualified=abs(residual) <= tolerance)
        # CRAB's pool file is fully preallocated before the row, so ZFS writes
        # never grow the disk: the disk carries the external (CRIU, metadata)
        # files, and the pool's own allocation carries the ZFS dataset.
        components = [((self.storage_result.get(label) or {}).get('native_domains') or {}).get('components') or {}
                      for label in ('initial', 'final')]
        def delta(names):
            parts = [side.get(name) or metric(reason='native component ' + name + ' unavailable')
                     for side in components for name in names]
            missing = next((part['reason'] for part in parts if part['status'] != 'ok'), None)
            if missing:
                return metric(reason=missing)
            return metric(sum(components[1][name]['value'] - components[0][name]['value'] for name in names))
        pool = [side.get('pool_allocated_bytes') or metric(reason='pool allocation not observed') for side in (begin, end)]
        pool_reason = next((part['reason'] for part in pool if part['status'] != 'ok'), None)
        checks = {}
        for name, observed, accounted in (
                ('disk', metric(disk), delta(('e_retained',))),
                ('pool', metric(reason=pool_reason) if pool_reason else metric(pool[1]['value'] - pool[0]['value']),
                 delta(('z_current', 'z_history')))):
            missing = next((part['reason'] for part in (observed, accounted) if part['status'] != 'ok'), None)
            if missing:
                checks[name] = dict(residual_bytes=metric(reason=missing), qualified=False)
                continue
            tolerance = max(8 << 20, abs(accounted['value']) // 100)
            residual = observed['value'] - accounted['value']
            checks[name] = dict(observed_growth_bytes=observed, accounted_growth_bytes=accounted, residual_bytes=metric(residual),
                                tolerance_bytes=metric(tolerance), qualified=abs(residual) <= tolerance)
        checks['disk']['scope'] = 'work-disk growth minus output non-domain growth, against the external native files'
        checks['pool']['scope'] = 'zpool allocated growth against the leaf dataset and snapshot bytes'
        result.update(residual_bytes=checks['disk']['residual_bytes'], native_checks=checks,
                      qualified=all(check['qualified'] for check in checks.values()),
                      scope='native ZFS pool: the disk against the external native files, the pool against the dataset (native_checks)')
        if 'tolerance_bytes' in checks['disk']:
            result['tolerance_bytes'] = checks['disk']['tolerance_bytes']
        return result

    def _checkpoint_growth(self, inventory):
        """Extra retained bytes per checkpoint from the retained checkpoints, after settlement."""
        from storage_metrics import checkpoint_growth, zfs_written
        sampler = self.storage_sampler
        # First-reference credit needs creation order. Inventories list in
        # their own order (ContextFS appends checkpoints its capped file
        # dropped), so sort by the one native order key every point carries.
        for key in ('generation', 'native_timestamp_ms', 'native_created_at'):
            values = [point.get(key) for point in inventory]
            if values and all(value is not None for value in values) and len({type(value) for value in values}) == 1:
                inventory, ordering = sorted(inventory, key=lambda point: point[key]), 'native ' + key
                break
        else:
            ordering = 'native inventory order'
        points = [dict(checkpoint_id=point['checkpoint_id'],
                       references=point.get('backing_references', []) if point.get('retention_state') == 'retained' else [])
                  for point in inventory]
        native = sampler.native_accounting
        if native:
            roots = list(dict.fromkeys(path for paths in native['external_groups'].values() for path in paths))
            increments = {str(point['checkpoint_id']): [zfs_written(snapshot.get('dataset'))
                          for snapshot in point.get('native_zfs_snapshots', [])] for point in inventory}
        else:
            roots, increments = sampler.allocated_roots, None
        return dict(checkpoint_growth(roots, points, exclude_paths=sampler.exclude_paths, native_increments=increments),
                    ordering=ordering)

    def _container_rootfs_writes(self):
        """Bytes the task wrote to its container's own writable layer, outside every method's scope."""
        from resource_metrics import metric
        name = getattr(self.storage_worker, 'name', None)
        scope = 'docker SizeRw of the task container: writes outside the workspace and its managed aliases'
        if self.method == 'crab':
            return dict(bytes=metric(reason='CRAB checkpoints the whole container rootfs dataset'), scope=scope)
        if not isinstance(name, str) or not name:
            return dict(bytes=metric(reason='no task container'), scope=scope)
        try:
            result = subprocess.run(['docker', 'container', 'inspect', '--size', '--format', '{{json .SizeRw}}', name],
                                    capture_output=True, text=True, timeout=120, check=True)
            value = json.loads(result.stdout)
            if type(value) is not int or value < 0:
                raise ValueError('invalid SizeRw')
            return dict(bytes=metric(value), container=name, scope=scope,
                        writable_rootfs=bool(getattr(self, 'storage_private_rootfs_uncovered', False)))
        except (OSError, subprocess.SubprocessError, ValueError) as error:
            return dict(bytes=metric(reason='container writable layer size unavailable: ' + str(error)), container=name, scope=scope)

    def bind_storage_worker(self, worker):
        """Current incarnation changes; prior session storage remains retained."""
        self.storage_worker = worker
        self.storage_private_rootfs_uncovered=(getattr(self,'storage_private_rootfs_uncovered',False)
            or bool((getattr(worker,'execution_policy',None) or {}).get('writable_rootfs')))
        self._bind_task_window_collector(worker)
        if self.storage_sampler is None or self.storage_result is not None:
            return
        if self.storage_driver is not None:
            layout = self.storage_driver.storage_layout()
            self.storage_method_live_roots = tuple([*layout['logical_roots'],*self.storage_metadata_roots])
            self.storage_method_retained_roots = tuple([*layout['allocated_roots'],*self.storage_metadata_roots])
        self.storage_worker_session_roots=tuple([worker.sessions] if getattr(worker,'sessions',None) is not None else [])
        if getattr(worker,'layout',None) is not None:
            self.storage_harness_exclude_paths.append(worker.layout)
        worker_roots = []
        sessions = getattr(worker,'sessions',None)
        if sessions is not None:
            worker_roots.append(sessions)
        for attribute, filename in (('state','worker-config.json'),('control','epoch.json')):
            root = getattr(worker,attribute,None)
            if root is not None:
                worker_roots.append(Path(root)/filename)
        live = [*self.storage_method_live_roots,*worker_roots]
        self.storage_worker_live_roots = tuple(worker_roots)
        self.storage_sampler.logical_roots = tuple(live)
        self.storage_sampler.agent_roots = tuple(dict.fromkeys([*self.storage_layout_agent_roots, *worker_roots]))
        self.storage_sampler.allocated_roots = tuple(dict.fromkeys(
            [*self.storage_sampler.allocated_roots,*self.storage_method_retained_roots,*worker_roots]))
        if self.storage_driver is None:
            layout=dict(logical_roots=self.storage_method_live_roots,allocated_roots=self.storage_method_retained_roots,no_history=True)
        if not self.storage_sampler.aggregate_only:
            self.storage_sampler.purpose_groups=self._storage_purposes(layout,worker_roots)
        if layout.get('native_accounting'):
            self.storage_sampler.native_accounting=layout['native_accounting']
            self.storage_sampler.zfs_dataset=layout.get('zfs_dataset')
        if self.storage_sampler.no_history and self.storage_sampler.current_native_roots is not None:
            self.storage_sampler.current_native_roots = tuple(live)

    def bind_recovery_pair_storage(self, recovery):
        """Only the authoritative JSONL actually used by filesystem restore.

        ContextFS navigation and CRAB process restore retain their original
        session authority; their outer exports are diagnostic evidence.
        """
        if self.method not in ('agentsfs','branchfs','deltafs-core') or recovery is None or self.storage_sampler is None:
            return
        directory = Path(recovery.output)
        pair_path = directory/'recovery-pair.json'
        session_path = directory/'session-original.json'
        if not pair_path.is_file() or not session_path.is_file():
            return
        pair = json.loads(pair_path.read_text())
        session = json.loads(session_path.read_text())
        paired = directory/Path(session['path']).name
        if paired.is_symlink() or not paired.is_file():
            raise RuntimeError('required paired authoritative session storage is missing or not a regular file')
        native = pair.get('native_point') or {}
        checkpoint = native.get('generation',native.get('identifier',native.get('checkpoint_id')))
        record = dict(checkpoint_id=checkpoint,session_sha256=pair['session_sha256'],
            integrity_scope='digest declared by recovery metadata; actual restore owns payload integrity validation',
            backing_references=[str(paired),str(pair_path)],
            scope='authoritative filesystem-checkpoint session/Goal copy used for public reopen; required recovery pair metadata')
        if record not in self.storage_paired_records:
            self.storage_paired_records.append(record)
        self.storage_sampler.allocated_roots = tuple(dict.fromkeys(
            [*self.storage_sampler.allocated_roots,paired,pair_path]))
        if not self.storage_sampler.aggregate_only:
            purposes=self.storage_sampler.purpose_groups
            purposes['agent_state'].setdefault('retained',[]).append(paired)
            purposes['native_metadata.history'].setdefault('retained',[]).append(pair_path)

    def seal_storage(self, *, status=None, settled=False, recovery=None):
        """Seal retained evidence before scoring or owned resource teardown."""
        with self._lock:
            if self.storage_collection_attempt is not None:
                return self.storage_result
            import time
            started = time.monotonic_ns()
            errors, inventory = [], []
            final_layout = {}
            self.storage_collection_attempt = dict(status='collecting',started_monotonic_ns=started,
                final_settlement_proven=settled,sealed_before_scorer_cleanup=not self.scorer_started)
            try:
                if self.scorer_started:
                    raise RuntimeError('storage collection cannot begin after scorer admission')
                if self.storage_sampler is not None:
                    self.begin_window('post_run_storage_collection', roles=['combined_host_harness'])
                self.bind_recovery_pair_storage(recovery)
                if self.storage_sampler is None:
                    from resource_metrics import metric
                    missing = metric(reason='prepared storage state was not available before failure/cleanup')
                    disabled = bool(self.execution and not self.execution['collection_enabled'])
                    if disabled:
                        missing = dict(status='not-collected', value=None, reason='public boundary storage collection disabled')
                    self.storage_result = dict(schema='storage-metrics-v1', identity=self.storage_identity,
                        initial=None,final=dict(per_run={name:missing for name in
                            ('total_retained_bytes','current_state_only_bytes','checkpoint_overhead_bytes','storage_amplification')}),
                        events=[],checkpoint_inventory=[],coverage=dict(status='not-collected' if disabled else 'unavailable',reason=missing['reason']))
                else:
                    if self.storage_driver is not None and hasattr(self.storage_driver,'storage_inventory'):
                        try:
                            # Full references (ContextFS CAS objects, CRAB snapshots) for the checkpoint growth series.
                            inventory = self.storage_driver.storage_inventory()
                        except Exception as error:
                            errors.append('native inventory: ' + str(error))
                    for point in inventory:
                        key = str(point['checkpoint_id'])
                        old = self.storage_sampler.checkpoints.get(key, {})
                        if key not in self.storage_sampler.checkpoints:
                            self.storage_sampler.event('retained-native-checkpoint', dict(point,
                                observation_phase='post-run-discovered-completion',
                                completion_monotonic_ns=point.get('completion_monotonic_ns')))
                        row = self.storage_sampler.checkpoints[key]
                        row.update(point)
                        parent_supplied = point.get('parent_id') is not None or bool(point.get('parent_ids'))
                        row['ancestry_coverage'] = ('native parent supplied by final inventory' if parent_supplied else
                            'native parent not supplied by final inventory; no ancestry inferred from numeric IDs')
                        row['end_observation'] = dict(phase='post-run-before-scorer-cleanup',
                            sampled_monotonic_ns=time.monotonic_ns(),retention_state=point.get('retention_state','unknown'),
                            ancestry_coverage=row['ancestry_coverage'])
                        if (point.get('reference_coverage') or {}).get('status') == 'unavailable':
                            errors.append('checkpoint '+key+' reference graph: '+point['reference_coverage'].get('reason','unavailable'))
                        if point.get('completion_status') != 'completed' or point.get('retention_state') != 'retained':
                            errors.append('checkpoint '+key+' native completion/retention unavailable')
                        if any(image.get('status') == 'unavailable' for image in point.get('native_process_images',[])):
                            errors.append('checkpoint '+key+' required native process metadata unavailable')
                        if old.get('creation_observation'):
                            row['creation_observation'] = old['creation_observation']
                    for paired in self.storage_paired_records:
                        key = str(paired['checkpoint_id'])
                        row = self.storage_sampler.checkpoints.get(key)
                        if row is not None:
                            row['paired_session_storage'] = paired
                            row['backing_references'] = list(dict.fromkeys(
                                [*row.get('backing_references',[]),*paired['backing_references']]))
                    # Native retention can publish new owned directories during
                    # execution. Refresh declarations at the final boundary,
                    # without treating an absent declared root as zero.
                    if self.storage_driver is not None:
                        try:
                            final_layout = self.storage_driver.storage_layout()
                        except Exception as error:
                            errors.append('final native storage declaration: '+str(error))
                            final_layout = dict(allocated_roots=[])
                        if 'logical_roots' in final_layout:
                            self.storage_sampler.logical_roots = tuple(dict.fromkeys(
                                [*final_layout['logical_roots'],*self.storage_metadata_roots,*self.storage_worker_live_roots]))
                        if 'logical_roots' in final_layout and not self.storage_sampler.aggregate_only:
                            self.storage_sampler.purpose_groups=self._storage_purposes(final_layout,self.storage_worker_live_roots)
                        if final_layout.get('native_accounting'):
                            self.storage_sampler.native_accounting=final_layout['native_accounting']
                            self.storage_sampler.zfs_dataset=final_layout.get('zfs_dataset')
                        retained = list(self.storage_sampler.allocated_roots)
                        retained.extend(final_layout['allocated_roots'])
                        for point in inventory:
                            if not self.storage_sampler.aggregate_only and point.get('retention_state') == 'retained':
                                retained.extend(point.get('backing_references',[]))
                        self.storage_sampler.allocated_roots = tuple(dict.fromkeys(retained))
                    if not self.storage_sampler.aggregate_only:
                        for point in inventory:
                            for name,paths in point.get('purpose_references',{}).items():
                                group=self.storage_sampler.purpose_groups.setdefault(name,{})
                                group['retained']=list(dict.fromkeys([*group.get('retained',[]),*paths]))
                                reference_coverage=point.get('reference_coverage') or {}
                                if reference_coverage.get('status') == 'unavailable' and reference_coverage.get('purpose',name) == name:
                                    group.update(coverage_status='partial',coverage_reason=reference_coverage.get('reason'))
                            if any(row.get('status') == 'unavailable' for row in point.get('native_process_images',[])):
                                group=self.storage_sampler.purpose_groups.setdefault('native_checkpoint_payload.process',{})
                                group.update(coverage_status='partial',coverage_reason='required published native process images unavailable')
                        for paired in self.storage_paired_records:
                            self.storage_sampler.purpose_groups['agent_state'].setdefault('retained',[]).append(paired['backing_references'][0])
                            self.storage_sampler.purpose_groups['native_metadata.history'].setdefault('retained',[]).append(paired['backing_references'][1])
                        self.storage_sampler.reference_groups = {
                            str(point['checkpoint_id']):point.get('backing_references',[])
                            if point.get('retention_state') == 'retained' else []
                            for point in self.storage_sampler.checkpoints.values()}
                        for point in self.storage_sampler.checkpoints.values():
                            for index,image in enumerate(point.get('native_process_images',[])):
                                if image.get('status') == 'observed':
                                    key='__process_image__:'+str(point['checkpoint_id'])+':'+str(index)
                                    self.storage_sampler.reference_groups[key]=[image['directory']]
                    self.storage_result = self.storage_sampler.end(dict(phase='post-run-before-scorer-cleanup',settled=settled))
                    self.storage_result['checkpoint_growth'] = self._checkpoint_growth(inventory)
                    if self.storage_sampler.aggregate_only:
                        # Per-object references served the growth series; the record keeps their digest.
                        from storage_metrics import summarize_references
                        self.storage_result['checkpoint_inventory'] = list(map(summarize_references,
                                                                              self.storage_result['checkpoint_inventory']))
                    if getattr(self, 'storage_disk_begin', None) is not None:
                        self.storage_result['work_disk_check'] = self._work_disk_check(
                            self.storage_disk_begin, self._work_disk_observation())
                    self.storage_result['container_rootfs_writes'] = self._container_rootfs_writes()
                    if self.storage_sampler.aggregate_only:
                        self.storage_result['harness_records']=dict(status='not-collected',
                            reason='aggregate boundary storage never scans output/candidate/scorer trees',included_in_native_totals=False)
                    else:
                        from storage_metrics import collect_tree
                        # One final observation of existing trial-owned files. The
                        # storage/report artifacts written afterwards are excluded.
                        payload_excludes=list(dict.fromkeys([*self.storage_harness_exclude_paths,
                            *(final_layout.get('harness_exclude_paths',[]) if self.storage_driver is not None else [])]))
                        harness_excludes=[*self.storage_sampler.logical_roots,*self.storage_sampler.allocated_roots,
                            self.output/'storage-metrics.json',self.output/'trial-resources.json',*payload_excludes]
                        self.storage_result['harness_records']=dict(tree=collect_tree([self.output],exclude_paths=harness_excludes),
                            sampled_monotonic_ns=time.monotonic_ns(),boundary='final reporting boundary before storage/report writes',
                            included_in_native_totals=False,recursive_remeasurement=False,
                            excluded_dependency_payload_paths=list(map(str,payload_excludes)))
                    self.storage_result['paired_recovery_storage'] = self.storage_paired_records
                    if not self.storage_sampler.aggregate_only:
                        groups = self.storage_result['final']['allocated_domain'].get('reference_groups',{})
                        for point in self.storage_result['checkpoint_inventory']:
                            observed = groups.get(str(point['checkpoint_id']))
                            if observed is not None:
                                reference_coverage = point.get('reference_coverage') or {}
                                if reference_coverage.get('status') == 'unavailable':
                                    observed['coverage_status'] = 'partial'
                                    observed['coverage_reason'] = reference_coverage.get('reason')
                                point.setdefault('end_observation',dict(phase='post-run-before-scorer-cleanup'))['backing_tree'] = observed
                            for index,image in enumerate(point.get('native_process_images',[])):
                                if image.get('status') != 'observed':
                                    continue
                                key='__process_image__:'+str(point['checkpoint_id'])+':'+str(index)
                                tree=groups.get(key,{})
                                identity=tree.get('root_identities',{}).get(image['directory'])
                                if (identity != image.get('directory_identity') or
                                        tree.get('logical_content_bytes',{}).get('status') != 'ok'):
                                    image.update(status='unavailable',reason='native process image directory missing, replaced or unreadable at final boundary')
                                    errors.append('checkpoint '+str(point['checkpoint_id'])+' process image: '+image['reason'])
                                else:
                                    image.update(size_bytes=tree['logical_content_bytes']['value'],
                                        inode_allocated_bytes=tree['inode_allocated_bytes'],
                                        size_basis='regular-file pathname bytes from final directory reference ledger',
                                        end_observation=tree)
                    if hasattr(self.storage_driver,'storage_native_observations'):
                        self.storage_result['native_components'] = self.storage_driver.storage_native_observations()
                    limitations = errors + ([] if settled else ['final tool/native settlement not proven'])
                    if self.storage_sampler.coverage_reason:
                        limitations.append(self.storage_sampler.coverage_reason)
                    final_sample = self.storage_result['final']
                    for name in ('total_retained_bytes','current_state_only_bytes'):
                        observed = final_sample['per_run'][name]
                        if observed.get('status') != 'ok':
                            limitations.append(name+': '+str(observed.get('reason')))
                    self.storage_result['coverage'] = dict(status='partial' if limitations else 'observed',reasons=limitations)
                    self.storage_result['storage_layout'] = self.storage_layout
                self.storage_result.update(outcome=status, final_settlement_proven=settled,
                    sealed_before_scorer_cleanup=True, collection_wall_ns=time.monotonic_ns()-started,
                    performance_artifact='trial-resources.json', configuration_identity=self.storage_identity)
                atomic_json(self.output/'storage-metrics.json',self.storage_result)
                self.storage_collection_attempt['status']='completed'
            except Exception as error:
                reason=type(error).__name__+': '+str(error)
                self.storage_collection_attempt.update(status='failed',error=reason)
                from resource_metrics import metric
                missing=metric(reason=reason)
                self.storage_result=dict(schema='storage-metrics-v1',identity=self.storage_identity,initial=None,
                    final=dict(per_run={name:missing for name in ('total_retained_bytes','current_state_only_bytes',
                        'checkpoint_overhead_bytes','storage_amplification')}),
                    coverage=dict(status='unavailable',reason=reason),events=[],checkpoint_inventory=[],
                    final_settlement_proven=settled,sealed_before_scorer_cleanup=not self.scorer_started)
                raise
            finally:
                self.storage_collection_attempt['finished_monotonic_ns']=time.monotonic_ns()
                if self.storage_sampler is not None and not self.scorer_started:
                    self.end_window('post_run_storage_collection',status='partial' if errors or
                        self.storage_collection_attempt['status']=='failed' else 'completed')
            return self.storage_result

    def _bind_task_window_collector(self, worker):
        collector = getattr(worker, 'task_resources', None) or getattr(worker, 'resources', None)
        if collector is not None and all(collector is not old for old in self.task_window_collectors):
            self.task_window_collectors.append(collector)

    def _task_window_sample(self):
        """Snapshot existing owned samplers; never end or restart their lifetime."""
        rows = []
        for index, collector in enumerate(self.task_window_collectors):
            try:
                sampler = getattr(collector, 'sampler', None)
                if sampler is not None:
                    sample = sampler._finished or sampler.event('trial-phase-boundary')
                    rows.append(dict(key='docker:'+str(index), scopes=sample['scopes'],
                        sampled_monotonic_ns=sample.get('monotonic_ns'),sample_label=sample.get('label'),
                        basis='existing owned Docker sampler cumulative lifetimes including restored incarnations'))
                else:
                    rows.append(dict(key='runc:'+str(index), **collector.boundary_snapshot()))
            except Exception as error:
                rows.append(dict(key='task:'+str(index), status='unavailable', reason=str(error)))
        return rows

    def begin_window(self, phase, *, roles=(), key=None):
        with self._lock:
            import time
            key = key or phase
            if key in self.open_windows:
                return
            if phase=='scorer':
                self.scorer_started=True
            sample = self.sampler.event('phase-begin', dict(phase=phase))
            host_sample = self.host.sample() if self.collection_enabled else None
            self.open_windows[key] = dict(phase=phase, roles=list(roles), begin_monotonic_ns=time.monotonic_ns(),
                                          begin_sample=sample, host_begin=host_sample, status='observing')
            if phase == "execution":
                self.open_windows[key]["task_begin"] = self._task_window_sample()
            if phase == 'execution' and self.working_disk_io is not None:
                row = self.open_windows[key]
                row['working_disk_begin'] = self.working_disk_io.sample()  # Last boundary observation.

    def end_window(self, phase, *, status='completed', key=None):
        with self._lock:
            import time
            row = self.open_windows.pop(key or phase, None)
            if row is None:
                return
            end_ns = time.monotonic_ns()
            if phase == 'execution' and self.working_disk_io is not None:
                row['working_disk_end'] = self.working_disk_io.sample()  # First boundary observation.
            row.update(end_monotonic_ns=end_ns, status=status,
                       end_sample=self.sampler.event('phase-end', dict(phase=phase, status=status)))
            row['host_end'] = self.host.sample() if self.collection_enabled else None
            if phase == 'execution':
                row["task_end"] = self._task_window_sample()
                row["counter_deltas"] = window_counter_deltas(row)
            self.windows.append(row)

    def window(self, phase, *, roles=()):
        from contextlib import contextmanager
        @contextmanager
        def measured():
            self.begin_window(phase, roles=roles)
            try:
                yield
            except BaseException:
                self.end_window(phase, status='failed')
                raise
            else:
                self.end_window(phase)
        return measured()

    def observe(self, record):
        """Retain actual native boundaries without adding a save or barrier."""
        with self._lock:
            if self.finished is not None:
                return
            name = record.get('event', '')
            if name == 'native-task-resource-sealed' and record.get('boundary') == 'before_restore':
                self.begin_window('restore', roles=['task', 'native_daemon', 'combined_host_harness'], key='native-resource-restore')
            elif name == 'native-task-resource-bound':
                self.current_segment = dict(transport='runc', index=record.get('segment'), phase=record.get('phase'))
                if record.get('phase') == 'restored':
                    self.end_window('restore', key='native-resource-restore')
            elif name == 'task-resource-registration':
                self.current_segment = dict(transport='docker', container_id=(record.get('registration') or {}).get('container_id'),
                    recovery_epoch=record.get('identity', {}).get('recoveryEpoch'))
            boundaries = {'external-save-started': ('save', True), 'external-save-completed': ('save', False),
                'external-restore-started': ('restore', True), 'external-restore-completed': ('restore', False),
                'restore-started': ('restore', True), 'restored': ('restore', False)}
            if name in boundaries:
                phase, begin = boundaries[name]
                key = phase + ':' + str(record.get('identifier', record.get('checkpoint', 'native')))
                if begin:
                    self.begin_window(phase, roles=['task', 'native_controller', 'native_daemon'], key=key)
                else:
                    self.end_window(phase, key=key)
            if name in boundaries or name in ('checkpoint-completed', 'external-native-fenced'):
                receipt = record.get('receipt') or {}
                self.native_records.append(dict(segment=self.current_segment,
                    method=record.get('system') or self.method, checkpoint_id=record.get('checkpoint_id', record.get('checkpoint', record.get('identifier', receipt.get('checkpoint_id')))),
                    **{key: record.get(key) for key in ('event', 'sequence', 'monotonic_ns',
                    'identity', 'system', 'identifier', 'checkpoint', 'receipt', 'native', 'scope', 'policy')}))
            if self.storage_sampler is not None and self.storage_result is None and name in (
                    'external-save-completed','checkpoint-completed','external-native-fenced'):
                receipt = record.get('receipt') or record.get('native') or {}
                identifier = record.get('identifier',record.get('checkpoint',receipt.get('checkpoint_id')))
                if identifier is not None:
                    self.storage_sampler.event(name,dict(checkpoint_id=identifier,
                        generation=receipt.get('generation'),parent_id=receipt.get('parent_checkpoint_id'),
                        completion_status='unqualified' if name == 'external-native-fenced' else 'completed',
                        completion_monotonic_ns=record.get('monotonic_ns'),receipt=receipt,
                        native_counters={key:receipt[key] for key in ('size_bytes','used','written') if key in receipt}))

    def end(self, *, status=None, cleanup_errors=()):
        with self._lock:
            if self.finished is not None:
                return self.finished
            if self.storage_collection_attempt is None:
                try:
                    self.seal_storage(status=status,settled=False)
                except Exception:
                    # The terminal failure receipt/result already records why.
                    # Optional measurement must not erase final resource/cleanup evidence.
                    pass
            if self.observe in self.event_log.observers:
                self.event_log.observers.remove(self.observe)
            for key, row in list(self.open_windows.items()):
                self.end_window(row['phase'], key=key, status='interrupted')
            roles = {'combined_host_harness': dict(identity=self.host.identity, metrics=self.host.stop() if self.collection_enabled else dict(status="not-collected", value=None, reason="public resource sampling disabled"),
                samples=self.host.samples, scope='same Python process: harness/controller/agent HTTP gate/auditor/public verifier/observer; externally launched verifier commands have separate roles',
                disjoint=True, final_counter_qualified=False,
                reason='observed host process interval only; child processes and final process exit are not a complete cgroup lifetime')}
            for (role, pid), row in self.processes.items():
                metrics = row['collector'].stop()
                roles.setdefault(role, dict(processes=[], cgroup_path=self.domains.get(role),
                    domain_unavailable_reason=self.domain_failures.get(role)))['processes'].append(dict(
                        identity=row['identity'], parent_pid=row['parent_pid'], cgroup_membership=row['cgroup_membership'],
                        owner_reference=row['owner_reference'], metrics=metrics, samples=row['collector'].samples,
                        coverage='single owned process observed interval; process tree sampler separately deduplicates descendants'))
            measured = self.sampler.end()
            for role, path in self.domains.items():
                roles.setdefault(role, {})['native_cgroup_metrics'] = measured['scopes'].get(role)
                roles[role]['cgroup_path'] = path
                scope = measured['scopes'].get(role, {})
                try:
                    empty = not sys.modules[self.sampler_type.__module__].cgroup_pids(Path(path))
                except (OSError, ValueError):
                    empty = False
                roles[role].update(disjoint=True, final_counter_qualified=empty and scope.get('cgroup_cpu_seconds', {}).get('status') == 'ok',
                    metrics=dict(cpu_seconds=scope.get('cgroup_cpu_seconds'), block_io=scope.get('cgroup_block_io')),
                    final_membership_empty=empty,
                    scope='native program after exec-in-cgroup attachment, including helper descendants; wrapper interpreter startup before attachment is outside this domain')
            task_paths = [*sorted(self.output.glob('container-*/task-resources.json'))]
            native = self.output/'native/task-resources.json'
            if native.is_file():
                task_paths.append(native)
            task = []
            for path in task_paths:
                raw = json.loads(path.read_text())
                complete = ((raw.get('metrics', {}).get('sampling', {}).get('enabled') is not False and
                             (raw.get('finalization') or {}).get('completion') == 'final_sample_preserved')
                            if 'metrics' in raw else bool(raw.get('task_observed_interval', {}).get('qualified')) and
                            raw.get('final_quiescence', {}).get('qualified') is True)
                task.append(dict(artifact=str(path.relative_to(self.output)), final_counter_qualified=complete))
            roles['task'] = dict(artifacts=[row['artifact'] for row in task], incarnations=task,
                final_counter_qualified=bool(task) and all(row['final_counter_qualified'] for row in task),
                reason=None if task and all(row['final_counter_qualified'] for row in task) else 'task final counters or final quiescence missing/unqualified')
            roles['task_agent_controller_tools'] = dict(included_in='task', additive=False,
                reason='task cgroup already includes Pi, in-container controller, tool children and native CRAB helpers')
            for role in ('native_controller', 'native_daemon', 'official_scorer'):
                roles.setdefault(role, dict(status='unavailable', value=None, reason=self.domain_failures.get(role,
                    'no separately owned process/domain registered; kernel/shared services cannot be attributed')))
            import hashlib
            native_artifacts = []
            for relative in ('checkpoints.json', 'checkpoint.json', 'native/metrics.json', 'native/metrics.jsonl',
                    'native/controller/service-events.jsonl', 'native-schedule-timeline.json',
                    'native/native-checkpoints.json', 'native/native-schedule-timeline.json', 'native-restore.json'):
                path = self.output/relative
                if path.is_file():
                    content = path.read_bytes()
                    native_artifacts.append(dict(path=relative, bytes=len(content), sha256=hashlib.sha256(content).hexdigest(),
                        scope='original native checkpoint/save/restore/storage evidence; native clocks/overlap remain in raw artifact'))
            self.finished = dict(schema_version=1, status=status, roles=roles, windows=self.windows,
                native_checkpoint_records=self.native_records, native_checkpoint_artifacts=native_artifacts, raw_role_metrics=measured,
                cleanup_errors=list(cleanup_errors), observer_errors=list(self.event_log.observer_errors), coverage=dict(status='partial', reason='owned host process coverage is an observed interval; shared services and unobserved short-lived host children remain unqualified'),
                phase_coverage=dict(execution=dict(
                    windows=[index for index, row in enumerate(self.windows) if row["phase"] == "execution"],
                    counter_scope="execution windows seal before storage/scorer; role lifetime totals below can include later phases",
                    task_final_counter_qualified=roles['task']['final_counter_qualified'],
                    native_owned_cgroups={name: dict(final_counter_qualified=roles[name].get('final_counter_qualified'),
                        metrics=roles[name].get('metrics'), cgroup_path=path) for name, path in self.domains.items() if name != 'official_scorer'},
                    host_process_interval=roles['combined_host_harness']['metrics'],
                    status='partial', reason='native owned cgroup counters remain usable; host process/remaining helpers lack complete disjoint lifetime coverage'),
                    scoring=dict(windows=[index for index, row in enumerate(self.windows) if row['phase']=='scorer'],
                        workload=roles['official_scorer'],
                        launcher_roles=[name for name in roles if name.startswith('official_scorer_')],
                        reason='Docker CLI/dispatcher PID observations are separate from scorer container CPU/IO; systemd parent or SWE SDK container remains unavailable when no owned native domain is registered')),
                whole_trial_totals=dict(status='unavailable', value=None, reason='complete disjoint lifetime coverage of all owned roles is not proven'),
                deduplication='task parent cgroups include descendants; role process scopes can overlap, only ResourceSampler combined deduplicates those PIDs; never sum process diagnostics with task or cgroup counters',
                dependencies=dict(status='outside_trial', reason='dependency/setup build and image preparation precede this collector'),
                shared_os=dict(status='diagnostic_only', metrics=measured.get('whole_guest'), additive=False),
                storage=dict(status=self.storage_result.get('coverage',{}).get('status','partial'),
                    collection_attempt=self.storage_collection_attempt,
                    artifact='storage-metrics.json' if self.storage_collection_attempt['status']=='completed' else None,identity=self.storage_identity,
                    final=self.storage_result.get('final',{}).get('per_run'),
                    accounting_revision=self.storage_result.get('accounting_revision'),
                    purpose_groups=self.storage_result.get('final',{}).get('purpose_groups'),
                    native_domains={key:value for key,value in self.storage_result.get('final',{}).get('native_domains',{}).items()
                        if key != 'external_ledger'},
                    harness_records=self.storage_result.get('harness_records'),
                    reason='same-run observations retain their basis; exact exclusive physical attribution is separately qualified'))
            if any(row['phase'] == 'execution' for row in self.windows):
                self.finished['execution_totals'] = execution_totals([row for row in self.windows if row['phase'] == 'execution'])
                self.finished['phase_coverage']['execution'] = dict(counter_source='execution-window-deltas',
                    windows=[dict(index=index, status=row['status'],
                        begin_monotonic_ns=row['begin_monotonic_ns'], end_monotonic_ns=row['end_monotonic_ns'],
                        counter_deltas=row['counter_deltas']) for index,row in enumerate(self.windows) if row['phase']=='execution'],
                    status='partial', reason='only proven owned counter domains; lifetime totals remain in roles')
            if self.parent_receipt:
                self.finished["owned_runtime_resources"] = dict(
                    status="pending_outer_finalization", scope="owned-runtime-task-domain",
                    ownership_receipt=self.parent_receipt["ownership_receipt"], additive_with_task_segments=False)
            atomic_json(self.output/'trial-resources.json', self.finished)
            for path in self.domains.values():
                try:
                    Path(path).rmdir()
                except OSError:
                    pass  # Retain populated or failed owned domains for diagnosis.
            return self.finished


def finalize_crab_resource_outputs(output, summary, *, known_outputs=None):
    """Rebind only this current invocation after the outer native owner drains.

    Sealed replay bundles and historical evidence are immutable. Parent CPU,
    peak and IO cover this owner context; overlapping task/daemon observations
    remain diagnostics and must never be added to the parent.
    """
    from reporting import artifact
    from evidence import finish_export
    output = Path(output)
    if not output.is_dir():
        return
    if known_outputs is not None:
        output = output.resolve()
        directories = set()
        for value in known_outputs:
            directory = Path(value).resolve()
            if not directory.is_relative_to(output.resolve()):
                raise ValueError('known CRAB trial outside current invocation')
            directories.add(directory)
    else:
        directories = {path.parent.parent for path in output.rglob('native/task-resources.json')}
        for path in output.rglob('manifest.json'):
            if 'bundle' in path.relative_to(output).parts:
                continue
            value = json.loads(path.read_text())
            if value.get('system') in ('crab','common-crab') or value.get('method') == 'crab':
                directories.add(path.parent)
        for directory in list(directories):
            directories.update(parent for parent in directory.parents if parent.is_relative_to(output))
    directories.add(output)
    # Deepest first keeps enclosing fixture exports bound to settled child data.
    for directory in sorted(directories, key=lambda p:len(p.parts), reverse=True):
        manifest_path = directory/'manifest.json'
        if not manifest_path.is_file():
            continue
        manifest = json.loads(manifest_path.read_text())
        if directory == output and not directories-{output} and manifest.get('system') not in ('crab','common-crab','registered-recovery'):
            continue
        atomic_json(directory/'owned-crab-parent.json', summary)
        descriptor = dict(artifact=artifact(directory/'owned-crab-parent.json', directory),
            scope=summary['scope'], qualified=summary['qualified'], status=summary['status'],
            task_membership_qualified=summary['task_membership_qualified'],
            ancestor_controller_guard=dict(status=summary.get('runc_controller_guard', {}).get('status'),
                **{key:summary.get('runc_controller_guard', {}).get('final', {}).get(key)
                   for key in ('qualified','reason','invocation_count')}),
            metrics=summary['metrics'], coverage='partial', cleanup_qualified=summary['cleanup_qualified'],
            owner_token=summary['owner_token'], additive_with_task_segments=False,
            included_roles=summary['included_roles'], excluded_roles=summary['excluded_roles'],
            interval_scope='one outer owned daemon lifetime; may include serial fixture/replay task incarnations')
        native = directory/'native/task-resources.json'
        if native.is_file():
            raw = json.loads(native.read_text())
            raw.update(owned_runtime_resources=descriptor, additive_with_parent=False,
                       segment_coverage='diagnostic task segments; included in owned-runtime-task-domain')
            atomic_json(native, raw)
        trial_path = directory/'trial-resources.json'
        if trial_path.is_file():
            trial = json.loads(trial_path.read_text())
            trial['owned_runtime_resources'] = descriptor
            phases = trial.setdefault('phase_coverage', {})
            destination = ('whole_trial' if phases.get('execution', {}).get('counter_source') == 'execution-window-deltas' else 'execution')
            phases.setdefault(destination, {})['owned_runtime_domain'] = descriptor
            roles = trial.setdefault('roles', {})
            roles[summary['scope']] = dict(metrics=summary['metrics'], scope=summary['scope'],
                final_counter_qualified=summary['qualified'], disjoint=True, artifact=descriptor['artifact'])
            for role in ('task', 'native_daemon'):
                if role in roles:
                    roles[role].update(included_in=summary['scope'], additive=False)
            trial['coverage'] = dict(status='partial', reason='parent excludes host auditor/verifier and shared OS services')
            trial['whole_trial_totals'] = summary['whole_trial_totals']
            atomic_json(trial_path, trial)
        manifest['owned_runtime_resources'] = descriptor
        manifest.setdefault('resource_qualification', {})['owned-runtime-task-domain'] = dict(
            cpu=summary['metrics']['cpu_seconds']['status'], memory_peak=summary['metrics']['memory_peak_bytes']['status'],
            block_io={key:summary['metrics']['block_io'][key]['status'] for key in ('rbytes','wbytes','rios','wios')})
        if isinstance(manifest.get('task_resources'), dict):
            manifest['task_resources'].update(included_in=summary['scope'], additive=False)
        required = manifest.get('required_parent_accounting') or {}
        if manifest.get('system') == 'registered-recovery' and manifest.get('method') == 'crab' and required.get('required') is True:
            # This internal fixture expectation comes only from the existing
            # explicit delegated_parent config. Ordinary partial runs retain
            # their functional status; required acceptance awaits this owner.
            probe = manifest.get('accounting_probe') or {}
            checks = dict(probe=probe.get('qualified') is True, parent=summary['qualified'] is True,
                continuous_cpu=summary['metrics']['cpu_seconds']['status']=='ok',
                native_memory_peak=summary['metrics']['memory_peak_bytes']['status']=='ok',
                task_membership=summary['task_membership_qualified'] is True,
                cleanup=summary['cleanup_qualified'] is True,
                ancestor_controller_guard=(summary.get('runc_controller_guard',{}).get('status')=='ready' and
                    summary.get('runc_controller_guard',{}).get('final',{}).get('qualified') is True))
            qualified = all(checks.values())
            required.update(status='qualified' if qualified else 'failed', qualified=qualified,
                checks=checks, failures=[name for name, passed in checks.items() if not passed],
                parent_reason=summary.get('reason'), probe_reason=probe.get('reason'))
            if manifest.get('status') in ('passed', 'pending_parent_accounting'):
                manifest['status'] = 'passed' if qualified and required.get('functional_status') == 'passed' else 'failed'
                if manifest['status'] == 'failed':
                    manifest.setdefault('failure_phase', 'owned_parent_accounting_finalization')
        # Refresh the same export, preserving its original runtime/source IDs.
        export_path = directory/'evidence-export.json'
        if export_path.is_file():
            original = json.loads(export_path.read_text())
            if known_outputs is None:
                manifest['evidence_export'] = finish_export(directory, original.get('runtime', {}),
                    original.get('sources', {}), original.get('harness_source_binding', {}))
            else:
                from collection import export_manifest
                changed = [directory/name for name in ('owned-crab-parent.json', 'native/task-resources.json', 'trial-resources.json')
                           if (directory/name).is_file()]
                updated = export_manifest({}, {}, changed)['raw_logs']
                for row, path in zip(updated, changed): row['relative_path'] = str(path.relative_to(directory))
                names = {row['relative_path'] for row in updated}
                original['raw_logs'] = [row for row in original['raw_logs'] if row.get('relative_path') not in names] + updated
                atomic_json(export_path, original)
                manifest['evidence_export'] = dict(path='evidence-export.json', raw_file_count=len(original['raw_logs']),
                    harness_source_sha256=original.get('harness_source_binding', {}).get('sha256'))
        atomic_json(manifest_path, manifest)


def close_runtime(operations, *, redact=str, ownership_complete=True):
    """Close independent owners, then rethrow the first cancellation with evidence."""
    completed, errors, interrupted = [], [], None
    for name, close in operations:
        try:
            close()
            completed.append(name)
        except BaseException as error:
            if not isinstance(error, Exception) and interrupted is None:
                interrupted = error
            try:
                message = redact(str(error))
            except BaseException:
                message = type(error).__name__ + ' (cleanup error formatting unavailable)'
            row = dict(resource=name, error=message)
            errors.append(row)
            nested = getattr(error, 'runtime_cleanup', None)
            if nested:
                completed.extend(name + '/' + item for item in nested['completed_operations'])
                for item in nested['errors']:
                    try:
                        message = redact(item['error'])
                    except BaseException:
                        message = 'nested cleanup error formatting unavailable'
                    errors.append(dict(resource=name + '/' + item['resource'], error=message))
    receipt = dict(state="failed" if errors else "confirmed" if ownership_complete else "unknown",
        scope="inner trial runtime only; preparation and outer CRAB owner excluded",
        completed_operations=completed, errors=errors)
    if interrupted is not None:
        interrupted.runtime_cleanup = receipt
        raise interrupted
    return receipt
