"""Read-only Linux process/cgroup accounting. See metrics.md for contracts."""
from __future__ import annotations

import copy
import errno
import math
from datetime import datetime, timezone
import os
from pathlib import Path
import re
import stat
import threading
import time
import uuid
from sandbox_identity import checkpoint_container_identity_changes

NO_ATTRIBUTED_IO = 'no attributed io.stat device counters observed; zero activity and unsupported attribution are indistinguishable'


def sampling_interval(value=0.25):
    """Bound recorder cadence; native cgroup peak counters do not use sampling."""
    if (isinstance(value, bool) or not isinstance(value, (int, float))
            or not 0 < value <= 60 or not math.isfinite(value)):
        raise ValueError("resource_sampling_interval_s must be a finite number in (0, 60] seconds")
    return float(value)


def metric(value=None, unit="bytes", reason=None):
    return {"status": "unavailable" if reason else "ok", "value": None if reason else value,
            "unit": unit, "reason": reason}


def read_block_io(path, identity):
    """Read one native cumulative io.stat with the caller's cgroup identity."""
    devices = {}
    for line in (path / 'io.stat').read_text().splitlines():
        fields = line.split()
        if not fields:
            continue
        if not re.fullmatch(r'[0-9]+:[0-9]+', fields[0]) or fields[0] in devices:
            raise ValueError('invalid/duplicate block device identity')
        raw = dict(value.split('=', 1) for value in fields[1:])
        devices[fields[0]] = {name: int(raw[name]) for name in ('rbytes','wbytes','rios','wios')}
        if min(devices[fields[0]].values()) < 0:
            raise ValueError('negative block IO counter')
    info = path.stat()
    if identity is None or (info.st_dev, info.st_ino) != tuple(identity):
        raise ValueError('cgroup identity changed during block IO observation')
    return devices


def block_io_counter_reason(before, after):
    """Keep per-device continuity; native new devices may start at zero."""
    if not isinstance(before, dict) or not isinstance(after, dict):
        return 'io.stat device counter endpoints unavailable'
    for devices in (before, after):
        for device, counters in devices.items():
            if (not isinstance(device, str) or not re.fullmatch(r'[0-9]+:[0-9]+', device)
                    or not isinstance(counters, dict) or any(type(counters.get(name)) is not int
                        or counters[name] < 0 for name in ('rbytes','wbytes','rios','wios'))):
                return 'invalid block IO device counters'
    if not before.keys() <= after.keys() or any(after[device][name] < value
            for device, counters in before.items() for name, value in counters.items()
            if name in ('rbytes','wbytes','rios','wios')):
        return 'block IO counter/device disappeared or regressed'
    return None


class WorkingDiskIO:
    """Two endpoint reads of the receipt-bound guest work device, never vda.

    Binding is outside execution and uses only existing identity files. The
    completed private guest receipt is required even when Linux exposes vdb.
    """
    def __init__(self, *, system, sys_root='/sys', proc_root='/proc',
                 state_root='/var/lib/agentsfs-eval-disks', dev_root='/dev'):
        self.disk = Path(sys_root) / 'block/vdb'
        self.proc, self.dev = Path(proc_root), Path(dev_root)
        self.identity, self.reason = None, None
        if system != 'Linux':
            self.reason = 'working disk IO requires the receipt-bound Linux evaluation guest'
            return
        try:
            import json
            identity = self._identity()
            serial, major_minor, size = identity['serial'], identity['major_minor'], identity['bytes']
            root = Path(state_root)
            directory = root.stat()
            if (not root.is_absolute() or root.resolve() != root or not stat.S_ISDIR(directory.st_mode)
                    or directory.st_uid != os.geteuid() or directory.st_mode & 0o077):
                raise ValueError('unsafe guest disk receipt directory')
            receipt = root / (serial + '.json')  # Exact serial only; no discovery/glob.
            info = receipt.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_nlink != 1 or info.st_mode & 0o077):
                raise ValueError('unsafe guest disk receipt')
            record = json.loads(receipt.read_text())
            if not isinstance(record, dict):
                raise ValueError('guest disk receipt must be an object')
            mountpoint, fs_uuid = record.get('mountpoint'), record.get('uuid')
            if (record.get('owner') != 'agentsfs-eval-disk-guest-v1' or record.get('state') != 'formatted'
                    or record.get('serial') != serial or type(record.get('bytes')) is not int
                    or record['bytes'] != size or record.get('initial_major_minor') != major_minor
                    or not isinstance(mountpoint, str) or (mountpoint != '/mnt/experiment'
                        and not re.fullmatch(r'/mnt/afs-eval-[A-Za-z0-9_-]+', mountpoint))
                    or not isinstance(fs_uuid, str) or str(uuid.UUID(fs_uuid)) != fs_uuid):
                raise ValueError('guest disk receipt identity/state mismatch')
            mounts = []
            for line in (self.proc / 'self/mountinfo').read_text().splitlines():
                before, separator, after = line.partition(' - ')
                fields, filesystem = before.split(), after.split()
                if separator and len(fields) >= 6 and fields[4] == mountpoint:
                    mounts.append((fields[2], fields[3], filesystem[0]))
            if mounts != [(major_minor, '/', 'ext4')]:
                raise ValueError('receipt-bound work device is not its owned ext4 mount')
            if (self.dev / 'disk/by-uuid' / fs_uuid).resolve(strict=True) != (self.dev / 'vdb').resolve(strict=True):
                raise ValueError('receipt filesystem UUID does not resolve to vdb')
            self.identity = dict(identity, uuid=fs_uuid, mountpoint=mountpoint, receipt=str(receipt))
        except (OSError, ValueError, TypeError, KeyError, IndexError) as error:
            self.reason = 'working disk binding unavailable: ' + str(error)

    def _identity(self):
        canonical = self.disk.resolve(strict=True)
        info = canonical.stat()
        serial = (self.disk / 'serial').read_text().strip()
        major_minor = (self.disk / 'dev').read_text().strip()
        sectors = (self.disk / 'size').read_text().strip()
        boot = (self.proc / 'sys/kernel/random/boot_id').read_text().strip()
        if (not re.fullmatch(r'afseval-[0-9a-f]{12}', serial)
                or not re.fullmatch(r'[0-9]+:[0-9]+', major_minor)
                or not re.fullmatch(r'[0-9]+', sectors) or int(sectors) <= 0
                or str(uuid.UUID(boot)) != boot):
            raise ValueError('guest work device serial/dev/size/boot identity invalid')
        return dict(device='vdb', serial=serial, major_minor=major_minor, bytes=int(sectors)*512,
            boot_id=boot, canonical_path=str(canonical), sysfs_identity=[info.st_dev, info.st_ino])

    def sample(self):
        result = dict(identity=copy.deepcopy(self.identity), raw_stat=None,
            read_begin_monotonic_ns=None, sampled_monotonic_ns=None, reason=self.reason)
        if self.reason:
            return result
        try:
            result['read_begin_monotonic_ns'] = time.monotonic_ns()
            text = (self.disk / 'stat').read_text()  # Exactly one stat read per execution endpoint.
            result['sampled_monotonic_ns'] = time.monotonic_ns()
            fields = text.split()
            if len(fields) < 11 or any(not re.fullmatch(r'[0-9]+', value) for value in fields):
                raise ValueError('malformed native disk stat counters')
            result['raw_stat'] = [int(value) for value in fields]
            identity = self._identity()
            if any(identity[key] != self.identity[key] for key in identity):
                raise ValueError('guest work device identity changed')
        except (OSError, ValueError) as error:
            result['reason'] = 'working disk endpoint unavailable: ' + str(error)
        return result


def working_disk_io_delta(before, after, *, begin_ns=None, end_ns=None):
    """Project actual vdb completion counters; sector units are always 512 B."""
    before = before if isinstance(before, dict) else {}
    after = after if isinstance(after, dict) else {}
    a, b = before.get('raw_stat'), after.get('raw_stat')
    first, last = before.get('sampled_monotonic_ns'), after.get('sampled_monotonic_ns')
    reason = before.get('reason') or after.get('reason')
    identity = before.get('identity')
    if not reason and (not isinstance(identity, dict) or identity != after.get('identity')
            or identity.get('device') != 'vdb'
            or any(not isinstance(identity.get(key), str) or not identity[key]
                for key in ('serial','major_minor','boot_id','canonical_path','uuid','mountpoint','receipt'))
            or not re.fullmatch(r'afseval-[0-9a-f]{12}', identity['serial'])
            or not re.fullmatch(r'[0-9]+:[0-9]+', identity['major_minor'])
            or type(identity.get('bytes')) is not int or identity['bytes'] <= 0
            or not isinstance(identity.get('sysfs_identity'), (list, tuple)) or len(identity['sysfs_identity']) != 2
            or any(type(value) is not int or value < 0 for value in identity['sysfs_identity'])):
        reason = 'working disk endpoint identity missing, malformed or changed'
    if not reason and (type(first) is not int or type(last) is not int or not 0 < first <= last):
        reason = 'working disk endpoint timestamps missing or invalid'
    indexes = (0, 2, 4, 6)
    if not reason and any(not isinstance(raw, list) or len(raw) < 11
            or any(type(value) is not int or value < 0 for value in raw) for raw in (a, b)):
        reason = 'working disk native stat endpoints missing or malformed'
    if not reason and any(b[index] < a[index] for index in indexes):
        reason = 'working disk completion counter regressed'
    scope = ('guest dedicated work device vdb; includes ext4 journal, ZFS file-vdev, checkpoints, '
        'kernel workers and any background IO on vdb; excludes system vda and scorer outside execution')
    boundary = ('execution endpoint native disk completion counters; asynchronous completions may straddle '
        'the window; not all IO issued by the task; sample offsets from declared boundaries: '
        f'begin_ns={first-begin_ns if type(first) is type(begin_ns) is int else None}, '
        f'end_ns={last-end_ns if type(last) is type(end_ns) is int else None}')
    result = dict(identity=copy.deepcopy(identity), sample_begin_monotonic_ns=first,
        sample_end_monotonic_ns=last, sample_interval=metric(last-first if not reason else None,'ns',reason))
    for name, index, scale, unit in (('read_bytes',2,512,'bytes'),('write_bytes',6,512,'bytes'),
                                   ('read_ops',0,1,'operations'),('write_ops',4,1,'operations')):
        result[name] = dict(metric((b[index]-a[index])*scale if not reason else None,unit,reason),
            scope=scope, boundary=boundary, source='trial-resources.json#working_disk_begin/working_disk_end',
            basis='same receipt-bound guest /sys/block/vdb/stat; 512-byte sectors; not host physical media or logical syscall IO')
    return result


class WholeGuestSampler:
    """Independent guest diagnostics, including daemon/kernel/observer costs.

    Aggregate /proc/stat guest/guest_nice are already included in user/nice;
    never add them again. MemTotal-MemAvailable is a pressure estimate, not RSS.
    Availability here does not establish background isolation or calibration.
    btime moves when the wall clock is stepped, so boot_id is the boot
    identity; the kernel documents that iowait may decrease (proc.rst).
    """
    CPU_FIELDS = ('user', 'nice', 'system', 'idle', 'iowait', 'irq', 'softirq', 'steal')

    def __init__(self, proc_root, clock_ticks):
        self.proc_root, self.hz = Path(proc_root), clock_ticks
        self.samples, self.cpu_initial, self.cpu_latest = 0, None, None
        self.cpu_identity, self.mem_total = None, None
        self.mem_available, self.mem_min_available, self.mem_peak_used = None, None, None
        self.arc_current, self.arc_peak = None, None
        self.errors = {}

    def sample(self):
        first = self.samples == 0
        self.samples += 1
        try:
            lines = (self.proc_root / 'stat').read_text().splitlines()
            aggregate = next(line.split()[1:] for line in lines if line.startswith('cpu '))
            boot = (self.proc_root / 'sys/kernel/random/boot_id').read_text().strip()
            cpus = tuple(line.split()[0] for line in lines if re.match(r'^cpu[0-9]+\s', line))
            values = tuple(int(value) for value in aggregate[:8])
            if len(values) != 8 or min(values) < 0 or not boot or not cpus:
                raise ValueError('invalid guest counters')
            identity = (boot, cpus)
            if first:
                self.cpu_initial, self.cpu_identity = values, identity
            iowait = self.CPU_FIELDS.index('iowait')
            if self.cpu_initial is None or identity != self.cpu_identity or any(
                    value < old for index, (value, old) in enumerate(zip(values, self.cpu_latest or self.cpu_initial))
                    if index != iowait):
                raise ValueError('guest CPU origin/identity/counter changed')
            self.cpu_latest = values
        except (OSError, ValueError, StopIteration, IndexError):
            self.errors.setdefault('cpu', 'guest_cpu_origin_identity_or_counters_unavailable')
        try:
            entries = {line.split(':', 1)[0]: line.split(':', 1)[1].split()
                       for line in (self.proc_root / 'meminfo').read_text().splitlines() if ':' in line}
            fields = [entries[name] for name in ('MemTotal', 'MemAvailable')]
            if any(len(field) != 2 or field[1] != 'kB' for field in fields):
                raise ValueError('invalid guest memory unit')
            total, available = (int(field[0]) * 1024 for field in fields)
            if total <= 0 or not 0 <= available <= total or self.mem_total not in (None, total):
                raise ValueError('guest memory size changed')
            if not first and self.mem_total is None:
                raise ValueError('guest memory origin unavailable')
            self.mem_total, self.mem_available = total, available
            self.mem_min_available = min(available, self.mem_min_available if self.mem_min_available is not None else available)
            self.mem_peak_used = max(total - available, self.mem_peak_used or 0)
        except (OSError, ValueError, KeyError, IndexError):
            self.errors.setdefault('memory', 'guest_memory_origin_or_size_unavailable')
        try:
            lines = (self.proc_root / 'spl/kstat/zfs/arcstats').read_text().splitlines()
            values = next(line.split() for line in lines if line.split() and line.split()[0] == 'size')
            if len(values) != 3 or not values[2].isdigit():
                raise ValueError('invalid ARC size')
            size = int(values[2])
            self.arc_current, self.arc_peak = size, max(size, self.arc_peak or 0)
        except (OSError, ValueError, StopIteration):
            self.errors.setdefault('arc', 'optional_zfs_arc_size_unavailable')

    def report(self):
        reason = self.errors.get('cpu')
        delta = ([value - old for value, old in zip(self.cpu_latest, self.cpu_initial)]
                 if self.cpu_latest is not None and self.cpu_initial is not None else None)
        cpu = {name + '_seconds': metric(delta[index] / self.hz if delta and delta[index] >= 0 else None, 'seconds',
                reason or ('guest_cpu_not_sampled' if delta is None else None)
                or (None if delta[index] >= 0 else 'guest_counter_decreased')) for index, name in enumerate(self.CPU_FIELDS)}
        cpu['busy_seconds'] = metric(sum(delta[index] for index in (0, 1, 2, 5, 6)) / self.hz if delta else None,
            'seconds', reason or ('guest_cpu_not_sampled' if delta is None else None))
        return {'schema': 'whole-guest-diagnostics-v1', 'sample_count': self.samples,
                'cpu_count': metric(len(self.cpu_identity[1]) if self.cpu_identity else None, 'count',
                                    reason or ('guest_cpu_not_sampled' if self.cpu_identity is None else None)),
                'scope': 'entire Linux guest: workload, kernel workers, Docker/ZFS daemons, recorder and unrelated background activity',
                'cpu': cpu, 'memory': {
                    'mem_total_bytes': metric(self.mem_total, reason=self.errors.get('memory') or ('guest_memory_not_sampled' if self.mem_total is None else None)),
                    'last_mem_available_bytes': metric(self.mem_available, reason=self.errors.get('memory') or ('guest_memory_not_sampled' if self.mem_available is None else None)),
                    'minimum_mem_available_bytes': metric(self.mem_min_available, reason=self.errors.get('memory') or ('guest_memory_not_sampled' if self.mem_min_available is None else None)),
                    'sampled_peak_total_minus_available_bytes': metric(self.mem_peak_used, reason=self.errors.get('memory') or ('guest_memory_not_sampled' if self.mem_peak_used is None else None)),
                    'basis': 'MemTotal-MemAvailable sampled pressure estimate; includes charged/cache/kernel/ARC effects, not RSS or a component total'},
                'zfs_arc': {'last_size_bytes': metric(self.arc_current, reason=self.errors.get('arc') or ('arc_not_sampled' if self.arc_current is None else None)),
                            'sampled_peak_size_bytes': metric(self.arc_peak, reason=self.errors.get('arc') or ('arc_not_sampled' if self.arc_peak is None else None)),
                            'basis': 'optional native ARC size gauge; not added to guest memory estimate'},
                'host_isolation_qualified': False, 'observer_calibration_qualified': False,
                'limitations': ['CPU is aggregate counter delta, not workload-only CPU; busy excludes idle/iowait/steal.',
                                'No subtraction/addition with component counters; guest/guest_nice are not double-counted.',
                                'Memory and ARC peaks are sampled, not RSS or exact peaks.']}


def whole_guest_delta(before, after):
    """One sampler's cumulative guest reports at a window's two endpoints.

    CPU fields share one origin, so end minus begin is the window's counter
    delta. The sampled memory peak is cumulative: it is the window's peak only
    when it rose inside the window, otherwise just bounded by the earlier peak.
    """
    before, after = before or {}, after or {}
    cpu = {}
    for name in [field + '_seconds' for field in WholeGuestSampler.CPU_FIELDS] + ['busy_seconds']:
        a, b = (report.get('cpu', {}).get(name) or {} for report in (before, after))
        reason = a.get('reason') or b.get('reason') or (
            None if a.get('status') == b.get('status') == 'ok' else 'guest CPU endpoint not sampled')
        value = None if reason else round(b['value'] - a['value'], 6)
        if value is not None and value < 0:
            value, reason = None, 'guest counter decreased inside the window'
        cpu[name] = metric(value, 'seconds', reason)
    key = 'sampled_peak_total_minus_available_bytes'
    a, b = (report.get('memory', {}).get(key) or {} for report in (before, after))
    reason = a.get('reason') or b.get('reason') or (
        None if a.get('status') == b.get('status') == 'ok' else 'guest memory endpoint not sampled')
    if not reason and b['value'] <= a['value']:
        reason = 'sampled peak did not rise inside the window; bounded above by the earlier trial peak'
    peak = dict(metric(None if reason else b['value'], 'bytes', reason),
                upper_bound=a.get('value') if reason and a.get('status') == 'ok' else None)
    return dict(cpu=cpu, memory={key: peak},
                scope='entire Linux guest: task, method daemons/kernel work, harness and background activity',
                basis='same whole-guest sampler, window endpoint reports; busy excludes idle/iowait/steal')


def minimal_paths(paths):
    """Hierarchical counters include descendants: never sum parent and child."""
    paths = sorted({Path(p).resolve() for p in paths}, key=lambda p: (len(p.parts), str(p)))
    return [p for p in paths if not any(q != p and q in p.parents for q in paths)]


def _under(path, parent):
    return path == parent or parent in path.parents


def _created_ns(value):
    """Docker RFC3339 timestamp, retaining nanoseconds for the begin gate."""
    match = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?Z", value)
    if not match:
        raise ValueError("Docker Created must be a UTC RFC3339 timestamp")
    seconds = int(datetime.strptime(match[1], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc).timestamp())
    return seconds * 1_000_000_000 + int((match[2] or "").ljust(9, "0"))


def read_processes(proc_root, pids=None):
    """Parse stat by final ')'; explicit PIDs avoid a whole /proc traversal."""
    rows, errors = {}, []
    try:
        root = Path(proc_root)
        if not root.is_dir():
            raise FileNotFoundError(str(root))
        entries = list(root.iterdir()) if pids is None else [root / str(pid) for pid in sorted(set(pids))]
    except OSError as exc:
        return {}, [str(exc)]
    for entry in entries:
        if not entry.name.isdigit():
            continue
        try:
            tail = (entry / "stat").read_text().rsplit(")", 1)[1].split()
            row = {"pid": int(entry.name), "ppid": int(tail[1]),
                   "ticks": int(tail[11]) + int(tail[12]), "start": int(tail[19]),
                   "rss_pages": int(tail[21])}
            if min(row["ticks"], row["start"], row["rss_pages"]) < 0:
                raise ValueError("negative process counter")
            rows[row["pid"]] = row
        except (FileNotFoundError, ProcessLookupError):
            pass  # Linux proc stat can report ENOENT or ESRCH on concurrent exit.
        except (OSError, ValueError, IndexError) as exc:
            errors.append(f"{entry.name}: {exc}")
    return rows, errors


def descendants(seeds, rows):
    found = set(seeds)
    while True:
        added = {pid for pid, row in rows.items() if row["ppid"] in found} - found
        if not added:
            return found & rows.keys()
        found.update(added)


def cgroup_pids(path):
    """Read full recursive membership; restart only proved child retirement."""
    root = Path(path)
    initial = root.lstat()
    root_identity = (initial.st_dev, initial.st_ino)
    if not stat.S_ISDIR(initial.st_mode):
        raise ValueError("cgroup membership root is not an actual directory")

    class ChildRetired(OSError):
        pass

    def check_root():
        current = root.lstat()
        if (current.st_dev, current.st_ino) != root_identity:
            raise ValueError("cgroup membership root replaced during inventory")

    for attempt in range(3):
        check_root()
        pids, known, identities = set(), {root}, {root: root_identity}

        def prove_retired(directory, error):
            if directory != root and directory in known and error.errno in (errno.ENOENT, errno.ESRCH):
                try:
                    directory.lstat()
                except OSError as missing:
                    if missing.errno in (errno.ENOENT, errno.ESRCH):
                        raise ChildRetired(str(directory)) from error
                    raise
            raise error

        def observe(directory):
            try:
                current = directory.lstat()
            except OSError as error:
                prove_retired(directory, error)
            if not stat.S_ISDIR(current.st_mode):
                raise ValueError("cgroup membership child is not an actual directory")
            identity = (current.st_dev, current.st_ino)
            if directory in identities and identities[directory] != identity:
                raise ValueError("cgroup membership directory replaced during inventory")
            identities[directory] = identity

        def fail(error):
            directory = Path(error.filename) if error.filename else root
            prove_retired(directory, error)

        try:
            for directory, children, _ in os.walk(root, onerror=fail):
                directory = Path(directory)
                observe(directory)
                for name in children:
                    child = directory / name
                    known.add(child)
                    observe(child)
                try:
                    pids.update(int(x) for x in (directory / "cgroup.procs").read_text().split())
                except OSError as error:
                    prove_retired(directory, error)
                observe(directory)
            for directory in identities:
                observe(directory)
            check_root()
            return pids
        except ChildRetired:
            # Discard every partial PID set. A replacement/missing root never
            # qualifies a retry or an empty membership result.
            check_root()
            if attempt == 2:
                raise ValueError("cgroup child membership remained unstable after 3 attempts")
            time.sleep(0.001)


class ResourceSampler:
    """begin/event/end API; scopes use host PIDs and absolute cgroup-v2 paths.

    Scope counters overlap intentionally. Only ``combined`` is additive-safe.
    ``isolated=True`` is an integrator assertion that no unrelated workload
    enters those cgroups; exclusions still invalidate contaminated counters.
    """
    def __init__(self, scopes, *, exclude_pids=None, exclude_cgroup_paths=(),
                 interval_sec=0.25, proc_root="/proc",
                 cgroup_root="/sys/fs/cgroup", clock_ticks=None, page_size=None, enabled=True):
        interval_sec = sampling_interval(interval_sec)
        if not scopes or "combined" in scopes:
            raise ValueError("provide named scopes; combined is reserved")
        self.scopes = {name: {"root_pids": set(spec.get("root_pids", ())),
                              "cgroup_paths": minimal_paths(spec.get("cgroup_paths", ())),
                              "isolated": spec.get("isolated") is True}
                       for name, spec in scopes.items()}
        self.proc_root = Path(proc_root)
        self.cgroup_root = Path(cgroup_root).resolve()
        self.exclude_pids = set(exclude_pids or ()) | {os.getpid()}
        self.exclude_cgroups = {Path(p).resolve() for p in exclude_cgroup_paths}
        self.interval_sec = interval_sec
        self.enabled = enabled
        self.hz = clock_ticks or os.sysconf("SC_CLK_TCK")
        self.page_size = page_size or os.sysconf("SC_PAGE_SIZE")
        self._lock, self._stop = threading.Lock(), threading.Event()
        self._thread = None
        self._active = False
        self._finished = None
        self.events, self._domains, self._state = [], {}, {}
        self._owned = {}
        self._owned_current, self._restart_permits = {}, {}
        self._domain_current, self._domain_history = {}, {}
        self._samples, self._overhead_ns, self._max_gap_ns = 0, 0, 0
        self._overhead_cpu_ns, self._scoped_pid_samples, self._global_proc_samples = 0, 0, 0
        self._last_ns = None
        self.whole_guest = WholeGuestSampler(self.proc_root, self.hz)

    def begin(self):
        if self._active or self._finished is not None:
            raise RuntimeError("sampler is single-use")
        self._active = True
        self.started_wall_ns = time.time_ns()
        self._started_ns = time.monotonic_ns()
        self._sample()
        if self.enabled:
            self._thread = threading.Thread(target=self._loop, name="resource-metrics", daemon=True)
            self._thread.start()
        return self.event("begin")

    def _loop(self):
        while not self._stop.wait(self.interval_sec):
            self._sample()

    def update_scopes(self, scopes):
        """Append newly discovered roots/domains, preserving all prior usage.

        Register before starting work whenever possible. Late cgroups cannot
        recover an initial counter; their full-run CPU is unavailable.
        """
        if not self._active:
            raise RuntimeError("scope updates require an active sampler")
        with self._lock:
            for name, incoming in scopes.items():
                if name == "combined":
                    raise ValueError("combined is reserved")
                spec = self.scopes.setdefault(name, {"root_pids": set(), "cgroup_paths": [], "isolated": False})
                spec["root_pids"].update(incoming.get("root_pids", ()))
                for pid in incoming.get("root_pids", ()):
                    self._state.get(name, {}).get("roots", {}).pop(pid, None)
                spec["cgroup_paths"] = minimal_paths([*spec["cgroup_paths"], *incoming.get("cgroup_paths", ())])
                if "isolated" in incoming:
                    spec["isolated"] = incoming["isolated"] is True
        return self.event("scope_update")

    def create_cgroup_scope(self, name, delegated_parent):
        """Create and register an empty domain before workload execution.

        Caller owns delegation/controller enablement and eventual removal after
        end. Launch via exec-in-cgroup; attaching an already-running workload
        cannot account its earlier CPU. Failed domains remain for diagnosis.
        """
        if not self._active:
            raise RuntimeError("call begin before creating a workload scope")
        parent = Path(delegated_parent).resolve()
        if not _under(parent, self.cgroup_root):
            raise ValueError("delegated parent must be under configured cgroup root")
        if name == "combined":
            raise ValueError("combined is reserved")
        path = parent / ("trace-metrics-" + uuid.uuid4().hex)
        path.mkdir()
        with self._lock:
            # Validate actual native counters, never infer zero from isolation.
            if cgroup_pids(path):
                raise RuntimeError("new cgroup already contains processes")
            cpu_stat = dict(line.split() for line in (path / "cpu.stat").read_text().splitlines())
            usage = int(cpu_stat["usage_usec"])
            if usage != 0:
                raise RuntimeError("new domain CPU is not zero; origin unproven")
            current = int((path / "memory.current").read_text().strip())
            peak = int((path / "memory.peak").read_text().strip())
            if current != 0 or peak != 0:
                raise RuntimeError("new domain memory is not zero; origin unproven")
            identity = path.stat()
            counters = {"cpu_usage_usec": usage, "memory_current_bytes": current, "memory_peak_bytes": peak}
            split_errors = {}
            for counter_name, field in (("cpu_user_usec", "user_usec"), ("cpu_system_usec", "system_usec")):
                try:
                    value = int(cpu_stat[field])
                    if value != 0:
                        raise ValueError("new domain split CPU origin is not zero")
                    counters[counter_name] = value
                except (KeyError, ValueError) as exc:
                    split_errors[counter_name] = str(exc)
            self._domains[str(path)] = {"initial": dict(counters), "latest": dict(counters), "errors": dict(split_errors),
                                       "split_counter_errors": dict(split_errors),
                                       "fresh_zero_origin": True, "identity": (identity.st_dev, identity.st_ino),
                                       "origin": "collector-created empty domain; measured zero counters before workload"}
        self.update_scopes({name: {"cgroup_paths": [path], "isolated": True}})
        return path

    def _init_cgroup(self, pid, container_id):
        lines = (self.proc_root / str(pid) / "cgroup").read_text().splitlines()
        paths = [line[3:] for line in lines if line.startswith("0::")]
        if len(paths) != 1 or not paths[0].startswith("/"):
            raise ValueError("actual init cgroup-v2 path unavailable")
        raw = Path(paths[0])
        if ".." in raw.parts or raw.name not in (container_id, "docker-" + container_id + ".scope"):
            raise ValueError("actual init cgroup root must contain the full container ID")
        path = (self.cgroup_root / paths[0].lstrip("/")).resolve()
        if not _under(path, self.cgroup_root):
            raise ValueError("actual init cgroup outside configured root")
        return path

    def _domain_key(self, path):
        return self._domain_current.get(str(path), str(path))

    def _domain(self, path):
        return self._domains.get(self._domain_key(path), {})

    def register_owned_container(self, name, inspect_record, expected_session, *, matching_container_ids, expected_scope_key=None):
        cid = inspect_record.get('Id')
        return self._register_owned_container(name, inspect_record, expected_session,
            matching_container_ids=matching_container_ids, expected_scope_key=expected_scope_key,
            record_key=self._owned_current.get(cid, cid))

    def _register_owned_container(self, name, inspect_record, expected_session, *, matching_container_ids, expected_scope_key=None,
                                  record_key=None, restart_authority=None):
        """Qualify one newly created Docker incarnation, using actual init /proc.

        matching_container_ids is the complete discovery result for the exact
        expected session, not an ID list manufactured from the inspect record.
        Register once; callers keep instrumentation out for the entire lifetime.
        No Docker calls, migration, parent changes or counter resets occur here.
        """
        if not self._active:
            raise RuntimeError("owned container registration requires begin")
        if name == "combined":
            raise ValueError("combined is reserved")
        with self._lock:
            record = {"scope": name, "container_id": inspect_record.get("Id") if isinstance(inspect_record.get("Id"), str) else None,
                      "expected_session": expected_session, **({"expected_scope_key": expected_scope_key} if expected_scope_key is not None else {}), "created": inspect_record.get("Created"),
                      "path": None, "reason": None, "completion": "observing"}
            cid = record['container_id']
            key = record_key or (cid if cid else 'unproven-' + uuid.uuid4().hex)
            try:
                if key in self._owned:
                    self._owned[key]["reason"] = "repeated container incarnation registration; ownership is unproven"
                    raise ValueError(self._owned[key]["reason"])
                if not isinstance(cid, str) or not re.fullmatch(r"[0-9a-f]{64}", cid):
                    raise ValueError("Docker full container ID unavailable")
                if not expected_session or inspect_record["Config"]["Labels"].get("openclaw.sessionKey") != (expected_scope_key or expected_session):
                    raise ValueError("container session label does not match expected session")
                if list(matching_container_ids) != [cid]:
                    raise ValueError("expected session does not uniquely identify this container")
                created_ns = _created_ns(record["created"])
                if created_ns < self.started_wall_ns:
                    raise ValueError("container Created precedes sampler begin; reused lifetime is unproven")
                if created_ns > time.time_ns():
                    raise ValueError("container Created is in the future")
                pid = inspect_record["State"]["Pid"]
                if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
                    raise ValueError("container init host PID unavailable")
                rows, errors = read_processes(self.proc_root, {pid, *self.exclude_pids})
                if errors or pid not in rows:
                    raise ValueError("actual init process identity unavailable")
                path = self._init_cgroup(pid, cid)
                identity = path.stat()
                excluded, excluded_paths, error = self._exclusions(rows)
                if error:
                    raise ValueError(error)
                domain = self._read_domain(path, True, excluded, excluded_paths)
                if domain.get("counter_errors"):
                    raise ValueError("; ".join(domain["counter_errors"].values()))
                after, errors = read_processes(self.proc_root, {pid})
                if (errors or pid not in after or after[pid]["start"] != rows[pid]["start"]
                        or self._init_cgroup(pid, cid) != path
                        or (path.stat().st_dev, path.stat().st_ino) != (identity.st_dev, identity.st_ino)):
                    raise ValueError("container init/cgroup identity changed during qualification")
                record.update(path=str(path), init_pid=pid, init_start=rows[pid]["start"],
                              cgroup_identity=[identity.st_dev, identity.st_ino], created_wall_ns=created_ns)
                record['domain_key'] = self._domain_key(path)
                if restart_authority is not None:
                    record.update(incarnation_key=key, restart_authority=copy.deepcopy(restart_authority))
                # Only this complete fresh-incarnation proof authorizes native
                # cumulative IO since cgroup creation. Keep the generic sampled
                # interval (and every genuine parser/identity error) separate.
                io = domain.get('block_io', {})
                domain['owned_container_block_io'] = dict(initial={}, latest=copy.deepcopy(io.get('latest')),
                    reason=io.get('reason'), origin='owned-container-lifetime; proven fresh cgroup zero origin')
            except (OSError, ValueError, KeyError, TypeError) as exc:
                record["reason"] = str(exc)
            # Preserve the original proof/path on a repeated registration, but
            # invalidate it permanently instead of silently refreshing ownership.
            if key not in self._owned:
                self._owned[key] = record
                self._owned_current[cid] = key
            record = self._owned[key]
            spec = self.scopes.setdefault(name, {"root_pids": set(), "cgroup_paths": [], "isolated": False})
            if record["path"] and not record["reason"]:
                spec["root_pids"].add(record["init_pid"])
                spec["cgroup_paths"] = minimal_paths([*spec["cgroup_paths"], record["path"]])
                spec["isolated"] = True
            result = copy.deepcopy(record)
            result["status"] = "unavailable" if record["reason"] else "ok"
        self.event("owned_container_registration", result)
        with self._lock:
            result = copy.deepcopy(self._owned[key])
            result["status"] = "unavailable" if result["reason"] else "ok"
        return result

    def finalize_owned_container(self, container_id):
        """Preserve a final native sample after drain, before stop/removal.

        Frozen domains are no longer read. This measures through the caller's
        quiescent boundary; tools must not resume after finalization.
        """
        if not self._active:
            raise RuntimeError("owned container finalization requires an active sampler")
        if not self.enabled:
            with self._lock:
                record = self._owned[self._owned_current.get(container_id, container_id)]
                if record["completion"] == "observing":
                    record.update(completion="not_collected", final_counter_qualified=False,
                        final_sample_monotonic_ns=None, finalized_monotonic_ns=time.monotonic_ns(),
                        resource_collection_status="not-collected")
                return copy.deepcopy(record)
        self._sample()
        with self._lock:
            record = self._owned[self._owned_current.get(container_id, container_id)]
            if record["completion"] == "observing":
                domain = self._domains.get(record.get('domain_key', record['path']), {})
                record["completion"] = "incomplete" if record["reason"] or domain.get("counter_errors") else "final_sample_preserved"
                record["final_sample_monotonic_ns"] = time.monotonic_ns()
                if record["path"]:
                    domain["frozen"] = True
            return copy.deepcopy(record)

    def permit_owned_restart(self, inspected, stopped, drain):
        """Seal a one-use permit only after a proven lifetime was drained/stopped.

        Docker identity reads belong to the authenticated lifecycle caller. The
        sampler additionally requires its original PID/cgroup proof and frozen
        final counters; unavailable prior ownership can never become qualified.
        """
        cid = inspected.get('Id')
        with self._lock:
            key = self._owned_current.get(cid, cid)
            record = self._owned.get(key)
            domain = self._domains.get(record.get('domain_key', record['path']), {}) if record else {}
            if (not record or record['reason'] or record['completion'] != 'final_sample_preserved'
                    or domain.get('frozen') is not True or domain.get('counter_errors')
                    or cid in self._restart_permits or drain.get('passed') is not True
                    or drain.get('drained') is not True or drain.get('container_id') != cid
                    or drain.get('init_pid') != record.get('init_pid')
                    or drain.get('init_start_ticks') != record.get('init_start')
                    or drain.get('cgroup_identity') != record.get('cgroup_identity')
                    or inspected.get('State', {}).get('Pid') != record.get('init_pid')
                    or inspected.get('State', {}).get('Running') is not True
                    or stopped.get('State', {}).get('Running') is not False
                    or stopped.get('State', {}).get('Pid') != 0
                    or checkpoint_container_identity_changes(inspected, stopped)):
                raise ValueError('restart requires exact stopped ownership and a proven frozen prior incarnation')
            rows, errors = read_processes(self.proc_root, {record['init_pid']})
            if errors or record['init_pid'] in rows:
                raise ValueError('prior init process is still present during restart permit')
            path = Path(record['path'])
            if path.exists() and cgroup_pids(path):
                raise ValueError('prior cgroup is not empty during restart permit')
            token = uuid.uuid4().hex
            self._restart_permits[cid] = {'token': token, 'prior_key': key,
                'inspected': copy.deepcopy(inspected), 'stopped_monotonic_ns': time.monotonic_ns()}
            return {'container_id': cid, 'token': token, 'prior_incarnation_key': key,
                    'prior_lifetime_preserved': True}

    def register_restarted_container(self, name, inspected, expected_session, permit, *, matching_container_ids, expected_scope_key=None):
        """Consume a stopped-lifetime permit; keep every prior domain/record intact."""
        cid = inspected.get('Id')
        with self._lock:
            sealed = self._restart_permits.get(cid)
            if not sealed or permit.get('token') != sealed['token'] or permit.get('container_id') != cid:
                raise ValueError('unknown or already consumed owned restart permit')
            # A failed admission is terminal too; it cannot be retried to wash
            # away an unknown first observation of the new incarnation.
            self._restart_permits.pop(cid)
            prior = self._owned[sealed['prior_key']]
            prior_domain = self._domains.get(prior.get('domain_key', prior['path']), {})
            if (prior.get('reason') or prior.get('completion') != 'final_sample_preserved'
                    or prior_domain.get('frozen') is not True or prior_domain.get('counter_errors')
                    or name != prior['scope'] or expected_session != prior['expected_session']
                    or (expected_scope_key or expected_session) !=
                       (prior.get('expected_scope_key') or prior['expected_session'])
                    or self._owned_current.get(cid, cid) != sealed['prior_key']
                    or checkpoint_container_identity_changes(sealed['inspected'], inspected)
                    or inspected.get('State', {}).get('Running') is not True):
                raise ValueError('restarted container identity/configuration differs from sealed prior ownership')
            pid = inspected.get('State', {}).get('Pid')
            rows, errors = read_processes(self.proc_root, {pid})
            if errors or pid not in rows or (pid, rows[pid]['start']) == (prior['init_pid'], prior['init_start']):
                raise ValueError('restart requires a new actual PID/start incarnation')
            path = self._init_cgroup(pid, cid); identity = path.stat()
            if str(path) != prior['path']:
                raise ValueError('same-CID restart cannot migrate the actual cgroup parent/path')
            if [identity.st_dev, identity.st_ino] == prior['cgroup_identity']:
                raise ValueError('restart requires a new actual cgroup counter origin')
            old_domain_key = prior.get('domain_key', prior['path'])
            domain_key = str(path) + ':incarnation:' + sealed['token']
            self._domain_history.setdefault(str(path), []).append(old_domain_key)
            self._domain_current[str(path)] = domain_key
            authority = {'passed': True, 'prior_incarnation_key': sealed['prior_key'],
                'prior_lifetime_preserved': True, 'actual_stopped_monotonic_ns': sealed['stopped_monotonic_ns'],
                'same_container_id_created_config': True, 'new_actual_pid_start_cgroup': True}
            record_key = cid + ':incarnation:' + sealed['token']
        result = self._register_owned_container(name, inspected, expected_session,
            matching_container_ids=matching_container_ids, expected_scope_key=expected_scope_key,
            record_key=record_key, restart_authority=authority)
        if result['status'] != 'ok':
            raise ValueError('restarted owned incarnation qualification failed: ' + str(result.get('reason')))
        return result

    def _exclusions(self, rows):
        # The capture/replay collector can launch the workload itself. Exclude
        # exact instrumentation PIDs, not all of their workload descendants.
        # cgroup.procs can still expose a dying instrumentation PID after its
        # /proc stat vanished; exclusion never depends on a successful stat.
        excluded = set(self.exclude_pids)
        paths = set(self.exclude_cgroups)
        for pid in self.exclude_pids:
            try:
                for line in (self.proc_root / str(pid) / "cgroup").read_text().splitlines():
                    if line.startswith("0::"):
                        paths.add((self.cgroup_root / line[3:].lstrip("/")).resolve())
            except OSError:
                pass
        for path in self.exclude_cgroups:
            try:
                excluded.update(cgroup_pids(path))
            except (OSError, ValueError):
                # Without membership, no process total can safely exclude this scope.
                return excluded, paths, "instrumentation cgroup membership unavailable"
        return excluded, paths, None

    def _read_block_io(self, path, state, reason):
        io = state.setdefault("block_io", {"initial": None, "latest": None, "reason": None})
        observations = [io]
        if 'owned_container_block_io' in state:
            observations.append(state['owned_container_block_io'])
        try:
            if reason:
                raise ValueError(reason)
            devices = read_block_io(path, state.get('identity'))
            for observation in observations:
                previous = observation['latest']
                if previous is not None:
                    # New devices start at zero natively; disappearing/regressing
                    # devices cannot erase earlier cumulative work in either scope.
                    counter_reason = block_io_counter_reason(previous, devices)
                    if counter_reason:
                        raise ValueError(counter_reason)
            if io['initial'] is None:
                io['initial'] = copy.deepcopy(devices)
                if self._samples and not state.get('fresh_zero_origin'):
                    io['origin_reason'] = 'block IO counter origin unavailable at begin'
            for observation in observations:
                observation['latest'] = copy.deepcopy(devices)
        except (OSError, ValueError, KeyError) as error:
            for observation in observations:
                observation['reason'] = observation['reason'] or type(error).__name__ + ': ' + str(error)

    @staticmethod
    def _block_io_report(domain, key='block_io', reason=None):
        io = domain.get(key, {})
        initial, latest = io.get('initial'), io.get('latest')
        reason = reason or io.get('reason') or io.get('origin_reason') or (
            'io.stat origin/final counters unavailable' if initial is None or latest is None else
            NO_ATTRIBUTED_IO if initial == latest == {} else None)
        result = {}
        for name in ('rbytes', 'wbytes', 'rios', 'wios'):
            value = (sum(row[name] for row in latest.values()) - sum(row[name] for row in initial.values())) if reason is None else None
            result[name] = metric(value, 'bytes' if name.endswith('bytes') else 'operations', reason)
        result['devices_initial'], result['devices_final'] = initial, latest
        return result

    def _read_domain(self, path, isolated, excluded, excluded_paths, membership=None):
        state = self._domains.setdefault(self._domain_key(path), {"initial": {}, "latest": {}, "errors": {}})
        if state.get("frozen"):
            return state
        reason = None
        identity = None
        try:
            info = path.stat()
            identity = (info.st_dev, info.st_ino)
            if "identity" in state and state["identity"] != identity:
                reason = "cgroup replaced during measurement"
            state.setdefault("identity", identity)
            if not isolated:
                reason = "cgroup isolation not asserted"
            members = cgroup_pids(path) if membership is None else membership
            state["member_pids"] = set(members)
            if (any(_under(p, path) for p in excluded_paths)
                    or any(_under(path, p) for p in self.exclude_cgroups)
                    or members & excluded):
                reason = "cgroup includes excluded instrumentation; hierarchical counters cannot separate it"
        except (OSError, ValueError) as exc:
            reason = f"cgroup identity/membership unavailable: {exc}"
        # Read one cpu.stat text for total and split counters. Optional split
        # failures must not invalidate an otherwise proven existing total.
        cpu_stat, cpu_error = {}, None
        try:
            if reason:
                raise ValueError(reason)
            cpu_stat = dict(line.split() for line in (path / "cpu.stat").read_text().splitlines())
        except (OSError, ValueError) as exc:
            cpu_error = str(exc)
        split_inconsistent = False
        try:
            split_inconsistent = int(cpu_stat["user_usec"]) + int(cpu_stat["system_usec"]) > int(cpu_stat["usage_usec"])
        except (KeyError, ValueError):
            pass
        counters = (("cpu_usage_usec", "usage_usec", False), ("cpu_user_usec", "user_usec", True),
                    ("cpu_system_usec", "system_usec", True), ("memory_current_bytes", "memory.current", False),
                    ("memory_peak_bytes", "memory.peak", False))
        for name, source, optional in counters:
            try:
                if reason or cpu_error and source.endswith("_usec"):
                    raise ValueError(reason or cpu_error)
                value = int(cpu_stat[source]) if source.endswith("_usec") else int((path / source).read_text().strip())
                if value < 0:
                    raise ValueError("negative counter")
                if optional and split_inconsistent:
                    raise ValueError("CPU user/system sum exceeds same-sample usage")
                if name != "memory_current_bytes" and value < state["latest"].get(name, value):
                    raise ValueError("cumulative counter regressed or reset")
                state["initial"].setdefault(name, value)
                if name not in state["latest"] and self._samples:
                    state["errors"].setdefault(name, "counter unavailable at begin")
                state["latest"][name] = value
            except (OSError, ValueError, KeyError) as exc:
                state["errors"][name] = str(exc)
                error_key = "split_counter_errors" if optional else "counter_errors"
                state.setdefault(error_key, {})[name] = str(exc)
        # The final sample must also reject a directory replaced between the
        # initial identity check and native counter reads, before it is frozen.
        try:
            info = path.stat()
            if identity != (info.st_dev, info.st_ino):
                raise ValueError("cgroup replaced during native counter sample")
        except (OSError, ValueError) as exc:
            for name in ("cpu_usage_usec", "cpu_user_usec", "cpu_system_usec", "memory_current_bytes", "memory_peak_bytes"):
                state["errors"][name] = str(exc)
                key = "split_counter_errors" if name in ("cpu_user_usec", "cpu_system_usec") else "counter_errors"
                state.setdefault(key, {})[name] = str(exc)
        self._read_block_io(path, state, reason)
        return state

    def _sample(self):
        if not self.enabled:
            return
        with self._lock:
            started = time.monotonic_ns()
            started_cpu = time.thread_time_ns()
            self.whole_guest.sample()
            memberships, membership_errors = {}, {}
            for spec in self.scopes.values():
                for path in spec["cgroup_paths"]:
                    if str(path) in memberships or path in membership_errors or self._domain(path).get("frozen"):
                        continue
                    try:
                        memberships[str(path)] = cgroup_pids(path)
                    except (OSError, ValueError) as exc:
                        membership_errors[path] = str(exc)
            members = set().union(*memberships.values()) if memberships else set()
            roots = set().union(*(spec["root_pids"] for spec in self.scopes.values()))
            seen = {pid for state in self._state.values() for pid in state.get("pids", ())}
            frozen_members = {pid for domain in self._domains.values() if domain.get("frozen")
                              for pid in domain.get("member_pids", ())}
            # Probe known roots/descendants outside current membership: an alive
            # uncovered identity needs global discovery (including new children).
            probes, probe_errors = read_processes(self.proc_root, (roots | seen) - members - frozen_members)
            all_isolated = all(spec["isolated"] for spec in self.scopes.values() if spec["cgroup_paths"])
            root_only = any(spec["root_pids"] and not spec["cgroup_paths"] for spec in self.scopes.values())
            bounded = not membership_errors and not probe_errors and not probes and all_isolated and not root_only
            if bounded:
                rows, errors = read_processes(self.proc_root, members | self.exclude_pids)
                self._scoped_pid_samples += 1
            else:
                rows, errors = read_processes(self.proc_root)
                self._global_proc_samples += 1
            excluded, excluded_paths, exclusion_error = self._exclusions(rows)
            for record in self._owned.values():
                if record["path"] and not self._domains[record.get("domain_key", record["path"])].get("frozen") and not record["reason"]:
                    try:
                        if exclusion_error:
                            raise ValueError(exclusion_error)
                        pid = record["init_pid"]
                        if pid in rows and (rows[pid]["start"] != record["init_start"]
                                            or self._init_cgroup(pid, record["container_id"]) != Path(record["path"])):
                            raise ValueError("container init identity reused or moved out of its proven cgroup")
                    except (OSError, ValueError) as exc:
                        record["reason"] = str(exc)
            selections, selection_errors = {}, {}
            for name, spec in self.scopes.items():
                state = self._state.setdefault(name, {"seen": {}, "cpu_ticks": 0, "rss_peak": None, "errors": []})
                # Pin roots and observed descendants by PID+starttime; retain reparented descendants.
                roots = state.setdefault("roots", {})
                for pid in spec["root_pids"]:
                    if pid not in roots and pid in rows:
                        roots[pid] = rows[pid]["start"]
                valid_roots = {pid for pid, birth in roots.items() if pid in rows and rows[pid]["start"] == birth}
                retained = {pid for (pid, birth) in state["seen"] if pid in rows and rows[pid]["start"] == birth}
                selected = descendants(valid_roots | retained, rows)
                scope_errors = list(errors)
                if spec["cgroup_paths"] and not spec["isolated"]:
                    scope_errors.append("cgroup process membership isolation not asserted")
                if self._samples == 0 and len(roots) != len(spec["root_pids"]):
                    scope_errors.append("root PID unavailable at begin")
                for path in spec["cgroup_paths"]:
                    if self._domain(path).get("frozen"):
                        continue
                    if path in membership_errors:
                        scope_errors.append(membership_errors[path])
                    else:
                        selected.update(memberships[str(path)] & rows.keys())
                    self._read_domain(path, spec["isolated"], excluded, excluded_paths, memberships.get(str(path)))
                if exclusion_error:
                    scope_errors.append(exclusion_error)
                selections[name] = selected - excluded
                selection_errors[name] = scope_errors
            selections["combined"] = set().union(*selections.values())
            selection_errors["combined"] = sum(selection_errors.values(), [])
            for name, selected in selections.items():
                state = self._state.setdefault(name, {"seen": {}, "cpu_ticks": 0, "rss_peak": None, "errors": []})
                for pid in selected:
                    row = rows[pid]
                    key = (pid, row["start"])
                    previous = state["seen"].get(key)
                    if previous is None:
                        # A newly discovered process may have run elsewhere
                        # before joining this scope. Only sampled deltas are
                        # attributable; cgroups capture between-sample CPU.
                        previous = row["ticks"]
                    if row["ticks"] < previous:
                        selection_errors[name].append("process CPU counter regressed")
                    else:
                        state["cpu_ticks"] += row["ticks"] - previous
                    state["seen"][key] = row["ticks"]
                state["pids"] = sorted(selected)
                state["rss"] = sum(rows[pid]["rss_pages"] for pid in selected) * self.page_size
                if selection_errors[name]:
                    state["errors"] = list(dict.fromkeys(state["errors"] + selection_errors[name]))
                else:
                    state["rss_peak"] = max(state["rss_peak"] or 0, state["rss"])
            now = time.monotonic_ns()
            if self._last_ns is not None:
                self._max_gap_ns = max(self._max_gap_ns, now - self._last_ns)
            self._last_ns = now
            self._samples += 1
            self._overhead_ns += now - started
            self._overhead_cpu_ns += time.thread_time_ns() - started_cpu

    def _scope_report(self, name, spec):
        if not self.enabled:
            missing = metric(reason="not-collected: public resource sampling disabled")
            return dict(root_pids=sorted(spec.get("root_pids", ())), observed_pids=[], cgroups={},
                cgroup_block_io={key:copy.deepcopy(missing) for key in ('rbytes','wbytes','rios','wios')},
                owned_container_lifetime=dict(status="not-collected", value=None, reason=missing['reason']),
                **{key:copy.deepcopy(missing) for key in ('cgroup_cpu_seconds','cgroup_cpu_user_seconds',
                    'cgroup_cpu_system_seconds','sampled_process_cpu_seconds','sampled_process_rss_bytes',
                    'sampled_peak_process_rss_bytes','logical_file_io')})
        state = self._state[name]
        reason = "; ".join(state["errors"]) or None
        if name != "combined" and not spec.get("root_pids") and not spec["cgroup_paths"]:
            reason = "scope has no roots or cgroups; awaiting discovery"
        if name == "combined" and not any(s["root_pids"] or s["cgroup_paths"] for s in self.scopes.values()):
            reason = "no process or cgroup scope discovered"
        if spec.get("root_pids") and spec["root_pids"] <= self.exclude_pids and not state["seen"]:
            reason = "all declared roots are excluded instrumentation"
        paths = spec["cgroup_paths"]
        domains = {}
        selected_domains = [(path, key) for path in paths for key in
                            [*self._domain_history.get(str(path), []), self._domain_key(path)]]
        for path, key in selected_domains:
            domain = self._domains[key]
            domains[key] = {
                'path': str(path), 'domain_key': key,
                'cgroup_identity': list(domain['identity']) if domain.get('identity') else None,
                'cpu_origin_usec': domain['initial'].get('cpu_usage_usec'),
                "cpu_seconds": metric((domain["latest"].get("cpu_usage_usec", 0) - domain["initial"].get("cpu_usage_usec", 0)) / 1e6, "seconds", domain["errors"].get("cpu_usage_usec")),
                "memory_current_bytes": metric(domain["latest"].get("memory_current_bytes"), reason=domain["errors"].get("memory_current_bytes")),
                "memory_peak_bytes": metric(domain["latest"].get("memory_peak_bytes"), reason=domain["errors"].get("memory_peak_bytes")),
                "memory_peak_at_begin_bytes": metric(domain["initial"].get("memory_peak_bytes"), reason=domain["errors"].get("memory_peak_bytes")),
                "origin": domain.get("origin", "domain counters sampled at run begin; late unproven origins unavailable"),
                "block_io": self._block_io_report(domain),
                "memory_peak_scope": "cgroup lifetime; includes charged file cache and kernel memory; not process RSS"}
            for field, counter in (("cpu_user_seconds", "cpu_user_usec"), ("cpu_system_seconds", "cpu_system_usec")):
                initial, latest = domain["initial"].get(counter), domain["latest"].get(counter)
                split_reason = domain["errors"].get(counter)
                if initial is None or latest is None:
                    split_reason = split_reason or "split CPU counter origin/observation unavailable"
                domains[key][field] = metric((latest - initial) / 1e6 if split_reason is None else None,
                                                  "seconds", split_reason)
            domains[key]["sampled_interval_cpu_seconds"] = metric(
                (domain["latest"].get("cpu_usage_usec", 0) - domain["initial"].get("cpu_usage_usec", 0)) / 1e6,
                "seconds", domain.get("counter_errors", {}).get("cpu_usage_usec"))
        cpu_fields = [domain["cpu_seconds"] for domain in domains.values()]
        cpu_reason = "no cgroup scope" if not cpu_fields else next((v["reason"] for v in cpu_fields if v["status"] != "ok"), None)
        split_totals = {}
        for field in ("cpu_user_seconds", "cpu_system_seconds"):
            values = [domain[field] for domain in domains.values()]
            split_reason = "no cgroup scope" if not values else next((value["reason"] for value in values if value["status"] != "ok"), None)
            split_totals["cgroup_" + field] = metric(sum(value["value"] for value in values) if split_reason is None else None,
                                                  "seconds", split_reason)
        block_io = {}
        for field in ('rbytes', 'wbytes', 'rios', 'wios'):
            observations = [domain['block_io'][field] for domain in domains.values()]
            reason_io = ('no cgroup scope' if not observations else
                         next((value['reason'] for value in observations if value['status'] != 'ok'), None))
            block_io[field] = metric(sum(value['value'] for value in observations) if reason_io is None else None,
                                    'bytes' if field.endswith('bytes') else 'operations', reason_io)
        block_io['basis'] = 'native cgroup io.stat block counters; cache hits and logical file bytes are not represented; shared Docker/ZFS IO may be charged elsewhere'
        return {"root_pids": sorted(spec.get("root_pids", ())), "observed_pids": state["pids"],
                "cgroup_cpu_coverage": "declared isolated cgroup domains only; root PID trees outside those domains are not included",
                "cgroup_block_io": block_io,
                "logical_file_io": metric(None, reason="io.stat measures block IO, not logical file reads/writes; process io diagnostics are separate"),
                "sampled_process_cpu_seconds": metric(state["cpu_ticks"] / self.hz, "seconds", reason),
                "sampled_process_rss_bytes": metric(state["rss"], reason=reason),
                "sampled_peak_process_rss_bytes": metric(state["rss_peak"], reason=reason),
                "cgroup_cpu_seconds": metric(sum(v["value"] or 0 for v in cpu_fields), "seconds", cpu_reason),
                "owned_container_lifetime": self._owned_report(name),
                **split_totals, "cgroups": domains}

    def _owned_report(self, scope):
        records = [(key, record) for key, record in self._owned.items() if scope == "combined" or record["scope"] == scope]
        containers = {}
        for key, record in records:
            domain = self._domains.get(record.get("domain_key", record["path"]), {})
            errors = domain.get("counter_errors", {})
            reason = record["reason"] or None
            completion = record["completion"]
            if errors and completion == "observing":
                completion = "incomplete"
            if completion == "incomplete":
                reason = reason or "final native sample incomplete: " + "; ".join(dict.fromkeys(errors.values()))
            latest = domain.get("latest", {})
            containers[key] = {
                **copy.deepcopy(record), "completion": completion,
                "cpu_seconds": metric(latest.get("cpu_usage_usec", 0) / 1e6, "seconds",
                                      reason or errors.get("cpu_usage_usec")),
                "memory_peak_bytes": metric(latest.get("memory_peak_bytes"),
                                            reason=reason or errors.get("memory_peak_bytes")),
                "memory_current_bytes": metric(latest.get("memory_current_bytes"),
                                               reason=reason or errors.get("memory_current_bytes")),
                "block_io": self._block_io_report(domain, 'owned_container_block_io', reason=reason),
                "last_observed_native_counters": copy.deepcopy(latest),
                "basis": "owned-container-lifetime; actual cumulative cpu.stat since cgroup creation and native memory.peak; includes descendants"}
            split_errors = domain.get("split_counter_errors", {})
            for field, counter in (("cpu_user_seconds", "cpu_user_usec"), ("cpu_system_seconds", "cpu_system_usec")):
                value = latest.get(counter)
                split_reason = reason or split_errors.get(counter)
                if value is None:
                    split_reason = split_reason or "native lifetime split CPU counter unavailable"
                containers[key][field] = metric(
                    value / 1e6 if split_reason is None else None, "seconds", split_reason)
        cpu_fields = [record["cpu_seconds"] for record in containers.values()]
        reason = "no proven owned container lifetime" if not cpu_fields else next((v["reason"] for v in cpu_fields if v["status"] != "ok"), None)
        # Docker root paths cannot overlap; fail closed rather than summing
        # parent/child lifetime counters if a caller presents unusual nesting.
        paths = list({Path(record['path']) for _, record in records if record['path']})
        if len(minimal_paths(paths)) != len(paths):
            reason = "owned container cgroup roots overlap; lifetime sum unavailable"
        for path in paths:
            lifetimes = [(key, record) for key, record in records if record['path'] == str(path)]
            for previous, current in zip(lifetimes, lifetimes[1:]):
                old_key, old = previous; new_key, new = current
                proof = new.get('restart_authority', {})
                if (old['completion'] != 'final_sample_preserved' or old['reason']
                        or proof.get('passed') is not True or proof.get('prior_incarnation_key') != old_key
                        or old.get('cgroup_identity') == new.get('cgroup_identity')
                        or old.get('container_id') != new.get('container_id')):
                    reason = 'same-path owned lifetimes lack an exact stopped predecessor chain'
        peak = next(iter(containers.values()))["memory_peak_bytes"] if len(containers) == 1 else metric(
            reason="no single owned container peak; disjoint lifetime peaks are not additive")
        split_totals = {}
        for field in ("cpu_user_seconds", "cpu_system_seconds"):
            values = [record[field] for record in containers.values()]
            split_reason = reason or next((value["reason"] for value in values if value["status"] != "ok"), None)
            split_totals[field] = metric(sum(value["value"] for value in values) if split_reason is None else None,
                                        "seconds", split_reason)
        block_io = {}
        for field in ('rbytes', 'wbytes', 'rios', 'wios'):
            values = [record['block_io'][field] for record in containers.values()]
            io_reason = reason or next((value['reason'] for value in values if value['status'] != 'ok'), None)
            block_io[field] = metric(sum(value['value'] for value in values) if io_reason is None else None,
                                    'bytes' if field.endswith('bytes') else 'operations', io_reason)
        block_io['basis'] = ('owned-container-lifetime; native cumulative io.stat from proven fresh cgroup zero origin; '
            'cache hits/logical file bytes and shared Docker/ZFS IO charged elsewhere are not represented')
        return {"cpu_seconds": metric(sum(v["value"] or 0 for v in cpu_fields), "seconds", reason),
                "memory_peak_bytes": copy.deepcopy(peak), **split_totals, "block_io": block_io, "containers": containers,
                'container_count': len({record['container_id'] for _, record in records if record['container_id']}),
                'incarnation_count': len(records),
                "coverage": "qualified newly created Docker cgroup lifetimes only; excludes host PID trees and other domains"}

    def event(self, label, metadata=None):
        if not self._active:
            raise RuntimeError("call begin before event")
        self._sample()
        with self._lock:
            combined = {"cgroup_paths": minimal_paths(p for spec in self.scopes.values() for p in spec["cgroup_paths"])}
            row = {"label": str(label), "monotonic_ns": time.monotonic_ns(), "metadata": copy.deepcopy(metadata),
                   "scopes": {name: self._scope_report(name, spec) for name, spec in {**self.scopes, "combined": combined}.items()},
                   "whole_guest": self.whole_guest.report()}
            self.events.append(row)
            return copy.deepcopy(row)

    def end(self):
        if self._finished is not None:
            return copy.deepcopy(self._finished)
        if not self._active:
            raise RuntimeError("call begin before end")
        self._stop.set()
        if self._thread is not None:
            self._thread.join()
        for container_id, record in self._owned.items():
            if record["completion"] == "observing":
                self.finalize_owned_container(container_id)
        final = self.event("end")
        self._active = False
        self._finished = {"schema": "resource-metrics-v1", "profile": "timing",
                          "collector_revision": "native-cpu-stat-split-restart-v1" if self._domain_history else "native-cpu-stat-split-v1",
                          "cpu_decomposition_basis": "same cpu.stat read; qualified domain deltas/owned incarnation lifetimes; missing fields unavailable",
                          "scopes": final["scopes"], "events": self.events,
                          "whole_guest": final['whole_guest'],
                          "sampling": {"enabled": self.enabled, "interval_seconds": self.interval_sec, "sample_count": self._samples,
                                       "started_wall_ns": self.started_wall_ns,
                                       "scoped_pid_sample_count": self._scoped_pid_samples,
                                       "global_proc_sample_count": self._global_proc_samples,
                                       "collector_sampling_cpu_ns": self._overhead_cpu_ns,
                                       "max_observed_gap_ns": self._max_gap_ns, "collector_wall_ns": self._overhead_ns},
                          "excluded_pids": sorted(self.exclude_pids),
                          "excluded_cgroup_paths": sorted(str(p) for p in self.exclude_cgroups),
                          "limitations": ["Process CPU is a sampled lower bound; unobserved short-lived children require isolated cgroup CPU counters.",
                                          "RSS sums count shared resident pages per process and peaks are sampled, not exact high-water marks.",
                                          "Named scopes may overlap; use combined for PID and cgroup ancestor deduplication.",
                                          "Collector shares host CPU/cache and imposes procfs/cgroup read overhead; compare like profiles."]}
        return copy.deepcopy(self._finished)


def exec_in_cgroup(path, command):
    """Attach this wrapper before exec; no shell or background work."""
    if not command:
        raise ValueError("provide a command")
    path = Path(path).resolve()
    # Existing siblings may be intentional. Freshness is the sampler's
    # responsibility, not inferred by the launcher from current membership.
    (path / "cgroup.procs").write_text(str(os.getpid()))
    os.execvpe(command[0], command, os.environ)


if __name__ == "__main__":
    import sys
    if len(sys.argv) < 5 or sys.argv[1] != "exec-in-cgroup" or sys.argv[3] != "--":
        raise SystemExit("usage: resource_metrics.py exec-in-cgroup CGROUP_PATH -- COMMAND [ARGS...]")
    exec_in_cgroup(sys.argv[2], sys.argv[4:])
