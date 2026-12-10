"""Exact owner/controller metadata checks for an active no-wall mailbox wait."""
import os
from pathlib import Path

PROC_ROOT = Path('/proc')
PROBE_INTERVAL_SECONDS = 5
PROBE_TIMEOUT_SECONDS = 3
# /proc/<pid>/stat starttime unit (USER_HZ).
CLOCK_TICK_NS = 10 ** 9 // os.sysconf('SC_CLK_TCK')


def _stat(proc, pid):
    if type(pid) is not int or pid <= 0:
        raise RuntimeError('owned process PID unavailable')
    with (proc / str(pid) / 'stat').open() as stream:
        raw = stream.read(8193)
    # comm can contain spaces and parentheses; fields after its final ')' are fixed.
    fields = raw[raw.rindex(')') + 1:].split()
    if (len(raw) > 8192 or int(raw.split('(', 1)[0]) != pid or len(fields) < 20
            or fields[0] in ('Z', 'X', 'x')):
        raise RuntimeError('owned process is dead or has invalid metadata')
    return dict(pid=pid, ppid=int(fields[1]), start_ticks=int(fields[19]))


def _boottime_offset_ns(path):
    with path.open() as stream:
        raw = stream.read(4097)
    offsets = {}
    for line in raw.splitlines():
        name, seconds, nanoseconds = line.split()
        offsets[name] = (int(seconds), int(nanoseconds))
    seconds, nanoseconds = offsets['boottime']
    if len(raw) > 4096 or not 0 <= nanoseconds < 10 ** 9:
        raise ValueError('invalid time namespace offsets')
    return seconds * 10 ** 9 + nanoseconds


def receipt_start_ticks(init_pid, observed):
    """The start_ticks the controller itself can read for this host observation.

    The kernel reports /proc/<pid>/stat starttime in the READER's time
    namespace (start_boottime plus its CLOCK_BOOTTIME offset, floored to
    USER_HZ ticks). CRIU restores a process tree into a new time namespace
    whose offsets continue the checkpointed clocks, so after a native process
    restore the controller's own receipt and this host read differ by exactly
    that offset. With offset q*tick+r (0 <= r < tick) the controller can only
    read host+q, or host+q+1 when r > 0. Without kernel time namespaces every
    reader shares one clock and the receipt must equal the host read.
    """
    own = PROC_ROOT / 'self/timens_offsets'
    if not own.exists():
        return {observed['start_ticks']}
    offset = (_boottime_offset_ns(PROC_ROOT / str(init_pid) / 'root/proc' / str(observed['pid']) / 'timens_offsets')
              - _boottime_offset_ns(own))
    whole, part = divmod(offset, CLOCK_TICK_NS)
    return {observed['start_ticks'] + whole + extra for extra in ((0, 1) if part else (0,))}


def controller_binding(init_pid, controller, *, expected=None):
    try:
        if not isinstance(controller, dict) or any(type(controller.get(key)) is not int or controller[key] <= 0
                for key in ('pid', 'ppid', 'start_ticks')) or controller['ppid'] != 1:
            raise RuntimeError('ready controller process identity unavailable')
        before = _stat(PROC_ROOT, init_pid)
        inside = _stat(PROC_ROOT / str(init_pid) / 'root/proc', controller['pid'])
        receipt_ticks = receipt_start_ticks(init_pid, inside)
        after = _stat(PROC_ROOT, init_pid)
        # The binding keeps the host's own reads; later probes compare them exactly.
        current = dict(init=before, controller=inside)
        if (before != after or any(inside[key] != controller[key] for key in ('pid', 'ppid')) or
                controller['start_ticks'] not in receipt_ticks or expected is not None and current != expected):
            raise RuntimeError('owned init/controller incarnation changed')
        return current
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise RuntimeError('owned init/controller liveness unavailable: ' + type(error).__name__) from error


def accept_controller(worker, process):
    if not isinstance(process, dict):
        raise RuntimeError('controller process receipt unavailable')
    selected = {key: process.get(key) for key in ('pid', 'ppid', 'start_ticks')}
    if any(type(value) is not int or value <= 0 for value in selected.values()) or selected['ppid'] != 1:
        raise RuntimeError('controller process receipt invalid')
    previous = getattr(worker, '_controller_process', None)
    epoch = getattr(worker, '_controller_epoch', worker.epoch)
    if epoch != worker.epoch:
        if getattr(worker, '_liveness_rebind_epoch', None) != worker.epoch:
            raise RuntimeError('controller rebind lacks a completed native restore epoch')
        worker._prompt_owner_binding = None
    elif previous is not None and selected != previous:
        raise RuntimeError('controller incarnation changed within the same epoch')
    worker._controller_process, worker._controller_epoch = selected, worker.epoch
