"""Stop a row whose storage would exhaust its row disk.

Every method keeps its native state on the row's own disk. When the free space
of that filesystem falls below a floor, the agent is aborted and the row ends
as storage_exhausted: it could not complete within the row disk. The floor
leaves room for the evidence, the storage measurement and the export.

CRAB keeps its filesystem state in a ZFS pool of fixed size (a file vdev on the
row disk, vm_entry.CRAB_POOL_BYTES), whose own free space is not the row disk's:
the row disk can have room while the pool is full, and a full pool surfaced as
ENOSPC tool failures instead of this clean end. The guard therefore also watches
that pool's available bytes with the same floor logic, scaled to the pool.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

ROW_DISK = Path('/mnt/experiment')  # the guest mount of the row's own disk
FLOOR_BYTES = 16 << 30
INTERVAL_S = 1.0
# The row disk floor is 1/16 of the 256 GiB row disk (vm_entry.ROW): a ZFS pool
# keeps the same fraction of its own usable bytes (used + available at start),
# 4 GiB of the 64 GiB CRAB pool. Evidence and export go to the row disk, so the
# pool floor only has to hold an in-flight save and the scorer's writes.
ZFS_FLOOR_FRACTION = 16
ZFS_QUERY_TIMEOUT_S = 10
# A native save can run past the floor and fill the disk (BranchFS can copy
# its whole change set once more until the disk reaches 0 bytes), and then the manifest, the closure and
# the export cannot be written. This much is allocated when the guard starts, outside every method and
# task root, and released only after the row has stopped, for the evidence.
RESERVE_BYTES = 1 << 30
RESERVE_NAME = '.agentsfs-evidence-reserve'


class RowStopped(RuntimeError):
    """The row ended while Pi did not settle: the disk floor, or the method's refused checkpoint.

    A full row disk can leave the Pi controller unable to answer at all, so the
    prompt wait ends on the row's own stop condition after a bounded grace."""

    def __init__(self, status, op):
        super().__init__('row stopped (' + status + ') while awaiting ' + op + '; Pi did not settle within the grace')
        self.status = status


class StorageGuard:
    def __init__(self, path, stop, events, *, floor=FLOOR_BYTES, interval=INTERVAL_S,
                 reserve_path=ROW_DISK / RESERVE_NAME, reserve_bytes=RESERVE_BYTES,
                 zfs_pool=None, zfs_floor=None, runner=subprocess.run):
        self.path, self.stop, self.events = Path(path), stop, events
        self.floor, self.interval = floor, interval
        self.reserve_path, self.reserve_bytes = Path(reserve_path), reserve_bytes
        self.reserve = dict(path=str(self.reserve_path), bytes=reserve_bytes, allocated=False, released=False)
        if zfs_pool is not None and (not isinstance(zfs_pool, str) or not zfs_pool or zfs_pool.startswith('-')
                                     or any(c.isspace() or c in '/@' for c in zfs_pool)):
            raise ValueError('storage guard needs a plain ZFS pool name')
        # The pool floor is fixed from its first reading (usable bytes / ZFS_FLOOR_FRACTION)
        # unless the caller gives one. A failed reading is counted and retried each interval.
        self.zfs = None if zfs_pool is None else dict(pool=zfs_pool, floor_bytes=zfs_floor, usable_bytes=None,
                                                       read_errors=0, last_error=None)
        self.runner = runner
        self.tripped = None
        self._done = threading.Event()
        self._thread = None

    @classmethod
    def for_row(cls, output, stop, events, *, zfs_pool=None):
        """The guard of a VM row; a run outside a row disk has none. A method with
        a ZFS pool (CRAB) names it, and the guard watches that pool as well."""
        output = Path(output).resolve()
        return cls(output, stop, events, zfs_pool=zfs_pool) if output.is_relative_to(ROW_DISK) else None

    def _pool_space(self):
        """(available, used) of the pool's root dataset: what ZFS still lets its
        datasets write (its slop space excluded), and what they hold."""
        completed = self.runner(['zfs', 'get', '-Hp', '-o', 'property,value', 'available,used', self.zfs['pool']],
                                check=True, capture_output=True, text=True, timeout=ZFS_QUERY_TIMEOUT_S)
        values = dict(line.split('\t') for line in completed.stdout.splitlines())
        if set(values) != {'available', 'used'} or not all(value.isdigit() for value in values.values()):
            raise ValueError('unexpected zfs available/used output')
        return int(values['available']), int(values['used'])

    def _check_pool(self):
        """Trip on the pool's floor; a failed reading is recorded, never a trip."""
        try:
            available, used = self._pool_space()
        except (OSError, subprocess.SubprocessError, ValueError) as error:
            self.zfs['read_errors'] += 1
            self.zfs['last_error'] = (type(error).__name__ + ': ' + str(error))[:300]
            return False
        if self.zfs['usable_bytes'] is None:
            self.zfs['usable_bytes'] = available + used
        if self.zfs['floor_bytes'] is None:
            self.zfs['floor_bytes'] = self.zfs['usable_bytes'] // ZFS_FLOOR_FRACTION
        if available >= self.zfs['floor_bytes']:
            return False
        return self._trip(dict(filesystem='zfs_pool', pool=self.zfs['pool'], free_bytes=available,
                               total_bytes=self.zfs['usable_bytes'], floor_bytes=self.zfs['floor_bytes']))

    def check(self):
        if self.tripped:
            return True
        usage = shutil.disk_usage(self.path)
        if usage.free < self.floor:
            return self._trip(dict(filesystem='row_disk', free_bytes=usage.free, total_bytes=usage.total,
                                   floor_bytes=self.floor))
        return self._check_pool() if self.zfs is not None else False

    def _trip(self, observed):
        self.tripped = dict(observed, monotonic_ns=time.monotonic_ns())
        # The row disk may already be full and the event unwritable there: the trip
        # also goes to stderr, which the guest command keeps on the VM's system disk,
        # and a failed emit never skips the stop.
        print(json.dumps(dict(event='storage-exhausted', **self.tripped)), file=sys.stderr, flush=True)
        try:
            # EventLog.emit stamps its own monotonic_ns; passing the trip's as well raised TypeError,
            # so no row ever recorded this event.
            self.events.emit('storage-exhausted', tripped_monotonic_ns=self.tripped['monotonic_ns'],
                             **{k: v for k, v in self.tripped.items() if k != 'monotonic_ns'})
        except Exception as error:
            self.tripped['emit_error'] = (type(error).__name__ + ': ' + str(error))[:1000]
        try:
            self.stop()
        except Exception as error:  # the row still ends as storage_exhausted
            self.tripped['stop_error'] = str(error)[:1000]
        return True

    def start(self):
        created = False
        try:
            descriptor = os.open(self.reserve_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            created = True
            try:
                os.posix_fallocate(descriptor, 0, self.reserve_bytes)
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
            self.reserve['allocated'] = True
        except OSError as error:  # the row still runs; the receipt says the evidence has no reserve
            self.reserve['error'] = type(error).__name__ + ': ' + str(error)[:300]
            if created:
                self.reserve_path.unlink(missing_ok=True)
        if self.zfs is not None:
            # Fix the pool floor before the agent writes; a failure is retried by the watch.
            self._check_pool()
        def watch():
            while not self._done.wait(self.interval):
                try:
                    if self.check():
                        return
                except Exception:  # a failed free-space read is retried, the guard keeps watching
                    pass
        self._thread = threading.Thread(target=watch, name='storage-guard', daemon=True)
        self._thread.start()
        return self

    def close(self):
        self._done.set()
        if self._thread is not None:
            self._thread.join(timeout=10)

    def release(self):
        """Free the evidence reserve; only after the row stopped (idempotent, never raises)."""
        if self.reserve['allocated'] and not self.reserve['released']:
            try:
                self.reserve_path.unlink()
                self.reserve['released'] = True
            except OSError as error:
                self.reserve['release_error'] = type(error).__name__ + ': ' + str(error)[:300]

    def receipt(self):
        result = dict(path=str(self.path), floor_bytes=self.floor, interval_s=self.interval, tripped=self.tripped,
                      evidence_reserve=dict(self.reserve),
                      scope='row disk free space during agent execution; a breach aborts the agent and ends the row')
        if self.zfs is not None:
            result['zfs_pool'] = dict(self.zfs, scope='the ZFS pool root dataset available bytes (zfs get), '
                                      'checked after the row disk at the same interval; same abort and end')
        return result
