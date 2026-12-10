"""The row disk storage guard: a breach aborts the agent once."""
from collections import namedtuple
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from storage_guard import StorageGuard

Usage = namedtuple('Usage', 'total used free')


class StorageGuardTests(unittest.TestCase):
    def test_a_breach_records_the_free_space_and_stops_once(self):
        stop, events = Mock(), Mock()
        guard = StorageGuard('/row', stop, events, floor=100)
        with patch('storage_guard.shutil.disk_usage', return_value=Usage(1000, 850, 150)):
            self.assertFalse(guard.check())
        with patch('storage_guard.shutil.disk_usage', return_value=Usage(1000, 950, 50)):
            self.assertTrue(guard.check())
            self.assertTrue(guard.check())
        stop.assert_called_once()
        self.assertEqual((guard.tripped['free_bytes'], guard.tripped['floor_bytes']), (50, 100))
        events.emit.assert_called_once()
        self.assertEqual(events.emit.call_args.args, ('storage-exhausted',))

    def test_a_failed_stop_still_ends_the_row(self):
        guard = StorageGuard('/row', Mock(side_effect=RuntimeError('worker gone')), Mock(), floor=100)
        with patch('storage_guard.shutil.disk_usage', return_value=Usage(1000, 950, 50)):
            self.assertTrue(guard.check())
        self.assertEqual(guard.tripped['stop_error'], 'worker gone')

    def test_a_breach_on_a_full_row_disk_still_stops_and_reports_off_the_disk(self):
        # w1-long 9: a native save filled the row disk; the event write failed
        # (ENOSPC) and the guard died before stopping the agent.
        import contextlib, io, json
        stop = Mock()
        events = Mock()
        events.emit.side_effect = OSError(28, 'No space left on device')
        guard = StorageGuard('/row', stop, events, floor=100)
        stderr = io.StringIO()
        with patch('storage_guard.shutil.disk_usage', return_value=Usage(1000, 1000, 0)), contextlib.redirect_stderr(stderr):
            self.assertTrue(guard.check())
        stop.assert_called_once()
        self.assertTrue(guard.tripped['emit_error'].startswith('OSError'))
        self.assertEqual(json.loads(stderr.getvalue())['free_bytes'], 0)

    def test_the_watch_survives_a_failed_free_space_read(self):
        stop = Mock()
        guard = StorageGuard('/row', stop, Mock(), floor=100, interval=.01,
                             reserve_path=Path(self.enterContext(tempfile.TemporaryDirectory())) / 'reserve')
        reads = iter([OSError(5, 'Input/output error')])
        def usage(path):
            for error in reads:
                raise error
            return Usage(1000, 950, 50)
        with patch('storage_guard.shutil.disk_usage', side_effect=usage):
            guard.start()
            deadline = time.monotonic() + 5
            while guard.tripped is None and time.monotonic() < deadline:
                time.sleep(.01)
            guard.close()
        stop.assert_called_once()

    def test_the_watch_thread_trips_and_close_stops_it(self):
        stop = Mock()
        guard = StorageGuard('/row', stop, Mock(), floor=100, interval=.01,
                             reserve_path=Path(self.enterContext(tempfile.TemporaryDirectory())) / 'reserve')
        with patch('storage_guard.shutil.disk_usage', return_value=Usage(1000, 950, 50)):
            guard.start()
            deadline = time.monotonic() + 5
            while guard.tripped is None and time.monotonic() < deadline:
                time.sleep(.01)
            guard.close()
        stop.assert_called_once()
        self.assertFalse(guard._thread.is_alive())
        self.assertEqual(guard.receipt()['tripped']['free_bytes'], 50)


    def test_the_evidence_reserve_is_held_until_the_row_stops(self):
        # w1-long 9: a BranchFS save filled the row disk to 0 bytes after the floor,
        # and the manifest and the row closure could not be written (ENOSPC).
        reserve = Path(self.enterContext(tempfile.TemporaryDirectory())) / 'reserve'
        guard = StorageGuard('/row', Mock(), Mock(), floor=100, interval=60, reserve_path=reserve, reserve_bytes=1 << 20)
        guard.start()
        self.addCleanup(guard.close)
        self.assertEqual(reserve.stat().st_blocks * 512, 1 << 20)
        self.assertEqual(guard.receipt()['evidence_reserve']['allocated'], True)
        guard.release()
        guard.release()
        self.assertFalse(reserve.exists())
        self.assertEqual(guard.receipt()['evidence_reserve']['released'], True)

    def test_a_reserve_that_cannot_be_allocated_leaves_nothing_and_the_guard_runs(self):
        reserve = Path(self.enterContext(tempfile.TemporaryDirectory())) / 'reserve'
        guard = StorageGuard('/row', Mock(), Mock(), floor=100, interval=60, reserve_path=reserve, reserve_bytes=1 << 20)
        with patch('storage_guard.os.posix_fallocate', side_effect=OSError(28, 'No space left on device')):
            guard.start()
        self.addCleanup(guard.close)
        self.assertFalse(reserve.exists())
        self.assertIn('No space left', guard.receipt()['evidence_reserve']['error'])
        self.assertTrue(guard._thread.is_alive())
        guard.release()  # nothing to release


    def test_the_breach_event_is_written_by_the_real_event_log(self):
        # w1-long 9: emit raised TypeError (monotonic_ns twice) and the event was lost.
        from events import EventLog
        import json
        log = Path(self.enterContext(tempfile.TemporaryDirectory())) / 'events.jsonl'
        events = EventLog(log, {})
        guard = StorageGuard('/row', Mock(), events, floor=100)
        with patch('storage_guard.shutil.disk_usage', return_value=Usage(1000, 950, 50)):
            self.assertTrue(guard.check())
        self.assertNotIn('emit_error', guard.tripped)
        rows = [json.loads(line) for line in log.read_text().splitlines()]
        self.assertEqual([row['event'] for row in rows], ['storage-exhausted'])
        self.assertEqual((rows[0]['free_bytes'], rows[0]['tripped_monotonic_ns']),
                         (50, guard.tripped['monotonic_ns']))


class ZfsPoolGuardTests(unittest.TestCase):
    """CRAB's fixed 64 GiB pool sits inside the 256 GiB row disk: the disk can
    have room while the pool is full, which surfaced as ENOSPC tool failures
    instead of the clean storage_exhausted end every other method gets."""

    @staticmethod
    def pool(*readings):
        """A `zfs get available,used` runner answering the given readings in turn."""
        import subprocess
        values, calls = iter(readings), []
        def runner(args, **kwargs):
            calls.append((list(args), kwargs.get('timeout')))
            reading = next(values)
            if isinstance(reading, Exception):
                raise reading
            available, used = reading
            return subprocess.CompletedProcess(args, 0, 'available\t%d\nused\t%d\n' % (available, used))
        runner.calls = calls
        return runner

    def test_a_full_pool_ends_the_row_like_a_full_row_disk(self):
        stop, events = Mock(), Mock()
        runner = self.pool((60 << 30, 2 << 30), (3 << 30, 59 << 30))
        guard = StorageGuard('/row', stop, events, floor=100, zfs_pool='afsexperiment', runner=runner)
        with patch('storage_guard.shutil.disk_usage', return_value=Usage(1000, 100, 900)):  # the row disk has room
            self.assertFalse(guard.check())
            self.assertTrue(guard.check())
            self.assertTrue(guard.check())
        stop.assert_called_once()
        self.assertEqual(events.emit.call_args.args, ('storage-exhausted',))
        # The floor is the row disk's fraction (16 GiB of 256 GiB) of the pool's usable 62 GiB.
        self.assertEqual(guard.tripped['floor_bytes'], (62 << 30) // 16)
        self.assertEqual((guard.tripped['filesystem'], guard.tripped['pool'], guard.tripped['free_bytes'],
                          guard.tripped['total_bytes']), ('zfs_pool', 'afsexperiment', 3 << 30, 62 << 30))
        self.assertEqual(runner.calls[0][0], ['zfs', 'get', '-Hp', '-o', 'property,value', 'available,used', 'afsexperiment'])
        self.assertEqual(guard.receipt()['zfs_pool']['floor_bytes'], (62 << 30) // 16)

    def test_the_row_disk_floor_is_checked_first_and_a_failed_pool_reading_never_trips(self):
        import subprocess
        stop = Mock()
        runner = self.pool(subprocess.TimeoutExpired(['zfs'], 10), (60 << 30, 2 << 30))
        guard = StorageGuard('/row', stop, Mock(), floor=100, zfs_pool='afsexperiment', runner=runner)
        with patch('storage_guard.shutil.disk_usage', return_value=Usage(1000, 100, 900)):
            self.assertFalse(guard.check())
            self.assertFalse(guard.check())
        self.assertEqual(guard.zfs['read_errors'], 1)
        self.assertIn('TimeoutExpired', guard.zfs['last_error'])
        self.assertEqual(guard.zfs['floor_bytes'], (62 << 30) // 16)
        with patch('storage_guard.shutil.disk_usage', return_value=Usage(1000, 950, 50)):
            self.assertTrue(guard.check())
        self.assertEqual(guard.tripped['filesystem'], 'row_disk')
        self.assertEqual(len(runner.calls), 2)  # the row disk trip needs no pool reading
        stop.assert_called_once()

    def test_start_fixes_the_pool_floor_before_the_agent_writes_and_the_watch_trips(self):
        stop = Mock()
        runner = self.pool((60 << 30, 2 << 30), *[(1 << 30, 61 << 30)] * 50)
        guard = StorageGuard('/row', stop, Mock(), floor=100, interval=.01, zfs_pool='afsexperiment', runner=runner,
                             reserve_path=Path(self.enterContext(tempfile.TemporaryDirectory())) / 'reserve')
        with patch('storage_guard.shutil.disk_usage', return_value=Usage(1000, 100, 900)):
            guard.start()
            self.assertEqual(guard.zfs['usable_bytes'], 62 << 30)
            deadline = time.monotonic() + 5
            while guard.tripped is None and time.monotonic() < deadline:
                time.sleep(.01)
            guard.close()
        stop.assert_called_once()
        self.assertEqual(guard.receipt()['tripped']['filesystem'], 'zfs_pool')

    def test_only_a_named_plain_pool_is_watched(self):
        self.assertNotIn('zfs_pool', StorageGuard('/row', Mock(), Mock()).receipt())
        guard = StorageGuard.for_row('/mnt/experiment/w/r-0', Mock(), Mock(), zfs_pool='afsexp-0123456789ab')
        self.assertEqual(guard.zfs['pool'], 'afsexp-0123456789ab')
        self.assertIsNone(StorageGuard.for_row(tempfile.gettempdir(), Mock(), Mock(), zfs_pool='afsexperiment'))
        for invalid in ('', 'pool/dataset', 'pool@snap', '-o', 'two words'):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                StorageGuard('/row', Mock(), Mock(), zfs_pool=invalid)


if __name__ == '__main__':
    unittest.main()
