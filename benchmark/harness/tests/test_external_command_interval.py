"""A native command's own process interval is timestamped apart from the
harness writing its record and timeline afterwards (DeltaFS-core's restore
time was the command plus those writes)."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'benchmark/harness'))
from methods import external_fs
from methods.deltafs_core import DeltaFSCore

COMMAND_S, WRITE_S = 0.02, 0.15


class Events:
    identity = {'runId': 'trial-owner'}

    def emit(self, *args, **kwargs):
        pass


def cli(argv, **_):
    time.sleep(COMMAND_S)
    return subprocess.CompletedProcess(argv, 0, json.dumps(dict(command=argv[4], checkpoint=argv[5], pending=None,
                                                                upper='/u', lowers=['/l'])) + '\n', '')


class CommandIntervalTests(unittest.TestCase):
    def test_restore_time_is_the_restore_process_not_the_writes_after_it(self):
        with tempfile.TemporaryDirectory() as temporary:
            driver = DeltaFSCore(ROOT, Path(temporary) / 'native', Events())
            driver.setup_receipt, driver.native_root = dict(core=__file__), Path(temporary) / 'native/native'
            slow = external_fs.atomic_json

            def slow_disk(path, value, **kwargs):
                time.sleep(WRITE_S)  # the harness's own record or timeline write
                return slow(path, value, **kwargs)
            with patch.object(external_fs.subprocess, 'run', side_effect=cli), \
                    patch.object(external_fs, 'atomic_json', side_effect=slow_disk):
                receipt = driver._restore('tool-000001')
            self.assertGreaterEqual(receipt['elapsed_ns'], COMMAND_S * 1e9)
            self.assertLess(receipt['elapsed_ns'], WRITE_S * 1e9)
            restore = next(row for row in driver.timeline if row['event'] == 'external-cli-completed' and 'restore' in row['argv'])
            self.assertEqual(receipt['elapsed_ns'], restore['exited_monotonic_ns'] - restore['started_monotonic_ns'])
            # The row's elapsed_ns keeps its meaning: the command and its record write.
            self.assertGreaterEqual(restore['elapsed_ns'], (COMMAND_S + WRITE_S) * 1e9)
            self.assertLessEqual(restore['started_monotonic_ns'], restore['exited_monotonic_ns'])
            self.assertLessEqual(restore['exited_monotonic_ns'], restore['monotonic_ns'])
            record = json.loads(Path(restore['raw']).read_text())
            self.assertEqual((record['started_monotonic_ns'], record['exited_monotonic_ns']),
                             (restore['started_monotonic_ns'], restore['exited_monotonic_ns']))


if __name__ == '__main__':
    unittest.main()
