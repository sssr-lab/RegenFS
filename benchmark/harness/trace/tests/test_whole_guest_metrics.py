"""Whole-guest diagnostics counter/identity boundaries; no VM execution."""
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from resource_metrics import WholeGuestSampler, whole_guest_delta


class WholeGuestTests(unittest.TestCase):
    def files(self, root, counters, available=700, total=1000, boot=10, cpus=2, arc=None, btime=100):
        (root / 'stat').write_text('cpu ' + ' '.join(map(str, counters)) + ' 999 888\n' +
            ''.join('cpu%d 0 0 0 0 0 0 0 0\n' % cpu for cpu in range(cpus)) + 'btime %d\n' % btime)
        (root / 'sys/kernel/random').mkdir(parents=True, exist_ok=True)
        (root / 'sys/kernel/random/boot_id').write_text('boot-%d\n' % boot)
        (root / 'meminfo').write_text('MemTotal: %d kB\nMemAvailable: %d kB\n' % (total, available))
        if arc is not None:
            path = root / 'spl/kstat/zfs/arcstats'
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('13 1 0x01 87 0 1 2\nname type data\nsize 4 %d\n' % arc)

    def test_valid_cpu_delta_memory_and_optional_arc_are_independent_nonadditive(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.files(root, [10] * 8, arc=100)
            collector = WholeGuestSampler(root, 100)
            collector.sample()
            self.files(root, [20] * 8, available=500, arc=300)
            collector.sample()
            report = collector.report()
            self.assertEqual(report['cpu']['busy_seconds']['value'], .5)
            self.assertEqual(report['cpu']['steal_seconds']['value'], .1)
            self.assertEqual(report['memory']['sampled_peak_total_minus_available_bytes']['value'], 500 * 1024)
            self.assertEqual(report['zfs_arc']['sampled_peak_size_bytes']['value'], 300)
            self.assertFalse(report['host_isolation_qualified'])
            self.assertFalse(report['observer_calibration_qualified'])

    def test_counter_reset_boot_or_cpu_change_permanently_invalidates_cpu_only(self):
        for change in ('counter', 'boot', 'cpu'):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                self.files(root, [10] * 8)
                collector = WholeGuestSampler(root, 100)
                collector.sample()
                self.files(root, [1 if change == 'counter' else 20] * 8,
                           boot=11 if change == 'boot' else 10, cpus=3 if change == 'cpu' else 2)
                collector.sample()
                self.files(root, [30] * 8)
                collector.sample()
                report = collector.report()
                self.assertEqual(report['cpu']['busy_seconds']['status'], 'unavailable')
                self.assertEqual(report['memory']['mem_total_bytes']['status'], 'ok')
                self.assertEqual(report['zfs_arc']['last_size_bytes']['status'], 'unavailable')

    def test_wall_clock_step_and_iowait_decrease_keep_cpu_counters(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.files(root, [10] * 8)
            collector = WholeGuestSampler(root, 100)
            collector.sample()
            self.files(root, [20, 20, 20, 20, 5, 20, 20, 20], btime=101)
            collector.sample()
            report = collector.report()
            self.assertEqual(report['cpu']['busy_seconds']['value'], .5)
            self.assertEqual(report['cpu']['iowait_seconds']['reason'], 'guest_counter_decreased')

    def test_window_delta_and_peak_only_when_it_rises_inside_the_window(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.files(root, [10] * 8, available=700)
            collector = WholeGuestSampler(root, 100)
            collector.sample()
            begin = collector.report()
            self.files(root, [40] * 8, available=400)
            collector.sample()
            self.files(root, [50] * 8, available=600)
            collector.sample()
            end = collector.report()
            window = whole_guest_delta(begin, end)
            self.assertEqual(window['cpu']['busy_seconds']['value'], 2.0)
            self.assertEqual(window['cpu']['iowait_seconds']['value'], .4)
            peak = window['memory']['sampled_peak_total_minus_available_bytes']
            self.assertEqual(peak['value'], 600 * 1024)
            self.files(root, [60] * 8, available=500)
            collector.sample()
            flat = whole_guest_delta(end, collector.report())
            peak = flat['memory']['sampled_peak_total_minus_available_bytes']
            self.assertEqual((peak['status'], peak['upper_bound']), ('unavailable', 600 * 1024))
            self.assertEqual(flat['cpu']['busy_seconds']['value'], .5)
            self.assertEqual(whole_guest_delta(None, end)['cpu']['busy_seconds']['status'], 'unavailable')

    def test_missing_origin_and_memory_resize_stay_unavailable(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            collector = WholeGuestSampler(root, 100)
            collector.sample()
            self.files(root, [20] * 8)
            collector.sample()
            self.assertEqual(collector.report()['cpu']['busy_seconds']['status'], 'unavailable')
            self.assertEqual(collector.report()['memory']['mem_total_bytes']['status'], 'unavailable')
            collector = WholeGuestSampler(root, 100)
            collector.sample()
            self.files(root, [30] * 8, total=2000)
            collector.sample()
            self.assertEqual(collector.report()['memory']['mem_total_bytes']['status'], 'unavailable')


if __name__ == '__main__':
    unittest.main()
