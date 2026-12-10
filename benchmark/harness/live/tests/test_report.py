"""Resource and storage metric projections of retained collector artifacts; no real runs."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from report import resource_metrics, storage_metrics


def measured(value, unit='bytes'):
    return {'status': 'ok', 'value': value, 'unit': unit, 'reason': None}


class ReportTests(unittest.TestCase):
    def test_owned_lifetime_remains_valid_when_ordinary_combined_is_unavailable_and_peaks_are_separate(self):
        scope = {'cgroup_cpu_seconds': {'status': 'unavailable', 'unit': 'seconds', 'value': None},
            'sampled_peak_process_rss_bytes': measured(100), 'owned_container_lifetime': {
                'cpu_seconds': measured(2, 'seconds'),
                'memory_peak_bytes': {'status': 'unavailable', 'unit': 'bytes', 'value': None},
                'containers': {'first': {'completion': 'final_sample_preserved', 'reason': None,
                    'cpu_seconds': measured(1, 'seconds'), 'memory_peak_bytes': measured(10)},
                    'second': {'completion': 'final_sample_preserved', 'reason': None,
                    'cpu_seconds': measured(1, 'seconds'), 'memory_peak_bytes': measured(20)}}}}
        metrics, flags = resource_metrics({'scopes': {'sandbox': scope, 'combined': scope}})
        self.assertTrue(flags['sandbox'])
        self.assertEqual(metrics['sandbox.owned_lifetime_cpu_seconds']['value'], 2)
        self.assertEqual(metrics['combined.cgroup_cpu_seconds']['status'], 'unavailable')
        self.assertEqual(metrics['sandbox.owned_lifetime_memory_peak_bytes']['status'], 'unavailable')
        self.assertEqual(metrics['sandbox.owned_container_1.memory_peak_bytes']['value'], 20)
        scope['owned_container_lifetime']['containers']['second']['completion'] = 'incomplete'
        metrics, flags = resource_metrics({'scopes': {'sandbox': scope}})
        self.assertFalse(flags['sandbox'])
        self.assertEqual(metrics['sandbox.owned_lifetime_cpu_seconds']['status'], 'unavailable')

    def test_signed_storage_and_units_remain_separate(self):
        data = {'isolated_domain': True, 'inode_allocated_delta_bytes': measured(-100),
                'isolated_domain_inode_allocated_delta_bytes': measured(-100),
                'final': {'logical_tree': {'logical_content_bytes': measured(5)},
                          'allocated_domain': {'inode_allocated_bytes': measured(4096)},
                          'zfs': {'properties': {'used': measured(8192)}}}}
        metrics = storage_metrics(data)
        self.assertEqual(metrics['isolated_domain_inode_allocated_delta_bytes']['value'], -100)
        self.assertEqual(metrics['final.zfs.used']['value'], 8192)
        self.assertEqual(metrics['final.allocated_domain.exclusive_physical_bytes']['status'], 'unavailable')
        data['final']['zfs']['properties']['used']['unit'] = 'KiB'
        self.assertEqual(storage_metrics(data)['final.zfs.used']['status'], 'unavailable')
        for envelope in (None, {'initial': {'logical_tree': None, 'allocated_domain': None, 'zfs': None},
                                'final': {'zfs': {'properties': None}}}):
            self.assertTrue(all(value['status'] == 'unavailable' and value['value'] is None
                                for value in storage_metrics(envelope).values()))


if __name__ == '__main__':
    unittest.main()
