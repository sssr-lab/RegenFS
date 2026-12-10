"""Checkpoint growth series and whole-disk reconciliation, with known answers."""
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest

HARNESS = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(HARNESS), str(HARNESS / 'trace')]


def allocated(roots):
    """Independent POSIX inode union of st_blocks*512."""
    seen, total = set(), 0
    for root in roots:
        for path in [root, *root.rglob('*')]:
            info = path.lstat(); key = (info.st_dev, info.st_ino)
            if key not in seen:
                seen.add(key); total += info.st_blocks * 512
    return total


class CheckpointGrowthTests(unittest.TestCase):
    """Extra retained bytes per checkpoint, reconstructed from the final retained roots."""

    def write(self, path, size):
        path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(b'x' * size); return path

    def test_layers_shared_inodes_and_native_counters_credit_the_first_checkpoint_once(self):
        from storage_metrics import checkpoint_growth, metric
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); layers = root / 'layers'
            one = self.write(layers / '1/a', 8192); self.write(layers / '2/b', 16384)
            os.link(one, layers / '2/a-hardlink')  # the same inode again: never counted twice
            current = self.write(root / 'upper/c', 4096)  # current state only: not in the series
            # DeltaFS-style lower chains: each checkpoint references all earlier layers too.
            points = [dict(checkpoint_id='g1', references=[layers / '1']),
                      dict(checkpoint_id='g2', references=[layers / '1', layers / '2'])]
            growth = checkpoint_growth([root], points, native_increments={'g2': [metric(1000)]})
            self.assertEqual(growth['status'], 'complete')
            # An independent oracle for each layer's own inodes: the directory plus its files.
            first, second = allocated([layers / '1']), allocated([layers / '2']) - one.stat().st_blocks * 512
            self.assertEqual([(row['new_bytes']['value'], row['cumulative_bytes']['value']) for row in growth['series']],
                             [(first, first), (second + 1000, first + second + 1000)])
            self.assertEqual(growth['inode_allocated_bytes']['value'], allocated([root]))
            self.assertGreater(growth['inode_allocated_bytes']['value'], first + second + current.stat().st_blocks * 512 - 1)

    def test_reference_membership_follows_path_ancestry_exclusions_and_shared_inodes(self):
        from storage_metrics import collect_tree
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / 'domain'
            x = self.write(root / 'a/x', 4096); y = self.write(root / 'a/skip/y', 4096)
            z = self.write(root / 'b/z', 8192); os.link(x, root / 'b/x-link')
            self.write(root / 'excluded/w', 4096)
            size = lambda *paths: sum(path.lstat().st_blocks * 512 for path in paths)
            tree = collect_tree([root], exclude_paths=[root / 'excluded'],
                                reference_groups={'a': [root / 'a'], 'b': [str(root / 'b')], 'y': [y]},
                                reference_excludes={'a': [root / 'a/skip'], 'y': [root / 'a']},
                                contribution_groups=('a', 'b'), include_inode_membership=False)
            groups = tree['reference_groups']
            value = lambda name, field: groups[name][field]['value']
            # An excluded subtree leaves the group; an exclusion above a reference removes it entirely.
            self.assertEqual(value('a', 'inode_allocated_bytes'), size(root / 'a', x))
            self.assertEqual(value('y', 'inode_allocated_bytes'), 0)
            # The hard link is one inode held by both contribution groups and credited once.
            self.assertEqual(value('b', 'inode_allocated_bytes'), size(root / 'b', z, x))
            self.assertEqual((value('a', 'shared_inode_bytes'), value('b', 'shared_inode_bytes')), (size(x), size(x)))
            self.assertEqual(value('b', 'newly_referenced_inode_bytes'), size(root / 'b', z))
            self.assertEqual(value('b', 'cumulative_referenced_inode_bytes'), size(root / 'a', x, root / 'b', z))
            self.assertFalse(tree['reference_subtotals_additive_safe'])
            self.assertEqual(tree['inode_allocated_bytes']['value'], size(root, root / 'a', x, root / 'a/skip', y, root / 'b', z))

    def test_contextfs_commits_share_one_read_of_each_cas_object(self):
        import struct
        from unittest import mock
        from methods import contextfs
        with tempfile.TemporaryDirectory() as temporary:
            store = Path(temporary).resolve()
            (store / 'version').write_bytes(b'contextfs-hardlink-v1\n')
            def put(identity, payload):
                self.write(store / 'objects' / identity[:2] / identity, 0).write_bytes(payload)
            def entry(name, leaf, object_id):
                return struct.pack('<H', len(name)) + name + struct.pack('<IB', 0o644, 0) + bytes.fromhex(leaf) + struct.pack('<Q', object_id)
            for leaf, data in (('1' * 64, b'one'), ('2' * 64, b'two')):
                put(leaf, b'blob' + struct.pack('<Q', len(data)) + data)
            put('a' * 64, b'hlnk' + struct.pack('<I', 1) + entry(b'a', '1' * 64, 2))
            put('b' * 64, b'hlnk' + struct.pack('<I', 2) + entry(b'a', '1' * 64, 2) + entry(b'b', '2' * 64, 3))
            for commit, tree in (('c' * 64, 'a' * 64), ('d' * 64, 'b' * 64)):
                put(commit, b'commit' + bytes.fromhex(tree) + struct.pack('<I', 0) + struct.pack('<QQH', 7, 123, 1) + b'x' + struct.pack('<I', 1))
            fresh = [contextfs.checkpoint_references(store, commit) for commit in ('c' * 64, 'd' * 64)]
            cache = {}
            with mock.patch.object(contextfs.os, 'open', wraps=os.open) as opened:
                shared = [contextfs.checkpoint_references(store, commit, cache=cache) for commit in ('c' * 64, 'd' * 64)]
            self.assertEqual(shared, fresh)
            self.assertEqual([row['status'] for row in shared], ['observed', 'observed'])
            self.assertEqual(len(shared[1]['backing_references']), 4)
            self.assertEqual(opened.call_count, 6)  # two commits, two trees, two blobs: each object once

    def test_an_unobservable_increment_ends_the_cumulative_series(self):
        from storage_metrics import checkpoint_growth, metric
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); self.write(root / 'a/f', 4096); self.write(root / 'c/f', 4096)
            points = [dict(checkpoint_id=1, references=[root / 'a']), dict(checkpoint_id=2, references=[root / 'missing']),
                      dict(checkpoint_id=3, references=[root / 'c']), dict(checkpoint_id=4, references=[])]
            growth = checkpoint_growth([root], points, native_increments={'3': [metric(reason='ZFS down')]})
            series = growth['series']
            self.assertEqual(growth['status'], 'partial')
            self.assertIsNotNone(series[0]['cumulative_bytes']['value'])
            self.assertIn('not observed', series[1]['new_bytes']['reason'])
            self.assertEqual(series[2]['new_bytes']['reason'], 'ZFS down')
            self.assertEqual(series[3]['new_bytes']['reason'], 'no retained backing references available')
            self.assertTrue(all(row['cumulative_bytes']['value'] is None for row in series[1:]))
            self.assertEqual([row['checkpoint_id'] for row in growth['unavailable']], [2, 3, 4])

    def test_work_disk_check_reconciles_disk_output_and_domain_growth(self):
        import resource_collection
        from storage_metrics import metric
        collector = object.__new__(resource_collection.TrialResources)
        collector.storage_sampler = SimpleNamespace(native_accounting=None)
        disk = lambda used, outside, device=7: dict(device=device, used_bytes=metric(used), output_outside_domain_bytes=metric(outside))
        for growth, end, qualified in ((900 << 20, (1000 << 20) + (4 << 20), True),   # 4 MiB residual
                                       (900 << 20, 1300 << 20, False)):              # 300 MiB unseen
            collector.storage_result = dict(per_run_growth=dict(total_retained_bytes=metric(growth)))
            check = collector._work_disk_check(disk(0, 50 << 20), disk(end, 150 << 20))
            self.assertEqual((check['residual_bytes']['value'], check['qualified']), (end - (100 << 20) - growth, qualified))
        check = collector._work_disk_check(disk(0, 0), disk(1, 0, device=8))
        self.assertEqual((check['residual_bytes']['reason'], check['qualified']), ('trial output moved to another filesystem', False))

    def test_crab_reconciles_the_preallocated_pool_and_the_disk_separately(self):
        import resource_collection
        from storage_metrics import metric
        collector = object.__new__(resource_collection.TrialResources)
        collector.storage_sampler = SimpleNamespace(native_accounting={'external_groups': {}})
        side = lambda zfs, external: dict(native_domains=dict(components=dict(
            z_current=metric(zfs), z_history=metric(0), e_retained=metric(external))))
        # pilot27's CRAB row: 175 MiB of ZFS growth never reached the disk; 9282 MiB of CRIU images did.
        collector.storage_result = dict(per_run_growth=dict(total_retained_bytes=metric((175 + 9282) << 20)),
                                        initial=side(568 << 20, 2 << 20), final=side(743 << 20, 9284 << 20))
        disk = lambda used, outside, pool: dict(device=7, used_bytes=metric(used << 20), output_outside_domain_bytes=metric(outside << 20),
                                                pool_allocated_bytes=metric(pool << 20))
        for disk_end, pool_end, qualified in ((9315, 1175, True), (9315, 1600, False), (9900, 1175, False)):
            check = collector._work_disk_check(disk(0, 0, 1000), disk(disk_end, 13, pool_end))
            checks = check['native_checks']
            self.assertEqual(checks['disk']['residual_bytes']['value'], (disk_end - 13 - 9282) << 20)
            self.assertEqual(checks['pool']['residual_bytes']['value'], (pool_end - 1000 - 175) << 20)
            self.assertEqual(check['qualified'], qualified)
        # Without the pool's own allocation the ZFS part is unreconciled, never assumed.
        check = collector._work_disk_check(disk(0, 0, 1000), dict(disk(9315, 13, 0), pool_allocated_bytes=metric(reason='zpool down')))
        self.assertEqual((check['native_checks']['pool']['residual_bytes']['reason'], check['qualified']), ('zpool down', False))

    def test_long_reference_lists_persist_as_count_and_digest(self):
        import hashlib
        from storage_metrics import summarize_references
        objects = [f'/store/objects/{i:064x}' for i in range(300)]
        point = dict(checkpoint_id=7, backing_references=objects, purpose_references={'blobs': objects[:10], 'trees': objects})
        record = summarize_references(point)
        digest = hashlib.sha256('\n'.join(objects).encode()).hexdigest()
        self.assertEqual({key: record['backing_references'][key] for key in ('count', 'sha256')}, dict(count=300, sha256=digest))
        self.assertEqual(record['purpose_references']['blobs'], objects[:10])
        self.assertEqual(record['purpose_references']['trees']['count'], 300)
        self.assertEqual(point['backing_references'], objects)  # the growth input is not changed
        self.assertEqual(summarize_references(dict(checkpoint_id=1, backing_references=[Path('/layers/1')]))['backing_references'],
                         ['/layers/1'])


if __name__ == "__main__":
    unittest.main()
