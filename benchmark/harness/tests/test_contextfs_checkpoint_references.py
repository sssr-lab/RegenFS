"""Focused ContextFS CAS reader contracts for legacy, hard-link and timestamped stores."""
import struct
import sys
import tempfile
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from methods.contextfs import checkpoint_references


class ContextFSCheckpointReferencesTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.store = Path(self.temporary.name).resolve()
        self.commit = 'c' * 64
        self.root = 'a' * 64
        self.child = 'b' * 64
        self.leaf = '1' * 64
        self.parent = 'd' * 64

    def object(self, identity, payload):
        path = self.store / 'objects' / identity[:2] / identity
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)
        return str(path)

    def entry(self, name, kind=0, reference=None, object_id=2, mode=0o644,
              *, hardlinks=True):
        reference = self.leaf if reference is None else reference
        raw = (struct.pack('<H', len(name)) + name +
               struct.pack('<IB', mode, kind) + bytes.fromhex(reference))
        return raw + struct.pack('<Q', object_id) if hardlinks else raw

    def tree(self, entries, *, hardlinks=True):
        return ((b'hlnk' if hardlinks else b'tree') +
                struct.pack('<I', len(entries)) + b''.join(entries))

    def timed_entry(self, name, *, times=(1, 2, 3), **fields):
        return self.entry(name, **fields) + struct.pack('<qqq', *times)

    def timed_tree(self, entries, directory_times=(4, -5, 6)):
        return (b'tims' + struct.pack('<I', len(entries)) +
                struct.pack('<qqq', *directory_times) + b''.join(entries))

    def prepare(self, tree, *, hardlinks=True, version=None):
        (self.store / 'version').write_bytes(version or (
            b'contextfs-hardlink-v1\n' if hardlinks else b'1\n'))
        self.object(self.leaf, b'blob' + struct.pack('<Q', 5) + b'hello')
        root = self.object(self.root, tree)
        commit = self.object(self.commit, b'commit' + bytes.fromhex(self.root) +
            struct.pack('<I', 1) + bytes.fromhex(self.parent) +
            struct.pack('<QQH', 7, 123, 5) + b'label' + struct.pack('<I', 1))
        return commit, root

    def references(self):
        return checkpoint_references(self.store, self.commit)

    def test_legacy_store_preserves_references_purposes_and_parent_exclusion(self):
        tree = self.tree([
            self.entry(b'file', hardlinks=False),
            self.entry(b'inherited', reference='0' * 64, hardlinks=False),
            self.entry(b'inherited-dir', kind=1, reference='0' * 64, hardlinks=False),
        ], hardlinks=False)
        commit, root = self.prepare(tree, hardlinks=False)
        refs = self.references()
        leaf = str(self.store / 'objects' / self.leaf[:2] / self.leaf)
        self.assertEqual(refs['status'], 'observed', refs.get('reason'))
        self.assertEqual(refs['parents'], [self.parent])
        self.assertEqual(refs['backing_references'], [commit, root, leaf])
        self.assertEqual(refs['purpose_references'], {
            'native_metadata.history': [commit, root],
            'native_checkpoint_payload.filesystem': [leaf],
        })
        self.assertEqual(refs['format'],
            'pinned ContextFS store version 1; native little-endian commit/tree/blob layout')

    def test_hardlink_store_counts_shared_cas_once_without_conflating_object_ids(self):
        child = self.object(self.child, self.tree([
            self.entry(b'alias', object_id=2),
            self.entry(b'inherited', reference='0' * 64, object_id=4),
        ]))
        commit, root = self.prepare(self.tree([
            self.entry(b'alias', object_id=2),
            self.entry(b'dir', kind=1, reference=self.child, object_id=0),
            # Equal content with a different mode is a separate file object.
            self.entry(b'independent', object_id=(1 << 63) - 2, mode=0o600),
            self.entry(b'symlink', kind=2, object_id=0, mode=0o777),
            self.entry(b'whiteout', kind=3, reference='e' * 64, object_id=0),
        ]))
        refs = self.references()
        leaf = str(self.store / 'objects' / self.leaf[:2] / self.leaf)
        self.assertEqual(refs['status'], 'observed', refs.get('reason'))
        self.assertEqual(refs['parents'], [self.parent])
        self.assertCountEqual(refs['backing_references'], [commit, root, child, leaf])
        self.assertCountEqual(refs['purpose_references']['native_metadata.history'],
                              [commit, root, child])
        self.assertEqual(refs['purpose_references']['native_checkpoint_payload.filesystem'], [leaf])
        self.assertIn('contextfs-hardlink-v1', refs['format'])

    def test_empty_hardlink_tree_is_readable(self):
        commit, root = self.prepare(self.tree([]))
        refs = self.references()
        self.assertEqual(refs['status'], 'observed', refs.get('reason'))
        self.assertEqual(refs['backing_references'], [commit, root])

    def test_store_version_and_tree_tag_must_agree(self):
        for hardlinks in (False, True):
            with self.subTest(hardlinks=hardlinks):
                self.prepare(self.tree([], hardlinks=not hardlinks), hardlinks=hardlinks)
                refs = self.references()
                self.assertEqual(refs['status'], 'unavailable')
                self.assertIn('tag', refs['reason'])

    def test_unknown_or_inexact_store_version_is_unavailable(self):
        self.prepare(self.tree([]))
        for version in (b'2\n', b'contextfs-hardlink-v1',
                        b'contextfs-hardlink-v1\nextra', b'1\nextra'):
            with self.subTest(version=version):
                (self.store / 'version').write_bytes(version)
                refs = self.references()
                self.assertEqual(refs['status'], 'unavailable')
                self.assertEqual(refs['backing_references'], [])

    def test_hardlink_tree_rejects_every_truncated_entry_prefix(self):
        tree = self.tree([self.entry(b'file')])
        self.prepare(tree)
        for size in range(4, len(tree)):
            with self.subTest(size=size):
                self.object(self.root, tree[:size])
                refs = self.references()
                self.assertEqual(refs['status'], 'unavailable')
                self.assertIn('truncated', refs['reason'])

    def test_hardlink_tree_rejects_trailing_bytes(self):
        self.prepare(self.tree([self.entry(b'file')]) + b'\0')
        refs = self.references()
        self.assertEqual(refs['status'], 'unavailable')
        self.assertIn('trailing', refs['reason'])

    def test_hardlink_directory_zero_hash_is_a_required_tree_reference(self):
        self.prepare(self.tree([
            self.entry(b'dir', kind=1, reference='0' * 64, object_id=0)]))
        refs = self.references()
        self.assertEqual(refs['status'], 'unavailable')
        self.assertIn('missing', refs['reason'])

    def test_unsupported_entry_kind_is_unavailable_in_both_formats(self):
        for hardlinks in (False, True):
            with self.subTest(hardlinks=hardlinks):
                self.prepare(self.tree([self.entry(b'file', kind=4, hardlinks=hardlinks)],
                                       hardlinks=hardlinks), hardlinks=hardlinks)
                refs = self.references()
                self.assertEqual(refs['status'], 'unavailable')
                self.assertIn('kind', refs['reason'])

    def test_regular_object_ids_have_native_bounds(self):
        for object_id in (0, 1, (1 << 63) - 1, (1 << 64) - 1):
            with self.subTest(object_id=object_id):
                self.prepare(self.tree([self.entry(b'file', object_id=object_id)]))
                refs = self.references()
                self.assertEqual(refs['status'], 'unavailable')
                self.assertIn('object id', refs['reason'])

    def test_nonregular_entries_require_zero_object_id(self):
        for kind in (1, 2, 3):
            with self.subTest(kind=kind):
                self.prepare(self.tree([self.entry(b'file', kind=kind, object_id=2)]))
                refs = self.references()
                self.assertEqual(refs['status'], 'unavailable')
                self.assertIn('object id', refs['reason'])

    def test_hardlink_tree_rejects_invalid_or_unordered_names(self):
        cases = [(name,) for name in (b'', b'.', b'..', b'a/b', b'a\0b')]
        cases.extend([(b'a', b'a'), (b'b', b'a')])
        for names in cases:
            with self.subTest(names=names):
                self.prepare(self.tree([self.entry(name) for name in names]))
                refs = self.references()
                self.assertEqual(refs['status'], 'unavailable')
                self.assertIn('name', refs['reason'])

    def test_hardlink_object_id_conflicts_across_directories_are_unavailable(self):
        for reference, mode in (('2' * 64, 0o644), (self.leaf, 0o600)):
            with self.subTest(reference=reference, mode=mode):
                self.object(reference, b'blob' + struct.pack('<Q', 5) + b'hello')
                self.object(self.child, self.tree([
                    self.entry(b'alias', reference=reference, mode=mode)]))
                self.prepare(self.tree([
                    self.entry(b'alias'),
                    self.entry(b'dir', kind=1, reference=self.child, object_id=0),
                ]))
                refs = self.references()
                self.assertEqual(refs['status'], 'unavailable')
                self.assertIn('hardlink group', refs['reason'])

    def test_shared_reference_cannot_hide_a_conflicting_cas_type(self):
        self.object(self.child, self.tree([]))
        self.prepare(self.tree([
            self.entry(b'file', reference=self.child),
            self.entry(b'last-dir', kind=1, reference=self.child, object_id=0),
        ]))
        refs = self.references()
        self.assertEqual(refs['status'], 'unavailable')
        self.assertIn('type', refs['reason'])

    def test_missing_or_invalid_blob_remains_unavailable_in_both_formats(self):
        for hardlinks in (False, True):
            with self.subTest(hardlinks=hardlinks):
                self.prepare(self.tree([self.entry(b'file', hardlinks=hardlinks)],
                                       hardlinks=hardlinks), hardlinks=hardlinks)
                path = self.store / 'objects' / self.leaf[:2] / self.leaf
                path.unlink()
                self.assertEqual(self.references()['status'], 'unavailable')
                self.object(self.leaf, b'blob' + struct.pack('<Q', 6) + b'hello')
                refs = self.references()
                self.assertEqual(refs['status'], 'unavailable')
                self.assertIn('blob', refs['reason'])

    def prepare_timed(self, tree):
        return self.prepare(tree, version=b'contextfs-times-v1\n')

    def test_timestamped_store_reads_directory_and_entry_times(self):
        child = self.object(self.child, self.timed_tree([
            self.timed_entry(b'alias', object_id=2),
            self.timed_entry(b'inherited', reference='0' * 64, object_id=4, times=(0, 0, 0)),
        ], directory_times=(-1, 0, 1)))
        commit, root = self.prepare_timed(self.timed_tree([
            self.timed_entry(b'alias', object_id=2),
            self.timed_entry(b'dir', kind=1, reference=self.child, object_id=0, times=(0, 0, 0)),
            self.timed_entry(b'symlink', kind=2, object_id=0, mode=0o777, times=(-7, 8, 9)),
            self.timed_entry(b'whiteout', kind=3, reference='e' * 64, object_id=0, times=(0, 0, 0)),
        ]))
        refs = self.references()
        leaf = str(self.store / 'objects' / self.leaf[:2] / self.leaf)
        self.assertEqual(refs['status'], 'observed', refs.get('reason'))
        self.assertEqual(refs['parents'], [self.parent])
        self.assertCountEqual(refs['backing_references'], [commit, root, child, leaf])
        self.assertCountEqual(refs['purpose_references']['native_metadata.history'],
                              [commit, root, child])
        self.assertEqual(refs['purpose_references']['native_checkpoint_payload.filesystem'], [leaf])
        self.assertIn('contextfs-times-v1', refs['format'])

    def test_empty_timestamped_tree_is_readable(self):
        commit, root = self.prepare_timed(self.timed_tree([]))
        refs = self.references()
        self.assertEqual(refs['status'], 'observed', refs.get('reason'))
        self.assertEqual(refs['backing_references'], [commit, root])

    def test_timestamped_store_version_and_tree_tag_must_agree(self):
        for version, tree in ((b'contextfs-times-v1\n', self.tree([])),
                              (b'contextfs-hardlink-v1\n', self.timed_tree([])),
                              (b'contextfs-times-v1', self.timed_tree([]))):
            with self.subTest(version=version):
                self.prepare(tree, version=version)
                refs = self.references()
                self.assertEqual(refs['status'], 'unavailable')

    def test_timestamped_tree_rejects_every_truncated_prefix(self):
        tree = self.timed_tree([self.timed_entry(b'file')])
        self.prepare_timed(tree)
        for size in range(4, len(tree)):
            with self.subTest(size=size):
                self.object(self.root, tree[:size])
                refs = self.references()
                self.assertEqual(refs['status'], 'unavailable')
                self.assertIn('truncated', refs['reason'])

    def test_timestamped_tree_rejects_trailing_bytes(self):
        self.prepare_timed(self.timed_tree([self.timed_entry(b'file')]) + b'\0')
        refs = self.references()
        self.assertEqual(refs['status'], 'unavailable')
        self.assertIn('trailing', refs['reason'])

    def test_directory_and_whiteout_entries_carry_no_times(self):
        for kind, reference in ((1, self.child), (3, 'e' * 64)):
            with self.subTest(kind=kind):
                self.object(self.child, self.timed_tree([]))
                self.prepare_timed(self.timed_tree([
                    self.timed_entry(b'entry', kind=kind, reference=reference, object_id=0)]))
                refs = self.references()
                self.assertEqual(refs['status'], 'unavailable')
                self.assertIn('times', refs['reason'])

    def test_hardlink_aliases_must_share_times(self):
        self.object(self.child, self.timed_tree([self.timed_entry(b'alias', times=(1, 2, 4))]))
        self.prepare_timed(self.timed_tree([
            self.timed_entry(b'alias'),
            self.timed_entry(b'dir', kind=1, reference=self.child, object_id=0, times=(0, 0, 0)),
        ]))
        refs = self.references()
        self.assertEqual(refs['status'], 'unavailable')
        self.assertIn('hardlink group', refs['reason'])

    def test_hardlink_traversal_retains_object_count_bound(self):
        self.prepare(self.tree([self.entry(b'file')]))
        refs = checkpoint_references(self.store, self.commit, max_objects=1)
        self.assertEqual(refs['status'], 'unavailable')
        self.assertIn('bounded object count', refs['reason'])


if __name__ == '__main__':
    unittest.main()
