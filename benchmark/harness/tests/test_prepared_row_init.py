"""Bounded prepared-root cleanup; no VM, disk formatting, task or model."""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

HARNESS = Path(__file__).resolve().parents[1]
ROOT = HARNESS.parents[1]
sys.path.insert(0, str(HARNESS))


class PreparedRowInitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import prepared_row_init
        cls.module = prepared_row_init
        definition = importlib.util.spec_from_file_location('prepared_disk_guard', ROOT/'debian13-qemu/eval-disk-guest.py')
        cls.disk = importlib.util.module_from_spec(definition)
        definition.loader.exec_module(cls.disk)

    def tree(self, parent):
        mount = parent/'mount'; mount.mkdir(mode=0o700)
        transport = mount/'transport'; transport.mkdir(mode=0o755)
        tasks = transport/'tasks'; tasks.mkdir(mode=0o755)
        leaf = tasks/'0'; leaf.mkdir(mode=0o700); leaf.rmdir()
        return mount, transport, tasks, [str(leaf), str(mount/'removed-metadata')]

    def test_deleted_leaves_empty_parents_then_original_consumer_guard(self):
        with tempfile.TemporaryDirectory() as temporary:
            mount, transport, tasks, roots = self.tree(Path(temporary).resolve())
            with self.assertRaises(ValueError): self.disk.empty_mountpoint(mount)
            with patch.object(self.disk, 'mounted_at', return_value=None):
                removed = self.module.prune_preparation_ancestors(roots, self.disk, mount)
                self.assertEqual(removed, [str(tasks), str(transport)])
                self.assertEqual(self.module.prune_preparation_ancestors(roots, self.disk, mount), [])
            self.disk.empty_mountpoint(mount)
            self.assertEqual(mount.stat().st_mode & 0o777, 0o700)

    def test_unsafe_or_unknown_entries_reject_before_any_cleanup(self):
        for kind in ('file', 'symlink', 'owner', 'mode', 'root-mode', 'mounted', 'live-root', 'outside'):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as temporary:
                parent = Path(temporary).resolve()
                mount, transport, tasks, roots = self.tree(parent)
                if kind == 'file': (transport/'evidence').write_text('preserve')
                elif kind == 'symlink':
                    tasks.rmdir(); (parent/'outside').mkdir(); tasks.symlink_to(parent/'outside', target_is_directory=True)
                elif kind == 'mode': tasks.chmod(0o775)
                elif kind == 'root-mode': mount.chmod(0o755)
                elif kind == 'live-root': Path(roots[0]).mkdir(mode=0o700)
                elif kind == 'outside': roots = [str(parent/'absent')]
                with contextlib.ExitStack() as stack:
                    stack.enter_context(patch.object(self.disk, 'mounted_at', side_effect=lambda path:
                        dict(target=str(tasks)) if kind == 'mounted' and str(path) == str(tasks) else None))
                    if kind == 'owner': stack.enter_context(patch.object(os, 'geteuid', return_value=os.geteuid()+1))
                    with self.assertRaises(ValueError): self.module.prune_preparation_ancestors(roots, self.disk, mount)
                self.assertTrue(tasks.exists()); self.assertTrue(transport.is_dir())
                if kind == 'file': self.assertEqual((transport/'evidence').read_text(), 'preserve')

    def test_builder_preserves_arguments_and_accepts_any_nonnegative_row(self):
        for row in (0, 1, 6, 200):
            argv = self.module.preinit_argv('/opt/source', '/opt/assets/row-bindings.json', row, '/opt/closeout.json', 'a'*64)
            self.assertEqual(argv[:4], ['python3', '-I', '-B', '-c'])
            self.assertEqual(argv[5:], ['--root', '/opt/source', '--bindings', '/opt/assets/row-bindings.json',
                '--row', str(row), '--closeout', '/opt/closeout.json', '--canonical-sha256', 'a'*64])
            compile(argv[4], '<prepared-row-init>', 'exec')
        for row in (-1, True, '0'):
            with self.subTest(row=row), self.assertRaises(ValueError):
                self.module.preinit_argv('/opt/source', '/opt/bindings', row, '/opt/closeout', 'a'*64)
        with self.assertRaises(ValueError): self.module.preinit_argv('/opt/source', '/opt/bindings', 0, '/opt/closeout', 'invalid')

    def test_frontend_rejects_changed_record_or_binding_before_import_or_cleanup(self):
        for kind in ('canonical', 'archive', 'binding'):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as temporary:
                parent = Path(temporary).resolve(); receipt = parent/'closeout.json'; binding = parent/'bindings.json'
                binding.write_text('{}')
                record = dict(archives_verified=kind != 'archive', state='prepared_roots_retired', tasks_started=0,
                    row_bindings_sha256='0'*64, removed=[])
                receipt.write_text(json.dumps(record)); receipt.chmod(0o600)
                expected = hashlib.sha256(json.dumps(record, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
                if kind == 'canonical': expected = 'f'*64
                argv = self.module.preinit_argv(str(parent), str(binding), 0, str(receipt), expected)
                original_lstat = Path.lstat
                def owned_lstat(path):
                    observed = original_lstat(path)
                    if path != receipt: return observed
                    fields = list(observed); fields[4] = 0
                    return os.stat_result(fields)
                with patch.object(sys, 'platform', 'linux'), patch.object(os, 'geteuid', return_value=0), \
                        patch.object(Path, 'lstat', owned_lstat), patch.object(sys, 'argv', ['prepared-row-init', *argv[5:], '--serial', 'afseval-0123456789ab', '--bytes', '4096']), \
                        contextlib.redirect_stdout(io.StringIO()):
                    with self.assertRaisesRegex(ValueError, {'canonical': 'canonical JSON', 'archive': 'archive/removal', 'binding': 'binding changed'}[kind]):
                        exec(compile(argv[4], '<prepared-row-init>', 'exec'), {})
                self.assertEqual(binding.read_text(), '{}')
                self.assertEqual(json.loads(receipt.read_text()), record)


if __name__ == '__main__': unittest.main()
