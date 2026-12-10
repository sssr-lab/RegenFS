"""Actual filesystem checks for original-image private grading directories."""
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import retained_grading as retained


class PrivateRootsTests(unittest.TestCase):
    def prepare(self, root, transport):
        descriptor = dict(identity=dict(transport=transport, rootfs_path=str(root)))
        def execute(descriptor, command, **kwargs):
            command = command.replace('/tests', str(root/'tests')).replace('/logs', str(root/'logs'))
            return subprocess.run(['sh', '-c', command], capture_output=True)
        # Only Docker/owner/root-transition boundaries are replaced. Both paths
        # run the production directory operation on actual temporary files.
        with patch.object(retained, 'enter_original_grading'), \
             patch.object(retained, 'validate_descriptor'), \
             patch.object(retained, 'private_exec', side_effect=execute):
            retained.prepare_private_roots(descriptor)

    def test_original_empty_log_layout_and_unrelated_agent_data_are_preserved(self):
        for transport in ('docker', 'crab'):
            with self.subTest(transport=transport), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve()
                (root/'logs/verifier').mkdir(parents=True)
                (root/'logs/agent').mkdir(mode=0o750)
                agent = root/'logs/agent/original.log'
                agent.write_bytes(b'original agent log\x00')
                agent.chmod(0o640)
                before = {p: p.lstat() for p in (root/'logs/agent', agent)}
                self.prepare(root, transport)
                for name, mode in (('tests', 0o755), ('logs', 0o755),
                                   ('logs/verifier', 0o777), ('logs/artifacts', 0o777)):
                    self.assertEqual(stat.S_IMODE((root/name).stat().st_mode), mode)
                self.assertEqual(agent.read_bytes(), b'original agent log\x00')
                for path, info in before.items():
                    after = path.lstat()
                    self.assertEqual((after.st_ino, after.st_mode, after.st_uid, after.st_gid, after.st_mtime_ns),
                                     (info.st_ino, info.st_mode, info.st_uid, info.st_gid, info.st_mtime_ns))

    def test_missing_directories_created_with_contract_modes_under_private_umask(self):
        for transport in ('docker', 'crab'):
            with self.subTest(transport=transport), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve()
                previous = os.umask(0o077)
                try:
                    self.prepare(root, transport)
                finally:
                    os.umask(previous)
                for name, mode in (('tests', 0o755), ('logs', 0o755),
                                   ('logs/verifier', 0o777), ('logs/artifacts', 0o777)):
                    self.assertEqual(stat.S_IMODE((root/name).stat().st_mode), mode)

    def test_existing_empty_scoring_directories_are_reused(self):
        for transport in ('docker', 'crab'):
            with self.subTest(transport=transport), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve()
                for name in ('tests', 'logs/verifier', 'logs/artifacts'):
                    (root/name).mkdir(parents=True)
                before = {name: (root/name).stat().st_ino for name in ('tests', 'logs/verifier', 'logs/artifacts')}
                self.prepare(root, transport)
                for name, inode in before.items():
                    self.assertEqual((root/name).stat().st_ino, inode)
                    self.assertEqual(list((root/name).iterdir()), [])

    def test_existing_private_input_or_output_rejected_without_removing_old_bytes(self):
        for transport in ('docker', 'crab'):
            for name in ('tests', 'logs/verifier', 'logs/artifacts'):
                with self.subTest(transport=transport, name=name), tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary).resolve()
                    directory = root/name
                    directory.mkdir(parents=True)
                    old = directory/'.old-reward'
                    old.write_bytes(b'never discard old result')
                    with self.assertRaises((retained.RetainedGradingUnsupported, ValueError, OSError)):
                        self.prepare(root, transport)
                    self.assertEqual(old.read_bytes(), b'never discard old result')

    def test_newline_only_old_output_name_is_not_mistaken_for_empty(self):
        for transport in ('docker', 'crab'):
            with self.subTest(transport=transport), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve()
                (root/'logs/verifier').mkdir(parents=True)
                old = root/'logs/verifier'/'\n'
                old.write_bytes(b'old reward')
                with self.assertRaises((retained.RetainedGradingUnsupported, ValueError, OSError)):
                    self.prepare(root, transport)
                self.assertEqual(old.read_bytes(), b'old reward')

    def test_symlink_and_special_directory_slots_rejected_without_touching_target(self):
        for transport in ('docker', 'crab'):
            for name in ('tests', 'logs', 'logs/verifier', 'logs/artifacts'):
                for kind in ('symlink', 'file', 'fifo'):
                    with self.subTest(transport=transport, name=name, kind=kind), tempfile.TemporaryDirectory() as temporary:
                        root = Path(temporary).resolve()
                        target = root/name
                        target.parent.mkdir(parents=True, exist_ok=True)
                        outside = root/'untouched'
                        outside.mkdir(mode=0o700)
                        marker = outside/'marker'
                        marker.write_bytes(b'outside')
                        before = outside.stat().st_mode
                        if kind == 'symlink': target.symlink_to(outside)
                        elif kind == 'file': target.write_bytes(b'not a directory')
                        else: os.mkfifo(target)
                        with self.assertRaises((retained.RetainedGradingUnsupported, ValueError, OSError)):
                            self.prepare(root, transport)
                        self.assertEqual(outside.stat().st_mode, before)
                        self.assertEqual(marker.read_bytes(), b'outside')


if __name__ == '__main__':
    unittest.main()
