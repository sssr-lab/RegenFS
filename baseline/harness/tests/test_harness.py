"""Shared baseline helper tests."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
from common import oracle, compare_oracles, collect_storage


class CoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_oracle_detects_content_mode_symlink_hardlink_and_dotfiles(self):
        tree = self.root / "tree"
        tree.mkdir()
        (tree / "file").write_text("content")
        os.link(tree / "file", tree / "link")
        os.symlink("file", tree / "symbolic")
        (tree / ".dotfile").write_text("keep")
        before = oracle(tree)
        (tree / "link").unlink()
        (tree / "link").write_text("content")
        (tree / "file").chmod(0o600)
        (tree / "symbolic").unlink()
        os.symlink("link", tree / "symbolic")
        (tree / ".dotfile").write_text("changed")
        result = compare_oracles(before, oracle(tree))
        self.assertFalse(result["passed"])
        self.assertEqual(set(result["changed"]), {"file", "link", "symbolic", ".dotfile"})

    def test_virtual_namespace_exclusion_is_root_only_and_explicit(self):
        (self.root / "@virtual").mkdir()
        (self.root / "nested").mkdir()
        (self.root / "nested" / "@real").write_text("real")
        result = oracle(self.root, ("@*",))
        self.assertNotIn("@virtual", result["entries"])
        self.assertIn("nested/@real", result["entries"])

    def test_storage_counts_hardlink_once_and_never_claims_exclusive_extent(self):
        file = self.root / "file"
        file.write_bytes(b"x" * 65536)
        alone = collect_storage([file])
        os.link(file, self.root / "link")
        both = collect_storage([file, self.root / "link"])
        self.assertEqual(alone["apparent_bytes_inode_dedup"], both["apparent_bytes_inode_dedup"])
        self.assertIsNone(both["exclusive_extent_bytes"])


if __name__ == "__main__":
    unittest.main()
