"""A private setup parent must create public source/build bytes in 0022 children."""
from contextlib import contextmanager
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]


def load(name):
    binding = importlib.util.spec_from_file_location('public_modes_' + name, ROOT / 'benchmark/harness' / (name + '.py'))
    module = importlib.util.module_from_spec(binding); binding.loader.exec_module(module)
    return module


@contextmanager
def private_parent():
    previous = os.umask(0o077)
    try:
        yield
    finally:
        os.umask(previous)


class PublicBuildModeTests(unittest.TestCase):
    def test_public_build_child_permissions_do_not_change_private_parent(self):
        runtime = load('runtime_setup')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            script = root / 'public_fixture.py'
            script.write_text("from pathlib import Path\np=Path('public');p.mkdir();(p/'generated.js').write_text('public')\n")
            with private_parent():
                runtime._run([sys.executable, script], root, dict(os.environ))
                (root / 'private-control.json').write_text('{}')
            self.assertEqual((root / 'public').stat().st_mode & 0o777, 0o755)
            self.assertEqual((root / 'public/generated.js').stat().st_mode & 0o777, 0o644)
            self.assertEqual((root / 'private-control.json').stat().st_mode & 0o777, 0o600)


if __name__ == '__main__':
    unittest.main()
