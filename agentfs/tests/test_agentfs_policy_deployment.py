"""Standalone deployment must retain the evidence CLI and its matching wire ABI."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]


class PolicyDeploymentTests(unittest.TestCase):
    def test_standalone_canonical_source_dispatches_evidence(self):
        # setup-environment copies only *.c and Makefile onto guest ext4.
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "agentfs-policy.c"
            binary = Path(directory) / "agentfs-policy"
            shutil.copyfile(ROOT / "agentfs/tools/agentfs-policy.c", source)
            subprocess.run(["gcc", "-Wall", "-Wextra", "-Werror", "-O2",
                            str(source), "-o", str(binary)], check=True)
            for command in ("caps", "enable", "evidence", "exceptions", "telemetry"):
                with self.subTest(command=command):
                    result = subprocess.run([str(binary), command, directory],
                                            capture_output=True, text=True)
                    # A non-overlay directory must reach CAPS and fail ENOTTY,
                    # rather than treating an evidence command as invalid syntax.
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertIn("evidence capabilities:", result.stderr)
                    self.assertNotIn("Usage:", result.stderr)


if __name__ == "__main__":
    unittest.main()
