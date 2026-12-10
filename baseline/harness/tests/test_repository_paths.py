"""Regression for the RegenFS-owned experiment layout, not historical JSON."""
import copy
import importlib.util
import json
from pathlib import Path
import re
import unittest


BASELINE = Path(__file__).resolve().parents[2]
ROOT = BASELINE.parent
spec = importlib.util.spec_from_file_location("baseline_verify_sources", BASELINE / "verify-sources.py")
verify_sources = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify_sources)


class RepositoryPathTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = json.loads((BASELINE / "manifest.json").read_text())

    def test_source_checker_root_is_agentsfs_and_patch_references_resolve(self):
        self.assertEqual(verify_sources.ROOT, ROOT)
        self.assertTrue((ROOT / "README.md").is_file())
        self.assertTrue((ROOT / "DEV.md").is_file())
        self.assertEqual(verify_sources.manifest_reference_errors(self.manifest), [])
        reuse = self.manifest["implementations"][0]["candidate_reuse"]
        self.assertEqual(reuse["repository_path"], ".")

    def test_old_paperroot_patch_location_is_rejected(self):
        manifest = copy.deepcopy(self.manifest)
        manifest["projects"][0]["patches"] = [{"path": "baseline/patches/branchfs/0001-old.patch", "sha256": "0" * 64}]
        errors = verify_sources.manifest_reference_errors(manifest)
        self.assertTrue(any("outside canonical patches/baseline" in error for error in errors))

    def test_old_nested_agentsfs_reuse_location_is_rejected(self):
        manifest = copy.deepcopy(self.manifest)
        manifest["implementations"][0]["candidate_reuse"]["repository_path"] = "agentsfs"
        errors = verify_sources.manifest_reference_errors(manifest)
        self.assertTrue(any("must be '.'" in error for error in errors))

    def test_current_documentation_links_resolve_after_migration(self):
        # Retained plans and validation snapshots reference their original
        # source versions. Check the maintained entry docs, not those archives.
        owned = [BASELINE / name for name in (
            "README.md", "patch-workflow.md", "deltafs/README.md",
            "harness/README.md",
        )]
        owned += [ROOT / "docs" / name for name in ("experiment-plan.md", "README.md")]
        broken = []
        for source in owned:
            for target in re.findall(r"\[[^\]]*\]\(([^)]+)\)", source.read_text()):
                if "://" in target or target.startswith(("#", "mailto:")):
                    continue
                if not (source.parent / target.split("#")[0]).exists():
                    broken.append(f"{source.relative_to(ROOT)} -> {target}")
        self.assertEqual(broken, [])


if __name__ == "__main__":
    unittest.main()
