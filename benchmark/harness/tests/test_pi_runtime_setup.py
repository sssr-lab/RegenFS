"""Source provenance, frozen install and fail-closed runtime preflight guards."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
binding = importlib.util.spec_from_file_location("pi_runtime_setup_tests", ROOT / "benchmark/harness/runtime_setup.py")
runtime = importlib.util.module_from_spec(binding)
binding.loader.exec_module(runtime)


class RuntimeSetupTests(unittest.TestCase):
    def test_original_graders_are_optional_and_inspection_never_prepares(self):
        self.assertEqual(runtime.inspect_original_graders(ROOT, ['terminal-bench']), {})
        self.assertEqual(runtime.prepare_original_graders(ROOT, ['nocp']), {})
        self.assertEqual(runtime.inspect_original_graders(ROOT, ['swe-marathon','frontier-swe']), {})

    def test_public_method_factory_javascript_is_bound_to_common_runtime_inputs(self):
        before = runtime._inputs(ROOT)
        method = 'benchmark/harness/agentsfs/pi-extension.ts'
        self.assertIn(method, before)
        original = runtime._sha
        with patch.object(runtime, '_sha', side_effect=lambda path: 'f' * 64 if str(path).endswith(method) else original(path)):
            after = runtime._inputs(ROOT)
        self.assertNotEqual(before[method], after[method])

    def test_offline_missing_or_corrupt_input_never_downloads(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "input"
            for contents in (None, b"corrupt"):
                if contents is not None:
                    path.write_bytes(contents)
                with patch.object(runtime, "urlopen", side_effect=AssertionError("network forbidden")):
                    with self.assertRaisesRegex(runtime.RuntimeSetupError, "offline cache"):
                        runtime._download("https://example.invalid", path, sha256="1" * 64, offline=True)

    def test_artifact_map_detects_changed_bytes_modes_and_escaping_links(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            file = root / "worker.js"
            file.write_text("good")
            before = runtime._file_map(root)
            file.write_text("changed")
            self.assertNotEqual(before, runtime._file_map(root))
            (root / "escape").symlink_to("/etc/hosts")
            with self.assertRaisesRegex(runtime.RuntimeSetupError, "escapes"):
                runtime._file_map(root)

    def test_all_four_baseline_sources_are_readonly_and_pinned(self):
        lock = runtime.load_lock(ROOT)
        def git(root, *args, **kwargs):
            if args == ("rev-parse", "--local-env-vars"):
                return ""
            if args[:2] == ("ls-files", "--stage"):
                return "\n".join("160000 " + pin["commit"] + " 0\t" + name
                                 for name, pin in {"pi": lock["pi"], **lock["baselines"]}.items())
            name = str(root.relative_to(ROOT))
            pin = lock["pi"] if name == "pi" else lock["baselines"][name]
            if args == ("rev-parse", "HEAD"):
                return pin["commit"]
            if args == ("rev-parse", "HEAD^{tree}"):
                return pin["tree"]
            return ""
        with patch.object(runtime, "_git", side_effect=git), patch.object(Path, "exists", return_value=True):
            sources = runtime.verify_sources(ROOT)
        self.assertEqual(set(sources), {"pi", *runtime.BASELINE_COMMITS})
        self.assertTrue(all(v["patches"] == [] for v in sources.values()))

    def test_setup_reuses_valid_artifact_without_install_build_or_download(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with patch.object(runtime, "inspect_runtime", return_value={"ready": True, "artifact_dir": "fixed"}), \
                 patch.object(runtime, "_toolchain", side_effect=AssertionError("install forbidden")):
                self.assertEqual(runtime.setup_runtime(root, offline=True), {"ready": True, "artifact_dir": "fixed", "reused": True})

    def test_registry_pi_or_wrong_goal_integrity_cannot_replace_source_runtime(self):
        cohort = json.loads((ROOT / "configs/pi/source-packages.lock.json").read_text())
        for kind in ("registry-pi", "goal-integrity"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                for name in ("configs/pi/runtime.lock.json", "configs/pi/source-packages.lock.json",
                             "benchmark/harness/pi/package-lock.json"):
                    target = root / name
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes((ROOT / name).read_bytes())
                path = root / "benchmark/harness/pi/package-lock.json"
                lock = json.loads(path.read_text())
                if kind == "registry-pi":
                    lock["packages"]["node_modules/@earendil-works/pi-ai"]["resolved"] = "https://registry.npmjs.org/pi-ai.tgz"
                else:
                    lock["packages"]["node_modules/pi-codex-goal"]["integrity"] = "sha512-wrong"
                path.write_text(json.dumps(lock))
                with self.assertRaises(runtime.RuntimeSetupError):
                    runtime.validate_worker_lock(root, cohort)


class SourceGitEnvironmentTests(unittest.TestCase):
    """Exercise real nested Git repositories under a commit-hook environment."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.clean_env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.git(self.root, "init", "-q")
        pins = {}
        for name in ("pi", *runtime.BASELINE_COMMITS):
            source = self.root / name
            source.mkdir(parents=True)
            self.git(source, "init", "-q")
            (source / "package-lock.json").write_text(name + "\n")
            self.git(source, "add", "package-lock.json")
            self.git(source, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                     "commit", "-qm", "source")
            pin = {"commit": self.git(source, "rev-parse", "HEAD"),
                   "tree": self.git(source, "rev-parse", "HEAD^{tree}"),
                   "patches": [], "policy": "pinned-unmodified"}
            pins[name] = pin
            self.git(self.root, "update-index", "--add", "--cacheinfo", f"160000,{pin['commit']},{name}")
        self.git(self.root, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                 "commit", "-qm", "parent")
        self.lock = {"pi": {**pins.pop("pi"),
                            "package_lock_sha256": runtime._sha(self.root / "pi/package-lock.json")},
                     "baselines": pins}
        self.alternate_index = self.root / ".git/selected-index"
        shutil.copyfile(self.root / ".git/index", self.alternate_index)
        self.hook_env = dict(self.clean_env, GIT_DIR=str(self.root / ".git"),
                             GIT_WORK_TREE=str(self.root), GIT_COMMON_DIR=str(self.root / ".git"),
                             GIT_INDEX_FILE=str(self.alternate_index),
                             GIT_OBJECT_DIRECTORY=str(self.root / ".git/objects"),
                             GIT_ALTERNATE_OBJECT_DIRECTORIES=str(self.root / ".git/objects"),
                             GIT_NAMESPACE="hook-fixture")

    def git(self, root, *args, env=None):
        return subprocess.check_output(["git", "-C", str(root), *args], text=True,
                                       env=self.clean_env if env is None else env).strip()

    def verify(self):
        with patch.dict(os.environ, self.hook_env, clear=True), \
             patch.object(runtime, "load_lock", return_value=self.lock):
            result = runtime.verify_sources(self.root)
            self.assertEqual(dict(os.environ), self.hook_env)
            return result

    def test_hook_source_checks_use_nested_repositories_and_selected_parent_index(self):
        # A bad ordinary index must not override a valid hook-selected index.
        wrong = self.git(self.root, "rev-parse", "HEAD")
        self.git(self.root, "update-index", "--cacheinfo", f"160000,{wrong},pi")
        before = self.alternate_index.read_bytes()
        self.assertEqual(set(self.verify()), {"pi", *runtime.BASELINE_COMMITS})
        self.assertEqual(self.alternate_index.read_bytes(), before)

    def test_invalid_selected_gitlink_cannot_be_hidden_by_valid_ordinary_index(self):
        wrong = self.git(self.root, "rev-parse", "HEAD")
        self.git(self.root, "update-index", "--cacheinfo", f"160000,{wrong},pi", env=self.hook_env)
        with self.assertRaisesRegex(runtime.RuntimeSetupError, "staged gitlink differs"):
            self.verify()

    def test_hook_environment_cannot_hide_dirty_nested_source(self):
        for name in ("pi", "baseline/branchfs"):
            with self.subTest(source=name):
                dirty = self.root / name / "unexpected.txt"
                dirty.write_text("untracked source change\n")
                try:
                    with self.assertRaisesRegex(runtime.RuntimeSetupError, "pinned-unmodified and clean"):
                        self.verify()
                finally:
                    dirty.unlink()


if __name__ == "__main__":
    unittest.main()

class TruthfulDownloadAgentTests(unittest.TestCase):
    def test_setup_download_sends_truthful_agent_and_keeps_exact_hash_cache_contract(self):
        import hashlib,io
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/'catalog.json';body=b'{"fixed":"catalog"}'
            def response(request,timeout):
                self.assertEqual(request.full_url,'https://pi.dev/fixed-revision')
                self.assertEqual(request.get_header('User-agent'),'agentsfs-runtime-setup')
                self.assertEqual(timeout,120)
                return io.BytesIO(body)
            with patch.object(runtime,'urlopen',side_effect=response) as network:
                runtime._download('https://pi.dev/fixed-revision',path,sha256=hashlib.sha256(body).hexdigest())
                self.assertEqual(path.read_bytes(),body)
                runtime._download('https://pi.dev/fixed-revision',path,sha256=hashlib.sha256(body).hexdigest())
                self.assertEqual(network.call_count,1)
            self.assertFalse(path.with_suffix('.json.download').exists())

    def test_agent_change_does_not_accept_wrong_bytes_or_destroy_existing_cache(self):
        import io
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/'catalog.json';path.write_bytes(b'retained original')
            with patch.object(runtime,'urlopen',return_value=io.BytesIO(b'wrong body')):
                with self.assertRaisesRegex(runtime.RuntimeSetupError,'digest mismatch'):
                    runtime._download('https://pi.dev/fixed-revision',path,sha256='1'*64)
            self.assertEqual(path.read_bytes(),b'retained original')
            self.assertFalse(path.with_suffix('.json.download').exists())
