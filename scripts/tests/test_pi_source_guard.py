"""Public Pi and one-way public-pin retirement are the only gitlink changes."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from pi_source_guard import (APPROVED_PI_COMMIT, RETIRED_OPENCLAW_PIN, validate_staged_pi,
                             validate_staged_gitlinks, validate_registrations)


class PiSourceGuardTests(unittest.TestCase):
    def fixture(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        (root / "configs/pi").mkdir(parents=True)
        (root / "configs/pi/runtime.lock.json").write_bytes((ROOT / "configs/pi/runtime.lock.json").read_bytes())
        (root / ".gitmodules").write_text('[submodule "pi"]\n path = pi\n url = https://github.com/earendil-works/pi.git\n')
        return root

    def test_exact_public_release_registration_passes(self):
        root = self.fixture()
        validate_staged_pi(root, {"pi": APPROVED_PI_COMMIT}, {})

    def test_private_head_modified_release_and_foreign_remote_fail(self):
        for kind in ("private-head", "tree", "patches", "remote"):
            with self.subTest(kind=kind):
                root = self.fixture()
                links = {"pi": APPROVED_PI_COMMIT}
                if kind == "private-head":
                    links["pi"] = "1" * 40
                elif kind == "remote":
                    (root / ".gitmodules").write_text('[submodule "pi"]\n path = pi\n url = https://example.invalid/pi\n')
                else:
                    path = root / "configs/pi/runtime.lock.json"
                    lock = json.loads(path.read_text())
                    lock["pi"][kind] = "1" * 40 if kind == "tree" else ["local.patch"]
                    path.write_text(json.dumps(lock))
                with self.assertRaises(ValueError):
                    validate_staged_pi(root, links, {})

    def test_removal_or_replacement_of_existing_public_pi_fails(self):
        root = self.fixture()
        for links, old in (({}, {"pi": APPROVED_PI_COMMIT}),
                           ({"pi": APPROVED_PI_COMMIT}, {"pi": "1" * 40})):
            with self.assertRaises(ValueError):
                validate_staged_pi(root, links, old)

    def test_clone_registration_cannot_redirect_fixed_baseline_source(self):
        root = self.fixture()
        modules = root / '.gitmodules'
        good = modules.read_text() + ('[submodule "baseline/contextfs"]\n path = baseline/contextfs\n'
                                     ' url = https://github.com/thustorage/ContextFS.git\n')
        modules.write_text(good)
        links = {'baseline/contextfs': '5daff08f620cfcd04384e16f5fe34829a874bba9'}
        validate_registrations(root, links)
        modules.write_text(good.replace('https://github.com/thustorage/ContextFS.git', 'https://example.invalid/fork.git'))
        with self.assertRaisesRegex(ValueError, 'baseline registration differs'):
            validate_registrations(root, links)

    def test_allowance_does_not_allow_any_baseline_gitlink_change(self):
        root = self.fixture()
        (root / "scripts").mkdir()
        (root / "scripts/pi_source_guard.py").write_bytes((ROOT / "scripts/pi_source_guard.py").read_bytes())
        def git(*args):
            return subprocess.check_output(["git", "-C", str(root), *args], text=True)
        git("init", "-q")
        git("config", "user.name", "Pi guard fixture")
        git("config", "user.email", "pi-guard@example.invalid")
        git("add", ".")
        git("commit", "-qm", "fixture")
        git("update-index", "--add", "--cacheinfo", "160000," + APPROVED_PI_COMMIT + ",pi")
        validate_staged_gitlinks(root, root)
        for name in ("branchfs", "contextfs", "crab", "deltabox"):
            with self.subTest(name=name):
                path = "baseline/" + name
                git("update-index", "--add", "--cacheinfo", "160000," + APPROVED_PI_COMMIT + "," + path)
                with self.assertRaisesRegex(ValueError, "export patches"):
                    validate_staged_gitlinks(root, root)
                git("update-index", "--force-remove", path)

    def retirement_fixture(self, old_pin=RETIRED_OPENCLAW_PIN):
        root = self.fixture()
        (root / 'scripts').mkdir()
        policy = root / 'scripts/pi-runtime-bundle.py'
        policy.write_text('SOURCE_BUNDLE_POLICY = 1\n')
        modules = root / '.gitmodules'
        public = modules.read_text()
        modules.write_text(public + '[submodule "openclaw"]\n path = openclaw\n url = https://github.com/openclaw/openclaw.git\n')
        def git(*args):
            return subprocess.check_output(['git', '-C', str(root), *args], text=True)
        git('init', '-q'); git('config', 'user.name', 'Retirement guard fixture')
        git('config', 'user.email', 'retirement-guard@example.invalid')
        git('add', '.')
        git('update-index', '--add', '--cacheinfo', '160000,' + old_pin + ',openclaw')
        git('commit', '-qm', 'old public runtime')
        git('update-index', '--force-remove', 'openclaw')
        modules.write_text(public)
        policy.write_text('SOURCE_BUNDLE_POLICY = 2\n')
        git('add', '.gitmodules', 'scripts/pi-runtime-bundle.py')
        return root, git

    def test_known_public_runtime_can_only_be_retired_into_clean_policy2(self):
        root, git = self.retirement_fixture()
        validate_staged_gitlinks(root, root)
        self.assertNotIn('openclaw', git('ls-files', '--stage'))
        for path in ('baseline/crab', 'linux-6.12', 'benchmark/frontier-swe'):
            git('update-index', '--add', '--cacheinfo', '160000,' + APPROVED_PI_COMMIT + ',' + path)
            with self.assertRaisesRegex(ValueError, 'export patches'):
                validate_staged_gitlinks(root, root)
            git('update-index', '--force-remove', path)

    def test_retirement_does_not_accept_private_old_pin_or_new_runtime_gitlink(self):
        root, _ = self.retirement_fixture('902105e5843728e93b074f47eec89b09ec60b061')
        with self.assertRaisesRegex(ValueError, 'known old public pin'):
            validate_staged_gitlinks(root, root)
        root, git = self.retirement_fixture()
        git('update-index', '--add', '--cacheinfo', '160000,' + APPROVED_PI_COMMIT + ',openclaw')
        with self.assertRaisesRegex(ValueError, 'known old public pin'):
            validate_staged_gitlinks(root, root)

    def test_retirement_rejects_old_policy_and_registration_aliases(self):
        root, _ = self.retirement_fixture()
        policy = root / 'scripts/pi-runtime-bundle.py'
        for value in ('1', '2.0', '"2"'):
            policy.write_text('SOURCE_BUNDLE_POLICY = ' + value + '\n')
            with self.assertRaisesRegex(ValueError, 'policy2'):
                validate_staged_gitlinks(root, root)
        policy.write_text('SOURCE_BUNDLE_POLICY = 2\n')
        modules = root / '.gitmodules'; public = modules.read_text()
        for registration in ('[submodule "openclaw"]\n path = elsewhere\n url = https://example.invalid/elsewhere\n',
                             '[submodule "alias"]\n path = openclaw\n url = https://example.invalid/elsewhere\n',
                             '[submodule "alias"]\n path = elsewhere\n url = https://github.com/openclaw/openclaw.git\n'):
            modules.write_text(public + registration)
            with self.assertRaisesRegex(ValueError, 'registration'):
                validate_staged_gitlinks(root, root)

    def test_unstaged_policy2_cannot_hide_a_policy1_staged_retirement(self):
        root, git = self.retirement_fixture()
        policy = root / 'scripts/pi-runtime-bundle.py'
        policy.write_text('SOURCE_BUNDLE_POLICY = 1\n')
        git('add', 'scripts/pi-runtime-bundle.py')
        policy.write_text('SOURCE_BUNDLE_POLICY = 2\n')
        with tempfile.TemporaryDirectory() as temporary:
            snapshot = Path(temporary)
            git('checkout-index', '--all', '--prefix=' + str(snapshot) + '/')
            with self.assertRaisesRegex(ValueError, 'policy2'):
                validate_staged_gitlinks(root, snapshot)


if __name__ == "__main__":
    unittest.main()
