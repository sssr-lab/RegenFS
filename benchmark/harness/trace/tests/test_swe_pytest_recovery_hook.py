"""Public existing-repository recovery case; no official grader or gold patch."""
import importlib.util
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

TRACE = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(TRACE.parent))
sys.path.insert(0,str(TRACE.parents[2]/'baseline/harness'))
from common import oracle, compare_oracles
from registered_recovery import resolve

DIRECTORY = TRACE.parent / 'vm-scripts/task-hooks.d/swe-bench-verified'
HOOK = DIRECTORY / 'pytest-dev__pytest-6197.recovery.py'
SPEC = importlib.util.spec_from_file_location('public_pytest_recovery_hook', HOOK)
hook = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(hook)


class SwePytestRecoveryHookTests(unittest.TestCase):
    def fixture(self, root):
        for relative, name in hook.COLLECTORS.items():
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("raise RuntimeError('never import candidate on host')\nclass " + name + ':\n    def collect(self):\n        return []\n')
        (root / 'required-note.txt').write_text('required repository state')

    def phase(self, name, root):
        process = subprocess.run([sys.executable, str(HOOK), name, str(root)], capture_output=True, text=True, check=True)
        return json.loads(process.stdout)

    def test_existing_collection_source_parsed_without_import_and_exact_two_file_fault(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.fixture(root)
            self.assertTrue(self.phase('trigger', root)['passed'])
            before = oracle(root)
            self.assertTrue(self.phase('fault', root)['passed'])
            difference = compare_oracles(before, oracle(root))
            self.assertEqual(set(difference['changed']), set(hook.COLLECTORS))
            self.assertEqual(difference['missing'], [])
            self.assertEqual(difference['extra'], [])
            self.assertTrue(self.phase('negative', root)['passed'])
            self.assertFalse(self.phase('trigger', root)['passed'])
            self.assertEqual((root / 'required-note.txt').read_text(), 'required repository state')

    def test_missing_collector_or_syntax_error_cannot_trigger(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.fixture(root)
            path = root / 'src/_pytest/python.py'
            path.write_text('class Different:\n    def collect(self):\n        return []\n')
            self.assertFalse(hook.boundary(root))
            path.write_text('class Package:\n syntax invalid !!!!\n')
            self.assertFalse(hook.boundary(root))

    def test_maintained_registration_preserves_the_original_public_case_and_sources(self):
        case = resolve(TRACE.parents[2], dict(
            identity='swe-bench-verified:pytest-dev__pytest-6197', system='agentsfs',
            recovery=dict(enabled=True), goal_capture=dict(enabled=True, max_rounds=3)))
        self.assertEqual(case['fault_paths'], ['src/_pytest/main.py', 'src/_pytest/python.py'])
        self.assertEqual(case['approved_regenerable_paths'], [])
        self.assertEqual(case['boundary'], 'round')
        for prefix, path in (('case', DIRECTORY/'pytest-dev__pytest-6197.recovery.json'),
                             ('hook', HOOK),
                             ('validation', DIRECTORY/'pytest-dev__pytest-6197.recovery-validation.sh')):
            self.assertEqual(Path(case[prefix+'_path']), path)
            self.assertEqual(case[prefix+'_sha256'], hashlib.sha256(path.read_bytes()).hexdigest())


if __name__ == '__main__':
    unittest.main()
