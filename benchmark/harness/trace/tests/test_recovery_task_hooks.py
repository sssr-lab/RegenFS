"""Public CSV-code hook fixture, without Vim, model, or private verifier."""
import importlib.util
from pathlib import Path
import tempfile
import unittest

HOOK = Path(__file__).resolve().parents[2] / 'vm-scripts/task-hooks.d/terminal-bench/large-scale-text-editing.recovery.py'
SPEC = importlib.util.spec_from_file_location('csv_public_recovery_hook', HOOK)
hook = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(hook)


class TaskHookTests(unittest.TestCase):
    def script(self):
        return '\n'.join([f'''call setreg('{key}', "I{key}")''' for key in 'abc'] +
                         [f':%normal! @{key}' for key in 'abc'] + [':wq']) + '\n'

    def test_public_macro_structure_and_streaming_csv_comparison(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            path = root / 'apply_macros.vim'
            path.write_text(self.script())
            (root / 'input.csv').write_bytes(b'public,fixture\n' * 100000)
            (root / 'expected.csv').write_bytes((root / 'input.csv').read_bytes())
            self.assertTrue(hook.macro_structure(path))
            self.assertTrue(hook.same_public_csv(root))
            path.write_bytes(b'')
            self.assertFalse(hook.macro_structure(path))
            (root / 'input.csv').write_bytes(b'different')
            self.assertFalse(hook.same_public_csv(root))

    def test_unapproved_top_level_script_command_or_missing_macro_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'apply_macros.vim'
            for value in (self.script() + '!touch forbidden\n', self.script().replace("'c'", "'a'")):
                path.write_text(value)
                self.assertFalse(hook.macro_structure(path))


if __name__ == '__main__':
    unittest.main()
