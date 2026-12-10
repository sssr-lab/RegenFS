"""Container namespace links retain literal bytes and stay inside scratch bind."""
from pathlib import Path
import sys
import tempfile
import unittest

TRACE = Path(__file__).resolve().parents[1]
sys.path[:0]=[str(TRACE.parent),str(TRACE.parents[2]/'baseline/harness')]
from temporary_state import validate_copied_workspace_symlinks
from common import oracle, compare_oracles


class CopiedWorkspaceSymlinkTests(unittest.TestCase):
    def test_absolute_workspace_link_and_relative_chain_preserve_full_oracle(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            directory = root / '.tox/runtime/pytest-of-root/pytest-0'
            directory.mkdir(parents=True)
            (directory / 'required.txt').write_text('retained temporary data')
            current = directory.parent / 'pytest-current'
            current.symlink_to('/testbed/.tox/runtime/pytest-of-root/pytest-0')
            (root / 'alias').symlink_to('.tox/runtime/pytest-of-root/pytest-current')
            before = oracle(root)
            result = validate_copied_workspace_symlinks(root, '/testbed')
            self.assertEqual(result['symlinks_checked'], 2)
            self.assertTrue(compare_oracles(before, oracle(root))['passed'])
            self.assertEqual(str(current.readlink()), '/testbed/.tox/runtime/pytest-of-root/pytest-0')

    def test_in_scope_parent_traversal_and_dangling_link_are_safe(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'sub').mkdir()
            (root / 'sub/link').symlink_to('../not-yet-created/required')
            self.assertTrue(validate_copied_workspace_symlinks(root, '/testbed')['passed'])

    def test_absolute_outside_prefix_confusion_and_parent_escape_rejected(self):
        for target in ('/tmp/outside', '/testbed-other/required', '../outside', '/testbed/../outside'):
            with self.subTest(target=target), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                (root / 'link').symlink_to(target)
                with self.assertRaisesRegex(ValueError, 'outside|escapes'):
                    validate_copied_workspace_symlinks(root, '/testbed')

    def test_nested_directory_link_escape_is_not_hidden_by_lexical_in_scope_target(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'bridge').symlink_to('/tmp/foreign')
            (root / 'link').symlink_to('/testbed/bridge/required')
            with self.assertRaisesRegex(ValueError, 'outside'):
                validate_copied_workspace_symlinks(root, '/testbed')

    def test_cycles_and_growing_cycles_rejected(self):
        for target in ('link', 'link/more'):
            with self.subTest(target=target), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                (root / 'link').symlink_to(target)
                with self.assertRaisesRegex(ValueError, 'cycle|chain'):
                    validate_copied_workspace_symlinks(root, '/testbed')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'a').symlink_to('/testbed/b')
            (root / 'b').symlink_to('a')
            with self.assertRaisesRegex(ValueError, 'cycle'):
                validate_copied_workspace_symlinks(root, '/testbed')

    def test_valid_finite_revisit_does_not_become_false_cycle(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'directory').mkdir()
            (root / 'again').symlink_to('directory')
            (root / 'link').symlink_to('again/../again')
            self.assertTrue(validate_copied_workspace_symlinks(root, '/testbed')['passed'])


if __name__ == '__main__':
    unittest.main()
