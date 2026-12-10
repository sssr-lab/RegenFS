"""The task-state seed is every method's initial state, not its first change.

The seed (the image's HOME, install roots and temporary layout) is unpacked
into the frozen task workspace before the method builds its base from it.
Before the runner unpacked it through the method's mount, so it was
each method's first delta and BranchFS copied it at every checkpoint (W1
lua-native-compiler: 3.15 GB seed, +3.34 GB per checkpoint, storage_exhausted).
Native behaviour is modelled here only by where writes land; actual native
qualification is separate.
"""
from contextlib import ExitStack
import io
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[3]
TRACE = ROOT / 'benchmark/harness/trace'
sys.path[:0] = [str(ROOT / 'benchmark/harness'), str(TRACE), str(TRACE / 'tests')]
from temporary_workspace import PROFILE_ID, plan_task_state, seal_task_seed, prepare_temporary_workspace
from temporary_seed_fixture import with_empty_tmp, root_tmp_ownership

SEED_BYTES = 300_000   # N: the image's HOME payload in the seed
AGENT_BYTES = 7_000    # M: what the agent writes


def sealed_seed(root, size=SEED_BYTES):
    spec = {'workdir': '/testbed', 'image_id': 'sha256:' + 'd' * 64,
            'temporary_state_profile': {'id': PROFILE_ID, 'backing_root': '.agentsfs-tmp',
                                        'base_image_id': 'sha256:' + 'a' * 64},
            'task_state_profile': dict(id='workspace-home-alias-v1', backing_root='.agentsfs-state')}
    state = plan_task_state(spec, dict(User='', Env=['HOME=/root']), 'root:x:0:0::/root:/bin/sh\n', '')
    payload = io.BytesIO()
    with tarfile.open(fileobj=payload, mode='w', format=tarfile.GNU_FORMAT) as archive:
        member = tarfile.TarInfo('root'); member.type = tarfile.DIRTYPE
        member.uid, member.gid, member.mode = os.getuid(), os.getgid(), 0o750
        archive.addfile(member)
        member = tarfile.TarInfo('root/toolchain.bin'); member.size = size
        member.uid, member.gid, member.mode = os.getuid(), os.getgid(), 0o644
        archive.addfile(member, io.BytesIO(b's' * size))
        member = tarfile.TarInfo('root/current'); member.type = tarfile.SYMTYPE; member.linkname = 'toolchain.bin'
        member.uid, member.gid = os.getuid(), os.getgid()
        archive.addfile(member)
    archives = with_empty_tmp(state, {'/root': payload.getvalue()})
    seed = root / 'task-state.tar'
    spec['task_state'] = seal_task_seed(state, archives, seed)
    return spec, seed


def files(tree):
    """Regular files under a tree: relative path -> bytes."""
    found = {}
    for directory, _, names in os.walk(tree):
        for name in names:
            path = Path(directory) / name
            if path.is_file() and not path.is_symlink():
                found[str(path.relative_to(tree))] = path.read_bytes()
    return found


def copy_tree(source, target):
    # cp -a: content, modes and ownership (root-owned roots under the fixture).
    shutil.copytree(source, target, symlinks=True)
    for directory, names, entries in os.walk(source):
        for name in ['.', *names, *entries]:
            path = Path(directory) / name
            info = path.lstat()
            os.chown(Path(target) / path.relative_to(source), info.st_uid, info.st_gid, follow_symlinks=False)


class OverlayModel:
    """RegenFS/DeltaFS-core: the task tree is lower; every change lands in upper,
    which is what a checkpoint retains."""
    def __init__(self, native):
        self.native = Path(native); self.receipt = {}; self.closed = False
        self.adapter = SimpleNamespace(effective_policy='overlay model')
        self.bridge_config = None
    def prepare(self, source):
        self.lower = self.native / 'lower'; self.workspace = self.native / 'mnt'
        copy_tree(source, self.lower); copy_tree(self.lower, self.workspace)
        return self.workspace
    def bind_mounts(self): return []
    def close(self): self.closed = True
    def retained_growth(self, checkpoints):
        # Copy-up: bytes of files that differ from lower, kept once.
        lower = files(self.lower)
        return sum(len(data) for path, data in files(self.workspace).items() if lower.get(path) != data)


class BranchModel(OverlayModel):
    """BranchFS: the task tree is the base; each checkpoint copies every change
    accumulated since the base (the known BranchFS retention)."""
    def worker_options(self): return {}
    def environment(self): return {}
    def retained_growth(self, checkpoints):
        return checkpoints * super().retained_growth(checkpoints)


class SeedBaseTests(unittest.TestCase):
    def run_preparation(self, root, system, model):
        """The real runner up to and past method preparation; the model stands in
        for the native mount. The trial stops later (no container runtime here)."""
        from audited_runner import run_trial
        from runner import Budget
        spec, seed = sealed_seed(root)
        source = root / 'source'; source.mkdir(); source.chmod(0o755)
        (source / 'task.txt').write_text('task input\n')
        document = root / 'task.md'; document.write_text('Public fixture task.\n')
        spec.update(system=system, workspace=str(source), image=spec.pop('image_id'), identity='fixture:seed-base',
            task_document=str(document), model=dict(id='fixture', fixture=True, maxTokens=16),
            max_total_output_tokens=64, recovery=dict(enabled=False), task_state_seed_archive=str(seed),
            goal_capture=dict(enabled=True, max_rounds=1, auditor=dict(max_output_tokens=16)), **(
                dict(arm='base') if system == 'agentsfs' else {}))
        environment = SimpleNamespace(assert_public=lambda value: None, redact=lambda value: value, credential_policy={})
        resources = Mock(storage_result={}, parent_receipt=None, storage_collection_attempt={})
        native = root / 'trial' / 'native'
        aliases = spec['task_state']['temporary_aliases']
        with ExitStack() as stack:
            for tree in (source, native / 'lower', native / 'mnt'):
                stack.enter_context(root_tmp_ownership(tree, aliases))
            stack.enter_context(patch('temporary_state.prepare_spec', side_effect=lambda root, spec, output: spec))
            stack.enter_context(patch('audited_runner.environment_plan', return_value=environment))
            stack.enter_context(patch('resource_collection.TrialResources', return_value=resources))
            stack.enter_context(patch('evidence.bind_sources', return_value={}))
            stack.enter_context(patch('evidence.finish_export', return_value={}))
            stack.enter_context(patch('agentsfs_setup.inspect_agentfs', return_value=dict(ready=True, tools={})))
            factory = lambda *args, **kwargs: model
            stack.enter_context(patch('agentsfs.driver.AgentSfsDriver', side_effect=factory))
            stack.enter_context(patch('methods.branchfs.BranchFS', side_effect=factory))
            result = run_trial(root, spec, dict(platform='linux-x64', artifact_id='fixture', manifest_sha256='b' * 64),
                               root / 'trial', Budget(max_attempts=1))
        return result, spec

    def test_the_seed_is_each_methods_base_and_not_its_first_change(self):
        for system, model, checkpoints in (('agentsfs', OverlayModel, 1), ('branchfs', BranchModel, 3)):
            with self.subTest(system=system), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve()
                driver = model(root / 'trial' / 'native')
                result, spec = self.run_preparation(root, system, driver)
                self.assertTrue(hasattr(driver, 'workspace'), result.get('error'))
                # Known answer: an agent write of M bytes is all the growth, not N + M.
                (driver.workspace / 'answer.txt').write_bytes(b'a' * AGENT_BYTES)
                self.assertEqual(driver.retained_growth(checkpoints), checkpoints * AGENT_BYTES)
                # The seed is in the method's base, and its own view holds it.
                self.assertEqual(len(files(driver.lower)['.agentsfs-state/home/toolchain.bin']), SEED_BYTES)
                self.assertEqual(os.readlink(driver.workspace / '.agentsfs-state/home/current'), 'toolchain.bin')
                self.assertEqual(result['temporary_workspace']['seed_placement'],
                                 'method base: frozen workspace seeded before the method mount')

    def test_seeding_never_merges_and_the_method_view_must_be_the_sealed_seed(self):
        from temporary_workspace import verify_seeded_workspace
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            spec, seed = sealed_seed(root)
            aliases = spec['task_state']['temporary_aliases']
            source = root / 'source'; source.mkdir()
            with ExitStack() as stack:
                views = {name: root / name for name in ('exact', 'missing', 'merged', 'resized', 'relinked')}
                for tree in (source, *views.values()):
                    stack.enter_context(root_tmp_ownership(tree, aliases))
                # The sealed bytes are the base: another archive with the same paths is refused.
                forged = root / 'forged.tar'
                with tarfile.open(seed) as original, tarfile.open(forged, 'w', format=tarfile.GNU_FORMAT) as copy:
                    for member in original.getmembers():
                        data = original.extractfile(member).read() if member.isfile() else None
                        if data is not None:
                            data = b'x' * len(data)
                        copy.addfile(member, io.BytesIO(data) if data is not None else None)
                other = root / 'other'; other.mkdir()
                with self.assertRaisesRegex(ValueError, 'digest'):
                    prepare_temporary_workspace(other, spec, seed_archive=forged)
                prepared = prepare_temporary_workspace(source, spec, seed_archive=seed)
                # Never merged into an existing namespace.
                with self.assertRaisesRegex(ValueError, 'already exists'):
                    prepare_temporary_workspace(source, spec, seed_archive=seed)
                for name, view in views.items():
                    copy_tree(source, view)
                os.unlink(views['missing'] / '.agentsfs-state/home/current')
                (views['merged'] / '.agentsfs-state/home/stale-cache').write_text('earlier state')
                (views['resized'] / '.agentsfs-state/home/toolchain.bin').write_bytes(b's')
                os.unlink(views['relinked'] / '.agentsfs-state/home/current')
                os.symlink('elsewhere', views['relinked'] / '.agentsfs-state/home/current')
                verified = verify_seeded_workspace(views['exact'], spec, prepared)
                self.assertEqual(verified['task_state'], prepared['task_state'])
                for name, pattern in (('missing', r"missing \['\.agentsfs-state/home/current'\]"),
                                      ('merged', r"unexpected \['\.agentsfs-state/home/stale-cache'\]"),
                                      ('resized', 'at .agentsfs-state/home/toolchain.bin'),
                                      ('relinked', 'at .agentsfs-state/home/current')):
                    with self.subTest(view=name), self.assertRaisesRegex(ValueError, pattern):
                        verify_seeded_workspace(views[name], spec, prepared)


def git(work, *arguments):
    environment = {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}
    environment.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL='/dev/null', HOME=str(Path(work).parent))
    return subprocess.run(['git', '-C', str(work), '-c', 'user.name=fixture', '-c', 'user.email=fixture@example.invalid',
                           '-c', 'core.hooksPath=/dev/null', '-c', 'init.defaultBranch=main', *arguments],
                          env=environment, capture_output=True, text=True, check=True).stdout


class GitExcludeTests(unittest.TestCase):
    """ w1-medium 36: the agent's own git stash -u took the reserved
    namespaces, stash pop failed on a file IPython had rewritten, and git stash drop
    discarded them. Listed in the task repository's local exclude file they are ignored."""

    def prepared(self, root, name='source', *, repository=True, exclude=None, info=True):
        spec, seed = sealed_seed(root)
        source = root / name; source.mkdir(); source.chmod(0o755)
        (source / 'tracked.py').write_text('print(1)\n')
        if repository:
            git(source, 'init', '-q'); git(source, 'add', 'tracked.py'); git(source, 'commit', '-qm', 'base')
            if not info:
                shutil.rmtree(source / '.git/info')
            elif exclude is not None:
                (source / '.git/info/exclude').write_text(exclude)
        with root_tmp_ownership(source, spec['task_state']['temporary_aliases']):
            prepared = prepare_temporary_workspace(source, spec, seed_archive=seed)
        (source / '.agentsfs-tmp/tmp/scratch.txt').write_text('agent scratch\n')
        return source, prepared

    def reserved(self, source):
        return files(source / '.agentsfs-state'), files(source / '.agentsfs-tmp')

    def test_the_agents_ordinary_git_never_sees_or_moves_the_reserved_namespaces(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            spec, seed = sealed_seed(root)
            source = root / 'source'; source.mkdir(); source.chmod(0o755)
            (source / 'tracked.py').write_text('print(1)\n')
            git(source, 'init', '-q'); git(source, 'add', 'tracked.py'); git(source, 'commit', '-qm', 'base')
            (source / '.git/info/exclude').write_text('# kept\n*.log')   # existing lines, no final newline
            index, tree = (source / '.git/index').read_bytes(), git(source, 'rev-parse', 'HEAD^{tree}')
            with root_tmp_ownership(source, spec['task_state']['temporary_aliases']):
                prepared = prepare_temporary_workspace(source, spec, seed_archive=seed)
            (source / '.agentsfs-tmp/tmp/scratch.txt').write_text('agent scratch\n')
            # The agent's git status no longer lists them; nothing tracked, staged or diffed changed.
            self.assertEqual(git(source, 'status', '--porcelain', '--untracked-files=all'), '')
            self.assertEqual((source / '.git/index').read_bytes(), index)
            self.assertEqual(git(source, 'rev-parse', 'HEAD^{tree}'), tree)
            self.assertEqual(git(source, 'diff', 'HEAD'), '')
            before = self.reserved(source)
            self.assertIn('.agentsfs-state/home/toolchain.bin', ['.agentsfs-state/' + key for key in before[0]])
            # The agent's own sequence on w1-medium 36, plus clean -fd and add -A.
            (source / 'tracked.py').write_text('print(2)\n'); (source / 'new.py').write_text('new\n')
            git(source, 'stash', '-u')
            self.assertFalse((source / 'new.py').exists())
            self.assertEqual(self.reserved(source), before)
            git(source, 'stash', 'pop')
            git(source, 'clean', '-fd')
            self.assertFalse((source / 'new.py').exists())
            self.assertEqual(self.reserved(source), before)
            git(source, 'add', '-A')
            self.assertEqual(git(source, 'diff', '--cached', '--name-only').split(), ['tracked.py'])
            self.assertEqual(git(source, 'status', '--porcelain', '--untracked-files=all').split(), ['M', 'tracked.py'])
            # -x and -a still reach ignored paths, as before.
            self.assertEqual(sorted(git(source, 'clean', '-ndx').splitlines()),
                             ['Would remove .agentsfs-state/', 'Would remove .agentsfs-tmp/'])
            git(source, 'stash', '-a')
            self.assertFalse((source / '.agentsfs-tmp').exists() or (source / '.agentsfs-state').exists())
            # The existing exclude lines are kept; the receipt says what was added.
            lines = (source / '.git/info/exclude').read_text().splitlines()
            self.assertEqual(lines[:2], ['# kept', '*.log'])
            self.assertEqual([line for line in lines if not line.startswith('#')], ['*.log', '/.agentsfs-tmp/', '/.agentsfs-state/'])
            self.assertEqual(prepared['git_exclude']['patterns'], ['/.agentsfs-tmp/', '/.agentsfs-state/'])
            self.assertTrue(prepared['git_exclude']['existing_lines_kept'])

    def test_a_missing_info_directory_is_created_and_patterns_are_never_repeated(self):
        from temporary_workspace import exclude_reserved_namespaces
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            source, prepared = self.prepared(root, info=False)
            self.assertTrue(prepared['git_exclude']['info_directory_created'])
            self.assertFalse(prepared['git_exclude']['existing_lines_kept'])
            self.assertEqual(stat.S_IMODE((source / '.git/info/exclude').stat().st_mode), 0o644)
            self.assertEqual(git(source, 'status', '--porcelain', '--untracked-files=all'), '')
            text = (source / '.git/info/exclude').read_text()
            again = exclude_reserved_namespaces(source, ['.agentsfs-tmp', '.agentsfs-state'])
            self.assertEqual((again['added'], (source / '.git/info/exclude').read_text()), ([], text))

    def test_a_workspace_without_its_own_git_directory_is_untouched(self):
        from temporary_workspace import exclude_reserved_namespaces
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            plain, prepared = self.prepared(root, 'plain', repository=False)
            self.assertEqual(prepared['git_exclude'], dict(status='not_a_git_work_tree', patterns=[]))
            self.assertEqual(sorted(path.name for path in plain.iterdir()), ['.agentsfs-state', '.agentsfs-tmp', 'tracked.py'])
            linked = root / 'linked'; linked.mkdir()
            (linked / '.git').write_text('gitdir: /elsewhere/.git/worktrees/linked\n')
            self.assertEqual(exclude_reserved_namespaces(linked, ['.agentsfs-tmp'])['status'], 'not_a_git_work_tree')
            self.assertEqual((linked / '.git').read_text(), 'gitdir: /elsewhere/.git/worktrees/linked\n')


if __name__ == '__main__':
    unittest.main()
