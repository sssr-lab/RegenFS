"""Series reader and in-place application of a repair series to its baseline submodule."""
import os
from pathlib import Path
import subprocess
import tempfile

BRANCH = 'agentsfs-series'
# Setup commits carry each patch's author; the committer is always this fixed identity.
COMMITTER = dict(GIT_COMMITTER_NAME='RegenFS setup', GIT_COMMITTER_EMAIL='setup@agentsfs.invalid')


def series_paths(directory) -> list[Path]:
    """Return absolute patch paths in series order, or reject incomplete input."""
    directory = Path(directory)
    series = directory / 'series'
    if directory.is_symlink() or not directory.is_dir() or series.is_symlink() or not series.is_file():
        raise ValueError('patch directory requires a regular series file: ' + str(directory))
    names = [line.strip() for line in series.read_text().splitlines()
             if line.strip() and not line.lstrip().startswith('#')]
    if not names or len(set(names)) != len(names):
        raise ValueError('series must list each patch exactly once: ' + str(series))
    for name in names:
        path = directory / name
        if (Path(name).name != name or '\\' in name or not name.endswith('.patch') or
                path.is_symlink() or not path.is_file()):
            raise ValueError('unsafe or missing series patch: ' + name)
    if set(names) != {path.name for path in directory.glob('*.patch')}:
        raise ValueError('series must list every patch in its directory: ' + str(directory))
    return [directory.resolve() / name for name in names]


def _environment():
    return {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}


def _git(repo, *args, env=None):
    return subprocess.check_output(['git', '-C', str(repo), *args], env=env or _environment(), text=True).strip()


def replay_tree(repo, base, patches):
    """Tree of base plus patches, built in a throwaway index; HEAD, index and worktree are untouched."""
    with tempfile.TemporaryDirectory(prefix='agentsfs-patch-check-') as temporary:
        env = dict(_environment(), GIT_INDEX_FILE=str(Path(temporary) / 'index'))
        _git(repo, 'read-tree', base, env=env)
        for patch in patches:
            try:
                _git(repo, 'apply', '--cached', '--whitespace=nowarn', str(patch), env=env)
            except subprocess.CalledProcessError as exc:
                raise ValueError(f'{repo}: patch cannot be replayed: {patch}') from exc
        return _git(repo, 'write-tree', env=env)


def source_tree(repo):
    """HEAD tree of a clean checkout, or None when tracked or untracked files differ from it."""
    if _git(repo, 'status', '--porcelain', '--untracked-files=all'):
        return None
    return _git(repo, 'rev-parse', 'HEAD^{tree}')


def prepare_source(repo, base, patch_directory) -> str:
    """Make the submodule checkout equal base plus the series and return its tree.

    A checkout already at that tree is left alone. A checkout whose tree is the
    pin plus a prefix of the series (the pin itself, or an older series) gets
    the remaining patches with git am, on the local agentsfs-series branch when
    starting from the pin; a patch that does not apply aborts back to where it
    started. Any other tree holds local work that was not exported, so it is
    rejected rather than reset.
    """
    repo = Path(repo).resolve()
    patches = series_paths(patch_directory)
    tree = source_tree(repo)
    if tree is None:
        raise ValueError(f'{repo}: checkout has uncommitted or untracked files')
    base = _git(repo, 'rev-parse', '--verify', str(base) + '^{commit}')
    expected = replay_tree(repo, base, patches)
    if tree == expected:
        return tree
    done = next((count for count in range(len(patches) - 1, -1, -1)
                 if tree == replay_tree(repo, base, patches[:count])), None)
    if done is None:
        raise ValueError(f'{repo}: checkout is not the pin plus a prefix of {patch_directory}/series; '
                         f'export local commits with git format-patch, then git -C {repo} switch --detach {base}')
    env = dict(_environment(), **COMMITTER)
    start = _git(repo, 'rev-parse', 'HEAD')
    if done == 0:
        _git(repo, 'switch', '-q', '-C', BRANCH, start, env=env)
    for patch in patches[done:]:
        result = subprocess.run(['git', '-C', str(repo), 'am', '-q', '--committer-date-is-author-date', str(patch)],
                                env=env, capture_output=True, text=True)
        if result.returncode:
            subprocess.run(['git', '-C', str(repo), 'am', '--abort'], env=env, capture_output=True)
            _git(repo, 'reset', '-q', '--hard', start, env=env)
            raise ValueError(f'{repo}: {patch.name} does not apply: {result.stderr.strip()[-500:]}')
    tree = _git(repo, 'rev-parse', 'HEAD^{tree}')
    if tree != expected:
        raise ValueError(f'{repo}: applied series tree {tree} differs from its replay {expected}')
    return tree
