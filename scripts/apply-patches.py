#!/usr/bin/env python3
"""Apply the repository patch stack once, preserving local implementation history."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    from patch_series import COMMITTER, replay_tree, series_paths
finally:
    sys.path.pop(0)


def git(repo, *args, input=None):
    env = dict(os.environ)
    for key in ('GIT_DIR', 'GIT_WORK_TREE', 'GIT_COMMON_DIR', 'GIT_INDEX_FILE', 'GIT_PREFIX'):
        env.pop(key, None)
    return subprocess.check_output(['git', '-C', str(repo), *args], input=input,
                                   env=env, text=True).strip()


def matching_history(repo, base, head, tree):
    """Find the canonical snapshot, permitting later local implementation work."""
    history = git(repo, 'log', '--format=%H %T', f'{base}..{head}').splitlines()
    history.append(f'{base} {git(repo, "rev-parse", base + "^{tree}")}')
    return next((line.split()[0] for line in history if line.split()[1] == tree), None)


def older_prefix(repo, base, patches):
    """Length of the series prefix whose replay is exactly HEAD's tree, if any.

    A setup replay of an earlier export (no local work on top) is extended by
    the patches added since; any other tree is local work and is refused.
    """
    tree = git(repo, 'rev-parse', 'HEAD^{tree}')
    return next((count for count in range(len(patches) - 1, 0, -1)
                 if replay_tree(repo, base, patches[:count]) == tree), None)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('repo', type=Path)
    parser.add_argument('base')
    parser.add_argument('branch', choices=['master', 'main', 'agentsfs-series'])
    parser.add_argument('patch_dirs', nargs='*', type=Path)
    parser.add_argument('--manifest', type=Path, help='ordered source-lock patches instead of directory globbing')
    parser.add_argument('--series', type=Path, help='directory containing the complete ordered series')
    parser.add_argument('--project-root', type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument('--check', action='store_true', help='validate only; do not apply patches or switch branches')
    parser.add_argument('--require-head', action='store_true', help='require exported patches to describe current HEAD')
    args = parser.parse_args()
    repo = args.repo.resolve()
    if git(repo, 'status', '--porcelain'):
        raise SystemExit(f'{repo}: source tree is dirty; commit or resolve your changes before setup')
    base = git(repo, 'rev-parse', args.base)
    head = git(repo, 'rev-parse', 'HEAD')
    if args.series:
        if args.manifest or args.patch_dirs:
            raise SystemExit('series, manifest and patch directories cannot be mixed')
        patches = series_paths(args.series)
    elif args.manifest:
        if args.patch_dirs:
            raise SystemExit('manifest and patch directories cannot be mixed')
        lock = json.loads(args.manifest.read_text())
        if lock.get('base_commit') != base:
            raise SystemExit('source manifest base differs from selected upstream pin')
        patches = []
        for row in lock['patches']:
            path = args.project_root / row['path']
            if path.is_symlink() or not path.resolve().is_relative_to(args.manifest.resolve().parent) or hashlib.sha256(path.read_bytes()).hexdigest() != row['sha256']:
                raise SystemExit('source manifest patch path/hash mismatch')
            patches.append(path.resolve())
        if len(set(patches)) != len(patches) or set(patches) != {p.resolve() for p in args.manifest.parent.glob('*.patch')}:
            raise SystemExit('source manifest must describe every patch exactly once')
    else:
        if not args.patch_dirs:
            raise SystemExit('patch directories or source manifest required')
        for directory in args.patch_dirs:
            if not directory.is_dir():
                raise SystemExit(f'Patch directory does not exist: {directory}')
        patches = [p.resolve() for directory in args.patch_dirs for p in sorted(directory.glob('*.patch'))]
    try:
        expected_tree = replay_tree(repo, base, patches)
    except ValueError as error:
        raise SystemExit(str(error)) from error
    if args.manifest and expected_tree != lock['source_tree']:
        raise SystemExit('source manifest replay tree mismatch')
    if head != base:
        git(repo, 'merge-base', '--is-ancestor', base, head)
        matched = matching_history(repo, base, head, expected_tree)
        done = None if matched is not None or args.check else older_prefix(repo, base, patches)
        if done is not None:
            if git(repo, 'branch', '--show-current') != args.branch:
                raise SystemExit(f'{repo}: put the existing patched history on its local {args.branch} branch')
            for patch in patches[done:]:
                result = subprocess.run(['git', '-C', str(repo), 'am', '--committer-date-is-author-date', str(patch)],
                                        env=dict(os.environ, **COMMITTER), capture_output=True, text=True)
                if result.returncode:
                    subprocess.run(['git', '-C', str(repo), 'am', '--abort'], capture_output=True)
                    git(repo, 'reset', '-q', '--hard', head)
                    raise SystemExit(f'{repo}: {patch.name} does not apply: {result.stderr.strip()[-500:]}')
            if git(repo, 'rev-parse', 'HEAD^{tree}') != expected_tree:
                git(repo, 'reset', '-q', '--hard', head)
                raise SystemExit(f'{repo}: extended series tree differs from its replay')
            print(f'{repo.name}: extended an earlier export by {len(patches) - done} patches')
            return
        if matched is None or (args.require_head and matched != head):
            raise SystemExit(f'{repo}: source tree does not match the replayed patch stack; '
                             'export current implementation patches or resolve the source mismatch; '
                             'refusing to reset or reapply')
        if git(repo, 'branch', '--show-current') != args.branch:
            raise SystemExit(f'{repo}: put the existing patched history on its local {args.branch} branch')
        print(f'{repo.name}: replayed patch tree matches {matched[:12]}; preserving HEAD {head[:12]}')
        return
    # At the pin a check fails until the stacks are applied; setup applies them here.
    if args.check and args.require_head and expected_tree != git(repo, 'rev-parse', 'HEAD^{tree}'):
        raise SystemExit(f'{repo}: exported patches do not describe current HEAD')
    branch = git(repo, 'branch', '--show-current')
    if branch and branch != args.branch and not (args.series and args.check):
        raise SystemExit(f'{repo}: expected local branch {args.branch}, got {branch}')
    if args.check:
        print(f'{repo.name}: patch stack replays cleanly from base {base[:12]}')
        return
    if not branch:
        refs = git(repo, 'for-each-ref', '--format=%(refname:short)', f'refs/heads/{args.branch}').splitlines()
        if refs:
            existing = git(repo, 'rev-parse', args.branch)
            upstream = git(repo, 'rev-parse', '--verify', f'origin/{args.branch}')
            if existing not in (base, upstream):
                raise SystemExit(f'{repo}: existing {args.branch} contains local history; refusing to move it')
        git(repo, 'switch', '-C', args.branch, base)
    elif branch != args.branch:
        raise SystemExit(f'{repo}: expected local branch {args.branch}, got {branch}')
    for patch in patches:
        subprocess.run(['git', '-C', str(repo), 'am', '--committer-date-is-author-date', str(patch)],
                       env=dict(os.environ, **COMMITTER), check=True)
    if git(repo, 'rev-parse', 'HEAD^{tree}') != expected_tree:
        raise SystemExit(f'{repo}: applied series tree differs from its replay')
    print(f'{repo.name}: applied {len(patches)} patches')


if __name__ == '__main__':
    main()
