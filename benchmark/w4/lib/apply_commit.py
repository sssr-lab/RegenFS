#!/usr/bin/env python3
"""Apply one sealed Git diff without a repository, or qualify a full source state.

The caller supplies an exclusively owned, quiescent workspace and immutable export.
Apply checks only affected source paths; full verification is an explicit operation.
All checks and patch application are replay task work, not native checkpoint costs.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

MODES = {'100644', '100755', '120000'}
SCHEMA = 'agentsfs-commit-replay-step-v1'


def digest(data):
    return hashlib.sha256(data).hexdigest()


def safe_path(name):
    if not isinstance(name, str) or not name or '\x00' in name or '\\' in name:
        raise ValueError(f'unsafe source path: {name!r}')
    if any(p in ('', '.', '..') or p.lower() == '.git' for p in name.split('/')):
        raise ValueError(f'unsafe source path: {name!r}')
    return name


def validate_manifest(entries):
    if not isinstance(entries, dict):
        raise ValueError('source manifest must be a path map')
    for name, entry in entries.items():
        safe_path(name)
        if not isinstance(entry, dict) or entry.get('mode') not in MODES:
            raise ValueError(f'unsupported source mode: {name!r}')
        sha = entry.get('sha256', '')
        if not isinstance(sha, str) or len(sha) != 64 or any(c not in '0123456789abcdef' for c in sha):
            raise ValueError(f'invalid source digest: {name!r}')
        parts = name.split('/')
        if any('/'.join(parts[:i]) in entries for i in range(1, len(parts))):
            raise ValueError(f'source file used as an ancestor: {name!r}')


def checked_root(root):
    root = Path(os.path.abspath(root))
    for path in reversed([root, *root.parents]):
        if not stat.S_ISDIR(path.lstat().st_mode):
            raise ValueError(f'workspace ancestor is not a real directory: {path}')
    if root == Path('/'):
        raise ValueError('workspace must not be the filesystem root')
    return root


def check_parents(root, name, removed=()):
    """Never follow workspace links. A removed source leaf may become a dir."""
    current = root
    parts = name.split('/')
    for i, part in enumerate(parts[:-1], 1):
        current /= part
        try:
            mode = current.lstat().st_mode
        except FileNotFoundError:
            return
        if stat.S_ISDIR(mode):
            continue
        relative = '/'.join(parts[:i])
        if relative in removed and (stat.S_ISREG(mode) or stat.S_ISLNK(mode)):
            return
        raise ValueError(f'unsafe source ancestor: {relative}')


def entry_at(path):
    mode = path.lstat().st_mode
    if stat.S_ISLNK(mode):
        return dict(mode='120000', sha256=digest(os.fsencode(os.readlink(path))))
    if not stat.S_ISREG(mode):
        raise ValueError(f'source is not a regular file or symlink: {path}')
    sha = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            sha.update(block)
    return dict(mode='100755' if mode & stat.S_IXUSR else '100644', sha256=sha.hexdigest())


def verify_entries(root, entries, names=None):
    for name in sorted(entries if names is None else names):
        if name not in entries:
            continue
        check_parents(root, name)
        try:
            actual = entry_at(root / name)
        except FileNotFoundError:
            raise ValueError(f'expected source file missing: {name}') from None
        if actual != entries[name]:
            raise ValueError(f'source state mismatch: {name}')


def verify_absences(root, entries, names):
    """Check removed source names without traversing a replacement tracked leaf."""
    for name in sorted(names):
        parts = name.split('/')
        if any('/'.join(parts[:i]) in entries for i in range(1, len(parts))):
            continue  # the old descendant is now beneath a tracked file or link
        check_parents(root, name)
        if os.path.lexists(root / name) and not any(n.startswith(name + '/') for n in entries):
            raise ValueError(f'unexpected source path exists: {name}')


def check_additions(root, before, after, changed):
    removed = set(before) - set(after)
    for name in changed:
        if name not in after:
            continue
        check_parents(root, name, removed)
        if name in before:
            continue
        path = root / name
        # If an old source leaf is an ancestor, no tracked child can exist yet.
        if any('/'.join(name.split('/')[:i]) in removed for i in range(1, len(name.split('/')))):
            continue
        if not os.path.lexists(path):
            continue
        if path.is_symlink() or not path.is_dir():
            raise ValueError(f'new source collides with an existing output: {name}')
        # Directory -> source file is allowed only if every descendant is a
        # removed tracked file; never remove unknown or even empty output dirs.
        for parent, directories, files in os.walk(path, followlinks=False):
            for child in directories + files:
                item = Path(parent) / child
                relative = item.relative_to(root).as_posix()
                if item.is_symlink() or not item.is_dir():
                    if relative not in removed:
                        raise ValueError(f'new source collides with output: {relative}')
                elif not any(n.startswith(relative + '/') for n in removed):
                    raise ValueError(f'new source collides with output directory: {relative}')
        if not any(n.startswith(name + '/') for n in removed):
            raise ValueError(f'new source collides with output directory: {name}')


def git(root, *arguments):
    # Neither inherited Git routing nor user configuration may redirect apply.
    environment = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
    environment.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL='/dev/null',
                       GIT_CEILING_DIRECTORIES=str(root.parent))
    result = subprocess.run(['git', '--no-optional-locks', '-C', str(root),
                             '-c', 'core.filemode=true', '-c', 'core.symlinks=true',
                             *arguments], capture_output=True, env=environment)
    if result.returncode:
        raise ValueError('git %s failed: %s' % (arguments[0], result.stderr.decode(errors='replace').strip()))
    return result.stdout


def load_step(path):
    step = json.loads(Path(path).read_text())
    if step.get('schema') != SCHEMA:
        raise ValueError('unsupported replay step schema')
    validate_manifest(step['before'])
    validate_manifest(step['after'])
    return step


def apply_step(root, step_path):
    root = checked_root(root)
    step_path = Path(step_path).resolve(strict=True)
    if step_path.is_relative_to(root):
        raise ValueError('immutable replay payload must be outside the source workspace')
    step = load_step(step_path)
    patch = step_path.with_suffix('.patch')
    patch_bytes = patch.read_bytes()
    if digest(patch_bytes) != step['patch_sha256']:
        raise ValueError('replay patch digest mismatch')
    before, after = step['before'], step['after']
    changed = {n for n in before.keys() | after.keys() if before.get(n) != after.get(n)}
    records = git(root, 'apply', '--numstat', '-z', '--allow-empty', str(patch))
    patch_paths = {safe_path(os.fsdecode(r.split(b'\t', 2)[2])) for r in records.split(b'\0') if r}
    if patch_paths != changed:
        raise ValueError('patch paths do not match the source delta')
    verify_entries(root, before, changed)
    check_additions(root, before, after, changed)
    git(root, 'apply', '--check', '--binary', '--whitespace=nowarn', '--allow-empty', str(patch))
    git(root, 'apply', '--binary', '--whitespace=nowarn', '--allow-empty', str(patch))
    verify_entries(root, after, changed)
    verify_absences(root, after, changed - after.keys())
    return len(changed)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('operation', choices=('apply', 'verify'))
    parser.add_argument('--root', required=True, type=Path)
    parser.add_argument('--step', required=True, type=Path)
    parser.add_argument('--state', choices=('before', 'after'))
    args = parser.parse_args(argv)
    try:
        if args.operation == 'apply':
            if args.state:
                raise ValueError('--state belongs to full verify only')
            count = apply_step(args.root, args.step)
            print(f'applied source delta; checked {count} affected paths')
        else:
            if not args.state:
                raise ValueError('full verify requires --state before or after')
            root = checked_root(args.root)
            step = load_step(args.step)
            entries = step[args.state]
            verify_entries(root, entries)
            # These are known source absences, not a scan of generated outputs.
            verify_absences(root, entries, (step['before'].keys() | step['after'].keys()) - entries.keys())
            print(f'qualified full tracked source state: {len(entries)} paths')
    except (ValueError, OSError, KeyError, TypeError, json.JSONDecodeError) as error:
        print(f'commit replay: {error}', file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main())
