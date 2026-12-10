#!/usr/bin/env python3
"""W4s isolated scale sweeps: one tool per step, content by seed.
Each level is its own task and row: a setup tool brings the workspace to the
level's baseline and syncs it, so no writeback backlog reaches the first
measured step, then a fixed number of steps change a fixed part of it.

  size    setup-size writes target.bin (X bytes) and T - X bytes of padding in a
          fixed number of files; each step rewrites target.bin whole, or with
          overwrite only its first X bytes. The padding is in many files because
          ContextFS's cost per byte grows with the size of the file written
          (one large file costs far more per byte than the same bytes in many
          files), and the baseline is setup, not what the row measures.
  files   setup-files writes a passive tree of N files and ten active files
          outside it; each step rewrites only the active files.
  history setup-files, then each step rewrites one tree file, so the file set
          and total bytes stay the same along the history.

Content is a pure function of (seed, name, version), so the scorer recomputes
the expected tree in memory instead of storing it.
"""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import random
import sys

DATA = Path('/app/data')
CHUNK = 1 << 20
ACTIVE_FILE = 4096
PER_DIRECTORY = 1000
PAD_FILES = 64


def chunks(seed, name, version, size):
    for index in range(math.ceil(size / CHUNK)):
        yield random.Random('%s:%s:%s:%d' % (seed, name, version, index)).randbytes(min(CHUNK, size - index * CHUNK))


def write(path, seed, name, version, size):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('wb') as output:
        for block in chunks(seed, name, version, size):
            output.write(block)


def overwrite(path, seed, name, version, size):
    with path.open('r+b') as output:
        for block in chunks(seed, name, version, size):
            output.write(block)


def tree_name(index):
    return 'tree/d%03d/f%06d' % (index // PER_DIRECTORY, index)


def active_name(index):
    return 'active/a%02d' % index


def pad_files(total):
    """[(name, bytes)]: the padding split as evenly as whole bytes allow, the same names on every level."""
    share, extra = divmod(total, PAD_FILES)
    return [('pad/p%02d' % index, share + (1 if index < extra else 0)) for index in range(PAD_FILES)]


def expected(seed, operations):
    """{relative path: (size, sha256)} after the given operations, in order."""
    state = {}

    def whole(path, name, version, size):
        state[path] = dict(name=name, version=version, size=size, over=None)

    active = None
    for operation in operations:
        kind = operation['op']
        if kind == 'write':
            whole('%s.bin' % operation['name'], operation['name'], 0, operation['bytes'])
        elif kind == 'setup-size':
            whole('target.bin', 'target', 0, operation['target_bytes'])
            for name, size in pad_files(operation['total_bytes'] - operation['target_bytes']):
                whole(name, name, 0, size)
        elif kind == 'rewrite':
            whole('target.bin', 'target', operation['step'], operation['bytes'])
        elif kind == 'overwrite':
            state['target.bin']['over'] = (operation['step'], operation['bytes'])
        elif kind == 'setup-files':
            active = operation['active']
            for index in range(operation['files']):
                whole(tree_name(index), tree_name(index), 0, operation['file_bytes'])
            for index in range(active):
                whole(active_name(index), active_name(index), 0, ACTIVE_FILE)
        elif kind == 'touch-active':
            for index in range(active):
                whole(active_name(index), active_name(index), operation['step'], ACTIVE_FILE)
        elif kind == 'touch-file':
            whole(tree_name(operation['index']), tree_name(operation['index']), operation['step'], operation['file_bytes'])
        else:
            raise ValueError('unknown operation: %s' % kind)
    result = {}
    for path, value in state.items():
        digest = hashlib.sha256()
        over = chunks(seed, value['name'], value['over'][0], value['over'][1]) if value['over'] else iter(())
        for block in chunks(seed, value['name'], value['version'], value['size']):
            changed = next(over, b'')
            digest.update(changed + block[len(changed):])
        result[path] = (value['size'], digest.hexdigest())
    return result


def actual(root):
    result = {}
    for path in sorted(root.rglob('*')):
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            raise ValueError('unexpected entry: %s' % path)
        if path.is_file():
            digest = hashlib.sha256()
            with path.open('rb') as stream:
                while block := stream.read(CHUNK):
                    digest.update(block)
            result[path.relative_to(root).as_posix()] = (path.stat().st_size, digest.hexdigest())
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('write', 'setup-size', 'rewrite', 'overwrite', 'setup-files', 'touch-active',
                                            'touch-file', 'summary', 'check'))
    parser.add_argument('--seed', type=int, default=0)
    parser.add_argument('--name')
    parser.add_argument('--bytes', type=int)
    parser.add_argument('--target-bytes', type=int)
    parser.add_argument('--total-bytes', type=int)
    parser.add_argument('--files', type=int)
    parser.add_argument('--file-bytes', type=int)
    parser.add_argument('--active', type=int)
    parser.add_argument('--index', type=int)
    parser.add_argument('--step', type=int)
    parser.add_argument('--expected', type=Path, help='check: JSON {seed, operations} the final tree reflects')
    args = parser.parse_args(argv)
    if args.command == 'write':
        write(DATA / ('%s.bin' % args.name), args.seed, args.name, 0, args.bytes)
    elif args.command == 'setup-size':
        write(DATA / 'target.bin', args.seed, 'target', 0, args.target_bytes)
        for name, size in pad_files(args.total_bytes - args.target_bytes):
            write(DATA / name, args.seed, name, 0, size)
        os.sync()
    elif args.command == 'rewrite':
        write(DATA / 'target.bin', args.seed, 'target', args.step, args.bytes)
    elif args.command == 'overwrite':
        overwrite(DATA / 'target.bin', args.seed, 'target', args.step, args.bytes)
    elif args.command == 'setup-files':
        for index in range(args.files):
            write(DATA / tree_name(index), args.seed, tree_name(index), 0, args.file_bytes)
        for index in range(args.active):
            write(DATA / active_name(index), args.seed, active_name(index), 0, ACTIVE_FILE)
        os.sync()
    elif args.command == 'touch-active':
        for path in sorted((DATA / 'active').iterdir()):
            name = path.relative_to(DATA).as_posix()
            write(path, args.seed, name, args.step, ACTIVE_FILE)
    elif args.command == 'touch-file':
        write(DATA / tree_name(args.index), args.seed, tree_name(args.index), args.step, args.file_bytes)
    elif args.command == 'summary':
        # Names and sizes only: a restore's first tool, not a read of the whole tree.
        sizes = [path.stat().st_size for path in DATA.rglob('*') if path.is_file()]
        print(json.dumps(dict(files=len(sizes), bytes=sum(sizes))))
    else:
        state = json.loads(args.expected.read_text())
        wanted, found = expected(state['seed'], state['operations']), actual(DATA)
        differences = sorted(set(wanted) ^ set(found)) + sorted(path for path in set(wanted) & set(found) if wanted[path] != found[path])
        print(json.dumps(dict(expected_files=len(wanted), actual_files=len(found), differences=differences[:20])))
        return 1 if differences else 0
    return 0


if __name__ == '__main__':
    sys.exit(main())
