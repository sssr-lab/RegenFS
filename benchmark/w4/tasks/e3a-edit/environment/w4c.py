#!/usr/bin/env python3
"""W4c scale-sweep steps: deterministic data by seed, one tool call each.
Content is a pure function of (seed, name, version), so the scorer recomputes
the expected tree in memory instead of storing it.
"""
import argparse
import hashlib
import json
import math
from pathlib import Path
import random
import sys

DATA = Path('/app/data')
CHUNK = 1 << 20
TREE_FILE = 4096
PER_DIRECTORY = 1000


def chunks(seed, name, version, size):
    for index in range(math.ceil(size / CHUNK)):
        yield random.Random('%s:%s:%s:%d' % (seed, name, version, index)).randbytes(min(CHUNK, size - index * CHUNK))


def write(path, seed, name, version, size):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('wb') as output:
        for block in chunks(seed, name, version, size):
            output.write(block)


def tree_name(index):
    return 'tree/d%03d/f%06d' % (index // PER_DIRECTORY, index)


def touched(seed, files, step):
    return random.Random('%s:touch:%d' % (seed, step)).sample(range(files), max(1, files // 100))


def expected(seed, operations):
    """{relative path: (size, sha256)} after the given operations, in order."""
    versions = {}
    for operation in operations:
        if operation['op'] == 'write':
            versions['%s.bin' % operation['name']] = (operation['name'], 0, operation['bytes'])
        elif operation['op'] == 'tree':
            versions.update({tree_name(i): (tree_name(i), 0, TREE_FILE) for i in range(operation['files'])})
        else:
            versions.update({tree_name(i): (tree_name(i), operation['step'], TREE_FILE)
                             for i in touched(seed, operation['files'], operation['step'])})
    result = {}
    for path, (name, version, size) in versions.items():
        digest = hashlib.sha256()
        for block in chunks(seed, name, version, size):
            digest.update(block)
        result[path] = (size, digest.hexdigest())
    return result


def actual(root):
    result = {}
    for path in sorted(root.rglob('*')):
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            raise ValueError('unexpected entry: %s' % path)
        if path.is_file():
            result[path.relative_to(root).as_posix()] = (path.stat().st_size, hashlib.sha256(path.read_bytes()).hexdigest())
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('write', 'tree', 'touch', 'summary', 'check'))
    parser.add_argument('--seed', type=int, default=0)
    parser.add_argument('--name')
    parser.add_argument('--bytes', type=int)
    parser.add_argument('--files', type=int)
    parser.add_argument('--step', type=int)
    parser.add_argument('--expected', type=Path, help='check: JSON {seed, operations} the final tree reflects')
    args = parser.parse_args(argv)
    if args.command == 'write':
        write(DATA / ('%s.bin' % args.name), args.seed, args.name, 0, args.bytes)
    elif args.command == 'tree':
        for index in range(args.files):
            write(DATA / tree_name(index), args.seed, tree_name(index), 0, TREE_FILE)
    elif args.command == 'touch':
        for index in touched(args.seed, args.files, args.step):
            write(DATA / tree_name(index), args.seed, tree_name(index), args.step, TREE_FILE)
    elif args.command == 'summary':
        state = actual(DATA)
        print(json.dumps(dict(files=len(state), bytes=sum(size for size, _ in state.values()))))
    else:
        state = json.loads(args.expected.read_text())
        wanted, found = expected(state['seed'], state['operations']), actual(DATA)
        differences = sorted(set(wanted) ^ set(found)) + sorted(path for path in set(wanted) & set(found) if wanted[path] != found[path])
        print(json.dumps(dict(expected_files=len(wanted), actual_files=len(found), differences=differences[:20])))
        return 1 if differences else 0
    return 0


if __name__ == '__main__':
    sys.exit(main())
