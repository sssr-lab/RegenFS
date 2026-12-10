#!/usr/bin/env python3
"""E3A final-state check: the workspace after its scripted operations and restores.

Usage: check.py EXPECTED.json ROOT. Exit 0 when every listed expectation holds.
"""
import hashlib
import json
import os
from pathlib import Path
import sys


def differences(expected, root):
    found = []
    for name, want in expected.get('files', {}).items():
        path = root / name
        if path.is_symlink() or not path.is_file():
            found.append(name + ': not a regular file')
        elif hashlib.sha256(path.read_bytes()).hexdigest() != want['sha256']:
            found.append(name + ': content differs')
        elif 'mode' in want and path.stat().st_mode & 0o7777 != want['mode']:
            found.append(name + ': mode %o' % (path.stat().st_mode & 0o7777))
    for name, target in expected.get('symlinks', {}).items():
        path = root / name
        if not path.is_symlink() or os.readlink(path) != target:
            found.append(name + ': not a symlink to ' + target)
    for name in expected.get('present', []):
        if not (root / name).exists():
            found.append(name + ': absent')
    for name in expected.get('absent', []):
        if (root / name).exists() or (root / name).is_symlink():
            found.append(name + ': present')
    for group in expected.get('hardlinks', []):
        if len({(root / name).stat().st_ino for name in group if (root / name).exists()}) != 1:
            found.append(' '.join(group) + ': not one hardlinked file')
    return found


def main(argv):
    found = differences(json.loads(Path(argv[1]).read_text()), Path(argv[2]))
    print(json.dumps(dict(differences=found)))
    return 1 if found else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
