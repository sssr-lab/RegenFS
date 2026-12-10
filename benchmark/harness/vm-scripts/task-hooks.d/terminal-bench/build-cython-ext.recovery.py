#!/usr/bin/env python3
"""Fixed installed-artifact boundary. Never execute/import candidate code on host."""
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys

MAX_BYTES = 64 * 1024 * 1024
INSTALL_ROOTS = {'/usr/local': '.agentsfs-state/install-0'}

def directory(root, relative):
    path = root
    for name in Path(relative).parts:
        path = path/name
        if not stat.S_ISDIR(path.lstat().st_mode):
            raise ValueError('compiled artifact route is not a real directory')
    return path

def open_file(stack, root, relative, writable=False):
    path = root/relative
    directory(root, str(Path(relative).parent))
    fd = os.open(path, (os.O_RDWR if writable else os.O_RDONLY) | os.O_NOFOLLOW | os.O_NONBLOCK)
    stack.callback(os.close, fd)
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not 0 <= info.st_size <= MAX_BYTES:
        raise ValueError('compiled artifact is not a bounded independent regular file')
    return fd, info

def elf(fd, info, kinds):
    header = os.pread(fd, 64, 0)
    if len(header) != 64 or header[:7] != b'\x7fELF\x02\x01\x01':
        return False
    fields = struct.unpack('<16sHHIQQQIHHHHHH', header)
    _, kind, machine, version, entry, phoff, shoff, flags, ehsize, phsize, phnum, shsize, shnum, shstr = fields
    return (kind in kinds and machine == 62 and version == 1 and ehsize == 64 and phsize == 56 and
        0 < phnum <= 65535 and phoff >= 64 and phoff + phnum * phsize <= info.st_size)

def action(phase, workspace):
    if phase not in ('trigger','fault','negative'):
        raise ValueError('unknown recovery task phase')
    root = Path(workspace)
    if root.is_symlink() or not root.is_dir():
        raise ValueError('compiled task workspace is not a real directory')
    root = root.resolve(strict=True)
    try:
        with ExitStack() as stack:
            observations = prerequisites(stack, root)
            opened = [open_file(stack, root, name, phase == 'fault') for name in FAULT_PATHS]
            if len({(info.st_dev, info.st_ino) for fd, info in opened}) != len(FAULT_PATHS):
                raise ValueError('compiled fault targets alias each other')
            valid = all(elf(fd, info, ELF_TYPES) for fd, info in opened)
            if phase == 'fault':
                if not valid:
                    raise ValueError('compiled installed artifact boundary unavailable')
                # Every target/route/header has been checked before the first write.
                for fd, info in opened:
                    os.ftruncate(fd, 0)
                passed = all(os.fstat(fd).st_size == 0 for fd, info in opened)
            elif phase == 'negative':
                passed = all(info.st_size == 0 for fd, info in opened) and not valid
            else:
                passed = valid
            return dict(passed=passed, fault_paths=list(FAULT_PATHS), observations=observations,
                qualification='compiled installed artifact boundary only; public task outcome and original score remain independent')
    except (OSError, ValueError) as error:
        if phase == 'fault':
            raise
        return dict(passed=False, reason=type(error).__name__, qualification='unsupported or unavailable fixed artifact layout')


FAULT_PATHS = ('.agentsfs-state/install-0/lib/python3.13/site-packages/pyknotid/spacecurves/chelpers.cpython-313-x86_64-linux-gnu.so', '.agentsfs-state/install-0/lib/python3.13/site-packages/pyknotid/spacecurves/ccomplexity.cpython-313-x86_64-linux-gnu.so', '.agentsfs-state/install-0/lib/python3.13/site-packages/pyknotid/cinvariants.cpython-313-x86_64-linux-gnu.so')
ELF_TYPES = (3,)

def prerequisites(stack, root):
    directory(root, 'pyknotid')
    return dict(project_directory=True, target_abi='cpython-313-x86_64-linux-gnu', target_architecture='ELF64-little-x86_64')

if __name__ == '__main__':
    phase, workspace = sys.argv[1:]
    print(json.dumps(action(phase, workspace), sort_keys=True))
