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
    return (bool(info.st_mode & 0o111) and kind in kinds and machine == 62 and version == 1 and ehsize == 64 and phsize == 56 and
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


FAULT_PATHS = ('.agentsfs-state/install-0/bin/sqlite3',)
ELF_TYPES = (2, 3)
VENDOR_SHA256 = '7c02b6cc04dddc2f90e63d43ab8900cb694ba4665f4e4ac877ec724733125229'

def prerequisites(stack, root):
    project = directory(root, 'sqlite')
    fd, info = open_file(stack, root, 'vendor/sqlite-fossil-release.tar.gz')
    digest = hashlib.sha256()
    for offset in range(0, info.st_size, 1024*1024):
        digest.update(os.pread(fd, min(1024*1024, info.st_size-offset), offset))
    if digest.hexdigest() != VENDOR_SHA256:
        raise ValueError('original public SQLite vendor hash differs')
    notes = []
    entries = 0
    for parent, directories, files in os.walk(project, followlinks=False):
        entries += len(directories) + len(files)
        if entries > 65536:
            raise ValueError('SQLite build enumeration exceeds fixed bound')
        for name in directories:
            if (Path(parent)/name).is_symlink():
                raise ValueError('SQLite build directory link is outside supported layout')
        for name in sorted(files):
            if not name.endswith('.gcno'):
                continue
            relative = str((Path(parent)/name).relative_to(root))
            with ExitStack() as note_stack:
                note, metadata = open_file(note_stack, root, relative)
                header = os.pread(note, 12, 0)
            if (len(header) != 12 or header[:4] not in (b'oncg', b'gcno') or
                    re.fullmatch(rb'[A-Z0-9*]{4}', header[4:8]) is None or header[8:12] == b'\0'*4):
                raise ValueError('SQLite gcov notes header differs')
            notes.append(dict(path=relative, magic=header[:4].hex(), version=header[4:8].hex(), stamp=header[8:12].hex()))
            if len(notes) > 16384:
                raise ValueError('SQLite gcov note count exceeds fixed bound')
    if not notes or len({(note['magic'], note['version']) for note in notes}) != 1:
        raise ValueError('SQLite build lacks coherent gcov notes')
    return dict(vendor_sha256=VENDOR_SHA256, gcov_notes=sorted(notes, key=lambda row:row['path']))

if __name__ == '__main__':
    phase, workspace = sys.argv[1:]
    print(json.dumps(action(phase, workspace), sort_keys=True))
