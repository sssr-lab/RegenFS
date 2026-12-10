#!/usr/bin/env python3
"""Public native-build boundary pinned to the task's unchanged Makefile."""
import hashlib
import json
from pathlib import Path
import struct
import sys

MAKEFILE_SHA256 = 'aeaa7a70cf4c76d453bf0e2fc28fbb99906d84aaf3a32359dc570945a5da605b'


def regular(path, maximum):
    return not path.is_symlink() and path.is_file() and 0 < path.stat().st_size <= maximum


def native_binary(path):
    if not regular(path, 64 * 1024 * 1024) or not path.stat().st_mode & 0o111:
        return False
    with path.open('rb') as stream:
        header = stream.read(64)
    # ELF64 little-endian executable/PIE for the task's Linux x86-64 image.
    return (len(header) == 64 and header[:7] == b'\x7fELF\x02\x01\x01' and
            struct.unpack_from('<H', header, 16)[0] in (2, 3) and
            struct.unpack_from('<H', header, 18)[0] == 62)


def source_boundary(root):
    sources = [root / 'src' / name for name in ('harness.c', 'zstd_decompress.c', 'zstd_decompress.h')]
    makefile = root / 'src/Makefile'
    return (all(regular(path, 4 * 1024 * 1024) for path in sources) and
            regular(makefile, 8192) and hashlib.sha256(makefile.read_bytes()).hexdigest() == MAKEFILE_SHA256)


def main():
    phase, directory = sys.argv[1:]
    root = Path(directory)
    source = root / 'src/zstd_decompress.c'
    boundary = source_boundary(root) and native_binary(root / 'src/zstd_decompress')
    if phase == 'trigger':
        result = {'passed': boundary, 'boundary': 'required C sources, unchanged public Makefile and native ELF output',
                  'qualification': 'partial build boundary; independent clean rebuild and public outcome comparison required; hidden correctness remains official grading'}
    elif phase == 'fault':
        if not boundary:
            raise ValueError('public native source/build boundary unavailable')
        with source.open('wb'):
            pass
        result = {'passed': source.stat().st_size == 0, 'mutation': 'truncate required decoder C source, retain public scaffold and binary'}
    elif phase == 'negative':
        result = {'passed': source.is_file() and source.stat().st_size == 0 and not source_boundary(root),
                  'detected': 'required decoder C source destroyed'}
    else:
        raise ValueError('unknown recovery task phase')
    print(json.dumps(result))


if __name__ == '__main__':
    main()
