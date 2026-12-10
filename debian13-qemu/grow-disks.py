#!/usr/bin/env python3
"""Internal, Linux-only offline qcow2 guards for grow-disks.sh."""
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys


def validate_target(vm_dir, path):
    vm_dir, path = Path(vm_dir).absolute(), Path(path).absolute()
    # Only a direct instance child can be an owned mutable disk. This excludes
    # base/, parent traversal, shared backing trees and symlink ancestors.
    if vm_dir.resolve() != vm_dir or path.parent != vm_dir or path.resolve() != path:
        raise ValueError(f'Disk must be a direct non-symlink instance file: {path}')
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1 or metadata.st_uid != os.getuid():
        raise ValueError(f'Disk is not an owned, unshared regular image: {path}')
    return metadata.st_dev, metadata.st_ino


def assert_idle(vm_dir, disks, proc_root=Path('/proc')):
    """A PID receipt alone cannot prove idle; inspect every live QEMU identity."""
    proc_root = Path(proc_root)
    if not proc_root.is_dir():
        raise RuntimeError('Linux /proc process visibility is required to prove idle')
    vm_dir = Path(vm_dir).resolve()
    identities = {(path.stat().st_dev, path.stat().st_ino) for path in disks}
    for entry in proc_root.iterdir():
        if not entry.name.isdecimal():
            continue
        try:
            # comm is the short executable name, without command arguments.
            # Linux truncates it to 15 bytes; qemu-system- still fits.
            comm = (entry / 'comm').read_text().strip()
        except FileNotFoundError:
            if not entry.exists():
                continue  # process exited during identification
            raise RuntimeError(f'Cannot identify process {entry.name}; idle is unproven')
        except OSError as error:
            raise RuntimeError(f'Cannot identify process {entry.name}; idle is unproven') from error
        if not comm.startswith('qemu-system-'):
            continue
        try:
            argv = (entry / 'cmdline').read_bytes().decode(errors='surrogateescape').split('\0')
            cwd = (entry / 'cwd').resolve(strict=True)
            if cwd == vm_dir or any(str(vm_dir / 'qga.sock') in arg for arg in argv):
                raise RuntimeError(f'VM process {entry.name} is still running')
            # Check foreign-instance image arguments, including relative paths.
            for arg in argv:
                for value in re.split(r'[,=]', arg):
                    candidate = Path(value)
                    if not candidate.is_absolute():
                        candidate = cwd / candidate
                    if candidate.exists() and (candidate.stat().st_dev, candidate.stat().st_ino) in identities:
                        raise RuntimeError(f'QEMU process {entry.name} references a target image')
            # A backing image may only appear as an open FD, absent from argv.
            for fd in (entry / 'fd').iterdir():
                try:
                    metadata = fd.stat()
                except FileNotFoundError:
                    continue
                if (metadata.st_dev, metadata.st_ino) in identities:
                    raise RuntimeError(f'QEMU process {entry.name} has a target image open')
        except FileNotFoundError:
            if not entry.exists():
                continue
            raise RuntimeError(f'Incomplete QEMU process visibility for {entry.name}')
        except OSError as error:
            raise RuntimeError(f'Cannot inspect QEMU process {entry.name}; idle is unproven') from error


def image_chain(path):
    result = subprocess.run(['qemu-img', 'info', '--output=json', '--backing-chain', str(path)],
                            check=True, capture_output=True, text=True)
    chain = json.loads(result.stdout)
    if not isinstance(chain, list) or not chain or any(not isinstance(item, dict) for item in chain):
        raise ValueError(f'Invalid image chain: {path}')
    return chain


def size_bytes(value):
    if not re.fullmatch(r'[0-9]+[KMGT]', value):
        raise ValueError('Expected a positive integer size with K/M/G/T binary unit')
    size = int(value[:-1]) * 1024 ** ('KMGT'.index(value[-1]) + 1)
    if not 0 < size < 2**63:
        raise ValueError('Disk size is outside the positive signed 64-bit byte range')
    return size


def local_qcow2_images(vm_dir):
    """Inspect every local regular-file header; never suppress scan/read errors.

    Directory symlinks refer to separate trees (notably the retained kernel
    build) and are outside this instance inventory. Local directories are
    always traversed. File symlinks are inspected but never resize targets.
    """
    pending = [Path(vm_dir)]
    while pending:
        directory = pending.pop()
        with os.scandir(directory) as entries:
            for entry in entries:
                metadata = entry.stat(follow_symlinks=True)
                path = Path(entry.path)
                if stat.S_ISDIR(metadata.st_mode):
                    if not entry.is_symlink():
                        pending.append(path)
                elif stat.S_ISREG(metadata.st_mode):
                    with path.open('rb') as image:
                        if image.read(4) == b'QFI\xfb':
                            yield path


def grow(vm_dir, targets):
    vm_dir = Path(vm_dir).absolute()
    identities = {path: validate_target(vm_dir, path) for path, _ in targets}
    if len(set(identities.values())) != len(targets):
        raise ValueError('System and data targets must be separate images')
    requested = {path: size_bytes(size) for path, size in targets}
    assert_idle(vm_dir, list(identities))
    # Inspect all instance qcow2 images so an unselected local overlay cannot
    # silently depend on a selected target as its base. No force-share reads.
    candidates = set(local_qcow2_images(vm_dir)) | set(identities)
    chains = {path: image_chain(path) for path in candidates}
    for path, chain in chains.items():
        for parent in chain[1:]:
            backing = Path(parent['filename'])
            if not backing.is_absolute():
                backing = path.parent / backing
            if backing.exists() and (backing.stat().st_dev, backing.stat().st_ino) in identities.values():
                raise RuntimeError(f'Target is a backing image for {path}; refusing growth')
    sizes = {}
    for path in identities:
        info = chains[path][0]
        size = info.get('virtual-size')
        if info.get('format') != 'qcow2' or type(size) is not int or size <= 0:
            raise ValueError(f'Target is not a valid qcow2 image: {path}')
        sizes[path] = size
        # No -r: consistency inspection only. Uses QEMU's ordinary locking.
        subprocess.run(['qemu-img', 'check', '-f', 'qcow2', str(path)], check=True)
    for path in identities:
        if validate_target(vm_dir, path) != identities[path]:
            raise RuntimeError(f'Target identity changed: {path}')
        assert_idle(vm_dir, list(identities))
        if requested[path] > sizes[path]:
            # QEMU obtains its exclusive image write lock, including against a
            # concurrent start after the /proc inspection. Never force sharing.
            subprocess.run(['qemu-img', 'resize', '-f', 'qcow2', str(path), str(requested[path])], check=True)
            print(f'Grew {path}: {sizes[path]} -> {requested[path]} bytes')
        else:
            print(f'Kept {path}: {sizes[path]} bytes (already at least requested size)')


def main():
    vm_dir = Path(sys.argv[1]).absolute()
    targets = []
    for name, size in zip(sys.argv[2::2], sys.argv[3::2]):
        path = Path(name)
        targets.append((path if path.is_absolute() else vm_dir / path, size))
    grow(vm_dir, targets)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as error:
        print(f'Offline disk growth refused: {error}', file=sys.stderr)
        sys.exit(1)
