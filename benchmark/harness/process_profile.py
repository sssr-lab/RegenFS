"""Explicit process launch profiles; never patch Node, libuv, or a baseline."""
from __future__ import annotations

import ctypes
import ctypes.util
import errno
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys

from events import atomic_json


def descriptor(name="native"):
    if name not in ("native", "linux-criu"):
        raise ValueError("unknown runtime profile: " + str(name))
    return dict(name=name, launcher_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                policy="unchanged operating-system syscall availability" if name == "native" else
                "seccomp returns ENOSYS only for io_uring_setup; no_new_privs=1; inherited by task children",
                capability_limitation=None if name == "native" else
                "io_uring creation and privilege gains through exec are unavailable to Pi and descendants")


def install_linux_criu():
    if platform.system() != "Linux":
        raise RuntimeError("linux-criu runtime profile requires Linux libseccomp; no fallback is permitted")
    if platform.machine() not in ("x86_64", "amd64"):
        raise RuntimeError("linux-criu profile currently declares only Linux x86-64 and its x86/x32 compatibility ABIs")
    library_name = ctypes.util.find_library("seccomp")
    if not library_name:
        raise RuntimeError("linux-criu runtime profile requires the original system libseccomp")
    library = ctypes.CDLL(library_name, use_errno=True)
    library.seccomp_init.argtypes = [ctypes.c_uint32]
    library.seccomp_init.restype = ctypes.c_void_p
    library.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    library.seccomp_syscall_resolve_name.restype = ctypes.c_int
    library.seccomp_rule_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint]
    library.seccomp_rule_add.restype = ctypes.c_int
    library.seccomp_load.argtypes = [ctypes.c_void_p]
    library.seccomp_load.restype = ctypes.c_int
    library.seccomp_release.argtypes = [ctypes.c_void_p]
    library.seccomp_arch_resolve_name.argtypes = [ctypes.c_char_p]
    library.seccomp_arch_resolve_name.restype = ctypes.c_uint32
    library.seccomp_arch_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    library.seccomp_arch_add.restype = ctypes.c_int
    class Version(ctypes.Structure):
        _fields_ = [("major", ctypes.c_uint), ("minor", ctypes.c_uint), ("micro", ctypes.c_uint)]
    library.seccomp_version.restype = ctypes.POINTER(Version)
    version = library.seccomp_version().contents
    paths = {Path(line.split()[-1]).resolve() for line in Path("/proc/self/maps").read_text().splitlines()
             if "/libseccomp.so" in line}
    if len(paths) != 1:
        raise RuntimeError("cannot bind linux-criu profile to exactly one loaded libseccomp binary")
    binary = paths.pop()
    identity = dict(path=str(binary), sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
                    version=f"{version.major}.{version.minor}.{version.micro}")
    syscall = library.seccomp_syscall_resolve_name(b"io_uring_setup")
    if syscall < 0:
        raise RuntimeError("libseccomp cannot resolve this architecture's io_uring_setup")
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(38, 1, 0, 0, 0) != 0:  # PR_SET_NO_NEW_PRIVS
        raise OSError(ctypes.get_errno(), "cannot apply explicit linux-criu no_new_privs profile")
    context = library.seccomp_init(0x7fff0000)  # SCMP_ACT_ALLOW
    if not context:
        raise RuntimeError("libseccomp could not allocate the explicit launch profile")
    try:
        architectures = {}
        for name in ("x86_64", "x86", "x32"):
            token = library.seccomp_arch_resolve_name(name.encode())
            if not token:
                raise RuntimeError("libseccomp cannot resolve declared compatibility ABI: " + name)
            result = library.seccomp_arch_add(context, token)
            if result not in (0, -errno.EEXIST):
                raise OSError(-result, "cannot enable declared filter ABI: " + name)
            architectures[name] = token
        action = 0x00050000 | errno.ENOSYS  # SCMP_ACT_ERRNO(ENOSYS)
        # The public non-exact rule API translates this native syscall name
        # across every architecture added above, including x86 and x32.
        for result in (library.seccomp_rule_add(context, action, syscall, 0),):
            if result < 0:
                raise OSError(-result, "cannot create io_uring_setup denial rule")
        result = library.seccomp_load(context)
        if result < 0:
            raise OSError(-result, "kernel rejected linux-criu launch profile")
    finally:
        library.seccomp_release(context)
    return dict(descriptor("linux-criu"), kernel=platform.release(), architecture=platform.machine(),
                filter_architectures=architectures, rule_translation="libseccomp seccomp_rule_add across all declared ABIs",
                libseccomp=identity, denied_syscall="io_uring_setup", errno=errno.ENOSYS,
                no_new_privs=True)


def verify_child(pid):
    root = Path("/proc") / str(pid)
    maps = root.joinpath("maps").read_text()
    descriptors = {}
    for path in root.joinpath("fd").iterdir():
        try:
            descriptors[path.name] = os.readlink(path)
        except FileNotFoundError:
            continue  # A worker may close an unrelated descriptor between reads.
    status = dict(line.split(":", 1) for line in root.joinpath("status").read_text().splitlines() if ":" in line)
    if "io_uring" in maps or any("io_uring" in value for value in descriptors.values()):
        raise RuntimeError("linux-criu profile oracle found a live io_uring mapping or descriptor")
    if status.get("NoNewPrivs", "").strip() != "1" or status.get("Seccomp", "").strip() != "2":
        raise RuntimeError("linux-criu worker lacks the declared kernel seccomp/no_new_privs state")
    return dict(pid=pid, maps_sha256=hashlib.sha256(maps.encode()).hexdigest(), io_uring_maps=0,
                io_uring_fds=0, checked_fd_count=len(descriptors), no_new_privs=True, seccomp_mode=2,
                executable=str(root.joinpath("exe").resolve()),
                scope="actual worker process at readiness; inherited filter prevents later io_uring creation")


def main():
    if len(sys.argv) < 4 or sys.argv[2] != "--":
        raise ValueError("profile launcher requires RECEIPT -- PROGRAM [ARGS...]")
    receipt = install_linux_criu()
    node = Path(sys.argv[3]).resolve(strict=True)
    versions = json.loads(subprocess.check_output([str(node), "-p", "JSON.stringify(process.versions)"],
                                                 text=True, timeout=10))
    if versions.get("node") != "24.19.0":
        raise RuntimeError("linux-criu profile requires the selected unchanged Node24.19.0 runtime")
    # No sha256 of the node binary here: inspect_runtime verified its bytes
    # against the runtime manifest before the row, and it is bound read-only.
    # Hashing it again cost every worker launch, restores included, 0.4-0.5 s.
    receipt["node"] = dict(path=str(node), versions=versions)
    atomic_json(Path(sys.argv[1]), receipt)
    os.execvpe(sys.argv[3], sys.argv[3:], os.environ)


if __name__ == "__main__":
    main()
