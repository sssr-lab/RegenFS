"""Thin evaluation adapter for the pinned BranchFS upstream.

Callers must drain and terminate all workload processes before save/restore.
BranchFS reserves root ``@*`` entries and ``.branchfs_ctl``: these are excluded
from application oracles and direct workload use is unsupported. Saved branches
are immutable by adapter policy, NOT filesystem-enforced access control. Tools
share the mount owner's UID unless the caller explicitly enables allow_other;
Linux DefaultPermissions still enforces the original ownership and modes.

Each instance requires a fresh private root; close unmounts/stops its daemon but
keeps seed, storage, manifests and logs. BranchFS does not persist branches across
daemon restarts. There is no simulated fallback and no fabricated backend or
physical-byte metric.
"""

from __future__ import annotations

import fnmatch
import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import subprocess
import sys
import time
from typing import Callable


def tree_usage(path: Path, excludes: tuple[str, ...] = ()) -> dict:
    """lstat without following symlinks; deduplicate hardlinks within this tree.

    st_blocks is filesystem-reported allocation and may double count reflinks or
    shared extents. It is deliberately not named physical/unique bytes. Root
    exclusion patterns apply only to direct children, to skip virtual @ views.
    """
    if not path.exists():
        return {"path": str(path), "exists": False, "apparent_bytes": 0,
                "allocated_bytes_reported": 0, "physical_bytes": None,
                "shared_extent_bytes": None, "entries": 0}
    seen: set[tuple[int, int]] = set()
    apparent = allocated = entries = 0
    blocks_supported = True
    stack = [(path, True)]
    while stack:
        current, is_root = stack.pop()
        info = current.lstat()
        identity = (info.st_dev, info.st_ino)
        if identity in seen:
            continue
        seen.add(identity)
        entries += 1
        apparent += info.st_size
        if hasattr(info, "st_blocks"):
            allocated += info.st_blocks * 512
        else:
            blocks_supported = False
        if stat.S_ISDIR(info.st_mode):
            with os.scandir(current) as children:
                for child in children:
                    if is_root and any(fnmatch.fnmatchcase(child.name, x) for x in excludes):
                        continue
                    stack.append((Path(child.path), False))
    return {"path": str(path), "exists": True, "apparent_bytes": apparent,
            "allocated_bytes_reported": allocated if blocks_supported else None,
            "physical_bytes": None, "shared_extent_bytes": None, "entries": entries,
            "measurement": "lstat; hardlinks deduplicated; shared extents unknown"}


class _Adapter:
    oracle_excludes: tuple[str, ...] = ()
    backend = ""

    def __init__(self, config: dict, root: Path):
        self.config = dict(config)
        self.root = Path(root).resolve()
        self.workspace = self.root / "mnt"
        self.seed = self.root / "seed"
        self.store = self.root / "store"
        self.timeout = float(config.get("timeout_s", 120))
        self.startup_timeout = float(config.get("startup_timeout_s", 30))
        if self.timeout <= 0 or self.startup_timeout <= 0:
            raise ValueError("timeouts must be positive")
        self.snapshots: dict[str, str] = {}
        self._process: subprocess.Popen | None = None
        self._log = None
        self._prepared = False

    @property
    def storage_paths(self) -> list[Path]:
        return [self.seed, self.store]

    def _run(self, args: list[str]) -> subprocess.CompletedProcess:
        return subprocess.run([str(x) for x in args], check=True, text=True,
                              capture_output=True, timeout=self.timeout)

    def _stage(self, source: Path) -> None:
        source = Path(source).resolve(strict=True)
        if not source.is_dir():
            raise ValueError("source must be a directory")
        if source == self.root or source in self.root.parents or self.root in source.parents:
            raise ValueError("adapter root must be outside source, and source must be outside adapter root")
        if self.root.exists() and any(self.root.iterdir()):
            raise FileExistsError(f"adapter root must be fresh: {self.root}")
        for entry in source.iterdir():
            if any(fnmatch.fnmatchcase(entry.name, p) for p in self.oracle_excludes):
                raise ValueError(f"source collides with reserved namespace: {entry.name}")
        self.root.mkdir(parents=True, exist_ok=True)
        # Initial population happens before timed save operations.
        if sys.platform.startswith("linux"):
            # Match the other Linux baselines' archive copy, including hardlinks.
            self.seed.mkdir()
            self._run(["cp", "-a", str(source) + "/.", str(self.seed)])
        else:
            # BSD/macOS cp -a need not preserve hardlinks. Keep local protocol
            # tests faithful to the Linux seed semantics without linking source
            # inodes into the execution workspace.
            copied_inodes: dict[tuple[int, int], str] = {}

            def copy_entry(src: str, dst: str) -> str:
                info = os.stat(src, follow_symlinks=False)
                key = (info.st_dev, info.st_ino)
                if stat.S_ISREG(info.st_mode) and key in copied_inodes:
                    os.link(copied_inodes[key], dst)
                    return dst
                result = shutil.copy2(src, dst)
                if stat.S_ISREG(info.st_mode):
                    copied_inodes[key] = dst
                return result

            shutil.copytree(source, self.seed, symlinks=True, copy_function=copy_entry)
        self.store.mkdir()
        self.workspace.mkdir()

    def _spawn(self, args: list[str]) -> None:
        # An over-long sun_path can be silently truncated; fail clearly.
        socket_limit = 107 if sys.platform.startswith("linux") else 103
        if len(os.fsencode(self.socket)) > socket_limit:
            raise ValueError(f"private socket path is too long; choose a shorter adapter root: {self.socket}")
        argv = [str(x) for x in args]
        cgroup = self.config.get("controller_cgroup_path")
        if cgroup is not None:
            cgroup = Path(cgroup).resolve(strict=True)
            if not cgroup.is_dir() or not (cgroup / "cgroup.procs").is_file():
                raise ValueError("filesystem service cgroup must be an existing fresh delegated domain")
            wrapper = Path(__file__).resolve().parents[2] / "benchmark/harness/trace/resource_metrics.py"
            argv = [sys.executable, str(wrapper), "exec-in-cgroup", str(cgroup), "--", *argv]
        self._log = (self.root / "daemon.log").open("ab", buffering=0)
        self._process = subprocess.Popen(argv, stdin=subprocess.DEVNULL,
                                         stdout=self._log, stderr=self._log,
                                         start_new_session=True)

    def _wait(self, predicate: Callable[[], bool]) -> None:
        deadline = time.monotonic() + self.startup_timeout
        while time.monotonic() < deadline:
            if self._process is not None and self._process.poll() is not None:
                raise RuntimeError(f"{self.backend} daemon exited; see {self.root / 'daemon.log'}")
            try:
                if predicate():
                    return
            except (ConnectionError, FileNotFoundError):
                pass
            time.sleep(0.05)
        raise TimeoutError(f"{self.backend} did not become ready; see {self.root / 'daemon.log'}")

    def _require_ready(self) -> None:
        if not self._prepared:
            raise RuntimeError("adapter is not prepared")
        if self._process is None or self._process.poll() is not None:
            raise RuntimeError("adapter daemon is no longer running")

    def _new_id(self, logical_id: str) -> str:
        self._require_ready()
        if not isinstance(logical_id, str) or not logical_id:
            raise ValueError("checkpoint id must be a nonempty string")
        if logical_id in self.snapshots:
            raise ValueError(f"checkpoint id already exists: {logical_id}")
        return logical_id

    def _manifest(self) -> None:
        data = {"backend": self.backend, "snapshots": self.snapshots,
                "workspace": str(self.workspace), "oracle_excludes": self.oracle_excludes,
                "history_protection": self.history_protection}
        temporary = self.root / "snapshots.json.tmp"
        temporary.write_text(json.dumps(data, indent=2) + "\n")
        temporary.replace(self.root / "snapshots.json")

    def _result(self, operation: str, logical_id: str, artifact: str, start: int,
                response: dict | None = None) -> dict:
        return {"backend": self.backend, "operation": operation, "id": logical_id,
                "artifact": artifact, "workspace": str(self.workspace), "ok": True,
                "elapsed_ns": time.perf_counter_ns() - start,
                "backend_elapsed_ns": None, "response": response}

    def _process_usage(self) -> dict:
        if self._process is None:
            return {"pid": None, "rss_bytes": None, "cpu_seconds": None}
        result = {"pid": self._process.pid, "rss_bytes": None, "cpu_seconds": None}
        proc = Path("/proc") / str(self._process.pid)
        if proc.exists():
            status = (proc / "status").read_text()
            match = re.search(r"^VmRSS:\s+(\d+)\s+kB", status, re.MULTILINE)
            if match:
                result["rss_bytes"] = int(match[1]) * 1024
            fields = (proc / "stat").read_text().rsplit(")", 1)[1].split()
            result["cpu_seconds"] = (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")
        return result

    def _stop(self) -> None:
        try:
            if self._process is not None:
                try:
                    self._process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    self._process.terminate()
                    try:
                        self._process.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        self._process.kill()
                        self._process.wait(timeout=10)
        finally:
            if self._log is not None:
                self._log.close()
                self._log = None
            self._prepared = False

    def _cleanup_after_failure(self, failure: BaseException) -> None:
        try:
            self.close()
        except Exception as cleanup_error:
            # Keep the preparation failure primary; cleanup can independently fail.
            if hasattr(failure, "add_note"):
                failure.add_note(f"adapter cleanup also failed: {cleanup_error}")


class BranchFS(_Adapter):
    backend = "branchfs"
    oracle_excludes = ("@*", ".branchfs_ctl")
    history_protection = "adapter-only; direct control namespace access unsupported"

    def __init__(self, config: dict, root: Path):
        super().__init__(config, root)
        default = Path(__file__).resolve().parents[1] / "branchfs/target/release/branchfs"
        self.binary = str(config.get("branchfs_bin", default))
        self.allow_other = config.get("allow_other", False)
        if not isinstance(self.allow_other, bool):
            raise ValueError("BranchFS allow_other must be a boolean")
        self.socket = self.store / "daemon.sock"
        self._sequence = 0

    def _request(self, command: dict) -> dict:
        # Pinned upstream's newline-delimited serde JSON protocol.
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(self.timeout)
            client.connect(str(self.socket))
            client.sendall((json.dumps(command) + "\n").encode())
            with client.makefile("rb") as reader:
                line = reader.readline(1024 * 1024 + 1)
        if len(line) > 1024 * 1024 or not line.endswith(b"\n"):
            raise RuntimeError("invalid BranchFS daemon response")
        response = json.loads(line)
        if response.get("ok") is not True:
            raise RuntimeError(f"BranchFS control failed: {response}")
        return response

    def _current(self) -> str:
        branch = self._request({"cmd": "get_mount_branch", "mountpoint": str(self.workspace)})["data"]
        if not isinstance(branch, str):
            raise RuntimeError("BranchFS returned invalid current branch")
        return branch

    def _child(self, parent: str) -> str:
        self._sequence += 1
        name = f"eval_w_{self._sequence:08d}"
        self._run([self.binary, "create", name, str(self.workspace), "--parent", parent,
                   "--storage", str(self.store)])
        if self._current() != name:
            raise RuntimeError("BranchFS create did not switch current mount")
        return name

    def prepare(self, source: Path) -> Path:
        self._stage(source)
        try:
            self._spawn([self.binary, "run-daemon", "--base", str(self.seed),
                         "--storage", str(self.store)])
            self._wait(lambda: self.socket.is_socket() and self._request({"cmd": "list"})["ok"])
            mount = [self.binary, "mount", str(self.workspace), "--base", str(self.seed),
                     "--storage", str(self.store)]
            if self.allow_other:
                mount.append("--allow-other")
            self._run(mount)
            self._wait(lambda: os.path.ismount(self.workspace) and self._current() == "main")
            self._prepared = True
            self._manifest()
            return self.workspace
        except BaseException as failure:
            self._cleanup_after_failure(failure)
            raise

    def save(self, logical_id: str) -> dict:
        logical_id = self._new_id(logical_id)
        start = time.perf_counter_ns()
        saved_branch = self._current()
        if saved_branch in self.snapshots.values():
            raise RuntimeError("current BranchFS branch is a saved historical view")
        child = self._child(saved_branch)
        self.snapshots[logical_id] = saved_branch
        self._manifest()
        result = self._result("save", logical_id, saved_branch, start)
        result["current_branch"] = child
        return result

    def restore(self, logical_id: str) -> dict:
        self._require_ready()
        saved_branch = self.snapshots[logical_id]
        start = time.perf_counter_ns()
        child = self._child(saved_branch)
        result = self._result("restore", logical_id, saved_branch, start)
        result["current_branch"] = child
        return result

    def inspect(self) -> dict:
        self._require_ready()
        categories = {key: {"apparent_bytes": 0, "allocated_bytes_reported": 0, "entries": 0}
                      for key in ("inherited", "delta", "tombstones")}
        branches = []
        for entry in self._request({"cmd": "list"})["data"]:
            branch_root = self.store / "branches" / entry["name"]
            usage = {key: tree_usage(branch_root / subdir)
                     for key, subdir in (("inherited", "inherited"), ("delta", "files"),
                                        ("tombstones", "tombstones"))}
            branches.append({**entry, "storage": usage})
            for key, values in usage.items():
                for metric in categories[key]:
                    value = values[metric]
                    if value is None or categories[key][metric] is None:
                        categories[key][metric] = None
                    else:
                        categories[key][metric] += value
        return {"backend": self.backend, "workspace": str(self.workspace),
                "current_branch": self._current(), "snapshots": dict(self.snapshots),
                "branches": branches, "storage_categories": categories,
                "workspace_usage": tree_usage(self.workspace, self.oracle_excludes),
                "seed_usage": tree_usage(self.seed), "store_usage": tree_usage(self.store),
                "process": self._process_usage(), "history_protection": self.history_protection,
                "restart_persistence": False, "oracle_excludes": self.oracle_excludes}

    def close(self) -> None:
        try:
            if os.path.ismount(self.workspace):
                self._run([self.binary, "unmount", str(self.workspace), "--storage", str(self.store)])
        finally:
            self._stop()

