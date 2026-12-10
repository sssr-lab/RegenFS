"""Observed process resources and metadata-only artifact exports.

Samples bind Linux PID + kernel starttime (and boot ID when available). They
measure the named process, not descendants or an inferred cgroup. CPU/I/O
intervals cover the observed sampling window, never an invented full lifetime.
"""
from __future__ import annotations

import hashlib
import math
import os
from pathlib import Path
import platform
import threading
import time


IO_FIELDS = ("read_bytes", "write_bytes", "rchar", "wchar", "syscr", "syscw", "cancelled_write_bytes")


def _stat(text):
    close = text.rfind(")")
    if close < 0:
        raise ValueError("malformed /proc stat command")
    fields = text[close + 1:].split()
    if len(fields) < 22:
        raise ValueError("short /proc stat")
    return {"state": fields[0], "user_ticks": int(fields[11]), "system_ticks": int(fields[12]),
            "starttime_ticks": int(fields[19]), "rss_pages": int(fields[21])}


def _sha(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


class ResourceCollector:
    def __init__(self, pid, interval_seconds=1.0, *, proc_root=Path("/proc"), callback=None,
                 system=None, clock_ticks=None, page_size=None, enabled=True):
        if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
            raise ValueError("collector requires a positive PID")
        if not math.isfinite(interval_seconds) or interval_seconds <= 0:
            raise ValueError("sample interval must be positive")
        self.enabled = enabled
        self.pid = pid
        self.interval_seconds = float(interval_seconds)
        self.proc_root = Path(proc_root)
        self.system = system or platform.system()
        self.clock_ticks = clock_ticks or (os.sysconf("SC_CLK_TCK") if self.system == "Linux" else None)
        self.page_size = page_size or (os.sysconf("SC_PAGE_SIZE") if self.system == "Linux" else None)
        self.callback = callback
        self.identity = None
        self.samples = []
        self.callback_errors = []
        self._mutex = threading.Lock()
        self._event = threading.Event()
        self._thread = None

    def _read(self):
        directory = self.proc_root / str(self.pid)
        first = _stat((directory / "stat").read_text())
        try:
            boot_id = (self.proc_root / "sys/kernel/random/boot_id").read_text().strip()
        except OSError:
            boot_id = None
        identity = {"pid": self.pid, "starttime_ticks": first["starttime_ticks"],
                    "clock_ticks_per_second": self.clock_ticks, "boot_id": boot_id}
        if self.identity is not None:
            if identity["starttime_ticks"] != self.identity["starttime_ticks"]:
                return {"status": "pid_reused", "observed_identity": identity, "unavailable_reason": "kernel_starttime_changed"}
            if identity["boot_id"] is not None and self.identity["boot_id"] not in (None, identity["boot_id"]):
                return {"status": "identity_changed", "observed_identity": identity, "unavailable_reason": "boot_id_changed"}
        unavailable = {}
        io = {name: None for name in IO_FIELDS}
        try:
            rows = dict(line.split(":", 1) for line in (directory / "io").read_text().splitlines())
            for name in IO_FIELDS:
                value = int(rows[name]) if name in rows else None
                if value is not None and value < 0:
                    value = None
                io[name] = value
                if value is None:
                    unavailable["io." + name] = "missing_or_invalid_kernel_counter"
        except (OSError, ValueError) as error:
            unavailable["io"] = type(error).__name__
        peak = None
        try:
            for line in (directory / "status").read_text().splitlines():
                if line.startswith("VmHWM:"):
                    pieces = line.split()
                    if len(pieces) == 3 and pieces[2] == "kB" and int(pieces[1]) >= 0:
                        peak = int(pieces[1]) * 1024
            if peak is None:
                unavailable["kernel_peak_rss_bytes"] = "VmHWM_unavailable"
        except (OSError, ValueError) as error:
            unavailable["kernel_peak_rss_bytes"] = type(error).__name__
        try:
            cgroup_membership = (directory / "cgroup").read_text().splitlines()
        except OSError as error:
            cgroup_membership = None
            unavailable["cgroup_membership"] = type(error).__name__
        last = _stat((directory / "stat").read_text())
        if last["starttime_ticks"] != first["starttime_ticks"]:
            return {"status": "identity_raced", "unavailable_reason": "PID_changed_while_reading_proc"}
        if min(first["user_ticks"], first["system_ticks"], first["rss_pages"]) < 0:
            raise ValueError("negative process resource counter")
        if self.identity is None:
            self.identity = identity
        return {"status": "available", "process_state": first["state"],
                "cpu_user_ticks": first["user_ticks"], "cpu_system_ticks": first["system_ticks"],
                "cpu_seconds": (first["user_ticks"] + first["system_ticks"]) / self.clock_ticks,
                "rss_bytes": first["rss_pages"] * self.page_size, "kernel_peak_rss_bytes": peak,
                "io": io, "cgroup_membership": cgroup_membership, "unavailable": unavailable}

    def sample(self):
        if not self.enabled:
            return {"status": "not-collected", "identity": self.identity, "reason": "public resource sampling disabled"}
        with self._mutex:
            sample = {"schema_version": 1, "pid": self.pid, "timestamp_ns": time.time_ns(),
                      "monotonic_ns": time.monotonic_ns(), "scope": "single_process",
                      "cpu_seconds": None, "rss_bytes": None, "kernel_peak_rss_bytes": None,
                      "io": {name: None for name in IO_FIELDS}, "cgroup_membership": None,
                      "interval": None}
            if self.system != "Linux":
                sample.update(status="unavailable", unavailable_reason="Linux_procfs_required")
            else:
                try:
                    sample.update(self._read())
                except FileNotFoundError:
                    sample.update(status="process_missing", unavailable_reason="proc_entry_absent")
                except (OSError, ValueError) as error:
                    sample.update(status="unavailable", unavailable_reason=type(error).__name__ + ": " + str(error))
            sample["identity"] = dict(self.identity) if self.identity else None
            previous = self.samples[-1] if self.samples else None
            if previous and previous["status"] == sample["status"] == "available":
                elapsed = (sample["monotonic_ns"] - previous["monotonic_ns"]) / 1e9
                cpu_delta = sample["cpu_seconds"] - previous["cpu_seconds"]
                sample["interval"] = {"elapsed_seconds": elapsed, "cpu_seconds": cpu_delta if cpu_delta >= 0 else None,
                                      "cpu_fraction_one_core": cpu_delta / elapsed if elapsed > 0 and cpu_delta >= 0 else None,
                                      "io": {}, "unavailable": {}}
                if cpu_delta < 0:
                    sample["interval"]["unavailable"]["cpu_seconds"] = "kernel_counter_decreased"
                if elapsed <= 0:
                    sample["interval"]["unavailable"]["cpu_fraction_one_core"] = "nonpositive_observed_interval"
                for name in IO_FIELDS:
                    a, b = previous["io"][name], sample["io"][name]
                    sample["interval"]["io"][name] = b - a if a is not None and b is not None and b >= a else None
                    if sample["interval"]["io"][name] is None:
                        sample["interval"]["unavailable"]["io." + name] = "counter_unavailable_or_decreased"
            self.samples.append(sample)
        if self.callback:
            try:
                self.callback(sample)
            except Exception as error:
                # Sampling must not break or silently mask the experiment.
                with self._mutex:
                    self.callback_errors.append(type(error).__name__ + ": " + str(error))
        return sample

    def _loop(self):
        while not self._event.wait(self.interval_seconds):
            self.sample()

    def start(self):
        if self._thread is not None:
            raise RuntimeError("collector already started")
        if not self.enabled:
            # Retain one startup PID/starttime identity observation without a
            # resource sample, callback or recurring measurement thread.
            if self.system == "Linux":
                try:
                    path = self.proc_root / str(self.pid) / "stat"
                    first = _stat(path.read_text())
                    try:
                        boot = (self.proc_root / "sys/kernel/random/boot_id").read_text().strip()
                    except OSError:
                        boot = None
                    if _stat(path.read_text())["starttime_ticks"] == first["starttime_ticks"]:
                        self.identity = dict(pid=self.pid, starttime_ticks=first["starttime_ticks"],
                            clock_ticks_per_second=self.clock_ticks, boot_id=boot)
                except (OSError, ValueError):
                    pass  # Missing identity is never replaced with invented ownership.
            return self
        self.sample()
        self._thread = threading.Thread(target=self._loop, name="pi-resource-collector", daemon=True)
        self._thread.start()
        return self

    def stop(self):
        self._event.set()
        if self._thread is not None:
            self._thread.join()
        if self.enabled:
            self.sample()
        return self.summary()

    def summary(self):
        with self._mutex:
            valid = [sample for sample in self.samples if sample["status"] == "available"]
            first, last = (valid[0], valid[-1]) if valid else (None, None)
            cpu = last["cpu_seconds"] - first["cpu_seconds"] if len(valid) > 1 else None
            io = {}
            for name in IO_FIELDS:
                a, b = (first["io"][name], last["io"][name]) if len(valid) > 1 else (None, None)
                io[name] = b - a if a is not None and b is not None and b >= a else None
            peaks = [sample["kernel_peak_rss_bytes"] for sample in valid if sample["kernel_peak_rss_bytes"] is not None]
            return {"schema_version": 1, "scope": "single_process", "identity": self.identity,
                    **({"status": "not-collected", "reason": "public resource sampling disabled"} if not self.enabled else {}),
                    "sample_interval_seconds": self.interval_seconds, "samples": len(self.samples),
                    "available_samples": len(valid), "last_status": self.samples[-1]["status"] if self.samples else "not_sampled",
                    "observed_window_seconds": (last["monotonic_ns"] - first["monotonic_ns"]) / 1e9 if len(valid) > 1 else None,
                    "observed_cpu_seconds": cpu if cpu is not None and cpu >= 0 else None,
                    "observed_io": io, "observed_peak_rss_bytes": max((s["rss_bytes"] for s in valid), default=None),
                    "kernel_process_peak_rss_bytes": max(peaks, default=None),
                    "kernel_peak_rss_scope": "kernel_high_water_as_of_available_samples",
                    "unavailable": {"observed_window": "insufficient_valid_samples" if len(valid) < 2 else None,
                                    "observed_io": {name: "counter_unavailable_or_decreased" for name, value in io.items() if value is None},
                                    "rss": "no_available_Linux_process_samples" if not valid else None},
                    "lifetime_totals": None, "lifetime_totals_unavailable_reason": "sampling_does_not_capture_final_process_counters",
                    "descendant_resources": None, "cgroup_resources": None,
                    "cgroup_resources_unavailable_reason": "membership_is_not_resource_accounting",
                    "storage_exclusive_bytes": None, "storage_unavailable_reason": "no_native_storage_accounting_supplied",
                    "callback_errors": list(self.callback_errors)}


def export_manifest(runtime, sources, raw_logs):
    """Export identities and explicit file digests, never log/session contents.

    Call only after writers settle. Log records are bounded by the stat size
    before/after hashing; concurrently changing files are explicitly unavailable.
    """
    logs = []
    for value in raw_logs:
        path = Path(value)
        try:
            before = path.stat()
            digest = _sha(path)
            after = path.stat()
            if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns):
                logs.append({"name": path.name, "sha256": None, "bytes": None, "unavailable_reason": "file_changed_during_hash"})
            else:
                logs.append({"name": path.name, "sha256": digest, "bytes": after.st_size})
        except OSError as error:
            logs.append({"name": path.name, "sha256": None, "bytes": None, "unavailable_reason": type(error).__name__})
    # Whitelist identities: runtime/sources may otherwise contain model config,
    # auth environment or private workspace/session text.
    allowed = ("artifact_id", "manifest_sha256", "platform")
    source_ids = {}
    for name, pin in sources.items():
        source_ids[name] = {key:pin[key] for key in ('commit','tree','source_commit','source_policy') if key in pin}
        for key in ('patches','patched'):
            names = pin.get(key)
            if isinstance(names,list) and all(isinstance(value,str) for value in names):
                source_ids[name][key] = names
    return {"schema_version": 1, "runtime": {key: runtime[key] for key in allowed if key in runtime},
            "sources": source_ids, "raw_logs": logs, "contents_exported": False}
