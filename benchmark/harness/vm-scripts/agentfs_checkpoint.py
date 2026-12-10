"""Resident save pipeline using C ioctl tools and external size accounting."""

from __future__ import annotations

import json
import os
import shutil
import stat
from pathlib import Path
import subprocess
import tempfile
import time

# commit.results[i] each operation can return, and those that took effect
# (the controller's POLICY_RESULTS and policy_effective).
POLICY_RESULTS = {"add": (1, 2), "pin": (1, 2), "evict": (1, 2, 3, 4, 5, 7)}
POLICY_EFFECTIVE = {"add": (1,), "pin": (1,), "evict": (1, 7)}
POLICY_BATCH = 16  # entries per kernel commit


def policy_batches(delta):
    """The delta in order, POLICY_BATCH entries at most per batch; the
    adjacent entries of one alias group (the controller tags them "group")
    always share a batch, which then starts early if they would not fit."""
    batches, current, index = [], [], 0
    while index < len(delta):
        end = index + 1
        group = delta[index].get("group")
        if group:
            while end < len(delta) and delta[end].get("group") == group:
                end += 1
        run = delta[index:end]
        if len(run) > POLICY_BATCH:
            raise ValueError("alias group exceeds one policy batch")
        if len(current) + len(run) > POLICY_BATCH:
            batches.append(current)
            current = []
        current += run
        index = end
    if current:
        batches.append(current)
    return batches


def atomic_text(path: Path, text: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as out:
            out.write(text)
            out.flush()
            os.fsync(out.fileno())
        os.replace(name, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(name).unlink(missing_ok=True)


def atomic_json(path, value):
    atomic_text(path, json.dumps(value, indent=2) + "\n")


def fsync_directory(path: Path):
    directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def metrics_journal(path) -> Path:
    """The append-only record of the checkpoints completed since metrics.json
    was last written whole (metrics.json -> metrics.jsonl)."""
    return Path(path).with_suffix(".jsonl")


def add_metrics_event(metrics: dict, event: dict) -> dict:
    """Fold one completed checkpoint into the metrics document, exactly as each
    save rewrote metrics.json until."""
    events = metrics.setdefault("checkpoint_events", [])
    event["index"] = len(events) + 1
    events.append(event)
    for key, value in [
        ("checkpoint_latencies_ns", event["latency_ns"]),
        ("checkpoint_generations", event["generation"]),
        ("layer_sizes_bytes", event["layer_size_bytes"]),
        *[
            (k, event[k])
            for k in (
                "controller_wait_ns",
                "policy_apply_ns",
                "checkpoint_switch_ns",
            )
        ],
    ]:
        metrics.setdefault(key, []).append(value)
    for key in ("policy_migrated", "policy_rejected"):
        metrics[key] = metrics.get(key, 0) + event[key]
    metrics["latest_kernel_policy_stats"] = event["kernel_policy_stats"]
    metrics["latest_controller_telemetry"] = event["controller_telemetry"]
    return metrics


def seal_metrics(path) -> bool:
    """Write the whole metrics.json, byte for byte what the per-save rewrite
    left last, then drop the journal it now holds. Only once its owners are
    done: the end of the row (AgentSfsDriver.stop/close) or a standalone save.
    A crash before the journal goes counts nothing twice (read_metrics)."""
    path = Path(path)
    journal = metrics_journal(path)
    if not journal.exists():
        return False
    atomic_json(path, read_metrics(path))
    journal.unlink()
    fsync_directory(journal.parent)
    return True


def read_metrics(path) -> dict:
    """The metrics document a reader saw before: the last whole
    metrics.json, then each journaled checkpoint after it. A journal line it
    already holds (a crash after the whole write, before the journal went) is
    skipped; a torn last line (a crash during its append) was never durable."""
    path = Path(path)
    metrics = json.loads(path.read_text()) if path.exists() else {}
    try:
        with open(metrics_journal(path), "rb") as stream:
            data = stream.read()
    except FileNotFoundError:
        return metrics
    for line in data[:data.rfind(b"\n") + 1].splitlines():
        event = json.loads(line)
        held = len(metrics.get("checkpoint_events", []))
        if event.get("index", 0) <= held:
            continue
        if event.get("index") != held + 1:
            raise ValueError("metrics journal skips a checkpoint")
        add_metrics_event(metrics, event)
    return metrics


class ResidentCheckpoint:
    def __init__(
        self,
        controller,
        base,
        mount,
        metrics,
        *,
        timeout=600,
        checkpoint_tool="agentfs-checkpoint",
        policy_tool="agentfs-policy",
        busy_retries=2,
    ):
        self.controller = controller
        self.base, self.mount, self.metrics = Path(base), Path(mount), Path(metrics)
        self.state = self.base / ".agentfs-state"
        self.timeout = timeout
        self.checkpoint_tool, self.policy_tool = checkpoint_tool, policy_tool
        self.busy_retries = busy_retries
        self._metrics_document = None  # read_metrics at the first event (_metrics)
        if timeout <= 0 or busy_retries < 0:
            raise ValueError("invalid checkpoint timeout/retries")

    def _run(self, args, *, deadline=None):
        remaining = (self.deadline if deadline is None else deadline) - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("checkpoint deadline exceeded")
        return subprocess.run(
            args,
            check=True,
            capture_output=True,
            text=True,
            timeout=remaining,
            stdin=subprocess.DEVNULL,
        )

    def _sync(self):
        os.sync()

    def _drop_caches(self):
        try:
            Path("/proc/sys/vm/drop_caches").write_text("3\n")
        except PermissionError:
            pass  # Unprivileged standalone checks; ioctl still enforces quiescence.

    def _sizes(self, upper):
        # Match initial/final snapshots: allocated disk blocks in bytes.
        # Separate invocations retain the old per-tree hardlink accounting;
        # one multi-operand du would deduplicate aliases across distinct trees.
        # Metrics may overlap a later save; never share its ioctl deadline.
        deadline = time.monotonic() + self.timeout
        delay = 0.05
        while True:
            try:
                return tuple(
                    int(
                        self._run(["du", "-s", "-B1", "--", str(path)], deadline=deadline)
                        .stdout.split("\t", 1)[0]
                    )
                    for path in (upper, self.mount, self.base)
                )
            except subprocess.CalledProcessError as error:
                # Live-tree rename/unlink can make du exit 1 with partial
                # stdout. Discard that sample and retry within one deadline;
                # persistent accounting failures must still fail final flush.
                if error.returncode != 1 or time.monotonic() + delay >= deadline:
                    raise
                time.sleep(delay)
                delay = min(1.0, delay * 2)

    def _policy(self, delta, session, epoch):
        migrated = rejected = 0
        paths = []
        c = self.controller
        if delta and c.mode != "dynamic":
            raise RuntimeError("observe mode cannot apply policy")
        # Validate/journal all intents before the first kernel mutation.
        c._journal_pending_delta(delta)
        batches, settled = policy_batches(delta), False
        while batches or not settled:
            if not batches:
                # D40 III: a released route whose re-admission the kernel
                # refused keeps its released rule, and the kernel refuses the
                # checkpoint until it goes: evict it (only the rule goes).
                settled = True
                settle = c.released_delta()
                if not settle:
                    break
                c._journal_pending_delta(settle)
                batches = policy_batches(settle)
                continue
            batch = batches.pop(0)
            args = [
                self.policy_tool,
                "batch",
                "--session",
                str(session),
                "--expected-epoch",
                str(epoch),
            ]
            for entry in batch:
                if entry["operation"] not in POLICY_RESULTS or entry["scope"] not in (
                    "file",
                    "subtree",
                ):
                    raise ValueError("invalid policy operation/scope")
                args += [
                    "--entry",
                    entry["operation"],
                    "--" + entry["scope"],
                    entry["path"],
                    str(entry["expected_summary_seq"]),
                    str(entry["expected_root_id"]),
                    entry["request_id"],
                ]
            args += ["--mount", str(self.mount)]
            # An error or timeout is not proof of no migration. Leave durable
            # intents unresolved for recovery; do not publish a checkpoint.
            result = json.loads(self._run(args).stdout)
            next_epoch = result.get("policy_epoch")
            if (
                result.get("session_id") != session
                or type(next_epoch) is not int
                or next_epoch < epoch
            ):
                raise RuntimeError("invalid policy outcome session/epoch")
            outcomes = result.get("results")
            expected = {e["request_id"]: e for e in batch}
            if not isinstance(outcomes, list) or len(outcomes) != len(batch):
                raise RuntimeError("incomplete policy outcome")
            seen = set()
            for item in outcomes:
                request = item.get("request_id")
                intent = expected.get(request)
                if (
                    intent is None
                    or request in seen
                    or item.get("path") != intent["path"]
                    or item.get("operation") != intent["operation"]
                    or type(item.get("result")) is not int
                    or item["result"] not in POLICY_RESULTS[intent["operation"]]
                ):
                    raise RuntimeError("invalid policy outcome entry")
                seen.add(request)
            # An EVICT also took effect with ACCEPTED_MASKED (7): it wrote a
            # whiteout over a persistent name. Every other code refused.
            accepted = [e for e in outcomes if e["result"] in POLICY_EFFECTIVE[e["operation"]]]
            refused = [e for e in outcomes if e["result"] not in POLICY_EFFECTIVE[e["operation"]]]
            # ACCEPTED includes logical PINs and replay/no-op entries. The
            # kernel's migrated counter counts only physical backing moves.
            moved = result.get("migrated")
            if (
                type(moved) is not int
                or not 0 <= moved <= len(accepted)
                or result.get("rejected") != len(refused)
            ):
                raise RuntimeError("policy outcome counters disagree")
            c.record_policy_outcome(next_epoch, result)
            epoch = next_epoch
            migrated += moved
            rejected += len(refused)
            paths += [e["path"] for e in accepted]
            if any(e["operation"] == "pin" for e in refused):
                raise RuntimeError("required PIN rejected")
        return epoch, paths, migrated, rejected

    def __call__(self):
        """Standalone callers receive a fully measured checkpoint."""
        event = self.collect_metrics(self.save())
        self.close_metrics()
        return event

    def save(self):
        """Persist the checkpoint and ACK; the owner publishes tool completion."""
        self.deadline = time.monotonic() + self.timeout
        started = time.time_ns()
        clock_start = time.monotonic_ns()
        timing = {}

        def timed(name, operation):
            before = time.monotonic_ns()
            try:
                return operation()
            finally:
                timing[name] = time.monotonic_ns() - before

        upper = Path(self.state.read_text().strip())
        if upper.parent != self.base or not upper.is_dir():
            raise RuntimeError("invalid current upper pointer")
        index = (
            max(
                (
                    int(p.name[1:])
                    for p in self.base.iterdir()
                    if p.is_dir() and p.name.startswith("u") and p.name[1:].isdigit()
                ),
                default=0,
            )
            + 1
        )
        new_upper, new_work = self.base / f"u{index}", self.base / f"w{index}"
        new_upper.mkdir()
        new_work.mkdir()
        session = epoch = cursor = migrated = rejected = 0
        paths, stats = [], {}
        checkpoint_attempted = checkpoint_committed = False
        definite_failure = False
        try:
            if self.controller is not None:
                c = self.controller

                def reconcile():
                    if not c.wait_for_idle(0):
                        raise RuntimeError("tool scope has not drained")
                    value = c.checkpoint_reconcile(str(self.mount))
                    if (
                        value.get("ok") is not True
                        or value["cursor"] != c.cursor
                        or value["summary_seq"] != c.cursor
                        or value["stats"]["session_id"] != c.session_id
                    ):
                        raise RuntimeError("controller changed during reconciliation")
                    return value["stats"]

                stats = timed("controller_wait_ns", reconcile)
                session, epoch, cursor = c.session_id, c.epoch, c.cursor
                epoch, paths, migrated, rejected = timed(
                    "policy_apply_ns",
                    lambda: self._policy(c.pending_delta(), session, epoch),
                )
            else:
                timing.update(controller_wait_ns=0, policy_apply_ns=0)

            switch_start = time.monotonic_ns()
            # Cold-cache measurement runs may request a global flush/drop.
            # Normal saves retain the strict journal, pointer and ACK fsyncs
            # without forcing unrelated filesystems and caches onto this path.
            if os.environ.get("AGENTFS_CHECKPOINT_COLD_CACHE", "0") == "1":
                timed("sync_ns", self._sync)
                timed("cache_drop_ns", self._drop_caches)
            else:
                timing.update(sync_ns=0, cache_drop_ns=0)
            # The native switch refreshes the merged root from this upper.
            # Preserve the quiescent task's current metadata, not our private
            # supervisor umask or the image's initial WORKDIR permissions.
            root = self.mount.lstat()
            os.chown(new_upper, root.st_uid, root.st_gid)
            os.chmod(new_upper, stat.S_IMODE(root.st_mode))
            ioctl_start = time.monotonic_ns()
            for retries in range(self.busy_retries + 1):
                try:
                    checkpoint_attempted = True
                    result = self._run(
                        [
                            self.checkpoint_tool,
                            str(self.mount),
                            str(new_upper),
                            str(new_work),
                            str(upper),
                        ]
                    )
                    checkpoint_committed = True
                    generation = int(result.stdout.strip())
                    if generation <= 0:
                        raise RuntimeError("invalid checkpoint generation")
                    break
                except subprocess.CalledProcessError as error:
                    # Only a diagnosed EBUSY proves the operation was refused
                    # before publication. Other failures retain destinations.
                    definite_failure = (
                        error.returncode > 0
                        and "Device or resource busy" in (error.stderr or "")
                    )
                    if not definite_failure or retries == self.busy_retries:
                        raise
                    time.sleep(0.05)
                    definite_failure = False
            timing["checkpoint_ioctl_cli_ns"] = time.monotonic_ns() - ioctl_start
            timing["checkpoint_switch_ns"] = time.monotonic_ns() - switch_start
            latency = time.monotonic_ns() - clock_start
            finished = time.time_ns()
            timed(
                "pointer_publish_ns",
                lambda: atomic_text(self.state, str(new_upper) + "\n"),
            )
            if self.controller is not None:
                timed(
                    "checkpoint_ack_ns",
                    lambda: self.controller.acknowledge(
                        epoch, paths, summary_cursor=cursor, generation=generation
                    ),
                )
            else:
                timing["checkpoint_ack_ns"] = 0
            # Snapshot the measurement choice and controller state before the
            # next tool is admitted. Only the metrics worker fills size fields.
            timing["size_stats_ns"] = (
                0
                if os.environ.get("AGENTFS_CHECKPOINT_SIZE_METRICS", "1") == "0"
                else None
            )
            event = dict(
                generation=generation,
                latency_ns=latency,
                started_at_ns=started,
                finished_at_ns=finished,
                frozen_upper_path=str(upper),
                frozen_layer_name=upper.name,
                new_upper_path=str(new_upper),
                new_upper_name=new_upper.name,
                new_work_path=str(new_work),
                layer_size_bytes=None,
                logical_bytes=None,
                physical_bytes=None,
                reason="openclaw-tool-end",
                hot_success=True,
                busy_retries=retries,
                docker_fallback=False,
                sandbox_stop_ns=0,
                sandbox_fast_stops=0,
                policy_migrated=migrated,
                policy_rejected=rejected,
                stats_available=bool(stats),
                kernel_policy_stats=stats,
                controller_telemetry=dict(self.controller.telemetry)
                if self.controller
                else {},
                executor="resident",
                runtime_dir=str(Path(__file__).resolve().parent),
                **timing,
            )
            return event
        finally:
            if not checkpoint_committed and (
                not checkpoint_attempted or definite_failure
            ):
                # Never recursively remove a possibly published upper. Failed
                # policy changes stay in the old layers and durable journal.
                new_upper.rmdir()
                shutil.rmtree(new_work)

    def collect_metrics(self, event):
        """Drain one save's accounting, serially and outside the tool barrier.

        The frozen layer is stable. The live mount/base sizes describe the
        collection time and can include writes from a subsequent tool.
        """
        if event["size_stats_ns"] is None:
            before = time.monotonic_ns()
            sizes = self._sizes(Path(event["frozen_upper_path"]))
            event.update(
                zip(("layer_size_bytes", "logical_bytes", "physical_bytes"), sizes)
            )
            event["size_stats_ns"] = time.monotonic_ns() - before
        self._metrics(event)
        return event

    def _metrics(self, event):
        """Publish one checkpoint's metrics durably before its save completes.

        Until every save rewrote the whole metrics.json and fsynced
        it and its directory: 442 KB at depth 200, on Base's path to its next
        request. Now the event is appended to the journal and fdatasynced;
        the whole document is written once, at the end of the row
        (seal_metrics), not at each owner's stop: a restarted owner goes on
        appending to the same journal. Readers merge the two (read_metrics).
        """
        if self._metrics_document is None:
            self._metrics_document = read_metrics(self.metrics)
        add_metrics_event(self._metrics_document, event)
        journal = metrics_journal(self.metrics)
        created = not journal.exists()
        with journal.open("a", encoding="utf-8") as out:
            out.write(json.dumps(event) + "\n")
            out.flush()
            os.fdatasync(out.fileno())
        if created:
            fsync_directory(journal.parent)  # The journal's own name is durable too.

    def close_metrics(self):
        """A standalone caller's whole metrics.json (seal_metrics)."""
        seal_metrics(self.metrics)
