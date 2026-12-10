#!/usr/bin/env python3
"""Selected immutable manifest-entry tests against a real OverlayFS mount."""

import errno
import importlib.util
import os
from pathlib import Path
import subprocess
import sys


tools, mount, writer_a, writer_b, cgroup = map(Path, sys.argv[1:])
spec = importlib.util.spec_from_file_location("agentfs", tools / "agentfs-test-api.py")
agentfs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(agentfs)
api = agentfs.API(mount)


def rejected(label, codes, callback):
    try:
        callback()
    except OSError as error:
        assert error.errno in codes, (label, error)
    else:
        raise AssertionError(label + ": unexpectedly accepted")


def run(writer, path):
    def attach():
        (cgroup / "cgroup.procs").write_text(str(os.getpid()))
    subprocess.run([writer, "write", mount / path], check=True, preexec_fn=attach)


api.enable()
caps = api.caps()
assert caps.capabilities & (1 << 7), caps.capabilities
first = api.register_manifest(11, [writer_a])
second = api.register_manifest(12, [writer_b])
assert first.manifest_id and second.manifest_id and first.manifest_id != second.manifest_id
rejected("manifest writer 33", (errno.EINVAL,),
         lambda: api.register_manifest(13, [writer_a] * 33))

pending = api.policy_prepare("pending-route")
rejected("scope selection during pending policy transaction", (errno.EBUSY,),
         lambda: api.manifest_scope("begin", 1, first.manifest_id, 11,
                               cgroup.stat().st_ino))
api.policy_abort(pending.transaction_id)

rejected("unknown manifest", (errno.ENOENT, errno.ESTALE),
         lambda: api.manifest_scope("begin", 1, 9999, 1, cgroup.stat().st_ino))
rejected("wrong manifest version", (errno.ESTALE,),
         lambda: api.manifest_scope("begin", 1, first.manifest_id, 99, cgroup.stat().st_ino))

started = api.manifest_scope("begin", 1, first.manifest_id, 11, cgroup.stat().st_ino)
assert started.baseline == started.mutation_seq
rejected("registration during active scope", (errno.EBUSY,),
         lambda: api.register_manifest(13, [writer_a, writer_b]))
run(writer_b, "inactive-writer")
run(writer_a, "selected-writer")
ended = api.manifest_scope("end", 1, first.manifest_id, 11)
assert ended.manifest_id == first.manifest_id
rejected("registration during sealed scope", (errno.EBUSY,),
         lambda: api.register_manifest(13, [writer_a, writer_b]))
records = api.records(flags=1)
assert records["inactive-writer"]["flags"] & (agentfs.FOREIGN | agentfs.TAINTED)
assert not records["selected-writer"]["flags"] & (agentfs.FOREIGN | agentfs.TAINTED | agentfs.UNKNOWN)
api.manifest_scope("ack", 1, first.manifest_id, 11)

# The two entries above plus fourteen more exactly fill the immutable registry.
for version in range(13, 27):
    entry = api.register_manifest(version, [writer_a] if version & 1 else [writer_b])
    assert entry.manifest_id
rejected("manifest entry 17", (errno.ENOSPC,), lambda: api.register_manifest(27, [writer_a]))
print("selected manifest registry: PASS", flush=True)
