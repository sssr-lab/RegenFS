# DeltaFS

`baseline/deltafs` implements DeltaFS, the OverlayFS layered-checkpoint
filesystem described in the DeltaBox paper. It keeps the full modification
history of a workspace so that a run can be compared against selective history
retention.

## Core

[`deltafs_core.py`](deltafs_core.py) is a standalone Python driver providing
`init/save/restore/inspect/unmount`:

- `save` calls `OVL_IOC_CHECKPOINT` to freeze the old upper layer and installs
  a fresh upper/work pair. Every file modification enters the history; there
  is no directory exclusion, provenance tracking, PIN or sidecar.
- `restore` calls `OVL_IOC_SWITCH_STACK` over the saved layer list to build a
  new writable layer. Saved checkpoints are kept, so branches can be revisited
  in any order.
- Logical IDs cannot be overwritten. A pending marker is recorded before
  metadata publication, and an interrupted ioctl or publication refuses to
  continue rather than report success.
- Metadata: `state.json` holds the current state only. Each save appends one
  record (the frozen upper layer and its parent checkpoint) to
  `checkpoints.jsonl`, fsyncs it, and then publishes the committed length from
  `state.json`. Readers accept only the published prefix, so a save's write
  volume does not grow with the number of checkpoints, and a crash reads the
  same state as a whole-document rewrite; `inspect` still prints each
  checkpoint's complete lower chain.
- Outputs report `ioctl_ns` and an `operation_ns` that includes directory and
  metadata work; `inspect` reports inode-deduplicated apparent and allocated
  bytes and does not claim shared-extent deduplication.
- `save` and `restore` also return the published state as `inspect` would show
  it. The experiment driver builds its receipts from this and does not start a
  separate `inspect` process after each save or restore.

DeltaFS depends on the included
[OverlayFS baseline patch](../../patches/linux/baseline/001-overlayfs-checkpoint-restore-hot-switch.patch);
pinned provenance and SHA-256 are in [manifest.json](../manifest.json). The
current validation runs DeltaFS as a plain OverlayFS mount without a sidecar on
a kernel that also has the RegenFS patches; results must record that shared
implementation relationship.

## Scope

The first version requires the tool to end and all process, FD, cwd and mmap
references to be drained. It does not implement the paper's open-FD lazy
switch, DeltaCR, process templates, CRIU, NPD or durable crash recovery. It
offers only online file rollback within one mount lifetime; fsync of
`state.json` does not promise power-loss durability of file data.

There is no background GC: every frozen layer and idle writable layer is
retained, and `inspect` counts them all. Formal cross-system physical-space
figures use the common collector; inode bytes here are not exclusive physical
bytes on a reflink filesystem.

## Running

Run only as root/CAP_SYS_ADMIN in a Linux experiment VM that provides these
ioctls. `--root` must be a new empty directory; `init` may copy an initial
workspace from another directory. A workload may reach only the returned `mnt`
and must not modify lower/layers/state directly.

```sh
sudo python3 baseline/deltafs/deltafs_core.py --root /var/tmp/deltafs-demo-001 init
# run tools through /var/tmp/deltafs-demo-001/mnt; after releasing all references:
sudo python3 baseline/deltafs/deltafs_core.py --root /var/tmp/deltafs-demo-001 save step-1
sudo python3 baseline/deltafs/deltafs_core.py --root /var/tmp/deltafs-demo-001 restore step-1
sudo python3 baseline/deltafs/deltafs_core.py --root /var/tmp/deltafs-demo-001 inspect
sudo python3 baseline/deltafs/deltafs_core.py --root /var/tmp/deltafs-demo-001 unmount
```

`unmount` keeps the data for inspection and never deletes history. After a
pending fence, inspect and end the run, then retry with a new directory; never
retry or reset an existing mount automatically.

Mechanism check:

```sh
sudo python3 baseline/deltafs/smoke.py
```

The smoke test uses its own content/type/permission/hardlink oracle to check
save, multi-generation revisit, rename/delete, complete artifact retention,
rejected IDs and rejected writable FDs. It creates a unique
`/var/tmp/deltafs-smoke-*` directory, unmounts afterwards and keeps the data and
report. Smoke latencies are diagnostic only, not performance results.
