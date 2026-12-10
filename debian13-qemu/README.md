# Debian 13 QEMU VM

Everything for this Debian 13 QEMU VM lives in this folder. There are two uses:

- **Evaluation** (disposable rows on a fixed base): see
  [Disposable evaluation rows](#disposable-evaluation-rows), driven by
  `benchmark/run.sh vm`. It uses `experiment-vm.py`, `bootstrap-experiment-*`,
  `experiment-guest-init.py`, `eval-disk*.py`, `build-kernel.sh`, `start.sh`,
  `stop.sh`, `ssh-vm.sh`, `vm-env.sh` and `resource-profile.sh`.
- **Kernel development** (one persistent VM for fast build/install/reboot/test
  cycles): the commands below plus `init.sh`, `clone-instance.sh`,
  `grow-disks.*`, `rebuild-seed.sh`, `render-user-data.sh`, `check-ready.sh`,
  `reboot-latest-build.sh`, `status.sh` and `scripts/provision-kernel-vm.sh`.
  Evaluation does not use them; see [DEV.md](../DEV.md) for the kernel workflow.

## Kernel development VM commands

```bash
cd debian13-qemu   # from the repository root
./start.sh              # start latest custom kernel build
./status.sh             # show VM process, boot mode, and disks
./ssh-vm.sh             # SSH into the VM from the remote host
./stop.sh               # stop the VM
```

`start.sh` reads optional **data** from `$VM_DIR/resource-profile.env` before
starting QEMU. Copy `resource-profile.env.example` to that instance-local,
gitignored file to retain a resource choice across later ordinary restarts:

```text
QEMU_CPUS=16
QEMU_MEMORY_MB=49152
```

Explicit environment values take precedence over the selected instance profile.
Without overrides the defaults remain 8 CPUs and 16384 MiB. Optional
`QEMU_SYSTEM_DISK_SIZE` / `QEMU_DATA_DISK_SIZE` default to `20G` / `10G` and
control **missing disk creation** in `init.sh`. Sizes are positive integers
with uppercase binary `K`, `M`, `G` or `T` units, bounded below 2^63 bytes.
CPU/memory use positive decimal integers. Comments and whitespace are accepted;
duplicates, unknown keys, zero, fractions and shell expressions fail. Profiles
are parsed as data, and invalid explicit environment values fail. Leading
zeros are normalized. These defaults are source fallbacks, not observed VM
capacity or a formal evaluation capacity recommendation.

`VM_DIR=/absolute/instance ./init.sh` accepts an already prepared instance
containing owned, readable regular `vm-env.sh`, `resource-profile.sh`, `start.sh`,
`stop.sh` and `ssh-vm.sh` files. Use the existing VM directory or a clone; a bare
external directory is rejected before keys, downloads or image creation. The
initializer uses the selected instance environment and tracked templates;
existing disks are skipped even when the profile asks for larger sizes. `clone-instance.sh /absolute/new-instance` copies a validated
instance profile and retains the selected source instance's persisted
source-share paths and existing kernel build link, including when cloning a
clone through the tracked script. Explicit `AGENTFS_DIR` / `PROJECT_ROOT` environment overrides remain
available on the clone. A profile change takes effect for CPU/RAM only after an
ordinary coordinated idle stop/start. No kernel rebuild is needed.

## Disposable evaluation rows

`benchmark/run.sh run` (see [usage.md](../usage.md#running-an-evaluation)) drives these
steps for a queue of catalog entries; `benchmark/run.sh vm` runs them one by one. It wraps
`experiment-vm.py` and `benchmark/harness/vm_batch.py`, derives every input from `--work`
and the committed experiment catalog (`configs/experiments.json`), and keeps every path
under `--work`. `build` groups its entries into batches (one per block, and per policy and
capacity of a route-policy block) and builds one base for all of them; `run` and `smoke`
choose one batch.
`build --store S` puts the build VM and the base, which are not measured, in
the new directory `S` instead, for example on a larger network share; rows and
their measurement disks stay under `--work` on local ext4. The build disk is
flattened in place and moved into the base, so a build holds one copy of it.

### Prerequisites (once per host)

```sh
./start.sh                                  # fixed submodules and hooks
sudo ./scripts/install-host-deps.sh "$USER"  # QEMU/build tools, kvm group
chmod go-w .                                 # checkout root must not be group/other-writable
```

Commit the source you want to evaluate, including a catalog change: the base copies
the committed `HEAD` into the guest, so uncommitted tracked changes stop the build and
untracked files are not included; the guest builds the rows from the committed catalog.
The templates and the experiment/test defaults are described in
[configs/pi/evaluation](../configs/pi/evaluation/README.md).

Put the model credentials in `benchmark/.cache/secrets/deepseek.env` (mode 0600,
git-ignored):

```text
DEEPSEEK_API_KEY=...
AGENTFS_DEEPSEEK_AUDITOR_API_KEY=...
AGENTFS_DEEPSEEK_AUDITOR_BASE_URL=https://api.deepseek.com/v1
```

### Workflow

```sh
W=<work>                                       # new, short, caller-owned ext4 path
benchmark/run.sh vm check  --work $W --ids queue.ids
benchmark/run.sh vm build  --work $W --ids queue.ids --cpus 8 --memory-mb 49152 --system-size 300G   # once per base, no model; writes $W/batches.json
benchmark/run.sh vm smoke  --work $W --batch w1-short       # one row, no model
benchmark/run.sh vm run    --work $W --batch w1-short --rows 0   # paid: that batch's row 0
```

`--cpus 8 --memory-mb 49152` builds the base `benchmark/run.sh run` would: the VM
resources are a snapshot input, and `vm build` alone defaults to 24 CPUs and
65536 MiB. A W1 or W2 base also needs `--system-size 300G` (default 200G); see
DEV.md, "The VM steps underneath".

Formal data compares checkpoint latencies, so a base for it is built with
`vm build --formal` (it leaves `$W/formal-base.json`). On such a base `run` first
requires the host CPU governor to be `performance` on every cpufreq policy and otherwise refuses with exit 2, before any row starts. An
administrator sets it before the run (for example `sudo cpupower frequency-set -g
performance`); the entry never changes it. A base built without `--formal` is a
test base: the governor is only recorded. Every row records the host's cpufreq
governors, min/max frequencies and boost in the header of its
`results/host-cpu.jsonl`, and the report shows them per row (`host_cpu_governor`,
`host_cpu_boost`, `host_cpu_scaling_min_mhz`/`_max_mhz`); `check` prints the
governor as a note.

With a single batch `--batch` may be omitted after `build`. All batches of one
base must use the same template; a task they share is prepared once, and
conflicting task options stop the build.

`check` verifies committed source and catalog, checkout permissions, KVM (the
entry uses `sg kvm` when the login session has not loaded the group), host
tools, 400 GiB free space where the build goes (`--store`, else `--work`) and
the longest Unix socket path (107-byte limit; keep both short, for example
`~/afs/<name>`).

| Step | What happens | Output |
|---|---|---|
| `build` | Starts a build VM from the dependency snapshot of the current inputs (building that snapshot first when there is none, see below), moves its guest source to the current commit, prepares the task images of every batch once (four tasks at a time) and freezes each batch's plan, then shuts down and publishes the base. No task, model or scorer runs. | `$W/base`, `$W/batches.json`, launch files in `$W/inputs/<batch>` |
| `smoke` | Creates one row's overlay and raw work disk, restores its initial assets, checks spec/limits, exports two marker files, shuts down and deletes the row disks (`--smoke-row`, default 0). | `$W/smoke` |
| `run` | For each frozen row of the chosen batch in order: new qcow2 overlay on the base + new raw work disk at `/mnt/experiment`, restore that task's initial assets, run `benchmark/run.sh run` in the guest (agent, checkpoints, original scorer), export results, normal shutdown, delete only that row's disks (a row whose restored tree `differs` from its target keeps them: state `retained_for_diagnosis`). `--rows 0,7,...` runs only those row indexes; the others stay planned and the ledger state is `partial` until a later `run` finishes them. | `$W/rows/<batch>/r-<i>`, `$W/results/<batch>`, ledger `$W/inputs/<batch>/batch-state.json` |

**Layering.** The base holds the kernel, Pi/Goal, native build products,
scoring dependencies, Docker images and each task's archived initial assets.
Every task × method × repeat row starts from a fresh overlay and work disk, so
rows never see each other's state and the base is never rebuilt between rows or
batches. A changed source, template or catalog needs a new base.

**Capacity.** Each row uses a 256 GiB raw work disk (CRAB's 64 GiB pool lives
inside it); admission plans 328 GiB per row (raw 256 + overlay 32 + reserve 32 +
margin 8), one disk creation at a time on the host, and `benchmark/run.sh run`
starts a row only with 340 GiB free. Rows run one at a time unless `vm run --jobs N` asks for up to N rows at once,
each in its own VM: a row then starts only when the host has memory for its VM
plus 8 GiB beside what the running row VMs have yet to touch, and after a pause
no further row starts. Each ledger row records `concurrent_rows`. Test,
validation, probe and rehearsal campaigns may use it; timing rows keep one
row at a time (see the plan).

**Failures.** An unknown failure, incomplete original scoring or uncertain
export/shutdown pauses the batch and keeps the row's disks and logs. Re-running
`run` with the same launch files consults the ledger and never resubmits a
completed or uncertain row. Inspect or reconcile a row with
`benchmark/run.sh vm status|finish --work $W <run-dir>`. `finish` retries only
export/qualification/shutdown; it never reruns the task. Exit status of `run`:
0 every row verified, 1 a completed batch with an unverified row, 2 paused or
invalid inputs.

**Preloaded images.** `scripts/fetch-image.py REGISTRY REPOSITORY TAG DIR`
downloads one public image (manifest, config and layers, each sha256-verified)
into `DIR` as `image.tar` with `provenance.json`; `build --preload-image DIR`
loads it in the guest, which then never pulls that reference. Fetch the SWE
task images, the eleven terminal-bench images and the lua image once per host
(41 GB under `benchmark/.cache/prebuilt-images/`).

**Task image builds.** A task whose image is built from its Dockerfile gets at
least `PREPARATION_BUILD_TIMEOUT_SEC` (3600 s) in preparation, since the
declared `build_timeout_sec` is the official runner's per-trial bound and the
guest builds four tasks at once on one disk; the receipt records the declared
bound, the time taken and whether it was exceeded. The guest runs apt-cacher-ng
(Ubuntu and Debian backed by their official archives)
and hands it to each build as Docker's predefined
`http_proxy` argument, which reaches the RUN steps only; https downloads are
untouched and `no-network` builds get no proxy. A `docker build` that fails is
run once more (Docker keeps the finished layers); the receipt records the first
failure under `retried_after`.

**Dependency snapshots.** The kernel and its headers, the guest source copy,
every dependency and the `--preload-image` images take most of a build and
change rarely. A build therefore keeps them as a powered-off snapshot under
`--snapshots` (default: `snapshots/` next to `--store`, else next to `--work`),
named by a hash of the snapshot inputs at the build's commit (`SNAPSHOT_INPUTS`
in `bootstrap-experiment-base.py`: kernel config and patch stacks, Pi runtime
and package locks, native method code, setup scripts and VM bootstrap scripts),
every gitlink and the VM resources. A later build with the same inputs starts
its build VM on a qcow2 overlay of that snapshot's read-only system disk,
updates the guest source to its own commit by a Git bundle, checks that this
source accepts the prepared dependencies, loads any image the snapshot lacks
and prepares only its tasks; the published base is flattened and no longer
needs the snapshot. A change to a snapshot input builds a new snapshot. Builds
lock the snapshot they need, and on this host one at a time pass the kernel
step (the kernel builds in place in `linux-6.12`). A snapshot that did not
finish is moved aside to `<key>-unfinished-<time>` and never reused. After a
failed build, fix and commit, then run `build` again with a new `--work`.

Base, boot, disk initialization and export are outside agent measurement; the
guest CLI owns agent timing, native checkpoints, restore and scoring. Acceptance
runs write their evidence under the operator's own output directory.

## Optional exclusively owned evaluation disk

A separate disk can provide new ext4 staging/task space while existing images
remain unchanged. This is an explicit coordinated resource operation, not normal
Pi setup. It requires a reviewed persistent host storage location, fresh capacity
admission, an idle project VM window, fixed boot/build identity and postboot
state comparison. The existing image-growth guards stay unchanged. Do not use
`init.sh`, seed rebuilding, QMP hotplug, global Docker/ZFS relocation or a peer VM
operation for this workflow.

The optional data-profile key `QEMU_EVAL_DISK_SIZE=64G` enables attachment only.
With the key absent, start behavior is unchanged. An explicitly empty/invalid
value fails. **Create the backing before enabling the key.** `start.sh` only
validates the instance's `eval-disk.json` and appends its raw block backend and
unique serial after the unchanged root/data/read-only-seed devices. JSON argv
preserves commas/spaces in paths. It never creates/formats a disk; an already
running VM reports that configuration awaits restart. Cloning an instance with
the extra disk enabled is refused to prevent sharing its external file/serial.

Select an existing canonical current-user-owned **0700** storage directory on
local ext4. A directory below host `/var/tmp` is suitable only after its actual
filesystem and persistence/site-cleanup policy are independently cleared. A
private mode does not protect against tmpfiles/site reapers. The helper requires
explicit retention confirmation and never edits a global cleanup policy.
Runtime storage may be outside the source checkout; source changes remain here.

`eval-disk.py create` requires three explicit byte budgets, including a known
commitment value even when independently established as zero. Its admission is:

`host available >= disk bytes + known commitments + retained reserve + margin`

OUR provisional policy is a **32 GiB host reserve plus 4 GiB margin**, in addition
to known commitments on that exact host filesystem. Thus 64 GiB needs at least
100 GiB free plus those commitments. These are planning values, not an exclusive
host reservation. The observed `/home` capacity did not admit 32/48 GiB while
preserving prior image commitments; do not use the stale separate host-root
observation as a current receipt. Recheck immediately before creation and after
complete block reservation. Disk creation incurs host I/O; serialize it and stop the known
owned creator if the resource guard fails.

Example command shape, **only after independent resource/path release**; all
variables are reviewed absolute paths or integer byte counts:

```bash
python3 ./eval-disk.py create --vm-dir "$VM_DIR" --storage-root "$STORAGE_ROOT" \
  --size 64G --known-commitment-bytes "$KNOWN_COMMITMENTS" \
  --reserve-bytes 34359738368 --margin-bytes 4294967296 --retention-confirmed
```

Creation uses a new private operation directory, raw `preallocation=falloc`, and
an instance-bound receipt of exact file/directory identities, size, serial and
preallocation mode. New images reserve their ext4 blocks without requiring the
full-image data writes of the historical `full` mode. Existing ext4, capacity,
`st_size`, `st_blocks`, fsync and ownership checks remain mandatory; there is no
`off` or sparse fallback. First-write extent initialization and cache state can
differ from historical `full` images, so do not pool those results as if their
preparation state were identical. Space-reservation validation does not establish
performance equivalence or a cold host cache.

A new file takes whatever free extents the host filesystem has, so on a full,
fragmented disk each row's image lies at different physical blocks and its
flushes cost differently (21.8–33.0 ms per guest flush between rows of one
host). `run --work-disk-slot DIR` instead keeps one fixed image per host in the
0700 slot directory `DIR`, on the same filesystem as the rows:
`slot_acquire` resets it whole with `fallocate --zero-range` (allocated, every
extent unwritten, the state a new falloc file starts in), checks that its merged
physical extents match those recorded when it was created, and renames it into
the row's own operation directory. The rest of the row's lifecycle is the same as
for a created image. A cleaned row's `slot_release` moves it back. A row that
keeps its disk leaves the slot empty, and the next row creates the next
generation. Each row's receipt records the generation and the layout digest.
The slot file stays on the host after the ledger. Delete it as an operator
decision. The catalog's `work_disk_slot` marks the blocks that run this way (the
policy block): `vm build` refuses their entries without `--work-disk-slot`, other
entries with it, and a queue that mixes the two. `run`'s per-row free-space guard
counts the file lying in the slot as free.
Every row formats its guest work disk under one fixed ext4 directory hash seed
(`eval-disk-guest.py` `HASH_SEED`, checked with `dumpe2fs -h` before the receipt
is published). With mke2fs's random seed, Orlov puts the row's top-level work
directory in a different block group each row, so its data sit at a different
distance from the journal on the host disk (per-flush SD 3.9–7.6% between rows of
one host, 0.9–2.3% with the fixed seed).
A partial/previous receipt prevents automatic retry/overwrite; retain the image
and inspect the failure. Do not substitute sparse `truncate`, backing images,
force-share or unsafe locking. `arguments` performs read-only validation for
start. The new backing and receipts must remain private and retained; neither is
an ordinary source bundle input.

After the owned lease confirms all project jobs/tools/native descendants drained
and durable Pi sessions/receipts retained, capture the current kernel/build,
root/data/seed UUIDs, mounts, pool GUIDs/health and shares. Use ordinary `stop.sh`
without force and verify that captured VM lifetime ended. Enable exactly one
matching profile size without replacing other profile values, then use ordinary
`start.sh` with the same existing kernel/build target. A changed latest-build
link, failed shutdown or normal image lock refuses the operation. No extra disk
is a reason to change the kernel or relax access to an existing image.

Only after boot and comparison of existing devices/state, invoke the copied
first-party guest companion explicitly as root with the **host receipt's exact
serial and byte size**, for example:

```bash
sudo python3 /owned/path/eval-disk-guest.py prepare \
  --serial "$EXACT_HOST_RECEIPT_SERIAL" --bytes "$EXACT_HOST_RECEIPT_BYTES" \
  --mountpoint /mnt/afs-eval-20261019
sudo python3 /owned/path/eval-disk-guest.py verify \
  --serial "$EXACT_HOST_RECEIPT_SERIAL" --bytes "$EXACT_HOST_RECEIPT_BYTES" \
  --mountpoint /mnt/afs-eval-20261019
```

The guest helper requires the unique virtio by-id/serial, exact whole-device size,
writable status and independent original vda/vdb/vdc major/minor exclusions. A new
disk must have no partitions, holders, mounts, swap or signatures; probe errors
refuse rather than imply empty. It pins a verified **nonexclusive** block FD and
never uses `/dev/vdd` as destructive authority. Cooperating helpers serialize on
a root-owned advisory lock; the coordinator must retain the project maintenance
lease. Ordinary mke2fs reopens the proc FD path and performs its own kernel busy
probe. Keeping a separate `O_EXCL` block claim across that handoff would make the
formatter reject its own disk. The helper rechecks identity, mounts, holders,
swap and signatures after its durable format barrier, immediately before mkfs.
This snapshot and pinned FD do not exclude uncoordinated privileged actors;
there is no promise of continuous kernel-exclusive ownership while the tool
reopens the device, and no force/busy-check bypass is available. It writes a durable
`formatting` barrier before `mkfs.ext4 -E nodiscard -m 1` (no force). An interrupted
barrier always refuses automatic reformat; a completed matching UUID receipt
reuses the existing ext4. Manual adoption of a crash gap requires a separate
reviewed identity inspection; the helper has no force/adopt bypass.

A new UUID-bound systemd mount unit under `/etc/systemd/system` persists the
mount. Before mkfs or publication, it reads the running manager's actual
`UnitPath` and exact effective unit properties. It refuses same-name fragments,
masks, aliases and transient/generated/runtime/vendor definitions throughout
that path, plus applicable exact-name, dash-prefix and mount-wide `.conf`
drop-ins. Reuse requires the one canonical owned file to be byte-identical and
the sole loaded fragment, with no source/drop-in/alias/transient/stale metadata.
The namespace is checked again after reload and enable, and on `verify`.
Existing conflicting units, populated/symlinked mountpoints and unexpected
mounts are refused; foreign files/masks/drop-ins are never removed or overridden
and fstab is never edited. An incomplete/unreadable systemd query fails closed;
the check requires the installed system manager, not a hard-coded search list.
`Names` and `UnitPath` arrays use systemctl v257's shell-quoted framing: the
helper decodes that framing with a nonexecuting standard-library lexer and
preserves literal backslash-x unit filenames. It accepts only canonical v257
serialization in its narrow ASCII path/unit-name domain; aliases, malformed
quoting/escapes and unsupported path encodings still fail closed. Scalar Id and
FragmentPath remain raw scalar comparisons, and DropInPaths must remain empty.
Namespace checks are snapshots under the coordinated project lease; an
uncoordinated privileged unit writer remains outside that guarantee.
Unmounted underlying mountpoints are
root-owned 0700. For only the added disk, QEMU's virtio `discard` and
`write-zeroes` capabilities are disabled, and both the raw parent and nested file
node explicitly use `discard=ignore,detect-zeroes=off`. Mount/formatter
`nodiscard` and raw-parent options alone do not prevent an explicit guest
WRITE_ZEROES request from releasing host blocks during ext4 lazy inode-table
initialization on QEMU6.2. Disabling the capability makes Linux use ordinary
zero-filled writes instead; account for this storage configuration in evaluation
records. The selected QEMU must support both boolean device properties; do not
fall back to permissive flags. Initial complete block reservation and the physical-allocation
start guard remain required. If allocation has fallen, retain the original receipt
and stop for separately reviewed recovery; start never replenishes or formats.
The guest state lives in root-owned private
`/var/lib/agentsfs-eval-disks`. On reboot or reconnect run **`verify` before any
manager/task admission**. The existing common deployment checks ext4 type only;
it does not automatically run this UUID check. Root can write an unmounted root
filesystem despite 0700, so never treat that mode as a root write barrier.

Map only a fresh common `staging.guest_root` below the verified new ext4 mount.
Use the ordinary immutable source/runtime path. Independently budget task work,
the retained **pregrade candidate export** for non-SWE scoring, SDK/cache/image
and log transients, native filesystem history and CRIU images. Retained scoring
continues in the same stopped task environment; this disk does not imply a new
grader container. A 32 GiB disk may support a bounded original 10 GiB TB row plus
its export and stage, subject to measured overhead. 48 GiB is not automatically
a conservative original 20 GiB Marathon envelope. Docker's global root stays on
the original root filesystem, whose old sparse ZFS commitment and reserve remain
independent admission requirements. Larger disk space does not resolve original
128 GiB memory/full100 blockers or establish native recovery/model/score results.

Postboot verify the unchanged root/data/seed identity/order/read-only state,
fixed kernel/modules/tools, existing 9p shares, both old pools and retained native
mounts/session receipts, Docker/QGA, new serial/UUID/mount/free bytes and host
reserve. `check-ready.sh` is a subset of that comparison. If any pool/mount is
missing, stop for inspection; do not recreate/export it. Rollback requires another
idle owned stop, unmount/disable of the new unit after drain, removal of only the
optional profile key, then restart with original devices. **Keep the new image,
receipt and all evidence**; no deletion or original disk format is a rollback.

## Explicit offline disk growth

Capture current host reservations/free space, QEMU argv, guest CPU/memory,
`lsblk -f`, `findmnt`, `df -B1`, Docker root/storage driver, and any ZFS
pool/vdev/parent available/quota properties before choosing a common profile.
Virtual qcow2 size is not host physical free space. A nested file-backed ZFS
vdev consumes its containing filesystem as allocated; its capacity cannot be
added to the parent free space. Keep old readiness snapshots and raw evidence.

After coordinating exclusive idle use of the selected VM, use its ordinary
`stop.sh` and verify shutdown. Then, on the Linux QEMU host:

```bash
VM_DIR=/absolute/instance ./stop.sh
# Inspect the exact selected images while offline, and record the observations.
qemu-img info --output=json --backing-chain /absolute/instance/debian13.qcow2
qemu-img info --output=json --backing-chain /absolute/instance/fs.qcow2
# Persist measured, feasible values in that instance's resource-profile.env.
VM_DIR=/absolute/instance ./grow-disks.sh
VM_DIR=/absolute/instance ./start.sh
```

The wrapper also accepts explicit `QEMU_SYSTEM_DISK_SIZE` /
`QEMU_DATA_DISK_SIZE` environment overrides; `SYSTEM_DISK` / `DATA_DISK` select
the instance filenames. It only grows smaller images and preserves larger
images. Each target must be a separate, caller-owned regular file directly in
the selected instance, without symlinks or hard links. Base-directory files,
foreign paths, local images used as backing files, non-qcow2 data and abnormal
file types are rejected. Do not place shared backing files at these mutable
instance target paths or use them as backing for other instances.

A matching live PID rejects the operation. Missing/stale PID files do not prove
idle: the helper inspects all Linux QEMU processes, arguments, cwd and open FDs
and refuses incomplete process visibility or foreign-instance use of either
target. It traverses local directories explicitly and recognizes qcow2 files by their
header regardless of filename suffix; directory/stat/header-read errors refuse
the operation. Directory symlinks, including the shared kernel build, refer to
separate trees outside this local inventory. The operator must independently
clear known external stopped-instance backing relationships. It checks image
chains and consistency with normal `qemu-img` locking,
then uses normal exclusive resize locking without force sharing. Run with
sufficient `/proc` visibility; do not bypass a guard failure. Each image resize
is independent, so a failure on the second image can leave the first enlarged;
inspect and safely rerun the monotonic operation after resolving the cause.

Image growth does not grow partitions or filesystems. Recheck the guest layout
after starting the **existing kernel**. Only for the confirmed existing ext4
layout (root `/dev/vda1`, whole-device data `/dev/vdb` mounted at `/mnt/fs`):

```bash
sudo growpart /dev/vda 1
sudo resize2fs /dev/vda1
sudo resize2fs /dev/vdb
```

A `growpart` NOCHANGE result is acceptable only after inspection proves the
partition already spans the device. For another layout, stop and use a reviewed
layout-specific operation. Never run `mkfs` to expand an existing filesystem.
An existing CRAB file-vdev, zpool and dataset quota/refquota need a separate
explicitly owned operation after topology inspection; this wrapper does not
expand them. Recheck pool health, parent available space, process-image storage,
underlying physical free space and reservations afterward.

Finally rerun `check-ready.sh`, common setup `--check`, and the existing readiness
capture with a new output path, then inspect actual guest CPU/memory, filesystem
and ZFS available capacity. Resource acceptance needs the original high-resource
task paths and representative native save/restore on the fixed profile.
Source tests, disk growth and a green setup check alone establish no model,
native recovery or official score qualification.

## Monitoring

Watch a running trial with `benchmark/run.sh monitor --run <its run directory>` (`--help` lists the
views); fresh VMs also install `tmux` through `user-data`.

## Kernel Boot Layout

Default boot uses QEMU direct kernel boot:

```text
kernel/latest-build/vmlinuz-<kernelrelease>
kernel/latest-build/initrd.img-<kernelrelease>
root=/dev/vda1 ro console=ttyS0,115200 earlyprintk=ttyS0,115200 consoleblank=0   (row VMs append ROW_KERNEL_APPEND)
```

For custom kernel experiments, apply the patch stack first, then run
`build-kernel.sh` and `start.sh` or `reboot-latest-build.sh`. The build script
copies `../configs/agentsfs/linux/6.12.90-qemu.config` into the Linux tree's
generated `.config` before compiling, builds modules, and generates an initrd.
QEMU uses the generated initrd automatically and exposes the
`org.qemu.guest_agent.0` virtio channel required by `qemu-guest-agent`.

## Files

```text
base/             Debian official base cloud image
debian13.qcow2    20G VM system disk
fs.qcow2          10G VM data disk, mounted inside VM at /mnt/fs
seed.img          cloud-init seed image
user-data         cloud-init user config
meta-data         cloud-init instance metadata
serial.log        QEMU serial log
vm-env.sh         VM file names, port, and runtime defaults
```

`user-data` is the canonical place for VM package dependencies such as `tmux`,
the persistent `/mnt/fs` data-disk mount, the `/mnt/agentfs` and `/mnt/project`
9p mounts, and a system Node.js (24.16.0); the Pi runtime uses its own pinned
Node from `configs/pi/runtime.lock.json`. Provisioning changes
are supported through newly created VM disks; the benchmark runner does not
repair older VM images.
