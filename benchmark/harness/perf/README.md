# AgentFS kernel phase-timing harness

`agentfs_perf.py` measures the mutation-evidence hot path with tracefs kprobes.
It exercises exact-file and aggregated-subtree populations, captures phase
latencies and traced-write throughput, times evidence exports, and writes the
same run as both JSON and Markdown.

The probes are tied to a specific compiled `vmlinux`. The harness derives every
offset from the supplied image and matching kernel source at startup. It rejects
source newer than the image, any disassembler freshness diagnostic, and a GNU
build ID that differs from the running kernel's `/sys/kernel/notes`. It has no
hard-coded offset table or manual offset override. Ambiguous disassembly or a
missing semantic landmark stops the run before tracefs is changed.

## Prerequisites

- A built, booted AgentFS kernel that matches the supplied uncompressed
  `vmlinux` with DWARF line information and kernel source tree. The repository
  build leaves `vmlinux` at the root of `linux-6.12/`.
- Root in the guest, an idle AgentFS VM, and no concurrent AgentFS performance
  run. The harness uses a per-run dynamic event group and a dedicated tracefs
  instance; it does not stop global tracing or clear the global trace buffer.
- tracefs mounted at `/sys/kernel/tracing`, with writable `dynamic_events`,
  `trace`, and `tracing_on` files.
- A unified cgroup v2 hierarchy mounted at `/sys/fs/cgroup`.
- Python 3, `objdump`, `readelf`, mount/umount, the current OverlayFS
  implementation, readable `/sys/kernel/notes`, and the ABI fixture
  `agentfs/tests/kernel/agentfs-test-api.py`.
- A writable ext4 work/output location. `/mnt/fs` is the normal VM location;
  do not put measurement state in the source tree or measured benchmark
  workspace.

Kprobes and text trace export add measurement overhead. Use the results for
controlled comparisons with the same VM, kernel configuration, workload
matrix, and sampling settings; they are not an uninstrumented production SLA.

## Build, deploy, and run

Only with a separately authorized idle VM, and with `linux-6.12` local `master`
at the pin plus both patch stacks (DEV.md, "Kernel development is a separate
explicit operation"), build and deploy the kernel first, from the host repository
root:

```bash
debian13-qemu/build-kernel.sh
debian13-qemu/reboot-latest-build.sh
```

Then run the harness inside the guest. The default matrix is
`0,1,16,128,1024,4096,8192` records for both `exact` and `subtree` layouts, with
101 traced writes per hot-path cell:

```bash
sudo python3 /mnt/project/benchmark/harness/perf/agentfs_perf.py \
  --label current-indexed-evidence \
  --kernel-tree /mnt/project/linux-6.12 \
  --vmlinux /mnt/project/linux-6.12/vmlinux \
  --output-prefix /mnt/fs/agentfs-perf/current-indexed-evidence
```

For a bounded smoke run, select a smaller declarative matrix:

```bash
sudo python3 /mnt/project/benchmark/harness/perf/agentfs_perf.py \
  --label smoke \
  --kernel-tree /mnt/project/linux-6.12 \
  --vmlinux /mnt/project/linux-6.12/vmlinux \
  --layouts exact,subtree \
  --populations 0,16 \
  --samples 11 \
  --output-prefix /mnt/fs/agentfs-perf/smoke
```

`--tracefs`, `--cgroup-root`, `--work-root`, `--objdump`, `--readelf`, and
`--running-kernel-notes` parameterize nonstandard environments. `--kernel-tree`
and `--vmlinux` are required so the measurement cannot silently use a repository
guess or stale build artifact.

## Regeneration flow

1. With the prerequisites above, build the current checkout with `debian13-qemu/build-kernel.sh` so
   `linux-6.12/vmlinux` and the deployed kernel come from the same build.
2. Reboot with `debian13-qemu/reboot-latest-build.sh` and confirm the guest is
   ready. The harness verifies the supplied image's GNU build ID against the
   booted kernel; release-name equality alone is not accepted.
3. Run the complete matrix in an otherwise idle guest with explicit label,
   kernel tree, `vmlinux`, and output prefix.
4. Retain the JSON, Markdown, and completion marker together. The JSON records
   the resolved `vmlinux` and source paths, SHA-256 checksums, source/image
   mtimes, matching image/runtime GNU build IDs, exact derived offsets, sampling
   count, expanded workload matrix, and every result distribution.
5. When comparing builds, keep VM CPU/memory, data disk, kernel config,
   layouts, populations, and sample counts fixed. Record any deviation in the
   report instead of backfilling incomparable measurements.

## Output format

For `--output-prefix /path/run`, the harness writes both payloads first,
publishes each through an atomic rename, and publishes the checksum marker last:

- `/path/run.json`: schema version, label/time, kernel/build identity, vmlinux
  identity and probe offsets, matrix data, per-cell allocations and throughput,
  all six phase distributions, single-page export distributions, full-export
  distributions, and export shapes.
- `/path/run.md`: build/probe metadata and a compact per-cell table of hit
  median/p95/p99/max, miss median, full-export median, and traced writes/second.
- `/path/run.complete.json`: the two payload filenames and their SHA-256 hashes.
  Treat a missing marker or hash mismatch as an incomplete output pair.
