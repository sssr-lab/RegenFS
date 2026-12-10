# Build and test

The artifact runs on Linux x86_64. Native evaluation requires KVM, containers,
and the filesystem-specific prerequisites documented in the
[VM guide](debian13-qemu/README.md). Use Python 3.13. Source pins and package
versions are fixed by [SOURCE-MODULES.json](SOURCE-MODULES.json) and
`configs/pi/runtime.lock.json`.

## Prepare the source

For an unpacked source distribution, first follow the local Git snapshot and
submodule registration commands in [README.md](README.md). Then run:

```sh
umask 022
./start.sh
```

This initializes missing public sources without installing Git hooks or
changing an initialized dependency checkout.

## Prepare dependencies

On a Linux host, an administrator can install the documented host prerequisites
with `sudo ./scripts/install-host-deps.sh "$USER"`. Prepare the selected runtime:

```sh
./scripts/setup-environment.sh --systems nocp
./scripts/setup-environment.sh --check
```

Normal setup builds the fixed Pi source and exact Goal dependency. It does not
build or install a kernel, reboot a VM, or install global packages. Runtime
commands inspect prepared dependencies and do not install them during a run.
The fixed dependency and cache format is documented in [configs/pi/README.md](configs/pi/README.md).

Native method setup is explicit:

```sh
./benchmark/run.sh setup --systems branchfs
./benchmark/run.sh setup --systems contextfs --contextfs-ebpf on
./benchmark/run.sh setup --systems agentsfs,deltafs-core
```

BranchFS needs Cargo; ContextFS needs CMake and its selected eBPF toolchain.
These commands apply the included repair series to the pinned public sources
and publish ready paths only after successful setup.

## Run offline tests

```sh
./scripts/setup-environment.sh --preflight
./benchmark/run.sh test --systems nocp --level unit
```

For individual suites:

```sh
python3 -m unittest discover -s scripts/tests
python3 -m unittest discover -s benchmark/tasks/tests
python3 -m unittest discover -s benchmark/harness/tests
python3 -m unittest discover -s benchmark/harness/tests/pi
```

Some tests require prepared public task archives or the source-built Pi worker;
they report a skip when those dependencies are absent. Plot tests need
`plots/requirements.txt`; the SWE preparation tests need the pinned packages in
`configs/pi/evaluation/swe-runtime.requirements.lock`. Native kernel, CRIU, ZFS,
and container acceptance requires the corresponding Linux environment.

## Build the kernel

On a prepared Linux/KVM host, apply both kernel stacks in order:

```sh
python3 scripts/apply-patches.py linux-6.12 \
  "$(git ls-tree HEAD linux-6.12 | awk '{print $3}')" master \
  patches/linux/baseline patches/linux/agentsfs --require-head
```

The VM build uses `configs/agentsfs/linux/6.12.90-qemu.config` and builds in the
kernel checkout. The [VM guide](debian13-qemu/README.md) describes explicit
build, installation, and boot commands. Kernel regression scripts live in
`agentfs/tests/kernel/`; run them inside the prepared RegenFS VM.

See [usage.md](usage.md) for fresh evaluation and reporting, and the
[implementation guide](docs/pi-harness-implementation.md) for runtime contracts.
