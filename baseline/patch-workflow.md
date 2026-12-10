# Prepare pinned baseline patches

The public source revisions are fixed in `SOURCE-MODULES.json` and
`configs/pi/runtime.lock.json`. BranchFS and ContextFS receive the included
repair stacks; CRAB and DeltaBox remain at their public revisions.

```sh
./benchmark/run.sh setup --systems branchfs
./benchmark/run.sh setup --systems contextfs --contextfs-ebpf on
```

Setup verifies that a checkout is the pin plus an allowed prefix of its series,
applies remaining patches on the local `agentsfs-series` branch, and builds in
the upstream-ignored build directory. It refuses unrelated local changes and
publishes selected ready paths only after success. Normal runs inspect the
prepared source and do not install or patch dependencies.

For read-only series verification after source initialization:

```sh
python3 scripts/apply-patches.py baseline/branchfs <public-pin> agentsfs-series \
  --series patches/branchfs --check
python3 scripts/apply-patches.py baseline/contextfs <public-pin> agentsfs-series \
  --series patches/contextfs --check
```

See the [BranchFS stack](../patches/branchfs/README.md) and
[ContextFS stack](../patches/contextfs/README.md) for the repair scopes.
Kernel patch preparation is described in [DEV.md](../DEV.md).
