# Baseline sources

Four external projects are pinned here alongside the first-party DeltaFS
baseline. All are reached through the first-party Pi bridge with the common
entry point `benchmark/run.sh`.

| Directory | Source | Pinned commit | Method boundary |
|---|---|---|---|
| [branchfs](branchfs) | external submodule | `a4b6592d31aacb4d2f94d0c80f43d47d38063fa9` | export from the approved pinned-patched checkout; the original checkout is unchanged |
| [contextfs](contextfs) | external submodule | `5daff08f620cfcd04384e16f5fe34829a874bba9` | original public extension; filesystem and public-session recovery |
| [crab](crab) | external submodule | `9607d61a41dc44358cf078c4b438bfd971c8ee9d` | original Inspector/scheduler/gate; filesystem and process recovery |
| [deltabox](deltabox) | external submodule | `7bf5dd3787b350c0b424d0d4499e9a02f42a0544` | pinned page and paper sources, not a runnable system |
| [deltafs](deltafs) | first-party | recorded with the RegenFS sources | DeltaFS, the OverlayFS layered-checkpoint filesystem |

`baseline/deltafs` implements DeltaFS, the OverlayFS layered-checkpoint
filesystem described in the DeltaBox paper; `baseline/deltabox` pins the public
DeltaBox material for reference.

Machine-readable provenance is in [manifest.json](manifest.json). External
sources, gitlinks, registration and pinned revisions stay as recorded; required
repairs are limited to the first-party harness/bridge and DeltaFS. The existing
BranchFS patch is applied through the [approved workflow](patch-workflow.md).

From the repository root, initialize and check the pinned sources:

```sh
git submodule update --init -- baseline/branchfs baseline/contextfs baseline/crab baseline/deltabox
python3 baseline/verify-sources.py
```

A source check does not establish native, real-model, scoring or formal
qualification. Each method keeps its own checkpoint trigger and recovery
scope; shared permissions, budgets, resources, the original scorer,
Goal/verifier and collection rules are identical, and failures and unsupported
states are preserved. This source distribution contains no historical
experiment results; new results are generated in the reviewer's environment.
