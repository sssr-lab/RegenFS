# Source patches

| Directory | Purpose |
| --- | --- |
| `linux/baseline/` | OverlayFS checkpoint, restore, and stack-switch support |
| `linux/agentsfs/` | RegenFS provenance, sidecar routing, admission, and lifecycle support |
| `branchfs/` | Pinned BranchFS correctness and daemon-lifetime repairs |
| `contextfs/` | Pinned ContextFS Linux I/O and metadata repairs |

Apply the kernel baseline before the RegenFS kernel stack. Each numbered
baseline repair stack is ordered by its `series` file. All patch mail headers
are anonymous; the implementation diffs are preserved.

[DEV.md](../DEV.md) describes kernel setup. The
[baseline setup guide](../baseline/patch-workflow.md) describes native baseline
builds. Historical execution receipts and original development commit messages
are omitted. Qualification must be established in the review environment.
