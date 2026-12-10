# BranchFS repair series

This stack applies to the fixed public BranchFS revision. The `series` file
defines its order. Setup uses the first-party native adapter and an owned build
directory without changing the public source pin.

| Patch | Scope |
| --- | --- |
| 0001 | Preserve owned metadata |
| 0002 | Publish a coherent namespace |
| 0003 | Explicit cross-identity FUSE mount admission |
| 0004 | Record writes to existing files |
| 0005 | Preserve open-file lifetime |
| 0006 | Support hardlinks with session guards |
| 0007 | Propagate directory read errors |
| 0008 | Back off repeated daemon accept errors |
| 0009 | Use the inherited daemon descriptor limit |
| 0010 | Incrementally record namespace changes |
| 0011 | Report a busy unmount rather than waiting indefinitely |

```sh
./benchmark/run.sh setup --systems branchfs
```

The native adapter requests `allow_other` for task/scorer UID switching, while
filesystem permissions continue to apply. Standalone use omits this admission
unless explicitly requested. Source replay is checked by `scripts/apply-patches.py`.
The cross-identity qualification driver is `scripts/qualification/branchfs_cross_uid.py`;
run it only with prepared native dependencies and an owned Linux environment.
The package contains no historical qualification receipts or measured results.
