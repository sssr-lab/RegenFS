# ContextFS Linux repair series

This stack applies to the fixed public ContextFS revision, in `series` order:

| Patch | Scope |
| --- | --- |
| 0001 | Enable Linux direct-I/O mmap behavior |
| 0002 | Share live file content across open handles |
| 0003 | Preserve regular-file hardlink identity on Linux |
| 0004 | Record and restore POSIX timestamps on Linux |

```sh
./benchmark/run.sh setup --systems contextfs --contextfs-ebpf on
```

Setup applies the stack inside the submodule and builds in the upstream-ignored
`build-ebpf-on` or `build-ebpf-off` directory. The public Pi extension keeps its
original checkpoint trigger and file/session recovery scope.

`scripts/qualification/contextfs_mmap.py` and
`scripts/qualification/contextfs_cross_fd.py` provide native qualification
drivers. Run them with the prepared ContextFS toolchain on an owned Linux
environment. Source replay and a successful build do not establish native
recovery qualification. Historical run receipts are not included.
