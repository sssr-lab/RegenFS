# Kernel Build Flow

Default source tree (`SRC_DIR`), relative to the repository root:

```bash
linux-6.12
```

Prerequisite: `linux-6.12` local `master` equals the pin plus `patches/linux/baseline`
and `patches/linux/agentsfs` (DEV.md, "Kernel development is a separate explicit
operation"). Installing a kernel and `reboot-latest-build.sh` require a separately
authorized idle VM; evaluation bases build the kernel through `vm build` instead.

After editing kernel code, run from the repository root:

```bash
cd debian13-qemu
./build-kernel.sh
./reboot-latest-build.sh
./ssh-vm.sh
uname -r
```

`build-kernel.sh` builds:

```text
vmlinuz-<kernelrelease>
System.map-<kernelrelease>
config-<kernelrelease>
/lib/modules/<kernelrelease>/
initrd.img-<kernelrelease>
```

Artifacts live under:

```text
debian13-qemu/kernel/build-<kernelrelease>/
debian13-qemu/kernel/stage-<kernelrelease>/
debian13-qemu/kernel/latest-build -> build-<kernelrelease>
```

## Do we always need a new initrd?

If only `fs/overlayfs/overlay.ko` changes and the kernel release does not change, initrd is often not strictly required because overlayfs is not needed to mount the VM root filesystem here. But regenerating it is the safer default.

If the kernel release changes, you should regenerate initrd so the booted kernel, `/lib/modules/<kernelrelease>`, and initrd match.

## Headers

For this workflow, kernel modules are built from the repository's `linux-6.12` on the host, then installed into the VM. Full kernel headers are not required inside the VM unless you want to build external modules inside the VM itself. The installed module tree includes the normal `build`/`source` symlinks from `make modules_install`, but those point at the host source tree and are mainly useful for this host-side workflow.
