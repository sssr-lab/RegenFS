#!/usr/bin/env bash
# Explicit idle-VM kernel deployment. Never called by normal Pi setup or hooks.
set -euo pipefail
PROJECT_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_ROOT"
case "${1:-}" in
    --provision) shift ;;
    -h|--help|'')
        echo 'Usage: scripts/provision-kernel-vm.sh --provision'
        echo 'Explicitly stops/provisions the VM, builds and installs the kernel/tools, reboots and runs native mechanism tests.'
        echo 'Requires an authorized idle Linux x86-64/KVM host. Does not build any agent runtime.'
        exit 0 ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
esac
[ "$#" = 0 ] || { echo 'Unexpected provisioning arguments.' >&2; exit 2; }
[ "$(id -u)" != 0 ] || { echo 'Run as the repository owner, not root.' >&2; exit 1; }
[ "$(uname -s)" = Linux ] && [ "$(uname -m)" = x86_64 ] || {
    echo 'Kernel VM provisioning requires Linux x86-64.' >&2; exit 1;
}
missing=()
for command in git python3 gcc make flex bison bc pahole cpio zstd rsync curl \
    qemu-system-x86_64 qemu-img cloud-localds ssh depmod docker; do
    command -v "$command" >/dev/null || missing+=("$command")
done
[ "${#missing[@]}" = 0 ] || { echo "Missing host commands: ${missing[*]}" >&2; exit 1; }
docker info >/dev/null
docker_version="$(docker version --format '{{.Client.Version}}')"
[ "${docker_version%%.*}" -ge 28 ] || { echo 'Docker Engine 28+ is required.' >&2; exit 1; }
[ -e /dev/kvm ] || { echo 'KVM unavailable.' >&2; exit 1; }
if ! { [ -r /dev/kvm ] && [ -w /dev/kvm ]; } && ! id -nG "$(id -un)" | tr ' ' '\n' | grep -qx kvm; then
    echo 'Repository owner needs KVM access; configure it explicitly before provisioning.' >&2
    exit 1
fi
if [ ! -e linux-6.12/.git ]; then
    git submodule update --init --depth 1 -- linux-6.12
fi
base="$(git ls-files --stage -- linux-6.12 | awk '{print $2}')"
python3 scripts/apply-patches.py linux-6.12 "$base" master patches/linux/baseline patches/linux/agentsfs

debian13-qemu/stop.sh
debian13-qemu/init.sh
export JOBS="${JOBS:-$(nproc)}"
debian13-qemu/build-kernel.sh --build-only
debian13-qemu/start.sh
(
    cd debian13-qemu
    SCRIPT_DIR="$PWD"
    . ./vm-env.sh
    wait_guest_ssh
    ./ssh-vm.sh 'cloud-init status --wait'
    ./build-kernel.sh --install-only "$(cat kernel/latest-build/kernelrelease)"
    ./ssh-vm.sh 'sudo bash -s' <<'GUEST'
set -euo pipefail
mkdir -p /mnt/fs/agentfs-tools-build
cp /mnt/agentfs/tools/*.c /mnt/agentfs/tools/Makefile /mnt/fs/agentfs-tools-build/
make -C /mnt/fs/agentfs-tools-build
make -C /mnt/fs/agentfs-tools-build install
sync
GUEST
    ./reboot-latest-build.sh
    ./check-ready.sh
    ./ssh-vm.sh 'sudo bash /mnt/agentfs/scripts/test-checkpoint.sh'
    ./ssh-vm.sh 'sudo bash /mnt/project/benchmark/harness/vm-scripts/test-agentfs-sidecar-restore.sh'
)
echo 'Kernel/VM mechanism deployment complete. Prepare the fixed Pi runtime separately.'
