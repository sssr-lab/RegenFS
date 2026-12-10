#!/usr/bin/env bash
# Host packages only. Invoke with sudo; run the rest of setup as the repo owner.
set -euo pipefail
if [ "$(id -u)" != 0 ]; then
    echo "Run: sudo $0 <repository-owner>" >&2
    exit 1
fi
target_user="${1:-${SUDO_USER:-}}"
[ -n "$target_user" ] && id "$target_user" >/dev/null
apt-get update
DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l apt-get install -y \
    build-essential flex bison bc libssl-dev libelf-dev dwarves cpio zstd \
    rsync curl ca-certificates python3 git openssh-client \
    qemu-system-x86 qemu-utils cloud-image-utils kmod
gpasswd -a "$target_user" kvm
if ! command -v docker >/dev/null; then
    . /etc/os-release
    case "$ID" in ubuntu|debian) ;; *) echo 'Install Docker Engine 28+ for this distribution.' >&2; exit 1 ;; esac
    install -d -m 0755 /etc/apt/keyrings
    curl -fsSL "https://download.docker.com/linux/$ID/gpg" -o /etc/apt/keyrings/docker.asc
    chmod a+r /etc/apt/keyrings/docker.asc
    printf 'deb [arch=%s signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/%s %s stable\n' \
        "$(dpkg --print-architecture)" "$ID" "$VERSION_CODENAME" > /etc/apt/sources.list.d/docker.list
    apt-get update
    DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l apt-get install -y \
        docker-ce docker-ce-cli containerd.io docker-buildx-plugin
    gpasswd -a "$target_user" docker
fi
echo "Host dependencies installed. Use scripts/provision-kernel-vm.sh --provision as $target_user only for authorized idle-VM provisioning."
echo 'Prepare the Pi runtime separately with scripts/setup-environment.sh.'
echo "Verify 'docker info' as $target_user; log in again if Docker group membership was just added."
