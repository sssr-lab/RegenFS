#!/usr/bin/env bash
# Explicit one-time dependency provisioning, never invoked by run/status/finish.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo 'Fresh base provisioning requires root in the new guest.' >&2; exit 1; }
[ "$#" -ge 1 ] && [ "$#" -le 2 ] || { echo 'Usage: bootstrap-experiment-guest.sh KERNELRELEASE [--inspect-system-prerequisites]' >&2; exit 2; }
krel="$1"
[ "$(uname -r)" = "$krel" ] || { echo 'Fresh guest kernel differs from built pin.' >&2; exit 1; }
cd /opt/agentsfs
inspect_system_prerequisites() {
  local prerequisite version
  for prerequisite in gcc make flex bison bc cpio zstd rsync pkg-config clang llvm-config bpftool \
      python3 cmake cargo rustc criu runc dkms zfs zpool docker; do
    command -v "$prerequisite" >/dev/null || { echo "Missing prepared system prerequisite: $prerequisite" >&2; return 1; }
  done
  pkg-config --exists fuse3 libbpf libelf zlib
  python3 -I -B -c 'import yaml,venv'
  docker info >/dev/null
  version="$(docker version --format '{{.Client.Version}}')"
  [ "${version%%.*}" -ge 28 ]
  [ -d /sys/module/zfs ]
  zfs version
  # The build proxy address prepare_batch hands to the task image builds.
  [ "$(ip -4 -o addr show docker0 | awk '{print $4}')" = 172.17.0.1/16 ]
  curl -fsS -o /dev/null http://172.17.0.1:3142/acng-report.html
}

install_system_prerequisites() {
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
# Debian ZFS is in contrib. This explicit bootstrap is the only package installer.
. /etc/os-release
[ "$ID" = debian ] && [ "$VERSION_CODENAME" = trixie ]
printf '%s\n' 'deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] https://deb.debian.org/debian trixie main contrib' > /etc/apt/sources.list.d/agentsfs-zfs.list
apt-get update
# CRAB prerequisites follow its pinned install-ubuntu.sh; its installer is
# Ubuntu-only and creates a global pool, so the disposable path installs only
# its dependencies here. PyYAML is CRAB pyproject.toml's sole runtime dependency.
apt-get install -y --no-install-recommends \
  build-essential flex bison bc libssl-dev libelf-dev dwarves cpio zstd rsync \
  pkg-config clang llvm bpftool libbpf-dev zlib1g-dev python3 python3-dev python3-pip \
  python3-venv python3-yaml cmake libfuse3-dev fuse3 cargo rustc criu runc \
  dkms zfs-dkms zfsutils-linux time jq unzip xz-utils apt-cacher-ng
# Task image builds get this cache as their http proxy (prepare-task-image.py):
# apt verifies every package against the signed indexes whichever mirror serves
# it. A nearer Ubuntu mirror may be listed before the official archive when the
# archive is slow from the experiment host; the official archive is always kept
# as the last backend, and the cache retries a download more often before
# failing it. The Debian cache uses the official archive.
printf '%s\n' 'http://archive.ubuntu.com/ubuntu/' > /etc/apt-cacher-ng/backends_ubuntu
printf '%s\n' 'http://deb.debian.org/debian/' > /etc/apt-cacher-ng/backends_debian
printf '%s\n' 'DlMaxRetries: 20' > /etc/apt-cacher-ng/zz_agentsfs.conf
systemctl enable --now apt-cacher-ng
systemctl restart apt-cacher-ng
# Use the existing official Docker installation policy (Docker Engine 28+).
install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc
chmod a+r /etc/apt/keyrings/docker.asc
printf 'deb [arch=%s signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian trixie stable\n' \
  "$(dpkg --print-architecture)" > /etc/apt/sources.list.d/docker.list
apt-get update
apt-get install -y --no-install-recommends docker-ce docker-ce-cli containerd.io docker-buildx-plugin
systemctl enable --now docker
docker info >/dev/null
version="$(docker version --format '{{.Client.Version}}')"
[ "${version%%.*}" -ge 28 ]
# Headers were produced from the exact isolated configured kernel build. DKMS
# must build for this kernel, with no fallback to the distribution kernel.
dkms autoinstall -k "$krel"
modprobe zfs
}

prepare_userspace() {
./scripts/setup-environment.sh --systems nocp,agentsfs,contextfs,branchfs,deltafs-core
./scripts/setup-environment.sh --check
# The CRAB common CLI also needs an image/dataset configuration. Build only its
# normal package here; the explicit batch hook prepares each task environment.
python3 - <<'PYCRAB'
import json, pathlib, sys
sys.path.insert(0, str(pathlib.Path('benchmark/harness').resolve()))
from methods.crab import setup
from native_environment import native_toolchain
receipt = dict(package=setup(pathlib.Path.cwd()), toolchain=native_toolchain())
pathlib.Path('/var/tmp/agentsfs-crab-package.json').write_text(json.dumps(receipt, indent=2) + '\n')
PYCRAB
python3 -I -B scripts/original-graders.py prepare --suite swe-bench-verified --fresh
python3 debian13-qemu/experiment-guest-init.py prepare-fresh-base
mv /var/tmp/agentsfs-crab-package.json /usr/local/lib/agentsfs-experiment/crab-package.json
# Captured package versions are evidence; they do not change any repo pin.
dpkg-query -W -f='${Package}\t${Version}\n' > /usr/local/lib/agentsfs-experiment/packages.tsv
}

case "${2:-}" in
  "") install_system_prerequisites; inspect_system_prerequisites; prepare_userspace ;;
  --inspect-system-prerequisites) inspect_system_prerequisites ;;
  *) echo "Unknown preparation mode" >&2; exit 2 ;;
esac
