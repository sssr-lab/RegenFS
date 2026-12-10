#!/usr/bin/env bash
# Validate a provisioned guest. Never repair or reset a benchmark workspace.
set -euo pipefail
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"
. ./vm-env.sh
wait_guest_ssh
expected="$(cat "$LATEST_BUILD_LINK/kernelrelease")"
./ssh-vm.sh "EXPECTED_KERNEL=$(printf '%q' "$expected") sudo --preserve-env=EXPECTED_KERNEL bash -s" <<'GUEST'
set -euo pipefail
export PATH=/usr/local/bin:/usr/sbin:/sbin:$PATH
cloud-init status --wait
test "$(uname -r)" = "$EXPECTED_KERNEL"
test -d "/lib/modules/$EXPECTED_KERNEL"
for spec in /mnt/fs:ext4 /mnt/agentfs:9p /mnt/project:9p; do
    mount_path="${spec%:*}"
    expected_fs="${spec#*:}"
    test "$(findmnt -rn -M "$mount_path" -o FSTYPE)" = "$expected_fs"
done
node -e 'const [a,b]=process.versions.node.split(".").map(Number); if(a<22 || (a===22 && b<19)) process.exit(1)'
systemctl is-active --quiet docker qemu-guest-agent
docker info --format 'Docker {{.ServerVersion}}, storage {{.Driver}}'
for tool in agentfs-checkpoint agentfs-restore agentfs-policy; do
    command -v "$tool"
done
printf 'Guest ready: kernel %s; Node %s; ext4 and 9p mounts available\n' "$(uname -r)" "$(node --version)"
GUEST
