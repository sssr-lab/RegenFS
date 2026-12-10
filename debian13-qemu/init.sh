#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
VM_DIR="${VM_DIR:-$SCRIPT_DIR}"
VM_DIR="$(cd "$VM_DIR" && pwd -P)"
cd "$VM_DIR"
# External targets must already have the ordinary instance wrappers. Refuse
# before keys, downloads or images rather than producing an unstartable VM.
for instance_file in vm-env.sh resource-profile.sh start.sh stop.sh ssh-vm.sh; do
  if [ ! -f "$VM_DIR/$instance_file" ] || [ -L "$VM_DIR/$instance_file" ] || [ ! -r "$VM_DIR/$instance_file" ] || [ ! -O "$VM_DIR/$instance_file" ]; then
    echo "init requires a prepared instance with owned readable $instance_file; use the existing VM directory or clone-instance.sh" >&2
    exit 1
  fi
done
. "$VM_DIR/vm-env.sh"
. "$SCRIPT_DIR/resource-profile.sh"
load_qemu_resource_profile

HOSTKEY="ssh/debian13-host-ed25519"
BASE_DIR="base"
BASE_IMAGE="$BASE_DIR/debian-13-genericcloud-amd64.qcow2"
. "$SCRIPT_DIR/base-image.conf"

echo "=== RegenFS VM init ==="

# 1. Generate SSH keypair if missing
if [ ! -f "$HOSTKEY" ]; then
  echo "[1/4] Generating SSH keypair..."
  mkdir -p ssh
  ssh-keygen -t ed25519 -f "$HOSTKEY" -N "" -C "agentfs-vm"
  echo "  Key generated: $HOSTKEY"
else
  echo "[1/4] SSH keypair exists, skipping."
fi

# Validate/render before downloads or disk creation; standalone seed rebuilds
# use the same functions without changing this early failure boundary.
. "$SCRIPT_DIR/rebuild-seed.sh"
render_seed_user_data
echo "  Public key rendered into temporary user-data."

# 2. Download base image if missing
if [ ! -f "$BASE_IMAGE" ]; then
  echo "[2/4] Downloading Debian 13 cloud image..."
  mkdir -p "$BASE_DIR"
  curl -fL --retry 3 -o "$BASE_IMAGE.part" "$BASE_URL"
  printf '%s  %s\n' "$BASE_SHA512" "$BASE_IMAGE.part" | sha512sum -c -
  qemu-img check "$BASE_IMAGE.part"
  mv "$BASE_IMAGE.part" "$BASE_IMAGE"
  echo "  Downloaded: $BASE_IMAGE"
else
  echo "[2/4] Base image exists, skipping."
fi
printf '%s  %s\n' "$BASE_SHA512" "$BASE_IMAGE" | sha512sum -c -

# 3. Create VM disks if missing
if [ ! -f "$SYSTEM_DISK" ]; then
  echo "[3/4] Creating system disk (backed by base image)..."
  qemu-img create -f qcow2 -b "$BASE_IMAGE" -F qcow2 "$SYSTEM_DISK" "$QEMU_SYSTEM_DISK_SIZE"
  echo "  Created: $SYSTEM_DISK ($QEMU_SYSTEM_DISK_SIZE, backed by $BASE_IMAGE)"
else
  echo "[3/4] System disk exists, skipping."
fi

if [ ! -f "$DATA_DISK" ]; then
  echo "  Creating data disk..."
  qemu-img create -f qcow2 "$DATA_DISK" "$QEMU_DATA_DISK_SIZE"
  echo "  Created: $DATA_DISK ($QEMU_DATA_DISK_SIZE)"
else
  echo "  Data disk exists, skipping."
fi

# 4. Generate seed.img
echo "[4/4] Rebuilding seed image..."
write_seed_image
echo "  Created: $SEED_IMAGE"

echo ""
echo "=== Init complete ==="
echo "Next steps:"
echo "  1. Build kernel:  ./build-kernel.sh"
echo "  2. Start VM:      ./start.sh"
echo "  3. Connect:       ./ssh-vm.sh"
