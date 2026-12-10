#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
VM_DIR="${VM_DIR:-$SCRIPT_DIR}"
VM_DIR="$(cd "$VM_DIR" && pwd -P)"
cd "$VM_DIR"
# Read the selected source's persisted environment, rather than a different
# script-adjacent instance. Preserve explicit share overrides across loading it.
clone_agentfs_set="${AGENTFS_DIR+x}"
clone_agentfs_value="${AGENTFS_DIR-}"
clone_project_set="${PROJECT_ROOT+x}"
clone_project_value="${PROJECT_ROOT-}"
if [ -e "$VM_DIR/vm-env.sh" ]; then
  if [ ! -f "$VM_DIR/vm-env.sh" ] || [ -L "$VM_DIR/vm-env.sh" ] || [ ! -r "$VM_DIR/vm-env.sh" ] || [ ! -O "$VM_DIR/vm-env.sh" ]; then
    echo 'Selected instance vm-env.sh must be an owned readable regular file' >&2
    exit 1
  fi
  . "$VM_DIR/vm-env.sh"
else
  . "$SCRIPT_DIR/vm-env.sh"
fi
if [ "$clone_agentfs_set" = x ]; then AGENTFS_DIR="$clone_agentfs_value"; fi
if [ "$clone_project_set" = x ]; then PROJECT_ROOT="$clone_project_value"; fi
. "$SCRIPT_DIR/resource-profile.sh"
load_qemu_resource_profile
if [ -n "${QEMU_EVAL_DISK_SIZE-}" ]; then
  echo 'Clone refuses an enabled additional owned disk; its external path/serial must never be shared.' >&2
  exit 1
fi

usage() {
  cat <<EOF
Usage: $(basename "$0") <target-directory>

Clone this VM instance to a new directory.
Copies system disk and data disk as full copies.
Kernel build is symlinked (shared across instances).

The VM should be stopped before cloning to avoid disk corruption.
EOF
}

if [ $# -lt 1 ] || [ "$1" = "-h" ] || [ "$1" = "--help" ]; then
  usage
  exit 0
fi

TARGET="$(realpath -m "$1")"
if [ -e "$TARGET" ]; then
  echo "Target already exists: $TARGET" >&2
  exit 1
fi

pid=""
if [ -f "$PID_FILE" ]; then
  pid="$(cat "$PID_FILE" 2>/dev/null || true)"
fi
if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
  echo "VM is running (PID $pid). Stop it first: ./stop.sh" >&2
  exit 1
fi

mkdir -p "$TARGET"

echo "Copying system disk..."
cp "$SYSTEM_DISK" "$TARGET/$SYSTEM_DISK"
# Fix backing file path to absolute so it works from any directory
BACKING="$(qemu-img info "$TARGET/$SYSTEM_DISK" 2>/dev/null | sed -n 's/^backing file: \(.*\) (actual.*$/\1/p')"
if [ -n "$BACKING" ]; then
  BACKING_ABS="$(realpath "$BACKING" 2>/dev/null || realpath "$SCRIPT_DIR/$BACKING")"
  qemu-img rebase -u -b "$BACKING_ABS" -F qcow2 "$TARGET/$SYSTEM_DISK"
fi
echo "Copying data disk..."
cp "$DATA_DISK" "$TARGET/$DATA_DISK"

cp seed.img "$TARGET/seed.img"
cp "$SCRIPT_DIR/user-data" "$SCRIPT_DIR/meta-data" "$SCRIPT_DIR/base-image.conf" "$TARGET/"
cp -r ssh "$TARGET/ssh"

for script in vm-env.sh resource-profile.sh resource-profile.env.example init.sh grow-disks.sh grow-disks.py eval-disk.py eval-disk-guest.py start.sh stop.sh status.sh ssh-vm.sh build-kernel.sh reboot-latest-build.sh check-ready.sh rebuild-seed.sh render-user-data.sh clone-instance.sh; do
  [ -f "$SCRIPT_DIR/$script" ] && cp "$SCRIPT_DIR/$script" "$TARGET/$script"
done

# The profile was validated as data above; preserve its instance values, not
# temporary resource environment overrides used while invoking the clone.
if [ -f resource-profile.env ]; then cp resource-profile.env "$TARGET/"; fi
# Keep source shares bound to this source tree when a clone lives elsewhere.
for share_key in AGENTFS_DIR PROJECT_ROOT; do
  case "$share_key" in
    AGENTFS_DIR) share_value="${AGENTFS_DIR:-$SCRIPT_DIR/../agentfs}" ;;
    PROJECT_ROOT) share_value="${PROJECT_ROOT:-$SCRIPT_DIR/..}" ;;
  esac
  share_value="$(realpath -m "$share_value")"
  printf '\nif [ "${%s+x}" != x ]; then\n  %s=%q\nfi\n' "$share_key" "$share_key" "$share_value" >> "$TARGET/vm-env.sh"
done

if [ -d kernel ] && [ -e "$LATEST_BUILD_LINK" ]; then
  mkdir -p "$TARGET/kernel"
  build_real="$(realpath "$LATEST_BUILD_LINK")"
  ln -sfn "$build_real" "$TARGET/$LATEST_BUILD_LINK"
fi

rm -f "$TARGET/$PID_FILE" "$TARGET/$PORT_FILE" "$TARGET/$SERIAL_LOG"

echo "Cloned to: $TARGET"
echo "Start with: cd $TARGET && ./start.sh"
