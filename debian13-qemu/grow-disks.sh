#!/usr/bin/env bash
# Explicit offline image growth; never changes a guest partition/filesystem.
set -euo pipefail
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
VM_DIR="${VM_DIR:-$SCRIPT_DIR}"
case "${1:-}" in
  -h|--help)
    echo 'Usage: VM_DIR=/owned/instance [SYSTEM_DISK=name DATA_DISK=name] grow-disks.sh'
    echo 'Targets: QEMU_SYSTEM_DISK_SIZE/QEMU_DATA_DISK_SIZE env > instance profile > 20G/10G.'
    echo 'Requires a stopped VM on a Linux host with complete /proc visibility; only grows qcow2 images.'
    exit 0 ;;
esac
[ "$#" -eq 0 ] || { echo 'Unexpected argument; use --help' >&2; exit 2; }
VM_DIR="$(cd "$VM_DIR" && pwd -P)"
cd "$VM_DIR"
. "$SCRIPT_DIR/vm-env.sh"
. "$SCRIPT_DIR/resource-profile.sh"
load_qemu_resource_profile
pid=""
if [ -e "$PID_FILE" ]; then
  [ -f "$PID_FILE" ] && [ -r "$PID_FILE" ] || { echo 'Cannot inspect VM PID file' >&2; exit 1; }
  pid="$(cat "$PID_FILE")"
fi
if vm_pid_matches "$pid"; then
  echo "VM is running (PID $pid); coordinate idle and use stop.sh first" >&2
  exit 1
fi
# A missing/stale PID is not idle proof. Inspect all visible QEMU processes and
# image chains, then let qemu-img use its ordinary exclusive write locking.
exec python3 "$SCRIPT_DIR/grow-disks.py" "$VM_DIR" "$SYSTEM_DISK" "$QEMU_SYSTEM_DISK_SIZE" "$DATA_DISK" "$QEMU_DATA_DISK_SIZE"
