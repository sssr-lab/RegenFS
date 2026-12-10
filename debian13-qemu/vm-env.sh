#!/usr/bin/env bash

VM_DIR="${VM_DIR:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)}"
_VM_DIR_HASH="$(printf '%s' "$VM_DIR" | md5sum | cut -c1-8)"

VM_NAME="${VM_NAME:-debian13-$_VM_DIR_HASH}"
KERNEL_CURRENT_DIR="${KERNEL_CURRENT_DIR:-kernel/current}"
LATEST_BUILD_LINK="${LATEST_BUILD_LINK:-kernel/latest-build}"
SYSTEM_DISK="${SYSTEM_DISK:-debian13.qcow2}"
DATA_DISK="${DATA_DISK:-fs.qcow2}"
SEED_IMAGE="${SEED_IMAGE:-seed.img}"
PID_FILE="${PID_FILE:-debian13.pid}"
SERIAL_LOG="${SERIAL_LOG:-serial.log}"
PORT_FILE="${PORT_FILE:-port.conf}"
GUEST_USER="${GUEST_USER:-debian}"

_PORT_RANGE_START=2222
_PORT_RANGE_END=2322

allocate_port() {
  if [ -f "$PORT_FILE" ]; then
    GUEST_PORT="$(cat "$PORT_FILE")"
    if ! ss -tlnH "sport = :$GUEST_PORT" | grep -q .; then
      return 0
    fi
    echo "Port $GUEST_PORT (from $PORT_FILE) is in use by another process, reallocating..." >&2
  fi

  local port
  for port in $(seq $_PORT_RANGE_START $_PORT_RANGE_END | shuf); do
    if ! ss -tlnH "sport = :$port" | grep -q .; then
      GUEST_PORT="$port"
      printf '%s\n' "$port" > "$PORT_FILE"
      return 0
    fi
  done
  echo "No free port in range $_PORT_RANGE_START-$_PORT_RANGE_END" >&2
  exit 1
}

load_port() {
  if [ -f "$PORT_FILE" ]; then
    GUEST_PORT="$(cat "$PORT_FILE")"
  else
    GUEST_PORT="${GUEST_PORT:-2222}"
  fi
}

# PID files survive crashes; never act on a reused PID from another process.
vm_pid_matches() {
  local candidate="${1:-}" cmdline state executable
  [[ "$candidate" =~ ^[0-9]+$ ]] || return 1
  [ -r "/proc/$candidate/cmdline" ] || return 1
  state="$(awk '{print $3}' "/proc/$candidate/stat" 2>/dev/null)"
  [ "$state" != Z ] || return 1
  cmdline="$(tr '\0' ' ' < "/proc/$candidate/cmdline")"
  executable="$(head -z -n 1 "/proc/$candidate/cmdline" | tr -d '\0')"
  [ "${executable##*/}" = qemu-system-x86_64 ] || return 1
  if [ "$(readlink -f "/proc/$candidate/cwd" 2>/dev/null || true)" = "$(realpath "$VM_DIR")" ]; then
    return 0
  fi
  # QEMU daemonizes and may chdir to /; sg also restricts /proc/PID/cwd.
  # The name carries debug-threads=on (vCPU threads named "CPU N/KVM" for the
  # host CPU sampler, R5); an older base started without it.
  [[ ( "$cmdline" == *" -name $VM_NAME "* || "$cmdline" == *" -name $VM_NAME,debug-threads=on "* ) &&
     "$cmdline" == *"$(realpath "$VM_DIR")/qga.sock"* ]]
}

wait_guest_ssh() {
  local attempt
  for attempt in $(seq 1 60); do
    if "$SCRIPT_DIR/ssh-vm.sh" -o BatchMode=yes -o ConnectTimeout=3 true >/dev/null 2>&1; then
      return 0
    fi
    sleep 2
  done
  echo "Guest SSH did not become ready; inspect $VM_DIR/$SERIAL_LOG" >&2
  return 1
}

ensure_kvm_access() {
  if [ ! -e /dev/kvm ]; then
    echo "KVM is not available: /dev/kvm does not exist." >&2
    exit 1
  fi
  if [ ! -r /dev/kvm ] || [ ! -w /dev/kvm ]; then
    echo "Cannot access /dev/kvm as $(id -un): $(ls -l /dev/kvm)" >&2
    echo "Current groups: $(id -nG)" >&2
    echo "If you were just added to the kvm group, run 'newgrp kvm' or log out and back in, then retry without sudo." >&2
    exit 1
  fi
}
