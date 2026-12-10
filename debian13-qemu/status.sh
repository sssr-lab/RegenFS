#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
VM_DIR="${VM_DIR:-$SCRIPT_DIR}"
cd "$VM_DIR"
VM_DIR="$(pwd)"
. ./vm-env.sh
load_port
case "$VM_DIR" in
  "$HOME") display_dir="~" ;;
  "$HOME"/*) display_dir="~/${VM_DIR#"$HOME"/}" ;;
  *) display_dir="$VM_DIR" ;;
esac

pid_matches_vm_dir() {
  local candidate="$1"
  local cmdline cwd fd target
  cmdline="$(tr '\0' ' ' < "/proc/$candidate/cmdline" 2>/dev/null || true)"
  case "$cmdline" in
    *qemu-system-x86_64*"$VM_NAME"*) ;;
    *) return 1 ;;
  esac

  if vm_pid_matches "$candidate"; then
    return 0
  fi
  cwd="$(readlink -f "/proc/$candidate/cwd" 2>/dev/null || true)"
  if [ "$cwd" = "$VM_DIR" ]; then
    return 0
  fi

  for fd in /proc/"$candidate"/fd/*; do
    target="$(readlink -f "$fd" 2>/dev/null || true)"
    case "$target" in
      "$VM_DIR/$SYSTEM_DISK"|"$VM_DIR/$DATA_DISK"|"$VM_DIR/$SEED_IMAGE"|"$VM_DIR/$SERIAL_LOG")
        return 0
        ;;
    esac
  done

  return 1
}

pid=""
pid_note=""
if [ -e "$PID_FILE" ] && [ ! -r "$PID_FILE" ]; then
  pid_note="PID file exists but is not readable by $(id -un): $(ls -l "$PID_FILE")"
fi
if [ -f "$PID_FILE" ]; then
  pid="$(cat "$PID_FILE" 2>/dev/null || true)"
  if [ -n "$pid" ] && ! pid_matches_vm_dir "$pid"; then
    pid=""
  fi
fi
if [ -z "$pid" ]; then
  for candidate in $(pgrep -f "qemu-system-x86_64 .*$VM_NAME" || true); do
    if pid_matches_vm_dir "$candidate"; then
      pid="$candidate"
      break
    fi
  done
fi
if [ -z "$pid" ] && [ -n "$pid_note" ]; then
  pid="$(pgrep -f "qemu-system-x86_64 .*$VM_NAME" | head -n1 || true)"
  if [ -n "$pid" ]; then
    pid_note="$pid_note; showing matching QEMU process without cwd verification"
  fi
fi

if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
  echo "Debian 13 VM: running"
  echo "PID: $pid"
  if [ -n "$pid_note" ]; then
    echo "Note: $pid_note"
  fi
  ps -p "$pid" -o pid,etime,cmd
  cmdline="$(tr '\0' ' ' < "/proc/$pid/cmdline")"
  if [[ "$cmdline" == *" -kernel "* ]]; then
    if [[ "$cmdline" == *" -initrd "* ]]; then
      echo "Boot mode: explicit -kernel + -initrd"
    else
      echo "Boot mode: explicit -kernel (no initrd)"
    fi
  else
    echo "Boot mode: disk firmware fallback"
  fi
  ss -tlnp 2>/dev/null | grep ":$GUEST_PORT" || true
else
  echo "Debian 13 VM: stopped"
  if [ -n "$pid_note" ]; then
    echo "Note: $pid_note"
  fi
fi

echo
echo "VM directory: $display_dir"
echo "System disk: $display_dir/$SYSTEM_DISK"
echo "Data disk:   $display_dir/$DATA_DISK"
echo "Kernel dir:  $display_dir/$LATEST_BUILD_LINK"
