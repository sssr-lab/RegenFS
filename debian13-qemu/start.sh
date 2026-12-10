#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
VM_DIR="${VM_DIR:-$SCRIPT_DIR}"
cd "$VM_DIR"
. ./vm-env.sh

. "$SCRIPT_DIR/resource-profile.sh"
load_qemu_resource_profile

if [ -e "$PID_FILE" ] && [ ! -w "$PID_FILE" ]; then
  echo "Cannot update $PID_FILE: $(ls -l "$PID_FILE")" >&2
  echo "This usually means the VM was started with sudo. Stop it with sudo or fix ownership before starting as $(id -un)." >&2
  exit 1
fi

pid=""
if [ -f "$PID_FILE" ]; then
  pid="$(cat "$PID_FILE" 2>/dev/null || true)"
fi

if vm_pid_matches "$pid"; then
  load_port
  echo "VM already running: PID $pid, SSH port $GUEST_PORT"
  if [ -n "${QEMU_EVAL_DISK_SIZE-}" ]; then
    echo "Additional disk configuration requires a coordinated restart; no attachment was changed."
  fi
else
  EVAL_DISK_ARGS=()
  if [ -n "${QEMU_EVAL_DISK_SIZE-}" ]; then
    # Two complete JSON arguments preserve commas/spaces without shell parsing.
    # This is validation only: creation and guest initialization are explicit.
    eval_json="$(python3 "$SCRIPT_DIR/eval-disk.py" arguments \
      --vm-dir "$(pwd -P)" --size "$QEMU_EVAL_DISK_SIZE" \
      --exclude "$SYSTEM_DISK" --exclude "$DATA_DISK" --exclude "$SEED_IMAGE")"
    EVAL_DISK_ARGS=(-blockdev "${eval_json%%$'\n'*}" -device "${eval_json#*$'\n'}")
  fi
  # Apply a newly granted kvm group to this invocation without requiring sudo.
  if [ -e /dev/kvm ] && { [ ! -r /dev/kvm ] || [ ! -w /dev/kvm ]; } && \
      id -nG "$(id -un)" | tr ' ' '\n' | grep -qx kvm; then
    exec sg kvm -c "$(printf '%q ' "$SCRIPT_DIR/start.sh" "$@")"
  fi
  ensure_kvm_access
  allocate_port

  latest="$LATEST_BUILD_LINK"
  if [ ! -e "$latest" ]; then
    echo "No latest build found. Run ./build-kernel.sh first." >&2
    exit 1
  fi
  build_dir="$latest"
  krel="$(cat "$build_dir/kernelrelease")"
  QGA_SOCKET="$VM_DIR/qga.sock"
  rm -f "$QGA_SOCKET"

  INITRD_ARGS=()
  if [ -f "$build_dir/initrd.img-$krel" ]; then
    INITRD_ARGS=(-initrd "$build_dir/initrd.img-$krel")
  fi

  VIRTFS_ARGS=""
  AGENTFS_DIR="${AGENTFS_DIR:-$SCRIPT_DIR/../agentfs}"
  if [ -d "$AGENTFS_DIR" ]; then
    VIRTFS_ARGS="-virtfs local,path=$AGENTFS_DIR,mount_tag=agentfs,security_model=none,id=agentfs"
  fi
  PROJECT_ROOT="${PROJECT_ROOT:-$SCRIPT_DIR/..}"
  if [ -d "$PROJECT_ROOT" ]; then
    case "${PROJECT_READONLY:-0}" in
      0) project_readonly="" ;;
      1) project_readonly=",readonly=on" ;;
      *) echo 'PROJECT_READONLY must be 0 or 1' >&2; exit 2 ;;
    esac
    VIRTFS_ARGS="$VIRTFS_ARGS -virtfs local,path=$PROJECT_ROOT,mount_tag=project,security_model=none,id=project$project_readonly"
  fi

  # The legacy data disk remains qcow2 unless a disposable trial explicitly
  # selects its owned raw measurement disk and stable guest-visible serial.
  DATA_DISK_FORMAT="${DATA_DISK_FORMAT:-qcow2}"
  case "$DATA_DISK_FORMAT" in
    qcow2|raw) ;;
    *) echo "DATA_DISK_FORMAT must be qcow2 or raw" >&2; exit 2 ;;
  esac
  # A disposable build VM may set DISK_CACHE=unsafe: guest flushes then stay in
  # the host page cache, so a network-share build disk is not paced by commits.
  case "${DISK_CACHE:-}" in
    ''|unsafe) ;;
    *) echo "DISK_CACHE must be empty or unsafe" >&2; exit 2 ;;
  esac
  CACHE="${DISK_CACHE:+,cache=$DISK_CACHE}"
  SYSTEM_DISK_ARGS=(-drive "file=$SYSTEM_DISK,if=virtio,format=qcow2$CACHE")
  DATA_DISK_ARGS=(-drive "file=$DATA_DISK,if=virtio,format=$DATA_DISK_FORMAT$CACHE")
  SEED_IMAGE_ARGS=(-drive "file=$SEED_IMAGE,if=virtio,format=raw,readonly=on")
  if [ "$DATA_DISK_FORMAT" = raw ] || [ -n "${DATA_DISK_SERIAL:-}" ]; then
    if [ -n "${DATA_DISK_SERIAL:-}" ]; then
      [[ "$DATA_DISK_SERIAL" =~ ^[A-Za-z0-9_-]+$ ]] || { echo 'Invalid DATA_DISK_SERIAL' >&2; exit 2; }
    fi
    # Mixing an explicit work device with legacy if=virtio drives makes QEMU
    # enumerate work first. Keep all three explicit, in root/work/seed order.
    SYSTEM_DISK_ARGS=(-drive "file=$SYSTEM_DISK,if=none,id=afs_system,format=qcow2"
                      -device "virtio-blk-pci,drive=afs_system")
    data_json="$(python3 -c 'import json,sys; print(json.dumps({"driver":sys.argv[2],"node-name":"afs_data","discard":"ignore","detect-zeroes":"off","file":{"driver":"file","filename":sys.argv[1],"locking":"on","discard":"ignore","detect-zeroes":"off"}}))' "$DATA_DISK" "$DATA_DISK_FORMAT")"
    data_device="virtio-blk-pci,drive=afs_data,discard=off,write-zeroes=off"
    if [ -n "${DATA_DISK_SERIAL:-}" ]; then
      data_device="virtio-blk-pci,drive=afs_data,serial=$DATA_DISK_SERIAL,discard=off,write-zeroes=off"
    fi
    DATA_DISK_ARGS=(-blockdev "$data_json" -device "$data_device")
    SEED_IMAGE_ARGS=(-drive "file=$SEED_IMAGE,if=none,id=afs_seed,format=raw,readonly=on"
                     -device "virtio-blk-pci,drive=afs_seed")
  fi

  KERNEL_APPEND="root=/dev/vda1 ro console=ttyS0,115200 earlyprintk=ttyS0,115200 consoleblank=0"
  # A row VM appends its own arguments (experiment-vm.py ROW_KERNEL_APPEND); a build VM appends none.
  if [ -n "${ROW_KERNEL_APPEND:-}" ]; then
    KERNEL_APPEND="$KERNEL_APPEND $ROW_KERNEL_APPEND"
  fi
  echo "Kernel command line: $KERNEL_APPEND"

  qemu-system-x86_64 \
    -name "$VM_NAME,debug-threads=on" \
    -machine accel=kvm,type=q35 \
    -cpu host \
    -smp "$QEMU_CPUS" \
    -m "$QEMU_MEMORY_MB" \
    -kernel "$build_dir/vmlinuz-$krel" \
    "${INITRD_ARGS[@]}" \
    -append "$KERNEL_APPEND" \
    "${SYSTEM_DISK_ARGS[@]}" \
    "${DATA_DISK_ARGS[@]}" \
    "${SEED_IMAGE_ARGS[@]}" \
    "${EVAL_DISK_ARGS[@]}" \
    -nic user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:"$GUEST_PORT"-:22 \
    -chardev socket,path="$QGA_SOCKET",server=on,wait=off,id=qga0 \
    -device virtio-serial-pci \
    -device virtserialport,chardev=qga0,name=org.qemu.guest_agent.0 \
    $VIRTFS_ARGS \
    -display none \
    -daemonize \
    -pidfile "$PID_FILE" \
    -serial file:"$SERIAL_LOG"
  sleep 2
  echo "VM started: PID $(cat "$PID_FILE"), SSH port $GUEST_PORT, kernel $krel, cpus $QEMU_CPUS, memory ${QEMU_MEMORY_MB}MB"
fi

echo
echo "SSH: ssh -p $GUEST_PORT $GUEST_USER@127.0.0.1"
echo "Or:  ./ssh-vm.sh"
