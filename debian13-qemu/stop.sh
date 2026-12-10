#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
VM_DIR="${VM_DIR:-$SCRIPT_DIR}"
cd "$VM_DIR"
. ./vm-env.sh
force=0
case "${1:-}" in
  '') ;;
  --force) force=1 ;;
  -h|--help)
    echo 'Usage: stop.sh [--force]'
    echo 'Default: guest sync/poweroff, then wait. --force terminates QEMU and can lose guest data.'
    exit 0 ;;
  *) echo "Unknown argument: $1" >&2; exit 2 ;;
esac

if [ -e "$PID_FILE" ] && [ ! -r "$PID_FILE" ]; then
  echo "Cannot read $PID_FILE: $(ls -l "$PID_FILE")" >&2
  echo "This usually means the VM was started with sudo. Run sudo ./stop.sh, or remove/fix the root-owned PID file after stopping the VM." >&2
  exit 1
fi

# logind refuses the poweroff at once ("Call to PowerOff failed: Access denied") while a block inhibitor is
# held, which apt holds during dpkg; asking again seconds later was refused too. The row is already
# exported. Record why, for the log only, then ask PID 1 for the same target logind would have started: it does
# not look at inhibitors, and units still stop and disks still unmount, unlike --force. If this path was taken,
# whatever held the inhibitor ran during the row: see this log before counting the row as clean.
# The start comes from a transient timer two seconds later, so this SSH session ends normally first: started
# at once, the shutdown cut the session and the 2 s grace below took the dropped connection for a failure
# while the guest was powering off.
POWEROFF_REFUSED="{ echo '== poweroff refused; logind state follows' >&2;
  timeout 20 sudo loginctl list-sessions --no-legend >&2;
  timeout 20 sudo systemd-inhibit --list --no-pager >&2;
  timeout 20 pgrep -a 'dpkg|apt|unattended' >&2;
  timeout 20 sudo tail -n 20 /var/log/dpkg.log >&2;
  timeout 20 systemctl is-active systemd-logind dbus polkit >&2;
  timeout 20 sudo journalctl -u systemd-logind -u polkit -n 30 --no-pager >&2; true; };
  sudo systemd-run --quiet --on-active=2 systemctl start --no-block --job-mode=replace-irreversibly poweroff.target"

pid=""
if [ -f "$PID_FILE" ]; then
  pid="$(cat "$PID_FILE" 2>/dev/null || true)"
fi

if vm_pid_matches "$pid"; then
  if [ "$force" = 1 ]; then
    echo "Force-stopping QEMU; guest dirty data may be lost." >&2
    kill "$pid"
  elif ! "$SCRIPT_DIR/ssh-vm.sh" -o BatchMode=yes -o ConnectTimeout=5 \
      "sudo sync && { sudo systemctl poweroff || { $POWEROFF_REFUSED; }; }"; then
    # SSH may disconnect during a successful shutdown. Give it a short grace.
    sleep 2
    if vm_pid_matches "$pid"; then
      echo "Guest poweroff failed. VM remains running; retry when SSH is ready, or explicitly use --force." >&2
      exit 1
    fi
  fi
  # Longer than systemd's 90 s default stop timeout, which a hung unit can
  # use up during poweroff (qemu-guest-agent did in verify25l), plus the final
  # writeback of a 64 GiB guest's dirty pages to a build disk on the share
  # (verify25x reached the read-only remount about 130 s after poweroff.target
  # and QEMU had not exited at 150 s).
  for _ in $(seq 1 600); do
    if ! vm_pid_matches "$pid"; then
      rm -f "$PID_FILE"
      echo "Stopped VM: PID $pid"
      exit 0
    fi
    sleep 1
  done
  echo "Guest has not powered off after 600 seconds; leaving PID file intact." >&2
  exit 1
else
  rm -f "$PID_FILE"
  echo "VM is not running."
fi
