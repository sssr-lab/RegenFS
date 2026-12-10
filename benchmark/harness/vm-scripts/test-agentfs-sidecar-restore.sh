#!/bin/bash
# End-to-end generation routing restore on a real ext4-backed OverlayFS mount.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
CONTROLLER="${AGENTFS_SIDECAR_CONTROLLER:-$SCRIPT_DIR/agentfs-sidecar-controller.py}"
MANAGED="${AGENTFS_MANAGED_TOOL:-/mnt/agentfs/scripts/agentfs-managed.py}"
POLICY_BIN="${AGENTFS_POLICY_TOOL:-agentfs-policy}"
CHECKPOINT_BIN="${AGENTFS_CHECKPOINT_BIN:-agentfs-checkpoint}"
RESTORE_BIN="${AGENTFS_RESTORE_BIN:-agentfs-restore}"
BASE="$(mktemp -d /mnt/fs/agentfs-sidecar-restore.XXXXXX)"
CGROUP="/sys/fs/cgroup/agentfs-sidecar-restore-$$"
MNT="$BASE/mnt"
STATE="$BASE/controller"

cleanup() {
    if mountpoint -q "$MNT" 2>/dev/null; then
        umount "$MNT"
    fi
    rmdir "$CGROUP" 2>/dev/null || true
    rm -rf "$BASE"
}
trap cleanup EXIT

if [ "$(id -u)" -ne 0 ]; then
    echo "sidecar restore E2E requires root" >&2
    exit 1
fi
for executable in "$POLICY_BIN" "$CHECKPOINT_BIN" "$RESTORE_BIN"; do
    if ! command -v "$executable" >/dev/null 2>&1; then
        echo "missing E2E executable: $executable" >&2
        exit 1
    fi
done
POLICY_BIN="$(command -v "$POLICY_BIN")"
CHECKPOINT_BIN="$(command -v "$CHECKPOINT_BIN")"
RESTORE_BIN="$(command -v "$RESTORE_BIN")"
for script in "$CONTROLLER" "$MANAGED"; do
    if [ ! -f "$script" ]; then
        echo "missing E2E script: $script" >&2
        exit 1
    fi
done

exec 9>/run/lock/agentfs-benchmark.lock
flock -n 9 || { echo "Another benchmark is active" >&2; exit 75; }
[ "$(stat -fc %T /sys/fs/cgroup)" = cgroup2fs ] || exit 77
mkdir "$CGROUP"

mkdir -p "$BASE/lower" "$BASE/upper" "$BASE/work" \
    "$BASE/sidecar" "$BASE/sidecar_work" "$MNT" "$STATE"
mount -t overlay overlay \
    -o "lowerdir=$BASE/lower,upperdir=$BASE/upper,workdir=$BASE/work,sidecar=$BASE/sidecar,sidecar_workdir=$BASE/sidecar_work" \
    "$MNT"
printf '%s\n' "$BASE/upper" > "$BASE/.agentfs-state"

export AGENTFS_MNT="$MNT"
export AGENTFS_POLICY_TOOL="$POLICY_BIN"
export AGENTFS_DYNAMIC_POLICY=1
export AGENTFS_SIDECAR_CONTROLLER="$CONTROLLER"
export AGENTFS_SIDECAR_CONTROLLER_STATE="$STATE"

# Match the current evidence ABI using real foreground native/foreign writers.
# No Docker image, model API or synthetic summary records are needed.
export AGENTFS_CHECKPOINT_BIN="$CHECKPOINT_BIN"
export AGENTFS_RESTORE_BIN="$RESTORE_BIN"
export PYTHONDONTWRITEBYTECODE=1
python3 "$SCRIPT_DIR/sidecar-restore-e2e.py" "$BASE" "$CGROUP" "$CONTROLLER" "$MANAGED"
