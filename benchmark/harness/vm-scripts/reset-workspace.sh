#!/bin/bash
# reset-workspace.sh — Reset overlay to a clean state between workload runs.
# Runs inside QEMU VM with modified kernel.
set -euo pipefail

AGENTFS_BASE="${AGENTFS_BASE:-/mnt/fs/workspace}"
AGENTFS_MNT="${AGENTFS_MNT:-/mnt/overlay}"
AGENTFS_STATE="${AGENTFS_BASE}/.agentfs-state"
AGENTFS_RESET_MOUNT="${AGENTFS_RESET_MOUNT:-1}"
if [[ -v AGENTFS_DYNAMIC_POLICY_MODE ]]; then
    AGENTFS_DYNAMIC_POLICY_MODE="${AGENTFS_DYNAMIC_POLICY_MODE,,}"
    case "$AGENTFS_DYNAMIC_POLICY_MODE" in
        persistent|observe|dynamic) ;;
        *)
            echo "AGENTFS_DYNAMIC_POLICY_MODE must be persistent, observe, or dynamic" >&2
            exit 2
            ;;
    esac
else
    case "${AGENTFS_DYNAMIC_POLICY:-0}" in
        1) AGENTFS_DYNAMIC_POLICY_MODE=dynamic ;;
        *) AGENTFS_DYNAMIC_POLICY_MODE=persistent ;;
    esac
fi
case "$AGENTFS_DYNAMIC_POLICY_MODE" in
    persistent) AGENTFS_DYNAMIC_POLICY=0 ;;
    observe|dynamic) AGENTFS_DYNAMIC_POLICY=1 ;;
esac
export AGENTFS_DYNAMIC_POLICY_MODE AGENTFS_DYNAMIC_POLICY

echo "[reset] Tearing down workspace..."

for name in app workspace reference dev_tests logs; do
    path="/$name"
    if mountpoint -q "$path" 2>/dev/null; then
        umount -l "$path" 2>/dev/null || umount "$path" 2>/dev/null || true
    fi
    if [ -L "$path" ]; then
        target="$(readlink -f "$path" 2>/dev/null || true)"
        case "$target" in
            "$AGENTFS_MNT"/*|"$AGENTFS_BASE"/*)
                rm -f "$path"
                ;;
        esac
    fi
done

# Unmount overlay if mounted
if mountpoint -q "$AGENTFS_MNT" 2>/dev/null; then
    # Kill any processes using the mount
    fuser -km "$AGENTFS_MNT" 2>/dev/null || true
    sleep 0.5
    umount -l "$AGENTFS_MNT" 2>/dev/null || umount "$AGENTFS_MNT"
fi

# Remove every workspace artifact from previous runs, including old
# checkpoint layers and any legacy snapshot directories.
rm -rf "${AGENTFS_BASE:?}/"*
rm -f "$AGENTFS_STATE" /tmp/agentfs-metrics.json /tmp/agentfs-metrics.jsonl
rm -rf ~/.openclaw/workspace-attestations/

# Recreate clean structure
mkdir -p "$AGENTFS_BASE/lower" "$AGENTFS_BASE/upper" "$AGENTFS_BASE/work" "$AGENTFS_MNT"
if [ "$AGENTFS_DYNAMIC_POLICY" = "1" ]; then
    mkdir -p "$AGENTFS_BASE/sidecar" "$AGENTFS_BASE/sidecar_work"
fi

if [ "$AGENTFS_RESET_MOUNT" = "0" ]; then
    echo "[reset] Workspace directories ready without mount. Mount: $AGENTFS_MNT"
    exit 0
fi

# Re-mount overlay fresh
MOUNT_OPTS="lowerdir+=${AGENTFS_BASE}/lower,upperdir=${AGENTFS_BASE}/upper,workdir=${AGENTFS_BASE}/work"
if [ "$AGENTFS_DYNAMIC_POLICY" = "1" ]; then
    MOUNT_OPTS="${MOUNT_OPTS},sidecar=${AGENTFS_BASE}/sidecar,sidecar_workdir=${AGENTFS_BASE}/sidecar_work"
fi
mount -t overlay overlay -o "$MOUNT_OPTS" "$AGENTFS_MNT"

# Record initial state
echo "${AGENTFS_BASE}/upper" > "$AGENTFS_STATE"

echo "[reset] Workspace ready. Mount: $AGENTFS_MNT"
