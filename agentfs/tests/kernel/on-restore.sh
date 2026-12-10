#!/bin/bash
# AgentFS Restore Script
# Restores workspace to a previous checkpoint generation.
# After restore, optionally cleans the sidecar (reproducible files can be replayed).
#
# Usage: on-restore.sh <target_gen> [--clean-sidecar]

set -euo pipefail

AGENTFS_BASE="${AGENTFS_BASE:-/mnt/fs/workspace}"
AGENTFS_MNT="${AGENTFS_MNT:-/mnt/overlay}"
AGENTFS_STATE="${AGENTFS_BASE}/.agentfs-state"
LOG_DIR="${HOME}/.openclaw/turn-logs"

mkdir -p "$LOG_DIR"

if [ $# -lt 1 ]; then
    echo "Usage: $0 <target_gen> [--clean-sidecar]"
    echo "  target_gen: checkpoint generation to restore to"
    echo "  --clean-sidecar: remove all sidecar content after restore"
    exit 1
fi

TARGET_GEN="$1"
CLEAN_SIDECAR=false
if [ "${2:-}" = "--clean-sidecar" ]; then
    CLEAN_SIDECAR=true
fi

# Determine next index for fresh upper/work
NEXT_IDX=$(find "$AGENTFS_BASE" -maxdepth 1 -name "r*" -type d | wc -l)
NEXT_IDX=$((NEXT_IDX + 1))
NEW_UPPER="${AGENTFS_BASE}/r${NEXT_IDX}_upper"
NEW_WORK="${AGENTFS_BASE}/r${NEXT_IDX}_work"
mkdir -p "$NEW_UPPER" "$NEW_WORK"

# Call restore ioctl
NEW_GEN=$(agentfs-restore "$AGENTFS_MNT" "$TARGET_GEN" "$NEW_UPPER" "$NEW_WORK")
RC=$?

if [ $RC -eq 0 ]; then
    echo "$NEW_UPPER" > "$AGENTFS_STATE"
    echo "[agentfs] RESTORE OK: target_gen=${TARGET_GEN} new_epoch=${NEW_GEN} upper=${NEW_UPPER}"
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] RESTORE OK: target=${TARGET_GEN} epoch=${NEW_GEN} upper=${NEW_UPPER}" >> "${LOG_DIR}/restore.log"
else
    echo "[agentfs] RESTORE FAILED: rc=${RC}"
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] RESTORE FAILED: target=${TARGET_GEN} rc=${RC}" >> "${LOG_DIR}/restore.log"
    rmdir "$NEW_UPPER" "$NEW_WORK" 2>/dev/null || true
    exit 1
fi

# Optionally clean sidecar (reproducible files will be replayed from manifest)
if [ "$CLEAN_SIDECAR" = true ]; then
    SIDECAR_DIR="${AGENTFS_BASE}/sidecar"
    if [ -d "$SIDECAR_DIR" ]; then
        echo "[agentfs] Cleaning sidecar: $SIDECAR_DIR"
        find "$SIDECAR_DIR" -mindepth 1 -delete
        echo "[$(date '+%Y-%m-%d %H:%M:%S')] SIDECAR CLEANED" >> "${LOG_DIR}/restore.log"
    fi
fi
