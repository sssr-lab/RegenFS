#!/bin/bash
# AgentFS workspace setup — run once before starting openclaw.
# Sets up the overlayfs mount with checkpoint support.
set -euo pipefail

AGENTFS_BASE="${AGENTFS_BASE:-/mnt/fs/workspace}"
AGENTFS_MNT="${AGENTFS_MNT:-/mnt/overlay}"
AGENTFS_STATE="${AGENTFS_BASE}/.agentfs-state"
AGENTFS_PLAN="${AGENTFS_PLAN:-${AGENTFS_BASE}/.agentfs/plan.json}"
AGENTFS_ENABLE_SIDECAR="${AGENTFS_ENABLE_SIDECAR:-0}"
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
    LEGACY_DYNAMIC_POLICY="${AGENTFS_DYNAMIC_POLICY:-${AGENTFS_SIDECAR_MODE:-0}}"
    case "${LEGACY_DYNAMIC_POLICY,,}" in
        1|yes|true|dynamic|enabled) AGENTFS_DYNAMIC_POLICY_MODE=dynamic ;;
        *) AGENTFS_DYNAMIC_POLICY_MODE=persistent ;;
    esac
fi
case "$AGENTFS_DYNAMIC_POLICY_MODE" in
    persistent) AGENTFS_DYNAMIC_POLICY=0 ;;
    observe|dynamic) AGENTFS_DYNAMIC_POLICY=1 ;;
esac
export AGENTFS_DYNAMIC_POLICY_MODE AGENTFS_DYNAMIC_POLICY
AGENTFS_CLASSIFY_INLINE_MAX="${AGENTFS_CLASSIFY_INLINE_MAX:-240}"

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
AGENTFS_MANAGED_BIN="${AGENTFS_MANAGED_BIN:-${SCRIPT_DIR}/agentfs-managed.py}"

echo "[agentfs] Setting up workspace..."
echo "  Base: $AGENTFS_BASE"
echo "  Mount: $AGENTFS_MNT"

# Create directory structure
mkdir -p "$AGENTFS_BASE/lower" "$AGENTFS_BASE/upper" "$AGENTFS_BASE/work" "$AGENTFS_MNT"
mkdir -p "$AGENTFS_BASE/.agentfs"

if [ -n "${AGENTFS_PROJECT_ROOT:-}" ] && [ ! -f "$AGENTFS_PLAN" ]; then
    echo "[agentfs] Generating managed plan from: $AGENTFS_PROJECT_ROOT"
    PLAN_ARGS=(
        --base "$AGENTFS_BASE"
        plan
        --root "$AGENTFS_PROJECT_ROOT"
        --mode "${AGENTFS_MODE:-safe}"
        --output "$AGENTFS_PLAN"
    )
    if [ -n "${AGENTFS_PRESERVE_FILE:-}" ]; then
        PLAN_ARGS+=(--preserve-file "$AGENTFS_PRESERVE_FILE")
    fi
    if [ -n "${AGENTFS_TASK_ID:-}" ]; then
        PLAN_ARGS+=(--task-id "$AGENTFS_TASK_ID")
    fi
    if [ -n "${AGENTFS_TASK_PROMPT:-}" ]; then
        PLAN_ARGS+=(--task-prompt "$AGENTFS_TASK_PROMPT")
    fi
    if [ -n "${AGENTFS_TASK_PROMPT_FILE:-}" ]; then
        PLAN_ARGS+=(--task-prompt-file "$AGENTFS_TASK_PROMPT_FILE")
    fi
    if [ -n "${AGENTFS_TASK_SUMMARY:-}" ]; then
        PLAN_ARGS+=(--task-summary "$AGENTFS_TASK_SUMMARY")
    fi
    if [ -n "${AGENTFS_TASK_SUMMARY_FILE:-}" ]; then
        PLAN_ARGS+=(--task-summary-file "$AGENTFS_TASK_SUMMARY_FILE")
    fi
    "$AGENTFS_MANAGED_BIN" "${PLAN_ARGS[@]}"
fi

if [ "$AGENTFS_DYNAMIC_POLICY" != "1" ] && [ -z "${AGENTFS_CLASSIFY:-}" ] && [ -f "$AGENTFS_PLAN" ]; then
    AGENTFS_CLASSIFY="$("$AGENTFS_MANAGED_BIN" classify --plan "$AGENTFS_PLAN")"
fi

# Unmount if already mounted
umount "$AGENTFS_MNT" 2>/dev/null || true

# Mount overlay
MOUNT_OPTS="lowerdir+=${AGENTFS_BASE}/lower,upperdir=${AGENTFS_BASE}/upper,workdir=${AGENTFS_BASE}/work"
if [ "$AGENTFS_DYNAMIC_POLICY" = "1" ] || [ "$AGENTFS_ENABLE_SIDECAR" = "1" ] || [ -n "${AGENTFS_CLASSIFY:-}" ]; then
    mkdir -p "$AGENTFS_BASE/sidecar" "$AGENTFS_BASE/sidecar_work"
    MOUNT_OPTS="${MOUNT_OPTS},sidecar=${AGENTFS_BASE}/sidecar,sidecar_workdir=${AGENTFS_BASE}/sidecar_work"
    if [ "$AGENTFS_DYNAMIC_POLICY" != "1" ] && [ -n "${AGENTFS_CLASSIFY:-}" ]; then
        if [ "${#AGENTFS_CLASSIFY}" -gt "$AGENTFS_CLASSIFY_INLINE_MAX" ]; then
            AGENTFS_CLASSIFY_FILE="${AGENTFS_BASE}/.agentfs/classify.rules"
            printf '%s\n' "$AGENTFS_CLASSIFY" > "$AGENTFS_CLASSIFY_FILE"
            MOUNT_OPTS="${MOUNT_OPTS},classify_file=${AGENTFS_CLASSIFY_FILE}"
        else
            MOUNT_OPTS="${MOUNT_OPTS},classify=${AGENTFS_CLASSIFY}"
        fi
    fi
fi

mount -t overlay overlay -o "$MOUNT_OPTS" "$AGENTFS_MNT"

# Record current upper in state file
echo "${AGENTFS_BASE}/upper" > "$AGENTFS_STATE"

echo "[agentfs] Overlay mounted. Workspace ready at $AGENTFS_MNT"
echo "[agentfs] Current upper: ${AGENTFS_BASE}/upper"
if [ -n "${AGENTFS_CLASSIFY:-}" ]; then
    echo "[agentfs] Classify: ${AGENTFS_CLASSIFY}"
fi
echo "[agentfs] Dynamic sidecar policy mode: $AGENTFS_DYNAMIC_POLICY_MODE"
