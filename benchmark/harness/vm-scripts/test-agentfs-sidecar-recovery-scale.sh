#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Measure bounded cold routing recovery and verify every installed root.
set -euo pipefail

POLICY_BIN="${AGENTFS_POLICY_TOOL:-agentfs-policy}"
SAMPLES="${AGENTFS_RECOVERY_SAMPLES:-5}"
BASE="$(mktemp -d /tmp/agentfs-sidecar-recovery-scale.XXXXXX)"
COUNTS=(0 1 16 128)

cleanup() {
    local mountpoint

    while IFS= read -r mountpoint; do
        umount "$mountpoint" 2>/dev/null || true
    done < <(find "$BASE" -type d -name mnt 2>/dev/null)
    rm -rf "$BASE"
}
trap cleanup EXIT

if [ "$(id -u)" -ne 0 ]; then
    echo "recovery scale E2E requires root" >&2
    exit 77
fi
if ! command -v "$POLICY_BIN" >/dev/null 2>&1; then
    echo "missing policy CLI: $POLICY_BIN" >&2
    exit 1
fi
case "$SAMPLES" in
    ''|*[!0-9]*|0)
        echo "AGENTFS_RECOVERY_SAMPLES must be a positive integer" >&2
        exit 2
        ;;
esac
POLICY_BIN="$(command -v "$POLICY_BIN")"

make_manifest() {
    local path=$1
    local count=$2

    python3 - "$path" "$count" <<'PY'
import json
import sys

path, raw_count = sys.argv[1:]
count = int(raw_count)
routes = [
    {
        "operation": "add",
        "owner": "sidecar",
        "path": f"root-{index:03d}",
        "request_id": f"{index + 1:016x}",
        "scope": "subtree",
    }
    for index in range(count)
]
with open(path, "w", encoding="utf-8") as output:
    json.dump({
        "complete": True,
        "session_id": 7,
        "epoch": 0,
        "committed_routes": routes,
        "unresolved_intents": [],
    }, output, separators=(",", ":"), sort_keys=True)
PY
}

run_sample() {
    local count=$1
    local iteration=$2
    local sample="$BASE/${count}-${iteration}"
    local mnt="$sample/mnt"
    local manifest="$sample/manifest.json"
    local session result start end index root

    mkdir -p "$sample/lower" "$sample/upper" "$sample/work" \
        "$sample/sidecar" "$sample/sidecar_work" "$mnt"
    for ((index = 0; index < count; index++)); do
        printf -v root 'root-%03d' "$index"
        mkdir -p "$sample/sidecar/$root"
        printf 'existing\n' > "$sample/sidecar/$root/existing"
    done
    make_manifest "$manifest" "$count"

    mount -t overlay agentfs-recovery-scale \
        -o "lowerdir=$sample/lower,upperdir=$sample/upper,workdir=$sample/work,sidecar=$sample/sidecar,sidecar_workdir=$sample/sidecar_work" \
        "$mnt"
    session="$($POLICY_BIN status "$mnt" | python3 -c \
        'import json,sys; print(json.load(sys.stdin)["session_id"])')"
    start="$(date +%s%N)"
    result="$($POLICY_BIN recover --manifest "$manifest" \
        --session "$session" --mount "$mnt")"
    end="$(date +%s%N)"

    printf '%s' "$result" | python3 -c '
import json
import sys

count = int(sys.argv[1])
result = json.load(sys.stdin)
assert result["nr_rules"] == count, result
assert len(result["results"]) == count, result
assert all(item["result"] == "installed" for item in result["results"]), result
' "$count"

    for ((index = 0; index < count; index++)); do
        printf -v root 'root-%03d' "$index"
        printf 'future\n' > "$mnt/$root/future"
        test -e "$sample/sidecar/$root/future"
        test ! -e "$sample/upper/$root/future"
    done
    umount "$mnt"
    rm -rf "$sample"
    echo $((end - start))
}

for count in "${COUNTS[@]}"; do
    timings=()
    for ((iteration = 1; iteration <= SAMPLES; iteration++)); do
        timings+=("$(run_sample "$count" "$iteration")")
    done
    median="$(printf '%s\n' "${timings[@]}" | sort -n |
        sed -n "$(((SAMPLES + 1) / 2))p")"
    joined="$(IFS=,; echo "${timings[*]}")"
    echo "sidecar recovery benchmark: roots=$count median_ns=$median samples_ns=$joined"
done

echo "dynamic sidecar recovery scale E2E: PASS"
