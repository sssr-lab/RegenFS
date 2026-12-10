#!/bin/bash
# Run as root in the built-in OverlayFS QEMU guest. Sources are shared at
# /mnt/project/linux-6.12; use the matched CLI via AGENTFS_POLICY_BIN.
set -euo pipefail
[ "$(id -u)" = 0 ] || exit 77
BASE=$(mktemp -d /tmp/agentfs-evidence-foundation.XXXXXX)
TOOLS=$(cd "$(dirname "$0")" && pwd)
CGROUP="/sys/fs/cgroup/agentfs-evidence-test-$$"
cleanup() {
    umount "$BASE/mnt" 2>/dev/null || true
    rmdir "$CGROUP/scope/descendant" "$CGROUP/scope" "$CGROUP/sibling" "$CGROUP" 2>/dev/null || true
    rm -rf "$BASE"
}
trap cleanup EXIT
mkdir -p "$BASE"/{lower,upper,work,sidecar,sidecar_work,mnt}
mount -t overlay overlay -o "lowerdir=$BASE/lower,upperdir=$BASE/upper,workdir=$BASE/work,sidecar=$BASE/sidecar,sidecar_workdir=$BASE/sidecar_work" "$BASE/mnt"
mkdir -p "$CGROUP/scope/descendant" "$CGROUP/sibling"
cc -O2 -Wall -Wextra -Werror "$TOOLS/agentfs-test-writer.c" -o "$BASE/writer"
python3 "$TOOLS/agentfs-evidence-foundation-test.py" "$BASE/mnt" "$BASE/writer" \
    "$CGROUP" "${AGENTFS_POLICY_BIN:-agentfs-policy}"
