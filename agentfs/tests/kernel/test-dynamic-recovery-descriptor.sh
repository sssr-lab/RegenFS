#!/bin/bash
# Route descriptors, generation binding and live interval restart recovery.
set -euo pipefail
[ "$(id -u)" = 0 ] || exit 77
BASE=$(mktemp -d /tmp/agentfs-recovery-descriptor.XXXXXX)
TOOLS=$(cd "$(dirname "$0")" && pwd)
cleanup() {
    umount "$BASE/mnt" 2>/dev/null || true
    rm -rf "$BASE"
}
trap cleanup EXIT
mkdir -p "$BASE"/{lower,upper,work,sidecar,sidecar_work,mnt}
mount -t overlay overlay -o "lowerdir=$BASE/lower,upperdir=$BASE/upper,workdir=$BASE/work,sidecar=$BASE/sidecar,sidecar_workdir=$BASE/sidecar_work" "$BASE/mnt"
cc -O2 -Wall -Wextra -Werror "$TOOLS/agentfs-test-writer.c" -o "$BASE/writer"
python3 "$TOOLS/agentfs-recovery-test.py" "$BASE"
