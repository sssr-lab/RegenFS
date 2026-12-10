#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
set -euo pipefail
[ "$(id -u)" = 0 ] || exit 77
TOOLS=$(cd "$(dirname "$0")" && pwd)
BASE=$(mktemp -d /tmp/agentfs-manifests.XXXXXX)
CGROUP="/sys/fs/cgroup/agentfs-manifests-$$"
cleanup() {
    umount "$BASE/mnt" 2>/dev/null || true
    rmdir "$CGROUP" 2>/dev/null || true
    rm -rf -- "$BASE"
}
trap cleanup EXIT
mkdir -p "$BASE"/{lower,upper,work,sidecar,sidecar-work,mnt} "$CGROUP"
mount -t overlay overlay -o "lowerdir=$BASE/lower,upperdir=$BASE/upper,workdir=$BASE/work,sidecar=$BASE/sidecar,sidecar_workdir=$BASE/sidecar-work" "$BASE/mnt"
cc -O2 -Wall -Wextra -Werror "$TOOLS/agentfs-test-writer.c" -o "$BASE/writer-a"
cp "$BASE/writer-a" "$BASE/writer-b"
PYTHONDONTWRITEBYTECODE=1 python3 "$TOOLS/agentfs-manifest-test.py" \
    "$TOOLS" "$BASE/mnt" "$BASE/writer-a" "$BASE/writer-b" "$CGROUP"
