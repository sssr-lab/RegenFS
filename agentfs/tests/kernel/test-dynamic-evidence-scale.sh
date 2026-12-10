#!/bin/bash
# Evidence at optional capacity: exact export and per-write cost (W4b).
set -euo pipefail
[ "$(id -u)" = 0 ] || exit 77
TOOLS=$(cd "$(dirname "$0")" && pwd)
BASE=$(mktemp -d /tmp/agentfs-evidence-scale.XXXXXX)
cleanup() {
	for m in "$BASE"/*/mnt; do umount "$m" 2>/dev/null || true; done
	rm -rf "$BASE"
}
trap cleanup EXIT
command -v agentfs-checkpoint >/dev/null
command -v "${AGENTFS_POLICY_BIN:-agentfs-policy}" >/dev/null
cc -O2 -Wall -Wextra -Werror "$TOOLS/agentfs-test-writer.c" -o "$BASE/writer"
python3 "$TOOLS/agentfs-evidence-scale-test.py" "$BASE"
