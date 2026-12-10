#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Checkpoint interval policy, publication/ACK separation and route protection.
set -euo pipefail
[ "$(id -u)" = 0 ] || exit 77
TOOLS=$(cd "$(dirname "$0")" && pwd)
BASE=$(mktemp -d /mnt/fs/agentfs-interval.XXXXXXXX)
trap 'rm -rf -- "$BASE"' EXIT
cc -O2 -Wall -Wextra -Werror "$TOOLS/agentfs-test-writer.c" -o "$BASE/writer"
PYTHONDONTWRITEBYTECODE=1 python3 "$TOOLS/agentfs-interval-test.py" "$BASE" "$@"
