#!/bin/bash
# Real cgroup-v2 integration test for the dynamic sidecar tool boundary,
# driven through the resident controller owner as in an RegenFS row.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
IMAGE="${1:-${AGENTFS_E2E_IMAGE:-}}"

if [ "$(id -u)" -ne 0 ]; then
    echo "must run as root" >&2
    exit 77
fi
if [ -z "$IMAGE" ]; then
    echo "usage: $0 DOCKER_IMAGE" >&2
    exit 2
fi
if [ "$(stat -fc %T /sys/fs/cgroup)" != "cgroup2fs" ]; then
    echo "cgroup v2 is required" >&2
    exit 77
fi
command -v agentfs-policy >/dev/null
command -v agentfs-checkpoint >/dev/null
command -v docker >/dev/null

exec python3 "$SCRIPT_DIR/sidecar-cgroup-e2e.py" "$IMAGE"
