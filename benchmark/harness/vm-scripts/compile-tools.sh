#!/bin/bash
# compile-tools.sh — Compile agentfs userspace tools inside the VM.
# Run this once after deploying new tool source.
set -euo pipefail

TOOLS_DIR="/mnt/agentfs/tools"

echo "[compile] Building agentfs-checkpoint..."
gcc -O2 -o /usr/local/bin/agentfs-checkpoint "$TOOLS_DIR/agentfs-checkpoint.c"

echo "[compile] Building agentfs-restore..."
gcc -O2 -o /usr/local/bin/agentfs-restore "$TOOLS_DIR/agentfs-restore.c"

echo "[compile] Building agentfs-policy..."
gcc -O2 -o /usr/local/bin/agentfs-policy "$TOOLS_DIR/agentfs-policy.c"

echo "[compile] Tools installed:"
ls -la /usr/local/bin/agentfs-*
echo "[compile] Done."
