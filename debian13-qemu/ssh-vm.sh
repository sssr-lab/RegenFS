#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
VM_DIR="${VM_DIR:-$SCRIPT_DIR}"
cd "$VM_DIR"
. ./vm-env.sh
load_port
HOSTKEY="${HOSTKEY:-ssh/debian13-host-ed25519}"
exec ssh -i "$HOSTKEY" -p "$GUEST_PORT" \
  -o UserKnownHostsFile="$VM_DIR/ssh/known_hosts" \
  -o StrictHostKeyChecking=accept-new "$GUEST_USER@127.0.0.1" "$@"
