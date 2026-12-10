#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"
. ./vm-env.sh
./stop.sh
./start.sh
wait_guest_ssh
expected="$(cat "$LATEST_BUILD_LINK/kernelrelease")"
actual="$(./ssh-vm.sh uname -r)"
[ "$actual" = "$expected" ] || { echo "Expected kernel $expected, got $actual" >&2; exit 1; }
./status.sh
