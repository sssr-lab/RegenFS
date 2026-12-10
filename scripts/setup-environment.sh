#!/usr/bin/env bash
# Fixed Pi setup; kernel builds and VM provisioning are explicit separate work.
set -euo pipefail
PROJECT_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_ROOT"
case "${1:-}" in
    --check)
        shift
        exec "${AGENTSFS_PYTHON:-python3}" scripts/pi-runtime.py inspect "$@" ;;
    --preflight)
        shift
        exec "${AGENTSFS_PYTHON:-python3}" scripts/check-setup.py "$@" ;;
    -h|--help)
        echo 'Usage: scripts/setup-environment.sh [--check|--preflight [arguments]|common setup arguments]'
        echo 'Prepares the fixed Pi runtime and explicitly selected native methods.'
        echo 'Examples: --offline; --systems nocp'
        echo 'Kernel installation, VM provisioning and reboots are separate explicit operations (DEV.md).'
        exit 0 ;;
    --candidate-preflight)
        echo 'Candidate setup is unsupported; use the fixed Pi setup.' >&2
        exit 2 ;;
esac
exec ./benchmark/run.sh setup "$@"
