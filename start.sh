#!/usr/bin/env bash
# Initialize only the pinned public sources for the anonymous artifact.
set -euo pipefail
PROJECT_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJECT_ROOT"
echo "[RegenFS] Initializing missing pinned sources..."
for module in pi baseline/branchfs baseline/contextfs baseline/crab baseline/deltabox \
    linux-6.12 benchmark/frontier-swe benchmark/swe-marathon; do
    if [ ! -e "$module/.git" ]; then
        git submodule update --init --depth 1 -- "$module"
    fi
done
echo '[RegenFS] Source initialization does not build or deploy a runtime.'
git submodule status -- pi baseline/branchfs baseline/contextfs baseline/crab baseline/deltabox \
    linux-6.12 benchmark/frontier-swe benchmark/swe-marathon
