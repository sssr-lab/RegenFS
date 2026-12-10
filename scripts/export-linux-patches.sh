#!/usr/bin/env bash
# Export RegenFS kernel work from a full Linux tree into this patch repo.

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"

KERNEL_TREE="${KERNEL_TREE:-/data/RegenFS/linux-6.12.90}"
PATCH_DIR="${PATCH_DIR:-$REPO_ROOT/patches/linux/agentsfs}"
BASE_REF="${BASE_REF:-}"
CLEAN=0

usage() {
    cat <<'EOF'
Usage:
  scripts/export-linux-patches.sh --base REF [--kernel DIR] [--patch-dir DIR] [--clean]

Exports committed RegenFS Linux changes as git-format-patch files.

Required:
  --base REF       Base commit/range start in the full Linux tree. Patches are
                   generated from REF..HEAD.

Defaults:
  --kernel DIR     /data/RegenFS/linux-6.12.90
  --patch-dir DIR  <this repo>/patches/linux/agentsfs

Options:
  --clean          Remove existing *.patch files from the patch dir first.

Example:
  KERNEL_TREE=/data/RegenFS/linux-6.12.90 \
    scripts/export-linux-patches.sh --base baseline-agentfs
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --base)
            BASE_REF="$2"; shift 2 ;;
        --kernel)
            KERNEL_TREE="$2"; shift 2 ;;
        --patch-dir)
            PATCH_DIR="$2"; shift 2 ;;
        --clean)
            CLEAN=1; shift ;;
        -h|--help)
            usage; exit 0 ;;
        *)
            echo "unknown argument: $1" >&2
            usage >&2
            exit 2 ;;
    esac
done

if [ -z "$BASE_REF" ]; then
    echo "error: --base REF is required" >&2
    usage >&2
    exit 2
fi

if ! git -C "$KERNEL_TREE" rev-parse --git-dir >/dev/null 2>&1; then
    echo "error: kernel tree is not a git repo: $KERNEL_TREE" >&2
    exit 1
fi

if [ -n "$(git -C "$KERNEL_TREE" status --porcelain --untracked-files=all)" ]; then
    echo "error: kernel tree has staged, unstaged or untracked changes" >&2
    echo "commit them first, then export patches" >&2
    exit 1
fi

git -C "$KERNEL_TREE" rev-parse --verify "$BASE_REF^{commit}" >/dev/null
git -C "$KERNEL_TREE" rev-parse --verify HEAD >/dev/null

mkdir -p "$PATCH_DIR"
if [ "$CLEAN" = "1" ]; then
    find "$PATCH_DIR" -maxdepth 1 -type f -name '*.patch' -delete
fi

if [ -z "$(git -C "$KERNEL_TREE" rev-list "$BASE_REF"..HEAD)" ]; then
    echo "no commits to export from $BASE_REF..HEAD"
    exit 0
fi

git -C "$KERNEL_TREE" format-patch --no-cover-letter \
    --output-directory "$PATCH_DIR" "$BASE_REF"..HEAD -- \
    . \
    ':(exclude).config' \
    ':(exclude)Module.symvers'

echo "exported patches to $PATCH_DIR"
