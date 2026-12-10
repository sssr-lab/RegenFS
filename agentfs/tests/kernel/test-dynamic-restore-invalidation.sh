#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Run as root in a patched guest with agentfs-{policy,checkpoint,restore}.
# With CONFIG_OVERLAY_FS=y, boot a rebuilt bzImage; a modules-only build
# does not update overlayfs. Use a disposable guest when benchmarks are active.
# Private ext4 fixtures; no global cache drops or fault injection.
set -euo pipefail
[ "$(id -u)" = 0 ] || exit 77
BASE=""
cleanup() {
    [ -n "$BASE" ] || return 0
    if mountpoint -q "$BASE/mnt"; then umount "$BASE/mnt" || return 1; fi
    rm -rf -- "$BASE"
    BASE=""
}
trap cleanup EXIT

for origin in lower upper; do
    for state in overridden deleted; do
        BASE=$(mktemp -d /mnt/fs/agentfs-restore-invalidation.XXXXXXXX)
        mkdir -p "$BASE"/{lower,upper,work,sidecar,sidecar-work,mnt,u0,w0,u1,w1,restored,restore-work}
        printf 'A0\n' > "$BASE/$origin/A"
        mount -t overlay agentfs-restore-test -o \
            "lowerdir=$BASE/lower,upperdir=$BASE/upper,workdir=$BASE/work,sidecar=$BASE/sidecar,sidecar_workdir=$BASE/sidecar-work" "$BASE/mnt"
        MNT="$BASE/mnt"
        G0=$(agentfs-checkpoint "$MNT" "$BASE/u0" "$BASE/w0" "$BASE/upper")
        test "$(cat "$MNT/A")" = A0
        printf 'A1\n' > "$MNT/A"
        agentfs-policy add --file A "$MNT" >/dev/null
        test "$(cat "$BASE/sidecar/A")" = A1
        test ! -e "$BASE/u0/A"
        if [ "$state" = deleted ]; then
            rm "$MNT/A"
            test -c "$BASE/sidecar/A"
        fi
        G1=$(agentfs-checkpoint "$MNT" "$BASE/u1" "$BASE/w1" "$BASE/u0")
        test "$G1" -gt "$G0"
        test ! -e "$BASE/u0/A"
        agentfs-restore "$MNT" "$G1" "$BASE/restored" "$BASE/restore-work" >/dev/null
        python3 - "$MNT" "$origin" "$state" <<'PY'
from pathlib import Path
import sys
root = Path(sys.argv[1])
value = (root / "A").read_text() if (root / "A").exists() else None
assert value is None, f"stale resurrection ({sys.argv[2:]}): expected absent, got {value!r}"
assert "A" not in [p.name for p in root.iterdir()], "readdir exposed invalidated A"
PY
        cleanup
        echo "PASS restore invalidates $state $origin version"
    done
done

# A PIN exception can exist entirely in historical lowers. Invalidate its
# siblings without making the parent opaque or copying historical file bytes.
for variant in pin remove partial-pin partial-remove; do
    transition=${variant#partial-}
    BASE=$(mktemp -d /mnt/fs/agentfs-restore-invalidation.XXXXXXXX)
    mkdir -p "$BASE"/{lower/build/deep/keep,upper,work,sidecar,sidecar-work,mnt,u0,w0,u1,w1,restored,restore-work,u2,w2}
    printf 'A0\n' > "$BASE/lower/build/A"
    printf 'old-object\n' > "$BASE/lower/build/deep/object"
    printf 'pinned\n' > "$BASE/lower/build/deep/keep/data"
    mount -t overlay agentfs-restore-test -o \
        "lowerdir=$BASE/lower,upperdir=$BASE/upper,workdir=$BASE/work,sidecar=$BASE/sidecar,sidecar_workdir=$BASE/sidecar-work" "$BASE/mnt"
    MNT="$BASE/mnt"
    agentfs-checkpoint "$MNT" "$BASE/u0" "$BASE/w0" "$BASE/upper" >/dev/null
    printf 'A1\n' > "$MNT/build/A"
    agentfs-policy pin --subtree build/deep/keep "$MNT" >/dev/null
    agentfs-policy add --subtree build "$MNT" >/dev/null
    G1=$(agentfs-checkpoint "$MNT" "$BASE/u1" "$BASE/w1" "$BASE/u0")
    agentfs-restore "$MNT" "$G1" "$BASE/restored" "$BASE/restore-work" >/dev/null
    test ! -e "$MNT/build/A"
    test ! -e "$MNT/build/deep/object"
    test "$(cat "$MNT/build/deep/keep/data")" = pinned
    test "$(ls -A "$MNT/build")" = deep
    test "$(ls -A "$MNT/build/deep")" = keep
    # The restore ioctl resets routes; userspace owns sidecar byte cleanup.
    find "$BASE/sidecar" -mindepth 1 -delete
    agentfs-policy pin --subtree build/deep/keep "$MNT" >/dev/null
    agentfs-policy add --subtree build "$MNT" >/dev/null
    if [[ "$variant" == partial-* ]]; then
        # Rebuilding one member must not remove masks for its missing siblings.
        printf 'partial-rebuild\n' > "$MNT/build/A"
    fi
    agentfs-policy "$transition" --subtree build "$MNT" >/dev/null
    agentfs-checkpoint "$MNT" "$BASE/u2" "$BASE/w2" "$BASE/restored" >/dev/null
    if [[ "$variant" == partial-* ]]; then
        test "$(cat "$MNT/build/A")" = partial-rebuild
    else
        test ! -e "$MNT/build/A"
    fi
    test ! -e "$MNT/build/deep/object"
    test "$(ls -A "$MNT/build/deep")" = keep
    test "$(cat "$MNT/build/deep/keep/data")" = pinned
    printf 'rebuilt\n' > "$MNT/build/A"
    test "$(cat "$MNT/build/A")" = rebuilt
    test "$(cat "$BASE/lower/build/A")" = A0
    cleanup
    echo "PASS lower-only PIN and invalidation survives ADD/$variant/checkpoint"
done

# Restore to an older generation where an admitted PIN ancestor was a file,
# symlink, deleted directory or opaque directory. PINs cannot resurrect
# children which were not visible in that selected generation.
for historical in file symlink whiteout opaque; do
    BASE=$(mktemp -d /mnt/fs/agentfs-restore-invalidation.XXXXXXXX)
    mkdir -p "$BASE"/{lower/build/keep,upper,work,sidecar,sidecar-work,mnt,u0,w0,restored,restore-work}
    printf 'hidden-pin\n' > "$BASE/lower/build/keep/data"
    case "$historical" in
        file) printf 'A0\n' > "$BASE/upper/build" ;;
        symlink) ln -s other "$BASE/upper/build" ;;
        whiteout) mknod "$BASE/upper/build" c 0 0 ;;
        opaque)
            mkdir "$BASE/upper/build"
            python3 - "$BASE/upper/build" <<'PYATTR'
import os, sys
os.setxattr(sys.argv[1], "trusted.overlay.opaque", b"y")
PYATTR
            ;;
    esac
    mount -t overlay agentfs-restore-test -o \
        "lowerdir=$BASE/lower,upperdir=$BASE/upper,workdir=$BASE/work,sidecar=$BASE/sidecar,sidecar_workdir=$BASE/sidecar-work" "$BASE/mnt"
    MNT="$BASE/mnt"
    G0=$(agentfs-checkpoint "$MNT" "$BASE/u0" "$BASE/w0" "$BASE/upper")
    rm -rf "$MNT/build"
    mkdir -p "$MNT/build/keep"
    printf 'A1\n' > "$MNT/build/A"
    printf 'new-pin\n' > "$MNT/build/keep/data"
    agentfs-policy pin --subtree build/keep "$MNT" >/dev/null
    agentfs-policy add --subtree build "$MNT" >/dev/null
    agentfs-restore "$MNT" "$G0" "$BASE/restored" "$BASE/restore-work" >/dev/null
    python3 - "$MNT" <<'PY'
import os, sys
from pathlib import Path
root = Path(sys.argv[1])
assert not (root / "build").is_file(), "historical non-directory resurrected"
assert not (root / "build").is_symlink(), "historical symlink resurrected"
assert not (root / "build/keep/data").exists(), "hidden PIN descendant resurrected"
assert not (root / "build/A").exists(), "discarded sidecar bytes survived"
PY
    cleanup
    echo "PASS historical $historical PIN ancestor does not resurrect"
done

# A partial preparation must not be treated as completed work on retry. Model
# its leftover PIN ancestor scaffold in the caller-provided restore upper.
BASE=$(mktemp -d /mnt/fs/agentfs-restore-invalidation.XXXXXXXX)
mkdir -p "$BASE"/{lower/build/keep,upper,work,sidecar,sidecar-work,mnt,u0,w0,restored/build,restore-work}
printf 'A0\n' > "$BASE/lower/build/A"
printf 'pinned\n' > "$BASE/lower/build/keep/data"
mount -t overlay agentfs-restore-test -o \
    "lowerdir=$BASE/lower,upperdir=$BASE/upper,workdir=$BASE/work,sidecar=$BASE/sidecar,sidecar_workdir=$BASE/sidecar-work" "$BASE/mnt"
MNT="$BASE/mnt"
G0=$(agentfs-checkpoint "$MNT" "$BASE/u0" "$BASE/w0" "$BASE/upper")
printf 'A1\n' > "$MNT/build/A"
agentfs-policy pin --subtree build/keep "$MNT" >/dev/null
agentfs-policy add --subtree build "$MNT" >/dev/null
for attempt in 1 2; do
    if agentfs-restore "$MNT" "$G0" "$BASE/restored" "$BASE/restore-work" >"$BASE/retry.log" 2>&1; then
        echo 'restore accepted an incomplete destination scaffold' >&2
        exit 1
    fi
    grep -q 'Directory not empty' "$BASE/retry.log"
    test "$(cat "$MNT/build/A")" = A1
    test "$(cat "$MNT/build/keep/data")" = pinned
done
rmdir "$BASE/restored/build"
agentfs-restore "$MNT" "$G0" "$BASE/restored" "$BASE/restore-work" >/dev/null
test ! -e "$MNT/build/A"
test "$(cat "$MNT/build/keep/data")" = pinned
cleanup
echo 'PASS reused partial restore upper rejected; clean retry preserves PIN'

# An exact-file PIN installed after a type change protects only its pathname,
# even when the selected historical object at that name is a directory.
BASE=$(mktemp -d /mnt/fs/agentfs-restore-invalidation.XXXXXXXX)
mkdir -p "$BASE"/{lower/build/keep,upper,work,sidecar,sidecar-work,mnt,u0,w0,restored,restore-work}
printf 'A0\n' > "$BASE/lower/build/keep/stale"
mount -t overlay agentfs-restore-test -o \
    "lowerdir=$BASE/lower,upperdir=$BASE/upper,workdir=$BASE/work,sidecar=$BASE/sidecar,sidecar_workdir=$BASE/sidecar-work" "$BASE/mnt"
MNT="$BASE/mnt"
G0=$(agentfs-checkpoint "$MNT" "$BASE/u0" "$BASE/w0" "$BASE/upper")
rm -rf "$MNT/build/keep"
printf 'pinned-file\n' > "$MNT/build/keep"
agentfs-policy pin --file build/keep "$MNT" >/dev/null
agentfs-policy add --subtree build "$MNT" >/dev/null
agentfs-restore "$MNT" "$G0" "$BASE/restored" "$BASE/restore-work" >/dev/null
python3 - "$MNT" <<'PY'
from pathlib import Path
import sys
root = Path(sys.argv[1])
assert (root / "build/keep").is_dir(), "exact PIN lost historical directory"
assert not (root / "build/keep/stale").exists(), "exact PIN resurrected an unpinned child"
assert list((root / "build/keep").iterdir()) == [], "readdir exposed unpinned children"
PY
cleanup
echo 'PASS exact-file PIN preserves historical directory without unpinned children'
