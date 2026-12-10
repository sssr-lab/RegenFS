#!/usr/bin/env bash
# Host-only workaround; leave the upstream benchmark Dockerfiles unchanged.
set -euo pipefail

BASE_IMAGE="${BASE_IMAGE:-ubuntu:24.04}"
CA_BUNDLE="${CA_BUNDLE:-/etc/ssl/certs/ca-certificates.crt}"
MIRROR="${MIRROR:-http://archive.ubuntu.com/ubuntu/}"
MIRROR_SECURITY="${MIRROR_SECURITY:-http://security.ubuntu.com/ubuntu/}"
LABEL='org.agentsfs.local-apt-mirror'
MARKER="official-archive-v1"
RESTORE=0

usage() {
    cat <<'EOF'
Usage: benchmark/harness/prepare-local-apt-mirror-base.sh [--restore]

Prepare a local Ubuntu base using the official Ubuntu archive, without a proxy.

MIRROR and MIRROR_SECURITY select the archive and security sources; both default
to the official Ubuntu servers and may be overridden for a local mirror.
BASE_IMAGE defaults to ubuntu:24.04; BASE_IMAGE=ubuntu:22.04 is also supported.
CA_BUNDLE defaults to /etc/ssl/certs/ca-certificates.crt (public certificates).

This intentionally shadows BASE_IMAGE in the current Docker daemon. Run once
before prepare-task-image.py; repeat runs reuse the labelled prepared image.
Use the local Docker builder, without --pull. A pull replaces the local tag.
No packages are installed or upgraded here. If the base lacks a CA bundle,
the host's public bundle is copied in to enable verified HTTPS from the start.
Remove Docker client proxy settings before preparation.

--restore removes the local tag (without force) and pulls the stock base again.
It does not remove existing benchmark images or change their running containers.
EOF
}

case "${1:-}" in
    '') ;;
    --restore) RESTORE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
esac
[ "$#" = 0 ] || { usage >&2; exit 2; }
[[ "$BASE_IMAGE" =~ ^ubuntu:[0-9]+\.[0-9]+$ ]] || {
    echo 'BASE_IMAGE must be a release tag such as ubuntu:24.04 or ubuntu:22.04' >&2
    exit 2
}

# Scope these changes to this script; do not change the caller's environment.
unset http_proxy https_proxy ftp_proxy all_proxy no_proxy
unset HTTP_PROXY HTTPS_PROXY FTP_PROXY ALL_PROXY NO_PROXY
unset DOCKER_HTTP_PROXY DOCKER_HTTPS_PROXY
docker info >/dev/null

if [ "$RESTORE" = 1 ]; then
    if docker image inspect "$BASE_IMAGE" >/dev/null 2>&1; then
        docker image rm "$BASE_IMAGE"
    fi
    docker pull "$BASE_IMAGE"
    echo "Restored stock $BASE_IMAGE"
    exit 0
fi

# Docker injects config.json proxies even when the host environment is clear.
python3 - "${DOCKER_CONFIG:-$HOME/.docker}/config.json" <<'PY'
import json
import sys
from pathlib import Path

config = Path(sys.argv[1])
if config.exists() and json.loads(config.read_text()).get("proxies"):
    sys.exit(f"Remove the proxies section from {config} before preparing the base")
PY

if ! docker image inspect "$BASE_IMAGE" >/dev/null 2>&1; then
    docker pull "$BASE_IMAGE"
fi
if [ "$(docker image inspect --format "{{index .Config.Labels \"$LABEL\"}}" "$BASE_IMAGE")" = "$MARKER" ]; then
    echo "$BASE_IMAGE already prepared with $MIRROR; keeping its image ID"
    exit 0
fi
[ -s "$CA_BUNDLE" ] || { echo "Missing public CA bundle: $CA_BUNDLE" >&2; exit 1; }

# Pin the input ID and restore CMD after commit so the preparation shell does
# not become the default command inherited by task images.
base_id="$(docker image inspect --format '{{.Id}}' "$BASE_IMAGE")"
base_cmd="$(docker image inspect --format '{{json .Config.Cmd}}' "$base_id")"
[ "$base_cmd" != null ] || base_cmd='[]'
container=''
cleanup() {
    if [ -n "$container" ]; then
        docker rm -f "$container" >/dev/null || true
    fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

container="$(docker create -e MIRROR="$MIRROR" -e MIRROR_SECURITY="$MIRROR_SECURITY" "$base_id" /bin/sh -ec '
    # Reject proxy settings inherited from a non-stock base, too.
    if env | grep -qiE "^(http|https|ftp|all|no)_proxy=.+"; then
        echo "Base image contains proxy environment settings" >&2
        exit 1
    fi
    found=0
    for source in /etc/apt/sources.list.d/ubuntu.sources /etc/apt/sources.list; do
        [ -f "$source" ] || continue
        sed -i -E "s@https?://archive\.ubuntu\.com/ubuntu/?@$MIRROR@g; s@https?://security\.ubuntu\.com/ubuntu/?@$MIRROR_SECURITY@g" "$source"
        if grep -qF "$MIRROR" "$source"; then
            found=1
        fi
        cat "$source"
    done
    [ "$found" = 1 ] || { echo "No supported Ubuntu apt sources found" >&2; exit 1; }
    if [ ! -s /etc/ssl/certs/ca-certificates.crt ]; then
        install -D -m 0644 /tmp/agentsfs-apt-ca.crt /etc/ssl/certs/ca-certificates.crt
    fi
    rm /tmp/agentsfs-apt-ca.crt
    # DIRECT overrides apt.conf proxies; Error-Mode prevents partial-success
    # updates from being committed when a repository could not be fetched.
    apt-get -o Acquire::http::Proxy=DIRECT -o Acquire::https::Proxy=DIRECT \
        -o APT::Update::Error-Mode=any -o Acquire::Retries=1 \
        -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 update
    rm -rf /var/lib/apt/lists/*
')"
docker cp "$CA_BUNDLE" "$container:/tmp/agentsfs-apt-ca.crt"
docker start --attach "$container"
# Check container status explicitly: do not depend on attach exit semantics.
[ "$(docker inspect --format '{{.State.ExitCode}}' "$container")" = 0 ] || {
    echo 'Base preparation failed; the original image tag is unchanged' >&2
    exit 1
}
docker commit --change "CMD $base_cmd" --change "LABEL $LABEL=$MARKER" \
    "$container" "$BASE_IMAGE"
echo "Prepared local $BASE_IMAGE using $MIRROR (shadows the stock tag)"
