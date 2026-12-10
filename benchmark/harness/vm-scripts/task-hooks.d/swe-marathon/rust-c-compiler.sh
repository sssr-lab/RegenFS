#!/bin/bash
# Task-specific hooks for swe-marathon/rust-c-compiler.

agentfs_task_verifier_network() {
    echo bridge
}

# Trusted verifier-only preparation. The canonical scorer invokes phases in its
# separate private container before executing the unchanged original grader.
# Parameters are explicit arguments; never inherit a process-global mirror.
agentfs_task_verifier_bootstrap() {
    local phase="${1:?missing bootstrap phase}"
    [ "$#" -ge 2 ] || { echo "mirror argument required" >&2; return 2; }
    local mirror="$2"
    case "$phase" in
        apt_sources)
            if [ -n "$mirror" ]; then
                python3 - "$mirror" <<'PYTHON'
from pathlib import Path
import re
import sys

mirror = sys.argv[1].rstrip("/")
archive = re.compile(r"https?://(?:archive|security)\.ubuntu\.com/ubuntu(?=[/\s]|$)")
for name in ("/etc/apt/sources.list", "/etc/apt/sources.list.d/ubuntu.sources"):
    source = Path(name)
    if source.is_file():
        original = source.read_text()
        rewritten = archive.sub(lambda match: mirror, original)
        if rewritten != original:
            source.write_text(rewritten)
PYTHON
            fi
            ;;
        apt_update)
            timeout --kill-after=10s 120s apt-get update -o APT::Update::Error-Mode=any \
                -o Acquire::Retries=0 -o Acquire::http::Timeout=20 -o Acquire::https::Timeout=20
            ;;
        network_dependencies)
            for url in https://github.com/c-testsuite/c-testsuite https://github.com/nlsandler/writing-a-c-compiler-tests https://github.com/gcc-mirror/gcc; do
                curl -fsSL --connect-timeout 10 --max-time 30 "$url" -o /dev/null
            done
            if [ -f /app/compiler/Cargo.lock ]; then
                cd /app/compiler
                /usr/local/cargo/bin/cargo metadata --offline --locked --format-version 1 >/dev/null ||
                    timeout 120 /usr/local/cargo/bin/cargo fetch --locked
            fi
            ;;
        *) echo "unknown registered verifier bootstrap phase" >&2; return 2 ;;
    esac
}

agentfs_task_goal_command_patterns() {
    cat <<'EOF'
run_tests
ccc
c-testsuite
wacc
gcc.c-torture
EOF
}
