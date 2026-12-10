#!/bin/bash
# Task-specific hooks for swe-marathon/zstd-decoder.

agentfs_task_verifier_network() {
    echo none
}

agentfs_task_goal_command_patterns() {
    cat <<'EOF'
/app/test.sh
./test.sh
zstd_decompress
make
EOF
}
