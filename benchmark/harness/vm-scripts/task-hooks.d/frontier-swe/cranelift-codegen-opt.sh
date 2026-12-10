#!/bin/bash
# Task-specific hooks for frontier-swe/cranelift-codegen-opt.

agentfs_task_sandbox_env() {
    # Exec sets HOME=/app, while v6 stores its default toolchain and build dependency
    # cache under /root. Cargo can consume this populated cache on a
    # read-only rootfs; targets remain in each project's writable workspace.
    # Match the upstream verifier's offline build without a registry override.
    cat <<'EOF'
{"RUSTUP_HOME":"/root/.rustup","CARGO_HOME":"/root/.cargo","CARGO_NET_OFFLINE":"true"}
EOF
}

agentfs_task_verifier_network() {
    echo none
}

agentfs_task_goal_command_patterns() {
    cat <<'EOF'
run-benchmarks
run_benchmarks
runtime_geo
compile_geo
benchmark-runner
wasmtime
EOF
}
