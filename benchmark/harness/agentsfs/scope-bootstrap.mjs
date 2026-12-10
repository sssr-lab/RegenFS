/** Same PID/token attach contract as the existing scope worker; no command classifier. */
export const SCOPE_BOOTSTRAP = [
    'set -u',
    'scope_dir="$AGENTFS_SCOPE_CONTROL_DIR"',
    'scope_token="$AGENTFS_SCOPE_CONTROL_TOKEN"',
    'scope_pid_pending="$scope_dir/.pid.$$"',
    'scope_umask=$(umask)', 'umask 077',
    'printf "%s %s\\n" "$$" "$scope_token" > "$scope_pid_pending"',
    'mv "$scope_pid_pending" "$scope_dir/pid"',
    'scope_attached=0', 'scope_attempt=0',
    'while [ "$scope_attempt" -lt 500 ]; do',
    ' if IFS= read -r scope_reply 2>/dev/null < "$scope_dir/ready" && [ "$scope_reply" = "$scope_token" ]; then scope_attached=1; break; fi',
    ' if IFS= read -r scope_reply 2>/dev/null < "$scope_dir/abort" && [ "$scope_reply" = "$scope_token" ]; then echo "AgentFS scope attachment aborted; command not executed" >&2; exit 125; fi',
    ' scope_attempt=$((scope_attempt + 1))', ' sleep 0.01', 'done',
    'if [ "$scope_attached" != 1 ]; then echo "AgentFS scope attachment timed out; command not executed" >&2; exit 125; fi',
    // Marks the command start for the worker clock (the bridge watches for it).
    ': > "$scope_dir/started"',
    'umask "$scope_umask"',
    'unset AGENTFS_SCOPE_CONTROL_DIR AGENTFS_SCOPE_CONTROL_TOKEN scope_dir scope_token scope_pid_pending scope_reply scope_attempt scope_attached scope_umask',
].join('\n');
export const shellQuote = value => "'" + String(value).replaceAll("'", "'\\''") + "'";
export function scopedCommand(command, shell = '/bin/bash') {
    return SCOPE_BOOTSTRAP + '\nexec ' + shellQuote(shell) + ' -c ' + shellQuote(command);
}
