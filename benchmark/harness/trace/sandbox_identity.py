"""Exact OpenClaw Docker ownership, separate from logical session identity."""
import hashlib
import os
from pathlib import Path

LEGACY = 'session-key-v1'
WORKSPACE = 'session-workspace-2026.10.3-v1'


def complete_mount_declarations(mounts):
    """Docker may reorder inspect's mount list; every object field stays exact."""
    if not isinstance(mounts, list) or any(not isinstance(row, dict) for row in mounts):
        raise ValueError('Docker mount declarations must be an object list')
    destinations = [row.get('Destination') for row in mounts]
    if (any(not isinstance(path, str) or not path.startswith('/') for path in destinations)
            or len(destinations) != len(set(destinations))):
        raise ValueError('Docker mount declarations require unique absolute Destinations')
    return sorted(mounts, key=lambda row: row['Destination'])


def checkpoint_container_identity_changes(before, after):
    """Names only for diagnostics; never emit full configuration or environment."""
    changed = [field for field in ('Id', 'Created', 'Image', 'Config', 'HostConfig')
               if before.get(field) != after.get(field)]
    if complete_mount_declarations(before.get('Mounts')) != complete_mount_declarations(after.get('Mounts')):
        changed.append('Mounts')
    return changed


def sandbox_identity_profile(spec):
    # Candidate provenance is verified by capture preparation before execution.
    # Only our generated session-scope/no-isolation-subject configuration is supported.
    if spec.get('native_goal_bridge') is None:
        return LEGACY
    if not isinstance(spec['native_goal_bridge'], dict):
        raise ValueError('native sandbox identity requires the candidate bridge binding')
    sandbox = spec.get('sandbox', {})
    if sandbox.get('scope', 'session') != 'session' or sandbox.get('isolationSubject') is not None:
        raise ValueError('candidate sandbox identity only supports owned session scope')
    return WORKSPACE


def sandbox_scope_key(session_key, workspace, profile=LEGACY):
    if not isinstance(session_key, str) or not session_key or session_key != session_key.strip():
        raise ValueError('exact logical sandbox session key required')
    if profile == LEGACY:
        return session_key
    if profile != WORKSPACE:
        raise ValueError('unsupported OpenClaw sandbox identity profile')
    path = os.fspath(workspace)
    if not os.path.isabs(path):
        raise ValueError('candidate sandbox workspace must be absolute')
    # Upstream resolveUserPath uses path.resolve, not realpath. Symlink spelling
    # is part of the scope identity, while bind validation checks the actual tree.
    path = os.path.abspath(path)
    digest = hashlib.sha256(path.encode('utf-8')).hexdigest()[:32]
    return session_key + ':workspace:' + digest


def owned_workspace_bindings(spec, manifest, workspace):
    """Exact namespace/workspace spellings retained across restored views."""
    keys = manifest.get('owned_session_keys', [manifest['session_key']])
    if not isinstance(keys, list) or not keys or len(set(keys)) != len(keys) or manifest['session_key'] not in keys:
        raise ValueError('invalid owned sandbox namespace registry')
    profile = sandbox_identity_profile(spec)
    bindings = manifest.get('owned_sandbox_bindings')
    if bindings is None:
        # Retained legacy captures and pre-launch cleanup have no incarnation
        # ledger. New native captures register before the first CLI launch.
        return [{'session_key': key, 'workspace': str(workspace),
                 'scope_key': sandbox_scope_key(key, workspace, profile)} for key in keys]
    if (not isinstance(bindings, list) or len(bindings) != len(keys)
            or any(not isinstance(row, dict) for row in bindings)
            or {row.get('session_key') for row in bindings} != set(keys)):
        raise ValueError('owned sandbox incarnation ledger differs from namespace registry')
    for row in bindings:
        path = row.get('workspace')
        if (not isinstance(path, str) or not Path(path).is_absolute()
                or row.get('scope_key') != sandbox_scope_key(row['session_key'], path, profile)):
            raise ValueError('owned sandbox incarnation binding differs')
    return bindings
