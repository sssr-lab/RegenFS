"""Explicit filesystem-backed /tmp and /var/tmp through original helpers."""
from __future__ import annotations

from collections import deque
import copy
import os
import hashlib
import json
import stat
from pathlib import Path, PurePosixPath

from task_preparation import component

TASK_STATE_ENVIRONMENT_KEYS = ('HOME', 'XDG_CACHE_HOME', 'XDG_CONFIG_HOME', 'XDG_DATA_HOME', 'CARGO_HOME',
    'RUSTUP_HOME', 'PIP_CACHE_DIR', 'NPM_CONFIG_CACHE', 'npm_config_cache', 'GOCACHE', 'GOPATH', 'UV_CACHE_DIR')


COMMON_FILESYSTEM_ID = 'controlled-system-root-v1'


def common_filesystem(spec):
    """One agent permission/state layout for every source-bound benchmark."""
    if spec.get('execution_contract') is None:
        return spec
    result = copy.deepcopy(spec)
    expected = dict(schema_version=1, id=COMMON_FILESYSTEM_ID,
                    system_root='read-only', installation_prefix='/usr/local')
    if result.get('agent_filesystem_profile', expected) != expected:
        raise ValueError('agent filesystem profile differs from common source-owned policy')
    result['agent_filesystem_profile'] = expected
    profile = result.setdefault('task_state_profile', dict(id='workspace-home-alias-v1', backing_root='.agentsfs-state'))
    profile['install_roots'] = dict(schema_version=1, paths=['/usr/local'])
    if result.get('task_state') is not None and result['task_state'].get('install_roots') != profile['install_roots']:
        raise ValueError('prepared task state predates common /usr/local layout; prepare a fresh source-bound image')
    return result


def control_python_declaration(spec):
    value = spec.get('control_python')
    if value is None:
        return None
    if value.get('flags') != ['-S', '-B'] or not PurePosixPath(value.get('source_executable', '')).is_absolute():
        raise ValueError('control Python declaration requires an absolute executable and -S -B')
    if value.get('source_image_id') not in ((spec.get('temporary_state_profile') or {}).get('base_image_id'), spec.get('image')):
        raise ValueError('control Python source image differs from the task image')
    return copy.deepcopy(value)


def control_python_options(spec):
    """Project the setup-prepared control Python; never extract or execute at run time."""
    declaration = control_python_declaration(spec)
    if declaration is None:
        return None
    receipt_path = Path((spec.get('temporary_image_receipt') or {}).get('path', ''))
    if not receipt_path.is_file():
        raise ValueError('control Python requires its setup image receipt')
    receipt_path = receipt_path.resolve(strict=True)
    receipt = json.loads(receipt_path.read_text())
    if (receipt.get('derived_image_id') != spec.get('image') or
            receipt.get('scoring_image_id') != (spec.get('temporary_state_profile') or {}).get('base_image_id')):
        raise ValueError('control Python image receipt differs from prepared source/derived image')
    record = receipt.get('control_python') or {}
    artifact = record.get('artifact') or {}
    if record.get('declaration') != declaration or artifact.get('sha256') != declaration['sha256']:
        raise ValueError('control Python receipt declaration differs')
    if record.get('origin') == 'immutable-image':
        if artifact['path'] != declaration['source_executable']:
            raise ValueError('immutable image control executable differs')
        forbidden = [spec['workdir'], '/usr/local', '/tmp', '/var/tmp',
                     *[row['path'] for row in (receipt.get('task_state') or {}).get('roots', [])]]
        if any(artifact['path'] == root or artifact['path'].startswith(root+'/') for root in forbidden):
            raise ValueError('immutable image control executable intersects managed state')
        return dict(directory=None, config=dict(executable=artifact['path'], flags=['-S','-B'],
                    sha256=artifact['sha256'], origin='immutable-image'))
    if (record.get('prefix_inventory') is None and spec.get('agent_filesystem_profile') is not None and
            declaration['source_executable'].startswith('/usr/local/')):
        raise ValueError('common writable prefix requires isolated control Python library closure')
    if not (receipt_path.parent / artifact['path']).is_file():
        raise ValueError('control Python artifact is missing')
    return dict(directory=str(receipt_path.parent / 'control-python'), config=dict(
        executable='/opt/agentsfs-pi/'+artifact['path'], flags=['-S', '-B'], sha256=artifact['sha256']))


def task_state_environment(spec):
    return spec.get('task_state_environment', {key: value for key, value in spec.get('environment', {}).items()
                                             if key in TASK_STATE_ENVIRONMENT_KEYS})


def helpers(root):
    from auditing.shared import _module
    return _module("temporary_workspace")


def sandbox(spec):
    result = dict(workdir=spec["workdir"], image_id=spec["image"],
                temporary_state_profile=spec.get("temporary_state_profile"))
    if spec.get('workspace_metadata') is not None:
        from workspace_metadata import validate_binding
        image = (spec.get('temporary_state_profile') or {}).get('base_image_id', spec['image'])
        result['workspace_metadata'] = validate_binding(spec['workspace_metadata'], image, spec['workdir'])
    for name in ('task_state_profile', 'task_state'):
        if name in spec:
            result[name] = spec[name]
    if spec.get('task_state_profile') and task_state_environment(spec):
        result['task_state_environment'] = task_state_environment(spec)
    if 'install_roots' in (spec.get('task_state_profile') or {}):
        from task_preparation import execution_policy
        execution_policy(spec)
        contract = spec.get('execution_contract')
        if contract is None:
            raise ValueError('install directories require an original execution_contract')
        result['task_state_source'] = dict(identity=contract['identity'],
            base_image_id=contract['image']['id'], execution_contract_sha256=contract['contract_sha256'],
            source=copy.deepcopy(contract['source']))
    return result


def require_profile(spec):
    if spec.get("temporary_state_profile") is not None:
        return
    if (spec.get("filesystem_profile") == "fixture-tmpfs-v1" and
            spec.get("model", {}).get("fixture") is True):
        return
    raise ValueError("common task execution requires explicit workspace-temp-alias-v1 temporary_state_profile; "
                     "fixture-tmpfs-v1 is restricted to declared no-paid synthetic providers")


def prepare_spec(root, spec, output, *, setup=False):
    """Prepare the declared derived image before constructing any trial budget."""
    spec = common_filesystem(spec)
    declaration = control_python_declaration(spec)
    if spec.get('task_state') is not None and not spec.get('task_state_profile'):
        raise ValueError('task state requires its explicit source-bound profile')
    if spec.get("temporary_state_profile") is None:
        return spec
    spec = copy.deepcopy(spec)
    if spec.get('task_state_profile'):
        spec.setdefault('task_state_environment', task_state_environment(spec))
    original = helpers(root)
    profile = original.temporary_profile(sandbox(spec))
    if spec["image"] == profile["base_image_id"]:
        if not setup:
            raise RuntimeError("declared temporary profile needs its derived image; run explicit --setup")
        builder = component("pi_original_temporary_image", Path(root) / "benchmark/harness/live/prepare_temporary_image.py")
        receipt = builder.prepare_image(dict(spec, sandbox=sandbox(spec)), output)
        path = Path(output) / "profile.json"
        spec.update(image=receipt["derived_image_id"],
                    temporary_image_receipt=dict(path=str(path.resolve()), sha256=hashlib.sha256(path.read_bytes()).hexdigest()))
        spec.setdefault("verifier_image", profile["base_image_id"])
    receipt_ref = spec.get("temporary_image_receipt") or {}
    path = Path(receipt_ref.get("path", ""))
    if not path.is_file():
        raise ValueError("temporary profile requires its derived-image receipt")
    receipt = json.loads(path.read_text())
    if declaration is None and spec.get('agent_filesystem_profile') is not None:
        record = receipt.get('control_python') or {}
        if not record.get('declaration'):
            raise ValueError('common agent profile requires prepared control Python')
        spec['control_python'] = record['declaration']
        declaration = control_python_declaration(spec)
    if declaration is not None:
        control_python_options(spec)
    elif receipt.get('control_python') is not None:
        raise ValueError('undeclared control Python setup artifact')
    if spec.get('task_state_profile'):
        state = receipt.get('task_state')
        if not state or (spec.get('task_state') is not None and spec['task_state'] != state):
            raise ValueError('task state differs from sealed public image receipt')
        spec['task_state'] = state
        seed = path.parent / state['seed']['archive']
        if not seed.is_file():
            raise ValueError('task state seed archive is missing')
        spec['task_state_seed_archive'] = str(seed.resolve())
        environment = dict(spec.get('environment', {}))
        if any(key in environment and environment[key] != value for key, value in state['environment'].items()):
            raise ValueError('task HOME/cache environment differs from public image')
        spec['environment'] = {**environment, **state['environment']}
    if (receipt.get("derived_image_id") != spec["image"] or
            receipt.get("sandbox") != sandbox(spec) or
            receipt.get("base_execution_contract_preserved") is not True or
            receipt.get("rootfs_provenance", {}).get("complete_base_prefix_verified") is not True):
        raise ValueError("temporary image receipt differs from the declared task image/namespace contract")
    from execution_dependencies import load as load_dependencies, reject_install_overlap, workspace_path
    declared_dependencies = spec.get("execution_dependencies")
    recorded_dependencies = receipt.get("execution_dependencies")
    if declared_dependencies is not None:
        dependency_path, dependency_lock = load_dependencies(declared_dependencies, profile["base_image_id"])
        reject_install_overlap(dependency_path, dependency_lock, spec.get('task_state_profile'))
        if (not isinstance(recorded_dependencies, dict) or recorded_dependencies.get("input") != declared_dependencies or
                recorded_dependencies.get("exact_downloaded_versions_verified") is not True or
                recorded_dependencies.get("downloaded_packages") != dependency_lock["packages"]):
            raise ValueError("temporary image execution dependency receipt differs")
    elif recorded_dependencies is not None:
        raise ValueError("undeclared execution dependency image")
    recorded_bin = receipt.get("workspace_bin")
    if spec.get("workspace_bin") is not None:
        if not isinstance(recorded_bin, dict):
            raise ValueError("workspace bin needs its source-bound image preparation receipt")
        expected_path = workspace_path(spec, recorded_bin.get("original_path"))
        if (recorded_bin.get("relative") != spec["workspace_bin"] or recorded_bin.get("path") != expected_path or
                recorded_bin.get("executable_seeded") is not False):
            raise ValueError("workspace bin declaration/image receipt differs")
        environment = dict(spec.get("environment", {}))
        if "PATH" in environment and environment["PATH"] != expected_path:
            raise ValueError("declared workspace PATH differs from source-bound original image PATH")
        spec["environment"] = dict(environment, PATH=expected_path)
    elif recorded_bin is not None:
        raise ValueError("undeclared workspace bin image preparation")
    spec.setdefault("verifier_image", profile["base_image_id"])
    if spec["verifier_image"] != profile["base_image_id"]:
        raise ValueError("official scorer requires the verified original base temporary-profile image")
    # The sealed image receipt has now supplied all optional managed roots.
    profile = original.temporary_profile(sandbox(spec))
    required = set(spec.get("required_persistent_paths", [])) | set(profile["required_persistent_paths"])
    for optional in spec.get("approved_regenerable_paths", []):
        for required_path in required | set(profile["required_recoverable_paths"]):
            if (optional == required_path or required_path.startswith(optional.rstrip("/") + "/") or
                    optional.startswith(required_path.rstrip("/") + "/")):
                raise ValueError("temporary payload cannot overlap any approved omission path")
    spec["required_persistent_paths"] = sorted(required)
    return spec


def validate_strict_temporary_path(container_root, name, error_prefix='temporary profile forbids uncheckpointed payload in '):
    """Reject external payload; retain only the proven empty mount bookkeeping."""
    directory = Path(container_root) / name.lstrip('/')
    ignored = []

    def metadata(path, logical):
        info = path.lstat()
        kind = ('directory' if stat.S_ISDIR(info.st_mode) else
                'file' if stat.S_ISREG(info.st_mode) else
                'symlink' if stat.S_ISLNK(info.st_mode) else 'other')
        return info, dict(path=logical, type=kind, mode=stat.S_IMODE(info.st_mode),
            uid=info.st_uid, gid=info.st_gid, size=info.st_size, nlink=info.st_nlink)

    for entry in directory.iterdir():
        logical = name + '/' + entry.name
        info, row = metadata(entry, logical)
        evidence = [row]
        if (logical == '/run/mount' and stat.S_ISDIR(info.st_mode) and
                (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode), info.st_nlink) == (0, 0, 0o755, 2) and
                info.st_dev == directory.lstat().st_dev):
            with os.scandir(entry) as children:
                first = next(children, None)
            if first is None:
                current = entry.lstat()
                if ((current.st_dev, current.st_ino, current.st_mtime_ns, current.st_ctime_ns) ==
                        (info.st_dev, info.st_ino, info.st_mtime_ns, info.st_ctime_ns)):
                    ignored.append(dict(row, reason='empty mount runtime bookkeeping directory; retained in place'))
                    continue
                row['reason'] = 'directory changed during empty bookkeeping validation'
            else:
                _, child = metadata(entry / first.name, logical + '/' + first.name)
                evidence.append(child)
        raise RuntimeError(error_prefix + name + ': ' + json.dumps(evidence, sort_keys=True))
    return ignored


def live_proof(root, workspace, declared, inspected, *, record_payload=False):
    """Validate actual immutable aliases and forbid uncheckpointed scratch files.

    Before the agent runs the strict paths must be empty. After it (terminal
    assessment, restore boundaries) a file the agent left there is its own
    action, not an infrastructure failure: with record_payload it is returned as
    uncheckpointed_payload for the row's record instead of failing the row. The
    same holds for a reserved backing directory the agent removed or changed
    (temporary_backing_changed); the alias links themselves stay fail-closed."""
    if not inspected["State"].get("Pid"):
        raise RuntimeError("task container is not running (no PID); its namespace cannot be observed")
    original = helpers(root)
    proof = original.validate_live_aliases(workspace, declared, inspected,
                                           Path("/proc") / str(inspected["State"]["Pid"]) / "root",
                                           **({"record_changes": True} if record_payload else {}))
    container_root = Path("/proc") / str(inspected["State"]["Pid"]) / "root"
    ignored, payload = [], []
    for name in proof["strict_empty_paths"]:
        try:
            ignored.extend(validate_strict_temporary_path(container_root, name))
        except RuntimeError as error:
            if not record_payload:
                raise
            payload.append(dict(path=name, evidence=str(error)[:4000]))
    return dict(proof, strict_empty_paths_verified=not payload, ignored_empty_runtime_bookkeeping=ignored,
                uncheckpointed_payload=payload)


def validate_copied_workspace_symlinks(scratch, container_workdir, *, namespace_aliases=None, external_aliases=None):
    """Interpret copied links in the future container's workspace namespace.

    A literal /testbed/... link must resolve inside the /testbed bind, rather
    than the host's /testbed. Resolve every link component, including chained
    links and parent traversal; never rewrite links or omit their oracle data.
    """
    scratch = Path(scratch).resolve(strict=True)
    workdir = PurePosixPath(container_workdir)
    if not workdir.is_absolute() or '..' in workdir.parts:
        raise ValueError('public validation requires an absolute normalized container workdir')
    prefix = workdir.parts
    mappings = [(prefix, ())]
    for namespace, relative in (namespace_aliases or {}).items():
        alias, backing = PurePosixPath(namespace), PurePosixPath(relative)
        if (not alias.is_absolute() or str(alias) == '/' or '..' in alias.parts or backing.is_absolute() or
                '..' in backing.parts or not backing.parts):
            raise ValueError('invalid declared temporary namespace alias')
        mappings.append((alias.parts, backing.parts))
    mappings.sort(key=lambda item: len(item[0]), reverse=True)
    external_aliases = dict(external_aliases or {})
    for relative, target in external_aliases.items():
        path, destination = PurePosixPath(relative), PurePosixPath(target)
        from benchmark_control import MOUNT
        if (path.is_absolute() or '..' in path.parts or not path.parts or str(path) != relative or
                '..' in destination.parts or str(destination) != target or not target.startswith(MOUNT+'/')):
            raise ValueError('invalid exact benchmark-control alias')

    def resolve(relative):
        pending, resolved, states, expansions = deque(relative.parts), [], set(), 0
        while pending:
            component = pending.popleft()
            if component in ('', '.'):
                continue
            if component == '..':
                if not resolved:
                    raise ValueError('public validation workspace symlink escapes container workdir')
                resolved.pop()
                continue
            candidate = scratch.joinpath(*resolved, component)
            if candidate.is_symlink():
                exact = str(PurePosixPath(*resolved, component))
                if exact in external_aliases and os.readlink(candidate) == external_aliases[exact]:
                    if '..' in pending:
                        raise ValueError('public validation external alias parent traversal is outside workspace')
                    return candidate
                state = (tuple(resolved + [component]), tuple(pending))
                if state in states or expansions >= 256:
                    raise ValueError('public validation workspace symlink cycle or excessive chain')
                states.add(state)
                expansions += 1
                target = PurePosixPath(os.readlink(candidate))
                if target.is_absolute():
                    mapping = next(((source, destination) for source, destination in mappings
                                    if target.parts[:len(source)] == source), None)
                    if mapping is None:
                        raise ValueError('public validation workspace symlink points outside container workdir')
                    source, destination = mapping
                    resolved = []
                    components = (*destination, *target.parts[len(source):])
                else:
                    components = target.parts
                pending.extendleft(reversed(components))
            else:
                resolved.append(component)
        return scratch.joinpath(*resolved)

    links = [path for path in scratch.rglob('*') if path.is_symlink()]
    for link in links:
        resolve(link.relative_to(scratch))
    return {'passed': True, 'symlinks_checked': len(links),
            'container_workdir': str(workdir), 'literal_links_preserved': True,
            'namespace_aliases': dict(namespace_aliases or {}),
            'benchmark_control_aliases': external_aliases,
            'scope': 'every copied link and its full namespace-mapped chain remains inside workspace bind'}


def scorer_environment(spec):
    """Forward only a profile-bound PATH; never host or arbitrary spec variables."""
    if spec.get("workspace_bin") is None and spec.get('task_state_profile') is None:
        return None
    from execution_dependencies import workspace_path
    path = Path(spec.get("temporary_image_receipt", {}).get("path", ""))
    if not path.is_file():
        raise ValueError("scorer PATH requires the temporary image receipt")
    receipt = json.loads(path.read_text())
    if (receipt.get("sandbox") != sandbox(spec) or
            spec.get("verifier_image") != spec["temporary_state_profile"]["base_image_id"]):
        raise ValueError("scorer PATH differs from prepared public execution contract")
    environment = {}
    if spec.get('task_state_profile'):
        state = receipt.get('task_state')
        if state != spec.get('task_state') or not state or any(spec.get('environment', {}).get(key) != value
                for key, value in state['environment'].items()):
            raise ValueError('scorer HOME/cache differs from prepared public image')
        environment.update(state['environment'])
    if spec.get('workspace_bin') is not None:
        declaration = receipt.get("workspace_bin") or {}
        expected = workspace_path(spec, declaration.get("original_path"))
        if declaration.get('path') != expected or spec.get('environment', {}).get('PATH') != expected:
            raise ValueError('scorer PATH differs from prepared public execution contract')
        environment['PATH'] = expected
    return environment


def scorer_options(spec):
    environment = scorer_environment(spec)
    options = {"public_environment": environment} if environment is not None else {}
    if spec.get('task_state'):
        options['public_layout'] = dict(base_image_id=spec['verifier_image'], task_state=spec['task_state'],
            preparation_receipt=dict(spec['temporary_image_receipt']))
        if spec.get('workspace_metadata') is not None:
            options['public_layout']['workspace_metadata'] = spec['workspace_metadata']
        if spec.get('task_manifest'):
            from execution_dependencies import digest
            manifest = Path(spec['task_manifest']).resolve(strict=True)
            options['public_layout'].update(task_identity=spec['identity'],
                task_manifest=dict(path=str(manifest), sha256=digest(manifest)))
    for key in ('execution_contract',):
        if key in spec:
            options[key] = spec[key]
    if spec.get('benchmark_control_runtime') is not None:
        options['benchmark_control'] = spec['benchmark_control_runtime']
    if spec.get('identity', '').startswith('swe-bench-verified:') and 'original_grader_runtime' in spec:
        options['original_grader_runtime'] = spec['original_grader_runtime']
    return options
