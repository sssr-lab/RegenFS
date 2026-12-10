"""Explicit filesystem-backed temporary namespace; no payload outside snapshots.

The derived read-only image uses symlinks, not workspace subdirectory binds:
those binds pin OverlayFS dentries across resident native checkpoints.
"""
from __future__ import annotations

import json
import hashlib
import io
import os
from pathlib import Path, PurePosixPath
import re
import stat
import tarfile

PROFILE_ID = 'workspace-temp-alias-v1'
LABEL_PREFIX = 'org.agentsfs.temporary.'
DESTINATIONS = {'/tmp': 'tmp', '/var/tmp': 'var-tmp'}


def _normalized(path):
    return isinstance(path, str) and re.fullmatch(r'/[A-Za-z0-9_./-]+', path) and path != '/' and all(
        part not in ('', '.', '..') for part in path[1:].split('/'))


def plan_task_state(sandbox, config, passwd, group):
    """Resolve only public image identity and paths; never consult the host HOME."""
    declared = sandbox.get('task_state_profile')
    if (not isinstance(declared, dict) or set(declared) - {'id', 'backing_root', 'install_roots'} or
            declared.get('id') != 'workspace-home-alias-v1' or declared.get('backing_root') != '.agentsfs-state'):
        raise ValueError('unsupported task state profile')
    environment = dict(row.split('=', 1) for row in config.get('Env', []) if '=' in row)
    declared_home = environment.get('HOME')
    environment.update(sandbox.get('task_state_environment', {}))
    user = config.get('User') or '0'
    name, _, explicit_group = user.partition(':')
    accounts = [row.split(':') for row in passwd.splitlines() if len(row.split(':')) >= 7]
    matches = [row for row in accounts if row[0] == name or name.isdecimal() and row[2] == name]
    if len(matches) != 1:
        raise ValueError('unsupported image USER without unique passwd identity')
    account = matches[0]
    uid, gid = int(account[2]), int(account[3])
    if explicit_group:
        if explicit_group.isdecimal():
            gid = int(explicit_group)
        else:
            groups = [row.split(':') for row in group.splitlines() if len(row.split(':')) >= 3]
            matches = [row for row in groups if row[0] == explicit_group]
            if len(matches) != 1:
                raise ValueError('unsupported image USER group identity')
            gid = int(matches[0][2])
    home = environment.get('HOME', account[5])
    environment['HOME'] = home
    selected = {key: environment.get(key) or home + suffix for key, suffix in (
        ('XDG_CACHE_HOME', '/.cache'), ('XDG_CONFIG_HOME', '/.config'), ('XDG_DATA_HOME', '/.local/share'))}
    selected['HOME'] = home
    for key in ('CARGO_HOME', 'RUSTUP_HOME', 'PIP_CACHE_DIR', 'NPM_CONFIG_CACHE', 'npm_config_cache', 'GOCACHE', 'GOPATH', 'UV_CACHE_DIR'):
        if key in environment:
            selected[key] = environment[key]
    workdir = sandbox['workdir']
    paths = sorted(set(selected.values()), key=lambda path: (len(path), path))
    roots, managed, nested = [], {}, {}
    install = declared.get('install_roots')
    install_paths = [path for path in install.get('paths', [])
                     if isinstance(path, str)] if isinstance(install, dict) and isinstance(install.get('paths'), list) else []
    for path in paths:
        if not _normalized(path):
            raise ValueError('unsupported non-normalized task HOME/cache path')
        if workdir.startswith(path + '/'):
            raise ValueError('unsupported HOME/cache ancestor of task workdir')
        if any(path == reserved or path.startswith(reserved + '/') or reserved.startswith(path + '/')
               for reserved in ('/pi-session', '/pi-control', '/pi-runtime', '/pi-runtime-state', '/opt/agentsfs-pi', '/work', '/task', '/tests', '/logs', '/tmp', '/var/tmp', '/run', '/dev')):
            raise ValueError('task HOME/cache collides with reserved namespace')
        if path == workdir or path.startswith(workdir + '/'):
            managed[path] = path[len(workdir):].lstrip('/') or '.'
            continue
        # The official Rust image keeps CARGO_HOME and RUSTUP_HOME in /usr/local:
        # a cache inside a declared install root lives in that root's alias.
        inside = next((root for root in install_paths if path == root or path.startswith(root + '/')), None)
        if inside is not None:
            nested[path] = inside
            continue
        parent = next((row for row in roots if path.startswith(row['path'] + '/')), None)
        if parent:
            managed[path] = parent['relative'] + path[len(parent['path']):]
        else:
            relative = '.agentsfs-state/' + ('home' if path == home else 'root-' + str(len(roots)))
            roots.append(dict(path=path, relative=relative))
            managed[path] = relative
    source_binding = None
    if 'install_roots' in declared:
        install = declared['install_roots']
        if (not isinstance(install, dict) or set(install) != {'schema_version', 'paths'} or
                type(install['schema_version']) is not int or install['schema_version'] != 1 or
                not isinstance(install['paths'], list) or not install['paths'] or
                any(not _normalized(path) for path in install['paths']) or
                len(set(install['paths'])) != len(install['paths'])):
            raise ValueError('invalid explicit install directory profile')
        source_binding = sandbox.get('task_state_source')
        if (not isinstance(source_binding, dict) or
                set(source_binding) != {'identity', 'base_image_id', 'execution_contract_sha256', 'source'} or
                not isinstance(source_binding['identity'], str) or source_binding['identity'].count(':') != 1 or
                source_binding['base_image_id'] != sandbox['temporary_state_profile']['base_image_id'] or
                re.fullmatch(r'[0-9a-f]{64}', str(source_binding['execution_contract_sha256'])) is None or
                not isinstance(source_binding['source'], dict)):
            raise ValueError('install directories require original task/source/image binding')
        reserved_paths = ('/pi-session', '/pi-control', '/pi-runtime', '/pi-runtime-state', '/opt/agentsfs-pi',
                          '/work', '/task', '/tests', '/logs', '/tmp', '/var/tmp', '/run', '/dev', '/proc', '/sys')
        def overlaps(left, right):
            return left == right or left.startswith(right.rstrip('/') + '/') or right.startswith(left.rstrip('/') + '/')
        for index, path in enumerate(sorted(install['paths'])):
            if any(overlaps(path, other) for other in (workdir, *reserved_paths, *managed)):
                raise ValueError('install directory overlaps workspace, managed state or reserved control namespace')
            if any(overlaps(path, volume) for volume in config.get('Volumes') or {}):
                raise ValueError('image VOLUME hides install directory provenance')
            relative = '.agentsfs-state/install-' + str(index)
            roots.append(dict(path=path, relative=relative))
            managed[path] = relative
        for path, root in nested.items():
            managed[path] = managed[root] + path[len(root):]
    roots.sort(key=lambda row: row['path'])
    result = dict(**declared, identity=dict(declared_user=config.get('User', ''), uid=uid, gid=gid,
                declared_home=declared_home,
                passwd_home=account[5], effective_home=home), environment=selected,
                roots=roots, managed_paths=managed, workdir=workdir,
                temporary_aliases=temporary_profile(dict(workdir=workdir, temporary_state_profile=sandbox['temporary_state_profile']))['aliases'],
                classification='managed filesystem state; neither blanket PIN nor approved omission',
                external_special_state=['/run', '/dev/shm', 'devices/sockets/services outside managed filesystem scope'])
    if source_binding is not None:
        result['source_binding'] = source_binding
    return result


# PAX records that tarfile applies to TarInfo fields and writes back when the
# seed is sealed in PAX format. Any other record (xattrs, ACLs, atime, sparse
# maps) would be dropped, so it is rejected instead.
SEED_PAX_FIELDS = dict(path=('name', str), linkpath=('linkname', str), uid=('uid', int), gid=('gid', int),
                       uname=('uname', str), gname=('gname', str), size=('size', int), mtime=('mtime', float))


def _pax_preserved(member, key, value):
    if key not in SEED_PAX_FIELDS or key == 'linkpath' and not (member.issym() or member.islnk()):
        return False
    field, kind = SEED_PAX_FIELDS[key]
    if key == 'path':  # a directory's PAX path keeps its trailing slash
        return value.rstrip('/') == member.name.rstrip('/')
    try:
        return kind(value) == kind(getattr(member, field))
    except (TypeError, ValueError):
        return False


def _seed_members(archive):
    members = archive.getmembers()
    seen = set()
    for member in members:
        name = member.name.rstrip('/')
        path = PurePosixPath(name)
        unsupported_pax = not all(_pax_preserved(member, key, value) for key, value in member.pax_headers.items())
        if (not name or path.is_absolute() or '..' in path.parts or str(path) != name or name in seen or
                not (member.isdir() or member.isfile() or member.issym() or member.islnk()) or unsupported_pax):
            raise ValueError('unsupported task seed archive path/type/metadata')
        seen.add(name)
    return members


def task_seed_roots(state):
    """The existing managed roots plus the two exact temporary aliases."""
    aliases = state.get('temporary_aliases', {})
    if set(aliases) != set(DESTINATIONS):
        raise ValueError('task seed requires both original temporary roots')
    return [*state['roots'], *[dict(path=path, relative=relative) for path, relative in aliases.items()]]


def _temporary_seed_empty(state, inventory=None):
    if inventory is None:
        seed = state.get('seed')
        if not isinstance(seed, dict) or 'inventory' not in seed:
            raise ValueError('complete original temporary seed inventory is required')
        inventory = seed['inventory']
    entries = {row['path']: row for row in inventory}
    aliases = {row['path']: row['relative'] for row in task_seed_roots(state) if row['path'] in DESTINATIONS}
    for relative in aliases.values():
        row = entries.get(relative)
        if (row is None or row['type'] != 'directory' or
                (row['mode'], row['uid'], row['gid']) != (0o1777, 0, 0)):
            raise ValueError('original temporary seed roots require real 1777:0:0 directories')
    return not any(path.startswith(relative + '/') for relative in aliases.values() for path in entries)


def seal_task_seed(state, archives, destination):
    """Normalize stopped-image archives into one coalesced workspace seed."""
    inventory = []
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode='w', format=tarfile.PAX_FORMAT) as sealed:
        for root in task_seed_roots(state):
            if root['path'] not in archives:
                raise ValueError('task seed is missing an original temporary or managed root archive')
            with tarfile.open(fileobj=io.BytesIO(archives[root['path']])) as source:
                members = _seed_members(source)
                prefix = PurePosixPath(root['path']).name
                if not any(row.name.rstrip('/') == prefix and row.isdir() for row in members):
                    raise ValueError('task seed root must be a real image directory')
                for member in members:
                    original = member.name.rstrip('/')
                    if original != prefix and not original.startswith(prefix + '/'):
                        raise ValueError('task seed archive escapes selected image root')
                    member.name = root['relative'] + original[len(prefix):]
                    # Every accepted record mirrors a field; the PAX writer regenerates
                    # the ones the renamed member still needs.
                    member.pax_headers = {}
                    if member.islnk():
                        if not member.linkname.startswith(prefix + '/'):
                            raise ValueError('task seed hardlink escapes coalesced root')
                        member.linkname = root['relative'] + member.linkname[len(prefix):]
                    content = source.extractfile(member).read() if member.isfile() else None
                    sealed.addfile(member, io.BytesIO(content) if content is not None else None)
                    inventory.append(dict(path=member.name, type='directory' if member.isdir() else 'file' if member.isfile() else 'symlink' if member.issym() else 'hardlink',
                        uid=member.uid, gid=member.gid, mode=member.mode, size=member.size, mtime=member.mtime,
                        link=member.linkname if member.issym() or member.islnk() else None,
                        sha256=hashlib.sha256(content).hexdigest() if content is not None else None))
    # Preserve original-image link targets literally; only reject archive writes
    # through a symlink. Targets resolve in the container, never on the host.
    links = {row['path'] for row in inventory if row['type'] == 'symlink'}
    for row in inventory:
        if any(str(parent) in links for parent in PurePosixPath(row['path']).parents):
            raise ValueError('task seed path traverses a symlink')
    _temporary_seed_empty(state, inventory)
    Path(destination).write_bytes(output.getvalue())
    return dict(state, seed=dict(archive=Path(destination).name, sha256=hashlib.sha256(output.getvalue()).hexdigest(), inventory=inventory,
                                source='owned stopped container of immutable public base image'))


def prepare_task_workspace(workspace, sandbox, seed_archive):
    state = sandbox.get('task_state')
    if state is None:
        if sandbox.get('task_state_profile'):
            raise ValueError('task state requires a sealed public image seed')
        return None
    _temporary_seed_empty(state)
    profile = temporary_profile(sandbox)
    if state['temporary_aliases'] != {path: profile['aliases'][path] for path in DESTINATIONS}:
        raise ValueError('task seed temporary aliases differ from declared workspace namespace')
    workspace = Path(workspace).resolve(strict=True)
    reserved = workspace / state['backing_root']
    if reserved.exists() or reserved.is_symlink():
        raise ValueError('reserved task state workspace namespace already exists')
    seed = Path(seed_archive)
    if not seed.is_file():
        raise ValueError('task state seed archive is missing')
    with tarfile.open(seed) as archive:
        members = _seed_members(archive)
        expected = {row['path']: row for row in state['seed']['inventory']}
        if set(expected) != {row.name for row in members}:
            raise ValueError('task state seed inventory differs')
        # These bytes become every method's base: they must be the sealed seed.
        digest = hashlib.sha256()
        with seed.open('rb') as stream:
            for block in iter(lambda: stream.read(1 << 20), b''):
                digest.update(block)
        if digest.hexdigest() != state['seed'].get('sha256'):
            raise ValueError('task state seed archive digest differs from the sealed seed')
        # Reject writes through seed symlinks before creating any archive member.
        links = {member.name: member for member in members if member.issym()}
        for member in members:
            allowed = member.name.startswith(state['backing_root'] + '/') or any(
                member.name == relative or member.name.startswith(relative + '/')
                for relative in state['temporary_aliases'].values())
            if not allowed or any(str(parent) in links for parent in PurePosixPath(member.name).parents):
                raise ValueError('task seed path traverses a symlink or reserved root')
        for relative in state['temporary_aliases'].values():
            parent = workspace
            for part in PurePosixPath(relative).parts[:-1]:
                parent /= part
                if parent.is_symlink() or parent.exists() and not parent.is_dir():
                    raise ValueError('temporary seed parent must be a real workspace directory')
            target = workspace / relative
            if target.exists() or target.is_symlink():
                raise ValueError('reserved temporary seed root already exists')
        if members:
            reserved.mkdir(mode=0o755)
            reserved.chmod(0o755)
        for member in members:
            target = workspace / member.name
            target.parent.mkdir(parents=True, exist_ok=True)
            if member.isdir():
                target.mkdir(exist_ok=True)
            elif member.isfile():
                target.write_bytes(archive.extractfile(member).read())
            elif member.issym():
                target.symlink_to(member.linkname)
            else:
                if member.linkname not in expected or expected[member.linkname]['type'] != 'file':
                    raise ValueError('unsupported forward/foreign task seed hardlink')
                os.link(workspace / member.linkname, target)
            if (target.lstat().st_uid, target.lstat().st_gid) != (member.uid, member.gid):
                os.chown(target, member.uid, member.gid, follow_symlinks=False)
            if not member.issym():
                target.chmod(member.mode)
        for member in reversed(members):
            os.utime(workspace / member.name, (member.mtime, member.mtime), follow_symlinks=False)
    from task_preparation import exclude_expected_outputs
    privacy = exclude_expected_outputs(reserved) if reserved.exists() else dict(removed=[])
    return dict(state, public_source_privacy=privacy)


def temporary_profile(sandbox):
    declared = sandbox.get('temporary_state_profile')
    if declared is None:
        return None
    if not isinstance(declared, dict) or set(declared) != {'id', 'backing_root', 'base_image_id'}:
        raise ValueError('temporary profile requires exactly id/backing_root/base_image_id')
    root = declared['backing_root']
    workdir = sandbox.get('workdir', '')
    if (declared['id'] != PROFILE_ID or not isinstance(root, str) or
            re.fullmatch(r'[A-Za-z0-9_./-]+', root) is None or
            PurePosixPath(root).is_absolute() or any(p in ('', '.', '..') for p in root.split('/')) or
            PurePosixPath(root).name != '.agentsfs-tmp' or
            not isinstance(workdir, str) or re.fullmatch(r'/[A-Za-z0-9_./-]+', workdir) is None or
            any(p in ('.', '..') for p in workdir.split('/')) or workdir == '/' or
            workdir in DESTINATIONS or any(workdir.startswith(p + '/') for p in DESTINATIONS) or
            re.fullmatch(r'sha256:[0-9a-f]{64}', str(declared['base_image_id'])) is None):
        raise ValueError('invalid normalized temporary namespace/profile identity')
    result = {**declared, 'workdir': workdir.rstrip('/'),
            'aliases': {path: root + '/' + name for path, name in DESTINATIONS.items()},
            'required_persistent_paths': [root], 'required_recoverable_paths': [root],
            'strict_empty_paths': ['/run', '/dev/shm'],
            'checkpoint_scope': 'required workspace filesystem payload; all methods, oracle, export and storage accounting',
            'seed': {'mode': 0o1777, 'uid': 0, 'gid': 0, 'empty': True}}
    if sandbox.get('workspace_metadata') is not None:
        binding = sandbox['workspace_metadata']
        if (binding.get('image_id') != declared['base_image_id'] or binding.get('workdir') != workdir):
            raise ValueError('original WORKDIR root metadata image/path differs')
        result['workspace_metadata'] = binding
    if sandbox.get('task_state') is not None:
        result['task_state'] = sandbox['task_state']
        # Public evidence and observers deliberately omit the source inventory.
        # Such path views cannot establish whether original temporary payload was empty.
        seed = sandbox['task_state'].get('seed')
        inventory = seed.get('inventory') if isinstance(seed, dict) else None
        result['seed']['empty'] = (_temporary_seed_empty(sandbox['task_state'], inventory)
                                   if inventory is not None else None)
        result['aliases'].update({row['path']: row['relative'] for row in sandbox['task_state']['roots']})
        install = sandbox['task_state'].get('install_roots', {}).get('paths', [])
        result['required_recoverable_paths'] += [row['relative'] for row in sandbox['task_state']['roots'] if row['path'] in install]
        result['checkpoint_scope'] = 'required temporary payload plus managed HOME/cache under native method policy; complete filesystem oracle/export/storage; NoCP placement only'
        if install:
            result['checkpoint_scope'] = ('required temporary/HOME/cache/install payload in the existing managed workspace; '
                'namespace placement does not establish control-reference quiescence or native checkpoint eligibility')
    return result


def image_labels(profile):
    labels = {LABEL_PREFIX + name: str(profile[name]) for name in ('id', 'backing_root', 'base_image_id', 'workdir')}
    if profile.get('task_state') is not None:
        labels[LABEL_PREFIX + 'task_state_sha256'] = hashlib.sha256(json.dumps(profile['task_state'], sort_keys=True).encode()).hexdigest()
    return labels


def validate_image_profile(sandbox, image_info):
    profile = temporary_profile(sandbox)
    if profile is None:
        return None
    if profile.get('task_state') is not None:
        _temporary_seed_empty(profile['task_state'])
    labels = image_info.get('Config', {}).get('Labels') or {}
    if any(labels.get(key) != value for key, value in image_labels(profile).items()):
        raise ValueError('derived temporary image lacks exact base/profile/namespace provenance')
    if image_info.get('Id') != sandbox.get('image_id') or image_info['Id'] == profile['base_image_id']:
        raise ValueError('temporary profile requires a distinct immutable derived image')
    return {**profile, 'derived_image_id': image_info['Id'], 'image_labels_verified': True,
            'payload_required': True, 'regenerable_paths': []}


def exclude_reserved_namespaces(workspace, roots):
    """List the reserved namespaces in the workspace repository's local exclude file.

    They sit in the task's own work tree as untracked paths, so the agent's
    ordinary git stash -u, clean -fd or add -A moved or deleted them (
     w1-medium 36: git stash -u took.agentsfs-tmp and.agentsfs-state,
    stash pop failed, git stash drop discarded them). Listed in .git/info/exclude
    they are ignored: nothing tracked, staged or diffed changes, existing exclude
    lines stay, and -x/-a still reach them as any ignored path. A workspace
    without its own .git directory is left untouched. Every method starts from
    this frozen tree, so all of them get the same file."""
    workspace = Path(workspace)
    git = workspace / '.git'
    if git.is_symlink() or not git.is_dir():
        return dict(status='not_a_git_work_tree', patterns=[])
    info, exclude = git / 'info', git / 'info' / 'exclude'
    if info.is_symlink() or info.exists() and not info.is_dir():
        raise ValueError('workspace .git/info must be a real directory')
    if exclude.is_symlink() or exclude.exists() and not exclude.is_file():
        raise ValueError('workspace .git/info/exclude must be a regular file')
    patterns = ['/' + PurePosixPath(root).as_posix().strip('/') + '/' for root in roots]
    owner = git.lstat()
    created = not info.exists()
    if created:
        info.mkdir(mode=0o755)
        info.chmod(0o755)
        if os.geteuid() == 0:
            os.chown(info, owner.st_uid, owner.st_gid, follow_symlinks=False)
    existing = exclude.read_text() if exclude.exists() else None
    added = [pattern for pattern in patterns if pattern not in (existing or '').splitlines()]
    if added:
        with exclude.open('a') as stream:
            if existing and not existing.endswith('\n'):
                stream.write('\n')
            stream.write('# RegenFS reserved task-state namespaces (harness layout, not task content)\n')
            stream.write(''.join(pattern + '\n' for pattern in added))
        if existing is None:
            exclude.chmod(0o644)
            if os.geteuid() == 0:
                os.chown(exclude, owner.st_uid, owner.st_gid, follow_symlinks=False)
    return dict(status='excluded', path='.git/info/exclude', patterns=patterns, added=added,
                existing_lines_kept=existing is not None, info_directory_created=created)


def prepare_temporary_workspace(workspace, sandbox, *, seed_archive=None):
    profile = temporary_profile(sandbox)
    if profile is None:
        return None
    workspace = Path(workspace).resolve(strict=True)
    if profile.get('workspace_metadata') is not None:
        info = workspace.lstat(); expected = profile['workspace_metadata']
        if (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (expected['uid'], expected['gid'], expected['mode']):
            raise ValueError('original WORKDIR root metadata differs before alias preparation')
    target = workspace / profile['backing_root']
    # This namespace belongs only to this profile. Never merge or erase a seed.
    if target.exists() or target.is_symlink():
        raise ValueError('reserved temporary workspace namespace already exists')
    parent = workspace
    for part in PurePosixPath(profile['backing_root']).parts[:-1]:
        parent /= part
        if parent.is_symlink() or parent.exists() and not parent.is_dir():
            raise ValueError('temporary backing parent must be a real workspace directory')
        if not parent.exists():
            parent.mkdir(mode=0o755)
            parent.chmod(0o755)
    target.mkdir(mode=0o755)
    target.chmod(0o755)
    if sandbox.get('task_state') is None:
        for name in DESTINATIONS.values():
            directory = target / name
            directory.mkdir(mode=0o1777)
            directory.chmod(0o1777)
    state = prepare_task_workspace(workspace, sandbox, seed_archive)
    if state is not None:
        for name in DESTINATIONS.values():
            info = (target / name).lstat()
            if not stat.S_ISDIR(info.st_mode) or (stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid) != (0o1777, 0, 0):
                raise ValueError('restored temporary roots require real 1777:0:0 directories')
    git_exclude = exclude_reserved_namespaces(workspace, [profile['backing_root'],
                                                          *([state['backing_root']] if state is not None else [])])
    return {**profile, 'reserved_namespace_created': True, 'payload_required': True, 'task_state': state,
            'git_exclude': git_exclude}


SEED_TYPES = {'directory': 'directory', 'file': 'file', 'hardlink': 'file', 'symlink': 'symlink'}


def verify_seeded_workspace(workspace, sandbox, prepared):
    """Read-only: the method's view of a frozen workspace that prepare_temporary_workspace
    seeded before the method built its base from it.

    Every method takes that seeded tree as its initial state (NoCP and CRAB copy it,
    the overlay methods use it as lower, BranchFS as base, ContextFS imports it), so
    its view must already hold the reserved namespace, exactly: the temporary roots as
    real 1777:0:0 directories and the sealed seed inventory with its types, sizes and
    link targets, nothing more. Anything else under the reserved roots is refused, as
    seeding into an existing namespace always was."""
    profile = temporary_profile(sandbox)
    if profile is None or not isinstance(prepared, dict) or prepared.get('reserved_namespace_created') is not True:
        raise ValueError('seeded workspace verification requires its prepared temporary namespace')
    workspace = Path(workspace).resolve(strict=True)

    def real_directory(path):
        for parent in (path, *path.parents):
            if parent == workspace:
                break
            if parent.is_symlink():
                raise ValueError('seeded reserved namespace path is a symlink in the method base')
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError('seeded reserved namespace root is not a real directory in the method base')
        return info

    target = workspace / profile['backing_root']
    real_directory(target)
    if {entry.name for entry in target.iterdir()} != set(DESTINATIONS.values()):
        raise ValueError('method base temporary namespace differs from the seeded workspace')
    for name in DESTINATIONS.values():
        info = real_directory(target / name)
        if (stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid) != (0o1777, 0, 0):
            raise ValueError('seeded temporary roots require real 1777:0:0 directories in the method base')
    state = prepared.get('task_state')
    if state is None:
        if any(any((target / name).iterdir()) for name in DESTINATIONS.values()):
            raise ValueError('method base temporary roots are not the empty seeded roots')
        return {**prepared, 'seed_placement': 'method base: frozen workspace seeded before the method mount'}
    expected = {row['path']: row for row in state['seed']['inventory']}
    found = {}
    for top in (workspace / state['backing_root'], target):
        if not top.exists() and not top.is_symlink():
            continue
        real_directory(top)
        for directory, names, files in os.walk(top):
            for name in names + files:
                path = Path(directory) / name
                found[str(path.relative_to(workspace))] = path.lstat()
    missing, unexpected = sorted(set(expected) - set(found)), sorted(set(found) - set(expected))
    if missing or unexpected:
        raise ValueError('method base differs from the sealed task seed: missing %s, unexpected %s' % (
            missing[:5], unexpected[:5]))
    for relative, info in found.items():
        row = expected[relative]
        kind = ('directory' if stat.S_ISDIR(info.st_mode) else 'file' if stat.S_ISREG(info.st_mode)
                else 'symlink' if stat.S_ISLNK(info.st_mode) else 'other')
        if (kind != SEED_TYPES.get(row['type']) or row['type'] == 'file' and info.st_size != row['size'] or
                kind == 'symlink' and os.readlink(workspace / relative) != row['link']):
            raise ValueError('method base differs from the sealed task seed at ' + relative)
    return {**prepared, 'seed_placement': 'method base: frozen workspace seeded before the method mount'}


def configure_temporary_namespace(docker, sandbox):
    profile = temporary_profile(sandbox)
    if profile is not None:
        # Native config.ts defaults to these three; a non-null array replaces it.
        docker['tmpfs'] = ['/run']
    return profile


def validate_live_aliases(workspace, sandbox, inspected, container_root, *, record_changes=False):
    """The actual guest temporary namespace. Before the agent runs everything must
    hold. After it (record_changes: terminal assessment, restore boundaries) a
    reserved backing directory inside the workspace that the agent removed or whose
    type, mode or owner changed is its own action: returned as
    temporary_backing_changed, not an infrastructure failure. The tmpfs set, the
    mounts and the alias links themselves stay fail-closed."""
    profile = temporary_profile(sandbox)
    if profile is None:
        return None
    host = inspected['HostConfig']
    if set((host.get('Tmpfs') or {}).keys()) != {'/run'}:
        raise ValueError('temporary profile actual tmpfs differs from /run only')
    mounts = inspected.get('Mounts', [])
    if any((m.get('Destination') == alias or alias.startswith(m.get('Destination', '') + '/') or
            m.get('Destination', '').startswith(alias + '/')) and m.get('Destination') != profile['workdir']
           for m in mounts for alias in profile['aliases']):
        raise ValueError('temporary aliases must not be overmounted')
    # Read the actual guest namespace, not host output/seal parents. World
    # sticky temporary directories must remain searchable by dropped-UID tools.
    guest_root = Path(container_root)
    # Exact image metadata is initial provenance, not a restriction on a
    # writable task's later root. Observe final/restore state without resetting it.
    info = (guest_root / profile['workdir'].lstrip('/')).lstat()
    if not stat.S_ISDIR(info.st_mode):
        raise ValueError('actual guest WORKDIR root must remain a real directory')
    current_root = dict(uid=info.st_uid, gid=info.st_gid, mode=stat.S_IMODE(info.st_mode))
    traversal = []
    def searchable(logical):
        path = guest_root
        if not path.stat().st_mode & 0o001:
            raise ValueError('guest temporary route root is not world searchable')
        for part in PurePosixPath(logical).parts[1:]:
            path /= part
            info = path.lstat()
            if not stat.S_ISDIR(info.st_mode) or not info.st_mode & 0o001:
                raise ValueError('guest temporary route is not a real world searchable directory: ' + logical)
        traversal.append(logical)
    rows, changed = [], []
    for destination, relative in profile['aliases'].items():
        expected = profile['workdir'] + '/' + relative
        alias = Path(container_root) / destination.lstrip('/')
        if not alias.is_symlink() or os.readlink(alias) != expected:
            raise ValueError('actual immutable temporary symlink differs')
        if destination in DESTINATIONS:
            searchable(str(PurePosixPath(destination).parent))
        try:
            if destination in DESTINATIONS:
                searchable(expected)
            target = Path(workspace) / relative
            for parent in (target, *target.parents):
                if parent == Path(workspace):
                    break
                if parent.is_symlink():
                    raise ValueError('temporary backing path is a symlink')
            info = target.lstat()
            if not stat.S_ISDIR(info.st_mode) or destination in DESTINATIONS and (stat.S_IMODE(info.st_mode) != 0o1777 or
                    (info.st_uid, info.st_gid) != (profile['seed']['uid'], profile['seed']['gid'])):
                raise ValueError('temporary backing directory type/sticky mode/root ownership differs')
        except (OSError, ValueError) as error:
            if not record_changes:
                raise
            changed.append({'destination': destination, 'workspace_relative_path': relative, 'literal_target': expected,
                            'error_type': type(error).__name__, 'failure': str(error)[:1000]})
            continue
        rows.append({'destination': destination, 'workspace_relative_path': relative,
                     'literal_target': expected, 'mode': stat.S_IMODE(info.st_mode),
                     'uid': info.st_uid, 'gid': info.st_gid, 'payload_required': destination in DESTINATIONS})
    return {'id': PROFILE_ID, 'qualified': True, 'aliases': rows,
            'strict_empty_paths': profile['strict_empty_paths'], 'payload_required': True,
            'guest_temporary_routes_world_searchable': traversal, 'workspace_metadata': current_root,
            **({'temporary_backing_changed': changed} if record_changes else {})}


def profile_dockerfile(sandbox, base_user='', *, base_ref):
    """Alias sticky roots only after sealing their payload, or proving them empty."""
    profile = temporary_profile(sandbox)
    if profile is None:
        raise ValueError('explicit temporary profile required')
    if not isinstance(base_user, str) or base_user and re.fullmatch(r'[A-Za-z0-9_.:-]+', base_user) is None:
        raise ValueError('unsupported base image USER spelling')
    if not isinstance(base_ref, str) or re.fullmatch(r'agentsfs-temporary-base:[0-9a-f]{32}', base_ref) is None:
        raise ValueError('temporary Dockerfile requires an explicitly pinned owned local base tag')
    if profile.get('task_state') is not None:
        _temporary_seed_empty(profile['task_state'])
    checks = []
    for destination, relative in profile['aliases'].items():
        if destination not in DESTINATIONS:
            checks += [f'test ! -L {parent}' for parent in reversed(PurePosixPath(destination).parents) if str(parent) != '/']
            checks += [f'test -d {destination}', f'test ! -L {destination}',
                       f'rm -rf -- {destination}', f'ln -s {profile["workdir"]}/{relative} {destination}']
            continue
        checks += [f'test -d {destination}', f'test ! -L {destination}',
                   f'test "$(stat -c %a:%u:%g {destination})" = 1777:0:0']
        if profile.get('task_state') is None:
            checks += [f'test -z "$(find {destination} -mindepth 1 -maxdepth 1 -print -quit)"', f'rmdir {destination}']
        else:
            checks += [f'rm -rf -- {destination}']
        checks += [f'ln -s {profile["workdir"]}/{relative} {destination}']
    labels = ' '.join(key + '=' + json.dumps(value) for key, value in image_labels(profile).items())
    return ('FROM ' + base_ref + '\nUSER 0\nRUN set -eu; ' + ' && '.join(checks) +
            '\nUSER ' + (base_user or '0') + '\nLABEL ' + labels + '\n')
