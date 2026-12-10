"""Which processes reference a mounted workspace, read from /proc only.

Nothing here opens, stats or lists the mounted filesystem itself. A process in
another mount namespace (a task container) is matched by the mount's device in
its own mount table; the harness's own namespace is also matched by path.
"""
from __future__ import annotations

import os
from pathlib import Path


def _unescape(field):
    return (field.replace('\\040', ' ').replace('\\011', '\t').replace('\\012', '\n')
            .replace('\\134', '\\'))


def mountinfo(path):
    """(mount ID, major:minor, root within its filesystem, mount point) of every mount a process sees."""
    rows = []
    for line in Path(path).read_text().splitlines():
        fields = line.split()
        rows.append((fields[0], fields[2], _unescape(fields[3]), _unescape(fields[4])))
    return rows


def mount_device(mountpoint, proc='/proc'):
    """major:minor of the mount at this path in the harness's namespace, or None."""
    try:
        devices = [device for _, device, _, point in mountinfo(Path(proc) / 'self/mountinfo') if point == str(mountpoint)]
    except OSError:
        return None
    return devices[-1] if devices else None


def references(entry, mountpoint, device):
    """(kind, path, at_root) of every reference one process holds on the mount:
    its cwd, root, open file descriptors and file mappings. at_root marks a
    cwd or root that is the mounted filesystem's own root directory."""
    target = str(Path(mountpoint))
    entry = Path(entry)
    mounts = mountinfo(entry / 'mountinfo')
    ids = {mount_id for mount_id, mounted, _, _ in mounts if mounted == device}

    def resolve(link):
        try:
            path = os.readlink(link)
        except OSError:
            return None, False
        if path == target:
            return path, True
        if path.startswith(target.rstrip('/') + '/'):
            return path, False
        containing = [(len(point), mounted, root, point) for _, mounted, root, point in mounts
                      if path == point or path.startswith(point.rstrip('/') + '/')]
        if device is None or not containing or max(containing)[1] != device:
            return None, False
        _, _, root, point = max(containing)
        return path, path == point and root == '/'

    found = []
    for kind in ('cwd', 'root'):
        path, at_root = resolve(entry / kind)
        if path is not None:
            found.append(dict(kind=kind, path=path, at_root=at_root))
    for descriptor in sorted((entry / 'fd').iterdir(), key=lambda item: int(item.name)):
        path, at_root = resolve(descriptor)
        if path is None:
            try:
                info = (entry / 'fdinfo' / descriptor.name).read_text()
            except OSError:
                continue
            if not any(line.split()[1:2] and line.split()[1] in ids for line in info.splitlines() if line.startswith('mnt_id:')):
                continue
            try:
                path = os.readlink(descriptor)
            except OSError:
                path = None
        found.append(dict(kind='fd', path=path, at_root=False, fd=int(descriptor.name)))
    if device is not None:
        major, minor = (int(value) for value in device.split(':'))
        mapped = '%02x:%02x' % (major, minor)
        for line in (entry / 'maps').read_text().splitlines():
            fields = line.split()
            if len(fields) > 3 and fields[3] == mapped:
                found.append(dict(kind='map', path=fields[5] if len(fields) > 5 else None, at_root=False))
    return found


def mount_holders(mountpoint, proc='/proc'):
    """Processes whose cwd, root, open files or mappings are on this mount: pid and comm only."""
    proc = Path(proc)
    device = mount_device(mountpoint, proc)
    holders = []
    for entry in sorted(proc.iterdir(), key=lambda item: item.name):
        if not entry.name.isdigit():
            continue
        try:
            if references(entry, mountpoint, device):
                holders.append(dict(pid=int(entry.name), comm=(entry / 'comm').read_text().strip()))
        except OSError:
            continue  # exited, or not ours to inspect
    return holders


def _cgroup(entry):
    for line in (Path(entry) / 'cgroup').read_text().splitlines():
        if line.startswith('0::'):
            return line[3:]
    raise RuntimeError('unified cgroup v2 membership unavailable')


def foreign_mounts(device, cgroup, proc='/proc'):
    """Containers other than one drained task container that mount this device, from /proc only.

    A container is a process pivoted into its own root filesystem: its root is
    not the harness's root. Any such process outside the drained container's
    cgroup subtree whose mount namespace mounts the device (a bind of the
    workspace or of a directory in it) is a match, whatever its runtime or
    labels. Processes sharing the harness's root, in its mount namespace or in
    a service's private copy of it, are not containers and are not matched;
    nothing here opens or stats the mount itself. A process that cannot be
    inspected fails the check rather than passing it.
    """
    proc = Path(proc)
    scope = cgroup.rstrip('/') + '/'
    own = os.readlink(proc / 'self/ns/mnt')
    harness_root = os.stat(proc / 'self/root')
    harness_root = (harness_root.st_dev, harness_root.st_ino)
    namespaces, matches, inspected = {}, [], 0
    for entry in sorted((item for item in proc.iterdir() if item.name.isdigit()), key=lambda item: int(item.name)):
        try:
            namespace = os.readlink(entry / 'ns/mnt')
            if namespace == own:
                continue
            membership = _cgroup(entry)
            if membership == cgroup or membership.startswith(scope):
                continue  # the drained container itself
            root = os.stat(entry / 'root')
            inspected += 1
            if (root.st_dev, root.st_ino) == harness_root:
                continue
            if namespace not in namespaces:
                namespaces[namespace] = [point for _, mounted, _, point in mountinfo(entry / 'mountinfo') if mounted == device]
            if namespaces[namespace]:
                matches.append(dict(pid=int(entry.name), comm=(entry / 'comm').read_text().strip(), cgroup=membership,
                                    mount_namespace=namespace, mount_points=namespaces[namespace]))
        except (FileNotFoundError, ProcessLookupError):
            continue  # exited while being read: it holds no namespace any more
    return dict(contract='foreign-workspace-mounts-v1', device=device, drained_cgroup=cgroup,
                processes_outside=inspected, container_namespaces=len(namespaces), matches=matches)


class RestoreDrainRefused(RuntimeError):
    """The task container still holds something an in-place restore cannot leave behind."""

    def __init__(self, message, receipt):
        super().__init__(message)
        self.receipt = receipt


def container_drain(init_pid, expected, mountpoint, proc='/proc'):
    """Prove the task container is drained for an in-place restore of the mount.

    expected maps the container-namespace PID of each process allowed to stay
    (its PID1, the Pi controller and the worker) to its role. A process the
    container started before its Pi controller is the container's own (the
    `sleep infinity` under an original `sh -c` PID1): it stays, as `original`.
    Every other live process in the container's cgroup subtree started after
    the controller, from the agent's tools: it is refused, never killed, since
    removing the container killed it and restarted PID1's services while
    killing it in a kept container would not. The processes that stay may
    reference the mount only by a cwd at its root, which an in-place restore
    keeps; any other cwd, root, open file or mapping on it is refused.
    """
    proc = Path(proc)

    def status(entry):
        fields = dict(line.split(':', 1) for line in (entry / 'status').read_text().splitlines() if ':' in line)
        return fields['Name'].strip(), fields['State'].split()[0], [int(value) for value in fields['NSpid'].split()]

    def started(entry):
        return int((entry / 'stat').read_text().rsplit(')', 1)[1].split()[19])

    def cgroup(entry):
        for line in (entry / 'cgroup').read_text().splitlines():
            if line.startswith('0::'):
                return line[3:]
        raise RuntimeError('unified cgroup v2 membership unavailable')

    init = proc / str(init_pid)
    scope = cgroup(init)
    depth = len(status(init)[2]) - 1
    device = mount_device(mountpoint, proc)
    if device is None:
        # Without the mount's device a task container's references cannot be seen.
        raise RestoreDrainRefused('the workspace is not a mount point in the harness mount table: ' + str(mountpoint),
                                  dict(contract='in-place-restore-drain-v1', mountpoint=str(mountpoint), device=None))
    members = []
    for entry in sorted((item for item in proc.iterdir() if item.name.isdigit()), key=lambda item: int(item.name)):
        try:
            path = cgroup(entry)
            if path != scope and not path.startswith(scope.rstrip('/') + '/'):
                continue
            comm, state, nspids = status(entry)
            if state in ('Z', 'X'):
                continue  # exited; a zombie holds no file, cwd or mapping
            namespace_pid = nspids[depth] if len(nspids) > depth else None
            members.append((entry, dict(pid=int(entry.name), namespace_pid=namespace_pid, comm=comm, state=state,
                                        start_ticks=started(entry), role=expected.get(namespace_pid))))
        except FileNotFoundError:
            continue  # exited while being read
    controller = [row['start_ticks'] for _, row in members if row['role'] == 'controller']
    processes, strays, refused = [], [], []
    for entry, row in members:
        if row['role'] is None and controller and row['start_ticks'] < controller[0]:
            row['role'] = 'original'
        if row['role'] is None:
            strays.append(row)
            continue
        try:
            held = references(entry, mountpoint, device)
        except FileNotFoundError:
            continue  # exited while being read
        processes.append(dict(row, references=held))
        refused += [dict(row, **reference) for reference in held
                    if not (reference['kind'] == 'cwd' and reference['at_root'])]
    receipt = dict(contract='in-place-restore-drain-v1', mountpoint=str(mountpoint), device=device, cgroup=scope,
                   processes=processes, strays=strays, refused_references=refused,
                   missing_roles=sorted(set(expected.values()) - {row['role'] for row in processes}))
    if strays or refused or receipt['missing_roles']:
        raise RestoreDrainRefused('task container is not drained for an in-place restore: ' + '; '.join(
            ['process %s(%d) still runs' % (row['comm'], row['pid']) for row in strays] +
            ['%s %s(%d) holds %s %s' % (row['role'], row['comm'], row['pid'], row['kind'], row['path']) for row in refused] +
            ['%s process not found' % role for role in receipt['missing_roles']]), receipt)
    return receipt
