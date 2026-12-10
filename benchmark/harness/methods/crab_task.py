"""Same-image task shape through CRAB's public SandboxTemplate interface."""
from __future__ import annotations

import hashlib
import copy
import ipaddress
import inspect
import subprocess
from urllib.parse import urlsplit
import json
import stat
import os
from pathlib import Path
import posixpath
import re
import shutil

from events import atomic_json
from task_preparation import CORE_RLIMIT, memory_bytes
from temporary_state import validate_strict_temporary_path


def oci_limits(resources):
    if not isinstance(resources, dict) or set(resources) - {'cpus', 'memory', 'pids_limit'}:
        raise ValueError('CRAB task requires supported original CPU/memory/PID limits')
    limits = {}
    if resources.get('cpus') is not None:
        value = resources['cpus']
        if type(value) not in (int, float) or not 0 < value < float('inf'):
            raise ValueError('CRAB CPU limit must be finite and positive')
        limits['cpu'] = dict(period=100000, quota=max(1, int(value * 100000)))
    if resources.get('memory') is not None:
        size = memory_bytes(resources['memory'])
        if size <= 0:
            raise ValueError('CRAB memory limit must be positive')
        limits['memory'] = dict(limit=size)
    if resources.get('pids_limit') is not None:
        value = resources['pids_limit']
        if type(value) is not int or value <= 0:
            raise ValueError('CRAB PID limit must be positive')
        limits['pids'] = dict(limit=value)
    return limits


def deny_core_dumps(config):
    """Write the task containers' explicit core limit (0:0) into the runc spec;
    runc would otherwise inherit the harness session's limit."""
    process = config.setdefault('process', {})
    process['rlimits'] = [*(item for item in process.get('rlimits') or [] if item.get('type') != 'RLIMIT_CORE'),
                          dict(CORE_RLIMIT)]


def apply_execution_policy(config, policy, environment):
    """Replace native SDK grants with the observed original engine defaults."""
    reference = policy['security_reference']
    process, linux = config.setdefault('process', {}), config.setdefault('linux', {})
    for key in ('capabilities', 'noNewPrivileges', 'apparmorProfile', 'selinuxLabel', 'rlimits'):
        process.pop(key, None)
    process.update(copy.deepcopy(reference['security']['process']))
    deny_core_dumps(config)
    process['user'] = copy.deepcopy(reference['identity'])
    process['cwd'] = policy['workdir']
    process['args'] = [*(policy['entrypoint'] or []), *(policy['command'] or [])]
    process['env'] = [key + '=' + value for key, value in {**policy['environment'], **environment}.items()]
    config.setdefault('root', {})['readonly'] = not policy['writable_rootfs']
    for key in ('seccomp', 'maskedPaths', 'readonlyPaths'):
        linux.pop(key, None)
    linux.update(copy.deepcopy(reference['security']['linux']))
    resources = linux.setdefault('resources', {})
    for key in ('cpu', 'memory', 'pids'):
        resources.pop(key, None)
    observed = reference.get('resource_controls')
    if not isinstance(observed, dict):
        raise ValueError('actual Docker OCI resource controls are required; prepare a fresh reference')
    resources.update(copy.deepcopy(observed))
    expected = oci_limits(policy['resources'])
    for key in ('memory', 'pids'):
        if key in expected and (not isinstance(observed.get(key), dict) or
                                observed[key].get('limit') != expected[key]['limit']):
            raise ValueError('actual Docker OCI ' + key + ' limit differs from source-bound requirement')
    if 'cpu' in expected:
        cpu = observed.get('cpu') or {}
        if (not cpu.get('period') or cpu.get('quota', 0) / cpu['period'] != policy['resources']['cpus']):
            raise ValueError('actual Docker OCI CPU quota/period differs from source-bound requirement')
    # Preserve observed swap/reservation/OOM/swappiness and CPU/PID controls
    # verbatim. OCI memory.swap is not a new MiB quota to recompute here.
    caps = process.get('capabilities', {})
    if policy['network'] == 'no-network' and any('CAP_NET_ADMIN' in values or 'CAP_SYS_ADMIN' in values for values in caps.values()):
        raise ValueError('NO_NETWORK task engine defaults allow namespace firewall mutation; cannot enforce isolated control plane')



def controlled_native_mounts(config, bundle, workdir):
    """RW views stay inside the same owned native checkpoint rootfs."""
    bundle=Path(bundle)
    if not bundle.is_absolute() or bundle.resolve()!=bundle:
        raise ValueError('controlled native bundle is indirect')
    rootfs=bundle/'rootfs'
    paths=[workdir,'/pi-session','/pi-control']
    mounts=config.setdefault('mounts',[])
    if config.get('root',{}).get('readonly') is not True:
        raise ValueError('controlled native system root must be read-only')
    for path in paths:
        if not path.startswith('/') or '..' in Path(path).parts or path=='/':
            raise ValueError('controlled native writable path differs')
        if any(item.get('destination')==path for item in mounts):
            raise ValueError('controlled native writable mount already exists')
        mounts.append(dict(destination=path,source=str(rootfs/path.lstrip('/')),type='bind',
                           options=['rbind','rw','rprivate']))
    return paths


def apply_benchmark_control_mount(config, attachment):
    from benchmark_control import attachment_options
    mounts, _ = attachment_options(attachment)
    for source, destination, mode in mounts:
        if any(row.get('destination') == destination for row in config.setdefault('mounts', [])):
            raise ValueError('benchmark control mount is already present')
        config['mounts'].append(dict(destination=destination, source=source, type='bind',
            options=['rbind',mode,'rprivate']))

def initializer_barrier(argv, marker='/work/task-initialized', *, timeout_seconds=300):
    """Exec exact service argv after source sealing, never evaluate task bytes."""
    if not argv or any(not isinstance(value, str) for value in argv):
        raise ValueError('original service argv is absent or invalid')
    ticks = max(1, int(timeout_seconds * 10))
    script = ('marker=$1; remaining=$2; shift 2; '
              'while [ ! -f "$marker" ]; do [ "$remaining" -gt 0 ] || exit 124; '
              'remaining=$((remaining - 1)); sleep 0.1; done; exec "$@"')
    return ['/bin/sh', '-c', script, 'pi-task-initializer', marker, str(ticks), *argv]


class NativeNetworkPolicy:
    """Filter only an exact owned native lease; leave Inspector/gate intact.

    Namespace firewall state is outside restored task memory and survives the
    unchanged lease repair (addresses/routes only). A missing/replaced lease
    fails before restore; never recreate it after resumed task processes exist.
    """
    chain = 'AFS_PI_OFFLINE'

    def __init__(self, namespace, interceptor_url, *, run=subprocess.run):
        self.namespace, self.run = Path(namespace), run
        if not self.namespace.is_absolute() or self.namespace.is_symlink():
            raise ValueError('native task requires its exact owned network namespace')
        parsed = urlsplit(interceptor_url)
        if parsed.scheme != 'http' or not parsed.port or parsed.username or parsed.password:
            raise ValueError('native control plane requires a fixed local interceptor endpoint')
        self.ip = str(ipaddress.IPv4Address(parsed.hostname))
        self.port = parsed.port
        info = self.namespace.stat()
        self.incarnation = (info.st_dev, info.st_ino)
        self.rules = None
        match = re.fullmatch(r'ts-([0-9a-f]{8})', self.namespace.name)
        if not match:
            raise ValueError('native network lease name differs from pinned original namespace naming')
        self.peer = 'vh' + match[1]
        self.table = 'afs_pi_' + match[1]
        self.ingress = None
        self.installed = False

    def host_command(self, argv, **kwargs):
        try:
            return self.run(argv, capture_output=True, text=True, check=True, timeout=15, **kwargs).stdout
        except subprocess.CalledProcessError as error:
            raise RuntimeError(f"{argv[0]} failed ({error.returncode}): {(error.stderr or '').strip()[:500]}") from error

    def peer_identity(self):
        host = json.loads(self.host_command(['ip', '-j', 'link', 'show', 'dev', self.peer]))
        guest = json.loads(self.command('ip', ['-j', 'link', 'show', 'dev', 'eth0']))
        if (len(host) != 1 or len(guest) != 1 or host[0].get('link_index') != guest[0].get('ifindex') or
                guest[0].get('link_index') != host[0].get('ifindex')):
            raise RuntimeError('native NO_NETWORK veth peer identity differs from owned namespace')
        return dict(interface=self.peer, host_ifindex=host[0]['ifindex'], guest_ifindex=guest[0]['ifindex'])

    def install_ingress(self):
        self.peer_binding = self.peer_identity()
        addresses = json.loads(self.command('ip', ['-j', 'address', 'show', 'dev', 'eth0']))
        ips = [item['local'] for device in addresses for item in device.get('addr_info', []) if item.get('family') == 'inet']
        if len(ips) != 1:
            raise RuntimeError('native owned lease has ambiguous guest IPv4 identity')
        guest_ip = str(ipaddress.IPv4Address(ips[0]))
        family, table = 'netdev', self.table
        def match(left, right):
            return {'match': {'op': '==', 'left': left, 'right': right}}
        rules = [dict(add=dict(table=dict(family=family, name=table))),
            dict(add=dict(chain=dict(family=family, table=table, name='ingress', type='filter',
                hook='ingress', dev=self.peer, prio=-500, policy='drop'))),
            dict(add=dict(rule=dict(family=family, table=table, chain='ingress', expr=[
                match({'meta': {'key': 'protocol'}}, 'arp'), {'accept': None}]))),
            dict(add=dict(rule=dict(family=family, table=table, chain='ingress', expr=[
                match({'payload': {'protocol': 'ip', 'field': 'saddr'}}, guest_ip),
                match({'payload': {'protocol': 'ip', 'field': 'daddr'}}, self.ip),
                match({'payload': {'protocol': 'tcp', 'field': 'dport'}}, self.port), {'accept': None}])))]
        # Atomic host ingress transaction also catches CAP_NET_RAW/AF_PACKET,
        # which can bypass IP OUTPUT filters inside the guest namespace.
        self.host_command(['nft', '-j', '-f', '-'], input=json.dumps(dict(nftables=rules)))
        self.installed = True
        self.ingress = json.loads(self.host_command(['nft', '-j', 'list', 'table', family, table]))
        return dict(**self.peer_binding, guest_ip=guest_ip, table=table,
                    policy='host netdev ingress default drop; ARP and fixed native interceptor TCP only')

    def close(self):
        if self.installed:
            self.host_command(['nft', 'delete', 'table', 'netdev', self.table])
            self.installed = False

    def command(self, binary, args):
        return self.run(['nsenter', '--net=' + str(self.namespace), '--', binary, *args],
                        capture_output=True, text=True, check=True, timeout=15).stdout

    def check_identity(self):
        try:
            info = self.namespace.stat()
        except FileNotFoundError as error:
            raise RuntimeError('native network namespace incarnation is missing before restore') from error
        if (info.st_dev, info.st_ino) != self.incarnation:
            raise RuntimeError('native network namespace incarnation changed before restore')

    def install(self):
        self.check_identity()
        ingress = self.install_ingress()
        # Create a fresh chain atomically before connecting OUTPUT. Native
        # lease is not yet running any image service or task command.
        for binary in ('iptables', 'ip6tables'):
            self.command(binary, ['-w', '-N', self.chain])
            self.command(binary, ['-w', '-A', self.chain, '-o', 'lo', '-j', 'ACCEPT'])
            if binary == 'iptables':
                self.command(binary, ['-w', '-A', self.chain, '-d', self.ip, '-p', 'tcp', '--dport', str(self.port), '-j', 'ACCEPT'])
            self.command(binary, ['-w', '-A', self.chain, '-j', 'REJECT'])
            self.command(binary, ['-w', '-I', 'OUTPUT', '1', '-j', self.chain])
        self.rules = {binary: self.command(binary, ['-S']) for binary in ('iptables', 'ip6tables')}
        self.verify()
        return dict(mode='no-network', namespace=str(self.namespace), incarnation=self.incarnation,
            host_ingress=ingress, control_plane=dict(ip=self.ip, port=self.port), ipv4_rules=self.rules['iptables'],
            ipv6_rules=self.rules['ip6tables'], arbitrary_egress=False, dns_egress=False,
            policy='native owned lease; fixed interceptor only; unchanged Inspector/request gate')

    def verify(self):
        self.check_identity()
        if self.rules is None or self.ingress is None:
            raise RuntimeError('native NO_NETWORK filter has no installed proof')
        if self.peer_identity() != self.peer_binding:
            raise RuntimeError('native NO_NETWORK veth incarnation changed before/after restore')
        if json.loads(self.host_command(['nft', '-j', 'list', 'table', 'netdev', self.table])) != self.ingress:
            raise RuntimeError('native NO_NETWORK host ingress filter drift before/after restore')
        for binary, expected in self.rules.items():
            if self.command(binary, ['-S']) != expected:
                raise RuntimeError('native NO_NETWORK filter drift before/after restore')
        return True


def replace_public_workspace(rootfs, workdir, source, *, task_state=None):
    """Replace only fresh sandbox task contents, preserving its cwd root inode."""
    rootfs, source = Path(rootfs), Path(source)
    work = Path(workdir)
    if not work.is_absolute() or ".." in work.parts or work == Path("/"):
        raise ValueError("native task WORKDIR must be normalized and below root")
    target = rootfs / str(work).lstrip("/")
    if (not rootfs.is_absolute() or not rootfs.is_dir() or target.is_symlink() or
            not target.resolve().is_relative_to(rootfs.resolve())):
        raise RuntimeError("native task initialization path is not confined to its new owned rootfs")
    for reserved in ("/pi-control", "/pi-session", "/opt/agentsfs-pi", "/work", "/task"):
        path = Path(reserved)
        if work == path or work in path.parents or path in work.parents:
            raise ValueError("native task WORKDIR conflicts with the declared runtime/control namespace")
    target.mkdir(parents=True, exist_ok=True)
    for child in target.iterdir():
        if child.is_dir() and not child.is_symlink():
            shutil.rmtree(child)
        else:
            child.unlink()
    from workspace_metadata import copy_task_tree
    copy_task_tree(source, target, dirs_exist_ok=True)
    # Retain validation/reapplication of the separately sealed image seed.
    for row in (task_state or {}).get('seed', {}).get('inventory', []):
        path = target / row['path']
        if path.exists() or path.is_symlink():
            if row['type'] == 'hardlink':
                hardlink_target = target / row['link']
                if hardlink_target.is_symlink() or not hardlink_target.is_file():
                    raise ValueError('native task seed hardlink target is unavailable')
                path.unlink()
                os.link(hardlink_target, path)
            os.chown(path, row['uid'], row['gid'], follow_symlinks=False)
            if row['type'] != 'symlink':
                path.chmod(row['mode'])


def apply_oci_limits(config, resources):
    actual = config.setdefault("linux", {}).setdefault("resources", {})
    for name, limits in oci_limits(resources).items():
        actual.setdefault(name, {}).update(limits)
    return actual


def _temporary_profile(workdir, declared, task_state=None):
    from temporary_state import helpers
    return helpers(Path(__file__).resolve().parents[3]).temporary_profile(
        dict(workdir=workdir, temporary_state_profile=declared, task_state=task_state))


def _directory_chain(root, relative):
    """Never follow an image/workspace symlink through the host namespace."""
    current = Path(root)
    for part in relative.split("/"):
        current /= part
        if current.is_symlink() or current.exists() and not current.is_dir():
            raise ValueError("CRAB materialization directory is not a confined real directory: " + str(current))


def _alias_link_targets(alias, target):
    # The unchanged CRAB image exporter makes OCI absolute links relative.
    return (target, posixpath.relpath(target.lstrip("/"),
                                    start=posixpath.dirname(alias.lstrip("/")) or "."))


def apply_temporary_mount(config, profile):
    if profile is None:
        return
    mounts = config.setdefault("mounts", [])
    if any(item.get("destination") == "/run" for item in mounts):
        raise ValueError("CRAB temporary profile requires its explicit /run tmpfs without an existing override")
    mounts.append(dict(destination="/run", type="tmpfs", source="tmpfs",
                       options=["nosuid", "nodev", "noexec", "mode=755"]))


TEMPORARY_OBSERVER = 'import json, os, posixpath, stat, sys\nfrom pathlib import Path\n' + inspect.getsource(validate_strict_temporary_path) + r'''
def observe(profile, root=Path("/")):
    aliases, changed = [], []
    info = (root / profile['workdir'].lstrip('/')).stat()
    current_root = dict(uid=info.st_uid, gid=info.st_gid, mode=stat.S_IMODE(info.st_mode))
    identity = (profile.get('task_state') or {}).get('identity')
    if identity and (os.getuid(), os.getgid()) != (identity['uid'], identity['gid']):
        raise RuntimeError('actual native task execution identity differs from original image USER')
    for alias, relative in profile["aliases"].items():
        target = profile["workdir"] + "/" + relative
        if alias in ('/tmp', '/var/tmp') and not root.stat().st_mode & 0o001:
            raise RuntimeError('native temporary route root is not world searchable')
        parent = root
        for part in alias.lstrip("/").split("/")[:-1]:
            parent /= part
            if parent.is_symlink() or not parent.is_dir():
                raise RuntimeError("native temporary alias parent is not a real directory")
            if alias in ("/tmp", "/var/tmp") and not parent.stat().st_mode & 0o001:
                raise RuntimeError("native temporary route is not world searchable")
        path = root / alias.lstrip("/")
        expected_relative = posixpath.relpath(target.lstrip("/"),
            start=posixpath.dirname(alias.lstrip("/")) or ".")
        if not path.is_symlink() or os.readlink(path) not in (target, expected_relative):
            raise RuntimeError("actual native CRAB temporary alias differs")
        try:
            backing = root
            for part in target.lstrip("/").split("/"):
                backing /= part
                if backing.is_symlink() or not backing.is_dir():
                    raise RuntimeError("native temporary backing path is not a confined real directory")
                if alias in ("/tmp", "/var/tmp") and not backing.stat().st_mode & 0o001:
                    raise RuntimeError("native temporary route is not world searchable")
            info = backing.stat()
            if alias in ("/tmp", "/var/tmp") and (stat.S_IMODE(info.st_mode) != 0o1777 or (info.st_uid, info.st_gid) != (0, 0)):
                raise RuntimeError("native temporary backing sticky mode or root ownership differs")
        except (OSError, RuntimeError) as error:
            # After the agent ran, its own removal or change of a backing directory
            # is recorded (as on the container path); the alias link stays strict.
            if not profile.get('record_payload'):
                raise
            changed.append(dict(destination=alias, workspace_relative_path=relative, literal_target=target,
                                error_type=type(error).__name__, failure=str(error)[:1000]))
            continue
        aliases.append(dict(path=alias, target=target, literal_target=os.readlink(path),
                            mode=stat.S_IMODE(info.st_mode), uid=info.st_uid, gid=info.st_gid))
    mounts = {}
    control = profile.get('benchmark_control')
    control_mount = None
    for line in (root / "proc/self/mountinfo").read_text().splitlines():
        before, after = line.split(" - ", 1)
        fields = before.split()
        if control and fields[4] == control['destination']:
            if control_mount is not None or 'ro' not in fields[5].split(','):
                raise RuntimeError('native benchmark control mount must be uniquely read-only')
            control_mount = dict(mount_id=int(fields[0]), device=fields[2], options=fields[5].split(','))
        if fields[4] != '/' and any(fields[4] == alias or fields[4].startswith(alias + '/') or alias.startswith(fields[4] + '/')
                for alias in profile['aliases']):
            raise RuntimeError('native managed alias is overmounted')
        if fields[4] in profile["strict_empty_paths"]:
            if fields[4] in mounts:
                raise RuntimeError("ambiguous native temporary mount")
            mounts[fields[4]] = dict(filesystem=after.split()[0], options=fields[5].split(","))
    ignored = []
    if control:
        info = (root / control['destination'].lstrip('/')).stat()
        actual_identity = dict(device=info.st_dev, inode=info.st_ino)
        if control_mount is None or actual_identity != control['root_identity']:
            raise RuntimeError('native benchmark control external root identity differs')
        control_mount['root_identity'] = actual_identity
    payload = []
    for name in profile["strict_empty_paths"]:
        if mounts.get(name, {}).get("filesystem") != "tmpfs":
            raise RuntimeError("native temporary path lacks its actual tmpfs: " + name)
        try:
            ignored.extend(validate_strict_temporary_path(root, name,
                error_prefix='native CRAB task has uncheckpointed temporary payload in '))
        except RuntimeError as error:
            if not profile.get('record_payload'):
                raise
            payload.append(dict(path=name, evidence=str(error)[:4000]))
    return dict(id=profile["id"], aliases=aliases, strict_empty_paths_verified=not payload, workspace_metadata=current_root,
                ignored_empty_runtime_bookkeeping=ignored, uncheckpointed_payload=payload,
                mounts=mounts, benchmark_control=control_mount, observer_pid=os.getpid(), execution_identity=dict(uid=os.getuid(), gid=os.getgid()),
                task_state=profile.get('task_state'),
                scope="actual native sandbox mount namespace via public Sandbox.commands.run",
                **({'temporary_backing_changed': changed} if profile.get('record_payload') else {}))

if __name__ == "__main__":
    print(json.dumps(observe(json.loads(sys.argv[1])), sort_keys=True))
'''


def image_materialization_metadata(metadata, *, image, image_cache_root, workdir, temporary_profile=None, task_state=None,
                                   root_reference=None, root_scaffold=None):
    """Let declared image aliases be copied by the original native materializer.

    Its mkdir-before-copy order otherwise creates /tmp over the image's /tmp
    symlink. Only those exact verified aliases are omitted from mkdir. An
    optional same-image root scaffold restores metadata missing from export;
    the cache and original native materializer/checkpoint code stay unchanged.
    """
    if not isinstance(image, str) or re.fullmatch(r"sha256:[0-9a-f]{64}", image) is None:
        raise ValueError("CRAB task image must have an immutable image identity")
    cache = Path(image_cache_root).resolve(strict=True)
    rootfs = cache / image.removeprefix("sha256:") / "rootfs"
    _directory_chain(cache, image.removeprefix("sha256:") + "/rootfs")
    copies = metadata.get("rootfs_copy_paths", [])
    roots = [item for item in copies if item.get("destination") == "/"]
    if len(roots) != 1 or Path(roots[0].get("source", "")) != rootfs or not rootfs.is_dir():
        raise ValueError("CRAB image rootfs differs from its owned immutable image cache")
    if (not isinstance(workdir, str) or not workdir.startswith("/") or workdir == "/" or
            any(part in ("", ".", "..") for part in workdir[1:].split("/"))):
        raise ValueError("CRAB task WORKDIR must be normalized and below root")
    _directory_chain(rootfs, workdir.lstrip("/"))
    profile = _temporary_profile(workdir, temporary_profile, task_state)
    aliases = {} if profile is None else {alias: workdir + "/" + relative
                                         for alias, relative in profile["aliases"].items()}
    retained, skipped = [], []
    for relative in metadata.get("rootfs_init_dirs", []):
        if (not isinstance(relative, str) or relative.startswith("/") or
                any(part in ("", ".", "..") for part in relative.split("/"))):
            raise ValueError("CRAB rootfs init directory must be a normalized relative path")
        parent = posixpath.dirname(relative)
        if parent:
            _directory_chain(rootfs, parent)
        path, alias = rootfs / relative, "/" + relative
        if path.is_symlink():
            target = aliases.get(alias)
            literal = os.readlink(path)
            if target is None or literal not in _alias_link_targets(alias, target):
                raise ValueError("CRAB image init path is not its declared temporary alias: " + alias)
            _directory_chain(rootfs, target.lstrip("/"))
            skipped.append(dict(path=alias, literal_target=literal, target=target))
        else:
            _directory_chain(rootfs, relative)
            retained.append(relative)
    projected = dict(metadata, rootfs_init_dirs=retained)
    receipt = dict(
        image=image, image_rootfs=str(rootfs), skipped_image_alias_init_dirs=skipped,
        policy="preserve original image links; omit only declared alias mkdir before native copy")
    if root_reference is not None:
        from workspace_metadata import root_metadata
        wanted = root_reference.get('image_root_metadata') or {}
        if (root_reference.get('schema_version') != 2 or root_reference.get('image') != image or
                root_reference.get('reference', {}).get('removed') is not True or
                root_reference.get('daemon', {}).get('OSType') != 'linux' or
                set(wanted) != {'uid', 'gid', 'mode'} or (wanted['uid'], wanted['gid']) != (0, 0) or
                type(wanted['mode']) is not int or not 0 <= wanted['mode'] <= 0o7777 or
                (os.geteuid(), os.getegid()) != (0, 0)):
            raise ValueError('native image root requires a same-image owned 0:0 metadata reference')
        scaffold = Path(root_scaffold)
        if not scaffold.is_absolute() or scaffold.parent.resolve(strict=True) != scaffold.parent:
            raise ValueError('native image root scaffold requires an owned canonical parent')
        scaffold.mkdir(mode=0o700)
        entries = list(rootfs.iterdir())
        for entry in entries:
            if entry.is_symlink():
                (scaffold / entry.name).symlink_to(os.readlink(entry))
        scaffold.chmod(wanted['mode'])
        if root_metadata(scaffold) != wanted:
            raise ValueError('native image root scaffold metadata differs; ownership is not remapped')
        # The task workspace replaces the image WORKDIR, as the workspace bind
        # mount does for every other method: the image's own WORKDIR entries are
        # not merged under it (a merge kept image-only files visible and failed on
        # a symlink present in both). Only a top-level WORKDIR is a whole entry.
        top = workdir.lstrip('/').split('/')[0]
        omitted = workdir if workdir == '/' + top else None
        replacement = [dict(roots[0], source=str(scaffold))] + [
            dict(source=str(entry), destination='/' + entry.name) for entry in entries
            if not entry.is_symlink() and not (omitted and entry.name == top)]
        projected['rootfs_copy_paths'] = [part for item in copies for part in (replacement if item is roots[0] else [item])]
        receipt.update(image_root_metadata=wanted, original_cache_root_metadata=root_metadata(rootfs),
            root_scaffold=str(scaffold), root_metadata_reference=root_reference,
            root_copy_plan=replacement, image_workdir_replaced_by_workspace=omitted)
    return projected, receipt


def template_factory(compose_file, source, workdir, mounts, resources, receipt_path, *, temporary_profile=None, task_state=None, parent_receipt=None, execution_policy=None, environment=None, controller_config=None, image_root_reference=None, benchmark_control=None):
    """Return an original public template subclass, without replacing SDK code."""
    from crab.templates import DockerComposeTemplate, TemplateLaunchData

    class PiTaskTemplate(DockerComposeTemplate):
        def configure_runc_bundle(self, **kwargs):
            launched = super().configure_runc_bundle(**kwargs)
            bundle = Path(kwargs["bundle_dir"]) / "config.json"
            config = json.loads(bundle.read_text())
            if execution_policy:
                apply_execution_policy(config, execution_policy, environment or {})
                if execution_policy['network'] == 'no-network':
                    namespaces = [item for item in config['linux'].get('namespaces', []) if item.get('type') == 'network']
                    if len(namespaces) != 1 or not namespaces[0].get('path'):
                        raise ValueError('native NO_NETWORK requires exact owned lease, never host networking')
                    self.network_policy = NativeNetworkPolicy(namespaces[0]['path'], kwargs['engine'].interceptor_base_url)
                    try:
                        self.network_proof = self.network_policy.install()
                    except BaseException:
                        self.network_policy.close()
                        raise
            else:
                apply_oci_limits(config, resources)
                deny_core_dumps(config)
            if parent_receipt and parent_receipt.get("status") == "observing":
                from native_resource_collection import parent_task_cgroups_path
                config["linux"]["cgroupsPath"] = parent_task_cgroups_path(parent_receipt, kwargs["sandbox_id"])
            apply_temporary_mount(config, _temporary_profile(workdir, temporary_profile, task_state))
            controlled=bool((execution_policy or {}).get('filesystem_profile'))
            writable=controlled_native_mounts(config,Path(kwargs['bundle_dir']),workdir) if controlled else []
            apply_benchmark_control_mount(config, benchmark_control)
            self.controlled_sources=None
            if controlled:
                from .crab import controller_payload
                if controller_config is None:
                    raise ValueError('controlled native task requires its exact readonly controller payload')
                payload=controller_payload(Path(__file__).resolve().parents[1],controller_config,
                    kwargs['engine'].interceptor_base_url.rstrip('/')+'/v1')
                directory=Path(receipt_path).parent/'controller-source'
                directory.mkdir(mode=0o755)
                self.controlled_sources={}
                for name,content in payload.items():
                    path=directory/name
                    with path.open('x') as stream:stream.write(content)
                    path.chmod(0o444)
                    self.controlled_sources[name]=str(path.resolve())
                    config['mounts'].append(dict(destination='/pi-control/'+name,source=str(path.resolve()),
                        type='bind',options=['bind','ro','rprivate']))
            for source_path, destination, mode in mounts:
                if mode != "ro" or not Path(source_path).exists() or not destination.startswith("/"):
                    raise ValueError("CRAB common task binds only declared existing read-only runtime/instruction paths")
                config["mounts"].append(dict(destination=destination, source=str(Path(source_path).resolve()),
                                             type="bind", options=["rbind", "ro"]))
            original_service = list(config['process']['args'])
            if execution_policy:
                config['process']['args'] = initializer_barrier(original_service)
            bundle.write_text(json.dumps(config, indent=2) + "\n")
            metadata, materialization = image_materialization_metadata(launched.runtime_metadata,
                image=launched.image, image_cache_root=kwargs["engine"].image_cache_root,
                workdir=workdir, temporary_profile=temporary_profile, task_state=task_state,
                root_reference=image_root_reference, root_scaffold=Path(receipt_path).parent/'image-root-scaffold')
            if controlled:
                image_root=Path(materialization['image_rootfs'])
                if any((image_root/name).exists() or (image_root/name).is_symlink() for name in ('pi-session','pi-control')):
                    raise ValueError('controlled native image contains reserved instrumentation state')
                metadata['rootfs_init_dirs']=sorted(set(metadata.get('rootfs_init_dirs',[]))|{'pi-session','pi-control'})
            metadata["rootfs_copy_paths"] = [*metadata["rootfs_copy_paths"],
                dict(source=str(Path(source).resolve()), destination=workdir)]
            receipt = dict(sandbox_id=str(kwargs["sandbox_id"]), image=launched.image, workdir=workdir,
                cgroups_path=config["linux"].get("cgroupsPath"),
                parent_owner_token=parent_receipt.get("owner_token") if parent_receipt else None,
                resources=config["linux"]["resources"],
                execution_contract_sha256=(execution_policy or {}).get('execution_contract_sha256'),
                original_service_argv=original_service,
                initializer_barrier=bool(execution_policy),
                actual_process_policy={key: config['process'].get(key) for key in ('user','args','cwd','capabilities','noNewPrivileges','apparmorProfile','selinuxLabel')},
                actual_security={key: config['linux'].get(key) for key in ('seccomp','maskedPaths','readonlyPaths')},
                network_policy=getattr(self, 'network_proof', dict(mode='public', policy='original native owned bridge/NAT')),
                storage_quota_enforced=False, service_lifecycle=('source-declared original supervision outside checkpointed sandbox; caller CMD and native CRAB process restoration preserved'
                    if benchmark_control else 'original image ENTRYPOINT plus original runner CMD; native CRAB process restoration'),
                filesystem_profile=(execution_policy or {}).get('filesystem_profile'),
                original_writable_rootfs=(execution_policy or {}).get('original_writable_rootfs'),
                actual_root_readonly=config['root'].get('readonly'),writable_native_views=writable,
                readonly_controller_payload=self.controlled_sources,
                benchmark_control=benchmark_control,
                formal_qualified=False, bundle_sha256=hashlib.sha256(bundle.read_bytes()).hexdigest(),
                mounts=[dict(source=src, destination=dest, mode=mode) for src, dest, mode in mounts],
                task_scope="native restored rootfs; source copied before process launch", session_scope="native restored rootfs",
                task_state=task_state, managed_root=workdir, trusted_session='/pi-session', trusted_controller='/pi-control',
                materialization=materialization,
                temporary_mounts=[item for item in config["mounts"] if item.get("destination") in ("/run", "/dev/shm")])
            atomic_json(receipt_path, receipt)
            return TemplateLaunchData(runtime_metadata=metadata, metadata=dict(launched.metadata, pi_task=receipt),
                                      process_cwd=workdir, image=launched.image)

    return PiTaskTemplate(compose_file=compose_file, service_name="task")


def public_initialization(root, spec, rootfs, workspace, *, policy, image_root_actual, image_root_reference):
    """Receipt after successful public copy, before original services can run."""
    from evaluation import complete_filesystem_checks
    if not complete_filesystem_checks(spec):
        from workspace_metadata import root_metadata, check_root
        actual_root = check_root(rootfs / spec['workdir'].lstrip('/'), root_metadata(workspace))
        return dict(copy_completed=True, proved_before_service_exec=True, source_workspace=str(workspace),
            workdir=spec['workdir'], workspace_metadata=actual_root, content_equivalence='not_assessed',
            policy='owned pre-service copy barrier; no full content oracle', image_root_metadata=image_root_actual,
            image_root_reference=str(image_root_reference))
    if policy:
        from task_preparation import component
        oracle = component('pi_native_initialization_oracle', root / 'baseline/harness/common.py').oracle
        actual, expected = oracle(rootfs / spec['workdir'].lstrip('/')), oracle(workspace)
        if actual != expected:
            raise RuntimeError('native pre-service public source oracle differs')
        return dict(source_oracle_sha256=hashlib.sha256(json.dumps(expected, sort_keys=True).encode()).hexdigest(),
            proved_before_service_exec=True, policy='owned initializer marker is a launch barrier, not restore authority',
            image_root_metadata=image_root_actual, image_root_reference=str(image_root_reference))
    return None


class CrabTaskPlan:
    """Delay native launch until the external gate's host URL exists."""
    policy = "original native request/interceptor/Inspector scheduler; no caller-added saves"

    def __init__(self, root, output, spec, runtime, events):
        self.root, self.output, self.spec, self.runtime, self.events = Path(root), Path(output), spec, runtime, events
        self.output.mkdir(parents=True, exist_ok=False)
        self.workspace = self.output / "task-input"
        from workspace_metadata import copy_task_tree, check_root
        if spec.get("workspace_metadata") is not None:
            check_root(spec["workspace"], spec["workspace_metadata"])
        copy_task_tree(spec["workspace"], self.workspace)
        self.receipt = {}
        self.worker = None
        self.bridge = None
        self.resources = None

    def launch(self, gate_url, config, environment, public_task, *, session_source=None):
        from .crab import Crab, bootstrap_controller_rootfs
        from native_environment import inspect_crab_environment
        native = inspect_crab_environment(self.root, self.runtime, self.spec["native_environment"])
        if self.spec.get('agent_execution_policy'):
            from task_preparation import execution_policy, inspect_task_image
            actual = inspect_task_image(self.spec['image'])
            execution_policy(self.spec, actual)
        state = self.spec.get('task_state')
        import site
        site.addsitedir(str(Path(native["installed_package"]).parent))
        import crab
        if Path(crab.__file__).resolve().parent != Path(native["installed_package"]).resolve():
            raise RuntimeError("CRAB common factory import differs from the verified installed untouched source")
        config = dict(config)
        if 'controllerPython' in config:
            raise ValueError('control Python needs its separately validated setup artifact')
        from temporary_state import control_python_options
        control_python = control_python_options(self.spec)
        if control_python is not None:
            config['controllerPython'] = control_python['config']
        config.update(worker_command=["/opt/agentsfs-pi/node/bin/node", "/opt/agentsfs-pi/worker/dist/worker.js"],
                      sessionDir="/pi-session", agentDir="/pi-session/agent",
                      goalExtensionPath="/opt/agentsfs-pi/worker/node_modules/pi-codex-goal/extensions/index.ts")
        if session_source:
            session_source = Path(session_source).resolve(strict=True)
            config["sessionFile"] = config["sessionDir"] + "/" + session_source.name
        config["model"] = dict(config["model"], baseUrl=gate_url)
        config.pop("transportSocket", None)
        policy = self.spec.get('agent_execution_policy')
        root_reference = None
        if policy:
            from task_preparation import capture_runtime_reference
            daemon_pid = (native.get('daemon_resource_owner') or {}).get('pid')
            if type(daemon_pid) is not int or daemon_pid <= 0:
                raise ValueError('native image root requires its actual owned daemon PID')
            daemon_info = (Path('/proc') / str(daemon_pid)).stat()
            if (daemon_info.st_uid, daemon_info.st_gid) != (0, 0):
                raise ValueError('native image root currently supports only daemon owner 0:0')
            root_reference = capture_runtime_reference(policy, self.spec['image'], self.output/'image-root-reference.json',
                capture_root_metadata=True)
            root_reference['native_daemon_owner'] = dict(pid=daemon_pid, uid=daemon_info.st_uid, gid=daemon_info.st_gid)
            atomic_json(self.output/'image-root-reference.json', root_reference)
            identity = policy['security_reference']['identity']
            config['taskExecutionUser'] = str(identity['uid']) + ':' + str(identity['gid'])
        artifact = Path(self.runtime["artifact_dir"])
        mounts = [(str(artifact / "worker"), "/opt/agentsfs-pi/worker", "ro"),
                  (str(Path(self.runtime["worker_command"][0]).parent.parent), "/opt/agentsfs-pi/node", "ro"),
                  (str(public_task), "/task", "ro")]
        if control_python is not None and control_python['directory']:
            mounts.append((control_python['directory'], '/opt/agentsfs-pi/control-python', 'ro'))
        compose = self.output / "compose.json"
        service = dict(image=self.spec['image'], working_dir=self.spec['workdir'], environment=environment)
        if policy:
            service.update(entrypoint=policy['entrypoint'] or [], command=policy['command'] or [], user=policy['user'])
        else:
            service.update(entrypoint=['sleep'], command=['infinity'])
        atomic_json(compose, dict(services=dict(task=service)))
        template = template_factory(compose, self.workspace, self.spec["workdir"], mounts,
                                    self.spec["resources"], self.output / "oci-task.json",
                                    temporary_profile=self.spec.get("temporary_state_profile"), task_state=self.spec.get("task_state"),
                                    parent_receipt=native.get("owned_parent_resources"), execution_policy=policy, environment=environment,
                                    controller_config=config, image_root_reference=root_reference,
                                    benchmark_control=self.spec.get('benchmark_control_runtime'))
        from native_resource_collection import NativeTaskResources
        execution = self.spec.get("evaluation_execution")
        self.resources = NativeTaskResources(self.root, self.output, self.events,
            parent_receipt=native.get("owned_parent_resources"),
            **({"interval_sec": execution["resource_sampling_interval_s"], "enabled": execution["collection_enabled"]}
               if execution else {}))
        def initialize(sandbox):
            # The complete original image is the task environment, while the
            # mounted source contains the original materializer's PUBLIC view.
            # Replace only this new owned sandbox's task directory so excluded
            # private expected files cannot reappear through image copy merging.
            description = sandbox.engine.runtime.describe(sandbox.sandbox_id)
            if str(description.sandbox_id) != str(sandbox.sandbox_id) or description.runtime_name != 'runc':
                raise ValueError('owned native initializer runtime/run identity differs')
            rootfs = Path(description.metadata['rootfs_path'])
            image_root_actual = None
            if root_reference is not None:
                from workspace_metadata import check_root
                image_root_actual = check_root(rootfs, root_reference['image_root_metadata'])
            self.resources.bind(sandbox.engine.runtime, sandbox.sandbox_id, sandbox.engine.runtime_root, phase="fresh")
            replace_public_workspace(rootfs, self.spec["workdir"], self.workspace, task_state=state)
            self.initialization = public_initialization(self.root, self.spec, rootfs, self.workspace,
                policy=policy, image_root_actual=image_root_actual,
                image_root_reference=self.output/'image-root-reference.json')
            destination = rootfs / config["sessionDir"].lstrip("/")
            precreated=bool((policy or {}).get('filesystem_profile'))
            if precreated:
                if (destination.is_symlink() or not destination.is_dir() or any(destination.iterdir()) or
                        destination.stat().st_uid!=os.geteuid()):
                    raise ValueError('precreated trusted Pi session directory differs')
                destination.chmod(0o700)
            else:
                if destination.is_symlink() or destination.exists():
                    raise ValueError("reserved trusted Pi session path already exists")
                destination.mkdir(mode=0o700)
            identity = (policy['security_reference']['identity'] if policy else
                        (self.spec.get('task_state') or {}).get('identity', {}))
            os.chown(destination, identity.get('uid', 0), identity.get('gid', 0))
            if session_source:
                target = destination / session_source.name
                target.write_bytes(session_source.read_bytes())
                os.chown(target, identity.get('uid', 0), identity.get('gid', 0))
            if policy:
                base_url = sandbox.engine.interceptor_base_url.rstrip('/') + '/v1'
                bootstrap = bootstrap_controller_rootfs(rootfs, self.root / 'benchmark/harness', config,
                    base_url, identity, sandbox.sandbox_id, precreated=precreated, readonly_sources=template.controlled_sources)
                self.initialization['controller_bootstrap'] = bootstrap
                atomic_json(self.output / 'initialization.json', self.initialization)
                def release():
                    if getattr(self, 'before_agent_service', None) is not None:
                        self.before_agent_service()
                    marker = self.output / 'outer-control/task-initialized'
                    with marker.open('x') as stream:
                        stream.write(self.initialization.get('source_oracle_sha256', 'public-copy-completed') + '\n')
                return dict(bootstrap=bootstrap, release=release)
        bridge = Crab(self.root, native["socket"], self.spec["image"], config, self.events,
                      control_dir=self.output / "outer-control", template=template, environment=environment,
                      initializer=initialize, telemetry_path=native["telemetry"],
                      execution_policy=policy, network_guard=lambda: getattr(template, "network_policy", None))
        return self._adopt_bridge(bridge)

    def _adopt_bridge(self, bridge):
        # Publish ownership before any further public describe/read can fail.
        self.bridge = bridge
        try:
            self.worker = CrabTaskWorker(bridge, self.spec["workdir"], self.events,
                                         self.spec.get("temporary_state_profile"), resources=self.resources, task_state=self.spec.get("task_state"))
            self.worker.benchmark_control = self.spec.get('benchmark_control_runtime')
            self.receipt = json.loads((self.output / "oci-task.json").read_text())
            if getattr(self, 'initialization', None):
                self.receipt['initialization'] = self.initialization
                atomic_json(self.output / 'oci-task.json', self.receipt)
            return self.worker
        except BaseException as error:
            from resource_collection import close_runtime
            try:
                cleanup = close_runtime((('native task plan', self.close),))
            except BaseException as interrupted:
                cleanup = interrupted.runtime_cleanup
            error.runtime_cleanup = error.native_initialization_cleanup = cleanup
            if self.events is not None:
                self.events.native_initialization_cleanup = cleanup
            raise

    def close(self):
        from resource_collection import close_runtime
        def bridge():
            if self.worker:
                try:
                    self.worker.close()
                finally:
                    if self.worker.closed:
                        self.bridge = None
            elif self.bridge:
                try:
                    self.bridge.close(before_kill=lambda proof: self.resources.before_stop(quiescence=proof)
                        if self.resources else None)
                except BaseException:
                    if getattr(self.bridge, 'closed', False):
                        self.bridge = None
                    raise
                self.bridge = None
        def summary():
            if not self.worker and self.resources:
                self.resources.end()
                self.resources = None
        receipt = close_runtime((('native', bridge), ('summary', summary)))
        if receipt['errors']:
            error = RuntimeError('; '.join(row['resource'] + ': ' + row['error'] for row in receipt['errors']))
            error.runtime_cleanup = receipt
            raise error

    def storage_layout(self):
        if self.worker is None or self.bridge is None:
            raise RuntimeError('native CRAB rootfs not launched; task-input is not current runtime state')
        description = self.bridge.engine.runtime.describe(self.bridge.sandbox.sandbox_id)
        rootfs = self.worker.rootfs
        current = [self.worker.workspace,rootfs/'pi-session',rootfs/'pi-control/worker-config.json']
        sandbox = str(self.bridge.sandbox.sandbox_id)
        if not sandbox or Path(sandbox).name != sandbox or sandbox in ('.','..'):
            raise RuntimeError('invalid owned CRAB sandbox namespace')
        storage = self.bridge.engine.storage_root
        runtime = self.bridge.engine.runtime_root
        paths = getattr(self.bridge.engine.config,'runc_paths',None)
        def runtime_path(attribute,default):
            return Path(getattr(paths,attribute,default))
        bundle = Path(description.metadata.get('bundle_path',runtime_path('bundle_root',runtime/'bundles')/sandbox))
        expected_bundle=runtime_path('bundle_root',runtime/'bundles')/sandbox
        ownership=(bundle == expected_bundle and rootfs == bundle/'rootfs'
            and Path(description.metadata.get('rootfs_path',rootfs)) == rootfs)
        current_metadata=[bundle,runtime_path('state_root',runtime/'runtime-state')/sandbox,
            runtime_path('metadata_root',runtime/'sandbox-meta')/(sandbox+'.json')]
        external_control=getattr(self.bridge,'control',None)
        if external_control is not None:
            current_metadata.append(Path(external_control)/'epoch.json')
        history_metadata=[storage/'manifests'/sandbox,storage/'artifacts'/sandbox]
        process=runtime_path('checkpoint_root',runtime/'checkpoints')/sandbox
        # Only native checkpoint namespaces may authoritatively not exist before
        # the first save. Existing current bookkeeping is always required.
        absent=[path for path in [*history_metadata,process] if not path.exists()]
        history_metadata=[path for path in history_metadata if path.exists()]
        process_roots=[process] if process.exists() else []
        external_groups=dict(process=process_roots,history_metadata=history_metadata,current_metadata=current_metadata)
        retained=[*current,*current_metadata,*history_metadata,*process_roots]
        ownership=ownership and all(path.resolve() == path.absolute() for path in retained)
        self._storage_dataset = description.metadata.get('zfs_dataset')
        native=dict(rootfs=rootfs,external_groups=external_groups,ownership_proven=ownership,
            authoritative_absent_checkpoint_namespaces=absent,
            coverage_reason=('native required checkpoint artifacts incomplete' if getattr(self,'_storage_native',{}).get('inventory_status') in ('partial','unavailable') else None),
            state_scope='entire owned leaf rootfs dataset plus owned external native process/checkpoint/current metadata',
            shared_base_policy='private rootfs/environment is included in retained T; origin alone does not prove a reusable shared readonly dependency; same-run ancestors remain charged; P contains only declared final managed task state')
        return dict(logical_roots=current,allocated_roots=retained,zfs_dataset=self._storage_dataset,
            task_roots=[self.worker.workspace],agent_roots=current[1:],
            isolated_domain=True,comparison_kind='native-accounted-current',
            native_accounting=native,
            harness_exclude_paths=[runtime,storage,self.workspace,*[Path(value) for value in [getattr(self.bridge.engine,'image_cache_root',None)] if value]],
            purpose_groups={
                'task_state.project':dict(current=[self.worker.workspace]),
                'agent_state':dict(current=[rootfs/'pi-session'],retained=[rootfs/'pi-session']),
                'agent_state.metadata':dict(current=[rootfs/'pi-control/worker-config.json'],retained=[rootfs/'pi-control/worker-config.json']),
                'native_checkpoint_payload.filesystem':dict(current_status='not_applicable',retained_status='unavailable',
                    scope='ZFS history counter is authoritative; historical per-purpose allocation unavailable'),
                'native_checkpoint_payload.process':dict(retained=process_roots,
                    retained_status='observed' if process_roots else 'not_yet_created'),
                'native_metadata.current':dict(current=current_metadata,retained=current_metadata,exclude_paths=[rootfs]),
                'native_metadata.history':dict(retained=history_metadata,retained_status='observed' if history_metadata else 'not_yet_created'),
                'base_runtime_dependencies':dict(current_status='included_in_native_domain',retained_status='included_in_native_domain',
                    scope=native['shared_base_policy'])},
            current_scope=native['state_scope'],retained_scope=native['state_scope'],
            logical_current_scope='managed project/HOME/cache/tmp, Pi session and worker config only; narrower than whole rootfs',
            scope=native['state_scope'],shared_dependencies=dict(image=self.spec['image'],policy=native['shared_base_policy']))

    def storage_inventory(self, *, detailed=True):
        from .crab import export_checkpoint_inventory
        from storage_metrics import collect_zfs
        bridge = self.bridge
        sandbox = str(bridge.sandbox.sandbox_id)
        inventory = export_checkpoint_inventory(bridge.engine.storage_root,sandbox,bridge.telemetry_path,self.output)
        self._storage_native = dict(dataset_observation='canonical initial/final sampler zfs properties; no duplicate live dataset query',
            inventory_status=inventory['status'],inventory_errors=inventory['errors'],
            accounting='dataset used includes native filesystem history; never add snapshot used/referenced to dataset used; CRIU dumps separate')
        result = []
        for point in inventory['points']:
            references = [point['manifest']['path']]
            purpose_references={'native_metadata.history':[point['manifest']['path']],
                'native_checkpoint_payload.process':[],'native_checkpoint_payload.filesystem':[]}
            snapshots,process,snapshot_names = [],[],[]
            for artifact in point['artifacts']:
                path = bridge.engine.storage_root/artifact['relative_path']
                if artifact.get('observation_status') != 'hash_verified':
                    if artifact.get('kind') == 'process':
                        process.append(dict(status='unavailable', reason='native process metadata failed size/hash verification',
                            metadata_reference=artifact['relative_path']))
                    continue
                references.append(str(path))
                purpose_references['native_metadata.history'].append(str(path))
                if artifact.get('kind') == 'process':
                    # RuntimeProxy intentionally exposes no checkpoint-path API.
                    # The native worker persists the path in this hashed artifact,
                    # also consumed by Crab.receipt_for for recovery receipts.
                    observed = dict(status='unavailable', metadata_reference=artifact['relative_path'])
                    try:
                        payload = json.loads(path.read_bytes())
                        if payload.get('sandbox_id') != sandbox or payload.get('checkpoint_id') != point['checkpoint_id']:
                            raise RuntimeError('CRAB native process metadata identity differs')
                        if payload.get('status', {}).get('executed') is not True:
                            raise RuntimeError('native process dump was not executed')
                        location = payload.get('process_checkpoint_location')
                        if not isinstance(location, str) or not location or not Path(location).is_absolute():
                            raise RuntimeError('native process metadata lacks an absolute image directory')
                        directory = Path(location)
                        runtime_root = bridge.engine.runtime_root.resolve(strict=True)
                        if (directory.resolve(strict=True) != directory or not directory.is_relative_to(runtime_root)
                                or directory.parent.name != point['checkpoint_id'] or directory.parent.parent.name != sandbox):
                            raise RuntimeError('native process image path is outside its owned checkpoint namespace or indirect')
                        # Native GC owns this exact parent, including adjacent
                        # pre-dump/work/metadata, rather than only pages images.
                        info=directory.lstat()
                        if not stat.S_ISDIR(info.st_mode):
                            raise RuntimeError('native process image path is not a directory')
                        references.append(str(directory.parent))
                        purpose_references['native_checkpoint_payload.process'].append(str(directory.parent))
                        observed.update(status='observed',directory=str(directory),
                            directory_identity=dict(device=info.st_dev,inode=info.st_ino,directory=True),
                            size_observation='final directory reference ledger' if detailed else 'not-collected; aggregate boundary totals only',
                            path_source='hash-verified native process artifact')
                    except (OSError, ValueError, TypeError, AttributeError, RuntimeError) as error:
                        observed['reason'] = str(error)
                        self._storage_native['inventory_status'] = 'partial'
                        self._storage_native['inventory_errors'].append(dict(source='process_images',
                            checkpoint_id=point['checkpoint_id'], error=str(error)))
                    process.append(observed)
                    continue
                payload = json.loads(path.read_text())
                if payload.get('sandbox_id') != sandbox:
                    raise RuntimeError('CRAB native metadata owner differs')
                snapshot = payload.get('filesystem',{}).get('snapshot')
                if snapshot:
                    if not self._storage_dataset or not snapshot.startswith(self._storage_dataset+'@'):
                        raise RuntimeError('native snapshot is outside owned runtime dataset')
                    snapshot_names.append(snapshot)
                    if detailed:
                        snapshots.append(collect_zfs(snapshot))
            result.append(dict(checkpoint_id=point['checkpoint_id'],parent_id=point['parent_checkpoint_id'],
                completion_status=point['completion_status'],retention_state='retained',
                native_created_at=point['created_at'],backing_references=references,purpose_references=purpose_references,native_receipt=point,
                native_zfs_snapshots=snapshots,native_process_images=process,
                native_zfs_snapshot_names=snapshot_names,
                snapshot_byte_collection='detailed' if detailed else 'not-collected; canonical leaf boundary counters only',
                size_semantics='native dataset/snapshots/process-image and manifest components; snapshots not additive with dataset'))
        return result

    def storage_native_observations(self):
        return getattr(self,'_storage_native',{})


class CrabTaskWorker:
    def __init__(self, bridge, workdir, events, temporary_profile=None, *, resources=None, task_state=None):
        self.bridge, self.events, self.workdir = bridge, events, workdir
        description = bridge.engine.runtime.describe(bridge.sandbox.sandbox_id)
        root = description.metadata.get("rootfs_path")
        if not isinstance(root, str) or not Path(root).is_absolute() or not Path(root).is_dir():
            raise RuntimeError("native runtime did not expose its actual rootfs for independent task oracle")
        self.rootfs = Path(root)
        self.workspace = self.rootfs / workdir.lstrip("/")
        self.name = str(bridge.sandbox.sandbox_id)
        self.closed = False
        self.temporary_profile = temporary_profile
        self.task_state = task_state
        self.resources = resources
        self.resource_summary = None

    def restore(self, point):
        self._drain_receipt = None
        self.bridge.storage_quiescence = None
        if self.resources:
            self.resources.before_restore()
        native = self.bridge.restore(point)
        self.readonly_root_after_restore()
        if self.resources:
            self.resources.bind(self.bridge.engine.runtime, self.bridge.sandbox.sandbox_id,
                                self.bridge.engine.runtime_root, phase="restored")
        return native

    def readonly_root_after_restore(self, *, proc_root=Path("/proc"), run=None):
        """Keep the bundle-declared read-only system root across a native restore.

        runc applies root.readonly only when it creates the container; after
        CRIU restores it the root mount is writable again, so the restored agent
        would run on a writable system root and terminal grading refuses it
        . The gate is still frozen: no restored tool has run.        """
        from methods.crab_daemon import native_identity
        from retained_grading import _root_mount, remount_retained_root
        identity = native_identity(self.bridge.engine, self.bridge.sandbox.sandbox_id)
        config = json.loads((Path(identity["bundle_path"]) / "config.json").read_text())
        if (config.get("root") or {}).get("readonly") is not True:
            return None
        pid = identity["init_pid"]
        options = _root_mount((Path(proc_root) / str(pid) / "mountinfo").read_text())[5].split(",")
        if "ro" in options:
            proof = dict(qualified=True, init_pid=pid, before="read-only", after="read-only", remounted=False)
        else:
            proof = dict(remount_retained_root(pid, proc_root=proc_root, run=run, readonly=True), remounted=True)
        self.events.emit("native-restored-root-readonly", proof=proof)
        return proof

    def start(self, _bridge_config=None):
        return self.bridge.start()

    def call(self, *args, **kwargs):
        return self.bridge.call(*args, **kwargs)

    def drain_events(self):
        return self.bridge.drain_events()

    def session_path(self, session):
        path = Path(session["path"])
        if not path.is_absolute() or path.parent != Path("/pi-session"):
            raise RuntimeError("CRAB authoritative Pi session escaped its rootfs directory")
        return self.rootfs / str(path).lstrip("/")

    def validate_temporary(self, record_payload=False):
        if not self.temporary_profile:
            return None
        profile = _temporary_profile(self.workdir, self.temporary_profile, getattr(self, "task_state", None))
        if record_payload:
            profile = dict(profile, record_payload=True)
        if getattr(self, 'benchmark_control', None) is not None:
            from benchmark_control import MOUNT
            profile = dict(profile, benchmark_control=dict(destination=MOUNT,
                root_identity=self.benchmark_control['root_identity']))
        if (profile.get('task_state') or {}).get('seed') is not None:
            state = dict(profile['task_state'])
            state['seed'] = {key: value for key, value in state['seed'].items() if key != 'inventory'}
            profile = dict(profile, task_state=state)
        from worker_client import control_python_argv
        config = getattr(getattr(self.bridge, 'agent', None), 'config', {})
        result = self.bridge.sandbox.commands.run(argv=[*control_python_argv(config.get('controllerPython'), 'python3'), "-c", TEMPORARY_OBSERVER,
            json.dumps(profile, sort_keys=True)], cwd=self.workdir, timeout=10, capture_output=True, check=True)
        proof = json.loads(result.stdout)
        proof['task_state_observation_scope'] = 'declared task state metadata with seed.inventory omitted; observer checks identity and live namespace only'
        recorded = record_payload and proof.get("uncheckpointed_payload")
        if proof.get("id") != profile["id"] or (proof.get("strict_empty_paths_verified") is not True and not recorded):
            raise RuntimeError("native temporary namespace observer did not return its declared proof")
        if recorded:
            self.events.emit("uncheckpointed-temporary-payload", payload=proof["uncheckpointed_payload"])
        if record_payload and proof.get("temporary_backing_changed"):
            self.events.emit("temporary-backing-changed", changes=proof["temporary_backing_changed"])
        self.events.emit("temporary-namespace-verified", proof=proof)
        return proof

    def close(self):
        if self.closed:
            return
        from resource_collection import close_runtime
        trial_resources = getattr(self.events, 'resources', None)
        def native():
            if not getattr(self, '_bridge_closed', False):
                try:
                    self.bridge.close(before_kill=(lambda proof: self.resources.before_stop(quiescence=proof))
                        if self.resources else None)
                except BaseException:
                    self._bridge_closed = bool(getattr(self.bridge, 'closed', False))
                    raise
                self._bridge_closed = True
        def summary():
            if not getattr(self, '_summary_closed', False):
                self.resource_summary = self.resources.end() if self.resources else None
                self._summary_closed = True
        operations = []
        if trial_resources:
            operations.append(('drain window', lambda: trial_resources.begin_window('drain',
                roles=['task', 'native_daemon', 'combined_host_harness'], key='drain:' + self.name)))
        operations.extend((('native_kill', native), ('summary', summary)))
        interrupted = None
        try:
            receipt = close_runtime(operations)
        except BaseException as error:
            interrupted, receipt = error, error.runtime_cleanup
        self.closed = getattr(self, '_bridge_closed', False) and getattr(self, '_summary_closed', False)
        if trial_resources:
            try:
                trial_resources.end_window('drain', key='drain:' + self.name,
                    status='failed' if receipt['errors'] else 'completed')
            except BaseException as error:
                receipt['errors'].append(dict(resource='drain window endpoint', error=str(error)))
                receipt['state'] = 'failed'
                if not isinstance(error, Exception) and interrupted is None:
                    interrupted = error
        if interrupted is not None:
            interrupted.runtime_cleanup = receipt
            raise interrupted
        if receipt['errors']:
            error = RuntimeError('native task resource/owned cleanup failed: ' + '; '.join(
                row['resource'] + ': ' + row['error'] for row in receipt['errors']))
            error.runtime_cleanup = receipt
            raise error

    def retain_for_grading(self):
        from methods.crab_daemon import native_identity
        from crab.daemon import DaemonClient
        from retained_grading import RetainedGradingUnsupported
        if self.drain().get('qualified') is not True:
            raise RetainedGradingUnsupported('Pi/controller native drain unqualified')
        completion = self._drain_receipt.get('controller_completed') or {}
        pid = completion.get('pid')
        if type(pid) is not int or pid <= 1:
            raise RetainedGradingUnsupported('native controller process identity unavailable')
        observed = self.bridge.sandbox.commands.run(argv=['/bin/sh','-c','test ! -e /proc/' + str(pid)],
            timeout=10,capture_output=True,check=False)
        if observed.returncode:
            raise RetainedGradingUnsupported('native controller process still alive after completion')
        identity = native_identity(self.bridge.engine, self.bridge.sandbox.sandbox_id)
        self.bridge.grading_identity = identity
        response = DaemonClient(self.bridge.socket).post_json('/agentsfs/seal-grading/' + self.name,
            {'identity': identity}, timeout_seconds=150)
        proof = response.get('proof', {})
        if proof.get('qualified') is not True or any(proof.get(k) != v for k,v in identity.items()):
            raise RetainedGradingUnsupported('original CRAB native terminal seal unqualified')
        self.bridge._terminal_grading = True
        return dict(identity, transport='crab'), proof

    def drain(self):
        if getattr(self,'_drain_receipt',None) is None:
            self._drain_receipt = self.bridge.quiesce()
            self.bridge.storage_quiescence = self._drain_receipt
        return self._drain_receipt
