"""Original ContextFS daemon + original Pi extension; never duplicates saves."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

from .source import PINS, series_receipt

READY_SECONDS = 600  # mount and control readiness of the native daemon (preparation)

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'scripts'))
try:
    from patch_series import prepare_source, series_paths
finally:
    sys.path.pop(0)


def checkpoint_references(store, commit, *, max_objects=100000, cache=None):
    """Read legacy, hard-link and timestamped commit/tree references using native GC semantics.

    Parent hashes are ancestry only. ZERO_HASH leaves can use shared source
    backing, so CAS graph bytes are not the complete mounted snapshot size.
    The native reader validates tags, not content-address digests; this reader
    likewise records provenance without claiming a recomputed BLAKE3 proof.
    CAS objects are immutable, so one ``cache`` dict per store lets later
    commits reuse each object's validated read and parsed tree entries.
    """
    import struct
    store = Path(store).absolute()
    cache = {} if cache is None else cache
    result = dict(status='unavailable',backing_references=[],parents=[],
        source_backing_dependency='native source tree may back inherited/ZERO_HASH leaves; counted once in retained domain',
        accounting='one commit plus its reachable CAS tree/blob objects; parent snapshot data excluded; not exclusive extents',
        format='pinned ContextFS store version 1; native little-endian commit/tree/blob layout',
        integrity='confined regular objects, type/length and stable inode metadata; native content-address hash not recomputed')
    result['purpose_references']={'native_metadata.history':[],'native_checkpoint_payload.filesystem':[]}
    seen = {}
    hardlink_groups = {}
    def read(identity, expected):
        hit = cache.get((identity, expected))
        if hit is None:
            hit = cache[(identity, expected)] = read_object(identity, expected)
        path, body = hit
        result['backing_references'].append(path)
        result['purpose_references']['native_checkpoint_payload.filesystem' if expected == b'blob' else 'native_metadata.history'].append(path)
        return body
    def read_object(identity, expected):
        if not isinstance(identity,str) or not re.fullmatch(r'[0-9a-f]{64}',identity):
            raise ValueError('invalid native object identity')
        path = store/'objects'/identity[:2]/identity
        if path.resolve() != path:
            raise ValueError('CAS reference is indirect or missing: '+identity)
        try:
            fd = os.open(path,os.O_RDONLY|getattr(os,'O_NOFOLLOW',0))
        except FileNotFoundError as error:
            raise ValueError('CAS object missing or compacted: '+identity) from error
        with os.fdopen(fd,'rb') as stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise ValueError('CAS reference is not regular')
            if expected == b'blob':
                raw = stream.read(12)
                if len(raw) != 12 or raw[:4] != b'blob' or struct.unpack('<Q',raw[4:])[0] != before.st_size-12:
                    raise ValueError('invalid native blob header/length')
            else:
                if before.st_size > 64*1024*1024:
                    raise ValueError('native CAS metadata exceeds bounded reader')
                raw = stream.read()
                if not raw.startswith(expected):
                    raise ValueError('native CAS object tag differs')
            after = os.fstat(stream.fileno())
            fields = lambda info:(info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns)
            if fields(before) != fields(after) or fields(path.stat()) != fields(before):
                raise ValueError('native CAS object raced during reference read')
        return str(path), raw[len(expected):]
    def entries(identity, tag, body):
        """A tree's validated (kind, reference, object id, mode, times) entries."""
        if (identity, tag, 'entries') in cache:
            return cache[(identity, tag, 'entries')]
        # A timestamped tree records its own directory's times after the count.
        if len(body)<header:
            raise ValueError('truncated native tree')
        count = struct.unpack_from('<I',body)[0]
        offset = header
        previous_name = None
        parsed = []
        for _ in range(count):
            if offset+2>len(body):
                raise ValueError('truncated native tree name')
            size = struct.unpack_from('<H',body,offset)[0]
            offset += 2
            if offset+size>len(body):
                raise ValueError('truncated native tree name')
            name = body[offset:offset+size]
            offset += size
            if hardlinks:
                if (not name or name in (b'.',b'..') or b'/' in name or b'\0' in name or
                        (previous_name is not None and name <= previous_name)):
                    raise ValueError('invalid or unordered native tree name')
                previous_name = name
            if offset+entry_size>len(body):
                raise ValueError('truncated native tree entry')
            kind = body[offset+4]
            reference = body[offset+5:offset+37].hex()
            if kind not in (0,1,2,3):
                raise ValueError('unsupported native tree entry kind')
            object_id = None
            if hardlinks:
                object_id = struct.unpack_from('<Q',body,offset+37)[0]
                if (kind == 0 and not 2 <= object_id < (1<<63)-1) or (kind != 0 and object_id != 0):
                    raise ValueError('invalid native tree object id')
            entry_times = None
            if times:
                # Files and symlinks carry times; a directory's are in its own tree.
                entry_times = body[offset+45:offset+69]
                if kind in (1,3) and entry_times != bytes(24):
                    raise ValueError('invalid native tree entry times')
            parsed.append((kind, reference, object_id, struct.unpack_from('<I',body,offset)[0], entry_times))
            offset += entry_size
        if offset != len(body):
            raise ValueError('native tree trailing metadata differs')
        cache[(identity, tag, 'entries')] = parsed
        return parsed
    try:
        if store.resolve() != store:
            raise ValueError('unsupported or indirect native CAS store version')
        version = (store/'version').read_bytes()
        if version not in (b'1\n',b'contextfs-hardlink-v1\n',b'contextfs-times-v1\n'):
            raise ValueError('unsupported or indirect native CAS store version')
        hardlinks = version != b'1\n'
        times = version == b'contextfs-times-v1\n'
        tree_tag = b'tims' if times else b'hlnk' if hardlinks else b'tree'
        entry_size = 69 if times else 45 if hardlinks else 37
        header = 28 if times else 4
        if times:
            result['format'] = 'ContextFS store contextfs-times-v1; native little-endian commit/tims/blob layout with regular-file object IDs and timestamps'
        elif hardlinks:
            result['format'] = 'ContextFS store contextfs-hardlink-v1; native little-endian commit/hlnk/blob layout with regular-file object IDs'
        body = read(commit,b'commit')
        if len(body)<36:
            raise ValueError('truncated native commit')
        count = struct.unpack_from('<I',body,32)[0]
        offset = 36+count*32
        if len(body)<offset+22:
            raise ValueError('truncated native commit parents/metadata')
        label_size = struct.unpack_from('<H',body,offset+16)[0]
        if len(body) != offset+22+label_size:
            raise ValueError('native commit metadata length differs')
        result['parents'] = [body[36+i*32:68+i*32].hex() for i in range(count)]
        work = [(body[:32].hex(),tree_tag)]
        while work:
            identity,tag = work.pop()
            if identity in seen:
                if hardlinks and seen[identity] != tag:
                    raise ValueError('native CAS reference type differs')
                continue
            if len(seen)>=max_objects:
                raise ValueError('native CAS traversal exceeds bounded object count')
            seen[identity] = tag
            body = read(identity,tag)
            if tag == b'blob':
                continue
            for kind, reference, object_id, mode, entry_times in entries(identity, tag, body):
                if hardlinks and kind == 0:
                    # CAS content deduplication does not establish file identity.
                    group = (reference,mode,entry_times)
                    if hardlink_groups.setdefault(object_id,group) != group:
                        raise ValueError('conflicting native hardlink group content/mode/times')
                if kind != 3 and (reference != '0'*64 or (hardlinks and kind == 1)):
                    work.append((reference,tree_tag if kind == 1 else b'blob'))
        result['status'] = 'observed'
    except (OSError,ValueError,struct.error) as error:
        result['reason'] = str(error)
    return result


def elf_linkage(binary):
    """Inspect ELF dependencies without executing ldd or the task image."""
    tool = shutil.which("readelf")
    if not tool:
        raise RuntimeError("ContextFS portable control verification requires readelf")
    headers = subprocess.check_output([tool, "-lW", str(binary)], text=True)
    dynamic = subprocess.check_output([tool, "-dW", str(binary)], text=True)
    interpreter = re.search(r"Requesting program interpreter:\s*([^\]]+)", headers)
    needs = re.findall(r"\(NEEDED\).*?\[([^\]]+)\]", dynamic)
    return dict(interpreter=(interpreter.group(1).strip() if interpreter else
                             "present" if re.search(r"^\s*INTERP\s", headers, re.MULTILINE) else None),
                needed_libraries=needs,
                dynamic_dependency_present="(NEEDED)" in dynamic)


def validate_control(build):
    """Keep the actual task-namespace loader check, without a build receipt."""
    linkage = elf_linkage(Path(build) / "agentvfs-ctl")
    if (linkage["interpreter"] is not None or linkage["needed_libraries"] or
            linkage["dynamic_dependency_present"]):
        raise RuntimeError("ContextFS control ELF still requires a dynamic loader or library")


def require_public_extension(source):
    """The task's non-root user must traverse to and read the original Pi extension."""
    extension = source / 'extensions/pi/src/index.ts'
    for path in (source, source / 'extensions', source / 'extensions/pi', source / 'extensions/pi/src'):
        if stat.S_IMODE(path.stat().st_mode) & 0o005 != 0o005:
            raise RuntimeError('ContextFS extension directory is not world-traversable: ' + str(path))
    if not extension.stat().st_mode & 0o004:
        raise RuntimeError('ContextFS extension is not world-readable: ' + str(extension))


def prepared_build(root, build_dir=None, *, ebpf=None):
    """Select explicit successful configuration; never build or use old receipts."""
    profile = 'ebpf-on' if ebpf is not False else 'ebpf-off'
    cache = Path(root) / 'benchmark/.cache/pi-native/contextfs'
    path = Path(build_dir) / 'setup.json' if build_dir is not None else cache / ('current-' + profile + '.json')
    try:
        result = json.loads(path.read_text())
        if not isinstance(result, dict) or result.get('ready') is not True:
            raise ValueError('setup did not finish')
        build = Path(result['build_dir'])
        source = Path(result['source'])
        if (source != (Path(root) / 'baseline/contextfs').resolve() or
                build != source / ('build-' + str(result.get('build_profile'))) or
                result.get('bin_dir') != str(build) or
                (build_dir is not None and Path(build_dir).resolve() != build.resolve()) or
                not isinstance(result.get('patched'), list) or not result['patched']):
            raise ValueError('not a patched submodule setup')
        if type(result.get('ebpf')) is not bool or result.get('build_profile') != ('ebpf-on' if result['ebpf'] else 'ebpf-off'):
            raise ValueError('invalid feature profile')
        if ebpf is not None and result['ebpf'] != ebpf:
            raise ValueError('selected feature profile differs')
        if not (source / 'extensions/pi/src/index.ts').is_file():
            raise ValueError('original Pi extension unavailable')
        for name in ('agentvfs', 'agentvfs-ctl'):
            if not (build / name).is_file() or not os.access(build / name, os.X_OK):
                raise ValueError('native executable unavailable: ' + name)
        return result
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise RuntimeError('ContextFS requires successful explicit setup (profile/configuration): ' + str(path)) from error


def _publish(path, configuration):
    with tempfile.NamedTemporaryFile(mode='w', dir=path.parent, prefix=path.name + '-', delete=False) as stream:
        json.dump(configuration, stream, indent=2)
        stream.write('\n')
    os.replace(stream.name, path)


def setup(root, offline=False, ebpf=True):
    if platform.system() != "Linux":
        raise RuntimeError("ContextFS native integration requires Linux FUSE; this platform is unavailable")
    profile = "ebpf-on" if ebpf else "ebpf-off"
    cache = Path(root).resolve() / 'benchmark/.cache/pi-native/contextfs'
    cache.mkdir(parents=True, exist_ok=True)
    # The patched submodule is built in place, in its ignored build-<profile>/ directory.
    source = (Path(root) / 'baseline/contextfs').resolve()
    build = source / ('build-' + profile)
    build.mkdir(exist_ok=True)
    current = cache / ('current-' + profile + '.json')
    result = dict(ready=False, source=str(source), build_dir=str(build), bin_dir=str(build),
                  ebpf=ebpf, build_profile=profile, patched=[])
    # A failed rebuild cannot select the previous success, by profile or by build directory.
    _publish(current, result)
    (build / 'setup.json').unlink(missing_ok=True)
    patches = Path(root) / 'patches/contextfs'
    result['source_tree'] = prepare_source(source, PINS['contextfs'], patches)
    # The extension source and binaries are mounted read-only in the task image
    # and read by its non-root user.
    require_public_extension(source)
    build.chmod(0o755)
    result['patched'] = [path.name for path in series_paths(patches)]
    control_build = build / "control-static"
    configure = ["cmake", "-S", str(source), "-B", str(build),
                 "-DAGENTVFS_EBPF=" + ("ON" if ebpf else "OFF")]
    control_configure = ["cmake", "-S", str(source), "-B", str(control_build),
                         "-DAGENTVFS_EBPF=OFF", "-DCMAKE_EXE_LINKER_FLAGS=-static"]
    daemon_compile = ["cmake", "--build", str(build), "--target", "agentvfs", "--parallel", "4"]
    control_compile = ["cmake", "--build", str(control_build), "--target", "agentvfs-ctl", "--parallel", "4"]
    with (build / "build.log").open("ab") as output:
        for argv in (configure, daemon_compile, control_configure, control_compile):
            subprocess.run(argv, stdout=output, stderr=subprocess.STDOUT, check=True)
    portable = control_build / "agentvfs-ctl"
    validate_control(control_build)
    # Keep the original extension's PATH/CLI protocol unchanged. This publishes
    # only our build output, never edits the original source or an older stage.
    shutil.copy2(portable, build / "agentvfs-ctl")
    series_receipt(root, "contextfs")
    for name in ('agentvfs', 'agentvfs-ctl'):
        if not (build / name).is_file() or not os.access(build / name, os.X_OK):
            raise RuntimeError('ContextFS build did not produce an executable: ' + name)
        (build / name).chmod(0o755)
    result['ready'] = True
    _publish(build / 'setup.json', result)
    _publish(current, result)
    return result


class ContextFS:
    scope = "filesystem+pi-session"
    policy = "native-session-start/pre-tool/turn-end"
    # The original Pi extension checkpoints at turn_end through agentvfs-ctl, whose
    # bound is the extension's CTL_TIMEOUT_MS (extensions/pi/src/core.ts, 30 s), also
    # after a tool the wall deadline interrupted, and Pi awaits that hook before it
    # settles. The runner waits for it beyond its own 30 s grace: the control bound,
    # plus 30 s for ending a timed-out agentvfs-ctl, appending the checkpoint entry
    # and persisting the extension's metadata.
    extension_control_timeout_s = 30
    boundary_save_bound_s = extension_control_timeout_s + 30
    worker_source = Path('/pi-contextfs/source')
    worker_build = Path('/pi-contextfs/bin')
    worker_state = Path('/pi-contextfs/state')
    worker_socket = Path('/pi-contextfs-control/control.sock')

    def __init__(self, root, trial, events, build_dir=None):
        self.receipt = series_receipt(root, "contextfs")
        self.root, self.trial, self.events = Path(root), Path(trial), events
        self.build_configuration = prepared_build(root, build_dir)
        self.build = Path(self.build_configuration['build_dir'])
        if self.build_configuration.get('source_tree') != self.receipt['source_tree']:
            raise RuntimeError('ContextFS source changed since setup; run setup again')
        self.source = self.trial / "contextfs-source"
        self.mount = self.trial / "contextfs-mount"
        self.store = self.trial / "contextfs-store"
        self.state = self.trial / "contextfs-state"
        # Linux sockaddr_un is short. A trial-unique owned socket avoids collisions.
        suffix = hashlib.sha256(str(self.trial.resolve()).encode()).hexdigest()[:16]
        self.socket_directory = Path("/tmp") / ("afs-pi-" + suffix)
        self.socket = self.socket_directory / "control.sock"
        self.socket_directory_identity = None
        self.daemon = None
        self.log = None
        self.session_points = []

    def prepare(self, workspace):
        trial = self.trial.lstat()
        if (self.trial.absolute() != self.trial.resolve(strict=True) or not stat.S_ISDIR(trial.st_mode) or
                trial.st_uid != os.geteuid() or stat.S_IMODE(trial.st_mode) != 0o700):
            raise ValueError('ContextFS requires a real owned private 0700 trial directory')
        for name in ('source', 'mount', 'store', 'state'):
            path = getattr(self, name)
            if path != self.trial / ('contextfs-' + name):
                raise ValueError('ContextFS managed path differs from its owned trial child')
            if path.exists() or path.is_symlink():
                raise FileExistsError('ContextFS managed trial child already exists; preserve it: ' + str(path))
        if platform.system() != "Linux" or not Path("/dev/fuse").exists():
            raise RuntimeError("ContextFS requires Linux /dev/fuse and a usable FUSE mount permission")
        for name in ("agentvfs", "agentvfs-ctl"):
            if not (self.build / name).is_file():
                raise RuntimeError("ContextFS native binary unavailable; run setup explicitly: " + str(self.build / name))
        self.build_configuration = prepared_build(self.root, self.build)
        validate_control(self.build)
        if self.socket.exists():
            raise RuntimeError("trial control socket already exists; preserve it and investigate ownership")
        self.socket_directory.mkdir(mode=0o700, exist_ok=False)
        st = self.socket_directory.lstat()
        if (not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o700):
            raise ValueError('ContextFS requires a real owned private 0700 control socket directory')
        self.socket_directory_identity = (st.st_dev, st.st_ino)
        from workspace_metadata import copy_task_tree
        copy_task_tree(workspace, self.source)
        for path in (self.mount, self.store, self.state):
            path.mkdir()
        self.log = (self.trial / "contextfs-daemon.log").open("ab")
        # --telemetry=none as in the original Pi extension's README: without it an
        # eBPF build starts audit telemetry, which checkpoint/rollback never use.
        command = [str(self.build / "agentvfs"), "--source", str(self.source),
                                        "--mountpoint", str(self.mount), "--store", str(self.store),
                                        "--control-sock", str(self.socket), "--telemetry=none",
                                        "-f", "-o", "allow_other,default_permissions"]
        resources = getattr(self.events, "resources", None)
        if resources:
            command = resources.launch_command("native_daemon", command)
        self.daemon = subprocess.Popen(command,
                                       stdout=self.log, stderr=subprocess.STDOUT, start_new_session=True)
        if resources:
            resources.register_process("native_daemon", self.daemon.pid, owner_reference="ContextFS.daemon")
        # Readiness is preparation, outside every measured interval; its time grows
        # with the workspace (W4b's two built projects took over 30 s), so wait
        # while the daemon lives, up to READY_SECONDS.
        deadline = time.monotonic() + READY_SECONDS
        polls = 0
        while time.monotonic() < deadline:
            if self.daemon.poll() is not None:
                raise RuntimeError("ContextFS daemon exited; inspect contextfs-daemon.log")
            if self.socket.exists() and os.path.ismount(self.mount):
                status = self.control("status")
                polls += 1
                if status.get("bootstrap_pending") is not False:
                    # The original daemon imports its source lazily: until its
                    # background walk ends, a directory lists only the entries
                    # already ingested (Bootstrap::walk_bg; readdir lists
                    # wt.list_dir), so the mount is not yet the task's tree
                    #.
                    # Waiting for the walk is preparation, like the mount itself.
                    time.sleep(.1)
                    continue
                mounted = self.mount.stat()
                self.events.emit("native-backend-ready", system="contextfs", scope=self.scope,
                    policy=self.policy, build=self.build_configuration, mount_options=['allow_other', 'default_permissions'],
                    private_host_boundary=dict(trial=dict(path=str(self.trial), uid=trial.st_uid, mode=stat.S_IMODE(trial.st_mode)),
                        socket_directory=dict(path=str(self.socket_directory), uid=st.st_uid, mode=stat.S_IMODE(st.st_mode))),
                    mount_identity=dict(path=str(self.mount), device=mounted.st_dev, inode=mounted.st_ino),
                    native_uid_limitation='caller-relative ownership; native 0700/0600 privacy is not provided; checkpoint ioctl remains available',
                    bootstrap=dict(pending=False, status_polls=polls), **self.receipt)
                return self.mount
            time.sleep(.1)
        raise TimeoutError("ContextFS mount/control readiness deadline" + (" (source bootstrap still pending)" if polls else ""))

    def worker_options(self):
        return dict(extensions=[str(Path(self.receipt["source"]) / "extensions/pi/src/index.ts")])

    def environment(self):
        return dict(os.environ, AGENTVFS_SOCK=str(self.socket), XDG_STATE_HOME=str(self.state),
                    PATH=str(self.build) + os.pathsep + os.environ.get("PATH", ""))

    def control(self, *args):
        result = subprocess.run([str(self.build / "agentvfs-ctl"), "--sock", str(self.socket),
                                 "--json", *args], capture_output=True, text=True, timeout=30, check=True)
        return json.loads(result.stdout)

    def verify_worker_control(self, worker):
        """Exercise the mounted original CLI/socket in the task namespace."""
        argv = ["docker", "exec", worker.name, str(self.worker_build / "agentvfs-ctl"),
                "--sock", str(self.worker_socket), "--json", "status"]
        observed = worker.command(argv, timeout=30)
        status = json.loads(observed.stdout)
        if not isinstance(status, dict) or status.get("ok") is not True:
            raise RuntimeError("original ContextFS status did not verify the actual container control socket")
        receipt = dict(container=worker.name, socket=str(self.worker_socket), host_socket=str(self.socket),
                       control_binary=str(self.worker_build / "agentvfs-ctl"),
                       operation="status", status=status, extra_native_save=False)
        self.events.emit("native-contextfs-container-control-verified", receipt=receipt)
        return receipt

    def checkpoints(self, session, worker_workspace=None):
        key = hashlib.sha256(str(worker_workspace or self.mount).encode()).hexdigest()[:16]
        path = self.state / "pi-agentvfs-rewind" / ("checkpoints-" + key + ".json")
        if not path.is_file():
            raise RuntimeError("original ContextFS extension did not persist checkpoint metadata")
        metadata = json.loads(path.read_text())
        retained = {cp.get("commitHash"): cp for cp in metadata.get("checkpoints", [])
                    if cp.get("sessionId") == session.get("id")}
        # The file keeps only the newest 50 per session (DEFAULT_MAX_CHECKPOINTS);
        # every checkpoint also appends a session entry, which has no such limit.
        entries = {}
        for entry in session.get("entries", []):
            data = entry.get("data") if entry.get("customType") == "agentvfs_checkpoint" else None
            if isinstance(data, dict) and data.get("commitHash"):
                entries[data["commitHash"]] = (entry["id"], data)
        paired = []
        for commit, (entry_id, data) in entries.items():
            # A metadata string alone does not prove the native artifact exists.
            if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{64}", commit):
                raise RuntimeError("native checkpoint has an invalid CAS commit hash")
            artifact_path = self.store / "objects" / commit[:2] / commit
            if not artifact_path.is_file() or artifact_path.stat().st_size == 0:
                raise RuntimeError("native ContextFS commit object is unavailable")
            artifact = dict(path=str(artifact_path), size_bytes=artifact_path.stat().st_size,
                            sha256=hashlib.sha256(artifact_path.read_bytes()).hexdigest())
            native = retained.get(commit) or dict(id=data.get("checkpointId"), sessionId=session.get("id"),
                **{key: data.get(key) for key in ("label", "commitHash", "trigger", "turnIndex", "description", "timestamp")})
            paired.append(dict(native=native, metadata_retained=commit in retained, session_entry=entry_id,
                               artifact=artifact, scope=self.scope, policy=self.policy, committed=True))
        if not paired:
            raise RuntimeError("no native artifact paired to an authoritative Pi session entry")
        self.session_points = paired
        return paired

    def storage_layout(self):
        return dict(logical_roots=[self.mount],task_roots=[self.mount],allocated_roots=[self.source,self.store,self.state],
            current_view_allocation_real=False,
            current_view_allocation_basis='ContextFS FUSE view reports no backing allocation; reference only',
            exclude_paths=[self.store/'telemetry'],isolated_domain=True,
            comparison_kind='retained-vs-current-view-reference',
            purpose_groups={'task_state.project':dict(current=[self.mount]),
                'native_checkpoint_payload.filesystem':dict(retained=[self.source],
                    scope='source backing plus known checkpoint blob references; unreferenced CAS role unavailable'),
                'native_metadata.current':dict(current=[self.state],retained=[self.state]),
                'native_metadata.history':dict(retained_status='not_yet_created')},
            scope='current FUSE references including source backing; native source/CAS/recovery-state union',
            shared_dependencies='immutable image/Pi/build and telemetry instrumentation excluded consistently')

    def storage_inventory(self, *, detailed=True):
        points = []
        for path in sorted((self.state/'pi-agentvfs-rewind').glob('checkpoints-*.json')):
            metadata = json.loads(path.read_text())
            points += list(metadata.get('checkpoints',[])) + list(metadata.get('redoStack',[]))
            if metadata.get('resumeCheckpoint'):
                points.append(metadata['resumeCheckpoint'])
        # Checkpoints the capped file no longer lists, from their session entries.
        listed = {point.get('id') for point in points}
        points += [point['native'] for point in self.session_points if point['native'].get('id') not in listed]
        rows, objects = {}, {}
        for point in points:
            commit = point.get('commitHash')
            if not isinstance(commit,str) or not re.fullmatch(r'[0-9a-f]{64}',commit):
                raise RuntimeError('invalid native CAS checkpoint identity')
            artifact = self.store/'objects'/commit[:2]/commit
            try:
                info = artifact.lstat()
                present = stat.S_ISREG(info.st_mode) and info.st_size > 0
            except OSError:
                present = False
            if not detailed:
                rows[point.get('id',commit)] = dict(checkpoint_id=point.get('id',commit),native_commit=commit,
                    parent_id=point.get('parentCommitHash'),native_timestamp_ms=point.get('timestamp'),
                    native_clock='native extension wall-clock epoch milliseconds',
                    completion_status='completed' if present else 'unavailable',
                    retention_state='retained' if present else 'unavailable',data_retention_state='not-assessed',
                    artifact_observation=dict(status='observed' if present else 'unavailable',
                        scope='direct regular nonempty commit metadata only; CAS contents and graph not assessed'),
                    native_receipt=point,backing_references=[str(artifact)] if present else [],
                    reference_coverage=dict(status='not-collected',reason='aggregate boundary collection does not traverse checkpoint CAS graphs'),
                    size_semantics='whole owned source/CAS/state occupancy measured once; checkpoint graph bytes not collected')
                continue
            references = checkpoint_references(self.store,commit,cache=objects)
            identifier = point.get('id',commit)
            parents = references.get('parents',[])
            rows[identifier] = dict(checkpoint_id=identifier,native_commit=commit,
                parent_id=parents[0] if parents else point.get('parentCommitHash'),parent_ids=parents,
                native_timestamp_ms=point.get('timestamp'),native_clock='native extension wall-clock epoch milliseconds',
                completion_status='completed' if present else 'unavailable',
                retention_state='retained' if present else 'unavailable',
                data_retention_state='retained' if references['status'] == 'observed' else 'missing_compacted_or_unreadable',
                backing_references=references['backing_references'],purpose_references=references['purpose_references'],native_receipt=point,
                reference_coverage={key:value for key,value in references.items() if key not in ('backing_references','purpose_references')},
                size_semantics='commit plus full CAS snapshot graph when reference coverage is observed; shared source backing listed separately; unique extents unavailable')
        return list(rows.values())

    def close(self):
        from resource_collection import close_runtime

        if self.daemon is not None:
            if os.path.ismount(self.mount):
                tool = shutil.which("fusermount3") or shutil.which("fusermount")
                if not tool:
                    raise RuntimeError("cannot safely unmount owned ContextFS mount: fusermount unavailable")
                subprocess.run([tool, "-u", str(self.mount)], check=True, timeout=20, capture_output=True)
            if self.daemon.poll() is None:
                os.killpg(self.daemon.pid, signal.SIGTERM)
                try:
                    self.daemon.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    os.killpg(self.daemon.pid, signal.SIGKILL)
                    self.daemon.wait(timeout=5)
        # Only release the control paths after unmount and daemon exit succeed.
        def socket_cleanup():
            if self.socket_directory_identity is not None:
                self.socket.unlink(missing_ok=True)
                self.socket_directory.rmdir()
        operations = []
        if self.daemon is not None:
            operations.append(('closed event', lambda: self.events.emit(
                "native-backend-closed", system="contextfs", exit_code=self.daemon.returncode)))
        operations.extend((('daemon log', lambda: self.log.close() if self.log else None),
            ('control socket', socket_cleanup), ('source receipt', lambda: series_receipt(self.root, "contextfs"))))
        receipt = close_runtime(operations)
        if receipt['errors']:
            error = RuntimeError('ContextFS cleanup failed: ' + '; '.join(
                row['resource'] + ': ' + row['error'] for row in receipt['errors']))
            error.runtime_cleanup = receipt
            raise error
