"""Native external-FS recovery using the common Pi container transport.

Tool-result saves belong to the original filesystem. Only an idle public Pi
session is paired with the last already-completed save; no extra save is made
for the pairing. All defect/busy controls use separate fresh native roots.
"""
from __future__ import annotations

from contextlib import contextmanager
import ctypes
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import select
import shutil
import subprocess
import sys
import threading
import time
import uuid

from events import EventLog, atomic_json
from evidence import bind_sources, finish_export
from fixtures.agentsfs_acceptance import require_original_goal
from fixtures.agentsfs_acceptance import layout_command, damage_layout
from fixtures.scripted_provider import ScriptedProvider
from methods.branchfs import BranchFS
from methods.container_worker import ContainerWorker
from methods.deltafs_core import DeltaFSCore, LABEL as DELTA_LABEL
from process_profile import descriptor

NATIVE_QUALIFICATION = {
    "deltafs-core": "AUTH8 actual Linux native PASS: continuous-worker saves, same Goal/session recovery, all three EBUSY controls and owned cleanup",
    "branchfs": "AUTH8 actual Linux main FS/session recovery PASS; all four original semantic probes FAILED; overall native correctness remains unqualified",
    "artifact_id": "linux-x64-1a292297d722900f5fcc6f8f",
    "stage_id": "2a6b9a7a73b102000b94d57e9fd6b2e26a4219179f325ec553bb9d896a17a4f4",
    "goal_id": "282d7538-fc92-49cf-8c9b-edea7b143f0e",
    "branchfs_goal_id": "a1aecd9a-0bf2-4e7d-9fe0-d010a49173b7",
    "evidence": "benchmark/.cache/pi-runtime/auth8-deltafs-core-1.wait.stdout.json",
    "branchfs_evidence": "benchmark/.cache/pi-runtime/auth8-branchfs-1.wait.stdout.json",
    "scope": "zero-paid mechanism acceptance; not a benchmark or DeltaBox implementation claim",
}

SYSTEMS = {"branchfs": BranchFS, "deltafs-core": DeltaFSCore}
BRANCH_PROBES = ("inherited-directory-mode", "delete-recreate-file", "delete-recreate-directory", "delete-recreate-symlink")
BUSY_CONTROLS = ("open-fd", "descendant-cwd", "mmap")


def original_oracle(root, workspace, excludes=()):
    spec = importlib.util.spec_from_file_location("pi_external_original_oracle", Path(root) / "baseline/harness/common.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.oracle(workspace, excludes=excludes)


def pair_existing_point(driver, worker, before, output):
    """Select an existing completed native point without changing its history."""
    with driver.lock:
        if driver.fenced or not driver.points:
            raise RuntimeError("cannot pair a fenced run or a run without a completed native save")
        point = json.loads(json.dumps(next(reversed(driver.points.values()))))
        if point.get("session_pair_committed") is not False:
            raise RuntimeError("native checkpoint falsely claims a previously committed public session")
        goal = (before.get("nativeGoal") or {}).get("goal") or {}
        if not goal.get("goalId") or goal.get("status") != "paused":
            raise RuntimeError("pair requires the original unfinished Goal paused at a settled public boundary")
        source = worker.session_path(before)
        paired = Path(output) / ("paired-" + source.name)
        with paired.open("xb") as stream:
            stream.write(source.read_bytes())
            stream.flush()
            os.fsync(stream.fileno())
        pair = dict(native_point=point, pi_session_id=before["id"], pi_leaf_id=before.get("leafId"),
                    original_goal_id=goal["goalId"], objective=goal["objective"], session_file=paired.name,
                    session_sha256=hashlib.sha256(paired.read_bytes()).hexdigest(),
                    source_worker_incarnation=before.get("incarnation"),
                    scope="settled public SessionManager file paired with last existing completed native tool save",
                    extra_native_save=False, process_restore=False)
        atomic_json(Path(output) / "recovery-pair.json", pair)
        return pair, paired


def settled_phase(worker, provider, steps, boundary, objective, driver, events, timeout=240):
    pending = {}
    def prompt():
        try:
            pending["result"] = worker.call("prompt", dict(text=objective), timeout=timeout + 60)
        except Exception as error:
            pending["error"] = str(error)
    thread = threading.Thread(target=prompt, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + timeout
        while len(provider.requests) < len(steps):
            if driver.fenced:
                raise RuntimeError("continuous-worker native tool save failed: " + driver.fenced)
            if pending:
                raise RuntimeError("initial prompt ended before the declared recovery window: " + json.dumps(pending))
            if time.monotonic() >= deadline:
                raise TimeoutError("external FS did not reach the declared post-tool recovery window")
            time.sleep(.05)
        events.emit("declared-recovery-boundary", mechanism="public abort of held next response; ceilings unchanged")
        worker.call("abort", dict(reason="declared_recovery_boundary"), timeout=60)
        thread.join(timeout=30)
        if thread.is_alive() or "error" in pending or not pending.get("result", {}).get("settled"):
            raise RuntimeError("initial prompt failed to settle at declared boundary: " + json.dumps(pending))
        if not worker.call("wait.settled", timeout=30).get("settled"):
            raise RuntimeError("public Pi worker is not idle before session pairing")
        return pending["result"]
    finally:
        # Every failure still cancels/joins the actual in-flight public prompt.
        if thread.is_alive():
            try:
                worker.call("abort", dict(reason="fixture_failure"), timeout=30)
            finally:
                boundary.set()
                thread.join(timeout=30)
        boundary.set()
        if thread.is_alive():
            raise RuntimeError("initial public prompt did not drain before fixture cleanup")


def close_owned_worker(worker, driver):
    """Remove the registered container and retain exact-object absence proof."""
    owner = dict(driver.container)
    worker.close()
    removed = subprocess.run(["docker", "inspect", owner["id"]], capture_output=True, text=True, timeout=10)
    if removed.returncode == 0 or not any(text in removed.stderr for text in ("No such object", "No such container")):
        raise RuntimeError("owned container removal lacks exact Docker absence proof: " + removed.stderr)
    stat = Path("/proc", str(owner["pid"]), "stat")
    if stat.exists() and int(stat.read_text().rsplit(")", 1)[1].split()[19]) == owner["start_ticks"]:
        raise RuntimeError("owned container PID incarnation survived removal")
    proof = dict(container=owner, removed=True, docker_inspect_exit=removed.returncode,
                 docker_inspect_stderr=removed.stderr, original_pid_incarnation_absent=True)
    atomic_json(worker.output / "owned-container-cleanup.json", proof)
    return proof


def close_native(driver):
    driver.close()
    mounted = os.path.ismount(driver.workspace) if hasattr(driver, "workspace") else None
    if mounted:
        raise RuntimeError("native cleanup returned with the original workspace still mounted")
    return dict(completed=True, workspace=str(driver.workspace) if hasattr(driver, "workspace") else None,
                mounted_after_cleanup=mounted)


def branch_runtime_metadata_acceptance(root, output, *, uid=10001, gid=10001, setup_receipt=None):
    """Finite zero-model Task3 probe; Root runs this only on an exclusive Linux host.

    Native mount operations retain their original root caller. A separate host
    copy tests lowered-UID access; it is not a nonroot FUSE-agent qualification.
    The final failure is explicit bridge fault injection after a real create.
    """
    from unittest.mock import patch
    from methods import branchfs
    from workspace_metadata import root_metadata, copy_task_tree, preserve_root
    if sys.platform != 'linux' or os.geteuid() != 0 or uid <= 0 or gid <= 0:
        raise RuntimeError('exclusive Linux root owner and nonzero fixture UID/GID required')
    output = Path(output).absolute()
    output.mkdir(mode=0o700, exist_ok=False)
    result = dict(scope='finite native root metadata/copy fixture; no Pi/Goal/scorer/models',
                  status='started', helper_pid=os.getpid(), uid=uid, gid=gid,
                  outer_post_exit_cleanup_qualified=None, errors=[], checkpoints=[])
    driver = None
    mask = os.umask(0o077)
    result['supervisor_umask'] = '0077'
    def metadata(path):
        info = Path(path).lstat()
        return dict(uid=info.st_uid, gid=info.st_gid, mode=info.st_mode & 0o7777)
    def equal(actual, wanted, label):
        if actual != wanted: raise RuntimeError(label + ': ' + repr((actual, wanted)))
    def record(): atomic_json(output/'metadata-result.json', result)
    try:
        source = output/'source'; source.mkdir(); source.chmod(0o755)
        for relative, mode in [('nested',0o700), ('recreated',0o751), ('tmp',0o1777), ('var',0o755), ('var/tmp',0o1777)]:
            path = source/relative; path.mkdir(); os.chown(path,uid,gid); path.chmod(mode)
        for relative, mode in [('nested/private',0o600), ('nested/program',0o751), ('hard-a',0o600),
                               ('tmp/other-owner',0o600), ('var/tmp/other-owner',0o600)]:
            path = source/relative; path.write_bytes(b'finite public metadata fixture\n')
            os.chown(path,uid,gid); path.chmod(mode)
        os.link(source/'hard-a',source/'hard-b')
        (source/'alias').symlink_to('nested/private'); os.chown(source/'alias',uid,gid,follow_symlinks=False)
        os.chown(source,uid,gid); source.chmod(0o755)
        # Real host copy validates owners/links with a known filesystem oracle.
        host_copy = copy_task_tree(source,output/'host-copy')
        equal((host_copy/'hard-a').stat().st_ino,(host_copy/'hard-b').stat().st_ino,'destination hardlinks')
        if (source/'hard-a').stat().st_ino == (host_copy/'hard-a').stat().st_ino:
            raise RuntimeError('copy linked source storage')
        for relative in ('','nested','nested/private','nested/program','alias','tmp','var','var/tmp'):
            equal(metadata(host_copy/relative),metadata(source/relative),'host copy '+relative)
        # Use a preopened root FD: private ancestors remain 0700. No chmod route.
        access = '''import errno,json,os,sys
os.fchdir(int(sys.argv[1]));os.setgroups([]);os.setgid(int(sys.argv[3]));os.setuid(int(sys.argv[2]))
assert os.stat('.').st_mode & 0o7777 == 0o755
for parent in ('tmp','var/tmp'):
    name=parent+'/low-user';fd=os.open(name,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.close(fd);os.unlink(name)
    try:os.unlink(parent+'/other-owner')
    except PermissionError:pass
    else:raise RuntimeError('sticky directory allowed removing foreign file')
try:os.open('nested/private',os.O_RDONLY)
except PermissionError:pass
else:raise RuntimeError('private nested file exposed')
print(json.dumps(dict(qualified=True,uid=os.getuid(),gid=os.getgid(),scope='host copy relative access only')))
'''
        fd = os.open(host_copy,os.O_RDONLY|os.O_DIRECTORY)
        try:
            checked = subprocess.run([sys.executable,'-B','-c',access,str(fd),str(uid+1),str(gid+1)],
                                     pass_fds=(fd,),capture_output=True,text=True,timeout=20)
        finally: os.close(fd)
        if checked.returncode: raise RuntimeError('lowered UID host-copy access failed: '+checked.stderr[-2000:])
        result['host_copy_access'] = json.loads(checked.stdout)
        driver = BranchFS(root,output/'native',None,setup_receipt)
        workspace = driver.prepare(source)
        native = driver.adapter
        result['native_owner'] = dict(root=str(native.root),mount=str(workspace),socket=str(native.socket),
                                      daemon=process_reference(native._process.pid),
                                      proxy_directory=str(driver.control))
        # Same initial root boundary as audited_runner.method_driver, after
        # prepare and before any CP. Keep this owner handle for failure cleanup.
        initial_root = preserve_root(source,workspace)
        wanted = root_metadata(source)
        result['initial_root_preparation'] = dict(boundary='audited_runner.method_driver preserve_root',
                                                source=wanted,actual=initial_root)
        equal(root_metadata(workspace),wanted,'initial mounted root')
        for relative in ('nested','nested/private','nested/program','alias','tmp','var','var/tmp'):
            equal(metadata(workspace/relative),metadata(source/relative),'initial native metadata '+relative)
        for name in ('first-0755','second-0755'):
            point = driver.checkpoint(name); result['checkpoints'].append(point)
            equal(root_metadata(workspace),wanted,'save mounted root '+name)
        # Inherited copy-up preserves existing ownership; new requests use their
        # actual caller/mode/umask, and delete/recreate is a new logical object.
        (workspace/'nested/private').write_bytes(b'copy-up public state\n')
        equal(metadata(workspace/'nested/private'),metadata(source/'nested/private'),'copy-up metadata')
        (workspace/'requested').mkdir(mode=0o751)
        equal(metadata(workspace/'requested'),dict(uid=0,gid=os.getgid(),mode=0o700),'new request effective umask')
        (workspace/'recreated').rmdir(); (workspace/'recreated').mkdir(mode=0o700)
        equal(metadata(workspace/'recreated'),dict(uid=0,gid=os.getgid(),mode=0o700),'delete/recreate actual caller')
        workspace.chmod(0o775)
        wide = driver.checkpoint('third-0775'); result['checkpoints'].append(wide)
        workspace.chmod(0o711)
        driver.restore(wide); equal(root_metadata(workspace),dict(wanted,mode=0o775),'0775 target restore')
        driver.restore('first-0755'); equal(root_metadata(workspace),wanted,'0755 target restore')
        copied = copy_task_tree(workspace,output/'native-copy')
        for relative in ('','nested','nested/private','nested/program','alias','tmp','var','var/tmp'):
            equal(metadata(copied/relative),metadata(workspace/relative),'native copy '+relative)
        result['native_visible_hardlink_identity'] = ((workspace/'hard-a').stat().st_ino == (workspace/'hard-b').stat().st_ino)
        if result['native_visible_hardlink_identity']:
            equal((copied/'hard-a').stat().st_ino,(copied/'hard-b').stat().st_ino,'native visible hardlinks')
        result['private_parents'] = {str(path):metadata(path) for path in (output,native.root,native.store,driver.control)}
        if any(row['mode'] != 0o700 for row in result['private_parents'].values()):
            raise RuntimeError('private host parent mode changed')
        result['native_selected_before_fault'] = native._current()
        with patch.object(branchfs,'apply_root_metadata',side_effect=PermissionError('fixture injected metadata failure')):
            try: driver.checkpoint('must-not-publish')
            except PermissionError as error: result['injected_metadata_error'] = str(error)
            else: raise RuntimeError('injected metadata failure returned success')
        if ('must-not-publish' in driver.points or 'must-not-publish' in native.snapshots or
                'must-not-publish' in json.loads((native.root/'snapshots.json').read_text())['snapshots'] or not driver.fenced):
            raise RuntimeError('metadata failure published a successful checkpoint')
        from methods.external_fs import POINTS, recorded
        if ('must-not-publish' in recorded(driver.output, POINTS) or
                any(row['event'] == 'external-save-completed' and row.get('identifier') == 'must-not-publish'
                    for row in driver.timeline)):
            raise RuntimeError('metadata failure published a successful outer completion')
        result['native_selected_after_fault'] = native._current()
        if result['native_selected_before_fault'] == result['native_selected_after_fault']:
            raise RuntimeError('failure fixture did not execute a real native create/switch')
        result['injected_failure_no_success_publication'] = True
        result['status'] = 'passed'
    except Exception as error:
        result['status'] = 'failed'; result['errors'].append(type(error).__name__+': '+str(error))
    finally:
        if driver is not None:
            try:
                result['cleanup'] = close_native(driver)
                native = getattr(driver,'adapter',None)
                if native is not None and native._process is not None:
                    result['daemon_exit_code'] = native._process.poll()
                    if result['daemon_exit_code'] is None: raise RuntimeError('native daemon was not reaped')
                if native is not None:
                    result['native_socket_file_after_close'] = native.socket.exists()
                    owner = result.get('native_owner',{}).get('daemon')
                    if owner and process_reference(owner['pid']) == owner:
                        raise RuntimeError('native daemon incarnation survived close')
            except Exception as error:
                result['status'] = 'failed'; result['errors'].append('cleanup: '+str(error))
        os.umask(mask)
        record()
    return result


def branch_seed(source):
    source.mkdir()
    (source / "shared").mkdir(mode=0o1777)
    os.chmod(source / "shared", 0o1777)
    (source / "victim").write_text("old\n")
    (source / "empty").mkdir()
    (source / "target").write_text("target\n")
    (source / "link").symlink_to("target")


def branch_mutation(workspace, name):
    if name == "inherited-directory-mode":
        (workspace / "shared/child").write_text("new\n")
    elif name == "delete-recreate-file":
        (workspace / "victim").unlink()
        (workspace / "victim").write_text("replacement\n")
    elif name == "delete-recreate-directory":
        (workspace / "empty").rmdir()
        (workspace / "empty").mkdir()
        (workspace / "empty/child").write_text("replacement\n")
    elif name == "delete-recreate-symlink":
        (workspace / "link").unlink()
        (workspace / "link").symlink_to("victim")
    else:
        raise ValueError("unknown original BranchFS semantic probe")


def branch_semantic_probes(root, output, events, setup_receipt=None, *, patched=False, driver_type=None):
    """Observe original defects; each probe starts and closes a fresh daemon."""
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)
    results = []
    for name in BRANCH_PROBES:
        directory = output / name
        directory.mkdir()
        source, reference = directory / "source", directory / "reference"
        branch_seed(source)
        if patched:
            patched_seed(source)
        shutil.copytree(source, reference, symlinks=True)
        result = dict(probe=name, passed=False, evidence_directory=str(directory), source_policy=(setup_receipt or {}).get("source_policy", "unknown"),
                      fresh_daemon=True, native_repair_applied=(setup_receipt or {}).get("native_repair_applied", False))
        if patched:
            result.update(source_policy="pinned-patched", native_repair_applied=True, patched_source=setup_receipt)
        driver = None
        try:
            driver = (driver_type or BranchFS)(root, directory / "native", events, setup_receipt)
            workspace = Path(driver.prepare(source))
            # Establish an inherited layer with the original native create-child
            # operation before touching the seeded entries.
            driver.checkpoint("inherited-source")
            original = original_oracle(root, reference, driver.oracle_excludes)
            atomic_json(directory / "original.json", original)
            (patched_mutation if patched else branch_mutation)(reference, name)
            if patched and name == "inherited-directory-mode":
                (reference / "alias-parent/child").write_text("branch alias child\n")
            expected = original_oracle(root, reference, driver.oracle_excludes)
            atomic_json(directory / "expected.json", expected)
            (patched_mutation if patched else branch_mutation)(workspace, name)
            if patched and name == "inherited-directory-mode":
                alias = workspace / ('@' + getattr(driver, 'adapter', driver)._current()) / "alias-parent/child"
                alias.write_text("branch alias child\n")
                if (workspace / "alias-parent/child").read_bytes() != alias.read_bytes():
                    raise RuntimeError("root and /@branch disagree after real alias create")
            if patched:
                result["live_metadata_audit"] = patched_metadata_audit(driver, reference, workspace)
            result["client_sequence_returned"] = True
            actual = original_oracle(root, workspace, driver.oracle_excludes)
            atomic_json(directory / "actual.json", actual)
            result["live_oracle_matches"] = actual == expected
            point = driver.checkpoint("mutated-state")
            driver.restore("inherited-source")
            original_revisited = original_oracle(root, workspace, driver.oracle_excludes)
            atomic_json(directory / "original-revisited.json", original_revisited)
            result["original_history_oracle_matches"] = original_revisited == original
            if patched:
                result["saved_metadata_audit"] = patched_metadata_audit(driver, source, workspace)
            driver.restore(point)
            recovered = original_oracle(root, workspace, driver.oracle_excludes)
            atomic_json(directory / "recovered.json", recovered)
            result["revisited_oracle_matches"] = recovered == expected
            if patched:
                result["revisited_metadata_audit"] = patched_metadata_audit(driver, reference, workspace)
            result["passed"] = all(result[key] for key in ("live_oracle_matches", "original_history_oracle_matches", "revisited_oracle_matches"))
            if not result["passed"]:
                result["error"] = "BranchFS content/type/mode/symlink semantics differ from independent native reference tree"
        except Exception as error:
            result["error"] = str(error)
            result["error_errno"] = getattr(error, "errno", None)
        finally:
            if driver:
                try:
                    result["native_inspect"] = driver.inspect()
                except Exception as error:
                    result["inspect_error"] = str(error)
                try:
                    result["cleanup"] = close_native(driver)
                    result["cleanup_completed"] = True
                except Exception as error:
                    result.update(passed=False, cleanup_completed=False, cleanup_error=str(error))
            atomic_json(directory / "result.json", result)
        results.append(result)
    return results


def process_reference(pid):
    stat = Path("/proc", str(pid), "stat")
    return dict(pid=pid, start_ticks=int(stat.read_text().rsplit(")", 1)[1].split()[19]) if stat.is_file() else None)


@contextmanager
def held_reference(kind, workspace):
    """Hold a real file reference; mmap closes the FD before the save attempt."""
    workspace = Path(workspace)
    if kind == "open-fd":
        with (workspace / "busy.bin").open("rb") as stream:
            if not stream.read(1):
                raise RuntimeError("negative-control seed is empty")
            yield dict(kind=kind, process=process_reference(os.getpid()), fd=stream.fileno(),
                       file_device=os.fstat(stream.fileno()).st_dev, file_inode=os.fstat(stream.fileno()).st_ino,
                       path=str(workspace / "busy.bin"))
    elif kind == "descendant-cwd":
        child = subprocess.Popen([sys.executable, "-c", "import os,sys; os.chdir(sys.argv[1]); print(os.getpid(),flush=True); sys.stdin.read()",
                                  str(workspace / "nested")], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, cwd="/")
        try:
            if not select.select([child.stdout], [], [], 10)[0]:
                raise TimeoutError("negative cwd holder did not become ready")
            line = child.stdout.readline().strip()
            if line != str(child.pid) or child.poll() is not None:
                raise RuntimeError("negative cwd holder failed readiness")
            actual = Path("/proc", str(child.pid), "cwd")
            if actual.exists() and os.readlink(actual) != str(workspace / "nested"):
                raise RuntimeError("negative cwd holder lacks the actual descendant cwd")
            yield dict(kind=kind, pid=child.pid, process=process_reference(child.pid), cwd=str(workspace / "nested"),
                       proc_cwd=os.readlink(actual) if actual.exists() else None)
        finally:
            child.stdin.close()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=5)
            child.stdout.close()
            child.stderr.close()
    elif kind == "mmap":
        libc = ctypes.CDLL(None, use_errno=True)
        libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
        libc.mmap.restype = ctypes.c_void_p
        libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        libc.munmap.restype = ctypes.c_int
        path = workspace / "busy.bin"
        size = path.stat().st_size
        fd = os.open(path, os.O_RDONLY)
        try:
            address = libc.mmap(None, size, 1, 2, fd, 0)  # PROT_READ, MAP_PRIVATE
        finally:
            os.close(fd)
        if address == ctypes.c_void_p(-1).value:
            raise OSError(ctypes.get_errno(), "negative-control mmap failed")
        try:
            if not ctypes.string_at(address, 1):
                raise RuntimeError("negative mmap has no readable mapped data")
            maps = Path("/proc/self/maps")
            entries = [line for line in maps.read_text().splitlines() if
                       int(line.split()[0].split("-")[0], 16) <= address < int(line.split()[0].split("-")[1], 16)] if maps.is_file() else []
            if maps.is_file() and (len(entries) != 1 or not entries[0].endswith(str(path))):
                raise RuntimeError("negative mmap lacks exact mapped file identity in actual proc maps")
            yield dict(kind=kind, process=process_reference(os.getpid()), path=str(path), original_fd_closed=True,
                       address=address, mapped_bytes=size, actual_mapping_read=True, proc_maps_entries=entries or None)
        finally:
            if libc.munmap(address, size):
                raise OSError(ctypes.get_errno(), "negative-control munmap failed")
    else:
        raise ValueError("unknown DeltaFS busy reference")


def busy_rejection(directory, identifier):
    """Require the failed original CLI save receipt to report actual EBUSY."""
    rows = [json.loads(path.read_text()) for path in Path(directory).glob("command-*.json")]
    failed = [row for row in rows if row.get("argv", [])[-2:] == ["save", identifier] and row.get("exit_code") not in (None, 0)]
    return [row for row in failed if "[Errno 16]" in row.get("stderr", "") and "busy" in row["stderr"].lower()]


def delta_busy_controls(root, output, events, setup_receipt=None):
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)
    results = []
    for kind in BUSY_CONTROLS:
        directory = output / kind
        directory.mkdir()
        source = directory / "source"
        source.mkdir()
        (source / "busy.bin").write_bytes(b"b" * 4096)
        (source / "nested").mkdir()
        result = dict(control=kind, passed=False, evidence_directory=str(directory), fresh_native_root=True, mutating_cli_retried=False)
        driver = None
        try:
            driver = DeltaFSCore(root, directory / "native", events, setup_receipt)
            workspace = driver.prepare(source)
            identifier = "must-reject-busy"
            with held_reference(kind, workspace) as reference:
                result["held_reference"] = reference
                try:
                    driver.checkpoint(identifier)
                    result["error"] = "native checkpoint unexpectedly accepted a live descendant reference"
                except Exception as error:
                    result["save_error"] = str(error)
                inspected = driver.inspect()
                atomic_json(directory / "native-after-rejection.json", inspected)
                result["ebusy_receipts"] = busy_rejection(driver.output, identifier)
                result["pending_fence"] = inspected["native"].get("pending")
                result["driver_fenced"] = bool(driver.fenced)
                result["passed"] = bool(result["ebusy_receipts"] and driver.fenced and
                    result["pending_fence"] == {"command": "save", "checkpoint": identifier} and identifier not in driver.points)
                if not result["passed"]:
                    result.setdefault("error", "original CLI did not prove exact EBUSY rejection plus pending fence and no published point")
            result["reference_released_before_unmount"] = True
        except Exception as error:
            result.update(passed=False, error=str(error))
        finally:
            if driver:
                try:
                    result["cleanup"] = close_native(driver)
                    result["cleanup_completed"] = True
                except Exception as error:
                    result.update(passed=False, cleanup_completed=False, cleanup_error=str(error))
            atomic_json(directory / "result.json", result)
        results.append(result)
    return results


def acceptance(root, runtime, output, config, system, runtime_profile="native"):
    if system not in SYSTEMS:
        raise ValueError("external FS fixture requires branchfs or deltafs-core")
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    identity = dict(runId=uuid.uuid4().hex, trialId=uuid.uuid4().hex, attemptId=1, recoveryEpoch=0, controlEpoch=0)
    events = EventLog(output / "events.jsonl", identity)
    binding = bind_sources(root, output)
    result = dict(system=system, label=DELTA_LABEL if system == "deltafs-core" else "BranchFS (repaired)",
                  status="failed", paid_model=False, native_recovery_qualified=False, image_id=config["image"],
                  runtime_artifact_id=runtime["artifact_id"], runtime_manifest_sha256=runtime["manifest_sha256"],
                  runtime_profile=descriptor(runtime_profile), harness_sources=binding, native_setup=config.get("native_setup"),
                  recovery_scope="native filesystem + paired public Pi session; new worker; no process restore",
                  save_profile="continuous worker; awaited mutating-tool result after actual tool/cgroup drain",
                  checkpoint_policy="caller-driven tool completion through external bridge and original native CLI",
                  automatic_stop_start_fallback=False, evidence_directory=str(output))
    atomic_json(output / "manifest.json", dict(identity=identity, **result))
    driver = worker = None
    boundary = threading.Event()
    source = output / "source"
    source.mkdir()
    (source / "source.c").write_text("int fixture_value(void) { return 42; }\n")
    command = "mkdir -p build && gcc -c source.c -o build/generated.o"
    temporary_namespace = None
    if config.get('temporary_state_profile'):
        from temporary_state import helpers, sandbox, prepare_spec
        config = prepare_spec(root, dict(config, workdir='/app'), output / 'unused-temporary-preparation')
        temporary_namespace = sandbox(config)
        result['task_state'] = config.get('task_state')
        if config.get('task_state'):
            command += ' && ' + layout_command(config['task_state'], 'create')
    steps = [dict(tool="write", arguments=dict(path="checkpoint-marker.txt", content="INITIAL\n")),
             dict(tool="read", arguments=dict(path="checkpoint-marker.txt")),
             dict(tool="edit", arguments=dict(path="checkpoint-marker.txt", edits=[dict(oldText="INITIAL", newText="ORIGINAL")])),
             dict(tool="bash", arguments=dict(command=command)),
             dict(text="Tool phase ready.", hold=boundary, disconnect=True)]
    from resource_collection import TrialResources
    resources = TrialResources(root, output, events, method=system)
    resources.begin_window('prepare', roles=['combined_host_harness', 'native_daemon'])
    try:
        if system == "branchfs":
            from fixtures.branchfs_native import patched_native_semantic_probes
            controls = patched_native_semantic_probes(root, output / "semantic-probes", events, config.get("native_setup"))
            result["native_controls"] = controls
            result["all_native_controls_passed"] = all(row["passed"] for row in controls)
            result["patched_phase_order"] = ["direct-native-four-probes", "public-session-bridge"]
            if not result["all_native_controls_passed"]:
                raise RuntimeError("independent patched-source native phase failed; Pi bridge was not started")
        # As the runner: the task-state seed is the method's base, not its first change.
        seeded = helpers(root).prepare_temporary_workspace(source, temporary_namespace,
            seed_archive=config.get('task_state_seed_archive')) if temporary_namespace else None
        driver = SYSTEMS[system](root, output / "native", events, config.get("native_setup"))
        workspace = Path(driver.prepare(source))
        resources.bind_driver(driver)
        if temporary_namespace:
            result['managed_workspace'] = helpers(root).verify_seeded_workspace(workspace, temporary_namespace, seeded)
        resources.end_window('prepare')
        with ScriptedProvider(steps, events=events, max_requests=40, wall_seconds=1200) as provider:
            objective = "Original " + system + " fixture " + identity["trialId"] + ": preserve marker ORIGINAL, compile source.c, then write continuation-marker.txt CONTINUED and finish."
            options = driver.worker_options()
            options["extensions"] = ["/opt/agentsfs-pi/external/external_checkpoint.ts"]
            worker_config = dict(cwd="/app", model=provider.model(), identity=dict(identity), runtimeProfile=runtime_profile,
                                 limits=dict(maxModelRequests=40, maxTools=40, maxTurns=40, maxContinuations=3), **options)
            def launch(epoch, session_source=None):
                instance = ContainerWorker(root, runtime, output / ("container-" + str(epoch)), config["image"],
                    worker_config, events, [*driver.bind_mounts(), (str(Path(root) / "benchmark/harness/methods"), "/opt/agentsfs-pi/external", "ro")],
                    {**driver.environment(), **config.get('environment', {})}, epoch=epoch, session_source=session_source,
                    temporary_namespace=temporary_namespace, collect_resources=True)
                try:
                    driver.bind_worker(instance.name, config["image"])
                    ready = instance.start()
                    result["runtime_profile"] = ready["runtime_profile"]
                    return instance
                except Exception:
                    instance.close()
                    raise
            worker = launch(0)
            worker.call("goal.create", dict(objective=objective))
            with resources.window('run', roles=['combined_host_harness', 'task']):
                initial = settled_phase(worker, provider, steps, boundary, objective, driver, events)
            before = worker.call("session.info")
            if (before.get("nativeGoal") or {}).get("goal", {}).get("objective") != objective:
                raise RuntimeError("public native Goal objective changed before recovery")
            if len(driver.points) != 3 or driver.fenced:
                raise RuntimeError("expected exactly three completed native mutating-tool saves, with no read/save or synthetic pairing save")
            result["continuous_worker_save"] = dict(qualified=True, completed_native_saves=len(driver.points),
                old_container=dict(driver.container), limits=worker_config["limits"], initial_ledger=initial["ledger"])
            artifact = workspace / "build/generated.o"
            if (workspace / "checkpoint-marker.txt").read_text() != "ORIGINAL\n" or not artifact.is_file() or artifact.stat().st_size == 0:
                raise RuntimeError("actual Pi tools did not produce independently expected marker/compiler artifact")
            object_sha = hashlib.sha256(artifact.read_bytes()).hexdigest()
            expected = original_oracle(root, workspace, driver.oracle_excludes)
            atomic_json(output / "workspace-before-recovery.json", expected)
            started = time.monotonic_ns()
            pair, paired = pair_existing_point(driver, worker, before, output)
            result["public_session_pair_wall_ns"] = time.monotonic_ns() - started
            result["recovery_pair"] = pair
            atomic_json(output / "session-original.json", before)
            atomic_json(output / "container-original.json", worker.inspect())
            started = time.monotonic_ns()
            result["old_container_cleanup"] = close_owned_worker(worker, driver)
            worker = None
            result["old_worker_stop_remove_ns"] = time.monotonic_ns() - started
            (workspace / "checkpoint-marker.txt").write_text("CORRUPTED\n")
            (workspace / "after-checkpoint-only.txt").write_text("must disappear\n")
            damage_layout(workspace, config.get('task_state'))
            started = time.monotonic_ns()
            restore = driver.restore(pair["native_point"])
            result["native_restore_wall_ns"] = time.monotonic_ns() - started
            atomic_json(output / "native-restore.json", restore)
            actual = original_oracle(root, workspace, driver.oracle_excludes)
            atomic_json(output / "workspace-after-recovery.json", actual)
            oracle = dict(passed=expected == actual, expected="workspace-before-recovery.json", actual="workspace-after-recovery.json",
                          scope="original independent full-tree content/type/mode/symlink/hardlink oracle", exclusions=list(driver.oracle_excludes))
            atomic_json(output / "independent-recovery-oracle.json", oracle)
            result["independent_recovery_oracle"] = oracle
            if not oracle["passed"]:
                raise RuntimeError("native restore differs from independent saved full-tree oracle")
            if hashlib.sha256(paired.read_bytes()).hexdigest() != pair["session_sha256"]:
                raise RuntimeError("authoritative paired public session changed before reopen")
            identity.update(recoveryEpoch=1, controlEpoch=1)
            events.identity.update(identity)
            ledger = dict(initial["ledger"])
            ledger.update(requests=max(ledger["requests"], provider.summary()["requests"]), tokens=max(ledger["tokens"], provider.summary()["tokens"]))
            worker_config.update(identity=dict(identity), ledger=ledger)
            started = time.monotonic_ns()
            worker = launch(1, paired)
            result["new_worker_public_session_start_ns"] = time.monotonic_ns() - started
            identity["controlEpoch"] += 1
            worker.call("control.rebind", dict(identity=identity, ledger=ledger, limits=worker_config["limits"]))
            restored = worker.call("session.info")
            require_original_goal(before, restored, status={"paused"})
            if restored.get("incarnation") == before.get("incarnation"):
                raise RuntimeError("recovery reused the old worker incarnation")
            atomic_json(output / "session-restored.json", restored)
            fresh_tool = (dict(tool='bash', arguments=dict(command=layout_command(config['task_state'], 'verify') +
                         ' && printf "CONTINUED\\n" > continuation-marker.txt')) if config.get('task_state') else
                         dict(tool="write", arguments=dict(path="continuation-marker.txt", content="CONTINUED\n")))
            provider.reset([fresh_tool,
                            dict(tool="update_goal", arguments=dict(status="complete")), dict(text="Same original Goal complete.")])
            with resources.window('run', roles=['combined_host_harness', 'task']):
                continued = worker.call("prompt", dict(text="/goal resume"), timeout=300)
            final = worker.call("session.info")
            final_goal = require_original_goal(before, final, status={"complete"})
            if not continued.get("settled") or (workspace / "continuation-marker.txt").read_text() != "CONTINUED\n":
                raise RuntimeError("restored same Goal failed actual model/tool continuation")
            if (workspace / "checkpoint-marker.txt").read_text() != "ORIGINAL\n" or hashlib.sha256(artifact.read_bytes()).hexdigest() != object_sha:
                raise RuntimeError("continuation damaged restored marker or compiled object")
            if len(driver.points) != 4:
                raise RuntimeError("continuation did not produce exactly one further native write checkpoint")
            atomic_json(output / "session-final.json", final)
            result.update(status="passed", native_recovery_qualified=True, native_goal_id=final_goal["goalId"],
                source_worker_incarnation=before.get("incarnation"), new_worker_incarnation=final.get("incarnation"),
                outer_ledger=provider.summary(), native_session_ledger=final.get("ledger"),
                qualification="zero-paid native filesystem + public Pi-session mechanism; continuous-worker save; no process snapshot")
    except Exception as error:
        result["error"] = str(error)
        if driver and driver.fenced:
            result["continuous_worker_save"] = dict(qualified=False, error=driver.fenced, fallback_attempted=False,
                required_followup="inspect raw native failure; any stop/start save profile must be separately named and costed")
        events.emit("fixture-error", error=str(error))
    finally:
        resources.begin_window('cleanup', roles=['combined_host_harness', 'native_daemon', 'task'])
        boundary.set()
        cleanup = []
        if worker:
            try:
                result["final_container_cleanup"] = close_owned_worker(worker, driver)
            except Exception as error:
                cleanup.append("owned worker: " + str(error))
        if driver:
            try:
                result["native_final_state"] = driver.inspect()
            except Exception as error:
                result["native_inspect_error"] = str(error)
            try:
                result["native_cleanup"] = close_native(driver)
                result["native_cleanup_completed"] = True
            except Exception as error:
                cleanup.append("native driver: " + str(error))
        if cleanup:
            result.update(status="cleanup_error", native_recovery_qualified=False, cleanup_errors=cleanup)
        resources.end_window('cleanup', status='failed' if cleanup else 'completed')
    if result.get("cleanup_errors"):
        result["native_controls_skipped"] = "earlier owned cleanup could not be proved; no further native roots launched"
    else:
        # Separate roots/daemons prevent EBUSY fencing or original BranchFS defects
        # from contaminating the main public-session recovery history.
        try:
            if system == "branchfs":
                # Reuse only this invocation's completed direct native phase;
                # source-bound controls are never loaded from another run.
                controls = result.get("native_controls")
                if controls is None:
                    raise RuntimeError("patched independent native phase did not complete")
            else:
                controls = delta_busy_controls(root, output / "busy-controls", events, config.get("native_setup"))
            result["native_controls"] = controls
            result["all_native_controls_passed"] = all(row["passed"] for row in controls)
            if not result["all_native_controls_passed"]:
                result.update(status="failed", native_recovery_qualified=False)
                result.setdefault("error", "native semantic or busy-reference controls failed; inspect selected source receipt")
        except Exception as error:
            result.update(status="failed", native_recovery_qualified=False, native_controls_error=str(error))
    resources.end(status=result['status'], cleanup_errors=result.get('cleanup_errors', []))
    result['trial_resources'] = 'trial-resources.json'
    try:
        result["evidence_export"] = finish_export(output, runtime, {system: driver.receipt} if system == "branchfs" and driver else {}, binding)
    except Exception as error:
        result["evidence_export_error"] = str(error)
        result.update(status="failed", native_recovery_qualified=False)
    atomic_json(output / "result.json", result)
    atomic_json(output / "manifest.json", dict(identity=identity, **result))
    atomic_json(output / "status.json", result)
    return result


def patched_seed(source):
    """Additional observations stay within the same four ordinary probes."""
    (source / "alias-parent").mkdir()
    os.chmod(source / "alias-parent", 0o1777)
    (source / "group").mkdir()
    os.chmod(source / "group", 0o2750)
    if sys.platform == "linux" and (source / "group").stat().st_mode & 0o7777 != 0o2750:
        raise RuntimeError("patched setgid source mode was not established")
    (source / "empty/old-child").write_text("must remain hidden\n")
    (source / "unrelated").write_text("must remain deleted\n")


def patched_mutation(workspace, name):
    if name == "inherited-directory-mode":
        (workspace / "group/child").write_text("group child\n")
        (workspace / "requested").mkdir(mode=0o751)
    if name == "delete-recreate-directory":
        (workspace / "empty/old-child").unlink()
        (workspace / "unrelated").unlink()
    branch_mutation(workspace, name)
    if name == "delete-recreate-directory":
        if (workspace / "empty/old-child").exists() or (workspace / "unrelated").exists():
            raise RuntimeError("recreated directory revived inherited or unrelated deleted content")
        if sorted(path.name for path in (workspace / "empty").iterdir()) != ["child"]:
            raise RuntimeError("recreated directory lookup/readdir differ")
    if name == "delete-recreate-symlink":
        if not (workspace / "link").is_symlink() or os.readlink(workspace / "link") != "victim":
            raise RuntimeError("recreated symlink lstat/readlink differ")
    # Explicit lookup/read and parent readdir must agree after every mutation.
    if name in ("delete-recreate-file", "delete-recreate-directory", "inherited-directory-mode"):
        relative = {"delete-recreate-file": "victim", "delete-recreate-directory": "empty/child", "inherited-directory-mode": "shared/child"}[name]
        target = workspace / relative
        if not target.read_bytes() or target.name not in [path.name for path in target.parent.iterdir()]:
            raise RuntimeError("recreated entry read/lookup/readdir differ")


def patched_metadata_audit(driver, reference, workspace):
    """Read-only backing observations follow client operations; never repair disk."""
    paths = ["shared", "group", "alias-parent", "alias-parent/child", "victim", "empty", "target", "link", "unrelated", "shared/child", "group/child", "empty/child", "requested"]
    native = getattr(driver, 'adapter', driver)
    current = native._current()
    backing = native.store / 'branches' / current
    def metadata(path):
        value = path.lstat()
        return dict(mode=value.st_mode & 0o7777, uid=value.st_uid, gid=value.st_gid)
    rows = {}
    for relative in paths:
        expected_path = Path(reference) / relative
        try:
            expected = metadata(expected_path)
        except FileNotFoundError:
            continue
        actual = metadata(Path(workspace) / relative)
        if actual != expected:
            raise RuntimeError('patched visible metadata differs: ' + relative + ': ' + repr((actual, expected)))
        row = dict(expected=expected, visible=actual)
        for layer in ('files', 'inherited'):
            try:
                row[layer] = metadata(backing / layer / relative)
            except FileNotFoundError:
                continue
        if 'files' in row and row['files'] != expected:
            raise RuntimeError('patched delta metadata differs: ' + relative)
        rows[relative] = row
    state = backing / 'namespace.json'
    return dict(current_branch=current, paths=rows, namespace_state=json.loads(state.read_text()) if state.is_file() else None,
                observation_order='client mutation -> visible attrs/read/readdir -> read-only backing metadata/state')
