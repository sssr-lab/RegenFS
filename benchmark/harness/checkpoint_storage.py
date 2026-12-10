"""Opt-in task-directory observations immediately before native save attempts.

No payload reads, graph traversal, new checkpoint or physical-extent claims.
"""
from __future__ import annotations

import fnmatch
import json
import os
from pathlib import Path
import shutil
import stat
import time

SCHEMA = 'checkpoint-storage-before-v1'


def collect_directory(root, *, excludes=()):
    started = time.monotonic_ns()
    root = Path(root)
    logical = allocated = files = directories = 0
    seen, errors = set(), []
    device = None

    def visit(path, top=False):
        nonlocal logical, allocated, files, directories, device
        try:
            info = path.lstat()
            if top:
                if not stat.S_ISDIR(info.st_mode):
                    raise ValueError('task root is not a real directory')
                device = info.st_dev
            if info.st_dev != device:
                raise ValueError('nested foreign filesystem')
            key = (info.st_dev, info.st_ino)
            if not hasattr(info, 'st_blocks'):
                raise ValueError('st_blocks unavailable')
            if key not in seen:
                allocated += info.st_blocks * 512
                seen.add(key)
            if stat.S_ISREG(info.st_mode):
                files += 1
                logical += info.st_size
            elif stat.S_ISDIR(info.st_mode):
                directories += 1
                with os.scandir(path) as entries:
                    for entry in entries:
                        if top and any(fnmatch.fnmatchcase(entry.name, pattern) for pattern in excludes):
                            continue
                        visit(path / entry.name)
        except (OSError, ValueError, RecursionError) as error:
            errors.append(type(error).__name__)

    visit(root, True)
    ended = time.monotonic_ns()
    return dict(status='unavailable' if errors else 'ok',
        logical_bytes=None if errors else logical, allocated_bytes=None if errors else allocated,
        files=files, directories=directories, errors=sorted(set(errors)),
        begin_monotonic_ns=started, end_monotonic_ns=ended, collection_wall_ns=ended-started,
        basis='regular_file_pathname_bytes; st_blocks_512_inode_union', exact_physical=False)


def create_config(path, *, root, identity, ledger=None, excludes=()):
    path = Path(path).absolute()
    ledger = Path(ledger).absolute() if ledger else path.with_suffix('.jsonl')
    if not Path(root).is_absolute() or not ledger.is_absolute():
        raise ValueError('checkpoint observer requires explicit absolute paths')
    config = dict(schema=SCHEMA, root=str(root), ledger=str(ledger), identity=dict(identity),
                  root_excludes=list(excludes))
    path.parent.mkdir(parents=True, exist_ok=True)
    ledger.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(ledger, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)
    with path.open('x') as stream:
        json.dump(config, stream, sort_keys=True)
        stream.write('\n')
    path.chmod(0o600)
    return config


def load_config(path):
    config = json.loads(Path(path).read_text())
    if config.get('schema') != SCHEMA or any(not Path(config[key]).is_absolute() for key in ('root','ledger')):
        raise ValueError('invalid checkpoint observer config')
    return config


def sample_before(config, boundary, *, root=None):
    selected = str(root or config['root'])
    row = dict(schema=SCHEMA, identity=config['identity'], boundary=dict(boundary), root=selected,
        scope='declared live task directory only; no checkpoint storage or scorer copies',
        boundary_position='before_native_attempt', quiescence='enclosing method boundary; not an atomic filesystem snapshot',
        **collect_directory(selected, excludes=config.get('root_excludes', ())))
    append_record(config, row)
    return row


def append_record(config, row):
    payload = (json.dumps(row, sort_keys=True, separators=(',', ':'))+'\n').encode()
    fd = os.open(config['ledger'], os.O_WRONLY | os.O_APPEND | getattr(os,'O_NOFOLLOW',0))
    try:
        if os.write(fd, payload) != len(payload):
            raise OSError('short checkpoint observer append')
    finally:
        os.close(fd)


def observe(config, boundary, *, root=None):
    """Collector failure never changes native save policy or issues another save."""
    try:
        return sample_before(config, boundary, root=root)
    except Exception as error:
        # Persistence failures remain visible in the owner's normal diagnostics.
        import sys
        print('checkpoint-storage observer unavailable: '+type(error).__name__, file=sys.stderr, flush=True)
        return dict(status='unavailable', logical_bytes=None, allocated_bytes=None,
                    errors=[type(error).__name__])


def install_context_shim(directory, *, node, original, root, ledger, identity, socket, excludes=(), runtime_ledger=None):
    """Only the first-party readonly PATH entry changes; native binary stays exact."""
    directory = Path(directory).absolute()
    directory.mkdir(parents=True, exist_ok=False)
    node, original = Path(node), Path(original)
    if not node.is_absolute() or not original.is_absolute() or any(c.isspace() for c in str(node)):
        raise ValueError('ContextFS shim requires absolute verified interpreter/delegate')
    config = create_config(directory/'config.json', root=root, identity=identity, ledger=ledger, excludes=excludes)
    config.update(original=str(original), socket=socket)
    if runtime_ledger is not None:
        config['ledger'] = str(runtime_ledger)
    (directory/'config.json').write_text(json.dumps(config)+'\n')
    (directory/'config.json').chmod(0o644)
    directory.chmod(0o755)
    shutil.copyfile(Path(__file__).with_suffix('.mjs'), directory/'checkpoint_storage.mjs')
    entry = directory/'agentvfs-ctl'
    entry.write_text('#!'+str(node)+'\nimport { main } from "./checkpoint_storage.mjs";\nawait main(new URL("./config.json", import.meta.url));\n')
    entry.chmod(0o755)
    return entry


class CheckpointWorkerObserver:
    def __init__(self, delegate, engine, config):
        self.delegate, self.engine, self.config = delegate, engine, config
        self.closed, self.sandbox, self.attempt = False, None, 0

    def checkpoint(self, job):
        self.attempt += 1
        try:
            sid = str(job.sandbox_id)
            if self.sandbox is not None and sid != self.sandbox:
                raise ValueError('observer daemon admits only one task sandbox')
            self.sandbox = sid
            description = self.engine.runtime.describe(job.sandbox_id)
            state = self.engine.runtime.inspect_runtime(job.sandbox_id)
            if str(description.sandbox_id) != sid or state.status not in ('running', 'paused') or not state.pid:
                raise ValueError('native running incarnation unavailable')
            rootfs = Path(description.metadata['rootfs_path'])
            workdir = Path(self.config['workdir'])
            if not rootfs.is_absolute() or not workdir.is_absolute() or '..' in workdir.parts or workdir == Path('/'):
                raise ValueError('invalid native task root')
            root = rootfs / str(workdir).lstrip('/')
            observe(self.config, dict(job_id=str(job.job_id), sandbox_id=sid,
                invocation=self.attempt, init_pid=state.pid, native_state=state.status, transport='native-composite-worker'), root=root)
        except Exception as error:
            import sys
            now = time.monotonic_ns()
            try:
                append_record(self.config, dict(schema=SCHEMA, identity=self.config['identity'],
                    boundary=dict(job_id=str(job.job_id), sandbox_id=str(job.sandbox_id), invocation=self.attempt),
                    root=None, status='unavailable', logical_bytes=None, allocated_bytes=None,
                    begin_monotonic_ns=now, end_monotonic_ns=now, collection_wall_ns=None,
                    errors=[type(error).__name__], boundary_position='before_native_attempt',
                    scope='native task identity unavailable; no directory scanned'))
            except Exception as append_error:
                print('checkpoint-storage native identity/persistence unavailable: '+type(append_error).__name__, file=sys.stderr, flush=True)
        return self.delegate.checkpoint(job)

    def close(self):
        if not self.closed:
            self.closed = True
            close = getattr(self.delegate, 'close', None)
            if close:
                close()


def install_crab_observer(engine, config):
    with engine._sandbox_lock:
        if engine._sandboxes:
            raise RuntimeError('checkpoint observer requires a fresh task-free daemon')
        executor = engine.system.executor
        with executor._checkpoint_condition, executor._lock:
            if (executor._checkpoint_queue or executor._checkpoint_urgent_queue or executor._checkpoint_items or
                    executor._records or isinstance(executor._checkpoint_worker, CheckpointWorkerObserver)):
                raise RuntimeError('checkpoint observer cannot replace an active/already wrapped worker')
            executor._checkpoint_worker = CheckpointWorkerObserver(executor._checkpoint_worker, engine, config)


def manifest_record(enabled, system, ledgers=()):
    return dict(enabled=enabled, status='not_applicable' if system=='nocp' else 'enabled' if enabled else 'disabled',
        schema=SCHEMA, scope='task directory before native attempt', ledgers=list(map(str, ledgers)),
        timing='collection interval separate; native policy unchanged; tool/gate/E2E includes observer delay',
        exact_physical=False)
