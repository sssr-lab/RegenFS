#!/usr/bin/env python3
"""Storage-model analysis of W4a, a report product.
For the same per-step file versions of a W4a project: the bytes a store keeps
with no deduplication, whole-file CAS, fixed 4 KiB or 128 KiB blocks,
content-defined chunks or reflink copy-up, and the bytes RegenFS keeps under
each sidecar admission rule: the versions its checkpoints keep plus the current
version of each routed file still in the sidecar when the row ends, which a
row's extra space counts too. A counterfactual: no method or arm runs it and no
VM row is involved.

replay   builds each task's image with the host's Docker, adds Debian's strace
         in a layer of its own (the task's Dockerfile is unchanged) and runs
         `capture` in a container of it (no network; SYS_PTRACE for strace),
         writing OUT/<task>.jsonl.
capture  (in that container) runs script.json tool by tool: edit and write with
         Pi's semantics, bash as `bash -c` in /app under `strace -f`, which logs
         every process's file calls. After each tool every regular file under
         /app whose name, inode, size, mtime or ctime changed is one version per
         inode, the overlay copy-up proxy: RegenFS persistent keeps it in that
         tool's layer. A version records its names, allocated bytes, links, the
         inode's size, mtime and links before the tool, ELF magic, digests of its
         content (whole file, 4 KiB and 128 KiB blocks, content-defined chunks)
         and its origin, how the tool wrote it; the names the tool removed are
         listed too. The first line records the initial tree and the writer
         families the RegenFS controller registers in this container, resolved
         by the controller's own code.
table    reduces one capture per project to storage-model.csv, every strategy
         with the same model term for the directories of the checkpoint layers
         (LAYER_ROOT, LAYER_DIRECTORY); with --report
         it adds the measured RegenFS persistent and base rows and fails when
         the no-deduplication total is more than 5% from persistent, or the S-B
         row (sidecar_p1a_p1b_by_size, the rule RegenFS-Base runs) more than 5%
         from base.

A version's origin is its object's history in the tool, as the RegenFS
evidence rules see one checkpoint interval; a producer is a process whose
executable is a registered writer, any other process is foreign:
  birth             a producer created the name, which had no earlier event in
                    the tool, and only producers wrote it;
  rebirth-producer  the same after producers deleted the name's earlier object
                    (GNU as and ld unlink an output before writing it);
  rebirth-foreign   the same after another process deleted it (`rm -f` before ar);
  link              producer content with another name: a link, or the deleted
                    earlier object had one (git's built-in commands);
  rename            a producer's temporary renamed to the name (clang's .o.tmp);
  rename+link       both;
  inplace           an object that existed before the tool, written in place
                    (ar or ranlib on an existing archive) or only renamed or linked;
  foreign           another process created, wrote or renamed it;
  ambiguous         the name was renamed away earlier in the tool;
  untraced          no traced call explains the change;
  tool              Pi's edit or write.

    PY=benchmark/.cache/test-venv-3.13/bin/python
    $PY benchmark/harness/storage_model.py replay --task w4a-git --task w4a-ripgrep --out OUT
    $PY benchmark/harness/storage_model.py table --capture OUT/w4a-git.jsonl \
        --capture OUT/w4a-ripgrep.jsonl --report W4_TIMING/report.json --out OUT

replay runs on one host and needs Docker and, to build the images and the
strace layer, the network. With strace (rootless Docker, 24 threads, one task
at a time) each task takes minutes to build and capture; without strace it is
faster (8 threads). The strace layer adds 4 MB to an image; the four
images take 4.8 GB (`docker image rm` each agentsfs-storage-model:<task> and
<task>-strace frees them). A container's layer stayed under 2 GB without
strace; the current tool's trace, kept outside /app, adds to it. The
captures are 43, 38, 3 and 2 MB, and `table` takes 35 s for the four
projects with their timing reports.
"""
import argparse
import bisect
import codecs
import collections
import csv
import hashlib
import importlib.util
import json
import multiprocessing
import os
from pathlib import Path
import re
import stat
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
TASKS = ROOT / 'benchmark/w4/tasks'
WORKDIR = '/app'  # the WORKDIR of every W4a Dockerfile: the task workspace
BLOCKS = {'block_4k': 4096, 'block_128k': 131072}
MIN_CHUNK, MAX_CHUNK, MASK_BITS = 2048, 65536, 13  # gear CDC: 2 KiB minimum, 8 KiB average, 64 KiB maximum
SEGMENT = 1 << 16
ROUTES = 128  # sidecar route capacity, PIN included
# As the controller allocates (SMALL_ROUTE_BYTES, SMALL_ROUTE_RESERVE): an empty
# exact file never gets a route, one of at most 8 KiB only while more than 64 are free.
SMALL_ROUTE_BYTES, SMALL_ROUTE_RESERVE = 8192, 64
# The controller's route replacement (by_size rows): EWMA weight, horizon in saves, deviations in each bound.
REPLACE_ALPHA, REPLACE_HORIZON, REPLACE_DEVIATIONS = 0.3, 10, 2.0
REPLACEMENT_POLICIES = ('m2', 'none', 'fifo', 'lru', 'lru-write')
DIRECTORY_SIZE = 4096  # what stat gives an incremental directory route: one block
# A model term, not a measured apportionment: besides files, each checkpoint
# layer holds its root directory and every directory overlay copies up above a
# name the tool changed or removed, with an xattr block. Measured on the
# single-file edit and write tools of the RegenFS persistent W4a rows: a file
# at depth d below /app adds 2d-1 blocks to its layer (git, ripgrep, fmt and
# zstd alike).
LAYER_ROOT, LAYER_DIRECTORY = 4096, 8192
CALIBRATION = 0.05
CONTROLLER = ROOT / 'benchmark/harness/vm-scripts/agentfs-sidecar-controller.py'
# The file calls an origin depends on, and how strace logs them: every process
# (-f), descriptors with their paths (-y), successful calls only (-z).
TRACED = ('execve', 'execveat', 'clone', 'clone3', 'fork', 'vfork', 'chdir', 'fchdir', 'open', 'openat', 'openat2',
          'creat', 'write', 'pwrite64', 'writev', 'pwritev', 'pwritev2', 'ftruncate', 'fallocate', 'fchmod',
          'copy_file_range', 'truncate', 'chmod', 'fchmodat', 'fchmodat2', 'utimensat', 'rename', 'renameat',
          'renameat2', 'link', 'linkat', 'unlink', 'unlinkat')
STRACE = ('strace', '-f', '--seccomp-bpf', '-qq', '-y', '-z', '-s', '0', '-e', 'signal=none', '-e', 'trace=' + ','.join(TRACED))
STRACE_LAYER = 'FROM {}\nRUN apt-get update && apt-get install -y --no-install-recommends strace && rm -rf /var/lib/apt/lists/*\n'
CALL = re.compile(r'(\d+) +(\w+)\((.*)\) += (\d+)(?:<(.*)>)?')
DESCRIPTOR = re.compile(r'(?:\d+|AT_FDCWD)<(.*)>')
FIRST_DESCRIPTOR = re.compile(r'\d+<(.*?)>(?:,|$)')
FORKS = ('clone', 'clone3', 'fork', 'vfork')
BY_DESCRIPTOR = ('write', 'pwrite64', 'writev', 'pwritev', 'pwritev2', 'ftruncate', 'fallocate', 'fchmod')
OPENS = ('open', 'openat', 'openat2', 'creat')
UNTRACKED = ('/proc/', '/dev/', '/sys/')
ORIGINS = ('birth', 'rebirth-producer', 'rebirth-foreign', 'link', 'rename', 'rename+link', 'inplace', 'foreign',
           'ambiguous', 'untraced', 'tool')
BIRTHS = {'birth', 'rebirth-producer', 'rebirth-foreign'}
# Sidecar admission rules, cumulative: the origins whose version gets a route,
# and whether a crate's incremental directory is one route for every version
# in it that no foreign process wrote.
SIDECAR = (
    ('sidecar_current', 'before S-B: producer births of new names', {'birth'}, False),
    ('sidecar_p1a', 'P1a: + producer rebirth after a producer delete', {'birth', 'rebirth-producer'}, False),
    ('sidecar_p1a_p1b', 'P1a+P1b: + rebirth after a foreign delete', BIRTHS, False),
    ('sidecar_hardlinks', '+ hard-link alias groups', BIRTHS | {'link'}, False),
    ('sidecar_rename', '+ rename of the producer temporary', BIRTHS | {'link', 'rename', 'rename+link'}, False),
    ('sidecar_incremental', '+ incremental session subtrees', BIRTHS | {'link', 'rename', 'rename+link'}, True),
)
SB = 'sidecar_p1a_p1b_by_size'  # the rule RegenFS-Base runs (S-B: P1a evidence, routes largest first)
SB_RENAME = ('sidecar_sb_rename_by_size', BIRTHS | {'rename'})  # S-B with producer renames, aliases still rejected
CHECKS = (('none', 'measured_persistent'), (SB, 'measured_base'))
STRATEGIES = (
    ('none', 'no deduplication: every copy-up version (RegenFS persistent)'),
    ('whole_file', 'whole-file CAS'),
    ('block_4k', 'fixed 4 KiB blocks'),
    ('block_128k', 'fixed 128 KiB blocks'),
    ('cdc', 'content-defined chunks (gear, 2/8/64 KiB)'),
    ('reflink', 'reflink copy-up: a metadata-only change is a clone'),
    *((name, 'sidecar, %d routes, controller order: ' % ROUTES + about) for name, about, _, _ in SIDECAR),
    *((name + '_by_size', 'sidecar, %d routes, largest first: ' % ROUTES + about) for name, about, _, _ in SIDECAR[1:]),
    (SB_RENAME[0], 'sidecar, %d routes, largest first: S-B + rename of the producer temporary (no aliases)' % ROUTES),
    *((name + '_unlimited', 'sidecar, no route limit: ' + about) for name, about, _, _ in SIDECAR),
    ('directories', 'model term, not measured, in every row above: directories of the checkpoint layers '
                    '(4 KiB root, 8 KiB per copied-up directory)'),
    ('measured_persistent', 'measured: RegenFS persistent row extra space'),
    ('measured_base', 'measured: RegenFS-Base row extra space, current sidecar files included'),
    *(('origin_' + origin, 'copy-up versions of origin ' + origin) for origin in ORIGINS),
)


def _gear():
    """The low MASK_BITS of a splitmix64 table seeded 42: all a cut tests."""
    state, table = 42, []
    for _ in range(256):
        state = (state + 0x9e3779b97f4a7c15) % 2**64
        z = (state ^ state >> 30) * 0xbf58476d1ce4e5b9 % 2**64
        z = (z ^ z >> 27) * 0x94d049bb133111eb % 2**64
        table.append((z ^ z >> 31) % 2**MASK_BITS)
    return table


GEAR = _gear()
GEAR_LOW, GEAR_HIGH = bytes(g & 0xff for g in GEAR), bytes(g >> 8 for g in GEAR)
TOP_BITS = bytes(b % 2**(MASK_BITS - 8) for b in range(256))


def cut_points(data):
    """Offsets where the gear hash h = 2h + GEAR[byte] has its low MASK_BITS
    zero. Those bits see only the last MASK_BITS bytes, so the test does not
    depend on where the chunk began. Per segment, each byte's gear value sits in
    a 32-bit field of one integer; x += x << 33k for k = 1, 2, 4, 8 adds the 15
    preceding values times 2^j (terms from j = 13 on vanish mod 2^13)."""
    found = []
    for start in range(0, len(data), SEGMENT):
        low = max(0, start - MASK_BITS + 1)
        piece = data[low:start + SEGMENT]
        fields = bytearray(4 * len(piece))
        fields[0::4], fields[1::4] = piece.translate(GEAR_LOW), piece.translate(GEAR_HIGH)
        x = int.from_bytes(fields, 'little')
        for k in (1, 2, 4, 8):
            x += x << 33 * k
        sums = x.to_bytes(len(fields) + 64, 'little')
        zero = (int.from_bytes(sums[0:len(fields):4], 'little') |
                int.from_bytes(sums[1:len(fields):4].translate(TOP_BITS), 'little')).to_bytes(len(piece), 'little')
        found += [low + m.start() for m in re.finditer(b'\0', zero) if low + m.start() >= start]
    return found


def chunk_lengths(data):
    """Cut at the first cut point at least MIN_CHUNK into a chunk, else at MAX_CHUNK."""
    points, lengths, start, k = cut_points(data), [], 0, 0
    while start < len(data):
        k = bisect.bisect_left(points, start + MIN_CHUNK - 1, k)
        end = points[k] + 1 if k < len(points) and points[k] < start + MAX_CHUNK else min(start + MAX_CHUNK, len(data))
        lengths.append(end - start)
        start = end
    return lengths


def digest(data):
    return hashlib.blake2b(data, digest_size=8).hexdigest()


def content(path):
    """ELF magic and digests of one file version."""
    data = Path(path).read_bytes()
    view = memoryview(data)
    record = dict(elf=data[:4] == b'\x7fELF', whole=digest(data))
    for mode, size in BLOCKS.items():
        record[mode] = [digest(view[i:i + size]) for i in range(0, len(data), size)]
    record['cdc'], offset = [], 0
    for length in chunk_lengths(data):
        record['cdc'].append([digest(view[offset:offset + length]), length])
        offset += length
    return record


def snapshot(root=WORKDIR):
    """Regular files: path -> (inode, size, allocated bytes, mtime, ctime, links)."""
    files = {}
    for directory, _, names in os.walk(root):
        for name in names:
            path = os.path.join(directory, name)
            st = os.lstat(path)
            if stat.S_ISREG(st.st_mode):
                files[path] = (st.st_ino, st.st_size, st.st_blocks * 512, st.st_mtime_ns, st.st_ctime_ns, st.st_nlink)
    return files


def versions(before, after, mapper=map):
    """One record per inode with a changed name: new, another inode, or another
    size, mtime or ctime. `before` is None for the initial tree."""
    groups, prior = collections.defaultdict(list), {}
    for ino, size, _, mtime, _, links in (before or {}).values():
        prior[ino] = [size, mtime, links]
    for path, now in after.items():
        old = (before or {}).get(path)
        if old is None or old[:2] + old[3:5] != now[:2] + now[3:5]:
            groups[now[0]].append(path)
    names = sorted(sorted(paths) for paths in groups.values())
    records = []
    for paths, digests in zip(names, mapper(content, [p[0] for p in names])):
        ino, size, allocated, mtime, _, links = after[paths[0]]
        record = dict(paths=paths, size=size, allocated=allocated, links=links, **digests)
        if before is not None:
            record.update(new=[p for p in paths if p not in before], mtime_ns=mtime, before=prior.get(ino))
        records.append(record)
    return records


def writer_families(controller):
    """The families the controller registers for a Pi row (register_incarnation):
    name, required names, optional names, rustup required and optional names."""
    return (
        ('make', ('make',), controller.MAKE_OPTIONAL_WRITERS, (), ()),
        ('gcc', ('gcc', 'as'), controller.MAKE_OPTIONAL_WRITERS, (), ()),
        ('clang', ('clang',), controller.MAKE_OPTIONAL_WRITERS, (), ()),
        ('cargo', ('cargo', 'rustc'), controller.CARGO_OPTIONAL_WRITERS, ('cargo', 'rustc'), ('rust-lld',)),
        ('ninja', ('ninja',), controller.MAKE_OPTIONAL_WRITERS, (), ()),
    )


def load_controller():
    spec = importlib.util.spec_from_file_location('agentfs_sidecar_controller', CONTROLLER)
    if spec.name not in sys.modules:
        sys.modules[spec.name] = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sys.modules[spec.name])
    return sys.modules[spec.name]


def writers(workspace=WORKDIR, mounts=('/src', '/out'), proc_root=Path('/proc')):
    """(families, writer identities) as the controller registers them in this
    container: its own resolution, on this PATH, of a read-only root with the
    workspace and the bind mounts excluded. Tests pass another proc_root."""
    controller = load_controller()
    # A Controller without state: resolve_writer_identities finds every
    # method it calls, as it does in the controller.
    resolver = controller.Controller.__new__(controller.Controller)
    resolver.proc_root = proc_root
    inspect = dict(State=dict(Pid=os.getpid()), Config=dict(Env=['%s=%s' % item for item in os.environ.items()]),
                   HostConfig=dict(ReadonlyRootfs=True), Mounts=[dict(Destination=path, RW=True) for path in mounts])
    families, identities, cache = [], set(), {}
    for family, required, optional, rustup, rustup_optional in writer_families(controller):
        found = controller.Controller.resolve_writer_identities(
            resolver, 'storage-model', required, workspace, optional_writer_names=optional,
            required_rustup_writer_names=rustup, optional_rustup_writer_names=rustup_optional,
            container_inspect=inspect, name_cache=cache)
        if found:
            families.append(family)
            identities.update(map(tuple, found))
    if len(identities) > controller.MAX_SCOPE_WRITERS:
        return [], set()
    return families, identities


def producers(identities):
    """Whether a program is a writer: the kernel matches the executable's inode,
    and a script runs as its interpreter."""
    cache = {}

    def producer(path):
        if path not in cache:
            try:
                with open(path, 'rb') as stream:
                    script = stream.read(2) == b'#!'
                st = os.stat(path)
                cache[path] = not script and (os.major(st.st_dev), os.minor(st.st_dev), st.st_ino) in identities
            except OSError:
                cache[path] = False
        return cache[path]
    return producer


def strace_version():
    return subprocess.run(['strace', '-V'], capture_output=True, text=True, check=True).stdout.splitlines()[0]


def run_traced(command, root, trace):
    """`bash -c command` in root under strace, logged to trace; the command's exit status."""
    rc = subprocess.run([*STRACE, '-o', trace, '--', 'bash', '-c', command], cwd=root,
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode
    with open(trace, encoding='utf-8', errors='surrogateescape') as stream:
        call = CALL.fullmatch(stream.readline().rstrip('\n'))
    if not call or call[2] != 'execve':
        raise RuntimeError('strace did not run %r (exit %d)' % (command, rc))
    return rc


def unescape(text):
    return codecs.escape_decode(text.encode('utf-8', 'surrogateescape'))[0].decode('utf-8', 'surrogateescape')


def known(path):
    """An absolute path of a file that still has a name, else None."""
    return path if path and path.startswith('/') and not path.endswith(' (deleted)') else None


def split_arguments(text):
    """The top-level arguments of one logged call."""
    parts, depth, start, quoted, escaped = [], 0, 0, False, False
    for i, c in enumerate(text):
        if quoted:
            escaped, quoted = not escaped and c == '\\', quoted and (escaped or c != '"')
        elif c == '"':
            quoted = True
        elif c in '([{<':
            depth += 1
        elif c in ')]}>':
            depth -= 1
        elif c == ',' and not depth:
            parts.append(text[start:i].strip())
            start = i + 1
    return parts + [text[start:].strip()]


def trace_events(trace, root, producer, stats):
    """(producer, operation, path, ...) for each file call of a strace log, in
    order: ('open', path, created, truncated), ('write', path), ('delete',
    path), ('rename' | 'exchange' | 'link', path, new). A process runs its
    parent's program in its parent's directory until it changes them."""
    parents = {}
    with open(trace, encoding='utf-8', errors='surrogateescape') as stream:
        for line in stream:
            call = CALL.fullmatch(line.rstrip('\n'))
            if call and call[2] in FORKS:  # a child may log before its parent's fork returns
                stats['reused'] += int(call[4]) in parents
                parents.setdefault(int(call[4]), int(call[1]))
    processes = {}

    def process(pid):
        if pid not in processes:
            processes[pid] = dict(cwd=root, producer=False)  # the traced bash (or a reused pid)
            if parents.get(pid, pid) != pid:
                processes[pid] = dict(process(parents[pid]))
        return processes[pid]

    with open(trace, encoding='utf-8', errors='surrogateescape') as stream:
        for line in stream:
            call = CALL.fullmatch(line.rstrip('\n'))
            if not call:
                stats['other'] += 1
                continue
            stats['calls'] += 1
            pid, name, text, returned = int(call[1]), call[2], call[3], call[5]
            state = process(pid)
            producer_ = state['producer']
            if name in BY_DESCRIPTOR or name == 'copy_file_range':
                target = text if name in BY_DESCRIPTOR else split_arguments(text)[2]
                fd = FIRST_DESCRIPTOR.match(target)
                path = fd and known(unescape(fd[1]))
                if path and not path.startswith(UNTRACKED):
                    yield producer_, 'write', path
                continue
            if name in OPENS and name != 'creat' and 'O_CREAT' not in text and 'O_TRUNC' not in text or name in FORKS:
                continue
            args = split_arguments(text)
            for arg in args:
                if arg.startswith('AT_FDCWD<'):
                    state['cwd'] = known(unescape(DESCRIPTOR.fullmatch(arg)[1])) or state['cwd']

            def at(dirfd, path):
                base = dirfd and DESCRIPTOR.fullmatch(dirfd)
                base = base and known(unescape(base[1])) or state['cwd']
                return os.path.normpath(os.path.join(base, unescape(path[1:path.rindex('"')])))

            if name in ('execve', 'execveat'):
                program = at(None, args[0]) if name == 'execve' else at(args[0], args[1])
                state['producer'] = producer(program)
                if state['producer']:
                    stats['producers'][program] += 1
                continue
            if name == 'chdir':
                state['cwd'] = at(None, args[0])
                continue
            if name == 'fchdir':
                fd = DESCRIPTOR.fullmatch(args[0])
                state['cwd'] = fd and known(unescape(fd[1])) or state['cwd']
                continue
            if name in OPENS:
                flags = {'open': args[1:2], 'creat': ['O_CREAT|O_WRONLY|O_TRUNC']}.get(name, args[2:3])[0]
                writable = 'O_WRONLY' in flags or 'O_RDWR' in flags
                path = known(unescape(returned or '')) or at(*((None, args[0]) if name in ('open', 'creat') else args[:2]))
                event = ('open', path, 'O_CREAT' in flags, writable and 'O_TRUNC' in flags)
            elif name in ('truncate', 'chmod'):
                event = ('write', at(None, args[0]))
            elif name in ('fchmodat', 'fchmodat2'):
                event = ('write', at(*args[:2]))
            elif name == 'utimensat':
                fd = DESCRIPTOR.fullmatch(args[0])
                event = ('write', fd and known(unescape(fd[1])) if args[1] == 'NULL' else at(*args[:2]))
            elif name in ('unlink', 'unlinkat'):
                if name == 'unlinkat' and 'AT_REMOVEDIR' in args[2]:
                    continue
                event = ('delete', at(None, args[0]) if name == 'unlink' else at(*args[:2]))
            else:  # rename, renameat, renameat2, link, linkat
                old, new = (at(None, args[0]), at(None, args[1])) if name in ('rename', 'link') else (at(*args[:2]), at(*args[2:4]))
                kind = 'link' if name.startswith('link') else 'exchange' if 'RENAME_EXCHANGE' in text else 'rename'
                event = (kind, old, new)
            if all(path and not path.startswith(UNTRACKED) for path in event[1:] if not isinstance(path, bool)):
                yield (producer_, *event)


def origins(events, before):
    """The origin of the object at each name the events touched, when they end
    (see the module docstring). `before` is the snapshot when they began."""
    names, records, inodes = {}, {}, {}

    def lookup(path):
        if path not in names:
            old = before.get(path)
            names[path] = old and inodes.setdefault(old[0], dict(born=None, foreign=False, links=old[5], linked=False, renamed=False))
        return names[path]

    def record(path):
        return records.setdefault(path, dict(seen=False, deleters=set(), reasons=set(), birth=None))

    def unname(path, rec):  # the name stops naming its object; an aliased object poisons it
        obj = lookup(path)
        if obj:
            rec['reasons'] |= {'link'} if obj['links'] > 1 else set()
            obj['links'] -= 1
        names[path] = None

    for producer, operation, path, *more in events:
        obj, rec = lookup(path), record(path)
        if operation == 'open':
            created, truncated = more
            if obj is None and created:
                names[path] = dict(born='producer' if producer else 'foreign', foreign=not producer, links=1, linked=False, renamed=False)
                rec['birth'] = ('birth' if not rec['seen'] else
                                'rebirth-producer' if rec['deleters'] <= {'producer'} else 'rebirth-foreign')
            elif obj is None or not truncated:
                rec['seen'] = True
                continue
            operation = 'write'
        if operation == 'write' and lookup(path) and not producer:
            names[path]['foreign'] = True
            rec['reasons'].add('foreign')
        elif operation == 'delete':
            unname(path, rec)
            rec['deleters'].add('producer' if producer else 'foreign')
        elif operation in ('rename', 'exchange', 'link'):
            new, = more
            prefix = path + '/'  # a directory: its files move with it
            pairs = [(path, new)] if obj else [(old, new + old[len(path):]) for old in sorted(set(names) | set(before))
                                               if old.startswith(prefix) and lookup(old)]
            if not pairs:  # an object the trace never saw
                names[path] = dict(born=None, foreign=False, links=1, linked=False, renamed=False)
                pairs = [(path, new)]
            for old, renamed in pairs:
                moved, rec_old, rec_new = lookup(old), record(old), record(renamed)
                if operation == 'link':
                    names[renamed] = moved
                    moved.update(links=moved['links'] + 1, linked=True)
                    rec_old['reasons'].add('link')
                    rec_new['reasons'].add('link')
                else:
                    replaced = lookup(renamed)
                    if operation == 'exchange':
                        names[old] = replaced
                    else:
                        unname(renamed, rec_new)
                        names[old] = None
                    names[renamed] = moved
                    for obj_, rec_ in ((moved, rec_new), (names[old], rec_old)):
                        if obj_:
                            obj_['renamed'] = True
                            obj_['foreign'] |= not producer
                    rec_old['reasons'].add('moved')
                    rec_new['reasons'].add('rename')
                rec_old['seen'] = rec_new['seen'] = True
        rec['seen'] = True

    found = {}
    for path, obj in names.items():
        rec = record(path)
        if not obj:
            continue
        if obj['born'] is None:
            found[path] = 'foreign' if obj['foreign'] else 'inplace'
        elif obj['born'] == 'foreign' or obj['foreign'] or 'foreign' in rec['reasons']:
            found[path] = 'foreign'
        elif 'moved' in rec['reasons']:
            found[path] = 'ambiguous'
        else:
            renamed = obj['renamed'] or 'rename' in rec['reasons']
            linked = obj['linked'] or obj['links'] > 1 or 'link' in rec['reasons']
            found[path] = ('rename+link' if renamed and linked else 'rename' if renamed else 'link' if linked
                           else rec['birth'] or 'ambiguous')
    return found




def run_tool(step, apply, root=WORKDIR, trace=None):
    tool, arguments = step['tool'], step['arguments']
    if tool == 'bash':
        if trace:
            return run_traced(arguments['command'], root, trace)
        return subprocess.run(['bash', '-c', arguments['command']], cwd=root,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode
    path = Path(arguments['path'])
    if tool == 'edit':
        # As Pi's edit tool does (pi coding-agent tools/edit.ts): a BOM is set
        # aside, edits match LF-normalized text, and the file's first line
        # ending is restored (codeload archives give zstd's .bat files CRLF).
        raw = path.read_bytes().decode()
        bom = '\ufeff' if raw.startswith('\ufeff') else ''
        body = raw[len(bom):]
        crlf, lf = body.find('\r\n'), body.find('\n')
        lf_only = lambda value: value.replace('\r\n', '\n').replace('\r', '\n')  # noqa: E731
        text = apply(lf_only(body), [dict(oldText=lf_only(e['oldText']), newText=lf_only(e['newText']))
                                     for e in arguments['edits']])
        if text is None:
            raise ValueError('edit does not apply: %s' % path)
        path.write_bytes((bom + (text.replace('\n', '\r\n') if -1 < crlf < lf else text)).encode())
    elif tool == 'write':
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(arguments['content'].encode())
    else:
        raise ValueError('unsupported tool: ' + tool)
    return 0


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def capture(task, out, root=WORKDIR):
    """Run inside the task's container; see the module docstring."""
    sys.path.insert(0, str(ROOT / 'benchmark/w4'))
    from w4a import apply
    task = Path(task)
    steps = json.loads((task / 'script.json').read_text())['steps']
    families, identities = writers()
    producer = producers(identities)
    with multiprocessing.Pool() as pool, open(out, 'w') as stream, tempfile.TemporaryDirectory() as scratch:
        trace = os.path.join(scratch, 'trace')  # outside the workspace
        before = snapshot(root)
        stream.write(json.dumps(dict(task=task.name, script_sha256=sha256(task / 'script.json'),
                                     dockerfile_sha256=sha256(task / 'environment/Dockerfile'), strace=strace_version(),
                                     families=families, writers=len(identities),
                                     files=versions(None, before, pool.map))) + '\n')
        for index, step in enumerate(steps):
            if 'tool' not in step:
                continue
            started = time.monotonic()
            rc = run_tool(step, apply, root, trace)
            seconds = time.monotonic() - started
            after = snapshot(root)
            files, stats, found = versions(before, after, pool.map), {}, {}
            if step['tool'] == 'bash':
                stats = dict(calls=0, other=0, reused=0, producers=collections.Counter())
                found = origins(trace_events(trace, root, producer, stats), before)
            for version in files:
                version['origin'] = 'tool' if step['tool'] != 'bash' else next(
                    (found[path] for path in sorted(version['paths'], key=depth_first) if path in found), 'untraced')
            stream.write(json.dumps(dict(index=index, tool=step['tool'], rc=rc, seconds=round(seconds, 2), trace=stats,
                                         files=files, gone=sorted(before.keys() - after.keys()))) + '\n')
            stream.flush()
            before = after


def replay(tasks, out):
    out = Path(out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    for task in tasks:
        image = 'agentsfs-storage-model:' + task
        started = time.monotonic()
        subprocess.run(['docker', 'build', '-t', image, str(TASKS / task / 'environment')], check=True)
        subprocess.run(['docker', 'build', '-t', image + '-strace', '-'], input=STRACE_LAYER.format(image).encode(), check=True)
        built = time.monotonic()
        subprocess.run(['docker', 'run', '--rm', '--network', 'none', '--cap-add', 'SYS_PTRACE', '-v', '%s:/src:ro' % ROOT,
                        '-v', '%s:/out' % out, image + '-strace', 'python3', '/src/benchmark/harness/storage_model.py',
                        'capture', '/src/benchmark/w4/tasks/' + task, '/out/%s.jsonl' % task], check=True)
        print('%s: image %.0f s, capture %.0f s, %s' % (task, built - started, time.monotonic() - built, out / (task + '.jsonl')), flush=True)


def load(path):
    """(initial tree, tool lines) of a capture of the current task files."""
    head, *tools = [json.loads(line) for line in Path(path).read_text().splitlines()]
    task = TASKS / head['task']
    if (head['script_sha256'], head['dockerfile_sha256']) != (sha256(task / 'script.json'), sha256(task / 'environment/Dockerfile')):
        raise SystemExit('%s: captured from another script.json or Dockerfile of %s; replay again' % (path, head['task']))
    if head.get('families') is None:
        raise SystemExit('%s: captured without the write origins (before strace); replay again' % path)
    return head, tools


def unchanged(version):
    """Only the inode's metadata changed (a link, rename or mode): its size and mtime are as before the tool."""
    return version['before'] is not None and version['before'][:2] == [version['size'], version['mtime_ns']]


def alias_removed(version):
    """The inode only lost another name: no copy-up, overlay leaves this name where it was."""
    return unchanged(version) and version['links'] < version['before'][2]


def copy_ups(tools):
    """(tool index, version) per copy-up."""
    return [(tool['index'], v) for tool in tools for v in tool['files'] if not alias_removed(v)]


def pieces(version, mode):
    if mode == 'whole_file':
        return [(version['whole'], version['allocated'])]
    if mode == 'cdc':
        return version['cdc']
    size = BLOCKS[mode]
    return [(d, min(size, version['size'] - i * size)) for i, d in enumerate(version[mode])]


def deduplicated(initial, copies):
    """Bytes each content store adds for the versions; the initial tree is
    already stored. A whole file costs its allocated bytes, a block or chunk
    its length."""
    modes = ('whole_file', *BLOCKS, 'cdc')
    seen = {mode: {d for f in initial for d, _ in pieces(f, mode)} for mode in modes}
    kept = dict.fromkeys(modes, 0)
    for _, version in copies:
        for mode in modes:
            for d, length in pieces(version, mode):
                if d not in seen[mode]:
                    seen[mode].add(d)
                    kept[mode] += length
    return kept


def incremental_route(path):
    """A crate's incremental directory, one route for all its sessions."""
    head, tail = path.split('/incremental/', 1)
    return head + '/incremental/' + tail.split('/', 1)[0]


def depth_first(path):
    """The controller's admission order: shallower, then by name."""
    return path.count('/'), path


def sidecar(tools, admits, routes=ROUTES, by_size=False, incremental=False, policy='m2', reserve=SMALL_ROUTE_RESERVE):
    """(bytes the checkpoints skip, bytes still in the sidecar when the row
    ends). A version whose origin the rule admits is eligible for a route at
    its name (in a link group, the first name in the controller's order); each
    tool's eligible routes are granted in the controller's order, or with
    by_size largest first by allocated bytes, as the controller's stat (ties in
    that order), until `routes` exist (None: no limit). A routed name keeps a
    later version the rule admits, one a producer wrote in place or one a
    producer wrote again after deleting it (allowed before S-B too); any other
    taints it: the file goes back to the checkpointed upper and the name keeps
    its route as a PIN. An empty exact file never gets a route, and one of at
    most SMALL_ROUTE_BYTES only while more than SMALL_ROUTE_RESERVE are free.
    With by_size the routes also change as the controller's do: an admitted
    name that no longer exists at a tool's end frees its route there (a dead
    route); and a full table gives a route to a name above SMALL_ROUTE_BYTES (or
    a directory route) by evicting the admitted route of least loss, (EWMA + k
    deviations) x horizon plus the bytes it holds, when the name's value, its
    bytes plus max(0, its siblings' EWMA - k deviations) x horizon, is larger
    (k = REPLACE_DEVIATIONS; both EWMAs of the bytes each save rewrites). An
    evicted route's bytes go back to the checkpoint. The route-policy experiment
    swaps that rule: policy none replaces nothing; fifo and lru take
    the route admitted first or rewritten longest ago, when the name holds more
    bytes than it; lru-write uses the same write order without that byte gate.
    `reserve` is the free routes a small name leaves. With
    `incremental` a crate's incremental directory is one route, sized as a
    directory, for every version in it that no foreign process wrote. The
    sidecar holds the current version of each routed file that still exists;
    the row's extra space counts it as current state."""
    routed, admitted, exact, saved, current = set(), set(), set(), 0, {}
    ewma, dev, evicted = {}, {}, 0
    if policy not in REPLACEMENT_POLICIES:
        raise ValueError('unknown replacement policy: %s' % policy)
    born, touched = {}, {}
    for index, tool in enumerate(tools, 1):
        candidates, eligible, written = [], {}, collections.Counter()
        for version in tool['files']:
            if alias_removed(version):
                continue
            path, origin = min(version['paths'], key=depth_first), version['origin']
            if incremental and '/incremental/' in path:
                name, eligible_, keep = incremental_route(path), origin not in ('foreign', 'tool'), origin not in ('foreign', 'tool')
            else:
                name, eligible_, keep = path, origin in admits, origin in admits | {'inplace', 'rebirth-producer'}
            if name in admitted and not keep:
                admitted.discard(name)
            candidates.append((name, version))
            written[name] += version['allocated']
            if name not in routed and eligible_:
                eligible[name] = version['allocated'] if name == path else DIRECTORY_SIZE
                if name == path:
                    exact.add(name)
        held = {}
        if by_size:
            for name in admitted:
                dev[name] = (REPLACE_ALPHA * abs(written[name] - ewma.get(name, 0.0)) +
                             (1 - REPLACE_ALPHA) * dev.get(name, 0.0))
                ewma[name] = REPLACE_ALPHA * written[name] + (1 - REPLACE_ALPHA) * ewma.get(name, 0.0)
                if written[name]:
                    touched[name] = index
            alive = set(current) - set(tool['gone']) | {p for v in tool['files'] for p in v['paths']}
            under = collections.defaultdict(int)
            for path in alive:
                name = os.path.dirname(path)
                while name.startswith(WORKDIR + '/'):
                    under[name] += 1
                    name = os.path.dirname(name)
            for name in sorted(admitted):
                if name not in alive and not under[name]:  # dead: its root is gone
                    routed.discard(name)
                    admitted.discard(name)
                    ewma.pop(name, None)
                    dev.pop(name, None)
            for path, (_, size) in current.items():
                name = path
                while name.startswith(WORKDIR + '/'):
                    if name in admitted:
                        held[name] = held.get(name, 0) + size
                    name = os.path.dirname(name)
        new = set()
        for name in sorted(eligible, key=lambda n: ((-eligible[n],) if by_size else ()) + depth_first(n)):
            free = None if routes is None else routes - len(routed)
            if name in exact and eligible[name] == 0:
                continue
            if name in exact and eligible[name] <= SMALL_ROUTE_BYTES and free is not None and free <= reserve:
                continue
            if free is not None and free <= 0:
                pool = sorted(admitted - new)
                if not by_size or not pool or policy == 'none':
                    continue
                if policy == 'm2':
                    k = REPLACE_DEVIATIONS
                    loss = {n: (ewma.get(n, 0.0) + k * dev.get(n, 0.0)) * REPLACE_HORIZON + held.get(n, 0) for n in pool}
                    victim = min(pool, key=lambda n: (loss[n], n))
                    siblings = [n for n in pool if os.path.dirname(n) == os.path.dirname(name) and
                                os.path.splitext(n)[1] == os.path.splitext(name)[1] and ewma.get(n)]
                    rate = (sum(ewma[n] - k * dev.get(n, 0.0) for n in siblings) / len(siblings)) if siblings else 0.0
                    if eligible[name] + max(0.0, rate) * REPLACE_HORIZON <= loss[victim]:
                        continue
                else:
                    age = born if policy == 'fifo' else touched
                    victim = min(pool, key=lambda n: (age.get(n, 0), n))
                    if policy != 'lru-write' and eligible[name] <= held.get(victim, 0):
                        continue
                routed.discard(victim)
                admitted.discard(victim)
                ewma.pop(victim, None)
                dev.pop(victim, None)
                evicted += held.pop(victim, 0)
                current = {p: (i, 0 if p == victim or p.startswith(victim + '/') else b) for p, (i, b) in current.items()}
            routed.add(name)
            admitted.add(name)
            new.add(name)
            ewma[name] = dev[name] = REPLACE_ALPHA * eligible[name]
            born[name] = touched[name] = index
        for name, version in candidates:
            saved += version['allocated'] if name in admitted else 0
            for path in version['paths']:
                current[path] = (id(version), version['allocated'] if name in admitted else 0)
        for path in tool['gone']:
            current.pop(path, None)
    return saved - evicted, sum(dict(current.values()).values())


def directories(tool):
    """Bytes of directories in a tool's checkpoint layer (LAYER_ROOT, LAYER_DIRECTORY)."""
    above = set()
    for name in {path for v in tool['files'] if not alias_removed(v) for path in v['paths']} | set(tool['gone']):
        name = os.path.dirname(name)
        while name.startswith(WORKDIR + '/'):
            above.add(name)
            name = os.path.dirname(name)
    return LAYER_ROOT + LAYER_DIRECTORY * len(above)


def retained(initial, tools, routes=ROUTES):
    """Bytes each strategy retains: its files plus the same directory term."""
    copies = copy_ups(tools)
    total = sum(v['allocated'] for _, v in copies)
    kept = dict(none=total, **deduplicated(initial, copies))
    kept['reflink'] = sum(v['allocated'] for _, v in copies if not unchanged(v))
    for name, _, admits, incremental in SIDECAR:
        variants = [('', routes, False), ('_unlimited', None, False)] + [('_by_size', routes, True)] * (name != 'sidecar_current')
        for suffix, limit, by_size in variants:
            saved, live = sidecar(tools, admits, limit, by_size, incremental)
            kept[name + suffix] = total - saved + live
    saved, live = sidecar(tools, SB_RENAME[1], routes, True)
    kept[SB_RENAME[0]] = total - saved + live
    kept['directories'] = sum(directories(tool) for tool in tools)
    for strategy in kept.keys() - {'directories'}:
        kept[strategy] += kept['directories']
    for origin in ORIGINS:
        kept['origin_' + origin] = sum(v['allocated'] for _, v in copies if v['origin'] == origin)
    return kept


def measured(reports, task):
    """Median extra space of the task's RegenFS persistent and base W4a timing rows."""
    import figures
    rows, _ = figures.load(reports)
    kept = {}
    for arm in ('persistent', 'base'):
        values = [figures.extra_bytes(row) for row in rows if row.get('data') and figures.family(row) == 'w4a'
                  and row.get('identity') == 'w4:' + task and (row['system'], row.get('arm')) == ('agentsfs', arm)]
        values = [v for v in values if v is not None]
        if values:
            kept['measured_' + arm] = statistics.median(values)
    return kept


def table(captures, reports=(), routes=ROUTES):
    """(CSV rows, calibration errors by project, model row and measured row)."""
    columns, errors = {}, {}
    for path in captures:
        head, tools = load(path)
        project = head['task'].split('-', 1)[1]
        failed = [tool['index'] for tool in tools if tool['rc']]
        if failed:
            print('%s: replayed tools %s exited nonzero' % (head['task'], failed), file=sys.stderr)
        columns[project] = kept = retained(head['files'], tools, routes)
        kept.update(measured(reports, head['task']) if reports else {})
        for model, measure in CHECKS:
            if measure in kept:
                errors[project, model, measure] = kept[model] / kept[measure] - 1
    rows = []
    for strategy, description in STRATEGIES:
        row = dict(strategy=strategy, description=description)
        for project, kept in columns.items():
            if strategy in kept:
                row[project + '_mb'] = round(kept[strategy] / 1e6, 1)
                row[project + '_ratio'] = round(kept[strategy] / kept['none'], 3)
        if len(row) > 2:
            rows.append(row)
    return rows, errors


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest='command', required=True)
    command = commands.add_parser('replay', help='build and replay W4a tasks with the host Docker')
    command.add_argument('--task', action='append', choices=sorted(path.name for path in TASKS.glob('w4a-*')), required=True)
    command.add_argument('--out', type=Path, required=True)
    command = commands.add_parser('capture', help='(inside the task container) replay one task')
    command.add_argument('task', type=Path)
    command.add_argument('out', type=Path)
    command = commands.add_parser('table', help='storage-model.csv from captures')
    command.add_argument('--capture', action='append', required=True, help='OUT/<task>.jsonl of replay (repeatable)')
    command.add_argument('--report', action='append', default=[], help='a W4 timing report.json: measured rows and calibration')
    command.add_argument('--routes', type=int, default=ROUTES, help='sidecar route capacity')
    command.add_argument('--out', type=Path, required=True)
    args = parser.parse_args(argv)
    if args.command == 'replay':
        replay(args.task, args.out)
    elif args.command == 'capture':
        capture(args.task, args.out)
    else:
        rows, errors = table(args.capture, args.report, args.routes)
        args.out.mkdir(parents=True, exist_ok=True)
        fields = [key for row in rows for key in row]
        with (args.out / 'storage-model.csv').open('w', newline='') as stream:
            writer = csv.DictWriter(stream, fieldnames=list(dict.fromkeys(fields)))
            writer.writeheader()
            writer.writerows(rows)
        for row in rows:
            print('  '.join([row['strategy'].ljust(20)] + ['%s %8.1f MB %6.3f' % (k[:-3], row[k], row[k[:-3] + '_ratio'])
                                                          for k in row if k.endswith('_mb')]))
        print('directories: a model term (layer root 4 KiB, 8 KiB per copied-up directory) in every strategy, '
              'not a measured apportionment')
        for (project, model, measure), error in errors.items():
            print('%s: %s vs %s %+.2f%%' % (project, model, measure, 100 * error))
        if any(abs(error) > CALIBRATION for error in errors.values()):
            print('calibration exceeds %d%%' % (100 * CALIBRATION), file=sys.stderr)
            return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
