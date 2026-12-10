"""The W4a storage model: capture records, write origins and the strategies' counts."""
import ast
import collections
import csv
import json
import os
from pathlib import Path
import random
import sys
import tempfile
import unittest
from unittest.mock import patch

HARNESS = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(HARNESS))
sys.path.insert(0, str(HARNESS.parents[1] / 'benchmark/w4'))
import storage_model  # noqa: E402
from w4a import apply  # noqa: E402

MASK64 = 2**64 - 1


def reference_lengths(data):
    """cdc.c byte by byte: the full 64-bit gear hash, reset at every cut."""
    state, gear = 42, []
    for _ in range(256):
        state = (state + 0x9e3779b97f4a7c15) & MASK64
        z = ((state ^ (state >> 30)) * 0xbf58476d1ce4e5b9) & MASK64
        z = ((z ^ (z >> 27)) * 0x94d049bb133111eb) & MASK64
        gear.append(z ^ (z >> 31))
    lengths, start, h = [], 0, 0
    for i, byte in enumerate(data):
        h = ((h << 1) + gear[byte]) & MASK64
        length = i + 1 - start
        if length >= 2048 and h & 0x1fff == 0 or length >= 65536:
            lengths.append(length)
            start, h = i + 1, 0
    if start < len(data):
        lengths.append(len(data) - start)
    return lengths


def version(path, allocated=4096, links=1, elf=False, new=False, before=None, size=None, mtime=2, origin='birth', **digests):
    paths = [path] if isinstance(path, str) else path
    return dict(paths=paths, new=paths[:1] if new else [], size=allocated if size is None else size, allocated=allocated,
                links=links, elf=elf, mtime_ns=mtime, before=before, origin=origin, **digests)


def tool(index, *files, rc=0, gone=()):
    return dict(index=index, tool='bash', rc=rc, seconds=1.0, files=list(files), gone=list(gone))


class ChunkingTests(unittest.TestCase):
    def test_chunks_match_the_byte_by_byte_gear_hash_across_segments(self):
        generator = random.Random(7)
        samples = [b'', b'x', generator.randbytes(2047), generator.randbytes(300_000), bytes(200_000),
                   b'abc' * 50_000, generator.randbytes(70_000) + bytes(140_000) + generator.randbytes(9_000)]
        for segment in (storage_model.SEGMENT, 997):
            with patch.object(storage_model, 'SEGMENT', segment):
                for data in samples:
                    self.assertEqual(storage_model.chunk_lengths(data), reference_lengths(data))

    def test_content_records_blocks_chunks_and_elf_magic(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, 'f')
            data = b'\x7fELF' + random.Random(1).randbytes(3 * 4096 + 96)
            path.write_bytes(data)
            record = storage_model.content(path)
        self.assertTrue(record['elf'])
        self.assertEqual(len(record['block_4k']), 4)
        self.assertEqual(len(record['block_128k']), 1)
        self.assertEqual(record['block_128k'][0], record['whole'])
        self.assertEqual(sum(length for _, length in record['cdc']), len(data))
        self.assertEqual(record['block_4k'][0], storage_model.digest(data[:4096]))


class CaptureTests(unittest.TestCase):
    def test_snapshot_lists_regular_files_and_their_links(self):
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, 'sub').mkdir()
            Path(directory, 'sub/a').write_bytes(b'a' * 5000)
            os.link(Path(directory, 'sub/a'), Path(directory, 'b'))
            Path(directory, 'c').symlink_to('sub/a')
            files = storage_model.snapshot(directory)
        self.assertEqual(sorted(files), [os.path.join(directory, 'b'), os.path.join(directory, 'sub/a')])
        first, second = files.values()
        self.assertEqual(first, second)
        self.assertEqual((first[1], first[5]), (5000, 2))

    def test_versions_group_changed_names_by_inode_with_the_state_before(self):
        before = {'/app/a': (1, 10, 4096, 100, 100, 1), '/app/b': (2, 20, 4096, 100, 100, 1),
                  '/app/c': (3, 5, 4096, 100, 100, 2), '/app/c2': (3, 5, 4096, 100, 100, 2),
                  '/app/d': (4, 7, 4096, 100, 100, 1), '/app/f': (5, 9, 4096, 100, 100, 1)}
        after = {'/app/a': (1, 10, 4096, 100, 100, 1), '/app/b': (2, 21, 8192, 200, 200, 1),
                 '/app/c': (3, 5, 4096, 100, 300, 1), '/app/d': (4, 7, 4096, 100, 300, 2),
                 '/app/d2': (4, 7, 4096, 100, 300, 2), '/app/e': (9, 3, 4096, 300, 300, 1),
                 '/app/f': (6, 9, 4096, 100, 300, 1)}
        fake = lambda function, paths: [dict(elf=False, whole=p) for p in paths]  # noqa: E731
        records = storage_model.versions(before, after, fake)
        self.assertEqual([(r['paths'], r['new'], r['before'], r['links'], r['allocated'], r['whole']) for r in records], [
            (['/app/b'], [], [20, 100, 1], 1, 8192, '/app/b'),
            (['/app/c'], [], [5, 100, 2], 1, 4096, '/app/c'),
            (['/app/d', '/app/d2'], ['/app/d2'], [7, 100, 1], 2, 4096, '/app/d'),
            (['/app/e'], ['/app/e'], None, 1, 4096, '/app/e'),
            (['/app/f'], [], None, 1, 4096, '/app/f')])  # another inode at the same name
        initial = storage_model.versions(None, before, fake)
        self.assertEqual([r['paths'] for r in initial], [['/app/a'], ['/app/b'], ['/app/c', '/app/c2'], ['/app/d'], ['/app/f']])
        self.assertNotIn('before', initial[0])

    def test_tools_apply_pi_edit_and_write_and_run_bash_in_the_workspace(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, 'x.c')
            path.write_bytes(b'int a;\r\nint b;\n')
            inode = path.stat().st_ino
            edit = dict(tool='edit', arguments=dict(path=str(path), edits=[dict(oldText='int b;\n', newText='int c;\n')]))
            self.assertEqual(storage_model.run_tool(edit, apply, directory), 0)
            # In place, and, as Pi writes it, with the file's first line ending throughout.
            self.assertEqual((path.read_bytes(), path.stat().st_ino), (b'int a;\r\nint c;\r\n', inode))
            with self.assertRaises(ValueError):
                storage_model.run_tool(edit, apply, directory)
            write = dict(tool='write', arguments=dict(path=os.path.join(directory, 'new/y.h'), content='y\n'))
            storage_model.run_tool(write, apply, directory)
            self.assertEqual(Path(directory, 'new/y.h').read_text(), 'y\n')
            bash = dict(tool='bash', arguments=dict(command='test -f new/y.h && exit 3'))
            self.assertEqual(storage_model.run_tool(bash, apply, directory), 3)


    def test_an_edit_keeps_the_file_s_crlf_line_ending_and_bom_as_pi_does(self):
        # w4a-zstd step 39 edits lib/dll/example/build_package.bat: LF in git, CRLF
        # in the codeload archive. Pi matches LF-normalized text and restores CRLF;
        # the replay did not.
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, 'build_package.bat')
            path.write_bytes('\ufeff@ECHO OFF\r\nMKDIR bin\r\nCOPY a b\r\n'.encode())
            edit = dict(tool='edit', arguments=dict(path=str(path), edits=[dict(oldText='MKDIR bin\nCOPY a b\n',
                                                                                  newText='MKDIR bin\nCOPY a c\n')]))
            self.assertEqual(storage_model.run_tool(edit, apply, directory), 0)
            self.assertEqual(path.read_bytes(), '\ufeff@ECHO OFF\r\nMKDIR bin\r\nCOPY a c\r\n'.encode())
            path.write_bytes(b'x\ny\n')  # an LF file stays LF
            edit['arguments']['edits'] = [dict(oldText='y\r\n', newText='z\r\n')]
            storage_model.run_tool(edit, apply, directory)
            self.assertEqual(path.read_bytes(), b'x\nz\n')

    def test_capture_records_the_initial_tree_each_tool_s_versions_and_their_origins(self):
        with tempfile.TemporaryDirectory() as directory:
            task, root = Path(directory, 'w4a-x'), Path(directory, 'app')
            (task / 'environment').mkdir(parents=True)
            (task / 'environment/Dockerfile').write_text('FROM scratch\n')
            root.mkdir()
            (root / 'a.c').write_text('int a;\n')
            (root / 'prog').write_bytes(b'\x7fELF' + bytes(5000))
            first, second = 'ln prog prog2 && cp prog prog3 && echo x > a.o', 'rm prog3 a.c'
            steps = [dict(tool='edit', arguments=dict(path=str(root / 'a.c'), edits=[dict(oldText='a', newText='b')])),
                     dict(tool='bash', arguments=dict(command=first)), dict(tool='bash', arguments=dict(command=second)),
                     dict(text='done')]
            (task / 'script.json').write_text(json.dumps(dict(steps=steps)))
            traces = {first: ['1 execve("/usr/bin/bash", [...], 0x1 /* 1 vars */) = 0',
                              '2 execve("/usr/bin/ln", [...], 0x1 /* 1 vars */) = 0',
                              '1 clone(child_stack=NULL, flags=SIGCHLD) = 2',
                              '2 linkat(AT_FDCWD<{0}>, "prog", AT_FDCWD<{0}>, "prog2", 0) = 0',
                              '1 clone(child_stack=NULL, flags=SIGCHLD) = 3',
                              '3 execve("/usr/bin/cp", [...], 0x1 /* 1 vars */) = 0',
                              '3 openat(AT_FDCWD<{0}>, "prog3", O_WRONLY|O_CREAT|O_EXCL, 0755) = 4<{0}/prog3>',
                              '3 copy_file_range(3<{0}/prog>, NULL, 4<{0}/prog3>, NULL, 9, 0) = 5004',
                              '1 openat(AT_FDCWD<{0}>, "a.o", O_WRONLY|O_CREAT|O_TRUNC, 0666) = 3<{0}/a.o>',
                              '1 write(1<{0}/a.o>, ""..., 2) = 2'],
                      second: ['1 execve("/usr/bin/bash", [...], 0x1 /* 1 vars */) = 0',
                               '1 clone(child_stack=NULL, flags=SIGCHLD) = 2',
                               '2 execve("/usr/bin/rm", [...], 0x1 /* 1 vars */) = 0',
                               '2 unlinkat(AT_FDCWD<{0}>, "prog3", 0) = 0', '2 unlinkat(AT_FDCWD<{0}>, "a.c", 0) = 0']}

            def traced(command, cwd, trace):
                Path(trace).write_text('\n'.join(traces[command]).format(cwd) + '\n')
                return storage_model.run_tool(dict(tool='bash', arguments=dict(command=command)), apply, cwd)

            with patch.object(storage_model, 'writers', return_value=(['gcc'], {(0, 1, 2)})), \
                    patch.object(storage_model, 'producers', return_value=lambda path: path == '/usr/bin/cp'), \
                    patch.object(storage_model, 'strace_version', return_value='strace -- version 6.13'), \
                    patch.object(storage_model, 'run_traced', side_effect=traced):
                storage_model.capture(task, Path(directory, 'out.jsonl'), str(root))
            head, *tools = [json.loads(line) for line in Path(directory, 'out.jsonl').read_text().splitlines()]
        self.assertEqual((head['task'], [f['paths'] for f in head['files']]), ('w4a-x', [[str(root / 'a.c')], [str(root / 'prog')]]))
        self.assertEqual((head['strace'], head['families'], head['writers']), ('strace -- version 6.13', ['gcc'], 1))
        self.assertEqual([(t['index'], t['tool'], t['rc'], t['gone']) for t in tools],
                         [(0, 'edit', 0, []), (1, 'bash', 0, []), (2, 'bash', 0, [str(root / 'a.c'), str(root / 'prog3')])])
        self.assertEqual((tools[0]['trace'], tools[1]['trace']), ({}, dict(calls=10, other=0, reused=0, producers={'/usr/bin/cp': 1})))
        edit, = tools[0]['files']
        self.assertEqual((edit['paths'], edit['new'], edit['before'][0], edit['size'], edit['origin']), ([str(root / 'a.c')], [], 7, 7, 'tool'))
        made, linked, copied = tools[1]['files']
        self.assertEqual((linked['paths'], linked['new'], linked['links'], linked['elf'], linked['origin']),
                         ([str(root / 'prog'), str(root / 'prog2')], [str(root / 'prog2')], 2, True, 'inplace'))
        self.assertTrue(storage_model.unchanged(linked))
        self.assertEqual((made['paths'], made['before'], made['origin'], copied['whole'], copied['before'], copied['origin']),
                         ([str(root / 'a.o')], None, 'foreign', linked['whole'], None, 'birth'))
        kept = storage_model.retained(head['files'], tools)
        self.assertEqual(kept['directories'], 3 * 4096)  # three layer roots
        self.assertEqual((kept['whole_file'] - kept['directories'], kept['reflink'] - kept['directories'], kept['none'] - kept['reflink']),
                         (edit['allocated'] + made['allocated'], edit['allocated'] + made['allocated'] + copied['allocated'],
                          linked['allocated']))
        self.assertEqual((kept['origin_tool'], kept['origin_birth'], kept['origin_foreign']),
                         (edit['allocated'], copied['allocated'], made['allocated']))


    def test_replay_accepts_every_w4a_task(self):
        with patch.object(storage_model, 'replay') as replay:
            storage_model.main(['replay', '--task', 'w4a-fmt', '--task', 'w4a-zstd', '--task', 'w4a-git', '--out', 'x'])
        self.assertEqual(replay.call_args[0][0], ['w4a-fmt', 'w4a-zstd', 'w4a-git'])
        with patch('sys.stderr'), self.assertRaises(SystemExit):
            storage_model.main(['replay', '--task', 'w4b-paths', '--out', 'x'])

    def test_replay_adds_strace_in_a_layer_of_its_own_and_lets_it_trace(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(storage_model.subprocess, 'run') as run, patch('sys.stdout'):
            storage_model.replay(['w4a-zstd'], directory)
        task, layer, container = [call.args[0] for call in run.call_args_list]
        self.assertEqual(task, ['docker', 'build', '-t', 'agentsfs-storage-model:w4a-zstd', str(storage_model.TASKS / 'w4a-zstd/environment')])
        self.assertEqual(layer, ['docker', 'build', '-t', 'agentsfs-storage-model:w4a-zstd-strace', '-'])
        self.assertEqual(run.call_args_list[1].kwargs['input'].decode().splitlines(),
                         ['FROM agentsfs-storage-model:w4a-zstd',
                          'RUN apt-get update && apt-get install -y --no-install-recommends strace && rm -rf /var/lib/apt/lists/*'])
        self.assertEqual(container[:7], ['docker', 'run', '--rm', '--network', 'none', '--cap-add', 'SYS_PTRACE'])
        self.assertIn('agentsfs-storage-model:w4a-zstd-strace', container)


TRACE = """\
12    execve("/usr/bin/bash", [...], 0x7ffc943de080 /* 4 vars */) = 0
12    clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD, child_tidptr=0x7f4d8fe51e50) = 13
13    execve("/usr/bin/as", [...], 0x56afc20f3350 /* 7 vars */) = 0
13    openat(AT_FDCWD</app>, "/etc/ld.so.cache", O_RDONLY|O_CLOEXEC) = 3</etc/ld.so.cache>
13    unlink("a.o")                     = 0
13    openat(AT_FDCWD</app>, "a.o", O_RDWR|O_CREAT|O_TRUNC, 0666) = 3</app/a.o>
13    write(3</app/a.o>, ""..., 8)      = 8
12    chdir("/app/sub")                 = 0
15    execve("../../usr/bin/ld", [...], 0x63a917c4f350 /* 7 vars */) = 0
12    vfork()                           = 15
15    unlink("prog")                    = 0
15    openat(AT_FDCWD</app/sub>, "prog", O_RDWR|O_CREAT|O_TRUNC, 0666) = 3</app/sub/prog>
15    chmod("prog", 0755)               = 0
12    openat(AT_FDCWD</app/sub>, "../log", O_WRONLY|O_CREAT|O_APPEND, 0666) = 3</app/log>
12    write(1</app/log>, ""..., 2)      = 2
12    write(1<pipe:[1234]>, ""..., 2)   = 2
12    clone3({flags=CLONE_VM|CLONE_VFORK, exit_signal=SIGCHLD, stack=0x7f2a, stack_size=0x9000}, 88) = 16
16    execve("/usr/bin/clang", [...], 0x7ffd /* 7 vars */) = 0
16    openat(AT_FDCWD</app/sub>, "x.o-a1b2c3.tmp", O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC, 0666) = 4</app/sub/x.o-a1b2c3.tmp>
16    pwrite64(4</app/sub/x.o-a1b2c3.tmp>, ""..., 100, 0) = 100
16    rename("/app/sub/x.o-a1b2c3.tmp", "/app/sub/x.o") = 0
12    clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD, child_tidptr=0x7f4d8fe51e50) = 17
17    execve("/usr/bin/rm", [...], 0x56afc20f3350 /* 7 vars */) = 0
17    unlinkat(AT_FDCWD</app/sub>, "lib.a", 0) = 0
17    unlinkat(AT_FDCWD</app/sub>, "old", AT_REMOVEDIR) = 0
17    unlinkat(AT_FDCWD</app/sub>, "/dev/shm/sem.x", 0) = 0
12    clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD, child_tidptr=0x7f4d8fe51e50) = 18
18    execve("/usr/bin/ar", [...], 0x56afc20f3350 /* 7 vars */) = 0
18    openat(AT_FDCWD</app/sub>, "lib.a", O_RDWR|O_CREAT|O_TRUNC, 0666) = 3</app/sub/lib.a>
18    openat(AT_FDCWD</app/sub>, "st3qLXXp", O_RDWR|O_CREAT|O_EXCL, 0600) = 5</app/sub/st3qLXXp>
18    openat(AT_FDCWD</app/sub>, "lib.a", O_WRONLY|O_TRUNC) = 3</app/sub/lib.a>
18    unlink("st3qLXXp")                = 0
12    clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD, child_tidptr=0x7f4d8fe51e50) = 19
19    execve("/usr/bin/ln", [...], 0x56afc20f3350 /* 7 vars */) = 0
19    linkat(AT_FDCWD</app/sub>, "prog", AT_FDCWD</app/sub>, "../prog2", 0) = 0
19    renameat2(AT_FDCWD</app>, "c", AT_FDCWD</app>, "d", RENAME_EXCHANGE) = 0
12    fchdir(3</app>)                   = 0
12    write(3</app/gone (deleted)>, ""..., 1) = 1
12    openat(AT_FDCWD</app>, "b\\303\\251.o", O_WRONLY|O_CREAT|O_EXCL, 0644) = 4</app/b\\303\\251.o>
12    copy_file_range(3</app/a.o>, NULL, 4</app/b\\303\\251.o>, NULL, 9223372035781033984, 0) = 624
12    creat("t", 0644)                  = 3</app/t>
12    truncate("t", 0)                  = 0
12    utimensat(AT_FDCWD</app>, "t", NULL, 0) = 0
12    +++ exited with 0 +++
"""


class TraceTests(unittest.TestCase):
    def events(self, trace=TRACE):
        stats = dict(calls=0, other=0, reused=0, producers=collections.Counter())
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, 'trace').write_text(trace)
            producers = {'/usr/bin/as', '/usr/bin/ld', '/usr/bin/clang', '/usr/bin/ar'}
            events = list(storage_model.trace_events(os.path.join(directory, 'trace'), '/app', producers.__contains__, stats))
        return events, stats

    def test_trace_events_follow_each_process_s_program_and_directory(self):
        # strace 6.13 in the W4a trixie images: AT_FDCWD and descriptors carry their
        # paths, an open's result its file; ld logs its execve before vfork returns in its parent.
        events, stats = self.events()
        self.assertEqual(events, [
            (True, 'delete', '/app/a.o'), (True, 'open', '/app/a.o', True, True), (True, 'write', '/app/a.o'),
            (True, 'delete', '/app/sub/prog'), (True, 'open', '/app/sub/prog', True, True), (True, 'write', '/app/sub/prog'),
            (False, 'open', '/app/log', True, False), (False, 'write', '/app/log'),
            (True, 'open', '/app/sub/x.o-a1b2c3.tmp', True, True), (True, 'write', '/app/sub/x.o-a1b2c3.tmp'),
            (True, 'rename', '/app/sub/x.o-a1b2c3.tmp', '/app/sub/x.o'),
            (False, 'delete', '/app/sub/lib.a'),
            (True, 'open', '/app/sub/lib.a', True, True), (True, 'open', '/app/sub/st3qLXXp', True, False),
            (True, 'open', '/app/sub/lib.a', False, True), (True, 'delete', '/app/sub/st3qLXXp'),
            (False, 'link', '/app/sub/prog', '/app/prog2'), (False, 'exchange', '/app/c', '/app/d'),
            (False, 'open', '/app/b\xe9.o', True, False), (False, 'write', '/app/b\xe9.o'),
            (False, 'open', '/app/t', True, True), (False, 'write', '/app/t'), (False, 'write', '/app/t')])
        self.assertEqual(stats, dict(calls=43, other=1, reused=0, producers={'/usr/bin/as': 1, '/usr/bin/ld': 1,
                                                                             '/usr/bin/clang': 1, '/usr/bin/ar': 1}))

    def test_origins_follow_the_evidence_rules_of_one_interval(self):
        events, _ = self.events()
        before = {path: (ino, 8, 4096, 1, 1, 1) for ino, path in enumerate(
            ['/app/a.o', '/app/sub/prog', '/app/log', '/app/sub/x.o', '/app/sub/lib.a', '/app/c', '/app/d'])}
        found = storage_model.origins(events, before)
        self.assertEqual(found, {
            '/app/a.o': 'rebirth-producer',  # as unlinks its output first
            '/app/sub/prog': 'link', '/app/prog2': 'link',  # ld's output, then a link
            '/app/log': 'foreign',  # the shell's redirection
            '/app/sub/x.o': 'rename',  # clang's temporary
            '/app/sub/lib.a': 'rebirth-foreign',  # rm -f, then ar
            '/app/c': 'foreign', '/app/d': 'foreign', '/app/b\xe9.o': 'foreign', '/app/t': 'foreign'})

    def test_origins_of_in_place_writes_renames_and_aliases(self):
        P, F = True, False
        before = {'/app/lib.a': (1, 8, 4096, 1, 1, 1), '/app/git': (2, 8, 4096, 1, 1, 3), '/app/git-add': (2, 8, 4096, 1, 1, 3),
                  '/app/s-1-working/a': (3, 8, 4096, 1, 1, 1), '/app/old.o': (4, 8, 4096, 1, 1, 2), '/app/old2.o': (4, 8, 4096, 1, 1, 2)}
        events = [(P, 'open', '/app/lib.a', False, True), (P, 'write', '/app/lib.a'),  # ar on an existing archive
                  (P, 'open', '/app/new.o', True, True), (P, 'write', '/app/new.o'),
                  (P, 'open', '/app/late.o', True, True), (F, 'write', '/app/late.o'),  # a foreign write after the birth
                  (P, 'delete', '/app/git'), (P, 'open', '/app/git', True, True),  # ld over an aliased git
                  (P, 'rename', '/app/new.o', '/app/moved.o'), (P, 'open', '/app/new.o', True, True),  # renamed away, born again
                  (P, 'open', '/app/s-1-working/b', True, True), (P, 'rename', '/app/s-1-working', '/app/s-1'),  # a session directory
                  (P, 'open', '/app/t.tmp', True, True), (P, 'rename', '/app/t.tmp', '/app/old.o'),  # onto an aliased object
                  (F, 'rename', '/tmp/unseen', '/app/unseen')]
        found = storage_model.origins(events, before)
        self.assertEqual(found, {'/app/lib.a': 'inplace', '/app/late.o': 'foreign', '/app/git': 'link', '/app/moved.o': 'rename',
                                 '/app/new.o': 'ambiguous', '/app/s-1/b': 'rename', '/app/s-1/a': 'inplace',
                                 '/app/old.o': 'rename+link', '/app/unseen': 'foreign'})
        # A name without an earlier event in the interval is a birth.
        self.assertEqual(storage_model.origins([(P, 'open', '/app/x.o', True, True)], {})['/app/x.o'], 'birth')

    def test_the_writer_families_are_the_controller_s(self):
        controller = storage_model.load_controller()
        tree = ast.parse(storage_model.CONTROLLER.read_text())
        for function in ('register_incarnation', 'register_writer_manifest'):
            body = next(node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef) and node.name == function)
            value = next(node.value for node in ast.walk(body) if isinstance(node, ast.Assign)
                         and getattr(node.targets[0], 'id', None) == 'families')
            self.assertEqual(eval(compile(ast.Expression(value), function, 'eval'), vars(controller)),
                             storage_model.writer_families(controller))

    def test_writers_resolve_as_the_controller_and_a_script_is_its_interpreter(self):
        with tempfile.TemporaryDirectory() as directory:
            for name, data in (('make', b'\x7fELF'), ('ar', b'\x7fELF'), ('gcc', b'#!/bin/sh\n'), ('python3', b'\x7fELF')):
                Path(directory, name).write_bytes(data)
                Path(directory, name).chmod(0o755)
            with patch.dict(os.environ, PATH=directory):
                families, identities = storage_model.writers()
            producer = storage_model.producers(identities)
            self.assertEqual((families, len(identities)), (['make'], 3))  # make, ar and the gcc script; no as: no gcc family
            self.assertEqual([producer(os.path.join(directory, name)) for name in ('make', 'ar', 'gcc', 'python3', 'cc')],
                             [True, True, False, False, False])

    def test_writers_register_a_rust_toolchain_installed_without_rustup(self):
        # W4a ripgrep: cargo and rustc from the official installer under /opt/rust,
        # no rustup. The replay resolves them exactly as the controller does.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory, 'proc', str(os.getpid()), 'root')
            bin_dir, rustlib = root / 'opt/rust/bin', root / 'opt/rust/lib/rustlib'
            bin_dir.mkdir(parents=True)
            rustlib.mkdir(parents=True)
            for name in ('cargo', 'rustc'):
                (bin_dir / name).write_bytes(b'\x7fELF ' + name.encode())
                (bin_dir / name).chmod(0o755)
                (rustlib / ('manifest-' + name)).write_text('file:/opt/rust/bin/%s\n' % name)  # as install.sh writes it
            (rustlib / 'components').write_text('rustc\ncargo\n')
            with patch.dict(os.environ, PATH='/opt/rust/bin'):
                families, identities = storage_model.writers(proc_root=Path(directory, 'proc'))
            self.assertEqual((families, len(identities)), (['cargo'], 2))


class StrategyTests(unittest.TestCase):
    def test_content_stores_count_unseen_files_blocks_and_chunks(self):
        initial = [dict(size=8192, allocated=8192, whole='a', block_4k=['a1', 'a2'], block_128k=['A'], cdc=[['c1', 5000], ['c2', 3192]])]
        same = version('/app/a', 8192, whole='a', block_4k=['a1', 'a2'], block_128k=['A'], cdc=[['c1', 5000], ['c2', 3192]])
        half = version('/app/b', 8192, whole='b', block_4k=['a1', 'b2'], block_128k=['B'], cdc=[['c1', 5000], ['d2', 3192]])
        tail = version('/app/c', 8192, size=5000, whole='c', block_4k=['x1', 'x2'], block_128k=['C'], cdc=[['e', 5000]])
        twice = version('/app/d', 8192, whole='d', block_4k=['y', 'y'], block_128k=['D'], cdc=[['f', 8192]])
        copies = [(1, same), (2, half), (3, tail), (3, twice), (4, dict(half, paths=['/app/b2']))]
        kept = storage_model.deduplicated(initial, copies)
        self.assertEqual(kept, dict(whole_file=3 * 8192, block_4k=4096 + 4096 + 904 + 4096,
                                    block_128k=8192 + 5000 + 8192, cdc=3192 + 5000 + 8192))

    def test_each_layer_holds_its_root_and_the_directories_above_each_changed_or_removed_name(self):
        # Measured on single-file edits: a file at depth d adds 2d-1 blocks to its layer.
        self.assertEqual([storage_model.directories(tool(0, version(path))) // 4096 for path in
                          ('/app/README.md', '/app/lib/x.c', '/app/lib/common/bits.h')], [1, 3, 5])
        layer = tool(1, version(['/app/a/b/c.o', '/app/a/d.o']), version('/app/e/f', before=[4096, 2, 2]),
                     gone=['/app/a/x', '/app/g/h'])
        self.assertEqual(storage_model.directories(layer), 4096 + 8192 * 3)  # a, a/b, g; e only lost an alias
        with patch.object(storage_model, 'deduplicated', return_value={}):
            kept = storage_model.retained([], [layer, tool(2)])
        self.assertEqual((kept['directories'], kept['none'], kept['origin_birth']), (4096 * 8, 4096 + 4096 * 8, 4096))

    def test_copy_ups_drop_an_inode_that_only_lost_another_name_and_reflink_clones_metadata_changes(self):
        linked = version('/app/d', 1000, links=2, before=[1000, 2, 1])
        unlinked = version('/app/c', 2000, before=[2000, 2, 2])
        rewritten = version('/app/b', 3000, before=[3000, 1, 1])
        fresh = version('/app/e', 4000)
        copies = storage_model.copy_ups([tool(0, linked, unlinked), tool(1, rewritten, fresh)])
        self.assertEqual([v['paths'][0] for _, v in copies], ['/app/d', '/app/b', '/app/e'])
        with patch.object(storage_model, 'deduplicated', return_value={}):
            kept = storage_model.retained([], [tool(0, linked, unlinked), tool(1, rewritten, fresh)])
        self.assertEqual((kept['none'], kept['reflink'], kept['directories']), (8000 + 8192, 7000 + 8192, 8192))

    def test_sidecar_rules_admit_by_origin_taint_a_routed_name_and_respect_route_capacity(self):
        git = ['/app/git', '/app/git-add', '/app/git-log']
        tools = [tool(1, version('/app/a.o', 100), version('/app/b.o', 100, origin='rebirth-producer'),
                      version('/app/libx.a', 50, origin='rebirth-foreign'), version(git, 1000, links=3, origin='link'),
                      version('/app/obj/c.o', 70, origin='rename'), version('/app/x.c', 10, origin='tool'),
                      version('/app/.ninja_log', 5, origin='inplace')),
                 tool(2, version('/app/a.o', 100, origin='rebirth-producer'), version('/app/b.o', 100, origin='foreign'),
                      version('/app/obj/c.o', 70, origin='rename')),
                 tool(3, version('/app/t/debug/incremental/x-1/s-1/a.o', 11, origin='inplace'),
                      version('/app/t/debug/incremental/y-1/s-1/b.o', 13, origin='foreign'))]
        saved = {name: storage_model.sidecar(tools, admits, incremental=incremental)[0]
                 for name, _, admits, incremental in storage_model.SIDECAR}
        # A routed a.o keeps its producer rebirth (as before S-B); a foreign write taints b.o and it goes back.
        self.assertEqual(saved, dict(sidecar_current=200, sidecar_p1a=300, sidecar_p1a_p1b=350, sidecar_hardlinks=1350,
                                     sidecar_rename=1490, sidecar_incremental=1501))
        self.assertEqual(storage_model.sidecar(tools, storage_model.SB_RENAME[1], by_size=True)[0], 490)
        # What the sidecar still holds at the end: each routed file's current version, a link group once.
        self.assertEqual(storage_model.sidecar(tools, storage_model.SIDECAR[-1][2], incremental=True)[1], 100 + 50 + 1000 + 70 + 11)
        admits = storage_model.SIDECAR[3][2]
        # The controller's order: /app/a.o first; largest first: git.
        with patch.object(storage_model, 'SMALL_ROUTE_BYTES', 0):  # the order alone, not the small-file rule
            self.assertEqual(storage_model.sidecar(tools, admits, routes=1), (200, 100))
            self.assertEqual(storage_model.sidecar(tools, admits, routes=1, by_size=True), (1000, 1000))
        self.assertEqual(storage_model.sidecar(tools, admits, routes=None)[0], 1350)
        self.assertEqual(storage_model.incremental_route('/app/t/debug/incremental/x-1/s-2/a.o'), '/app/t/debug/incremental/x-1')
        # A tainted name keeps its route as a PIN, and the controller frees no route: c.o finds none.
        later = tools[:2] + [tool(4, version('/app/c.o', 30))]
        with patch.object(storage_model, 'SMALL_ROUTE_BYTES', 0):
            self.assertEqual(storage_model.sidecar(later, storage_model.SIDECAR[1][2], routes=2), (300, 100))
            self.assertEqual(storage_model.sidecar(later, storage_model.SIDECAR[1][2], routes=3), (330, 130))

    def test_routes_follow_the_controller_an_empty_file_gets_none_a_small_one_only_with_room(self):
        controller = storage_model.load_controller()
        self.assertEqual((storage_model.SMALL_ROUTE_BYTES, storage_model.SMALL_ROUTE_RESERVE),
                         (controller.SMALL_ROUTE_BYTES, controller.SMALL_ROUTE_RESERVE))
        tools = [tool(1, version('/app/s.lock', 0), version('/app/a.o', 8192), version('/app/b.o', 12288))]
        # 66 routes: the empty lock gets none, both objects do; 65: b.o leaves 64 free and a.o waits.
        self.assertEqual(storage_model.sidecar(tools, {'birth'}, routes=66, by_size=True), (8192 + 12288, 8192 + 12288))
        self.assertEqual(storage_model.sidecar(tools, {'birth'}, routes=65, by_size=True), (12288, 12288))
        # Directory routes of incremental sessions are not files: no size rule.
        session = [tool(2, version('/app/t/incremental/x-1/s-1/a.o', 4096, origin='inplace'))]
        self.assertEqual(storage_model.sidecar(session, set(), routes=2, incremental=True)[0], 4096)

    def test_by_size_rows_free_dead_routes_and_replace_as_the_controller_does(self):
        controller = storage_model.load_controller()
        self.assertEqual((storage_model.REPLACE_ALPHA, storage_model.REPLACE_HORIZON, storage_model.REPLACE_DEVIATIONS),
                         (controller.REPLACE_ALPHA, controller.REPLACE_HORIZON, controller.REPLACE_DEVIATIONS))
        a, b, hot, late = (version('/app/a.o', 16384), version('/app/b.o', 16384),
                           version('/app/hot.o', 1 << 20), version('/app/late.o', 1 << 20))
        tools = [tool(1, a, b), tool(2, hot), tool(3, late, gone=['/app/b.o'])]
        # Two routes, never freed: hot.o and late.o stay in the checkpoints.
        self.assertEqual(storage_model.sidecar(tools, {'birth'}, routes=2), (2 * 16384, 16384))
        # By size: hot.o evicts a.o (the least loss: its mean 0.3 x 16 KiB decayed
        # once plus 2 deviations, x 10, plus its 16 KiB, against 1 MiB), whose
        # 16 KiB go back to the checkpoint; b.o is deleted with tool 3 and late.o
        # takes its free route.
        self.assertEqual(storage_model.sidecar(tools, {'birth'}, routes=2, by_size=True),
                         (2 * 16384 + 2 * (1 << 20) - 16384, 2 * (1 << 20)))
        # An evicted name gets a route again with its next birth: a.o reborn in
        # tool 4 takes the route hot.o's deletion freed.
        reborn = tools + [tool(4, version('/app/a.o', 1 << 21), gone=['/app/hot.o'])]
        saved, live = storage_model.sidecar(reborn, {'birth'}, routes=2, by_size=True)
        self.assertEqual(live, (1 << 20) + (1 << 21))
        # Unlimited routes never evict.
        self.assertEqual(storage_model.sidecar(tools, {'birth'}, routes=None, by_size=True)[0], 2 * 16384 + 2 * (1 << 20))

    def test_a_new_object_after_a_rebuild_takes_no_idle_peer_route(self):
        # git's ping-pong: a.o and b.o are rebuilt at every tool, c.o was built
        # once; a new p.o of the same size credited with its siblings' rebuild
        # rate took c.o's route (C2), and c.o's own rebuild then went to the
        # checkpoint. Lowered by two deviations that burst credits nothing: c.o
        # keeps its route and its rebuild is skipped.
        def obj(name):
            return version('/app/%s.o' % name, 65536)
        tools = ([tool(1, obj('a'), obj('b'), obj('c'))] + [tool(i, obj('a'), obj('b')) for i in range(2, 6)] +
                 [tool(6, obj('p')), tool(7, obj('c'))])
        self.assertEqual(storage_model.sidecar(tools, {'birth'}, routes=3, by_size=True), (12 * 65536, 3 * 65536))

    def test_the_route_policies_follow_the_controller(self):
        controller = storage_model.load_controller()
        self.assertEqual(storage_model.REPLACEMENT_POLICIES, controller.REPLACEMENT_POLICIES)
        def obj(name, size=65536):
            return version('/app/%s.o' % name, size)
        # a.o is rebuilt at every tool and was born first; b.o is idle; big.o holds more than either.
        tools = [tool(1, obj('a'), obj('b')), tool(2, obj('a'), obj('big', 1 << 20)), tool(3, obj('a')), tool(4, obj('a'))]
        def run(policy, routes=2, **options):
            return storage_model.sidecar(tools, {'birth'}, routes=routes, by_size=True, policy=policy, **options)
        rebuilt, big = 4 * 65536, 1 << 20
        # m2 and lru keep the rebuilt a.o and give up b.o, whose bytes go back to the checkpoint.
        self.assertEqual(run('m2'), (rebuilt + big, 65536 + big))
        self.assertEqual(run('lru'), (rebuilt + big, 65536 + big))
        # fifo gives up a.o for being the oldest: every build of it goes to the checkpoint.
        self.assertEqual(run('fifo'), (65536 + big, 65536 + big))
        # none keeps the two it has, and big.o stays in the checkpoints.
        self.assertEqual(run('none'), (rebuilt + 65536, 2 * 65536))
        # A candidate holding no more than the route stays out under fifo and lru.
        same = [tool(1, obj('a'), obj('b')), tool(2, obj('c'))]
        for policy in ('fifo', 'lru'):
            self.assertEqual(storage_model.sidecar(same, {'birth'}, routes=2, by_size=True, policy=policy),
                             (2 * 65536, 2 * 65536))
        with self.assertRaisesRegex(ValueError, 'unknown replacement policy'):
            run('belady')

    def test_lru_write_admits_a_smaller_object_and_reuses_its_route(self):
        def obj(name, size):
            return version('/app/%s.o' % name, size)
        tools = [tool(1, obj('a', 65536), obj('b', 65536)),
                 tool(2, obj('a', 65536)), tool(3, obj('c', 16384)), tool(4, obj('c', 16384))]
        self.assertEqual(storage_model.sidecar(tools, {'birth'}, routes=2, by_size=True,
                                              policy='lru-write'), (2*65536 + 2*16384, 65536 + 16384))
        self.assertEqual(storage_model.sidecar(tools, {'birth'}, routes=2, by_size=True,
                                              policy='lru'), (3*65536, 2*65536))

    def test_a_lowered_table_scales_its_small_reserve_as_the_controller_does(self):
        tools = [tool(1, version('/app/s.o', 4096), version('/app/a.o', 65536))]
        # The controller reserves half of its table: 8 routes reserve 4, not the 64 of 128.
        self.assertEqual(storage_model.sidecar(tools, {'birth'}, routes=8, by_size=True, reserve=4), (69632, 69632))
        self.assertEqual(storage_model.sidecar(tools, {'birth'}, routes=8, by_size=True), (65536, 65536))
        self.assertEqual(storage_model.sidecar(tools, {'birth'}, routes=5, by_size=True, reserve=4), (65536, 65536))

    def test_a_clang_object_is_admitted_only_with_producer_renames_and_ar_in_place_never(self):
        # w4a-zstd: clang writes each .o to a temporary and renames it; S-B rejects the rename.
        tools = [tool(1, version('/app/lib/x.o', 100, origin='rename'), version('/app/zstd', 900, elf=True, origin='rebirth-producer'),
                      version('/app/libz.a', 50, origin='inplace'))]
        sb = storage_model.SIDECAR[2][2]
        self.assertEqual(storage_model.sidecar(tools, sb, by_size=True), (900, 900))
        self.assertEqual(storage_model.sidecar(tools, storage_model.SB_RENAME[1], by_size=True), (1000, 1000))
        self.assertEqual(storage_model.sidecar(tools, storage_model.SIDECAR[-1][2], incremental=True)[0], 1000)


class TableTests(unittest.TestCase):
    def capture(self, directory, task='w4a-git', **head):
        task_dir = storage_model.TASKS / task
        line = dict(task=task, script_sha256=storage_model.sha256(task_dir / 'script.json'),
                    dockerfile_sha256=storage_model.sha256(task_dir / 'environment/Dockerfile'), families=['make', 'gcc'],
                    files=[dict(size=4096, allocated=4096, whole='i', block_4k=['i'], block_128k=['i'], cdc=[['i', 4096]])])
        line.update(head)
        tools = [tool(0, version('/app/a.o', 4_000_000, new=True, whole='a', block_4k=['a'], block_128k=['a'], cdc=[['a', 4_000_000]])),
                 tool(1, version('/app/a.o', 4_000_000, origin='rebirth-producer', whole='a', block_4k=['a'], block_128k=['a'],
                                 cdc=[['a', 4_000_000]]),
                      version('/app/git', 2_000_000, elf=True, before=[2_000_000, 2, 1], links=2, origin='link', whole='g',
                              block_4k=['g'], block_128k=['g'], cdc=[['g', 2_000_000]]))]
        path = Path(directory, task + '.jsonl')
        path.write_text('\n'.join(json.dumps(line) for line in [line, *tools]) + '\n')
        return path

    def report(self, directory, persistent, base=6_100_000):
        def row(arm, extra):
            storage = dict(per_run_growth=dict(total_retained_bytes=dict(status='ok', value=extra)))
            return dict(evaluation_campaign_id='w4-timing-20261028-1', identity='w4:w4a-git', system='agentsfs', arm=arm,
                        data=dict(storage=storage))
        path = Path(directory, 'report.json')
        path.write_text(json.dumps(dict(trials=[row('persistent', persistent), row('base', base),
                                                dict(row('persistent', 1), evaluation_campaign_id='w4-e3a-20261028-1')])))
        return str(path)

    def test_table_lists_every_strategy_with_measured_rows_and_both_calibrations(self):
        with tempfile.TemporaryDirectory() as directory:
            rows, errors = storage_model.table([self.capture(directory)], [self.report(directory, 10_200_000)])
        table = {row['strategy']: row for row in rows}
        self.assertEqual([row['strategy'] for row in rows], [name for name, _ in storage_model.STRATEGIES])
        # Two tools at /app: two layer roots, 8 KiB in every strategy.
        self.assertEqual((table['none']['git_mb'], table['whole_file']['git_mb'], table['reflink']['git_mb']), (10.0, 6.0, 8.0))
        self.assertEqual((table['directories']['git_mb'], table['origin_birth']['git_mb']), (0.0, 4.0))
        # Retained: what the checkpoints keep plus the current a.o (4 MB), and git (2 MB) once aliases are admitted.
        self.assertEqual((table['sidecar_current']['git_mb'], table[storage_model.SB]['git_mb']), (6.0, 6.0))
        self.assertEqual((table['sidecar_hardlinks']['git_ratio'], table['sidecar_sb_rename_by_size']['git_mb']), (0.6, 6.0))
        self.assertEqual((table['sidecar_hardlinks_unlimited']['git_mb'], table['sidecar_hardlinks_by_size']['git_mb']), (6.0, 6.0))
        self.assertNotIn('sidecar_current_by_size', table)
        self.assertEqual((table['origin_birth']['git_mb'], table['origin_rebirth-producer']['git_mb'], table['origin_link']['git_mb'],
                          table['origin_rename']['git_mb']), (4.0, 4.0, 2.0, 0.0))
        self.assertEqual((table['measured_persistent']['git_mb'], table['measured_base']['git_mb']), (10.2, 6.1))
        self.assertEqual(errors.keys(), {('git', 'none', 'measured_persistent'), ('git', storage_model.SB, 'measured_base')})
        self.assertAlmostEqual(errors['git', 'none', 'measured_persistent'], 10_008_192 / 10_200_000 - 1)
        self.assertAlmostEqual(errors['git', storage_model.SB, 'measured_base'], 6_008_192 / 6_100_000 - 1)

    def test_main_writes_the_csv_and_fails_beyond_five_percent_of_persistent_or_of_base(self):
        with tempfile.TemporaryDirectory() as directory:
            capture, out = str(self.capture(directory)), Path(directory, 'out')
            with patch('sys.stdout'):
                self.assertEqual(storage_model.main(['table', '--capture', capture, '--report', self.report(directory, 10_400_000), '--out', str(out)]), 0)
            with open(out / 'storage-model.csv', newline='') as stream:
                self.assertEqual(next(csv.DictReader(stream))['git_mb'], '10.0')
            with patch('sys.stdout'), patch('sys.stderr'):
                self.assertEqual(storage_model.main(['table', '--capture', capture, '--report', self.report(directory, 10_600_000), '--out', str(out)]), 1)
                # The S-B model (6.0 MB) against a base row of 6.4 MB: -6.3%.
                self.assertEqual(storage_model.main(['table', '--capture', capture, '--report', self.report(directory, 10_000_000, 6_400_000), '--out', str(out)]), 1)
                self.assertEqual(storage_model.main(['table', '--capture', capture, '--out', str(out)]), 0)

    def test_a_capture_of_another_script_or_without_origins_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(SystemExit):
                storage_model.load(self.capture(directory, script_sha256='0' * 64))
            with self.assertRaises(SystemExit):
                storage_model.load(self.capture(directory, families=None))


if __name__ == '__main__':
    unittest.main()
