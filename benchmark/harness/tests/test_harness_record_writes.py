"""The harness's own records grow by a constant amount a save, not with the run.

The ExternalFS timeline and points and the seeded-recovery history were each
rewritten whole on every row (atomic_json), and every DeltaFS-core inspect was
kept verbatim. On the guest's row disk the method's own fsync flushed those
bytes: 24 MB a save at depth 200, charged to the
method. The bytes a process writes are read from /proc/self/io (wchar).
"""
import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'benchmark/harness'))
from methods import external_fs
from methods.external_fs import ExternalFS
from methods.deltafs_core import DeltaFSCore

CORE = ROOT / 'baseline/deltafs/deltafs_core.py'
IO = Path('/proc/self/io')


def written():
    """Bytes this process has passed to write(2) so far."""
    for line in IO.read_text().splitlines():
        if line.startswith('wchar:'):
            return int(line.split()[1])
    raise unittest.SkipTest('wchar unavailable')


def per_call(action, count):
    sizes = []
    for index in range(count):
        before = written()
        action(index)
        sizes.append(written() - before)
    return sizes


def old_json(value):
    return json.dumps(value, indent=2, ensure_ascii=False) + '\n'


class Events:
    identity = {'runId': 'trial-owner'}

    def __init__(self):
        self.rows = []

    def emit(self, event, **fields):
        self.rows.append(dict(event=event, **fields))


class ConstantFS(ExternalFS):
    """A save with two CLI calls and a receipt of constant size, as DeltaFS-core's
    path is without its lower chain."""
    system, scope = 'fixture', 'native fixture only'

    def _save(self, identifier):
        self.command(['native-cli', 'save', identifier])
        self.command(['native-cli', 'inspect'])
        return {'native_id': identifier, 'generation': {'lowers': ['/layer/' + identifier]}}

    def _restore(self, identifier):
        return {'native_id': identifier}


def completed(argv, **_):
    return subprocess.CompletedProcess(argv, 0, '{"ok": true}\n', '')


@unittest.skipUnless(IO.is_file(), 'Linux /proc/self/io')
class ExternalRecordTests(unittest.TestCase):
    def driver(self, cls=ConstantFS):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        driver = cls(ROOT, Path(temporary.name) / 'native', Events())
        driver.workspace = Path(temporary.name) / 'workspace'
        driver.workspace.mkdir()
        return driver

    def test_bytes_written_a_save_do_not_grow_with_the_number_of_saves(self):
        driver = self.driver()
        with patch.object(external_fs.subprocess, 'run', side_effect=completed):
            sizes = per_call(lambda index: driver.checkpoint('tool-%06d' % (index + 1)), 120)
        early, late = sum(sizes[5:15]) / 10, sum(sizes[-10:]) / 10
        # Whole rewrites grew to 23x the early saves; appends stay the same.
        self.assertLess(late, early * 1.1 + 256, (early, late))

    def test_the_sealed_files_are_byte_for_byte_the_old_rewrites_and_the_journals_go(self):
        driver = self.driver()
        with patch.object(external_fs.subprocess, 'run', side_effect=completed):
            for index in range(5):
                driver.checkpoint('tool-%06d' % (index + 1))
        timeline, points = driver.output / 'native-schedule-timeline', driver.output / 'native-checkpoints'
        self.assertFalse(timeline.with_suffix('.json').exists())
        self.assertEqual(external_fs.recorded(driver.output, external_fs.TIMELINE), driver.timeline)
        self.assertEqual(external_fs.recorded(driver.output, external_fs.POINTS), driver.points)
        with patch.object(external_fs, 'atomic_json', wraps=external_fs.atomic_json) as rewrite:
            driver.seal_records()
        self.assertEqual(timeline.with_suffix('.json').read_text(), old_json(driver.timeline))
        self.assertEqual(points.with_suffix('.json').read_text(), old_json(driver.points))
        # Its cost is recorded apart, after the last save's completion row.
        sealed = driver.events.rows[-1]
        self.assertEqual(sealed['event'], 'external-records-sealed')
        self.assertLessEqual(driver.timeline[-1]['monotonic_ns'], sealed['started_monotonic_ns'])
        self.assertLessEqual(sealed['started_monotonic_ns'], sealed['finished_monotonic_ns'])
        self.assertEqual(sealed['bytes'], {name: (driver.output / name).stat().st_size
                                           for name in ('native-schedule-timeline.json', 'native-checkpoints.json')})
        self.assertFalse(timeline.with_suffix('.jsonl').exists() or points.with_suffix('.jsonl').exists())
        self.assertEqual(rewrite.call_count, 0)  # seal_jsonl writes durably, not atomic_json's plain rename
        # A row after the seal keeps the sealed file whole, as every row used to.
        driver.emit('external-late-row')
        self.assertEqual(timeline.with_suffix('.json').read_text(), old_json(driver.timeline))
        self.assertFalse(timeline.with_suffix('.jsonl').exists())

    def test_a_run_that_never_saved_or_emitted_leaves_no_record_file(self):
        driver = self.driver()
        driver.seal_records()
        self.assertEqual(sorted(path.name for path in driver.output.iterdir()), [])

    def test_a_crash_leaves_the_journal_whose_torn_last_line_is_ignored(self):
        driver = self.driver()
        with patch.object(external_fs.subprocess, 'run', side_effect=completed):
            for index in range(3):
                driver.checkpoint('tool-%06d' % (index + 1))
        journal = driver.output / 'native-schedule-timeline.jsonl'
        with journal.open('ab') as stream:
            stream.write(b'{"event": "external-save-sta')  # killed mid-append
        self.assertEqual(external_fs.recorded(driver.output, external_fs.TIMELINE), driver.timeline)
        self.assertEqual(list(external_fs.recorded(driver.output, external_fs.POINTS)), list(driver.points))

    def test_a_successful_inspect_keeps_its_size_and_digest_and_a_failure_keeps_everything(self):
        driver = self.driver()
        view = json.dumps({'checkpoints': {'c%d' % index: {'lowers': ['/l'] * index} for index in range(50)}}) + '\n'
        with patch.object(external_fs.subprocess, 'run',
                          return_value=subprocess.CompletedProcess([], 0, view, '')):
            self.assertEqual(driver.command(['cli', 'inspect'], record_stdout=False), view)
        record = json.loads((driver.output / 'command-000000.json').read_text())
        self.assertNotIn('stdout', record)
        self.assertEqual(record['stdout_bytes'], len(view.encode()))
        self.assertEqual(record['stdout_sha256'], hashlib.sha256(view.encode()).hexdigest())
        self.assertEqual(list(record), ['argv', 'exit_code', 'stdout_bytes', 'stdout_sha256', 'stderr', 'elapsed_ns',
                                        'started_monotonic_ns', 'exited_monotonic_ns'])
        with patch.object(external_fs.subprocess, 'run',
                          return_value=subprocess.CompletedProcess([], 3, 'partial view', 'refused')), \
                self.assertRaisesRegex(RuntimeError, 'native CLI failed'):
            driver.command(['cli', 'inspect'], record_stdout=False)
        failed = json.loads(sorted(driver.output.glob('command-*.json'))[-1].read_text())
        self.assertEqual((failed['stdout'], failed['stderr']), ('partial view', 'refused'))


@unittest.skipUnless(IO.is_file(), 'Linux /proc/self/io')
class DeltaFSCoreRecordTests(unittest.TestCase):
    """The real CLI in this process, its kernel ioctl and mount replaced."""

    def setUp(self):
        spec = importlib.util.spec_from_file_location('deltafs_core_cli_records', CORE)
        self.core = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.core)
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        generations = iter(range(2, 10_000))
        for patcher in (patch.object(self.core, 'invoke', side_effect=lambda *args: (next(generations), 1000)),
                        patch.object(self.core.os.path, 'ismount', return_value=True),
                        patch.object(external_fs.subprocess, 'run', side_effect=self.run_cli)):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.driver = DeltaFSCore(ROOT, self.base / 'out', Events())
        self.driver.setup_receipt = dict(core=str(CORE))
        self.driver.native_root = self.driver.output / 'native'
        self.driver.workspace = self.driver.native_root / 'mnt'
        self.driver.bounded_inspection = True  # formal rows: inspect --metadata-only
        self.driver._cli('init')
        self.inspected = []

    def run_cli(self, argv, **_):
        if argv[:2] != ['python3', str(CORE)]:
            return subprocess.CompletedProcess(argv, 0, '', '')  # mount/umount
        stdout = io.StringIO()
        with patch.object(sys, 'argv', argv[1:]), contextlib.redirect_stdout(stdout), \
                contextlib.redirect_stderr(io.StringIO()):
            try:
                self.core.main()
                code = 0
            except SystemExit as exit:
                code = exit.code or 0
        if 'inspect' in argv:
            self.inspected.append(stdout.getvalue())
        return subprocess.CompletedProcess(argv, code, stdout.getvalue(), '')

    def test_a_save_writes_its_own_receipt_not_the_whole_run(self):
        sizes = per_call(lambda index: self.driver.checkpoint('tool-%06d' % (index + 1)), 60)
        receipt = len(json.dumps(self.driver.points['tool-000060']))
        # A save starts no inspect process; its own output carries the state.
        self.assertEqual(self.inspected, [])
        # Every receipt holds what inspect shows, value for value.
        view = self.driver._cli('inspect')
        self.assertEqual({identifier: (point['native']['generation'], point['native']['pending'])
                          for identifier, point in self.driver.points.items()},
                         {identifier: (entry, view['pending']) for identifier, entry in view['checkpoints'].items()})
        # The last save's lower chain holds 61 layers. Before, every save
        # rewrote the timeline five times and the points once, each holding all
        # receipts, and kept the whole inspect view: about 1 MB here. Now the
        # timeline and points rows and the save's own output hold its chain.
        self.assertLess(sizes[-1], 16384 + 4 * receipt, (sizes[-1], receipt))
        self.assertGreater(len(self.inspected[-1]), 20 * receipt)  # the CLI view itself is unchanged
        records = [json.loads(path.read_text()) for path in sorted(self.driver.output.glob('command-*.json'))]
        inspects = [record for record in records if 'inspect' in record['argv']]
        self.assertEqual([record['stdout_sha256'] for record in inspects],
                         [hashlib.sha256(text.encode()).hexdigest() for text in self.inspected])
        self.assertTrue(all('stdout' in record for record in records if 'inspect' not in record['argv']))

    def test_close_seals_the_timeline_and_points_after_the_last_cli_call(self):
        for index in range(3):
            self.driver.checkpoint('tool-%06d' % (index + 1))
        restored = self.driver.restore('tool-000002')
        self.assertEqual(self.inspected, [])  # nor does a restore
        view = self.driver._cli('inspect')
        self.assertEqual({key: restored['native'][key] for key in ('upper', 'lowers', 'pending')},
                         {key: view[key] for key in ('upper', 'lowers', 'pending')})
        restore = [row for row in self.driver.timeline if row['event'] == 'external-cli-completed' and 'restore' in row['argv']][-1]
        self.assertEqual(restored['native']['elapsed_ns'], restore['exited_monotonic_ns'] - restore['started_monotonic_ns'])
        self.driver.close_proxy = lambda: None
        with patch.object(self.core, 'operate', wraps=self.core.operate):
            self.driver.close()  # unmount emits its CLI row before the seal
        self.assertEqual(self.driver.timeline[-1]['argv'][-1], 'unmount')
        self.assertEqual((self.driver.output / 'native-schedule-timeline.json').read_text(), old_json(self.driver.timeline))
        self.assertEqual((self.driver.output / 'native-checkpoints.json').read_text(), old_json(self.driver.points))
        self.assertEqual(sorted(path.name for path in self.driver.output.glob('*.jsonl')), [])
        sealed = self.driver.events.rows[-1]
        self.assertEqual(sealed['event'], 'external-records-sealed')
        self.assertLessEqual(self.driver.timeline[-1]['monotonic_ns'], sealed['started_monotonic_ns'])


@unittest.skipUnless(IO.is_file(), 'Linux /proc/self/io')
class SeededHistoryTests(unittest.TestCase):
    def recovery(self):
        from evaluation import resolve_execution
        from events import EventLog
        from goal import Budget
        from auditing import core
        from seeded_recovery import SeededRecovery
        declared = dict(identity='terminal-bench:public-task', system='deltafs-core', arm=None,
            evaluation=dict(purpose='recovery', repeat=1), goal_capture=dict(enabled=True), workdir='/app',
            model=dict(maxTokens=32), recovery=dict(enabled=True, boundary='tool', selection=dict(
                kind='seeded-progress', seed=42, tool_window=[2, 2], target='after-tool', max_restores=1)))
        resolve_execution(declared)
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        events = EventLog(root / 'events.jsonl', dict(runId='r', trialId='t', attemptId=1, recoveryEpoch=0, controlEpoch=1))
        return SeededRecovery(ROOT, declared, root / 'recovery', events, SimpleNamespace(redact=lambda x: x),
                              Budget(max_attempts=4, wall_seconds=30), core.GlobalBudget(30, 20, 1000))

    @staticmethod
    def pair(index):
        return dict(point_id='tool-%06d' % index, native_point={'identifier': 'tool-%06d' % index, 'native': 'x' * 3000},
                    session_id='s', leaf_id='leaf-%06d' % index, goal={'goalId': 'g'}, tool_count=index)

    def test_each_request_writes_its_new_pairs_not_the_whole_history(self):
        recovery = self.recovery()
        history = recovery.progress.history

        def request(index):
            history.append(self.pair(index + 1))
            recovery.persist()
        sizes = per_call(request, 120)
        early, late = sum(sizes[5:15]) / 10, sum(sizes[-10:]) / 10
        self.assertLess(late, early * 1.1 + 256, (early, late))
        output = recovery.output
        self.assertFalse((output / 'history.json').exists())
        from events import read_jsonl
        self.assertEqual(read_jsonl(output / 'history.jsonl'), history)
        recovery.seal_history()
        self.assertEqual((output / 'history.json').read_text(), old_json(history))
        sealed = json.loads(recovery.events.path.read_text().splitlines()[-1])
        self.assertEqual((sealed['event'], sealed['bytes']), ('seeded-recovery-history-sealed', (output / 'history.json').stat().st_size))
        self.assertLessEqual(sealed['started_monotonic_ns'], sealed['finished_monotonic_ns'])
        self.assertFalse((output / 'history.jsonl').exists())
        self.assertIn(output / 'history.jsonl', recovery.evidence_artifacts)  # exported when never sealed

    def test_an_empty_history_seals_as_the_old_empty_file(self):
        recovery = self.recovery()
        recovery.seal_history()
        self.assertEqual((recovery.output / 'history.json').read_text(), '[]\n')
        recovery.progress.history.append(self.pair(1))
        recovery.persist()  # after the seal every persist keeps history.json whole
        self.assertEqual((recovery.output / 'history.json').read_text(), old_json(recovery.progress.history))


if __name__ == '__main__':
    unittest.main()
