"""benchmark/run.sh plan, run, report, csv, plot and all (pipeline.py) with the VM steps and the reporting code replaced
where they would start VMs or need real rows: what each reads, writes and refuses."""
import contextlib
import csv
import importlib.util
import io
import json
from pathlib import Path
import socket
import sys
import tempfile
import unittest
from unittest import mock

HARNESS = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(HARNESS))
import experiments  # noqa: E402
import pipeline  # noqa: E402
import vm_entry  # noqa: E402

CATALOG = experiments.Catalog()


def quiet(function, *args):
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        return function(*args)


def raw_ledger(raw, host, name, entries, states, work='/home/x/afs/'):
    """A packed ledger: entries {batch: [ids]}, states {batch: [(execution_state, acceptance, cleanup) per row]}."""
    target = Path(raw) / host / name
    target.mkdir(parents=True)
    (target / 'batches.json').write_text(json.dumps(dict(catalog='configs/experiments.json', batches=entries)))
    (target / 'run.json').write_text(json.dumps(dict(work=work + name, source_commit='a' * 40)))
    for batch, rows in states.items():
        (target / 'inputs' / batch).mkdir(parents=True)
        (target / 'inputs' / batch / 'batch-state.json').write_text(json.dumps(dict(rows=[
            dict(index=i, execution_state=s, acceptance=a, cleanup=dict(state=c), attempted_ns=1_794_000_000 * 10**9 + i)
            for i, (s, a, c) in enumerate(rows)])))
    return target


class Pipeline(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_plan_keeps_each_comparison_group_on_one_host_and_balances_them(self):
        out = self.root / 'plan'
        self.assertEqual(quiet(pipeline.main, ['plan', '--filter', 'w1.build-cython-ext.*', '--filter', 'policy.git.*.c48.r1',
                                               '--hosts', 'a,b', '--output', str(out)]), 0)
        hosts = {h: (out / (h + '.ids')).read_text().split() for h in ('a', 'b')}
        self.assertEqual(sorted(hosts['a'] + hosts['b']), sorted(CATALOG.select(['w1.build-cython-ext.*', 'policy.git.*.c48.r1'])))
        for ids in hosts.values():
            groups = {CATALOG.entries[i]['group'] for i in ids}
            self.assertTrue(all(set(CATALOG.select([g])) & set(CATALOG.entries) <= set(ids) for g in groups if g.startswith('w1.')))
        with self.assertRaisesRegex(SystemExit, 'exists'):
            quiet(pipeline.main, ['plan', '--filter', 'w4a.git.*', '--hosts', 'a', '--output', str(out)])

    def test_plan_gives_each_w4m_repeat_one_host(self):
        # The paths block (w4m.<method>.r<n>) and the in-place update block alike.
        for name, pattern in (('paths', 'w4m.[!u]*'), ('update', 'w4m.update.*')):
            out = self.root / ('plan-w4m-' + name)
            self.assertEqual(quiet(pipeline.main, ['plan', '--filter', pattern, '--hosts', 'a,b,c', '--output', str(out)]), 0)
            for host in ('a', 'b', 'c'):
                ids = (out / (host + '.ids')).read_text().split()
                self.assertEqual((len(ids), len({CATALOG.entries[i]['repeat'] for i in ids})), (9, 1))
                self.assertEqual({CATALOG.entries[i]['block'] for i in ids}, {'w4m-' + name})

    def test_raw_runs_tell_done_entries_from_tried_ones(self):
        raw = self.root / 'raw'
        raw_ledger(raw, 'h', 'l1', {'w4-timing': ['w4a.git.nocp.r1', 'w4a.git.crab.r1', 'w4a.git.contextfs.r1', 'w4a.git.branchfs.r1']},
                   {'w4-timing': [('completed', 'script_completed', 'confirmed'), ('completed', 'infrastructure_error', 'confirmed'),
                                  ('completed', 'script_completed', 'not_confirmed'), ('planned', None, 'not_started')]})
        raw_ledger(raw, 'h', 'l2', {'w4-timing': ['w4a.git.crab.r1']}, {'w4-timing': [('completed', 'script_completed', 'isolated')]})
        self.assertEqual(pipeline.raw_runs(raw), {'w4a.git.nocp.r1': 'done', 'w4a.git.crab.r1': 'done', 'w4a.git.contextfs.r1': 'tried'})

    def test_raw_runs_count_a_ledger_recorded_under_the_old_ids_under_the_catalogs(self):
        #  a ledger of before the rename (batch w4-e3a-w4a, entry e3a.git.crab.r1) is the entry rollback.git.crab.r1.
        raw = self.root / 'raw'
        raw_ledger(raw, 'h', 'l1', {'w4-e3a-w4a': ['e3a.git.crab.r1', 'e3a.git.nocp.r2']},
                   {'w4-e3a-w4a': [('completed', 'script_completed', 'confirmed'), ('completed', 'script_completed', 'not_confirmed')]})
        raw_ledger(raw, 'h', 'l2', {'w4d6-m2-r48': ['d33.git.m2.c48.r1']}, {'w4d6-m2-r48': [('completed', 'script_completed', 'confirmed')]})
        self.assertEqual(pipeline.raw_runs(raw), {'rollback.git.crab.r1': 'done', 'rollback.git.nocp.r2': 'tried', 'policy.git.m2.c48.r1': 'done'})

    def run_queue_with(self, smoke, *extra):
        with mock.patch.object(vm_entry, 'smoke', smoke):
            return self.run_queue(*extra, smoke=smoke)

    def run_queue(self, *extra, codes=(), raw=None, smoke=None):
        """pipeline run with every VM step replaced: (exit, the queue it ran as (batch, row, entry), pack's info)."""
        calls, packed = [], []
        raw = raw or self.root / 'raw'
        work = self.root / ('w%d' % len(list(self.root.glob('w*'))))
        def build(work, catalog, queue, **kwargs):
            work.mkdir()
            (work / 'batches.json').write_text(json.dumps(dict(catalog='configs/experiments.json', batches=experiments.Catalog().batches(queue))))
            return 0
        answers = iter(codes)
        def run(work, name, rows, jobs=1):
            batches = json.loads((work / 'batches.json').read_text())['batches']
            calls.append((name, int(rows), batches[name][int(rows)]))
            return next(answers, 0)
        with mock.patch.object(vm_entry, 'build', build), \
                mock.patch.object(vm_entry, 'smoke', smoke or (lambda work, name, row=0: 0)), mock.patch.object(vm_entry, 'run', run), \
                mock.patch.object(pipeline, 'running_vms', return_value=[]), \
                mock.patch.object(pipeline, 'pack', lambda work, store, target, info: packed.append((target, info))):
            code = quiet(pipeline.main, ['run', '--work', str(work), '--output', str(raw), '--host', 'h', '--min-free-gib', '0', *extra])
        return code, calls, packed

    def test_run_skips_done_entries_puts_tried_ones_last_and_repeats_or_reruns_on_request(self):
        raw = self.root / 'raw'
        raw_ledger(raw, 'h', 'old', {'w4-timing': ['w4a.git.nocp.r1', 'w4a.git.crab.r1']},
                   {'w4-timing': [('completed', 'script_completed', 'confirmed'), ('completed', 'infrastructure_error', 'confirmed')]})
        code, calls, packed = self.run_queue('--filter', 'w4a.git.*.r1')
        self.assertEqual(code, 0)
        ran = [entry for _, _, entry in calls]
        self.assertNotIn('w4a.git.nocp.r1', ran)
        self.assertEqual(ran[-1], 'w4a.git.crab.r1')
        self.assertEqual(len(ran), 8)
        self.assertEqual([row for _, row, _ in calls], list(range(8)))
        target, info = packed[0]
        self.assertEqual((target, info['exit'], len(info['rows'])), (raw / 'h' / 'w0', 0, 8))
        _, calls, _ = self.run_queue('--filter', 'w4a.git.nocp.r1', '--again', '--repeat', '2')
        self.assertEqual(calls, [('w4a-build', 0, 'w4a.git.nocp.r1'), ('w4a-build', 1, 'w4a.git.nocp.r1')])
        code, calls, _ = self.run_queue('--filter', 'w4a.git.nocp.r1')
        self.assertEqual((code, calls), (0, []))
        _, calls, _ = self.run_queue('--filter', 'w4a.git.nocp.r1', '--filter', 'w4a.git.contextfs.r1', '--again', 'w4a.git.nocp.*')
        self.assertEqual([entry for _, _, entry in calls], ['w4a.git.contextfs.r1', 'w4a.git.nocp.r1'])

    def test_a_stop_file_ends_the_queue_at_a_row_boundary(self):
        def smoke(work, name, row=0):
            (work / 'STOP').write_text('')    # the operator asks the queue to stop
            return 0
        code, calls, packed = self.run_queue_with(smoke, '--filter', 'w4a.git.nocp.r1')
        self.assertEqual((code, calls, packed[0][1]['exit']), (3, [], 3))

    def test_the_fixed_work_disk_lying_in_its_slot_counts_as_free_space_for_the_next_row(self):
        # The next row borrows that file instead of allocating a disk; without the credit a host that holds the slot
        # stops after its first row unless it has room for a second disk.
        slot = self.root / 'slot'
        slot.mkdir(mode=0o700)
        (slot / 'disk.raw').write_bytes(b'x' * 8192)
        unit = (slot / 'disk.raw').stat().st_blocks * 512 // 2    # the held file is 2 units
        with mock.patch.object(pipeline, 'GIB', unit), mock.patch.object(pipeline.shutil, 'disk_usage', return_value=mock.Mock(free=0)):
            for need, slot_args, ran in (('2', ['--work-disk-slot', str(slot)], 1), ('3', ['--work-disk-slot', str(slot)], 0), ('1', [], 0)):
                with self.subTest(need=need, slot=bool(slot_args)):
                    code, calls, _ = self.run_queue('--filter', 'policy.ripgrep.none.c16.r1', '--min-free-gib', need, *slot_args)
                    self.assertEqual((code, len(calls)), (0 if ran else 3, ran))

    def test_a_paused_ledger_stops_the_queue_and_is_packed(self):
        code, calls, packed = self.run_queue('--filter', 'policy.git.*.c48.r1', codes=(0, 2))
        self.assertEqual((code, len(calls)), (2, 2))
        self.assertEqual([r['exit'] for r in packed[0][1]['rows']], [0, 2])
        self.assertEqual({name for name, _, _ in calls} <= {'policy-%s-c48' % p for p in ('none', 'fifo', 'lru', 'lru-write', 'm2')}, True)

    def test_pack_leaves_out_vm_disks_ssh_and_sockets_and_lists_every_file(self):
        work, store, target = self.root / 'work', self.root / 'store', self.root / 'raw/h/work'
        for path in ('inputs/b/batch-state.json', 'results/b/0/manifest.json', 'rows/b/r-0/results/host-cpu.jsonl', 'rows/b/r-0/vm/disk.qcow2',
                     'rows/b/r-0/storage/disk.raw', 'smoke/b/s-0/vm/seed.img', 'ssh/key', 'vm-env.sh', 'batches.json',
                     'base/system.qcow2', 'build/logs/prepare.log', 'build/vm/debian13.qcow2'):
            (work / path).parent.mkdir(parents=True, exist_ok=True)
            (work / path).write_text(path)
        server = socket.socket(socket.AF_UNIX)
        self.addCleanup(server.close)
        server.bind(str(work / 'qga.sock'))
        (store / 'base').mkdir(parents=True)
        (store / 'base/base.json').write_text('{"preparation": {"source_commit": "abc"}}')
        pipeline.pack(work, store, target, dict(host='h'))
        files = sorted(p.relative_to(target).as_posix() for p in target.rglob('*') if p.is_file())
        self.assertEqual(files, ['SHA256SUMS', 'base.json', 'batches.json', 'build/logs/prepare.log', 'inputs/b/batch-state.json',
                                 'results/b/0/manifest.json', 'rows/b/r-0/results/host-cpu.jsonl', 'run.json'])
        pipeline.pack(work, None, self.root / 'raw/h/inside', dict(host='h'))    # without --store the base is inside --work
        self.assertFalse((self.root / 'raw/h/inside/base').exists())
        sums = dict(reversed(line.split('  ', 1)) for line in (target / 'SHA256SUMS').read_text().splitlines())
        self.assertEqual(set(sums), set(files) - {'SHA256SUMS'})
        self.assertEqual(sums['base.json'], pipeline.sha256(target / 'base.json'))

    def test_report_reads_rows_where_the_raw_copy_holds_them_and_computes_only_what_changed(self):
        import reporting
        raw, out = self.root / 'raw', self.root / 'reports'
        ledger = raw_ledger(raw, 'h', 'led', {'w4-timing': ['w4a.git.nocp.r1']}, {'w4-timing': [('completed', 'script_completed', 'confirmed')]})
        (ledger / 'base.json').write_text('{"preparation": {"source_commit": "' + 'b' * 40 + '"}}')
        seen = []
        def batch_report(root, state):
            seen.append(reporting.local('/home/x/afs/led/results/w4-timing/0'))
            return dict(trials=[dict(index=0, data=dict(trial_resources=dict(execution_totals=1, samples=[1, 2]),
                                                        clock='artifact:%s/trial-resources.json' % seen[-1]))], metrics=[1])
        with mock.patch.object(reporting, 'batch_report', batch_report), mock.patch.object(pipeline, 'head_commit', return_value=('c' * 40, False)):
            self.assertEqual(quiet(pipeline.main, ['report', '--input', str(raw), '--output', str(out)]), 0)
            self.assertEqual(quiet(pipeline.main, ['report', '--input', str(raw), '--output', str(out)]), 0)
        self.assertEqual(seen, [ledger / 'results/w4-timing/0'])    # once: the second run found nothing changed
        report = json.loads((out / 'h/led/w4-timing/report.json').read_text())
        self.assertEqual(report, dict(trials=[dict(index=0, data=dict(trial_resources=dict(execution_totals=1),
                                                                      clock='artifact:/home/x/afs/led/results/w4-timing/0/trial-resources.json'))]))
        meta = json.loads((out / 'h/led/ledger.json').read_text())
        self.assertEqual((meta['source_commit'], meta['report_commit'], meta['entries'], meta['started']),
                         ('b' * 40, 'c' * 40, {'w4-timing': ['w4a.git.nocp.r1']}, {'w4-timing': {'0': 1_794_000_000 * 10**9}}))
        self.assertIsNone(reporting.RELOCATE)

    def test_report_computes_every_batch_again_while_the_checkout_or_the_last_report_is_dirty(self):
        import reporting
        raw, out = self.root / 'raw', self.root / 'reports'
        raw_ledger(raw, 'h', 'led', {'w4-timing': ['w4a.git.nocp.r1']}, {'w4-timing': [('completed', 'script_completed', 'confirmed')]})
        computed = []
        def report(dirty, *extra):
            with mock.patch.object(reporting, 'batch_report', lambda root, state: computed.append(dirty) or dict(trials=[])), \
                    mock.patch.object(pipeline, 'head_commit', return_value=('c' * 40, dirty)):
                self.assertEqual(quiet(pipeline.main, ['report', '--input', str(raw), '--output', str(out), *extra]), 0)
            return json.loads((out / 'h/led/ledger.json').read_text())['dirty']
        # Same commit and batch state each time: the reporting code of a dirty checkout may still have changed.
        self.assertEqual([report(True, '--allow-dirty'), report(True, '--allow-dirty'), report(False), report(False)], [True, True, False, False])
        self.assertEqual(computed, [True, True, False])    # the clean report after a dirty one computes; the next one keeps it
        with mock.patch.object(pipeline, 'head_commit', return_value=('c' * 40, True)), self.assertRaisesRegex(SystemExit, 'uncommitted'):
            quiet(pipeline.main, ['report', '--input', str(raw), '--output', str(out)])

    def test_plot_draws_from_the_given_csvs_in_the_given_formats_and_figures(self):
        sys.path.insert(0, str(pipeline.ROOT))
        from plots import common, main_figures
        source = self.root / 'csv'
        source.mkdir()
        (source / 'fig1.csv').write_text('group,method,median_wait_ms\ncompilation,NoCP,1.5\n')
        extra = self.root / 'fig5.csv'
        extra.write_text('panel,series,value\nfio,NoCP,2\n')
        # Drawing is replaced, so the test does not need Matplotlib (the unit level runs without it): plot only has to find it.
        find_spec = importlib.util.find_spec
        matplotlib = mock.patch('importlib.util.find_spec', side_effect=lambda name, *rest: object() if name == 'matplotlib' else find_spec(name, *rest))
        with matplotlib, mock.patch.object(main_figures, 'plot') as draw, mock.patch.object(common, 'FORMATS'), mock.patch.object(common, 'ONLY'):
            self.assertEqual(quiet(pipeline.main, ['plot', '--input', str(source), '--input', str(extra), '--output', str(self.root / 'out'),
                                                   '--figures', 'fig1,fig5', '--format', 'png']), 0)
            self.assertEqual((common.FORMATS, common.ONLY), (('png',), {'fig1', 'fig5'}))
        tables = draw.call_args.args[1]
        self.assertEqual((tables['fig1'], tables['fig5'], tables['fig3']), ([dict(group='compilation', method='NoCP', median_wait_ms=1.5)],
                                                                            [dict(panel='fio', series='NoCP', value=2)], []))
        with matplotlib, self.assertRaisesRegex(SystemExit, 'no plotting CSV'):
            quiet(pipeline.main, ['plot', '--input', str(self.root / 'raw-nothing'), '--output', str(self.root / 'out2')])

    def test_csv_lays_out_figures_tables_and_selection_with_a_readme_and_sums(self):
        selection = self.root / 'sel'
        (selection / 'w1-main').mkdir(parents=True)
        (selection / 'w1-main/report.json').write_text(json.dumps(dict(trials=[dict(
            evaluation_campaign_id='w1-main', index=0, identity='terminal-bench:a', system='nocp', arm=None, repeat=1, execution_state='completed',
            attempted=True, task_success=True, data=dict(native_total_ledger=dict(tools=7), whole_trial_timing=dict(begin_monotonic_ns=0, end_monotonic_ns=3 * 10**9)),
            run=dict(entry='w1.a.nocp.r1', host='h1', ledger='l1', started='2026-11-14T00:00:00+00:00', source_commit='a' * 40))])))
        (selection / 'reports.txt').write_text('w1-main/report.json\n')
        tables = {'selection.tsv': 'entry\tdecision\treason\treported\thost\tledger\tbatch\trow\tstarted\tsource_commit\n'
                                   'w1.a.nocp.r1\tselected\tlatest valid run\tyes\th1\tl1\tw1-main\t0\t2026-11-14T00:00:00+00:00\t' + 'a' * 40 + '\n'
                                   'w1.a.crab.r1\tmissing\tno run\tno\t\t\t\t\t\t\n',
                  'coverage.tsv': 'block\tentries\tselected\tmissing\nw1-short\t2\t1\t1\n',
                  'groups.tsv': 'group\tblock\tentries\tselected\tmissing\thosts\tsource_commits\tfirst_started\tlast_started\tmixed\n'
                                'w1.a.*.r1\tw1-short\t2\t1\t1\th1\taaaaaaaaaaaa\t\t\t\nw1.b.*.r1\tw1-short\t2\t0\t2\t\t\t\t\t\n',
                  'summary.tsv': 'block\tlast_id_part\tdecision\treason\truns\nw1-short\tnocp\tselected\tlatest valid run\t1\n',
                  'inputs.tsv': 'entry\thost\tledger\tbatch\trow\treport\treport_sha256\tsource_commit\treport_commit\n'
                                'w1.a.nocp.r1\th1\tl1\tw1-main\t0\th1/l1/w1-main/report.json\tab\t' + 'a' * 40 + '\t' + 'c' * 40 + '\n'}
        for name, text in tables.items():
            (selection / name).write_text(text)
        out = self.root / 'csv'
        with mock.patch.object(pipeline, 'head_commit', return_value=('d' * 40, False)):
            self.assertEqual(quiet(pipeline.main, ['csv', '--input', str(selection), '--output', str(out)]), 0)
            self.assertEqual(quiet(pipeline.main, ['csv', '--input', str(selection), '--output', str(self.root / 'only'), '--only', 'table1,runs']), 0)
        self.assertTrue((out / 'figures/fig1.csv').is_file() and (out / 'tables/table1.csv').is_file() and (out / 'selection/reruns.csv').is_file())
        self.assertTrue((out / 'tables/w4m.csv').is_file() and (out / 'tables/w4m_runs.csv').is_file())    # tables, not plots
        self.assertEqual((out / 'selection/runs.csv').read_text().splitlines()[0], 'entry,decision,reason,reported,host,ledger,batch,row,started,source_commit')
        self.assertEqual(sorted(p.name for p in (self.root / 'only').rglob('*.csv') if 'build' not in p.parts), ['runs.csv', 'table1.csv'])
        readme = (out / 'README.md').read_text()
        for text in ('d' * 40, '`cccccccccccc`', '| `aaaaaaaaaaaa` | 1 | h1 1 |', '| w1-short | 2 | 1 | 1 |', '| w1-short | 2 | 0 | 1 | 0 | 0 | 0 | 1 |'):
            self.assertIn(text, readme)
        self.assertNotIn('{{', readme)
        # The completeness check ran and failed: w1.a.nocp.r1 is no catalog entry, and publish will not take this package.
        self.assertIn('**failed**', readme)
        self.assertTrue((out / 'build/check.txt').read_text().splitlines()[-1].startswith('FAIL'))
        named = dict(reversed(line.split('  ', 1)) for line in (out / 'SHA256SUMS').read_text().splitlines())
        self.assertEqual(len(named), sum(1 for p in out.rglob('*') if p.is_file()) - 1)
        with mock.patch.object(pipeline, 'head_commit', return_value=('d' * 40, True)), self.assertRaisesRegex(SystemExit, 'uncommitted'):
            quiet(pipeline.main, ['csv', '--input', str(selection), '--output', str(self.root / 'dirty')])

    def package(self, name, check='OK 3 entries counted once; Fig 3(a)(b) complete'):
        """A CSV package as csv lays it out, its CSVs those of this checkout's results/, with SHA256SUMS and build/check.txt."""
        package = self.root / name
        for part in pipeline.PUBLISHED:
            (package / part).mkdir(parents=True)
            for path in sorted((pipeline.ROOT / 'results' / part).glob('*.csv')):
                (package / part / path.name).write_bytes(path.read_bytes())
        (package / 'build').mkdir()
        (package / 'build/check.txt').write_text('selection: ...\n' + check + '\n')
        (package / 'README.md').write_text('# a package\n')
        files = sorted(p for p in package.rglob('*') if p.is_file())
        (package / 'SHA256SUMS').write_text(''.join('%s  %s\n' % (pipeline.sha256(p), p.relative_to(package).as_posix()) for p in files))
        return package

    def test_publish_lays_a_checked_package_out_as_results_and_types_its_tables_again(self):
        package, target = self.package('pkg'), self.root / 'results'
        self.assertEqual(quiet(pipeline.main, ['publish', '--input', str(package), '--output', str(target)]), 0)
        for part in pipeline.PUBLISHED:
            self.assertEqual(sorted(p.name for p in (target / part).iterdir()), sorted(p.name for p in (package / part).iterdir()))
        for tex in sorted((pipeline.ROOT / 'results/paper').glob('*.tex')):
            self.assertEqual((target / 'paper' / tex.name).read_bytes(), tex.read_bytes())    # the committed tables, from the same CSVs
        self.assertFalse((target / 'README.md').exists())    # results/README.md is written by hand
        # Again over its own output, beside a README and the evaluation page: nothing changes, and those stay.
        (target / 'README.md').write_text('hand-written\n')
        (target / 'paper/evaluation.html').write_text('<html>')
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            self.assertEqual(pipeline.main(['publish', '--input', str(package), '--output', str(target)]), 0)
        self.assertIn(': 0 new, 0 changed, ', printed.getvalue())
        self.assertEqual(((target / 'README.md').read_text(), (target / 'paper/evaluation.html').read_text()), ('hand-written\n', '<html>'))

    def test_publish_refuses_files_it_does_not_own_an_unchecked_package_and_broken_sums(self):
        package = self.package('pkg')
        for name, text in (('tables/notes.txt', 'mine'), ('tables/old.csv', 'a,b\n'), ('paper/draft.tex', '%')):
            target = self.root / ('t-' + name.replace('/', '-'))
            (target / name).parent.mkdir(parents=True)
            (target / name).write_text(text)
            with self.subTest(name=name), self.assertRaisesRegex(SystemExit, 'files publish does not own: ' + name):
                quiet(pipeline.main, ['publish', '--input', str(package), '--output', str(target)])
            self.assertEqual((target / name).read_text(), text)
            self.assertFalse((target / 'figures').exists())    # nothing was written
        failed = self.package('failed', check='FAIL 2 problems')
        with self.assertRaisesRegex(SystemExit, 'completeness check did not pass'):
            quiet(pipeline.main, ['publish', '--input', str(failed), '--output', str(self.root / 'r1')])
        self.assertEqual(quiet(pipeline.main, ['publish', '--input', str(failed), '--output', str(self.root / 'r2'), '--unchecked']), 0)
        (package / 'tables/table3.csv').write_text('changed\n')
        with self.assertRaisesRegex(SystemExit, 'SHA256SUMS does not hold for tables/table3.csv'):
            quiet(pipeline.main, ['publish', '--input', str(package), '--output', str(self.root / 'r3')])

    def test_publish_partial_replaces_only_the_packages_csvs_and_types_the_paper_tables_from_all(self):
        # csv --only table5_rebuild: a package of one table into the published results.
        full, target = self.package('full'), self.root / 'results'
        partial = self.root / 'partial'
        for part in pipeline.PUBLISHED:
            (partial / part).mkdir(parents=True)
        (partial / 'build').mkdir()
        (partial / 'build/check.txt').write_text('OK 96 entries counted once; Fig 3(a)(b) complete\n')
        with (full / 'tables/table5_rebuild.csv').open(newline='') as fp:
            lines = list(csv.DictReader(fp))

        def rebuild_table(package, **values):
            with (package / 'tables/table5_rebuild.csv').open('w', newline='') as fp:
                writer = csv.DictWriter(fp, fieldnames=list(lines[0]), lineterminator='\n')
                writer.writeheader()
                writer.writerows(dict(line, **values) for line in lines)
            files = sorted(p for p in package.rglob('*') if p.is_file() and p.name != 'SHA256SUMS')
            (package / 'SHA256SUMS').write_text(''.join('%s  %s\n' % (pipeline.sha256(p), p.relative_to(package).as_posix()) for p in files))
        # Published before the reruns with one restore a cell, whatever this checkout's results/ hold now.
        rebuild_table(full, first_build_n='1', note='one restore: a single observation, not a median of repeats')
        self.assertEqual(quiet(pipeline.main, ['publish', '--input', str(full), '--output', str(target)]), 0)
        rebuild_table(partial, first_build_n='3', note='')    # three repeats a cell now
        rebuild = (partial / 'tables/table5_rebuild.csv').read_text()
        with self.assertRaisesRegex(SystemExit, 'files publish does not own: figures/'):
            quiet(pipeline.main, ['publish', '--input', str(partial), '--output', str(target)])
        before = {p.relative_to(target): p.read_bytes() for p in target.rglob('*') if p.is_file()}
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            self.assertEqual(pipeline.main(['publish', '--input', str(partial), '--output', str(target), '--partial']), 0)
        after = {p.relative_to(target): p.read_bytes() for p in target.rglob('*') if p.is_file()}
        self.assertEqual(set(after), set(before))
        self.assertEqual({str(name) for name in after if after[name] != before[name]} - {'paper/tables.html'},
                         {'tables/table5_rebuild.csv', 'paper/tableM5.tex'})    # its note now says three repeats
        self.assertIn('the median of 3 repeats per cell', (target / 'paper/tableM5.tex').read_text())
        self.assertEqual((target / 'tables/table5_rebuild.csv').read_text(), rebuild)
        self.assertIn('kept %d other CSVs' % (sum(1 for name in before if name.suffix == '.csv') - 1), printed.getvalue())

    def test_all_runs_the_four_steps_into_its_directory(self):
        steps = []
        real = pipeline.main
        def step(argv):
            steps.append(argv[0])
            if argv[0] == 'select':
                self.assertEqual(argv[argv.index('--filter') + 1], 'w4a.*')
            return 4 if argv[0] == 'select' else 0
        with mock.patch.object(pipeline, 'main', step):
            self.assertEqual(quiet(real, ['all', '--input', str(self.root / 'raw'), '--output', str(self.root / 'all'),
                                          '--since', 'HEAD', '--format', 'svg', '--filter', 'w4a.*']), 4)
        self.assertEqual(steps, ['report', 'select', 'check', 'csv', 'plot'])

    def test_all_exits_4_after_missing_entries_5_after_a_failed_check_and_with_a_later_steps_own_code(self):
        def all_with(codes):
            """all with each step's exit code given: (all's exit, the steps it ran)."""
            steps = []
            def step(argv):
                steps.append(argv[0])
                return codes.get(argv[0], 0)
            with mock.patch.object(pipeline, 'main', step):
                code = quiet(real, ['all', '--input', str(self.root / 'raw'), '--output', str(self.root / ('all%d' % len(seen)))])
            seen.append(code)
            return code, steps
        real, seen = pipeline.main, []
        every = ['report', 'select', 'check', 'csv', 'plot']
        self.assertEqual(all_with({}), (0, every))
        self.assertEqual(all_with({'select': 4}), (4, every))
        self.assertEqual(all_with({'check': 5}), (5, every))
        self.assertEqual(all_with({'select': 4, 'check': 5}), (5, every))
        self.assertEqual(all_with({'select': 4, 'csv': 2}), (2, every[:4]))
        self.assertEqual(all_with({'select': 4, 'plot': 1}), (1, every))
        self.assertEqual(all_with({'csv': 4}), (4, every[:4]))    # only select's 4 and check's 5 let the rest run
        self.assertEqual(all_with({'check': 1}), (1, every[:3]))
        self.assertEqual(all_with({'report': 1}), (1, ['report']))


if __name__ == '__main__':
    unittest.main()
