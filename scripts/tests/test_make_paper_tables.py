"""Manuscript workload counts describe measured rows and distinct W1 groups."""
import csv
import runpy
import tempfile
import unittest
from pathlib import Path

make = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'make-paper-tables.py'))


class PaperTables(unittest.TestCase):
    def test_sidecar_proxy_share_is_adjacent_to_migration_among_rows_with_receipts(self):
        table = make['sidecar_table']([
            dict(group='compilation', method='RegenFS-Base', metric=metric, value=value, rows=rows)
            for metric, value, rows in (
                ('wait_median_ms', '1', '60'), ('wait_p95_ms', '2', '60'),
                ('sidecar_share', '0.1', '6'), ('sidecar_mb', '2', '6'),
                ('extra_per_call_mb', '3', '6'), ('rows_with_migration', '0', '4'))])
        panel, = table.panels
        self.assertEqual(panel.columns[4:7], ['Proxy share (%)','Migrated / receipts','Proxy (MB)'])
        self.assertEqual(panel.rows[0][4:7], ['10.0', '0/4', '2.0'])
        self.assertEqual([r[0] for r in panel.rows], ['Compilation', '', 'Maintenance', '', 'Greenfield', '', 'Interpreted', ''])
        self.assertIn('Greenfield has two tasks', table.note)
        self.assertIn('does not measure space saved', table.note)

    def table1(self, recovery_rows, groups=None):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'tables').mkdir()
            rows = {
                'table3_tasks': [
                    dict(task='tb:a', group='compilation'),
                    dict(task='swe:extension', group='maintenance'),
                    dict(task='swe:python', group='interpreted'),
                    dict(task='marathon:new', group='greenfield')],
                'table1': [
                    dict(task=t, tools=n, seconds=n * 60)
                    for t, n in [('tb:a', 1), ('swe:extension', 2), ('swe:python', 3), ('marathon:new', 4)]],
                'table5_recovery': recovery_rows,
            }
            if groups:
                rows['table5_recovery_groups'] = groups
            for name, data in rows.items():
                with (root / 'tables' / (name + '.csv')).open('w', newline='') as fp:
                    writer = csv.DictWriter(fp, fieldnames=list(data[0]))
                    writer.writeheader()
                    writer.writerows(data)
            return next(make['tables'](root))

    def test_a_partial_package_typesets_the_cells_it_lacks_as_dashes(self):
        # A sample of the catalog (one W4a run, one rollback) has no row for most cells; every table is still typeset.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'tables').mkdir()
            (root / 'figures').mkdir()
            def write(name, header, *rows):
                with (root / (name + '.csv')).open('w', newline='') as fp:
                    writer = csv.writer(fp)
                    writer.writerow(header)
                    writer.writerows(rows)
            write('tables/table3_tasks', ['task', 'group'])
            write('tables/table1', ['task', 'tools', 'seconds'])
            write('tables/table3', ['method', 'tasks', 'median_ratio', 'ci_low', 'ci_high'])
            write('tables/table4a', ['project', 'method', 'metric', 'value'], ['fmt', 'NoCP', 'tool_seconds', '1.5'])
            write('tables/table4b', ['method', 'item', 'value', 'ci_low', 'ci_high', 'status'], ['RegenFS-Opt', 'poco-full', '1.4', '1.3', '1.5', ''],
                  ['RegenFS-Base', 'poco-full', '', '', '', 'timeout'])
            write('tables/table4c', ['group', 'method', 'metric', 'value', 'rows', 'note'])
            write('tables/table5_completion', ['group', 'method', 'rate', 'ci_low', 'ci_high'])
            write('tables/table5_recovery', ['method', 'w2_rows', 'restored_rows', 'tasks_compared', 'baseline_rate_same_tasks',
                                             'delta_same_tasks_pp', 'delta_ci_low', 'delta_ci_high', 'exact', 'exact_except_sidecar', 'differs'],
                  ['BranchFS', '0', '0', '0', '', '', '', '', '1', '0', '0'])
            write('tables/table5_resume', ['method', 'redo_rows', 'tools_to_row_end_median', 'redo_ratio_median'])
            write('tables/table5_long', ['task', 'method', 'counted', 'raw_score', 'acceptance'])
            write('figures/space_parts', ['workload', 'method', 'stack_total_mb', 'stack_filesystem_mb', 'stack_process_mb', 'stack_metadata_mb'],
                  ['w4a w4:w4a-fmt', 'NoCP', '1', '1', '0', '0'])
            made = {t.number: t for t in make['tables'](root)}
            storage = make['storage_table'](root)
        NA = make['NA']
        fmt = [r for r in made['4a'].panels[0].rows if r[0] == 'fmt'][0]
        self.assertEqual(fmt[5], '1.5')
        self.assertEqual(fmt[2:5], [NA] * 3)
        self.assertEqual(made['4b'].panels[0].rows[0], ['git'] + [NA + ' ' + NA] * 4)
        # Poco's row once W4b's build task has it, after the four projects.
        # A cell whose tests timed out in at least half of the passes shows the status.
        self.assertEqual(made['4b'].panels[0].rows[-1], ['Poco'] + [NA + ' ' + NA] * 2 + ['timeout', '1.40 [1.30, 1.50]'])
        self.assertEqual(made['5'].panels[0].rows, [['BranchFS'] + [NA + ' ' + NA] * 3 + [NA] * 2])
        # The groups by their full names.
        self.assertEqual(made['5'].panels[0].columns, ['Method', 'Compilation', 'Maintenance', 'Interpreted', 'zstd', 'Lua'])
        self.assertEqual([p.title.split(':')[0] for p in made['5'].panels[1:]],
                         ['B. Matched W1 and W2 Compilation tasks', 'C. File check of every restore (all W2 groups and the scripted rollbacks); work after the rollback (W2 Compilation runs)'])
        self.assertEqual(made['5'].panels[1].rows, [['BranchFS', '0', '0/0', NA, NA, NA, NA]])
        self.assertEqual(storage.panels[0].rows, [['fmt'] + [NA] * 5])

    def test_the_controlled_workloads_include_w4m(self):
        rows = {r[0]: r for r in self.table1([dict(method='BranchFS', w2_rows='22')]).panels[1].rows}
        self.assertEqual(list(rows), ['W2', 'W4a', 'W4b', 'W4m', 'W4c', 'Rollback'])
        self.assertEqual(rows['W4m'][2], '2 tasks of 49 and 25 calls × 9 configurations × 3 runs')

    def test_interpreted_and_maintenance_have_separate_display_counts(self):
        table = self.table1([dict(method='BranchFS', w2_rows='22')])
        groups = table.panels[0]
        self.assertEqual([r[0] for r in groups.rows], ['Compilation', 'Maintenance', 'Greenfield', 'Interpreted'])
        self.assertEqual(groups.rows[1][2:], [1, '2–2', '2–2'])
        self.assertEqual(groups.rows[3][2:], [1, '3–3', '3–3'])
        self.assertIn('Interpreted comprises three Python projects without native extensions', table.note)

    def test_recovery_population_uses_actual_rows_without_double_counting_pooled_summary(self):
        table = self.table1([
            dict(method='NoCP', w2_rows=''),
            dict(method='BranchFS', w2_rows='28'),
            dict(method='DeltaFS-core', w2_rows='22'),
            dict(method='all six methods', w2_rows='50')])
        self.assertEqual(table.panels[1].rows[0][2], '50 recorded runs across 6 methods')
        # With the maintenance and interpreted tasks the population is every group's runs, each group named.
        table = self.table1([dict(method='BranchFS', w2_rows='22')], groups=[
            dict(method='NoCP', group='compilation', w2_rows=''),
            dict(method='BranchFS', group='compilation', w2_rows='22'),
            dict(method='CRAB', group='compilation', w2_rows='22'),
            dict(method='BranchFS', group='maintenance', w2_rows='18'),
            dict(method='BranchFS', group='interpreted', w2_rows='6')])
        self.assertEqual(table.panels[1].rows[0][2], '68 recorded runs across 6 methods (Compilation 44, Maintenance 18, Interpreted 6)')


def write_tables(root, tables):
    """tables/<name>.csv under ROOT, each from a list of dicts."""
    (root / 'tables').mkdir(parents=True, exist_ok=True)
    for name, data in tables.items():
        with (root / 'tables' / (name + '.csv')).open('w', newline='') as fp:
            writer = csv.DictWriter(fp, fieldnames=list(dict.fromkeys(k for r in data for k in r)))
            writer.writeheader()
            writer.writerows(data)


class RecoveryTable(unittest.TestCase):
    METHODS = ('BranchFS', 'DeltaFS-core', 'ContextFS', 'CRAB', 'RegenFS-Base', 'RegenFS-Opt')

    def recovery(self, m, sidecar=True):
        line = dict(method=m, restores='40', restore_failed='0', exact='40', exact_except_sidecar='0', differs='0', restored_rows='21',
                    w2_rows='22', tasks_compared='11', baseline_rate_same_tasks='0.6666666666666666', delta_same_tasks_pp='1.5151515',
                    delta_ci_low='-10.606', delta_ci_high='12.121', success='14', failed='7', not_triggered='1')
        if sidecar:
            agentsfs = m.startswith('RegenFS')
            line.update(sidecar_dropped_rows='9' if agentsfs else '', sidecar_dropped_success='8' if agentsfs else '',
                        sidecar_dropped_failed='1' if agentsfs else '', sidecar_dropped_unknown='0' if agentsfs else '')
        return line

    def timing(self, m):
        return dict(method=m, workload='Rollback+W2', native_ms='1', end_to_end_ms='1', basis='not_applicable' if m in ('ContextFS', 'CRAB') else 'measured: drain')

    def restores(self):
        """Three restores per method: the middle one by its total is (0.9136 s, own 0.4594 s); W4c stays out."""
        rows = []
        for m in self.METHODS:
            for total, own in ((0.5, 0.3), (0.9136, 0.4594), (2.0, 1.0)):
                net = m not in ('ContextFS', 'CRAB')
                rows.append(dict(group='W2', method=m, native_ns=str(int(own * 1e9)), restore_ns=str(int((total + (0.0 if not net else 0.3)) * 1e9)),
                                 net_status='ok' if net else 'not_applicable', net_restore_ms=str(total * 1000) if net else ''))
            rows.append(dict(group='W4c', method=m, native_ns='1', restore_ns='1', net_status='ok', net_restore_ms='0.001'))
        return rows

    def write(self, root, sidecar=True, extra=True):
        tables = {'table5_recovery': [dict(method='NoCP')] + [self.recovery(m, sidecar) for m in self.METHODS] + [dict(method='all six methods')],
                  'restore_compare': [self.timing(m) for m in self.METHODS]}
        if extra:
            tables['table5_rebuild'] = [dict(project=p, method=m, rows='1', passed='1', first_build_s=s)
                                        for p, values in (('git', ('954.99', '0.34', '4.54', '0.35', '15.3007', '15.3179', '0.3397')),
                                                          ('fmt', ('0.03', '0.0085', '0.04', '0.01', '53.557', '54.189', '0.0085')))
                                        for m, s in zip(self.METHODS + ('RegenFS observe',), values)]
            tables['table5_completion'] = [dict(group=g, method=m, tasks=n, rows=str(int(n) * 3), rate=r)
                                           for g, n, r in (('compilation', '11', '0.7272727'), ('maintenance', '9', '0.962962'), ('interpreted', '3', '0.7777777'))
                                           for m in ('NoCP',) + self.METHODS]
        write_tables(root, tables)
        (root / 'figures').mkdir(exist_ok=True)
        with (root / 'figures/restores.csv').open('w', newline='') as fp:
            writer = csv.DictWriter(fp, fieldnames=['group', 'method', 'native_ns', 'restore_ns', 'net_status', 'net_restore_ms'])
            writer.writeheader()
            writer.writerows(self.restores())

    def test_restore_parts_add_up_and_completion_is_shown_per_group_before_the_rollback_pairs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.write(root)
            table = make['recovery_table'](root)
        self.assertEqual(table.number, 'M5')
        panel, = table.panels
        self.assertEqual(panel.columns, ['Measure', 'BranchFS', 'DeltaFS-core', 'ContextFS', 'CRAB', 'RegenFS-Base', 'RegenFS-Opt'])
        rows = {r[0]: r[1:] for r in panel.rows}
        self.assertNotIn('Restored tree matches the checkpoint (restores)', rows)    # stated in the note instead
        self.assertIn('Every restore operation of every method returned success. Checked file by file', table.note)
        self.assertNotIn('⁴', table.note)    # no run degraded upstream here
        # The middle restore: its two parts, rounded once, add up to its total.
        self.assertEqual(rows['Until the agent resumes, s (the middle restore)'], ['0.91', '0.91', '0.91†', '0.91†', '0.91', '0.91'])
        self.assertEqual(rows["  the method's own restore"][0], '0.46')
        self.assertEqual(rows['  resuming the agent'][0], '0.45')
        # The method's own restore is its native restore for every method, as Fig 3(d) draws it.
        self.assertEqual((rows["  the method's own restore"][4], rows['  resuming the agent'][4]), ('0.46', '0.45'))
        self.assertEqual(rows['First build after a W4a rollback, s'][0::4], ['0.0–955', '15–54²'])
        self.assertEqual(rows['  git'][:3], ['955¹', '0.3', '4.5'])
        self.assertIn('takes 0.0/0.3/—/— s', table.note)    # RegenFS without the sidecar
        self.assertEqual(rows['Completion without a rollback, W1 (%)'], [])    # a group heading
        self.assertEqual(rows['  Maintenance (9 tasks × 3 runs; NoCP 96.3)'][0], '96.3')
        self.assertEqual(rows['  Interpreted (3 tasks × 3 runs; NoCP 77.8)'][-1], '77.8')
        # W2 per group: Compilation has run; Maintenance and Interpreted are n/a until they do.
        labels = [r[0] for r in panel.rows]
        compilation = labels.index('  Compilation (11 tasks, 22 planned rollbacks): without → after it')
        self.assertEqual(panel.rows[compilation][1], '66.7 → 68.2')
        # Without → after it only: the differences and their intervals are in the full Table 5.
        self.assertNotIn('difference', ' '.join(labels))
        self.assertEqual(panel.rows[compilation + 1][:2], ['    rollback runs: passed / failed / not triggered', '14/7/1'])
        self.assertEqual(panel.rows[compilation + 2][1:], ['—'] * 4 + ['8/9', '8/9'])
        self.assertEqual(rows['  Maintenance (9 tasks): without → after it'], ['n/a'] * 6)
        self.assertEqual(labels[-1], '  Interpreted (3 tasks): without → after it')
        self.assertIn('so far on the Compilation tasks; Maintenance and Interpreted are n/a until they run', table.note)
        self.assertIn('and the Greenfield tasks, are in the full Table 5', table.note)
        tex = make['render_tex'](table)
        self.assertIn(r'\multicolumn{7}{@{}l}{\textit{Completion without a rollback, W1 (\%)}} \\', tex)
        self.assertIn(r'\quad resuming the agent & 0.45', tex)
        self.assertIn(r'955$^{1}$', tex)
        self.assertIn(r'\quad \quad rollback runs: passed / failed / not triggered & 14/7/1', tex)
        self.assertIn('<td class="sub2">rollback runs: passed / failed / not triggered</td>', make['render_html'](table))
        self.assertNotIn('  Poco', rows)    # no Poco rollback rows yet: no Poco row and no word of it
        self.assertNotIn('Poco', table.note)

    def test_poco_joins_the_first_build_after_a_rollback_once_its_rows_exist(self):
        # Poco's first window in rollback-build: the fifth project, last, as in Fig 2.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.write(root)
            rebuild = list(csv.DictReader((root / 'tables/table5_rebuild.csv').open(newline='')))
            rebuild += [dict(project='poco', method=m, rows='3', passed='3', first_build_s=s)
                        for m, s in zip(self.METHODS + ('RegenFS observe',), ('40', '3.1', '9.5', '2.9', '612', '598', '3.0'))]
            write_tables(root, {'table5_rebuild': rebuild})
            table = make['recovery_table'](root)
        labels = [r[0] for r in table.panels[0].rows]
        rows = {r[0]: r[1:] for r in table.panels[0].rows}
        self.assertEqual(labels[labels.index('First build after a W4a rollback, s') + 1:][:5], ['  fmt', '  git', '  ripgrep', '  zstd', '  Poco'])
        self.assertEqual(rows['  Poco'], ['40', '3.1', '9.5', '2.9', '612', '598'])
        self.assertEqual(rows['First build after a W4a rollback, s'][4], '15–612²')
        self.assertIn('each W4a project, Poco included (step 10 back to step 5)', table.note)
        self.assertIn('(Poco builds its testsuite runners without running them)', table.note)
        self.assertIn('takes 0.0/0.3/—/—/3.0 s (fmt/git/ripgrep/zstd/Poco)', table.note)

    def test_crab_zstd_mismatches_are_counted_in_the_note_and_explained_by_note_three(self):
        #  CRAB's three zstd rollbacks differ (stale page cache after its online zfs rollback); the note counts them
        # from restores.csv and note ³ on CRAB's zstd build says why.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.write(root)
            rebuild = list(csv.DictReader((root / 'tables/table5_rebuild.csv').open(newline='')))
            rebuild += [dict(project='zstd', method=m, rows='3', passed='3', first_build_s='0.9') for m in self.METHODS]
            write_tables(root, {'table5_rebuild': rebuild})
            rows = [dict(r, task='w2:x', equivalence='exact', stop='', target='') for r in self.restores()]
            rows += [dict(group='Rollback', method='CRAB', native_ns='1', restore_ns='1', net_status='not_applicable',
                          net_restore_ms='', task='w4:w4a-zstd', equivalence='differs', stop='98', target='41') for _ in range(3)]
            with (root / 'figures/restores.csv').open('w', newline='') as fp:
                writer = csv.DictWriter(fp, fieldnames=list(rows[0]))
                writer.writeheader()
                writer.writerows(rows)
            table = make['recovery_table'](root)
        cells = {r[0]: r[1:] for r in table.panels[0].rows}
        self.assertEqual(cells['  zstd'][3], '0.9³')
        self.assertEqual(cells['  zstd'][0], '0.9')
        self.assertIn('every restored tree matched, apart from three CRAB restores of zstd³;', table.note)
        self.assertIn("³ All three are CRAB's rollbacks of the zstd project (from tool call 98 back to call 41)", table.note)
        self.assertIn('its size at call 41 but its bytes at call 98', table.note)
        self.assertIn(r'0.9$^{3}$', make['render_tex'](table))

    def test_maintenance_and_interpreted_w2_show_the_compilation_tasks_rows_once_they_have_run_and_the_rebuild_note_counts_repeats(self):
        #  table5_recovery_groups gives W2 per task group; a group with runs gets compilation's three rows, one without stays n/a.
        # The first build after the scripted rollback: one restore per cell, or the median of the repeats each cell has.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.write(root)
            table = make['recovery_table'](root)
            self.assertIn('(step 10 back to step 5); after it', table.note)    # the cells say nothing of their runs
            self.assertIn("own W1 runs of the same tasks (11 tasks)", table.note)
            groups = [dict(method='NoCP', group='maintenance', applicable='False')] + [
                dict(self.recovery(m), group='maintenance', applicable='True', w2_rows='18', baseline_rate_same_tasks='0.9', delta_same_tasks_pp='-5.0',
                     success='15', failed='2', not_triggered='1', w1_source='reference', tasks_compared='9') for m in self.METHODS]
            write_tables(root, dict(table5_recovery_groups=groups, table5_rebuild=[
                dict(project=p, method=m, rows='3', passed='3', first_build_s='1.0', first_build_n='3') for p in ('git', 'fmt')
                for m in self.METHODS + ('RegenFS observe',)]))
            table = make['recovery_table'](root)
            write_tables(root, dict(table5_recovery_groups=[dict(g, w1_source='selection') for g in groups]))
            selected = make['recovery_table'](root)    # W1 from the same selection, as the published results now are
        self.assertIn('The Maintenance and Interpreted W2 runs ran on a later source version than the W1 runs they pair with.', selected.note)
        self.assertNotIn('published W1 runs', selected.note)
        labels = [r[0] for r in table.panels[0].rows]
        maintenance = labels.index('  Maintenance (9 tasks, 18 planned rollbacks): without → after it')
        self.assertEqual(table.panels[0].rows[maintenance][1:], ['90.0 → 85.0'] * 6)
        self.assertEqual(table.panels[0].rows[maintenance + 1], ['    rollback runs: passed / failed / not triggered'] + ['15/2/1'] * 6)
        self.assertEqual(table.panels[0].rows[maintenance + 2][1:], ['—'] * 4 + ['8/9', '8/9'])
        self.assertEqual(labels[-1], '  Interpreted (3 tasks): without → after it')
        self.assertEqual(table.panels[0].rows[-1][1:], ['n/a'] * 6)
        self.assertIn('so far on the Compilation and Maintenance tasks; Interpreted is n/a until it runs', table.note)
        self.assertIn('pair with the published W1 runs of their tasks, which ran on an earlier source version', table.note)

        self.assertIn('the median of 3 repeats per cell (min–max in table5_rebuild)', table.note)
        self.assertIn("own W1 runs of the same tasks (Compilation 11, Maintenance 9 tasks)", table.note)    # each group that ran, not compilation's alone

    def test_a_run_degraded_upstream_is_shown_beside_the_three_outcomes(self):
        # Review: ContextFS on the maintenance tasks (then medium) listed 16/1/0 of 18; the eighteenth run had degraded upstream.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.write(root)
            groups = [dict(self.recovery(m), group='maintenance', applicable='True', w2_rows='18', baseline_rate_same_tasks='0.9', delta_same_tasks_pp='-5.0',
                           success='16' if m == 'ContextFS' else '15', failed='1' if m == 'ContextFS' else '2', not_triggered='0' if m == 'ContextFS' else '1',
                           upstream_degraded='1' if m == 'ContextFS' else '0', w1_source='selection', tasks_compared='9') for m in self.METHODS]
            write_tables(root, dict(table5_recovery_groups=groups))
            table = make['recovery_table'](root)
        rows = table.panels[0].rows
        maintenance = [r[0] for r in rows].index('  Maintenance (9 tasks, 18 planned rollbacks): without → after it')
        self.assertEqual(rows[maintenance + 1][1:], ['15/2/1', '15/2/1', '16/1/0 +1⁴', '15/2/1', '15/2/1', '15/2/1'])
        self.assertIn('⁴ +n counts runs whose model provider degraded upstream', table.note)
        self.assertIn(r'16/1/0 +1$^{4}$', make['render_tex'](table))

    def test_results_without_the_new_csvs_keep_the_rows_they_can_fill(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.write(root, sidecar=False, extra=False)
            table = make['recovery_table'](root)
        labels = [r[0] for r in table.panels[0].rows]
        self.assertFalse(any('First build' in label or 'left sidecar outputs out' in label or 'W1' in label for label in labels))
        self.assertNotIn('regenerates', table.note)


def write_w4m(root, rows):
    """tables/w4m.csv under ROOT with the given cells (item, method, path, size, unit, value, note)."""
    (root / 'tables').mkdir(parents=True, exist_ok=True)
    with (root / 'tables/w4m.csv').open('w', newline='') as fp:
        writer = csv.DictWriter(fp, fieldnames=['item', 'section', 'method', 'path', 'size', 'unit', 'value', 'rows', 'note'])
        writer.writeheader()
        writer.writerows(dict(item=i, section='', method=m, path=p, size=s, unit=u, value=v, rows='3', note=n) for i, m, p, s, u, v, n in rows)


class W4mTables(unittest.TestCase):
    def test_no_table_without_rows_then_two_tables_with_dashes_and_not_applicable_cells(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(make['w4m_tables'](root), [])
            write_w4m(root, [])
            self.assertEqual(make['w4m_tables'](root), [])
            write_w4m(root, [('seq_write', 'NoCP', 'data', '4k', 'MB/s', '1834.6', ''),
                             ('seq_write', 'ContextFS', 'data', '4k', 'MB/s', '0.17234', ''),
                             ('write_sync', 'ContextFS', 'data', '1m', 'MB/s', '11.27', ''),
                             ('save_wait', 'NoCP', 'data', '4k', 'ms', '', 'not applicable: NoCP takes no checkpoint'),
                             ('save_wait', 'CRAB', 'data', '1m', 'ms', '', 'no checkpoint after the call'),
                             ('overwrite', 'RegenFS-Opt', 'build', '4k', 'µs', '12.345', ''),
                             ('update', 'DeltaFS-core', 'data', '1m', 'µs', '1534.2', ''),
                             ('update', 'DeltaFS-core', 'data', '256m', 'µs', '99999', ''),
                             ('background_save', 'RegenFS-Base', 'build', '4k', 'ms', '40', ''),
                             ('background_save', 'RegenFS-Opt', 'build', '4k', 'ms', '41.25', '')])
            a, b = make['w4m_tables'](root)
        self.assertEqual((a.number, b.number), ('M4a', 'M4b'))
        # One tabular each: the groups are heading rows inside it, the methods (or paths) a header level over the sizes.
        panel, = a.panels
        # CRAB carries a mark: its workspace is on another file system (the note says which).
        self.assertEqual(panel.header, [[('', 1), ('NoCP', 2), ('BranchFS', 2), ('DeltaFS-core', 2), ('ContextFS', 2), ('CRAB¹', 2)]])
        self.assertIn('A control run without checkpoints between the steps reproduces', a.note)
        self.assertEqual(panel.columns[:3], ['Item', '4 KiB', '1 MiB'])
        self.assertEqual(len(panel.columns), 11)
        groups = [r[0] for r in panel.rows if len(r) == 1]
        self.assertEqual(groups, ['Data path (MB/s, ↑)', 'Metadata (µs per file, ↓)', 'History: files an earlier checkpoint holds (↓)'])
        rows = {r[0]: r for r in panel.rows if len(r) > 1}
        self.assertEqual(rows['Sequential write'][:3], ['Sequential write', '1,830', '–'])    # three significant digits
        self.assertEqual((rows['Sequential write'][7], rows['Write + sync'][8]), ('0.172', '11.3'))
        self.assertNotIn('Background save, Opt (ms)', rows)
        self.assertEqual(rows['Save wait per call (ms)'][1], 'n/a')
        self.assertEqual(rows['Save wait per call (ms)'][-1], '–')
        # (user): the in-place update follows Overwrite with the same rule; its larger files stay in the CSV.
        labels = [r[0] for r in panel.rows if len(r) > 1]
        self.assertEqual(labels[labels.index('Overwrite (µs)') + 1], 'In-place update (µs)')
        self.assertEqual(rows['In-place update (µs)'][5:7], ['–', '1,530'])
        self.assertNotIn('100,000', str(panel.rows))
        self.assertIn('update in place (open without truncation, 4 KiB written at offset 0)', a.note)
        panel, = b.panels
        self.assertEqual(panel.header[0], [('', 1), ('Base: synchronous save', 4), ('Opt: asynchronous save, the full system', 4)])
        self.assertEqual(panel.header[1][1:3], [('Persistent path data/', 2), ('Sidecar path build/', 2)])
        history = {r[0]: r for r in panel.rows if len(r) > 1}
        self.assertEqual(history['Overwrite (µs)'][7], '12.3')
        self.assertEqual(history['Background save, Opt (ms)'][3], 'n/a')    # Base's is in the CSV only
        self.assertEqual(history['Background save, Opt (ms)'][7], '41.2')
        tex = make['render_tex'](b)
        self.assertIn(r'\multicolumn{4}{c}{Base: synchronous save}', tex)
        self.assertIn(r'\cmidrule(lr){2-5}', tex)
        self.assertIn(r'\multicolumn{9}{@{}l}{\textit{Data path (MB/s, $\uparrow$)}} \\', tex)
        html = make['render_html'](a)
        self.assertIn('<tr class="group"><th colspan="11">Metadata (µs per file, ↓)</th></tr>', html)
        self.assertIn(r'Overwrite ($\mu$s)', make['render_tex'](b))
        self.assertIn('route check passed', b.note)
        self.assertIn("on Opt the next call's wait at the RegenFS gate", a.note)
        self.assertIn('sync(2)', a.note)


if __name__ == '__main__':
    unittest.main()
