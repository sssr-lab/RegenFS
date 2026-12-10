"""Existing native metadata duration projection, never a CRAB/runtime test."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'benchmark/harness'))
from tool_metrics import collect_tool_metrics

OPERATIONS = ('checkpoint.flow', 'checkpoint.process', 'checkpoint.filesystem',
    'checkpoint.persist_artifacts', 'checkpoint.persist_manifest', 'checkpoint.write_manifest',
    'checkpoint.retention_policy', 'executor.job')


class CrabDurationTests(unittest.TestCase):
    def inventory(self):
        records = []
        for index, operation in enumerate(OPERATIONS):
            attributes = dict(sandbox_id='owned', checkpoint_id='cp', job_id='job', op_id='op'+str(index), status='succeeded')
            records.extend([dict(kind='event', name=operation+'.finish', attributes=attributes,
                source_line=index*2+1, source_line_sha256='a'*64),
                dict(kind='metric', name=operation+'.duration_ms', value=1.25, attributes=attributes,
                source_line=index*2+2, source_line_sha256='b'*64)])
        return dict(system='crab', sandbox_id='owned', status='observed', errors=[],
            points=[dict(sandbox_id='owned', checkpoint_id='cp', completion_status='completed')],
            completed_checkpoint_ids=['cp'], telemetry=dict(status='observed', records=records,
                source=dict(path='/owned/telemetry.jsonl', sha256='c'*64)))

    def project(self, inventory):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'checkpoints.json'; path.write_text(json.dumps(inventory))
            return collect_tool_metrics(None, [path])

    def test_eight_existing_duration_families_join_finished_inventory_without_absolute_clock(self):
        result = self.project(self.inventory())
        self.assertEqual(len(result['native_costs']), 8)
        for row in result['native_costs']:
            self.assertTrue(row['qualified'])
            self.assertEqual(row['duration']['value_ns'], 1250000)
            self.assertIsNone(row['duration']['clock_domain'])
            self.assertNotIn('started_ns', row)
            self.assertEqual(row['checkpoint_id'], 'cp')
            self.assertEqual(len(row['source_records']), 2)
        self.assertEqual(result['overlaps'], [])

    def test_duplicate_source_records_count_once_and_conflict_cannot_choose_a_duration(self):
        inventory = self.inventory(); records = inventory['telemetry']['records']
        records.extend(copy.deepcopy(records))
        result = self.project(inventory)
        self.assertEqual(len(result['native_costs']), 8)
        self.assertEqual(result['quality']['crab_native_durations']['duplicate_records'], 16)
        conflict = copy.deepcopy(records[1]); conflict['value'] = 9
        records.append(conflict)
        result = self.project(inventory)
        affected = next(row for row in result['native_costs'] if row['op_id'] == 'op0')
        self.assertFalse(affected['qualified'])
        self.assertEqual(affected['duration']['reason'], 'conflicting_native_operation_records')
        self.assertIsNone(affected['duration']['value_ns'])

    def test_invalid_values_missing_finish_foreign_and_unfinished_cp_stay_visible(self):
        for value in (True, -1, float('nan'), float('inf'), 10**400, '1.25'):
            with self.subTest(value=value):
                inventory = self.inventory(); inventory['telemetry']['records'][1]['value'] = value
                row = self.project(inventory)['native_costs'][0]
                self.assertFalse(row['qualified']); self.assertIsNone(row['duration']['value_ns'])
                self.assertEqual(row['duration']['reason'], 'invalid_source_duration')
        for change, reason in (('finish', 'operation_finish_missing'), ('point', 'checkpoint_not_completed'), ('status', 'operation_not_succeeded')):
            inventory = self.inventory()
            if change == 'finish': inventory['telemetry']['records'].pop(0)
            elif change == 'point': inventory['completed_checkpoint_ids'] = []
            else:
                inventory['telemetry']['records'][0]['attributes']['status'] = 'failed'
            row = self.project(inventory)['native_costs'][0]
            self.assertFalse(row['qualified']); self.assertEqual(row['duration']['reason'], reason)
        inventory = self.inventory(); inventory['points'].append(dict(inventory['points'][0]))
        self.assertEqual(self.project(inventory)['native_costs'][0]['duration']['reason'], 'checkpoint_not_completed')
        inventory = self.inventory(); inventory['telemetry'] = 'malformed'
        self.assertEqual(self.project(inventory)['quality']['crab_native_durations']['malformed_records'], 1)
        inventory = self.inventory()
        for row in inventory['telemetry']['records']: row['attributes']['sandbox_id'] = 'foreign'
        result = self.project(inventory)
        self.assertEqual(result['native_costs'], [])
        self.assertEqual(result['quality']['crab_native_durations']['foreign_records'], 16)

    def test_drop_and_missing_durations_are_coverage_not_zero_and_export_is_allowlisted(self):
        inventory = self.inventory()
        inventory['telemetry']['records'].append(dict(kind='event', name='telemetry.writer.dropped',
            attributes=dict(dropped_event_records=1, dropped_metric_records=2), source_line=99))
        quality = self.project(inventory)['quality']['crab_native_durations']
        self.assertEqual(quality['status'], 'partial'); self.assertEqual(len(quality['drop_records']), 1)
        inventory['telemetry']['records'] = []
        result = self.project(inventory)
        self.assertEqual(result['native_costs'], [])
        self.assertEqual(result['quality']['crab_native_durations']['status'], 'unavailable')
        # Real exporter only; an empty owned manifest namespace avoids any SDK import.
        from methods.crab import export_checkpoint_inventory
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); (root/'storage/manifests/owned').mkdir(parents=True)
            (root/'output').mkdir()
            records = self.inventory()['telemetry']['records']
            records[1]['attributes']['private_body'] = 'must-not-export'
            records.append(dict(kind='metric', name='unrelated.private', value=999, attributes={'sandbox_id':'owned'}))
            records.append(dict(kind='event', name='telemetry.writer.dropped', attributes={'dropped_event_records':1}))
            telemetry = root/'telemetry.jsonl'; telemetry.write_text(''.join(json.dumps(row)+'\n' for row in records))
            exported = export_checkpoint_inventory(root/'storage', 'owned', telemetry, root/'output')
            observed = exported['telemetry']['records']
            self.assertEqual(sum(row['kind']=='metric' for row in observed), 8)
            self.assertEqual(sum(row['name'].endswith('.finish') for row in observed), 8)
            self.assertTrue(any(row['name']=='telemetry.writer.dropped' for row in observed))
            self.assertNotIn('must-not-export', json.dumps(observed))
            self.assertNotIn('unrelated.private', json.dumps(observed))

    def test_flow_summary_never_adds_nested_or_duplicate_native_components(self):
        from tool_metrics import checkpoint_cost_summary
        inventory = self.inventory()
        inventory['telemetry']['records'].extend(copy.deepcopy(inventory['telemetry']['records']))
        metrics = self.project(inventory)
        summary = checkpoint_cost_summary(metrics, 'crab', inventory['points'])
        self.assertEqual(summary['crab_unique_flow']['count']['value'], 1)
        self.assertEqual(summary['crab_unique_flow']['duration']['value_ns'], 1250000)
        self.assertEqual(summary['crab_unique_flow']['component_records'], 8)
        self.assertIsNone(summary['save_service']['count']['value'])
        for group in checkpoint_cost_summary(metrics, 'nocp', []).values():
            if isinstance(group, dict):
                self.assertEqual(group['count']['status'], 'not_applicable')
                self.assertEqual(group['duration']['status'], 'not_applicable')
                self.assertIsNone(group['duration']['value_ns'])
        # An RegenFS inventory (generations, no checkpoint_id) is not a ContextFS one.
        agentsfs = checkpoint_cost_summary(metrics, 'agentsfs', [dict(generation=1), dict(generation=2)])
        self.assertEqual(agentsfs['contextfs_retained']['conflicting_records'], 0)

    def test_context_retained_trigger_inventory_is_not_save_service_or_execution_count(self):
        from tool_metrics import checkpoint_cost_summary
        points = [dict(checkpoint_id=str(i), completion_status='completed', retention_state='retained',
            native_receipt=dict(trigger=trigger))
            for i, trigger in enumerate(('tool', 'pre-tool', 'resume'))]
        points.append(copy.deepcopy(points[0]))
        metrics = collect_tool_metrics(None)
        summary = checkpoint_cost_summary(metrics, 'contextfs', points)
        retained = summary['contextfs_retained']
        self.assertEqual(retained['count']['value'], 3)
        self.assertEqual([retained['triggers'][t]['value'] for t in ('tool', 'pre-tool', 'resume')], [1,1,1])
        self.assertEqual(retained['duplicate_records'], 1)
        self.assertIsNone(summary['save_service']['count']['value'])
        points.append(dict(checkpoint_id='0', native_receipt=dict(trigger='resume')))
        self.assertIsNone(checkpoint_cost_summary(metrics, 'contextfs', points)['contextfs_retained']['count']['value'])
        self.assertIsNone(checkpoint_cost_summary(metrics, 'contextfs', None)['contextfs_retained']['count']['value'])
        self.assertIsNone(checkpoint_cost_summary(metrics, 'contextfs', [])['contextfs_retained']['count']['value'])
        for field in ('completion_status', 'retention_state'):
            invalid = copy.deepcopy(points[:3]); invalid[0][field] = 'unavailable'
            self.assertIsNone(checkpoint_cost_summary(metrics, 'contextfs', invalid)['contextfs_retained']['count']['value'])

    def test_observed_zero_service_duration_survives_but_unknown_clock_interval_does_not(self):
        from tool_metrics import checkpoint_cost_summary
        events = [dict(event=kind, at_ns=10, owner_id='owner', sequence=1, clockDomain='native')
            for kind in ('save_started', 'save_completed')]
        observed = collect_tool_metrics(None, events)
        service = checkpoint_cost_summary(observed, 'agentsfs')['save_service']
        self.assertEqual(service['count']['value'], 1)
        self.assertEqual(service['duration']['value_ns'], 0)
        events[1]['clockDomain'] = 'other'
        service = checkpoint_cost_summary(collect_tool_metrics(None, events), 'agentsfs')['save_service']
        self.assertIsNone(service['duration']['value_ns'])
        inventory = self.inventory(); inventory['telemetry']['records'][1]['value'] = 0
        flow = checkpoint_cost_summary(self.project(inventory), 'crab')['crab_unique_flow']
        self.assertEqual(flow['count']['value'], 1); self.assertEqual(flow['duration']['value_ns'], 0)

    def test_other_method_native_latency_and_no_checkpoint_scope_are_unchanged(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'native.json'
            path.write_text(json.dumps(dict(system='agentsfs', checkpoint_events=[dict(
                generation=1, latency_ns=75, size_stats_ns=25)])))
            result = collect_tool_metrics(None, [path])
            self.assertEqual(len(result['native_costs']), 1)
            self.assertEqual(result['native_costs'][0]['save_operation']['value_ns'], 75)
            self.assertEqual(result['native_costs'][0]['collection']['value_ns'], 25)
            self.assertEqual(result['quality']['crab_native_durations']['status'], 'unavailable')
            self.assertEqual(collect_tool_metrics(None)['native_costs'], [])


if __name__ == '__main__': unittest.main()
