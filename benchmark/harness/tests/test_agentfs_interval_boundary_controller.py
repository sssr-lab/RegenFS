"""Generation boundaries retire evidence without laundering a live interval."""
import json
import tempfile
import unittest
from unittest import mock
from pathlib import Path

from test_agentfs_recovery_controller import RecoveryKernel, m


class IntervalKernel(RecoveryKernel):
    def __init__(self):
        super().__init__()
        self.capabilities = 255
        self.fail_boundary = False
        self.fail_evidence = False
        self.after_boundary = None

    def call(self, args, mount=None, **kwargs):
        if args[0] == 'boundary-ack':
            if self.fail_boundary:
                raise RuntimeError('boundary ACK failed')
            result = super().call(args, mount, **kwargs)
            if self.after_boundary:
                self.after_boundary()
            return result
        if args[0] == 'evidence' and self.fail_evidence:
            raise RuntimeError('evidence unavailable')
        return super().call(args, mount, **kwargs)


class IntervalBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.c = m.Controller(self.tmp.name)
        self.c.session_id = 91
        self.c.observation_epoch = 1
        self.k = IntervalKernel()
        self.c._evidence_call = self.k.call

    def negative(self, path='old', *, owned=False):
        record = self.k.mutate(path, producer=False, absent=True)
        if owned:
            record.update(routing_state=1, physical_owner=2)
            self.c._committed_routes[path] = dict(operation='add', owner='sidecar',
                path=path, scope='file', request_id='0000000000000001')
        self.c.consume_summaries([record])

    def save(self, generation=1):
        self.k.publish(generation)
        self.c.acknowledge(0, [], self.c.cursor, generation=generation)

    def restart(self):
        loaded = m.Controller(self.tmp.name)
        loaded._evidence_call = self.k.call
        return loaded

    def test_boundary_without_scope_discards_optional_history(self):
        self.negative()
        self.save()
        self.assertEqual(self.c.roots, {})
        self.assertEqual(self.k.retired, {})
        manifest = json.loads((self.c.state_dir / 'generations/1.json').read_text())
        self.assertNotIn('negative_ledger', manifest)
        self.assertEqual(manifest['v'], 3)

    def test_failed_boundary_keeps_history_and_durable_retry(self):
        self.negative()
        self.k.fail_boundary = True
        with self.assertRaisesRegex(RuntimeError, 'boundary ACK failed'):
            self.save()
        self.assertTrue(self.c.roots['old'].tainted)
        self.assertEqual(self.restart().pending_boundary_generation, 1)
        self.k.fail_boundary = False
        loaded = self.restart()
        loaded.ensure_evidence('/mount')
        self.assertEqual(loaded.roots, {})
        self.assertIsNone(loaded.pending_boundary_generation)

    def test_late_negative_survives_ack_and_forces_pin(self):
        self.negative('owned', owned=True)
        # A valid completed ADD is clean at publication; the foreign event
        # below is deliberately in the following interval.
        self.k.records['owned']['flags'] = 128 | 256
        self.k.publish(1)
        self.k.mutate('owned', producer=False)
        self.k.mutate('late', producer=False)
        self.c.acknowledge(0, [], self.c.cursor, generation=1)
        self.assertTrue(self.c.roots['owned'].tainted)
        self.assertTrue(self.c.roots['late'].tainted)
        self.assertEqual([(d['operation'], d['path']) for d in self.c.pending_delta()],
                         [('pin', 'owned')])

    def test_clean_protected_baseline_loses_old_taint_and_identity(self):
        self.negative('pinned', owned=True)
        self.c._committed_routes['pinned'].update(operation='pin', owner='upper')
        self.k.records['pinned'].update(routing_state=2, physical_owner=1)
        self.save()
        state = self.c.roots['pinned']
        self.assertFalse(state.tainted)
        self.assertEqual(state.first_foreign_seq, 0)
        self.assertEqual(state.summary_seq, 0)
        self.assertEqual(state.incarnation, 0)
        self.assertEqual(self.c.pending_delta(), [])

    def test_refresh_failure_keeps_boundary_pending_and_cannot_erase_history(self):
        self.negative()
        self.k.fail_evidence = True
        with self.assertRaisesRegex(RuntimeError, 'boundary evidence'):
            self.save()
        loaded = self.restart()
        self.assertEqual(loaded.pending_boundary_generation, 1)
        self.k.fail_evidence = False
        self.k.mutate('late', producer=False)
        loaded.ensure_evidence('/mount')
        self.assertTrue(loaded.roots['late'].tainted)
        self.assertNotIn('old', loaded.roots)

    def test_scope_ack_failure_retries_boundary_without_losing_late_event(self):
        self.begin(1)
        self.negative()
        self.c.observe_tool_end('1', True)
        self.k.publish(1)
        self.k.mutate('late', producer=False)
        original = self.k.call
        def fail_scope_ack(args, *a, **kw):
            if args[0] == 'writer-scope-ack':
                raise RuntimeError('scope ACK failed')
            return original(args, *a, **kw)
        self.c._evidence_call = fail_scope_ack
        with self.assertRaisesRegex(RuntimeError, 'scope ACK failed'):
            self.c.acknowledge(0, [], self.c.cursor, generation=1)
        self.assertTrue(self.c.roots['old'].tainted)
        loaded = self.restart()
        loaded.ensure_evidence('/mount')
        self.assertNotIn('old', loaded.roots)
        self.assertTrue(loaded.roots['late'].tainted)
        self.assertEqual(loaded.confirmed_cursor, 1)
        self.assertEqual(loaded.cursor, 2)
        self.assertIsNone(loaded.sealed_scope)

    def test_foreign_deletion_pins_owned_path_but_only_rejects_unowned_path(self):
        self.negative('candidate')
        self.negative('owned', owned=True)
        self.assertEqual([(d['operation'], d['path']) for d in self.c.pending_delta()],
                         [('pin', 'owned')])
        self.assertEqual(self.c.roots['owned'].presence, 2)
        self.assertTrue(self.c.roots['candidate'].tainted)

    def test_generation_retry_uses_cut_health_with_late_gap(self):
        self.negative()
        self.k.publish(1)
        self.k.fail_boundary = True
        with self.assertRaises(RuntimeError):
            self.c.acknowledge(0, [], self.c.cursor, generation=1)
        self.k.health += 1
        self.k.status |= 1
        self.k.fail_boundary = False
        self.c.acknowledge(0, [], self.c.cursor, generation=1)
        manifest = json.loads((self.c.state_dir / 'generations/1.json').read_text())
        self.assertEqual(manifest['health_seq'], 1)
        self.assertTrue(self.c.admission_disabled)

    def test_scope_ack_alone_keeps_same_interval_rejection(self):
        self.negative()
        self.c.sealed_scope = dict(scope_id=1, writer_policy_version=1)
        self.k.status |= 4
        self.c.acknowledge(0, [], self.c.cursor)
        self.assertTrue(self.c.roots['old'].tainted)
        self.assertFalse(any(a[0] == 'boundary-ack' for a in self.k.calls))

    def begin(self, scope):
        response = self.k.call(['writer-scope-begin', str(scope), '1'])
        self.k.version = self.c.writer_policy_version = 1
        self.c._write_observation(str(scope), dict(call_id=str(scope), scope_id=scope,
            writer_policy_version=1, baseline=response['baseline'], health_seq=self.k.health,
            session_id=91, observation_epoch=1, kernel_scope_started=True,
            scope_external=True, roots=[], root_scopes={}))

    def test_new_birth_after_deletion_checkpoint_can_be_admitted(self):
        self.negative('rebuilt')
        self.save()
        self.begin(2)
        self.k.mutate('rebuilt')
        result = self.c.observe_tool_end('2', True)
        self.assertEqual([r['path'] for r in result['candidates']], ['rebuilt'])

    def test_in_place_existing_object_after_boundary_stays_persistent(self):
        self.negative('existing')
        self.save()
        self.begin(2)
        record = self.k.mutate('existing')
        # The kernel does not manufacture birth for an existing object whose
        # optional record was retired. This is the exported unknown-history case.
        record.update(flags=4, birth_scope=0)
        self.assertEqual(self.c.observe_tool_end('2', True)['candidates'], [])

    def test_pin_is_not_re_admitted_after_boundary(self):
        self.negative('keep', owned=True)
        self.c._committed_routes['keep'].update(operation='pin', owner='upper')
        self.k.records['keep'].update(routing_state=2, physical_owner=1)
        self.save()
        self.begin(2)
        self.k.mutate('keep')
        self.assertEqual(self.c.observe_tool_end('2', True)['candidates'], [])
        self.assertEqual(self.c.pending_delta(), [])

    def test_new_candidate_under_completed_subtree_pin_is_not_eligible(self):
        self.negative('keep', owned=True)
        self.c._committed_routes['keep'].update(operation='pin', owner='upper', scope='subtree')
        self.k.records['keep'].update(routing_state=2, physical_owner=1, type=2)
        self.save()
        self.begin(2)
        self.k.mutate('keep/child')
        self.assertEqual(self.c.observe_tool_end('2', True)['candidates'], [])

    def test_pending_journal_replays_if_state_save_did_not_complete(self):
        self.negative()
        self.k.publish(1)
        with mock.patch.object(self.c, '_save', side_effect=OSError('state fsync')):
            with self.assertRaises(OSError):
                self.c.acknowledge(0, [], self.c.cursor, generation=1)
        loaded = self.restart()
        self.assertEqual(loaded.pending_boundary_generation, 1)
        loaded.ensure_evidence('/mount')
        self.assertEqual(loaded.roots, {})

    def test_historical_restore_journal_does_not_clear_new_pending_boundary(self):
        self.c.reset_session()
        self.c.session_id = 91
        self.c.observation_epoch = 1
        self.negative()
        self.k.fail_boundary = True
        with self.assertRaises(RuntimeError):
            self.save()
        self.assertEqual(self.restart().pending_boundary_generation, 1)

    def test_manifest_directory_failure_never_acknowledges_boundary(self):
        self.negative()
        self.k.publish(1)
        with mock.patch.object(self.c, '_fsync_directory', side_effect=OSError('manifest fsync')):
            with self.assertRaises(OSError):
                self.c.acknowledge(0, [], self.c.cursor, generation=1)
        self.assertFalse(any(a[0] == 'boundary-ack' for a in self.k.calls))
        self.assertTrue(self.c.roots['old'].tainted)

    def test_boundary_response_must_match_durable_cut(self):
        self.negative()
        self.k.publish(1)
        original = self.k.call
        def wrong_cut(args, *a, **kw):
            result = original(args, *a, **kw)
            if args[0] == 'boundary-ack':
                result['mutation_seq'] += 1
            return result
        self.c._evidence_call = wrong_cut
        with self.assertRaisesRegex(ValueError, 'durable generation'):
            self.c.acknowledge(0, [], self.c.cursor, generation=1)
        self.assertTrue(self.c.roots['old'].tainted)
        self.assertEqual(self.c.pending_boundary_generation, 1)

    def test_mid_interval_restart_retains_controller_and_kernel_negative(self):
        self.negative()
        loaded = self.restart()
        loaded.ensure_evidence('/mount')
        self.assertTrue(loaded.roots['old'].tainted)
        self.assertTrue(self.k.records['old']['flags'] & 3)


if __name__ == '__main__':
    unittest.main()
