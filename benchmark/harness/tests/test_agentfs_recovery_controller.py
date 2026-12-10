"""Durable opaque recovery descriptors across checkpoint ACK and owner recovery."""
import base64
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from test_agentfs_evidence_controller import EvidenceKernel, m
import test_agentfs_evidence_controller as evidence_helpers


class RecoveryKernel(EvidenceKernel):
    def __init__(self):
        super().__init__()
        self.snapshots = {}
        self.capabilities = 255
        self.fail_export = False
        self.before_import = None
        self.retired = {}
        self.pending = None
        self.acked = None

    def publish(self, generation):
        self.retired = {p: r for p, r in self.records.items() if not r['routing_state']}
        self.records = {p: r for p, r in self.records.items() if r['routing_state']}
        for record in self.records.values():
            record.update(flags=128 | 256, incarnation=0, birth_scope=0,
                last_mutation_seq=0, last_producer_seq=0, last_producer_scope=0,
                first_foreign_seq=0, first_foreign_reason=0, first_foreign_writer={})
        self.snapshots[generation] = self.blob()
        self.pending = generation

    def blob(self):
        return json.dumps(dict(records=self.records, health=self.health, seq=self.seq,
                               disabled=bool(self.status & 1)), sort_keys=True).encode()

    def call(self, args, mount=None, **kwargs):
        if args[0] == 'boundary-ack':
            self.calls.append(args)
            generation = int(args[args.index('--generation') + 1])
            if generation not in (self.pending, self.acked):
                raise RuntimeError('stale boundary')
            snapshot = json.loads(self.snapshots[generation])
            self.retired.clear()
            self.pending = None
            self.acked = generation
            return dict(session_id=91, observation_epoch=1, generation=generation,
                mutation_seq=snapshot['seq'], health_seq=snapshot['health'], status=self.status)
        result = super().call(args, mount, **kwargs)
        if args[0] == 'caps':
            result['capabilities'] = self.capabilities
        if args[0] not in ('recovery-export', 'recovery-import'):
            return result
        generation = int(args[args.index('--generation') + 1])
        path = Path(args[args.index('--file') + 1])
        if self.status & 8 and not generation:
            raise RuntimeError('recovery fence prohibits live snapshot')
        if args[0] == 'recovery-export':
            if self.fail_export:
                raise RuntimeError('export failed')
            blob = self.snapshots[generation] if generation else self.blob()
            path.write_bytes(blob)
        else:
            if self.before_import:
                self.before_import()
            blob = path.read_bytes()
            expected = self.snapshots[generation] if generation else self.blob()
            if blob != expected:
                raise RuntimeError('stale or invalid negative descriptor')
            saved = json.loads(blob)
            if generation:
                self.records = saved['records']
            self.seq = saved['seq']
            self.health = saved['health']
            self.status = int(saved['disabled'])
        result.update(generation=generation, data_size=len(blob), status=self.status,
                      mutation_seq=self.seq, health_seq=self.health)
        if args[0] == 'recovery-export':
            snapshot = json.loads(blob)
            result.update(mutation_seq=snapshot['seq'], health_seq=snapshot['health'],
                          status=int(snapshot['disabled']))
        return result


class ManifestRecoveryKernel(RecoveryKernel):
    """Enforce the real epoch-local manifest table at the fake evidence ABI."""
    def __init__(self):
        super().__init__()
        self.manifests, self.next_manifest_id = {}, 0

    def restore_reset(self):
        self.epoch += 1
        self.manifests.clear()
        self.next_manifest_id = 0
        self.status |= 8

    def call(self, args, mount=None, **kwargs):
        if args[0] == 'scope-begin':
            expected = (int(args[3]), self.epoch)
            if self.manifests.get(int(args[2])) != expected:
                raise RuntimeError('scope begin references an absent/stale kernel manifest')
        negative = self.status & 1
        result = super().call(args, mount, **kwargs)
        if args[0] == 'manifest-register':
            self.next_manifest_id += 1
            result['manifest_id'] = self.next_manifest_id
            self.manifests[result['manifest_id']] = (int(args[1]), self.epoch)
        if args[0] == 'scope-begin':
            self.status |= negative
            result['status'] = self.status
        return result


class RecoveryControllerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.c = m.Controller(self.tmp.name)
        self.k = RecoveryKernel()
        self.c.session_id = 91
        self.c.observation_epoch = 1
        self.c._evidence_call = self.k.call

    def save_generation(self, generation=1):
        self.k.publish(generation)
        self.c.acknowledge(0, [], 0, generation=generation)

    def restart(self):
        c = m.Controller(self.tmp.name)
        c._evidence_call = self.k.call
        return c

    def recover(self, generation):
        self.c.begin_restore(generation)
        self.k.status = 9
        with mock.patch.object(self.c, '_policy_status', return_value=dict(
                session_id=91, policy_epoch=0, nr_rules=0, recovery_required=1)), \
             mock.patch.object(m.subprocess, 'run', return_value=mock.Mock(
                returncode=0, stdout=json.dumps(dict(session_id=91,
                    policy_epoch=1, nr_rules=0, results=[])))):
            return self.c.recover_mount('/mount', generation=generation)

    def test_restore_then_new_namespace_sets_current_manifest_before_scope_begin(self):
        self.k = ManifestRecoveryKernel()
        self.c._evidence_call = self.k.call
        old = evidence_helpers.EvidenceAdmissionTests.container_fixture(self)
        env = {'AGENTFS_EXPECTED_IMAGE_ID': 'sha256:test', 'AGENTFS_CONTROLLER_RUN_ID': 'run', 'AGENTFS_MNT': '/mount'}
        with mock.patch.dict(m.os.environ, env), mock.patch.object(self.c, '_inspect_container', return_value=old):
            self.c.register_incarnation('agent:main:main', None, 'sandbox', '/mount', '/app')
        old_authority = dict(self.c.incarnations['agent:main:main'])
        self.k.status = 1  # Retained negative obligation must survive restore.
        self.save_generation()
        self.c.begin_restore(1)
        self.k.restore_reset()
        self.assertEqual(self.k.manifests, {})
        self.c = m.Controller(self.tmp.name, proc_root=self.c.proc_root, cgroup_root=self.c.cgroup_root,
                              scope_control_root=self.c.scope_control_root)
        self.c._evidence_call = self.k.call
        with mock.patch.object(self.c, '_policy_status', return_value=dict(session_id=91, policy_epoch=0,
                                                                          nr_rules=0, recovery_required=1)), \
             mock.patch.object(m.subprocess, 'run', return_value=mock.Mock(returncode=0,
                 stdout=json.dumps(dict(session_id=91, policy_epoch=1, nr_rules=0, results=[])))):
            self.c.recover_mount('/mount', generation=1)
        self.assertEqual(self.c.observation_epoch, 2)
        self.assertEqual(self.k.manifests, {})
        self.assertTrue(self.c.admission_disabled)
        fresh = json.loads(json.dumps(old))
        fresh['Id'] = 'native-fresh-container'
        fresh['Config']['Labels']['openclaw.sessionKey'] = 'agent:main:main:recovery-fresh'
        offset = len(self.k.calls)
        with mock.patch.dict(m.os.environ, env), mock.patch.object(self.c, '_inspect_container', return_value=fresh):
            result = self.c.register_incarnation('agent:main:main:recovery-fresh', None, 'new-sandbox', '/mount', '/app')
            selected = self.c.revalidate_incarnation('agent:main:main:recovery-fresh', 'new-sandbox', '/mount', '/app')
            with mock.patch.object(self.c, '_start_attach_worker'), \
                 mock.patch.object(m.subprocess, 'run', return_value=mock.Mock(returncode=0,
                     stdout=json.dumps(dict(session_id=91, policy_epoch=1, nr_rules=0, recovery_required=0)))):
                started = self.c.observe_tool_start('continued', 'exec', {'command': 'make'}, '/mount', '/app',
                    'new-sandbox', session_id='agent:main:main:recovery-fresh', incarnation_selection=selected)
        self.assertTrue(started['ok'], started)
        calls = self.k.calls[offset:]
        register_index = next(i for i, row in enumerate(calls) if row[0] == 'manifest-register')
        begin_index = next(i for i, row in enumerate(calls) if row[0] == 'scope-begin')
        self.assertLess(register_index, begin_index)
        self.assertEqual(sum(row[0] == 'manifest-register' for row in calls), 1)
        self.assertEqual(result['manifest_version'], old_authority['manifest_version'] + 1)
        current = self.c.incarnations['agent:main:main:recovery-fresh']
        self.assertEqual(current['manifest_session_id'], 91)
        self.assertEqual(current['manifest_observation_epoch'], 2)
        self.assertEqual(self.k.manifests[current['manifest_id']], (current['manifest_version'], 2))
        self.assertEqual(self.c.incarnations['agent:main:main']['container_id'], old_authority['container_id'])
        self.assertFalse(self.c.incarnations['agent:main:main']['validated'])
        self.assertTrue(self.c.admission_disabled)

    def test_cold_same_namespace_revalidation_reregisters_without_changing_incarnation(self):
        self.k = ManifestRecoveryKernel()
        self.c._evidence_call = self.k.call
        container = evidence_helpers.EvidenceAdmissionTests.container_fixture(self)
        env = {'AGENTFS_EXPECTED_IMAGE_ID': 'sha256:test', 'AGENTFS_CONTROLLER_RUN_ID': 'run'}
        with mock.patch.dict(m.os.environ, env), mock.patch.object(self.c, '_inspect_container', return_value=container):
            old = self.c.register_incarnation('agent:main:main', None, 'sandbox', '/mount', '/app')
        self.c = m.Controller(self.tmp.name, proc_root=self.c.proc_root, cgroup_root=self.c.cgroup_root,
                              scope_control_root=self.c.scope_control_root)
        self.c._evidence_call = self.k.call
        offset = len(self.k.calls)
        with mock.patch.dict(m.os.environ, env), mock.patch.object(self.c, '_inspect_container', return_value=container):
            selected = self.c.revalidate_incarnation('agent:main:main', 'sandbox', '/mount', '/app')
        self.assertFalse(selected['persistent_only'])
        self.assertEqual(selected['incarnation_id'], old['incarnation_id'])
        self.assertGreater(selected['manifest_version'], old['manifest_version'])
        self.assertEqual(sum(row[0] == 'manifest-register' for row in self.k.calls[offset:]), 1)
        self.assertEqual(self.c.incarnations['agent:main:main']['manifest_observation_epoch'], self.k.epoch)

    def restore_retired_optional_interval(self):
        # A completed interval may retain M=4 after retiring every optional
        # record. Generation import returns that attested M with no new write.
        self.k.seq = 4
        self.k.status = 1
        self.c.cursor = self.c.confirmed_cursor = 4
        self.save_generation()
        self.k.epoch = 2
        self.recover(1)

    def current_policy(self):
        return mock.patch.object(m.subprocess, 'run', return_value=mock.Mock(returncode=0,
            stdout=json.dumps(dict(session_id=91, policy_epoch=1, nr_rules=0, recovery_required=0))))

    def test_generation_import_baseline_allows_readonly_reconcile_without_optional_records(self):
        self.restore_retired_optional_interval()
        self.assertEqual(self.k.records, {})
        self.assertEqual(self.c.cursor, 4)
        self.assertEqual(self.c.confirmed_cursor, 0)
        self.assertEqual(self.c.restored_mutation_baseline,
                         dict(generation=1, session_id=91, observation_epoch=2, mutation_seq=4))
        with self.current_policy():
            result = self.c.checkpoint_reconcile('/mount')
        self.assertEqual(result['mutation_seq'], 4)
        self.assertTrue(self.c.admission_disabled)  # Imported negative is preserved.
        self.assertEqual(self.c.pending_delta(), [])

    def test_restored_baseline_cannot_cross_binding_or_new_restore_fence(self):
        self.restore_retired_optional_interval()
        caps = dict(session_id=91, observation_epoch=2, mutation_seq=4)
        for change in ({'session_id': 92}, {'observation_epoch': 3}, {'mutation_seq': 3}):
            self.c.cursor = 0
            self.assertFalse(self.c._apply_restored_baseline({**caps, **change}))
            self.assertEqual(self.c.cursor, 0)
        self.c.pending_restore_generation = 2
        self.assertFalse(self.c._apply_restored_baseline(caps))
        self.c.pending_restore_generation = None
        self.c.recovery_required = True
        self.assertFalse(self.c._apply_restored_baseline(caps))
        self.c.recovery_required = False
        self.assertTrue(self.c._apply_restored_baseline(caps))
        self.c.begin_restore(1)
        self.assertIsNone(self.c.restored_mutation_baseline)

    def test_restored_baseline_never_hides_a_later_unconsumed_mutation_gap(self):
        self.restore_retired_optional_interval()
        self.k.seq = 5
        self.c.ensure_evidence('/mount')
        self.assertEqual(self.c.cursor, 4)
        with self.current_policy(), self.assertRaisesRegex(RuntimeError, 'evidence gap'):
            self.c.checkpoint_reconcile('/mount')

    def test_live_generation_zero_import_never_creates_or_advances_baseline(self):
        self.c._save()
        self.k.seq = 4
        loaded = self.restart()
        loaded.ensure_evidence('/mount')
        self.assertEqual(loaded.cursor, 0)
        self.assertIsNone(loaded.restored_mutation_baseline)

    def test_fsynced_baseline_receipt_recovers_ioctl_success_state_save_crash(self):
        self.k.seq = 4
        self.c.cursor = self.c.confirmed_cursor = 4
        self.save_generation()
        self.k.epoch = 2
        original = self.c._save
        def crash_after_import(*args, **kwargs):
            if self.c.restored_mutation_baseline is not None:
                raise OSError('state fsync fixture')
            original(*args, **kwargs)
        with mock.patch.object(self.c, '_save', side_effect=crash_after_import), self.assertRaises(OSError):
            self.recover(1)
        loaded = self.restart()
        self.assertEqual(loaded.cursor, 0)  # Journal alone is not kernel binding proof.
        self.assertIsNotNone(loaded.restored_mutation_baseline)
        loaded.ensure_evidence('/mount')
        self.assertEqual(loaded.cursor, 4)
        self.assertEqual(loaded.confirmed_cursor, 0)
        imports = [row for row in self.k.calls if row[0] == 'recovery-import']
        self.assertEqual(sum(row[row.index('--generation') + 1] == '1' for row in imports), 1)

    def test_ack_requires_fsynced_generation_kernel_blob(self):
        self.k.publish(1)
        self.c.sealed_scope = dict(scope_id=1, writer_policy_version=1)
        original = self.k.call
        flushed = []
        fsync = self.c._fsync_directory
        def directory_sync(path):
            fsync(path)
            flushed.append(path)
        def boundary(args, *a, **kw):
            if args[0] == 'boundary-ack':
                manifest = json.loads((Path(self.tmp.name) / 'generations/1.json').read_text())
                descriptor = manifest.get('kernel_recovery_descriptor')
                self.assertIsNotNone(descriptor, 'ACK must follow durable kernel descriptor export')
                self.assertEqual(base64.b64decode(descriptor['blob_base64']), self.k.snapshots[1])
                self.assertIn(Path(self.tmp.name) / 'generations', flushed)
            return original(args, *a, **kw)
        self.c._evidence_call = boundary
        self.c._fsync_directory = directory_sync
        self.c.acknowledge(0, [], 0, generation=1)

    def test_export_failure_blocks_ack_and_generation_publication(self):
        self.k.fail_export = True
        self.c.sealed_scope = dict(scope_id=1, writer_policy_version=1)
        with self.assertRaisesRegex(RuntimeError, 'export failed'):
            self.c.acknowledge(0, [], 0, generation=1)
        self.assertIsNotNone(self.c.sealed_scope)
        self.assertFalse((Path(self.tmp.name) / 'generations/1.json').exists())

    def test_selected_generation_discards_future_negative_state_and_resumes(self):
        self.k.mutate('old', producer=False, absent=True)
        self.c.roots['old'] = m.RootState('old', tainted=True)
        self.save_generation()
        self.k.mutate('future', producer=False)
        self.c.roots['future'] = m.RootState('future', tainted=True)
        self.recover(1)
        self.assertFalse(self.c.admission_disabled)
        self.assertEqual(self.c.roots, {})
        self.assertEqual(self.k.records, {})
        self.c.ensure_evidence('/mount')
        self.assertFalse(self.c.admission_disabled)

    def test_missing_or_corrupt_generation_descriptor_stays_pin_only_after_restart(self):
        self.save_generation()
        path = Path(self.tmp.name) / 'generations/1.json'
        original = json.loads(path.read_text())
        for descriptor in (None, {'generation': 1, 'blob_base64': '!!!'},
                       {'generation': 2, 'blob_base64': 'e30='}):
            with self.subTest(descriptor=descriptor):
                path.write_text(json.dumps({**original, 'kernel_recovery_descriptor': descriptor}))
                self.recover(1)
                self.assertTrue(self.c.admission_disabled)
                self.k.status = 0  # Even an apparently clean CAPS cannot replace G.
                loaded = self.restart()
                loaded.ensure_evidence('/mount')
                self.assertTrue(loaded.admission_disabled)
                self.assertFalse(any(args[0] == 'recovery-export' and
                    args[args.index('--generation') + 1] == '0' for args in self.k.calls))

    def test_live_restart_persists_current_taint_before_import(self):
        self.c._save()
        self.k.mutate('newer', producer=False)
        loaded = self.restart()
        def check_durable():
            state = json.loads(loaded.state_file.read_text())
            descriptor = state.get('live_kernel_recovery_descriptor')
            self.assertIsNotNone(descriptor, 'live import must follow durable export')
            self.assertEqual(base64.b64decode(descriptor['blob_base64']), self.k.blob())
        self.k.before_import = check_durable
        loaded.ensure_evidence('/mount')
        self.assertFalse(loaded.admission_disabled)
        self.assertIn('newer', self.k.records)

    def test_intervening_mutation_or_health_loss_rejects_live_import(self):
        self.c._save()
        for change in ('mutation', 'health'):
            with self.subTest(change=change):
                loaded = self.restart()
                self.k.before_import = (lambda: self.k.mutate('race', producer=False)) if change == 'mutation' else self.lose_health
                loaded.ensure_evidence('/mount')
                self.assertTrue(loaded.admission_disabled)

    def lose_health(self):
        self.k.health += 1

    def test_absent_recovery_capability_keeps_restart_fenced(self):
        self.c._save()
        self.k.capabilities = 15
        loaded = self.restart()
        with self.assertRaisesRegex(RuntimeError,
                                    'current exception evidence ABI'):
            loaded.ensure_evidence('/mount')
        self.assertTrue(loaded.admission_disabled)

    def test_stale_persisted_live_snapshot_is_not_refreshed_after_crash(self):
        self.c._save()
        loaded = self.restart()
        self.k.before_import = lambda: self.k.mutate('raced', producer=False)
        loaded.ensure_evidence('/mount')
        self.k.before_import = None
        again = self.restart()
        again.ensure_evidence('/mount')
        self.assertTrue(again.admission_disabled)
        self.assertIn('raced', self.k.records)
        self.assertEqual(len([a for a in self.k.calls if a[0] == 'recovery-export']), 1)

    def test_valid_live_import_does_not_clear_controller_evidence_loss(self):
        self.c._invalidate_admission()
        self.c._save()
        loaded = self.restart()
        loaded.ensure_evidence('/mount')
        self.assertTrue(loaded.admission_disabled)

    def test_selected_generation_replaces_future_controller_evidence_loss(self):
        self.save_generation()
        self.c._invalidate_admission()
        self.recover(1)
        self.assertFalse(self.c.admission_disabled)

    def test_corrupt_opaque_bytes_do_not_block_routing_preservation(self):
        self.save_generation()
        path = Path(self.tmp.name) / 'generations/1.json'
        manifest = json.loads(path.read_text())
        descriptor = manifest['kernel_recovery_descriptor']
        blob = base64.b64decode(descriptor['blob_base64'])
        descriptor['blob_base64'] = base64.b64encode(b'x' + blob[1:]).decode()
        path.write_text(json.dumps(manifest))
        result = self.recover(1)
        self.assertTrue(result['recovered'])
        self.assertFalse(self.c.recovery_required)
        self.assertTrue(self.c.admission_disabled)

    def test_routing_recovery_journal_replay_restores_routes_without_old_negatives(self):
        self.c.roots['old'] = m.RootState('old', tainted=True, first_foreign_seq=3)
        self.save_generation()
        self.c.roots['future'] = m.RootState('future', tainted=True)
        self.c._save()
        self.c._journal('routing-recovery', session_id=91, epoch=1, generation=1,
                        committed_routes=[], retry_pins=[])
        loaded = self.restart()
        self.assertEqual(loaded.observation_epoch, 0)
        self.assertEqual(loaded.roots, {})
        loaded.ensure_evidence('/mount')
        self.assertFalse(loaded.admission_disabled)

    def test_generation_retry_fsyncs_manifest_directory_before_ack(self):
        self.save_generation()
        self.c.sealed_scope = dict(scope_id=1, writer_policy_version=1)
        sync = self.c._fsync_directory
        flushed = []
        def directory_sync(path):
            sync(path)
            flushed.append(path)
        original = self.k.call
        def boundary(args, *a, **kw):
            if args[0] == 'boundary-ack':
                self.assertIn(Path(self.tmp.name) / 'generations', flushed)
            return original(args, *a, **kw)
        self.c._fsync_directory = directory_sync
        self.c._evidence_call = boundary
        self.c.acknowledge(0, [], 0, generation=1)

    def test_unbound_restore_reset_never_uses_fresh_live_export(self):
        self.c.reset_session()
        loaded = self.restart()
        loaded.session_id = 91
        loaded.ensure_evidence('/mount')
        self.assertTrue(loaded.admission_disabled)
        self.assertFalse(any(a[0] == 'recovery-export' for a in self.k.calls))

    def test_imported_record_identities_are_refreshed_before_pending_pin(self):
        record = self.k.mutate('owned', producer=False)
        record['physical_owner'] = 2
        record['routing_state'] = 1
        self.c.consume_summaries([record])
        self.c._save()
        loaded = self.restart()
        original = self.k.call
        def kernel_import(args, *a, **kw):
            result = original(args, *a, **kw)
            if args[0] == 'recovery-import':
                self.k.health += 1
                self.k.records['owned']['root_id'] = 101
                self.k.records['owned']['health_seq'] = self.k.health
                result['health_seq'] = self.k.health
            return result
        loaded._evidence_call = kernel_import
        loaded.ensure_evidence('/mount')
        loaded.ensure_mount_session = lambda mount: True
        loaded._policy_status = lambda mount: dict(session_id=91, policy_epoch=0,
                                                   nr_rules=1, recovery_required=0)
        loaded.checkpoint_reconcile('/mount')
        self.assertEqual(loaded.pending_delta()[0]['expected_root_id'], 101)

    def test_retained_generation_retry_rejects_inconsistent_snapshot_metadata(self):
        self.save_generation()
        path = Path(self.tmp.name) / 'generations/1.json'
        original = path.read_bytes()
        call = self.k.call
        def inconsistent_snapshot(args, *a, **kw):
            result = call(args, *a, **kw)
            if args[0] == 'recovery-export':
                result['health_seq'] += 1
            return result
        self.c._evidence_call = inconsistent_snapshot
        with self.assertRaisesRegex(ValueError, 'generation.*different'):
            self.c.acknowledge(0, [], 0, generation=1)
        self.assertEqual(path.read_bytes(), original)

    @unittest.skipUnless(sys.platform.startswith('linux'), 'real ioctl CLI requires Linux headers')
    def test_route_only_descriptor_uses_real_cli_routing_parser(self):
        cli = Path(self.tmp.name) / 'agentfs-policy'
        source = Path(__file__).resolve().parents[3] / 'agentfs/tools/agentfs-policy.c'
        subprocess.run(['cc', '-O0', '-o', str(cli), str(source)], check=True,
                       capture_output=True, text=True)
        for index in range(20):
            self.k.mutate(f'old-{index}', producer=False)
        self.c._committed_routes['keep'] = dict(operation='pin', owner='upper',
            path='keep', request_id='0000000000000001', scope='subtree')
        self.save_generation()
        manifest = json.loads((Path(self.tmp.name) / 'generations/1.json').read_text())
        self.assertLess(len(manifest['kernel_recovery_descriptor']['blob_base64']), 4096)
        self.assertNotIn('negative_ledger', manifest)
        self.c.begin_restore(1)
        self.k.status = 9
        run = subprocess.run
        def routing_call(args, **kwargs):
            parsed = run([str(cli), *args[1:], '--dry-run'], capture_output=True, text=True)
            self.assertEqual(parsed.returncode, 0, parsed.stderr)
            entries = json.loads(parsed.stdout)['entries']
            self.assertEqual([(r['path'], r['pinned']) for r in entries], [('keep', True)])
            emitted = json.loads(Path(args[args.index('--manifest') + 1]).read_text())
            self.assertEqual(set(emitted), {'session_id', 'epoch', 'committed_routes',
                                           'unresolved_intents'})
            return subprocess.CompletedProcess(args, 0, json.dumps(dict(
                session_id=91, policy_epoch=1, nr_rules=1,
                results=[dict(path='keep', result='installed', physical_owner='upper')])), '')
        with mock.patch.object(self.c, '_policy_status', return_value=dict(
                session_id=91, policy_epoch=0, nr_rules=0, recovery_required=1)), \
             mock.patch.object(m.subprocess, 'run', side_effect=routing_call):
            self.c.recover_mount('/mount', generation=1)
        self.assertFalse(self.c.admission_disabled)
        self.assertEqual(self.k.records, {})
