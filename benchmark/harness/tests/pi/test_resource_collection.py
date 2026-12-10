"""Resource integration contracts; fake counters never qualify native metrics."""
import copy
import hashlib
import json
import subprocess
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from events import EventLog
import resource_collection
from resource_collection import TaskResources


ROOT = Path(__file__).resolve().parents[4]


class CollectorContractTests(unittest.TestCase):
    def test_storage_configuration_retains_profiles_without_build_identity_bundle(self):
        from resource_collection import TrialResources
        with tempfile.TemporaryDirectory() as temporary:
            output=Path(temporary);live=output/'live';live.mkdir()
            events=EventLog(output/'events.jsonl',{})
            config=dict(source_policy='patched',patched=['repair.patch'],build_profile='ebpf-on',ebpf=True)
            driver=SimpleNamespace(build_configuration=config,setup_receipt=dict(binary_sha256='obsolete',source_tree='obsolete'),
                storage_layout=lambda:dict(logical_roots=[live],allocated_roots=[live],no_history=True,isolated_domain=True))
            collector=TrialResources(ROOT,output,events,system='Darwin',method='contextfs',interval_sec=60)
            try:
                collector.begin_storage(driver,worker=SimpleNamespace(),workspace=live,spec={},
                    manifest=dict(source_policy='patched',patched=['repair.patch'],method_build_identity='obsolete'))
                actual=collector.storage_identity
                self.assertNotIn('method_build',actual);self.assertNotIn('method_build_identity',actual)
                self.assertEqual(actual['actual_configuration'],dict(build_profile='ebpf-on',ebpf=True))
                self.assertEqual(actual['source_policy'],'patched');self.assertEqual(actual['patched'],['repair.patch'])
            finally: collector.end()

    def test_zfs_boundary_sync_gets_the_preparation_bound(self):
        # W4a timing row 14 (CRAB x ripgrep, slow disk): the begin `zpool
        # sync` wrote back the rootfs preparation had just copied for more than a
        # fixed 120 s, and the row lost per_run_growth. The
        # collector gives the boundary sync the preparation bound instead.
        sys.path.insert(0,str(ROOT/'benchmark/harness/trace'))
        import storage_metrics
        import worker_client
        from resource_collection import TrialResources
        calls=[]
        def slow_sync(args,**kwargs):
            if list(args[:2])==['zpool','sync']:
                calls.append(kwargs['timeout'])
                if kwargs['timeout']<130:  # this sync takes 130 s
                    raise subprocess.TimeoutExpired(args,kwargs['timeout'])
                return subprocess.CompletedProcess(args,0,'')
            return subprocess.CompletedProcess(args,0,''.join(name+'\t7\n' for name in storage_metrics.ZFS_PROPERTIES))
        original=storage_metrics.StorageSampler
        with tempfile.TemporaryDirectory() as temporary:
            output=Path(temporary);live=output/'live';live.mkdir()
            events=EventLog(output/'events.jsonl',{})
            driver=SimpleNamespace(build_configuration={},setup_receipt={},
                storage_layout=lambda:dict(logical_roots=[live],allocated_roots=[live],no_history=True,isolated_domain=True,zfs_dataset='pool/run'))
            collector=TrialResources(ROOT,output,events,system='Darwin',method='crab',interval_sec=60)
            try:
                with patch('storage_metrics.StorageSampler',side_effect=lambda *a,**k:original(*a,**dict(k,zfs_runner=slow_sync))):
                    collector.begin_storage(driver,worker=SimpleNamespace(),workspace=live,spec={},manifest={})
                used=collector.storage_sampler.initial['zfs']['properties']['used']
                self.assertEqual((used['status'],used['value']),('ok',7),used.get('reason'))
                self.assertEqual(calls,[worker_client.READINESS_TIMEOUT_S])
            finally: collector.end()

    def test_every_method_begin_flushes_its_storage_under_the_zpool_sync_bound_and_records_configuration(self):
        # Only CRAB's begin boundary flushed (zpool sync); the ext4 methods' copied
        # task trees were written back inside their measured tools. The collector
        # now asks every method's begin for a syncfs of its own filesystems, under
        # the same preparation bound, and for its read-only storage configuration.
        sys.path.insert(0,str(ROOT/'benchmark/harness/trace'))
        import storage_metrics
        import worker_client
        from resource_collection import TrialResources
        original=storage_metrics.StorageSampler
        for method,dataset in (('nocp',None),('branchfs',None),('crab','pool/run')):
            calls=[]
            def storage(args,**kwargs):
                calls.append((list(args),kwargs['timeout']))
                if list(args[:2])==['zfs','get']:
                    return subprocess.CompletedProcess(args,0,''.join(name+'\tx\tlocal\n' for name in storage_metrics.ZFS_CONFIGURATION_PROPERTIES))
                if list(args[:2])==['zpool','get']:
                    return subprocess.CompletedProcess(args,0,'ashift\t12\tlocal\n')
                return subprocess.CompletedProcess(args,0,'')
            def counters(args,**kwargs):
                return subprocess.CompletedProcess(args,0,''.join(name+'\t7\n' for name in storage_metrics.ZFS_PROPERTIES))
            with self.subTest(method=method),tempfile.TemporaryDirectory() as temporary:
                output=Path(temporary);live=output/'live';live.mkdir()
                events=EventLog(output/'events.jsonl',{})
                layout=dict(logical_roots=[live],allocated_roots=[live],no_history=True,isolated_domain=True,
                            **({'zfs_dataset':dataset} if dataset else {}))
                driver=SimpleNamespace(build_configuration={},setup_receipt={},storage_layout=lambda:layout)
                collector=TrialResources(ROOT,output,events,system='Darwin',method=method,interval_sec=60)
                try:
                    with patch('storage_metrics.StorageSampler',side_effect=lambda *a,**k:original(*a,**dict(k,zfs_runner=counters,storage_runner=storage))):
                        collector.begin_storage(driver,worker=SimpleNamespace(),workspace=live,spec={},manifest={})
                    initial=collector.storage_sampler.initial
                finally: collector.end()
                flush=initial['storage_flush']
                self.assertEqual(flush['bound_s'],worker_client.READINESS_TIMEOUT_S)
                synced=[(command,timeout) for command,timeout in calls if command[0]=='sync']
                self.assertEqual([command for command,_ in synced],[['sync','--file-system',str(live)]])
                self.assertTrue(0<synced[0][1]<=worker_client.READINESS_TIMEOUT_S)
                self.assertEqual(flush['status'],'ok')
                configuration=initial['storage_configuration']
                self.assertEqual(configuration['filesystems'][0]['device'],live.stat().st_dev)
                self.assertEqual('zfs' in configuration,dataset is not None)
                if dataset:
                    self.assertEqual(initial['zfs']['pool_sync']['bound_s'],worker_client.READINESS_TIMEOUT_S)
                    self.assertEqual(configuration['zfs']['pool_properties']['values'],dict(ashift='12'))

    def test_production_boundary_storage_walks_output_only_for_disk_check_and_reads_cas_graph_at_end(self):
        sys.path.insert(0,str(ROOT/'benchmark/harness/trace'))
        import storage_metrics
        import methods.contextfs as contextfs_module
        from methods.contextfs import ContextFS
        with tempfile.TemporaryDirectory() as temporary:
            output=Path(temporary);context=object.__new__(ContextFS);context.session_points=[]
            context.mount=output/'live';context.source=output/'source';context.store=output/'store';context.state=output/'state'
            for path in (context.mount,context.source,context.store,context.state):path.mkdir()
            (context.mount/'task').write_bytes(b'task');(context.source/'seed').write_bytes(b'seed')
            commit='a'*64;artifact=context.store/'objects/aa'/commit;artifact.parent.mkdir(parents=True);artifact.write_bytes(b'not graph-validated')
            empty=context.store/'objects/cc'/('c'*64);empty.parent.mkdir();empty.write_bytes(b'')
            indirect=context.store/'objects/dd'/('d'*64);indirect.parent.mkdir();indirect.symlink_to(artifact)
            points=context.state/'pi-agentvfs-rewind';points.mkdir()
            (points/'checkpoints-one.json').write_text(json.dumps({'checkpoints':[{'id':'one','commitHash':commit,'timestamp':123},
                {'id':'missing','commitHash':'b'*64,'timestamp':124},
                {'id':'empty','commitHash':'c'*64,'timestamp':125},{'id':'indirect','commitHash':'d'*64,'timestamp':126}]}))
            candidate=output/'pregrade-seal/candidate';candidate.mkdir(parents=True);(candidate/'payload').write_bytes(b'not storage')
            scorer=output/'official-score';scorer.mkdir();(scorer/'private-marker').write_bytes(b'not storage')
            sessions=output/'sessions';sessions.mkdir();(sessions/'goal.jsonl').write_bytes(b'goal')
            config=output/'worker-config.json';config.write_text('{}')
            events=EventLog(output/'events',{});collector=resource_collection.TrialResources(ROOT,output,events,
                system='Darwin',interval_sec=60,method='contextfs')
            original=storage_metrics.collect_tree;walks=[];output_walks=[]
            domain={context.mount,context.source,context.store,context.state,sessions,config}
            def measured(roots,**kwargs):
                roots=tuple(map(Path,roots))
                if roots==(output,):
                    # Whole-disk reconciliation: inode metadata outside the storage domain only.
                    self.assertLessEqual(domain,set(map(Path,kwargs['exclude_paths'])))
                    output_walks.append(roots);return original(roots,**kwargs)
                for path in roots:self.assertNotIn(path,(output,candidate,scorer))
                # The fixed task/agent groups, or exactly the checkpoints of the final growth series.
                groups=set(kwargs.get('reference_groups') or {})
                self.assertTrue(groups<={'__task_state__','__agent_state__'} or groups==set(kwargs['contribution_groups']))
                self.assertIsNone(kwargs.get('storage_partitions'))
                walks.append(roots);return original(roots,**kwargs)
            try:
                with patch('methods.contextfs.checkpoint_references',wraps=contextfs_module.checkpoint_references) as graph, \
                        patch.object(collector,'_storage_purposes',side_effect=AssertionError('no purpose expansion')), \
                        patch.object(storage_metrics,'collect_tree',side_effect=measured):
                    collector.begin_storage(context,worker=SimpleNamespace(sessions=sessions),workspace=context.mount,
                        spec={},manifest={},metadata_roots=[config])
                    graph.assert_not_called()
                    events.emit('checkpoint-completed',identifier='one',native={'generation':1})
                    sealed=collector.seal_storage(settled=True)
                # Two boundary walks of each view, one growth walk, one output walk per boundary.
                self.assertEqual((len(walks),len(output_walks)),(5,2))
                # The CAS graph is read once per checkpoint, only at the final boundary.
                self.assertEqual(graph.call_count,4)
                self.assertEqual(sealed['harness_records']['status'],'not-collected')
                self.assertTrue(sealed['sealed_before_scorer_cleanup'])
                by_id={point['checkpoint_id']:point for point in sealed['checkpoint_inventory']}
                self.assertEqual(by_id['one']['native_timestamp_ms'],123)
                self.assertEqual(by_id['one']['completion_status'],'completed')
                # The fixture commit is not a valid native object, so its graph is unavailable.
                self.assertEqual(by_id['one']['reference_coverage']['status'],'unavailable')
                self.assertEqual(by_id['one']['data_retention_state'],'missing_compacted_or_unreadable')
                growth=sealed['checkpoint_growth']
                self.assertEqual((growth['status'],growth['ordering'],[row['checkpoint_id'] for row in growth['series']]),
                                 ('partial','native native_timestamp_ms',['one','missing','empty','indirect']))
                self.assertTrue(all(row['cumulative_bytes']['value'] is None for row in growth['series']))
                self.assertEqual(set(sealed['work_disk_check']),{'begin','end','domain_growth_bytes','native_zfs_pool','scope',
                                                                  'residual_bytes','tolerance_bytes','qualified'})
                self.assertEqual(sealed['container_rootfs_writes']['bytes']['reason'],'no task container')
                self.assertEqual(by_id['missing']['completion_status'],'unavailable')
                self.assertEqual(by_id['missing']['retention_state'],'unavailable')
                for name in ('empty','indirect'):
                    self.assertEqual(by_id[name]['completion_status'],'unavailable')
                    self.assertEqual(by_id[name]['retention_state'],'unavailable')
                self.assertEqual(sealed['coverage']['status'],'partial')
                per_run=sealed['final']['per_run']
                self.assertEqual(per_run['logical_current_state_only_bytes']['value'],10)
                # The union also holds the worker config passed as metadata.
                self.assertEqual((per_run['logical_task_state_bytes']['value'],per_run['logical_agent_state_bytes']['value']),(4,4))
                self.assertIsNone(per_run['current_state_only_bytes']['value'])
                self.assertIn(sessions,collector.storage_sampler.logical_roots)
                self.assertIn(sessions,collector.storage_sampler.allocated_roots)
                self.assertIn(config,collector.storage_sampler.logical_roots)
                self.assertIn(config,collector.storage_sampler.allocated_roots)
            finally:collector.end()

    def test_batch_rows_expose_storage_contract_without_rewriting_old_reports(self):
        from reporting import batch_report
        from batch import OWNER
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);trial=root/'trial';trial.mkdir();(trial/'manifest.json').write_text('{}')
            fixed=dict(index=0,output=str(trial),spec_sha256='a'*64,system='nocp',evaluation_execution={'checkpoint_storage_scan':False})
            saved=dict(fixed,execution_state='completed')
            state=dict(owner=OWNER,state='completed',binding=dict(rows=[fixed],execution={}),rows=[saved])
            path=root/'state.json';path.write_text(json.dumps(state))
            with patch('reporting.trial_data',return_value={'storage':{'accounting_revision':'storage-boundary-v1','collection_mode':'aggregate-boundaries'}}):
                row=batch_report(ROOT,path)['trials'][0]
            self.assertEqual(row['storage_accounting_revision'],'storage-boundary-v1')
            self.assertEqual(row['storage_collection_mode'],'aggregate-boundaries')
            self.assertIs(row['checkpoint_storage_scan'],False)

    def test_crab_light_inventory_keeps_snapshot_identity_without_per_checkpoint_byte_queries(self):
        from methods.crab_task import CrabTaskPlan
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);artifact=root/'metadata.json'
            artifact.write_text(json.dumps({'sandbox_id':'owned','filesystem':{'snapshot':'pool/owned@one'}}))
            plan=object.__new__(CrabTaskPlan);plan.output=root;plan._storage_dataset='pool/owned'
            plan.bridge=SimpleNamespace(engine=SimpleNamespace(storage_root=root),sandbox=SimpleNamespace(sandbox_id='owned'),telemetry_path=root/'telemetry')
            point=dict(checkpoint_id='one',parent_checkpoint_id=None,completion_status='completed',created_at='original-time',
                manifest={'path':str(root/'manifest.json')},artifacts=[dict(relative_path=artifact.name,kind='filesystem',observation_status='hash_verified')])
            with patch('methods.crab.export_checkpoint_inventory',return_value={'status':'observed','errors':[],'points':[point]}), \
                    patch('storage_metrics.collect_zfs',side_effect=AssertionError('no per-checkpoint ZFS query')):
                row=plan.storage_inventory(detailed=False)[0]
            self.assertEqual(row['native_zfs_snapshot_names'],['pool/owned@one'])
            self.assertEqual(row['native_zfs_snapshots'],[])
            self.assertEqual(row['completion_status'],'completed')
            self.assertEqual(row['native_created_at'],'original-time')

    def _crab_manifest(self, storage, checkpoint, *, sandbox="owned", process=True):
        # Use the fixed native serializer/integrity contract, without a daemon.
        with patch.object(sys, "path", [str(ROOT / "baseline/crab"), *sys.path]):
            from crab import ArtifactKind, ArtifactReference, CheckpointManifest
        from datetime import datetime, timezone
        metadata = storage / "artifacts" / "owned" / checkpoint / "metadata.json"
        metadata.parent.mkdir(parents=True, exist_ok=True)
        payload = b'{"sandbox_id":"owned","status":{"executed":true},"env":{"API_KEY":"SECRET"}}'
        metadata.write_bytes(payload)
        reference = ArtifactReference(kind=ArtifactKind.PROCESS, name="metadata.json",
            relative_path=str(metadata.relative_to(storage)), size_bytes=len(payload), sha256=hashlib.sha256(payload).hexdigest())
        manifest = CheckpointManifest(schema_version="v1", checkpoint_id=checkpoint, sandbox_id=sandbox,
            created_at=datetime(2026, 10, 18, 1, 2, 3, tzinfo=timezone.utc), runtime_name="runc", runtime_version=None,
            process_artifacts=[reference] if process else [], filesystem_artifacts=[reference], metadata=dict(
                reason="llm-request-window", policy="native-policy", captured_request_id="request-7",
                captured_request_generation=7, private_headers={"authorization": "SECRET"})).with_integrity()
        path = storage / "manifests/owned" / (checkpoint + ".json")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(manifest.to_json_bytes())
        return path

    def test_crab_automatic_inventory_reaches_trial_artifact_before_owned_kill(self):
        # Removing the settled-close exporter must lose actual automatic points,
        # despite no manual receipt_for call or checkpoint-completed event.
        from methods.crab import Crab
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            storage = output / "engine/storage"
            manifest_path = self._crab_manifest(storage, "native-7")
            timestamp = "2026-10-18T01:02:04+00:00"
            telemetry = storage.parent / "telemetry.jsonl"
            rows = [dict(timestamp=timestamp, kind="event", name=name, attributes=attributes) for name, attributes in (
                ("checkpoint.persist_manifest.finish", dict(sandbox_id="owned", checkpoint_id="native-7", status="succeeded")),
                ("scheduler.checkpoint_complete", dict(sandbox_id="owned", process_checkpoint_id="native-7", at=timestamp)),
                ("checkpoint.process.finish", dict(sandbox_id="other", checkpoint_id="alien", status="succeeded")),
                ("interceptor.request", dict(sandbox_id="owned", headers={"authorization":"SECRET"}))) ]
            rows[0]["attributes"]["headers"] = {"authorization":"SECRET"}
            telemetry.write_text("".join(json.dumps(row) + "\n" for row in rows))
            before = {path: path.read_bytes() for path in (manifest_path, telemetry)}
            events = EventLog(output / "events.jsonl", {})
            collector = resource_collection.TrialResources(ROOT, output, events, system="Darwin", interval_sec=60, method="crab")
            bridge = object.__new__(Crab)
            bridge.engine = SimpleNamespace(storage_root=storage)
            bridge.telemetry_path, bridge.events = telemetry, events
            bridge.agent = SimpleNamespace(directory="/pi-control")
            calls = []
            bridge.quiesce = lambda: calls.append("settled") or dict(qualified=True)
            def killed():
                calls.append(("kill", (output / "checkpoints.json").is_file()))
            bridge.sandbox = SimpleNamespace(sandbox_id="owned", kill=killed,
                commands=SimpleNamespace(run=lambda **kwargs: SimpleNamespace(returncode=1)))
            bridge.thread = bridge.tail_thread = None
            bridge.tail_stop = threading.Event()
            bridge.drain_events = lambda: None
            try:
                bridge.close(before_kill=lambda proof: calls.append("resource-endpoint"))
            finally:
                result = collector.end()
            self.assertEqual(calls, ["settled", "resource-endpoint", ("kill", True)],
                "automatic native checkpoint inventory missing before teardown")
            inventory = json.loads((output / "checkpoints.json").read_text())
            self.assertEqual(inventory["status"], "observed")
            self.assertEqual(inventory["completed_checkpoint_ids"], ["native-7"])
            point = inventory["points"][0]
            self.assertEqual(point["created_at"], "2026-10-18T01:02:03+00:00")
            self.assertEqual(point["metadata"]["captured_request_id"], "request-7")
            self.assertEqual([row["timestamp"] for row in inventory["telemetry"]["records"]], [timestamp, timestamp])
            self.assertNotIn("SECRET", (output / "checkpoints.json").read_text())
            self.assertEqual(result["native_checkpoint_records"], [])
            self.assertEqual(result["windows"], [])
            self.assertEqual([row["path"] for row in result["native_checkpoint_artifacts"]], ["checkpoints.json"])
            artifact = result["native_checkpoint_artifacts"][0]
            self.assertEqual(artifact["sha256"], hashlib.sha256((output / "checkpoints.json").read_bytes()).hexdigest())
            self.assertTrue(all(path.read_bytes() == data for path, data in before.items()))

    def test_crab_inventory_retains_partial_failed_and_unavailable_evidence(self):
        from methods.crab import export_checkpoint_inventory
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            storage = output / "storage"
            self._crab_manifest(storage, "failed-7")
            self._crab_manifest(storage, "wrong-owner", sandbox="other")
            (storage / "manifests/owned/corrupt.json").write_text("{broken")
            telemetry = output / "telemetry.jsonl"
            telemetry.write_text(json.dumps(dict(timestamp="original-clock", kind="event", name="checkpoint.persist_manifest.finish",
                attributes=dict(sandbox_id="owned", checkpoint_id="failed-7", status="failed"))) + "\n")
            result = export_checkpoint_inventory(storage, "owned", telemetry, output)
            self.assertEqual(result["status"], "partial")
            self.assertEqual(result["completed_checkpoint_ids"], [])
            self.assertEqual([row["checkpoint_id"] for row in result["points"]], ["failed-7"])
            self.assertEqual(result["points"][0]["completion_status"], "failed")
            self.assertEqual(len(result["errors"]), 2)
            self.assertEqual(result["telemetry"]["records"][0]["attributes"]["status"], "failed")
            unavailable = export_checkpoint_inventory(storage, "owned", output / "missing.jsonl", output)
            self.assertEqual(unavailable["status"], "partial")
            self.assertEqual(unavailable["points"][0]["completion_status"], "unavailable")
            self.assertIsNone(unavailable["completed_checkpoint_ids"])
            telemetry.write_text(json.dumps(dict(timestamp="original-clock", kind="event", name="scheduler.checkpoint_complete",
                attributes=dict(sandbox_id="owned", process_checkpoint_id="missing-point"))) + "\n")
            missing = export_checkpoint_inventory(storage, "owned", telemetry, output)
            self.assertEqual(missing["status"], "partial")
            self.assertIn("missing-point", missing["errors"][-1]["checkpoint_ids"])
            empty_storage = output / "empty-storage"
            (empty_storage / "manifests").mkdir(parents=True)
            missing_namespace = export_checkpoint_inventory(empty_storage, "owned", telemetry, output)
            self.assertEqual(missing_namespace["status"], "partial")
            self.assertEqual(missing_namespace["points"], [])
            self.assertIn("missing-point", missing_namespace["errors"][-1]["checkpoint_ids"])
            telemetry.write_text("")
            empty = export_checkpoint_inventory(empty_storage, "owned", telemetry, output)
            self.assertEqual(empty["status"], "observed")
            self.assertEqual(empty["completed_checkpoint_ids"], [])
            self._crab_manifest(empty_storage, "filesystem-only", process=False)
            telemetry.write_text("".join(json.dumps(dict(timestamp="original-clock", kind="event", name=name,
                attributes=dict(sandbox_id="owned", checkpoint_id="filesystem-only", status="succeeded"))) + "\n"
                for name in ("checkpoint.persist_manifest.finish", "checkpoint.flow.finish")))
            filesystem = export_checkpoint_inventory(empty_storage, "owned", telemetry, output)
            self.assertEqual(filesystem["completed_checkpoint_ids"], ["filesystem-only"])
            self.assertFalse(filesystem["points"][0]["has_process"])
            (empty_storage / "artifacts/owned/filesystem-only/metadata.json").unlink()
            unavailable_artifact = export_checkpoint_inventory(empty_storage, "owned", telemetry, output)
            self.assertEqual(unavailable_artifact["status"], "partial")
            self.assertEqual(unavailable_artifact["completed_checkpoint_ids"], ["filesystem-only"])
            self.assertEqual(unavailable_artifact["points"][0]["artifacts"][0]["observation_status"], "unavailable")
            # An optional export write failure must retain a diagnostic and
            # still run the existing pre-kill resource endpoint and cleanup.
            from methods.crab import Crab
            bridge = object.__new__(Crab)
            bridge.engine = SimpleNamespace(storage_root=storage)
            bridge.telemetry_path = telemetry
            bridge.events = EventLog(output / "events.jsonl", {})
            bridge.agent = SimpleNamespace(directory="/pi-control")
            bridge.quiesce = lambda: dict(qualified=True)
            calls = []
            bridge.sandbox = SimpleNamespace(sandbox_id="owned", kill=lambda: calls.append("kill"),
                commands=SimpleNamespace(run=lambda **kwargs: SimpleNamespace(returncode=1)))
            bridge.thread = bridge.tail_thread = None
            bridge.tail_stop = threading.Event()
            bridge.drain_events = lambda: None
            with patch("methods.crab.atomic_json", side_effect=OSError("inventory write unavailable")):
                bridge.close(before_kill=lambda proof: calls.append("resource-endpoint"))
            self.assertEqual(calls, ["resource-endpoint", "kill"])
            self.assertIn("inventory write unavailable", bridge.checkpoint_collection_error)
            diagnostic = json.loads(bridge.events.path.read_text().splitlines()[-1])
            self.assertEqual(diagnostic["event"], "diagnostic-unavailable")
            self.assertEqual(diagnostic["artifact"], "checkpoints.json")

    def test_discovery_is_independent_and_finalization_precedes_end(self):
        calls = []
        class Sampler:
            def __init__(self, scopes):
                calls.append(("construct", scopes))
            def begin(self):
                calls.append("begin")
            def register_owned_container(self, name, inspected, session, **fields):
                calls.append(("register", name, inspected, session, fields))
                return dict(container_id="actual", status="unavailable", reason="test-only collector")
            def finalize_owned_container(self, identity):
                calls.append(("finalize", identity))
                return dict(completion="test-only final sample")
            def end(self):
                calls.append("end")
                return dict(scopes={"task": {"cpu": None}}, test_only=True)
        commands = []
        def command(argv):
            commands.append(argv)
            return "actual\nother\n" if argv[1] == "ps" else json.dumps([dict(Id="actual")])
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            collector = TaskResources(output, output, EventLog(output / "events.jsonl", {}),
                                      sampler_factory=Sampler, command=command)
            collector.bind("owned-name", "host-execution-key")
            registration = calls[-1]
            self.assertEqual(registration[-1]["matching_container_ids"], ["actual", "other"])
            self.assertIn("label=openclaw.sessionKey=host-execution-key", commands[0])
            collector.before_remove(quiescent=True)
            result = collector.end()
            self.assertEqual(calls[-2:], [("finalize", "actual"), "end"])
            self.assertIsNone(result["metrics"]["scopes"]["task"]["cpu"])
            self.assertEqual(result["other_domains"]["native_controller"]["status"], "unavailable")
            self.assertEqual(result["whole_trial_totals"]["status"], "unavailable")
            self.assertEqual(collector.end(), result)
            self.assertEqual(calls.count("end"), 1)

    def test_no_trusted_final_sample_when_worker_drain_is_unproven(self):
        class Sampler:
            def __init__(self, _scopes): pass
            def begin(self): pass
            def register_owned_container(self, *_args, **_fields): return dict(container_id="owned")
            def finalize_owned_container(self, _identity): raise AssertionError("must not freeze live counters")
            def end(self): return {}
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            collector = TaskResources(output, output, EventLog(output / "events.jsonl", {}),
                                      sampler_factory=Sampler,
                                      command=lambda argv: "owned\n" if argv[1] == "ps" else '[{"Id":"owned"}]')
            collector.bind("name", "session")
            collector.before_remove(quiescent=False)
            self.assertEqual(collector.end()["finalization"]["status"], "unavailable")


class TrialRoleTests(unittest.TestCase):
    def test_host_role_is_measured_and_failed_window_is_sealed(self):
        # Dropping the combined host collector would hide verifier/controller cost.
        self.assertTrue(hasattr(resource_collection, "TrialResources"), "trial host/role collector missing")
        from resource_collection import TrialResources
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            proc = output / "proc"
            process = proc / "44"
            process.mkdir(parents=True)
            def counters(ticks, read):
                fields = ["S"] + ["0"] * 49
                fields[1], fields[11], fields[19], fields[21] = map(str, (1, ticks, 77, 2))
                (process / "stat").write_text("44 (owned) " + " ".join(fields))
                (process / "io").write_text("read_bytes: " + str(read) + "\nwrite_bytes: 2\nrchar: 50\nwchar: 60\nsyscr: 3\nsyscw: 4\ncancelled_write_bytes: 0\n")
                (process / "cgroup").write_text("0::/shared-host\n")
            counters(10, 20)
            collector = TrialResources(ROOT, output, EventLog(output / "events.jsonl", {}),
                host_pid=44, proc_root=proc, system="Linux", interval_sec=60, clock_ticks=100, page_size=4096)
            with self.assertRaisesRegex(RuntimeError, "failed scorer"):
                with collector.window("scorer", roles=["combined_host_harness"]):
                    counters(30, 90)
                    raise RuntimeError("failed scorer")
            result = collector.end(status="cancelled", cleanup_errors=["worker shutdown unproven"])
            host = result["roles"]["combined_host_harness"]
            self.assertAlmostEqual(host["metrics"]["observed_cpu_seconds"], .2)
            self.assertEqual(host["metrics"]["observed_io"]["read_bytes"], 70)
            self.assertEqual(host["identity"]["starttime_ticks"], 77)
            self.assertEqual(result["windows"][0]["status"], "failed")
            self.assertGreaterEqual(result["windows"][0]["end_monotonic_ns"], result["windows"][0]["begin_monotonic_ns"])
            self.assertEqual(result["coverage"]["status"], "partial")
            self.assertIsNone(result["whole_trial_totals"]["value"])
            self.assertIn("worker shutdown unproven", result["cleanup_errors"])
            self.assertEqual(collector.end(), result)

    def test_owned_native_domain_uses_existing_root_controllers_and_preserves_short_helper_cpu(self):
        # Removing root fallback would lose short helper costs on occupied systemd sessions.
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary).resolve()
            proc, cg = output/"proc", output/"cgroup"
            (proc/"self").mkdir(parents=True)
            (cg/"session").mkdir(parents=True)
            (proc/"self/cgroup").write_text("0::/session\n")
            (proc/"self/mountinfo").write_text("29 23 0:1 / " + str(cg) + " rw - cgroup2 cgroup rw\n")
            (cg/"cgroup.subtree_control").write_text("cpu memory io")
            (cg/"session/cgroup.subtree_control").write_text("")
            collector = resource_collection.TrialResources(ROOT, output, EventLog(output/"events.jsonl", {}),
                proc_root=proc, cgroup_root=cg, system="Linux", interval_sec=60)
            native_mkdir = Path.mkdir
            def kernel_mkdir(path, *args, **kwargs):
                native_mkdir(path, *args, **kwargs)
                for name, content in {"cgroup.procs":"", "cpu.stat":"usage_usec 0\nuser_usec 0\nsystem_usec 0\n",
                    "memory.current":"0", "memory.peak":"0", "io.stat":""}.items():
                    (path/name).write_text(content)
            with patch.object(Path, "mkdir", kernel_mkdir):
                domain = Path(collector.owned_domain("native_controller"))
            self.assertEqual(domain.parent, cg)
            self.assertEqual((cg/"session/cgroup.subtree_control").read_text(), "")
            (domain/"cpu.stat").write_text("usage_usec 24000\nuser_usec 20000\nsystem_usec 4000\n")
            (domain/"memory.peak").write_text("32768")
            (domain/"io.stat").write_text("8:0 rbytes=0 wbytes=1000 rios=0 wios=1\n")
            result = collector.end()
            role = result["roles"]["native_controller"]
            self.assertTrue(role["final_counter_qualified"])
            self.assertEqual(role["metrics"]["cpu_seconds"]["value"], .024)
            self.assertEqual(role["metrics"]["block_io"]["wbytes"]["value"], 1000)
            self.assertEqual(role["native_cgroup_metrics"]["sampled_process_cpu_seconds"]["value"], 0)

    def test_scorer_cgroup_options_bind_native_cgroupfs_and_refuse_shared_systemd_parent(self):
        self.assertTrue(hasattr(resource_collection.TrialResources, "docker_options"), "scorer observer missing")
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            collector = resource_collection.TrialResources(ROOT, output, EventLog(output/"events.jsonl", {}), system="Darwin", interval_sec=60)
            self.addCleanup(collector.end)
            with patch.object(collector, "owned_domain", return_value="/sys/fs/cgroup/owned-scorer"), \
                 patch("resource_collection.subprocess.check_output", return_value="cgroupfs\n"):
                self.assertEqual(collector.docker_options("official_scorer"), ["--cgroup-parent", "/owned-scorer"])
            with patch("resource_collection.subprocess.check_output", return_value="systemd\n"):
                self.assertEqual(collector.docker_options("other_scorer"), [])
            self.assertIn("systemd", collector.domain_failures["other_scorer"])
            collector.end()

    def test_native_event_windows_are_measured_without_synthesizing_save_or_restore(self):
        from methods.external_fs import ExternalFS
        from reporting import trial_data
        # The inherited producer writes/emits the real external shape. Only the
        # native backend operation is a fixture; this is no native acceptance.
        class Producer(ExternalFS):
            system = "branchfs"
            scope = "native branch filesystem with externally paired Pi session"
            def _save(self, identifier):
                return dict(backend="branchfs", operation="save", id=identifier, artifact="saved-branch-3",
                    workspace="/owned/mnt", ok=True, elapsed_ns=30, backend_elapsed_ns=None,
                    response=None, current_branch="writable-branch-4")
            def _restore(self, identifier):
                return dict(backend="branchfs", operation="restore", id=identifier, artifact="saved-branch-3",
                    workspace="/owned/mnt", ok=True, elapsed_ns=20, backend_elapsed_ns=None,
                    response=None, current_branch="writable-branch-5")
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            events = EventLog(output / "events.jsonl", {})
            collector = resource_collection.TrialResources(ROOT, output, events, system="Darwin", interval_sec=60)
            try:
                producer = Producer(ROOT, output / "native", events)
                producer.workspace = output / "workspace"
                producer.workspace.mkdir()
                point = producer.checkpoint("cp-7")
                restored = producer.restore(point)
                events.emit("checkpoint-completed", receipt=dict(checkpoint_id="crab-native-9", scope="filesystem+process"))
                events.emit("restore-started", checkpoint="crab-native-9")
                # The runner closes the driver, which seals its records, before the resource summary.
                producer.seal_records()
                result = collector.end(status="cancelled")
            finally:
                collector.end()
            self.assertEqual([(row["phase"], row["status"]) for row in result["windows"]],
                             [("save", "completed"), ("restore", "completed"), ("restore", "interrupted")])
            # The seventh row: closing the driver sealed its records, after its last save and restore.
            rows = events.path.read_text().splitlines()
            self.assertEqual((len(rows), json.loads(rows[-1])['event']), (7, 'external-records-sealed'))
            records = result["native_checkpoint_records"]
            self.assertEqual(records[1].get("native"), point["native"])
            self.assertEqual(records[3].get("native"), restored["native"])
            self.assertEqual(records[1]["identifier"], "cp-7")
            self.assertEqual(records[1]["checkpoint_id"], 'cp-7')
            self.assertEqual(records[3]["checkpoint_id"], 'cp-7')
            self.assertEqual(records[4]["checkpoint_id"], "crab-native-9")
            artifacts = {row["path"]: row for row in result["native_checkpoint_artifacts"]}
            self.assertEqual(set(artifacts), {"native/native-checkpoints.json", "native/native-schedule-timeline.json"})
            for relative, row in artifacts.items():
                raw = (output / relative).read_bytes()
                self.assertEqual(row["bytes"], len(raw))
                self.assertEqual(row["sha256"], hashlib.sha256(raw).hexdigest())
            reported = trial_data(ROOT, output, {})["trial_resources"]
            self.assertEqual(reported["native_checkpoint_records"][1]["native"], point["native"])
            self.assertEqual(reported["native_checkpoint_artifacts"], result["native_checkpoint_artifacts"])
            self.assertIn("host_begin", result["windows"][0])

    def test_task_cgroup_includes_helpers_without_role_sum_and_preserves_missing_final(self):
        self.assertTrue(hasattr(resource_collection, "TrialResources"), "trial role collector missing")
        from resource_collection import TrialResources
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            task = output / "container-0"
            task.mkdir()
            (task / "task-resources.json").write_text(json.dumps(dict(
                registration=dict(container_id="owned"), finalization=None,
                metrics=dict(scopes=dict(task=dict(cgroup_cpu_seconds=dict(status="ok",value=5,unit="seconds")))))))
            collector = TrialResources(ROOT, output, EventLog(output / "events.jsonl", {}), system="Darwin", interval_sec=60)
            result = collector.end(status="infrastructure_error")
            self.assertEqual(result["roles"]["task"]["artifacts"], ["container-0/task-resources.json"])
            self.assertFalse(result["roles"]["task"]["final_counter_qualified"])
            self.assertEqual(result["roles"]["task_agent_controller_tools"]["included_in"], "task")
            self.assertIsNone(result["whole_trial_totals"]["value"])
            self.assertIn("final", result["roles"]["task"]["reason"])



class PerRunCollectionTests(unittest.TestCase):
    def test_trial_seals_own_storage_before_scorer_cleanup_and_links_config(self):
        from resource_collection import TrialResources
        with tempfile.TemporaryDirectory() as temporary:
            output=Path(temporary);live=output/'live';history=output/'history';sessions=output/'sessions'
            for path in (live,history,sessions):path.mkdir()
            (live/'task').write_bytes(b'current');(sessions/'goal.jsonl').write_text('goal')
            images=history/'process';images.mkdir();(images/'pages.img').write_bytes(b'process-image')
            info=images.stat()
            events=EventLog(output/'events.jsonl',{'runId':'same-run'})
            driver=SimpleNamespace(storage_layout=lambda:dict(logical_roots=[live],allocated_roots=[live,history],
                isolated_domain=True),storage_inventory=lambda:[dict(
                    checkpoint_id='cp-1',parent_id='cp-0',completion_status='completed',retention_state='retained',
                    backing_references=[str(history/'checkpoint')],native_process_images=[dict(status='observed',directory=str(images),
                        directory_identity=dict(device=info.st_dev,inode=info.st_ino,directory=True))])])
            worker=SimpleNamespace(sessions=sessions)
            collector=TrialResources(ROOT,output,events,system='Darwin',method='agentsfs',interval_sec=60)
            spec=dict(system='agentsfs',arm='opt',ablation={'declared':'existing'},model={'id':'fixture','apiKey':'SECRET'})
            try:
                collector.begin_storage(driver,worker=worker,workspace=live,spec=spec,manifest={'run_id':'same-run'},aggregate_only=False)
                (history/'checkpoint').write_bytes(b'old'*9000)
                events.emit('external-save-completed',identifier='cp-1',native={'generation':1})
                initial_checkpoint=collector.storage_sampler.checkpoints['cp-1']
                self.assertIsNone(initial_checkpoint['parent_id'])
                creation_observation=json.loads(json.dumps(initial_checkpoint['creation_observation']))
                sealed=collector.seal_storage(status='budget_exhausted',settled=True)
                before=(output/'storage-metrics.json').read_bytes()
                (live/'grader').write_bytes(b'x'*65536)
                result=collector.end(status='budget_exhausted')
                self.assertEqual((output/'storage-metrics.json').read_bytes(),before)
                purposes=sealed['final']['purpose_groups']
                self.assertEqual(purposes['task_state.project']['current']['logical_content_bytes']['value'],7)
                self.assertEqual(purposes['agent_state']['current']['logical_content_bytes']['value'],4)
                self.assertEqual(purposes['native_checkpoint_payload.process']['retained']['status'],'not_applicable')
                self.assertGreater(sealed['harness_records']['tree']['logical_content_bytes']['value'],0)
                self.assertFalse(sealed['harness_records']['included_in_native_totals'])
                self.assertEqual(sealed['identity']['arm'],'opt')
                self.assertEqual(sealed['outcome'],'budget_exhausted')
                self.assertNotIn('SECRET',json.dumps(sealed))
                self.assertEqual(sealed['final']['per_run']['logical_current_state_only_bytes']['value'],11)
                self.assertEqual(sealed['coverage']['status'],'observed')
                image=sealed['checkpoint_inventory'][0]['native_process_images'][0]
                self.assertEqual(image['status'],'observed')
                self.assertEqual(image['size_bytes'],13)
                self.assertEqual(image['inode_allocated_bytes']['value'],(images/'pages.img').stat().st_blocks*512+images.stat().st_blocks*512)
                self.assertEqual(sealed['checkpoint_inventory'][0]['checkpoint_id'],'cp-1')
                self.assertEqual(sealed['checkpoint_inventory'][0]['parent_id'],'cp-0')
                self.assertEqual(sealed['checkpoint_inventory'][0]['ancestry_coverage'],'native parent supplied by final inventory')
                self.assertEqual(sealed['checkpoint_inventory'][0]['end_observation']['ancestry_coverage'],
                    'native parent supplied by final inventory')
                self.assertEqual(sealed['checkpoint_inventory'][0]['creation_observation'],creation_observation)
                self.assertEqual(result['storage']['artifact'],'storage-metrics.json')
                self.assertEqual(result['storage']['purpose_groups'],sealed['final']['purpose_groups'])
                self.assertEqual(result['storage']['accounting_revision'],'storage-direct-v3')
                self.assertEqual(result['storage']['harness_records'],sealed['harness_records'])
            finally:
                collector.end()

    def test_nocp_task_purposes_include_tool_outputs_and_declared_home_cache_tmp(self):
        with tempfile.TemporaryDirectory() as temporary:
            output=Path(temporary);workspace=output/'workspace';home=workspace/'.agentsfs-state/home'
            (home/'.cache').mkdir(parents=True);(workspace/'.agentsfs-tmp').mkdir()
            (workspace/'existing-input').write_bytes(b'i'*8192)
            (home/'.cache/compiler').write_bytes(b'cache')
            state=dict(identity={'effective_home':'/root'},roots=[{'path':'/root','relative':'.agentsfs-state/home'}],
                managed_paths={'/root':'.agentsfs-state/home','/root/.cache':'.agentsfs-state/home/.cache'},
                environment={'HOME':'/root','XDG_CACHE_HOME':'/root/.cache'})
            collector=resource_collection.TrialResources(ROOT,output,EventLog(output/'events',{'runId':'nocp'}),
                system='Darwin',interval_sec=60,method='nocp')
            try:
                collector.begin_storage(None,worker=SimpleNamespace(),workspace=workspace,
                    spec={'task_state':state,'temporary_state_profile':{'backing_root':'.agentsfs-tmp'}},manifest={},aggregate_only=False)
                # Represents compiler/test/Bash child output as well as Pi writes.
                (workspace/'compiler-output').write_bytes(b'object-code')
                sealed=collector.seal_storage(settled=True);purposes=sealed['final']['purpose_groups']
                self.assertEqual(purposes['task_state.project']['current']['logical_content_bytes']['value'],8208)
                self.assertEqual(purposes['task_state.cache']['current']['logical_content_bytes']['value'],5)
                self.assertEqual(purposes['task_state.home']['current']['logical_content_bytes']['value'],5)
                self.assertEqual(purposes['native_metadata.current']['current']['status'],'not_applicable')
                self.assertEqual(purposes['native_checkpoint_payload.filesystem']['retained']['status'],'not_applicable')
                self.assertEqual(sealed['final']['per_run']['storage_amplification']['value'],1)
                self.assertEqual(sealed['per_run_growth']['logical_current_state_only_bytes']['value'],11)
            finally:collector.end()

    def test_local_nocp_metadata_roots_keep_common_config_in_agent_purpose(self):
        from storage_metrics import collect_tree
        with tempfile.TemporaryDirectory() as temporary:
            output=Path(temporary);workspace=output/'workspace';sessions=output/'sessions'
            workspace.mkdir();sessions.mkdir();config=output/'worker-config.json';config.write_text('{}')
            (workspace/'input').write_bytes(b'existing');(sessions/'goal').write_text('goal')
            collector=resource_collection.TrialResources(ROOT,output,EventLog(output/'events',{}),
                system='Darwin',interval_sec=60,method='nocp')
            try:
                collector.begin_storage(None,worker=SimpleNamespace(sessions=sessions),workspace=workspace,
                    spec={},manifest={},metadata_roots=[config],aggregate_only=False)
                expected=collect_tree([workspace,sessions,config])['inode_allocated_bytes']['value']
                sealed=collector.seal_storage(settled=True);purposes=sealed['final']['purpose_groups']
                self.assertEqual(purposes['agent_state.metadata']['current']['logical_content_bytes']['value'],2)
                self.assertEqual(purposes['agent_state.metadata']['retained']['logical_content_bytes']['value'],2)
                self.assertEqual(purposes['native_metadata.current']['current']['status'],'not_applicable')
                self.assertEqual(sealed['final']['per_run']['total_retained_bytes']['value'],expected)
                self.assertEqual(sealed['final']['per_run']['current_state_only_bytes']['value'],expected)
            finally:collector.end()

    def test_crab_worker_attribute_contract_preserves_declared_agent_config(self):
        with tempfile.TemporaryDirectory() as temporary:
            output=Path(temporary);rootfs=output/'rootfs';workspace=rootfs/'app';sessions=rootfs/'pi-session'
            workspace.mkdir(parents=True);sessions.mkdir();config=rootfs/'pi-control/worker-config.json'
            config.parent.mkdir();config.write_text('{}')
            driver=SimpleNamespace(storage_layout=lambda:dict(logical_roots=[workspace,sessions,config],
                allocated_roots=[workspace,sessions,config],isolated_domain=True,no_history=True,
                purpose_groups={'agent_state':dict(current=[sessions],retained=[sessions]),
                    'agent_state.metadata':dict(current=[config],retained=[config])}),storage_inventory=lambda:[])
            collector=resource_collection.TrialResources(ROOT,output,EventLog(output/'events',{}),
                system='Darwin',interval_sec=60,method='crab')
            try:
                collector.begin_storage(driver,worker=SimpleNamespace(rootfs=rootfs,workspace=workspace),
                    workspace=workspace,spec={},manifest={},aggregate_only=False)
                sealed=collector.seal_storage(settled=True)
                purpose=sealed['final']['purpose_groups']['agent_state.metadata']
                self.assertEqual(purpose['current']['logical_content_bytes']['value'],2)
                self.assertEqual(purpose['retained']['logical_content_bytes']['value'],2)
                self.assertEqual(sealed['final']['per_run']['checkpoint_overhead_bytes']['value'],0)
            finally:collector.end()

    def test_harness_record_bytes_exclude_worker_native_runtime_and_staged_task_copy(self):
        with tempfile.TemporaryDirectory() as temporary:
            output=Path(temporary);workspace=output/'workspace';workspace.mkdir()
            runtime=output/'container-0/runtime-layout';runtime.mkdir(parents=True)
            (runtime/'controller').write_bytes(b'r'*(1024*1024))
            native_runtime=output/'native/runtime';native_runtime.mkdir(parents=True)
            (native_runtime/'controller.py').write_bytes(b'n'*(1024*1024))
            staging=output/'native/task-input';staging.mkdir()
            (staging/'input').write_bytes(b'i'*(1024*1024))
            receipt=output/'receipt.json';receipt.write_bytes(b'{"id":1}\n')
            driver=SimpleNamespace(storage_layout=lambda:dict(logical_roots=[workspace],allocated_roots=[workspace],
                isolated_domain=True,no_history=True,harness_exclude_paths=[native_runtime,staging]),storage_inventory=lambda:[])
            collector=resource_collection.TrialResources(ROOT,output,EventLog(output/'events',{}),
                system='Darwin',interval_sec=60)
            try:
                collector.begin_storage(driver,worker=SimpleNamespace(layout=runtime),workspace=workspace,spec={},manifest={},aggregate_only=False)
                sealed=collector.seal_storage(settled=True)
                self.assertEqual(sealed['harness_records']['tree']['logical_content_bytes']['value'],9)
                self.assertEqual(sealed['final']['per_run']['total_retained_bytes']['value'],workspace.stat().st_blocks*512)
            finally:collector.end()

    def test_agentsfs_published_missing_manifest_is_explicit_but_persistent_absence_is_intentional(self):
        from agentsfs.driver import AgentSfsDriver
        from storage_metrics import collect_tree
        from reporting import trial_data
        for mode,directory_exists in (('dynamic',False),('dynamic',True),('persistent',False)):
            with self.subTest(mode=mode,generations_directory=directory_exists),tempfile.TemporaryDirectory() as temporary:
                output=Path(temporary).resolve();base=output/'native/workspace-state';controller=output/'native/controller'
                workspace=output/'merged'
                for path in (base/'lower',base/'sidecar',base/'upper',base/'u1',controller,workspace):path.mkdir(parents=True)
                (workspace/'current').write_bytes(b'current');(base/'u1/payload').write_bytes(b'retained-payload')
                (base/'.agentfs-state').write_text(str(base/'upper')+'\n')
                if directory_exists:(controller/'generations').mkdir()
                metrics=output/'native/metrics.json'
                native=dict(generation=1,hot_success=True,frozen_upper_path=str(base/'u1'),finished_at_ns=123)
                metrics.write_text(json.dumps({'checkpoint_events':[native]}))
                driver=object.__new__(AgentSfsDriver);driver.arm='persistent' if mode=='persistent' else 'base'
                driver.adapter=SimpleNamespace(workspace=workspace,base=base,state=controller,metrics=metrics,
                    policy_mode=mode,storage_paths=[base,controller],storage_partitions=None,storage_excluded_paths=[])
                point=driver.storage_inventory()[0];expected_manifest=controller/'generations/1.json'
                self.assertEqual(point['completion_status'],'completed')
                self.assertEqual(point['retention_state'],'retained')
                self.assertEqual(point['native_receipt'],native)
                expected_total=collect_tree([base,controller])['inode_allocated_bytes']['value']
                collector=resource_collection.TrialResources(ROOT,output,EventLog(output/'events',{}),
                    system='Darwin',interval_sec=60,method='agentsfs')
                try:
                    collector.begin_storage(driver,worker=SimpleNamespace(),workspace=workspace,spec={},manifest={},aggregate_only=False)
                    sealed=collector.seal_storage(settled=True);resources=collector.end()
                    purpose=sealed['final']['purpose_groups']['native_metadata.history']
                    reported=trial_data(ROOT,output,{})['storage']
                    self.assertEqual(sealed['final']['per_run']['total_retained_bytes']['value'],expected_total)
                    self.assertEqual(sealed['checkpoint_inventory'][0]['native_receipt'],native)
                    if mode == 'persistent':
                        self.assertEqual(purpose['retained']['status'],'not_applicable')
                        self.assertEqual(point['metadata_coverage']['status'],'not_applicable')
                        self.assertNotIn(str(expected_manifest),point['purpose_references'].get('native_metadata.history',[]))
                    else:
                        self.assertEqual(point['reference_coverage']['status'],'unavailable')
                        self.assertIn(str(expected_manifest),point['expected_native_metadata_references'])
                        self.assertEqual(purpose['retained']['status'],'unavailable')
                        self.assertEqual(resources['storage']['purpose_groups']['native_metadata.history']['retained']['status'],'unavailable')
                        self.assertEqual(reported['purpose_groups']['final']['native_metadata.history']['retained']['status'],'unavailable')
                        self.assertEqual(reported['checkpoint_inventory'][0]['metadata_coverage']['status'],'unavailable')
                finally:collector.end()

    def test_terminal_drain_is_idempotent_and_precedes_storage_seal_without_removal(self):
        from methods.container_worker import ContainerWorker
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);control=root/'control';control.mkdir()
            worker=object.__new__(ContainerWorker)
            worker.created=True;worker.control=control;worker.name='owned';worker.events=EventLog(root/'events',{})
            worker.tool_scopes=None;calls=[]
            def call(operation,**kwargs):
                calls.append(operation);(control/'controller-completed.json').write_text('{"exit_code":0}')
            worker.call=call
            worker.drain_events=lambda:None
            first=worker.drain();second=worker.drain()
            self.assertTrue(first['qualified']);self.assertEqual(first,second)
            self.assertEqual(calls,['shutdown']);self.assertTrue(worker.created)

    def test_failed_terminal_scope_drain_still_removes_and_reports_cleanup_failure(self):
        from methods.container_worker import ContainerWorker
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);control=root/'control';control.mkdir()
            worker=object.__new__(ContainerWorker)
            worker.created=True;worker.control=control;worker.name='owned';worker.events=EventLog(root/'events',{})
            worker.events.identity['runId']='fixture-run'
            worker.image='sha256:'+'a'*64;worker.container_id='b'*64
            worker.inspect=lambda:dict(Id=worker.container_id,Name='/owned',Image=worker.image,
                Config=dict(Labels={'agentsfs.pi.owner':'fixture-run'}))
            worker.state=root/'state';worker.state.mkdir();worker.output=root
            worker.stop=threading.Event();worker.thread=None;worker.task_resources=None
            worker.drain_events=lambda:None
            def failed_scope():raise RuntimeError('residual tool writer')
            worker.tool_scopes=SimpleNamespace(close=failed_scope)
            worker.call=lambda *args,**kwargs:(control/'controller-completed.json').write_text('{"exit_code":0}')
            self.assertFalse(worker.drain()['qualified'])
            with patch('methods.container_worker.subprocess.run',return_value=SimpleNamespace(returncode=0)) as removed:
                with self.assertRaisesRegex(RuntimeError,'residual tool writer'):worker.close()
            self.assertFalse(worker.created)
            self.assertEqual(removed.call_args.args[0],['docker','rm','-f',worker.container_id])

    def test_restored_worker_session_is_current_and_prior_session_is_retained(self):
        from resource_collection import TrialResources
        with tempfile.TemporaryDirectory() as temporary:
            output=Path(temporary);live=output/'live';backing=output/'backing';history=output/'history';old=output/'old';new=output/'new'
            for path in (live,backing,history,old,new):path.mkdir()
            (live/'effective').write_bytes(b'same');(backing/'native').write_bytes(b'same')
            (old/'session').write_bytes(b'o'*8192);(new/'session').write_bytes(b'new')
            events=EventLog(output/'events',{'runId':'one'})
            driver=SimpleNamespace(storage_layout=lambda:dict(logical_roots=[live],allocated_roots=[backing,history],
                isolated_domain=True),storage_inventory=lambda:[])
            collector=TrialResources(ROOT,output,events,system='Darwin',interval_sec=60)
            try:
                collector.begin_storage(driver,worker=SimpleNamespace(sessions=old),workspace=live,spec={},manifest={},aggregate_only=False)
                collector.bind_storage_worker(SimpleNamespace(sessions=new))
                report=collector.seal_storage(settled=True)
                self.assertEqual(report['final']['purpose_groups']['agent_state']['current']['logical_content_bytes']['value'],3)
                self.assertEqual(report['final']['purpose_groups']['agent_state']['retained']['logical_content_bytes']['value'],8195)
                self.assertEqual(report['final']['per_run']['logical_current_state_only_bytes']['value'],7)
                self.assertEqual(report['final']['per_run']['logical_total_retained_bytes']['value'],8199)
                self.assertNotIn(str(live.resolve()),report['final']['allocated_domain']['roots'])
                self.assertTrue((old/'session').is_file())
            finally:collector.end()

    def test_required_filesystem_session_pair_is_retained_and_linked_to_checkpoint(self):
        from resource_collection import TrialResources
        with tempfile.TemporaryDirectory() as temporary:
            output=Path(temporary).resolve();live=output/'live';history=output/'history';recovery=output/'recovery'
            for path in (live,history,recovery):path.mkdir()
            artifact=history/'checkpoint';artifact.write_bytes(b'data')
            paired=recovery/'owned.jsonl';paired.write_bytes(b'goal-state')
            digest=hashlib.sha256(paired.read_bytes()).hexdigest()
            (recovery/'recovery-pair.json').write_text(json.dumps({'native_point':{'identifier':'cp-1'},'session_sha256':digest}))
            (recovery/'session-original.json').write_text(json.dumps({'path':'/pi-session/owned.jsonl'}))
            events=EventLog(output/'events',{'runId':'one'})
            driver=SimpleNamespace(storage_layout=lambda:dict(logical_roots=[live],allocated_roots=[live,history],
                isolated_domain=True),storage_inventory=lambda:[dict(checkpoint_id='cp-1',
                completion_status='completed',retention_state='retained',backing_references=[str(artifact)])])
            collector=TrialResources(ROOT,output,events,system='Darwin',interval_sec=60,method='branchfs')
            try:
                collector.begin_storage(driver,worker=SimpleNamespace(),workspace=live,spec={},manifest={},aggregate_only=False)
                original=Path.read_bytes
                def read(path):
                    if path == paired:
                        raise AssertionError('storage must not rehash authoritative session payload')
                    return original(path)
                with patch.object(Path,'read_bytes',read):
                    collector.bind_recovery_pair_storage(SimpleNamespace(output=recovery))
                result=collector.seal_storage(settled=True)
                point=result['checkpoint_inventory'][0]
                self.assertIn(str(paired),point['backing_references'])
                self.assertEqual(point['paired_session_storage']['session_sha256'],digest)
                self.assertGreater(point['end_observation']['backing_tree']['logical_content_bytes']['value'],len(b'data'))
                self.assertEqual(result['final']['per_run']['logical_current_state_only_bytes']['value'],0)
                self.assertEqual(paired.read_bytes(),b'goal-state')
            finally:collector.end()


class OwnedWindowCounterTests(unittest.TestCase):
    def setUp(self):
        resource_collection.original_sampler(ROOT)

    @staticmethod
    def window():
        cid='7'*64
        def endpoint(cpu, io):
            ok=lambda value,unit:dict(status='ok',value=value,unit=unit,reason=None)
            record=dict(container_id=cid,path='/sys/fs/cgroup/docker/'+cid,domain_key='owned-domain',
                cgroup_identity=[27,4110],init_pid=1790,init_start=4254,scope='task',expected_session='session',
                created_wall_ns=100,reason=None,completion='observing',
                cpu_seconds=ok(cpu,'seconds'),memory_peak_bytes=ok(999,'bytes'),
                block_io={name:ok(value,'bytes' if name.endswith('bytes') else 'operations')
                    for name,value in zip(('rbytes','wbytes','rios','wios'),io)})
            owned=dict(containers={cid:record},cpu_seconds=record['cpu_seconds'],block_io=record['block_io'])
            scope=dict(cgroup_cpu_seconds=dict(status='unavailable',value=None,reason='counter unavailable at begin'),
                cgroup_block_io={},owned_container_lifetime=owned)
            return dict(key='docker:0',scopes=dict(task=scope,combined=copy.deepcopy(scope)))
        return dict(phase='execution',status='interrupted',begin_monotonic_ns=52_342_268_586,
            end_monotonic_ns=929_465_741_748,begin_sample={'scopes':{}},end_sample={'scopes':{}},
            task_begin=[endpoint(7.754238,(23101440,40960,588,4))],
            task_end=[endpoint(227.844755,(41242624,169209856,1229,590))])

    def test_owned_endpoints_recover_window_without_using_lifetime_or_mutating_raw(self):
        row=self.window();before=copy.deepcopy(row)
        projected=resource_collection.window_counter_deltas(row)
        task=projected['task'][0];metrics=task['roles']['task']
        self.assertAlmostEqual(metrics['cpu_seconds']['value'],220.090517)
        self.assertIn('owned_container_lifetime',metrics['cpu_seconds']['source'])
        self.assertEqual({name:value['value'] for name,value in metrics['block_io'].items()},
            dict(rbytes=18141184,wbytes=169168896,rios=641,wios=586))
        self.assertEqual(metrics['memory_peaks']['status'],'not_a_phase_peak')
        self.assertEqual(projected['window_status'],'interrupted')
        self.assertEqual(task['sample_interval']['status'],'unavailable')
        self.assertIn('snapshot',task['scope'])
        self.assertFalse(projected['additive']);self.assertEqual(row,before)

    def test_execution_totals_keep_each_counter_source_and_sum_disjoint_attempts(self):
        ok=lambda value,unit:dict(status='ok',value=value,unit=unit,reason=None)
        guest=lambda busy,peak:dict(cpu={name:ok(busy*share,'seconds') for name,share in
            (('busy_seconds',1),('user_seconds',.5),('system_seconds',.5),('iowait_seconds',.1))},
            memory=dict(sampled_peak_total_minus_available_bytes=ok(peak,'bytes')))
        daemon=lambda cpu:dict(cgroups={},sampled_process_cpu_seconds=ok(cpu,'seconds'))
        rows=[]
        for begin,end in ((10.0,40.0),(50.0,70.0)):
            row=self.window()
            row['begin_sample']=dict(scopes=dict(native_daemon=daemon(begin)),whole_guest=guest(begin,100+begin))
            row['end_sample']=dict(scopes=dict(native_daemon=daemon(end)),whole_guest=guest(end,100+end))
            row['host_begin'],row['host_end']=dict(cpu_seconds=begin/10),dict(cpu_seconds=end/10)
            row['counter_deltas']=resource_collection.window_counter_deltas(row)
            rows.append(row)
        totals=resource_collection.execution_totals(rows)
        self.assertEqual(totals['guest']['busy_seconds']['value'],50.0)
        self.assertEqual(totals['guest']['sampled_peak_memory_bytes']['value'],170.0)
        self.assertAlmostEqual(totals['task']['cpu_seconds']['value'],2*220.090517)
        self.assertEqual(totals['task']['write_bytes']['value'],2*169168896)
        native=totals['method']['native_daemon']['cpu_seconds']
        self.assertEqual(native['value'],50.0);self.assertIn('sampled process',native['basis'])
        self.assertEqual(totals['harness']['cpu_seconds']['value'],5.0)
        self.assertEqual(totals['working_disk']['write_bytes']['status'],'unavailable')
        self.assertFalse(totals['additive'])
        rows[1]['counter_deltas']['whole_guest']['cpu']['busy_seconds']=dict(status='unavailable',value=None,unit='seconds',reason='lost')
        self.assertEqual(resource_collection.execution_totals(rows)['guest']['busy_seconds']['reason'],'lost')
        self.assertEqual(resource_collection.execution_totals([])['method']['status'],'not_applicable')

    def test_missing_or_changed_owned_identity_never_invents_origin(self):
        fields=('container_id','path','domain_key','cgroup_identity','init_pid','init_start',
            'scope','expected_session','created_wall_ns')
        for field in fields:
            for change in ('missing','different'):
                with self.subTest(field=field,change=change):
                    row=self.window()
                    record=next(iter(row['task_end'][0]['scopes']['task']['owned_container_lifetime']['containers'].values()))
                    if change=='missing':record.pop(field)
                    else:record[field]=[27,999] if field=='cgroup_identity' else 'changed'
                    metrics=resource_collection.window_counter_deltas(row)['task'][0]['roles']['task']
                    self.assertIsNone(metrics['cpu_seconds']['value'])
                    self.assertIsNone(metrics['block_io']['rbytes']['value'])
                    self.assertTrue(metrics['owned_container_reason'])
        row=self.window();row['task_begin']=[]
        self.assertIsNone(resource_collection.window_counter_deltas(row)['task'][0]['roles']['task']['cpu_seconds']['value'])
        row=self.window();owned=row['task_end'][0]['scopes']['task']['owned_container_lifetime']
        owned['containers']['new-incarnation']=copy.deepcopy(next(iter(owned['containers'].values())))
        self.assertIsNone(resource_collection.window_counter_deltas(row)['task'][0]['roles']['task']['cpu_seconds']['value'])

    def test_owned_fields_fail_independently_for_invalid_or_regressed_values(self):
        for invalid in (-1,float('nan'),float('inf'),True,None):
            with self.subTest(invalid=invalid):
                row=self.window();owned=row['task_end'][0]['scopes']['task']['owned_container_lifetime']
                next(iter(owned['containers'].values()))['cpu_seconds']['value']=invalid
                metrics=resource_collection.window_counter_deltas(row)['task'][0]['roles']['task']
                self.assertIsNone(metrics['cpu_seconds']['value'])
                self.assertEqual(metrics['block_io']['rbytes']['value'],18141184)
        row=self.window();record=next(iter(row['task_end'][0]['scopes']['task']['owned_container_lifetime']['containers'].values()))
        record['block_io']['wbytes']['value']=1
        metrics=resource_collection.window_counter_deltas(row)['task'][0]['roles']['task']
        self.assertIsNone(metrics['block_io']['wbytes']['value'])
        self.assertAlmostEqual(metrics['cpu_seconds']['value'],220.090517)
        record['reason']='ownership lost'
        self.assertIsNone(resource_collection.window_counter_deltas(row)['task'][0]['roles']['task']['cpu_seconds']['value'])

    def test_malformed_owned_records_or_wrong_units_do_not_publish_numbers(self):
        for change in ('malformed-record','wrong-cpu-unit','fractional-io','wrong-io-unit'):
            with self.subTest(change=change):
                row=self.window();owned=row['task_end'][0]['scopes']['task']['owned_container_lifetime']
                key=next(iter(owned['containers']));record=owned['containers'][key]
                if change=='malformed-record':owned['containers'][key]=None
                elif change=='wrong-cpu-unit':record['cpu_seconds']['unit']='milliseconds'
                elif change=='fractional-io':record['block_io']['rbytes']['value']+=.5
                else:record['block_io']['rbytes']['unit']='seconds'
                metrics=resource_collection.window_counter_deltas(row)['task'][0]['roles']['task']
                if change in ('malformed-record','wrong-cpu-unit'):
                    self.assertIsNone(metrics['cpu_seconds']['value'])
                else:self.assertIsNone(metrics['block_io']['rbytes']['value'])

    def test_generic_numbers_cannot_override_explicit_owned_identity_conflict(self):
        row=self.window()
        for side,cpu in (('task_begin',3),('task_end',8)):
            scope=row[side][0]['scopes']['task']
            scope['cgroup_cpu_seconds']=dict(status='ok',value=cpu,unit='seconds')
            scope['cgroup_block_io']={field:dict(status='ok',value=cpu,unit='bytes' if field.endswith('bytes') else 'operations')
                for field in ('rbytes','wbytes','rios','wios')}
        record=next(iter(row['task_end'][0]['scopes']['task']['owned_container_lifetime']['containers'].values()))
        record['cgroup_identity']=[27,999]
        metrics=resource_collection.window_counter_deltas(row)['task'][0]['roles']['task']
        self.assertIsNone(metrics['cpu_seconds']['value'])
        self.assertTrue(all(value['value'] is None for value in metrics['block_io'].values()))
        self.assertNotIn('owned_container_lifetime',metrics['cpu_seconds']['source'])
        self.assertTrue(metrics['owned_container_reason'])

    def test_legacy_generic_fallback_requires_retained_same_domain_proof(self):
        row=self.window()
        for side,cpu,stamp in (('task_begin',3,53_000_000_000),('task_end',8,930_000_000_000)):
            endpoint=row[side][0];endpoint['sampled_monotonic_ns']=stamp
            scope=endpoint['scopes']['task'];scope.pop('owned_container_lifetime')
            scope['cgroup_cpu_seconds']=dict(status='ok',value=cpu,unit='seconds')
            scope['cgroups']={'owned-domain':dict(path='/sys/fs/cgroup/native',domain_key='owned-domain',
                cgroup_identity=[27,4110],origin='domain counters sampled at run begin',cpu_origin_usec=1000,
                cpu_seconds=scope['cgroup_cpu_seconds'])}
        task=resource_collection.window_counter_deltas(row)['task'][0]
        self.assertEqual(task['roles']['task']['cpu_seconds']['value'],5)
        self.assertIn('cgroup_cpu_seconds',task['roles']['task']['cpu_seconds']['source'])
        self.assertEqual(task['sample_interval']['value'],877_000_000_000)
        row['task_end'][0]['scopes']['task']['cgroups']['owned-domain']['cpu_origin_usec']=2000
        self.assertIsNone(resource_collection.window_counter_deltas(row)['task'][0]['roles']['task']['cpu_seconds']['value'])
        row['task_end'][0]['scopes']['task']['cgroups']['owned-domain']['cpu_origin_usec']=1000
        row['task_end'][0]['scopes']['task']['cgroups']['owned-domain']['cgroup_identity']=[27,999]
        self.assertIsNone(resource_collection.window_counter_deltas(row)['task'][0]['roles']['task']['cpu_seconds']['value'])
        row['task_end'][0]['sampled_monotonic_ns']=52_000_000_000
        self.assertIsNone(resource_collection.window_counter_deltas(row)['task'][0]['sample_interval']['value'])

    def test_legacy_numbers_without_domain_proof_remain_unavailable_in_raw_context(self):
        row=self.window()
        for side,cpu in (('task_begin',3),('task_end',8)):
            scope=row[side][0]['scopes']['task'];scope.pop('owned_container_lifetime')
            scope['cgroup_cpu_seconds']=dict(status='ok',value=cpu,unit='seconds')
        saved=copy.deepcopy(row)
        value=resource_collection.window_counter_deltas(row)['task'][0]['roles']['task']['cpu_seconds']
        self.assertIsNone(value['value'])
        self.assertIn('domain set missing',value['reason'])
        self.assertIn('cgroup_cpu_seconds',value['source'])
        self.assertEqual(row,saved)

    def test_task_snapshot_copies_existing_event_timestamp_without_another_sample(self):
        from unittest.mock import Mock
        snapshot=dict(scopes={},monotonic_ns=123,label='trial-phase-boundary')
        sampler=SimpleNamespace(_finished=None,event=Mock(return_value=snapshot))
        resources=resource_collection.TrialResources.__new__(resource_collection.TrialResources)
        resources.task_window_collectors=[SimpleNamespace(sampler=sampler)]
        result=resources._task_window_sample()[0]
        sampler.event.assert_called_once_with('trial-phase-boundary')
        self.assertEqual(result['sampled_monotonic_ns'],123)
        self.assertEqual(result['sample_label'],'trial-phase-boundary')

    def test_sampled_empty_io_projection_preserves_new_device_origin_and_report_status(self):
        from reporting import metric_rows
        sampler = resource_collection.original_sampler(ROOT)
        zero = {'8:0':dict(rbytes=0, wbytes=0, rios=0, wios=0)}
        populated = {'8:0':dict(rbytes=0, wbytes=50, rios=0, wios=1)}
        for owned in (False, True):
            for case in ('empty', 'zero', 'new-device'):
                with self.subTest(owned=owned, case=case):
                    row = self.window()
                    initial = zero if case == 'zero' else {}
                    final = populated if case == 'new-device' else initial
                    for side, devices, cpu in (('task_begin', initial, 3), ('task_end', final, 8)):
                        scope = row[side][0]['scopes']['task']
                        io = sampler._block_io_report({'block_io':dict(initial=initial, latest=devices)})
                        if owned:
                            next(iter(scope['owned_container_lifetime']['containers'].values()))['block_io'] = io
                        else:
                            scope.pop('owned_container_lifetime')
                            scope['cgroup_cpu_seconds'] = dict(status='ok', value=cpu, unit='seconds', reason=None)
                            scope['cgroup_block_io'] = io
                            scope['cgroups'] = {'domain':dict(path='/sys/fs/cgroup/owned', domain_key='domain',
                                cgroup_identity=[27,4110], origin='retained begin', cpu_origin_usec=1000, block_io=io)}
                    before = copy.deepcopy(row)
                    projected = resource_collection.window_counter_deltas(row)
                    exported = next(value for value in metric_rows(projected)
                        if value['metric'] == 'task.0.roles.task.block_io.wbytes')
                    self.assertEqual(exported['value'], None if case == 'empty' else 50 if case == 'new-device' else 0)
                    self.assertEqual(exported['status'], 'unavailable' if case == 'empty' else 'ok')
                    self.assertEqual(projected['task'][0]['roles']['task']['cpu_seconds']['status'], 'ok')
                    self.assertEqual(row, before)


class WorkingDiskWindowTests(unittest.TestCase):
    def test_execution_reads_two_disk_endpoints_independent_of_tools_and_exports_metrics(self):
        resource_collection.original_sampler(ROOT)
        import resource_metrics
        from reporting import metric_rows
        self.assertTrue(hasattr(resource_metrics,'WorkingDiskIO'),'common working disk producer missing')
        for tools in (0,20):
            with self.subTest(tools=tools), tempfile.TemporaryDirectory() as temporary:
                output=Path(temporary).resolve()
                disk=output/'sys/block/vdb';disk.mkdir(parents=True)
                proc=output/'proc';(proc/'self').mkdir(parents=True);(proc/'sys/kernel/random').mkdir(parents=True)
                (proc/'sys/kernel/random/boot_id').write_text('234275e4-5821-44c1-a531-f981d54a5532')
                (proc/'self/mountinfo').write_text('44 22 252:16 / /mnt/experiment rw - ext4 /dev/vdb rw\n')
                for name,text in dict(serial='afseval-0123456789ab',dev='252:16',size='4096',
                        stat='10 0 20 0 30 0 40 0 0 0 0').items(): (disk/name).write_text(text)
                state=output/'state';state.mkdir(mode=0o700)
                receipt=state/'afseval-0123456789ab.json'
                receipt.write_text(json.dumps(dict(owner='agentsfs-eval-disk-guest-v1',state='formatted',serial='afseval-0123456789ab',
                    bytes=2097152,mountpoint='/mnt/experiment',initial_major_minor='252:16',uuid='407f3e45-79bc-4377-9c3c-ff6f9bdfb90b')))
                receipt.chmod(0o600)
                dev=output/'dev';(dev/'disk/by-uuid').mkdir(parents=True);(dev/'vdb').touch()
                (dev/'disk/by-uuid/407f3e45-79bc-4377-9c3c-ff6f9bdfb90b').symlink_to('../../vdb')
                producer=resource_metrics.WorkingDiskIO(system='Linux',sys_root=output/'sys',proc_root=proc,state_root=state,dev_root=dev)
                reads=[];read_text=Path.read_text
                def tracked(path,*args,**kwargs):
                    if path == disk/'stat':reads.append('disk')
                    return read_text(path,*args,**kwargs)
                execution=dict(collection_enabled=True,resource_sampling_interval_s=60)
                with patch.object(resource_metrics,'WorkingDiskIO',return_value=producer),patch.object(Path,'read_text',tracked):
                    events=EventLog(output/'events',{})
                    collector=resource_collection.TrialResources(ROOT,output,events,system='Darwin',execution=execution)
                    try:
                        self.assertEqual(reads,[])
                        event=collector.sampler.event
                        def sampled(*args,**kwargs):
                            reads.append(args[0]);return event(*args,**kwargs)
                        collector.sampler.event=sampled
                        collector.begin_window('preparation');collector.end_window('preparation')
                        self.assertNotIn('disk',reads)
                        import time
                        collector.task_window_collectors.append(SimpleNamespace(boundary_snapshot=lambda:
                            dict(sampled_monotonic_ns=time.monotonic_ns())))
                        collector.begin_window('execution')
                        self.assertEqual(reads[-1],'disk')
                        for _ in range(tools): events.emit('tool-call-start',tool='bash')
                        self.assertEqual(reads.count('disk'),1)
                        collector.begin_window('execution')  # Repeated begin is a no-op.
                        collector.end_window('execution',key='absent')
                        self.assertEqual(reads.count('disk'),1)
                        (disk/'stat').write_text('12 0 23 0 35 0 47 0 0 0 0')
                        reads.clear();collector.end_window('execution')
                        self.assertEqual(reads[0],'disk')
                        self.assertEqual(reads.count('disk'),1)
                        row=collector.windows[-1]
                        self.assertLessEqual(row['begin_monotonic_ns'],row['task_begin'][0]['sampled_monotonic_ns'])
                        self.assertLess(row['task_begin'][0]['sampled_monotonic_ns'],row['working_disk_begin']['sampled_monotonic_ns'])
                        self.assertLessEqual(row['task_begin'][0]['sampled_monotonic_ns'],row['end_monotonic_ns'])
                        self.assertLessEqual(row['end_monotonic_ns'],row['task_end'][0]['sampled_monotonic_ns'])
                        self.assertLess(row['end_monotonic_ns'],row['working_disk_end']['sampled_monotonic_ns'])
                        projected=row['counter_deltas']['working_disk_io']
                        self.assertEqual(projected['write_bytes']['value'],3584)
                        exported=next(v for v in metric_rows(row['counter_deltas']) if v['metric']=='working_disk_io.write_bytes')
                        self.assertEqual(exported['value'],3584)
                        self.assertIn('vdb',exported['scope']);self.assertIn('execution',exported['boundary'])
                        before=copy.deepcopy(row)
                        self.assertEqual(resource_collection.window_counter_deltas(row)['working_disk_io'],projected)
                        self.assertEqual(before,row)
                    finally:collector.end()

    def test_disabled_collection_never_binds_or_reads_work_disk(self):
        resource_collection.original_sampler(ROOT)
        import resource_metrics
        self.assertTrue(hasattr(resource_metrics,'WorkingDiskIO'),'common working disk producer missing')
        with tempfile.TemporaryDirectory() as temporary, patch.object(resource_metrics,'WorkingDiskIO',
                side_effect=AssertionError('disabled collection tried disk binding')):
            output=Path(temporary);events=EventLog(output/'events',{})
            collector=resource_collection.TrialResources(ROOT,output,events,system='Darwin',
                execution=dict(collection_enabled=False,resource_sampling_interval_s=60))
            try:
                collector.begin_window('execution');collector.end_window('execution')
                self.assertNotIn('working_disk_begin',collector.windows[-1])
            finally:collector.end()


if __name__ == '__main__':
    unittest.main()
