"""Canonical retained boundary storage, independent POSIX oracle and size units.

No retired runner/evaluator or legacy metrics adapter. The collector's detailed
partition/race/cross-component hardlink tests remain in trace/tests/test_metrics.
"""
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

HARNESS=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(HARNESS/'trace'))
from storage_metrics import StorageSampler


def allocated(roots):
    """Independent POSIX inode union; regular/symlink data are never read."""
    seen=set();total=0
    for root in roots:
        for path in [root,*root.rglob('*')]:
            info=path.lstat();key=(info.st_dev,info.st_ino)
            if key not in seen:
                seen.add(key);total+=info.st_blocks*512
    return total


class StorageAccountingTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup);self.root=Path(temp.name).resolve()
        self.base=self.root/'base';self.mount=self.root/'mount';self.scope=self.root/'scope';self.controller=self.root/'controller'
        for path in [self.base/'lower',self.base/'upper',self.base/'u1',self.base/'sidecar',self.mount,self.scope,self.controller]:
            path.mkdir(parents=True)
            with (path/'sparse').open('wb') as out:out.truncate(8*1024*1024)
        (self.controller/'controller.json').write_text('{}')
        (self.controller/'controller.journal').write_text('event\n')
        (self.base/'upper/payload').write_bytes(b'x'*65536)
        # One inode with two retained pathnames; apparent bytes and allocation
        # must continue to have separate, explicit meanings.
        os.link(self.base/'upper/payload',self.base/'u1/shared-payload')
        (self.base/'.agentfs-state').write_text(str(self.base/'upper')+'\n')
        self.declaration={'roots':{'base':[self.base],'controller':[self.controller],'scope_control':[self.scope]},
                          'active_upper_pointer':self.base/'.agentfs-state'}
        self.roots=[self.base,self.controller,self.scope]

    def sampler(self):
        return StorageSampler([self.mount],self.roots,isolated_domain=True,storage_partitions=self.declaration)

    def test_aggregate_boundaries_preserve_totals_without_detailed_walks(self):
        import storage_metrics
        sys.path.insert(0,str(HARNESS))
        from live.report import storage_metrics as imported_storage
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);live=root/'live';live.mkdir();history=root/'history';history.mkdir()
            with (live/'sparse').open('wb') as stream:stream.truncate(1024*1024)
            os.link(live/'sparse',history/'shared');(live/'link').symlink_to(history,target_is_directory=True)
            sampler=StorageSampler([live],[live,history,history/'shared'],aggregate_only=True,
                isolated_domain=True,purpose_groups={'unused':{'retained':[root/'missing']}},
                storage_partitions={'invalid':'must not classify'})
            original=storage_metrics.collect_tree;walks=[]
            def measured(roots,**kwargs):
                walks.append(tuple(roots));self.assertFalse(kwargs.get('reference_groups'))
                self.assertIsNone(kwargs.get('storage_partitions'))
                return original(roots,**kwargs)
            with patch.object(storage_metrics,'collect_tree',side_effect=measured),patch.object(Path,'open',side_effect=AssertionError('no payload reads')):
                sampler.begin();sampler.event('checkpoint-completed',{'checkpoint_id':'one','completion_status':'completed'})
                report=sampler.end({'settled':True});self.assertEqual(sampler.end(),report)
            self.assertEqual(len(walks),4)
            self.assertFalse(report['events'][1]['tree_scan_performed'])
            self.assertEqual(report['final']['allocated_domain']['inode_allocated_bytes']['value'],allocated([live,history]))
            self.assertEqual(report['final']['logical_tree']['logical_content_bytes']['value'],1024*1024)
            self.assertEqual(report['final']['purpose_groups'],{})
            self.assertEqual(report['final']['purpose_inode_ledger']['status'],'not-collected')
            self.assertEqual(report['accounting_revision'],'storage-boundary-v1')
            self.assertNotIn('inode_membership',report['final']['allocated_domain'])
            observed=imported_storage(report)['final.per_run.total_retained_bytes']
            self.assertEqual(observed['value'],allocated([live,history]))
            self.assertEqual(observed['accounting_revision'],'storage-boundary-v1')
            old=StorageSampler([live],[live],isolated_domain=True,no_history=True);old.begin();old=old.end()
            self.assertEqual(imported_storage(old)['final.per_run.total_retained_bytes']['accounting_revision'],'storage-direct-v3')

    def test_aggregate_nocp_reuses_one_walk_per_boundary_and_missing_stays_null(self):
        import storage_metrics
        with tempfile.TemporaryDirectory() as temporary:
            live=Path(temporary);(live/'payload').write_bytes(b'payload')
            sampler=StorageSampler([live],[live],aggregate_only=True,no_history=True,isolated_domain=True,current_native_roots=[live])
            with patch.object(storage_metrics,'collect_tree',wraps=storage_metrics.collect_tree) as measured:
                sampler.begin();sampler.event('save',{'checkpoint_id':'none'});report=sampler.end()
            self.assertEqual(measured.call_count,2)
            pair=report['final']['per_run'];self.assertEqual(pair['total_retained_bytes']['value'],pair['current_state_only_bytes']['value'])
            self.assertEqual(pair['storage_amplification']['value'],1)
            missing=StorageSampler([live],[live,live/'missing'],aggregate_only=True,isolated_domain=True)
            missing.begin();self.assertIsNone(missing.end()['final']['per_run']['total_retained_bytes']['value'])
            target=live/'target';target.mkdir();(target/'data').write_bytes(b'bytes')
            alias=live/'alias';alias.symlink_to(target,target_is_directory=True)
            linked=StorageSampler([alias,alias/'data'],[alias,alias/'data'],aggregate_only=True,no_history=True,isolated_domain=True)
            linked.begin();self.assertEqual(linked.end()['final']['per_run']['logical_current_state_only_bytes']['value'],5)

    def test_initial_final_snapshots_keep_allocated_and_apparent_units_distinct(self):
        sampler=self.sampler();initial=sampler.begin();final=sampler.end()['final']
        for boundary in (initial,final):
            with self.subTest(boundary=boundary['label']):
                domain=boundary['allocated_domain'];partitions=domain['native_partitions']
                self.assertEqual(domain['inode_allocated_bytes']['value'],allocated(self.roots))
                self.assertEqual(domain['inode_allocated_bytes']['unit'],'bytes')
                self.assertGreater(domain['logical_content_bytes']['value'],domain['inode_allocated_bytes']['value'])
                self.assertTrue(partitions['additive_safe'])
                for name,paths in self.declaration['roots'].items():
                    self.assertEqual(partitions['components'][name]['inode_allocated_bytes']['value'],allocated(paths))
                for name,path in [('baseline_lower_bytes',self.base/'lower'),('sidecar_bytes',self.base/'sidecar')]:
                    self.assertEqual(partitions['subsets'][name]['value'],allocated([path]))
                self.assertEqual(boundary['logical_tree']['logical_content_bytes']['value'],8*1024*1024)
                self.assertIsNone(domain['exclusive_physical_bytes']['value'])

    def test_retained_snapshot_survives_late_grader_writes_without_rescan(self):
        sampler=self.sampler();sampler.begin();retained=sampler.end();before=copy.deepcopy(retained)
        path=self.root/'storage-metrics.json';path.write_text(json.dumps(retained));bytes_before=path.read_bytes()
        (self.scope/'late-grader-write').write_bytes(b'x'*65536)
        (self.mount/'late-grader-output').write_bytes(b'y'*65536)
        self.assertGreater(allocated(self.roots),before['final']['allocated_domain']['inode_allocated_bytes']['value'])
        with patch('storage_metrics.collect_tree',side_effect=AssertionError('completed boundary must not rescan')):
            # Later report generation and repeated end() retain the measured
            # boundary, rather than replacing it with post-scoring filesystem.
            self.assertEqual(sampler.end(),before)
            self.assertEqual(json.loads(path.read_text()),before)
        self.assertEqual(path.read_bytes(),bytes_before)

    def test_retained_reports_cannot_mutate_sampler_final_boundary(self):
        sampler=self.sampler();sampler.begin();report=sampler.end()
        expected=allocated(self.roots)
        report['final']['allocated_domain']['inode_allocated_bytes']['value']=0
        self.assertEqual(sampler.end()['final']['allocated_domain']['inode_allocated_bytes']['value'],expected)

    def test_live_checkpoint_size_helper_uses_allocated_units_for_independent_domains(self):
        spec=importlib.util.spec_from_file_location('storage_checkpoint',HARNESS/'vm-scripts/agentfs_checkpoint.py')
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        checkpoint=module.ResidentCheckpoint(None,self.base,self.mount,self.root/'metrics.json')
        calls=[]
        def measured(argv,*,deadline):
            # Keep this Linux-only operational helper's real argument policy;
            # POSIX oracle replaces du at the process boundary on macOS too.
            self.assertEqual(argv[:4],['du','-s','-B1','--']);calls.append(Path(argv[4]))
            return SimpleNamespace(stdout=str(allocated([Path(argv[4])]))+'\t'+str(argv[4])+'\n')
        with patch.object(checkpoint,'_run',side_effect=measured):
            self.assertEqual(checkpoint._sizes(self.base/'upper'),tuple(allocated([path]) for path in (self.base/'upper',self.mount,self.base)))
        self.assertEqual(calls,[self.base/'upper',self.mount,self.base])


class PerRunStorageTests(unittest.TestCase):
    def test_same_run_history_keeps_inherited_current_and_checkpoint_data_separate(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); live=root/'live'; history=root/'history'
            live.mkdir();history.mkdir()
            (live/'inherited').write_bytes(b'a'*8192)
            (live/'home-cache-tmp').write_bytes(b'b'*4096)
            sampler=StorageSampler([live],[live,history],isolated_domain=True,
                comparison_kind='retained-vs-current-view-reference',
                identity={'run_id':'one','arm':'opt'})
            sampler.begin()
            (history/'old').write_bytes(b'old'*4096)
            (live/'inherited').write_bytes(b'new')
            point=sampler.event('checkpoint-completed',{'checkpoint_id':'cp-1','parent_id':None,
                'completion_status':'completed','receipt':{'generation':1}})
            self.assertFalse(point['tree_scan_performed'])
            report=sampler.end()
            final=report['final']['per_run']
            self.assertEqual(final['logical_current_state_only_bytes']['value'],4099)
            self.assertEqual(final['logical_total_retained_bytes']['value'],16387)
            self.assertEqual(final['current_state_only_bytes']['basis'],'current_view_reported_inode_allocation')
            self.assertEqual(final['storage_amplification']['value'],
                allocated([live,history])/allocated([live]))
            self.assertEqual(final['checkpoint_overhead_bytes']['value'],
                final['total_retained_bytes']['value']-final['current_state_only_bytes']['value'])
            self.assertEqual(final['comparison_kind'],'retained-vs-current-view-reference')
            self.assertEqual(report['checkpoint_inventory'][0]['checkpoint_id'],'cp-1')
            self.assertEqual(report['checkpoint_inventory'][0]['creation_observation']['phase'],'native-completion')
            self.assertTrue((history/'old').is_file())
            self.assertEqual(report['identity']['run_id'],'one')

    def test_no_history_pair_is_equal_and_signed_growth_survives_delete(self):
        with tempfile.TemporaryDirectory() as temporary:
            live=Path(temporary);(live/'large').write_bytes(b'x'*65536)
            sampler=StorageSampler([live],[live],isolated_domain=True,no_history=True)
            sampler.begin();(live/'large').unlink();report=sampler.end()
            final=report['final']['per_run']
            self.assertEqual(final['total_retained_bytes']['value'],final['current_state_only_bytes']['value'])
            self.assertEqual(final['checkpoint_overhead_bytes']['value'],0)
            self.assertLess(report['per_run_growth']['total_retained_bytes']['value'],0)
            self.assertEqual(report['checkpoint_inventory'],[])

    def test_direct_view_preserves_pathnames_and_inode_allocation_without_payload_reads(self):
        with tempfile.TemporaryDirectory() as temporary:
            live=Path(temporary);p=live/'sparse'
            with p.open('wb') as out:out.seek(8*1024*1024);out.write(b'end')
            os.link(p,live/'linked')
            (live/'duplicate').write_bytes(b'same bytes')
            (live/'duplicate-again').write_bytes(b'same bytes')
            (live/'@history').mkdir();(live/'@history/old').write_bytes(b'x'*9000)
            home=live/'home';(home/'@hidden').mkdir(parents=True);(home/'@hidden/data').write_bytes(b'old')
            sampler=StorageSampler([live],[live],isolated_domain=True,logical_root_excludes=('@*',),
                purpose_groups={'task_state.home':dict(current=[home])})
            expected=sum(path.lstat().st_blocks*512 for path in (live,p,live/'duplicate',live/'duplicate-again',home,home/'@hidden',home/'@hidden/data'))
            with patch('pathlib.Path.open',side_effect=AssertionError('storage must not read application contents')), \
                    patch('shutil.copy2',side_effect=AssertionError('storage must not copy')), \
                    patch('os.listxattr',side_effect=AssertionError('xattrs are outside byte accounting'),create=True):
                sampler.begin();report=sampler.end()
            pair=report['final']['per_run']
            self.assertEqual(pair['current_state_only_bytes']['value'],expected)
            self.assertEqual(pair['logical_current_state_only_bytes']['value'],2*(8*1024*1024+3)+23)
            self.assertEqual(report['final']['purpose_groups']['task_state.home']['current']['logical_content_bytes']['value'],0)
            self.assertEqual(pair['storage_amplification']['status'],'ok')
            self.assertFalse(pair['storage_amplification']['exact_physical'])

    def test_same_view_purposes_reuse_boundary_walk_and_keep_missing_roots_unavailable(self):
        with tempfile.TemporaryDirectory() as temporary:
            live=Path(temporary);(live/'payload').write_bytes(b'payload')
            sampler=StorageSampler([live],[live],isolated_domain=True,no_history=True,purpose_groups={
                'task_state.project':dict(current=[live],retained=[live]),
                'agent_state':dict(current=[live/'missing'],retained=[live/'missing'])})
            original=os.scandir;walks=[]
            def scan(path):
                walks.append(Path(path))
                return original(path)
            with patch('os.scandir',side_effect=scan):
                sampler.begin();final=sampler.end()['final']
            self.assertEqual(final['per_run']['storage_amplification']['value'],1)
            self.assertEqual(final['purpose_groups']['task_state.project']['current']['logical_content_bytes']['value'],7)
            self.assertEqual(final['purpose_groups']['agent_state']['current']['status'],'unavailable')
            self.assertEqual(final['purpose_groups']['agent_state']['retained']['status'],'unavailable')
            self.assertEqual(walks,[live,live])

    def test_zero_current_does_not_claim_ratio(self):
        with tempfile.TemporaryDirectory() as temporary:
            sampler=StorageSampler([temporary],[temporary],no_history=True,isolated_domain=True)
            sampler.begin();row=sampler.end()['final']['per_run']
            self.assertIsNone(row['logical_storage_amplification']['value'])


    def test_native_leaf_decomposition_adds_only_disjoint_external_storage(self):
        from storage_metrics import native_domain_pair
        def m(value):return dict(status='ok',value=value,unit='bytes',reason=None)
        native=dict(dataset='pool/owned',properties={name:m(value) for name,value in
            dict(used=132,usedbydataset=100,usedbysnapshots=25,usedbyrefreservation=7,usedbychildren=0).items()})
        external=dict(inode_allocated_bytes=m(30),reference_groups={
            'process':dict(inode_allocated_bytes=m(20)),
            'history_metadata':dict(inode_allocated_bytes=m(0)),
            'current_metadata':dict(inode_allocated_bytes=m(10))})
        pair=native_domain_pair(native,external,qualified=True)
        self.assertEqual(pair['total_retained_bytes']['value'],155)
        self.assertEqual(pair['current_state_only_bytes']['value'],110)
        self.assertEqual(pair['filesystem_only']['total_retained_bytes']['value'],125)
        self.assertEqual(pair['filesystem_only']['current_state_only_bytes']['value'],100)
        self.assertEqual(pair['components']['reservation_bytes']['value'],7)
        native['properties']['usedbychildren']=m(1)
        self.assertIsNone(native_domain_pair(native,external,qualified=True)['total_retained_bytes']['value'])
        native['properties']['usedbychildren']=m(0)
        del native['properties']['usedbydataset']
        self.assertIsNone(native_domain_pair(native,external,qualified=True)['current_state_only_bytes']['value'])

    def test_native_total_does_not_require_optional_purpose_breakdown(self):
        from storage_metrics import native_domain_pair
        m=lambda value:dict(status='ok',value=value,unit='bytes')
        native=dict(properties={name:m(value) for name,value in
            dict(used=125,usedbydataset=100,usedbysnapshots=25,usedbyrefreservation=0,usedbychildren=0).items()})
        external=dict(inode_allocated_bytes=m(30),reference_groups={})
        pair=native_domain_pair(native,external,qualified=True)
        self.assertEqual(pair['total_retained_bytes']['value'],155)
        self.assertIsNone(pair['current_state_only_bytes']['value'])
        self.assertIsNone(pair['components']['e_process']['value'])
        external['reference_groups']={name:dict(inode_allocated_bytes=m(30)) for name in ('process','history_metadata','current_metadata')}
        pair=native_domain_pair(native,external,qualified=True)
        self.assertEqual(pair['total_retained_bytes']['value'],155)  # overlapping purpose groups are not added
        self.assertIsNone(native_domain_pair(native,external,qualified=False)['total_retained_bytes']['value'])
        external['inode_allocated_bytes']=dict(status='unavailable',value=None)
        self.assertIsNone(native_domain_pair(native,external,qualified=True)['total_retained_bytes']['value'])

    def test_crab_sampler_excludes_dataset_alias_and_counts_external_hardlinks_once(self):
        from storage_metrics import ZFS_PROPERTIES
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary).resolve();bundle=root/'bundle';rootfs=bundle/'rootfs';rootfs.mkdir(parents=True)
            project=rootfs/'app';project.mkdir();(project/'visible').write_bytes(b'z'*20)
            process=root/'checkpoints';process.mkdir();(process/'dump').write_bytes(b'd'*8192)
            os.link(process/'dump',process/'dump-link');(process/'equal-content-distinct').write_bytes(b'd'*8192)
            history=root/'history';history.mkdir();(history/'manifest').write_text('{}')
            (bundle/'config.json').write_text('{}')
            alias=bundle/'dataset-alias';alias.mkdir();(alias/'also-visible').write_bytes(b'z'*20)
            current=root/'current.json';current.write_text('{}')
            identity=dict(status='ok',dataset='pool/owned',guid='123',mountpoint=str(rootfs),origin='pool/base@ready')
            native=dict(rootfs=rootfs,ownership_proven=True,external_groups=dict(
                process=[process,process/'dump'],history_metadata=[history],current_metadata=[bundle,current]))
            original_stat=Path.stat
            def dataset_stat(path,*args,**kwargs):
                info=original_stat(path,*args,**kwargs)
                if path == rootfs or rootfs in path.parents:
                    fields={name:getattr(info,name) for name in dir(info) if name.startswith('st_')};fields['st_dev']=999;return SimpleNamespace(**fields)
                return info
            def mounts(path,**kwargs):
                is_dataset=path == rootfs or rootfs in path.parents or path == alias or alias in path.parents
                return dict(mount_id='2' if is_dataset else '1',device='0:999' if is_dataset else '8:1',root='/',
                    mountpoint=str(rootfs) if is_dataset else '/',filesystem='zfs' if is_dataset else 'ext4',source='pool/owned' if is_dataset else '/dev/root')
            # External accounting now captures/indexes the table once; provide
            # the same native mount fixture at that boundary, not just the
            # public single-path identity wrapper used by dataset validation.
            mount_rows=[mounts(root),mounts(rootfs),dict(mounts(alias),mountpoint=str(alias))]
            def zfs(argv,**kwargs):
                values=dict.fromkeys(ZFS_PROPERTIES,0);values.update(used=132,usedbydataset=100,usedbysnapshots=25,usedbyrefreservation=7)
                return SimpleNamespace(stdout=''.join(name+'\t'+str(values[name])+'\n' for name in ZFS_PROPERTIES))
            sampler=StorageSampler([project],[bundle,process,history,current],isolated_domain=True,zfs_dataset='pool/owned',zfs_sync_timeout_s=600,
                native_accounting=native,purpose_groups={'native_metadata.current':dict(current=[bundle,current],
                    retained=[bundle,current],exclude_paths=[rootfs,alias])},zfs_runner=zfs)
            with patch('storage_metrics.collect_zfs_identity',return_value=identity),patch('storage_metrics.mount_identity',side_effect=mounts),patch.object(Path,'stat',dataset_stat),patch('storage_metrics._mount_table',return_value=mount_rows):
                sampler.begin();report=sampler.end()
            final=report['final'];pair=final['per_run'];domains=final['native_domains']
            external_expected=allocated([process,history,current])+bundle.stat().st_blocks*512+(bundle/'config.json').stat().st_blocks*512
            self.assertEqual(domains['external_ledger']['inode_allocated_bytes']['value'],external_expected,domains['external_ledger']['errors'])
            self.assertEqual(pair['total_retained_bytes']['value'],125+external_expected)
            self.assertEqual(pair['current_state_only_bytes']['value'],100+allocated([current])+bundle.stat().st_blocks*512+(bundle/'config.json').stat().st_blocks*512)
            self.assertEqual(pair['filesystem_only']['storage_amplification']['value'],1.25)
            self.assertEqual(domains['components']['e_process']['value'],allocated([process]))
            self.assertEqual(final['purpose_groups']['native_metadata.current']['current']['logical_content_bytes']['value'],4)
            self.assertFalse(any(item['device']==999 for item in domains['external_ledger']['inode_membership']))
            self.assertEqual(sum('process' in item['references'] for item in domains['external_ledger']['inode_membership']),3)
            aggregate=StorageSampler([project],[bundle,process,history,current],isolated_domain=True,zfs_dataset='pool/owned',zfs_sync_timeout_s=600,
                native_accounting=native,aggregate_only=True,zfs_runner=zfs)
            import storage_metrics
            with patch('storage_metrics.collect_zfs_identity',return_value=identity),patch('storage_metrics.mount_identity',side_effect=mounts),patch.object(Path,'stat',dataset_stat),patch('storage_metrics._mount_table',return_value=mount_rows), \
                    patch('storage_metrics.collect_tree',wraps=storage_metrics.collect_tree) as boundary_walks:
                aggregate.begin();simple=aggregate.end()['final']
            self.assertEqual(boundary_walks.call_count,4)  # current + external, at two boundaries
            self.assertEqual(simple['allocated_domain']['status'],'not-collected')
            self.assertIsNone(simple['per_run']['logical_total_retained_bytes']['value'])
            self.assertIsNone(simple['allocated_domain']['inode_allocated_bytes']['value'])
            for name in ('total_retained_bytes','current_state_only_bytes','storage_amplification'):
                self.assertEqual(simple['per_run'][name]['value'],pair[name]['value'])
                self.assertEqual(simple['per_run'][name]['accounting_revision'],'storage-boundary-v1')
            self.assertNotIn('inode_membership',simple['native_domains']['external_ledger'])
            self.assertEqual(simple['purpose_inode_ledger']['status'],'not-collected')
            for failure in ('identity_change','unknown_nested_mount'):
                nested=process/'unrecognized';nested.mkdir(exist_ok=True)
                def observed_mount(path,**kwargs):
                    if failure == 'unknown_nested_mount' and path == nested:
                        return dict(mounts(path),mount_id='3')
                    return mounts(path)
                identities=([identity,dict(identity,guid='456')]*2 if failure == 'identity_change' else [identity]*4)
                failure_rows=mount_rows+([dict(mounts(nested),mount_id='3',mountpoint=str(nested))] if failure=='unknown_nested_mount' else [])
                with patch('storage_metrics.collect_zfs_identity',side_effect=identities),patch('storage_metrics.mount_identity',side_effect=observed_mount),patch.object(Path,'stat',dataset_stat),patch('storage_metrics._mount_table',return_value=failure_rows):
                    sampler=StorageSampler([project],[bundle,process,history,current],isolated_domain=True,zfs_dataset='pool/owned',zfs_sync_timeout_s=600,native_accounting=native,zfs_runner=zfs)
                    sampler.begin();bad=sampler.end()['final']
                self.assertIsNone(bad['per_run']['storage_amplification']['value'],failure)
                self.assertEqual(bad['zfs']['properties']['used']['value'],132)
                nested.rmdir()
            # A wrong observed mount identity must retain raw properties and block the pair.

            with patch('storage_metrics.collect_zfs_identity',return_value=identity),patch('storage_metrics.mount_identity',return_value=dict(mount_id='wrong',filesystem='ext4',source='/dev/root',mountpoint='/')),patch.object(Path,'stat',dataset_stat),patch('storage_metrics._mount_table',return_value=mount_rows):
                sampler=StorageSampler([project],[bundle,process,history,current],isolated_domain=True,zfs_dataset='pool/owned',zfs_sync_timeout_s=600,native_accounting=native,zfs_runner=zfs)
                sampler.begin();bad=sampler.end()['final']
            self.assertEqual(bad['zfs']['properties']['used']['value'],132)
            self.assertIsNone(bad['per_run']['storage_amplification']['value'])

    def test_pair_contract_rejects_state_mismatch_and_preserves_signed_difference(self):
        from storage_metrics import _pair
        def operand(value,state):return dict(status='ok',value=value,unit='bytes',reason=None,
            basis='inode_allocation',scope='owned',state_identity=state)
        total,current=operand(3,{'run_id':'one'}),operand(5,{'run_id':'one'})
        overhead,ratio=_pair(total,current,comparison_kind='retained-vs-current-view-reference',qualified=True)
        self.assertEqual(overhead['value'],-2);self.assertEqual(ratio['value'],0.6)
        current['state_identity']={'run_id':'other'}
        self.assertIsNone(_pair(total,current,comparison_kind='retained-vs-current-view-reference',qualified=True)[1]['value'])

class NativeStorageDeclarationTests(unittest.TestCase):
    def test_each_real_driver_declares_effective_view_and_owned_backing(self):
        sys.path.insert(0,str(HARNESS))
        from agentsfs.driver import AgentSfsDriver
        from methods.branchfs import BranchFS
        from methods.contextfs import ContextFS
        from methods.deltafs_core import DeltaFSCore
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary).resolve()
            adapter=SimpleNamespace(workspace=root/'merged',base=root/'base',state=root/'controller',
                storage_paths=[root/'base',root/'controller'],storage_partitions={'roots':{}},storage_excluded_paths=[])
            agentsfs=object.__new__(AgentSfsDriver);agentsfs.adapter=adapter
            declaration=agentsfs.storage_layout()
            self.assertEqual(declaration['logical_roots'][0],root/'merged')
            self.assertIn(root/'base/.agentfs-state',declaration['logical_roots'])
            adapter.runtime=root/'native-runtime'
            self.assertIn(adapter.runtime,agentsfs.storage_layout()['harness_exclude_paths'])
            adapter.metrics=root/'metrics.json'
            native_checkpoint=dict(generation=1,finished_at_ns=1792330826082939092,hot_success=True)
            adapter.metrics.write_text(json.dumps({'checkpoint_events':[native_checkpoint]}))
            inventory=agentsfs.storage_inventory()[0]
            self.assertEqual(inventory['native_completed_at_ns'],1792330826082939092)
            self.assertEqual(inventory['native_clock'],'Unix epoch nanoseconds (time.time_ns)')
            self.assertNotIn('completion_monotonic_ns',inventory)
            self.assertEqual(inventory['native_receipt'],native_checkpoint)
            branch=object.__new__(BranchFS);branch.workspace=root/'branch-current'
            branch.adapter=SimpleNamespace(storage_paths=[root/'seed',root/'store'])
            self.assertEqual(branch.storage_layout()['allocated_roots'],[root/'seed',root/'store'])
            self.assertEqual(branch.storage_layout()['logical_root_excludes'],('@*','.branchfs_ctl'))
            context=object.__new__(ContextFS)
            context.mount=root/'cas-current';context.source=root/'source';context.store=root/'cas';context.state=root/'state'
            self.assertEqual(context.storage_layout()['allocated_roots'],[root/'source',root/'cas',root/'state'])
            delta=object.__new__(DeltaFSCore);delta.workspace=root/'delta-current';delta.native_root=root/'native'
            self.assertEqual(delta.storage_layout()['allocated_roots'],[root/'native/lower',root/'native/layers',root/'native/state.json',root/'native/checkpoints.jsonl'])
            for driver in (agentsfs,branch,context,delta):
                purpose=driver.storage_layout()
                self.assertEqual(purpose['comparison_kind'],'retained-vs-current-view-reference')
                self.assertIn('task_state.project',purpose['purpose_groups'])
                self.assertIn('native_checkpoint_payload.filesystem',purpose['purpose_groups'])
                self.assertIn('native_metadata.current',purpose['purpose_groups'])
            delta._cli=lambda *args:dict(pending='later-save',checkpoints={'earlier':dict(generation=1,lowers=[str(root/'native/lower')])})
            self.assertEqual(delta.storage_inventory()[0]['completion_status'],'completed')
            from methods.crab_task import CrabTaskPlan
            with patch.object(sys, 'path', [str(HARNESS.parents[1]/'baseline/crab'), *sys.path]):
                from crab import ArtifactKind, ArtifactReference, CheckpointManifest
                from crab.remote_engine import RuntimeProxy
            from datetime import datetime, timezone
            runtime = RuntimeProxy(None, name='runc')
            with self.assertRaisesRegex(NotImplementedError, 'daemon-side only'):
                runtime.process_checkpoint_location('owned', 'native-7')
            storage = root/'crab/storage'
            runtime_root = (root/'crab/runtime').resolve()
            image = runtime_root/'checkpoints/owned/native-7/process'
            image.mkdir(parents=True)
            for name in ('inventory.img', 'pstree.img', 'core-1.img', 'pages-1.img'):
                (image/name).write_bytes(b'native-image-fixture')
            (image.parent/'work').mkdir()
            (image.parent/'work/metadata').write_bytes(b'adjacent-native-state')
            for checkpoint, location in (('native-7', str(image)), ('z-missing', None),
                    ('z-wrong-checkpoint', str(image)), ('z-wrong-identity', str(image)), ('z-foreign', str(image))):
                metadata = storage/'artifacts/owned'/checkpoint/'process_checkpoint.json'
                metadata.parent.mkdir(parents=True)
                payload = dict(sandbox_id='other' if checkpoint == 'z-foreign' else 'owned',
                    checkpoint_id='other' if checkpoint == 'z-wrong-identity' else checkpoint,
                    status=dict(executed=True),
                    process_checkpoint_location=location)
                raw = json.dumps(payload).encode()
                metadata.write_bytes(raw)
                reference = ArtifactReference(kind=ArtifactKind.PROCESS, name=metadata.name,
                    relative_path=str(metadata.relative_to(storage)), size_bytes=len(raw),
                    sha256=hashlib.sha256(raw).hexdigest())
                manifest = CheckpointManifest(schema_version='v1', checkpoint_id=checkpoint,
                    sandbox_id='owned', created_at=datetime(2026, 10, 18, tzinfo=timezone.utc),
                    runtime_name='runc', runtime_version=None, process_artifacts=[reference],
                    filesystem_artifacts=[]).with_integrity()
                manifest_path = storage/'manifests/owned'/(checkpoint+'.json')
                manifest_path.parent.mkdir(parents=True, exist_ok=True)
                manifest_path.write_bytes(manifest.to_json_bytes())
            telemetry = root/'crab/telemetry.jsonl'
            telemetry.write_text('')
            plan = object.__new__(CrabTaskPlan)
            plan.output = root/'crab/output'
            plan.output.mkdir()
            plan._storage_dataset = None
            plan.bridge = SimpleNamespace(engine=SimpleNamespace(runtime=runtime,
                storage_root=storage, runtime_root=runtime_root),
                sandbox=SimpleNamespace(sandbox_id='owned'), telemetry_path=telemetry)
            rootfs=runtime_root/'bundles/owned/rootfs';rootfs.mkdir(parents=True)
            plan.worker=SimpleNamespace(rootfs=rootfs,workspace=rootfs/'app')
            plan.worker.workspace.mkdir();(rootfs/'pi-session').mkdir();(rootfs/'pi-control').mkdir()
            (rootfs/'pi-control/worker-config.json').write_text('{}')
            plan.spec={'image':'fixture-image'};plan.bridge.engine.config=SimpleNamespace();plan.workspace=plan.output/'task-input'
            with patch.object(runtime,'describe',return_value=SimpleNamespace(metadata=dict(
                    rootfs_path=str(rootfs),bundle_path=str(rootfs.parent),zfs_dataset='pool/owned'))):
                declaration=plan.storage_layout()
            self.assertTrue(declaration['native_accounting']['ownership_proven'])
            current_external=declaration['native_accounting']['external_groups']['current_metadata']
            self.assertIn(rootfs.parent,current_external)
            self.assertIn(runtime_root/'runtime-state/owned',current_external)
            self.assertIn(runtime_root/'sandbox-meta/owned.json',current_external)
            self.assertEqual(declaration['purpose_groups']['native_metadata.current']['exclude_paths'],[rootfs])
            self.assertNotIn('coverage_reason',declaration)
            self.assertIn(rootfs/'pi-control/worker-config.json',declaration['purpose_groups']['agent_state.metadata']['current'])
            self.assertIn(plan.workspace,declaration['harness_exclude_paths'])
            with patch('methods.crab.process_image_receipt',side_effect=AssertionError('storage must not hash CRIU payload')), \
                    patch.object(runtime, 'process_checkpoint_location', wraps=runtime.process_checkpoint_location) as daemon_only:
                points = {row['checkpoint_id']: row for row in plan.storage_inventory()}
            daemon_only.assert_not_called()
            self.assertEqual(set(points), {'native-7', 'z-missing', 'z-wrong-checkpoint', 'z-wrong-identity', 'z-foreign'})
            self.assertIn(str(image.parent), points['native-7']['backing_references'])
            observed = points['native-7']['native_process_images'][0]
            self.assertEqual(observed['directory'], str(image))
            self.assertEqual(observed['size_observation'], 'final directory reference ledger')
            for checkpoint in ('z-missing', 'z-wrong-checkpoint', 'z-wrong-identity', 'z-foreign'):
                failed = points[checkpoint]['native_process_images'][0]
                self.assertEqual(failed['status'], 'unavailable')
                self.assertNotIn('size_bytes', failed)
                self.assertNotIn(str(image.parent), points[checkpoint]['backing_references'])
                self.assertTrue(points[checkpoint]['native_receipt']['manifest'])

    def test_context_inventory_includes_resume_and_redo_without_claiming_full_cas_size(self):
        sys.path.insert(0,str(HARNESS))
        from methods.contextfs import ContextFS
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);context=object.__new__(ContextFS)
            context.state=root/'state';context.store=root/'store';context.session_points=[]
            saved=context.state/'pi-agentvfs-rewind';saved.mkdir(parents=True)
            commit='a'*64;obj=context.store/'objects/aa'/commit;obj.parent.mkdir(parents=True);obj.write_bytes(b'metadata')
            (saved/'checkpoints-one.json').write_text(json.dumps({'checkpoints':[],
                'resumeCheckpoint':{'id':'resume','commitHash':commit,'timestamp':123},
                'redoStack':[{'id':'redo','commitHash':commit,'timestamp':124}]}))
            points=context.storage_inventory()
            self.assertEqual({row['checkpoint_id'] for row in points},{'resume','redo'})
            self.assertTrue(all(row['retention_state']=='retained' for row in points))
            self.assertTrue(all('full CAS snapshot' in row['size_semantics'] for row in points))

    def test_context_checkpoints_keep_session_entries_beyond_the_capped_metadata_file(self):
        sys.path.insert(0,str(HARNESS))
        from methods.contextfs import ContextFS
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);context=object.__new__(ContextFS)
            context.state=root/'state';context.store=root/'store';context.mount=root/'mount';context.session_points=[]
            saved=context.state/'pi-agentvfs-rewind';saved.mkdir(parents=True)
            old,new='a'*64,'b'*64
            for commit in (old,new):
                obj=context.store/'objects'/commit[:2]/commit;obj.parent.mkdir(parents=True);obj.write_bytes(b'metadata')
            # The extension's file has dropped the older checkpoint; the session entry remains.
            key=hashlib.sha256(str(context.mount).encode()).hexdigest()[:16]
            (saved/('checkpoints-'+key+'.json')).write_text(json.dumps({'checkpoints':[
                dict(id='new',sessionId='s',commitHash=new,trigger='tool',turnIndex=60,timestamp=200)]}))
            def entry(name,commit,trigger,turn,timestamp):
                return dict(id='entry-'+name,type='custom',customType='agentvfs_checkpoint',data=dict(
                    checkpointId=name,label=name,commitHash=commit,trigger=trigger,turnIndex=turn,timestamp=timestamp))
            session=dict(id='s',entries=[entry('old',old,'pre-tool',1,100),dict(id='m',type='message'),
                entry('new',new,'tool',60,200)])
            paired=context.checkpoints(session)
            self.assertEqual([row['native']['id'] for row in paired],['old','new'])
            self.assertEqual([row['metadata_retained'] for row in paired],[False,True])
            self.assertEqual(paired[0]['native'],dict(id='old',sessionId='s',label='old',commitHash=old,
                trigger='pre-tool',turnIndex=1,description=None,timestamp=100))
            self.assertEqual(paired[0]['session_entry'],'entry-old')
            points={row['checkpoint_id']:row for row in context.storage_inventory()}
            self.assertEqual(set(points),{'old','new'})
            self.assertEqual((points['old']['native_receipt']['trigger'],points['old']['native_timestamp_ms']),('pre-tool',100))

class ReferencedStorageTests(unittest.TestCase):
    def test_reference_groups_deduplicate_shared_inode_and_measure_real_contributions(self):
        from storage_metrics import collect_tree
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);old=root/'old';new=root/'new';old.mkdir();new.mkdir()
            (old/'data').write_bytes(b'x'*8192);os.link(old/'data',new/'inherited');(new/'new').write_bytes(b'y'*4096)
            result=collect_tree([old,new],reference_groups={
                'cp-1':[old,old/'data',old],
                'cp-2':[new,new/'new',new/'inherited',new/'new'],
                'cp-file':[new/'inherited',new/'inherited']})
            groups=result['reference_groups']
            first=groups['cp-1'];second=groups['cp-2']
            self.assertEqual(first['logical_content_bytes']['value'],8192)
            self.assertEqual(second['logical_content_bytes']['value'],12288)
            self.assertEqual(second['shared_with_earlier_inode_bytes']['value'],(old/'data').stat().st_blocks*512)
            self.assertEqual(second['newly_referenced_inode_bytes']['value'],new.stat().st_blocks*512+(new/'new').stat().st_blocks*512)
            self.assertEqual(second['cumulative_referenced_inode_bytes']['value'],allocated([old,new]))
            self.assertEqual(list(groups),['cp-1','cp-2','cp-file'])
            self.assertEqual(groups['cp-file']['logical_content_bytes']['value'],8192)
            self.assertEqual(groups['cp-file']['inode_allocated_bytes']['value'],(old/'data').stat().st_blocks*512)
            self.assertEqual(groups['cp-file']['newly_referenced_inode_bytes']['value'],0)
            self.assertEqual(groups['cp-file']['cumulative_referenced_inode_bytes'],second['cumulative_referenced_inode_bytes'])
            # Classification labels share the directory walk, but do not turn
            # a CP-unique file into a cross-checkpoint shared allocation.
            classified=collect_tree([old,new],reference_groups={
                '__purpose_retained__:filesystem':[old,new],
                '__process_image__:cp-2':[new/'new'],
                'cp-1':[old], 'cp-2':[new]},contribution_groups=('cp-1','cp-2'))
            cp=classified['reference_groups']['cp-2']
            self.assertEqual(cp['shared_inode_bytes']['value'],(old/'data').stat().st_blocks*512)
            self.assertEqual(cp['newly_referenced_inode_bytes']['value'],new.stat().st_blocks*512+(new/'new').stat().st_blocks*512)
            self.assertEqual(cp['cumulative_referenced_inode_bytes']['value'],allocated([old,new]))
            self.assertEqual(classified['reference_groups']['__process_image__:cp-2']['logical_content_bytes']['value'],4096)
            independent=collect_tree([new/'new'],reference_groups={
                'cp-only':[new/'new'],'__purpose_retained__:filesystem':[new/'new'],
                '__process_image__:cp-only':[new/'new']},contribution_groups=('cp-only',))
            self.assertEqual(independent['reference_groups']['cp-only']['shared_inode_bytes']['value'],0)
            self.assertTrue(independent['reference_subtotals_additive_safe'])


    def test_proven_current_native_subset_yields_within_run_extra_history_overhead(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);live=root/'live';history=root/'history';live.mkdir();history.mkdir()
            (live/'current').write_bytes(b'x'*8192)
            sampler=StorageSampler([live],[live,history],isolated_domain=True,current_native_roots=[live])
            sampler.begin();(history/'old').write_bytes(b'y'*16384)
            report=sampler.end();pair=report['final']['per_run']
            self.assertEqual(pair['current_state_only_bytes']['basis'],'inode_allocation')
            self.assertEqual(pair['checkpoint_overhead_bytes']['value'],allocated([history]))
            self.assertGreater(pair['storage_amplification']['value'],1)

    def test_missing_current_view_does_not_discard_retained_measurement(self):
        with tempfile.TemporaryDirectory() as temporary:
            retained=Path(temporary);(retained/'data').write_bytes(b'data')
            sampler=StorageSampler([retained/'missing'],[retained],isolated_domain=True)
            sampler.begin();pair=sampler.end()['final']['per_run']
            self.assertEqual(pair['total_retained_bytes']['status'],'ok')
            self.assertEqual(pair['current_state_only_bytes']['status'],'unavailable')
            self.assertEqual(pair['storage_amplification']['status'],'unavailable')


if __name__ == '__main__':
    unittest.main()
