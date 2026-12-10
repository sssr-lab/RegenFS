"""Initial-asset tar and existing spec resolution only; no disk/VM/task execution."""
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

HERE=Path(__file__).resolve().parent
ROOT=next(path for path in HERE.parents if (path/'benchmark/harness/cli.py').is_file())
sys.path.insert(0,str(ROOT/'benchmark/harness'))
import cli
from evaluation import materialize_plan,plan_trials
import runtime_setup


class RowInitTests(unittest.TestCase):
    def fixture(self,parent):
        definition=importlib.util.spec_from_file_location('row_init_fixture',ROOT/'benchmark/harness/vm_row_init.py')
        self.row=importlib.util.module_from_spec(definition);definition.loader.exec_module(self.row)
        self.work=parent/'work';self.work.mkdir();self.inputs=parent/'inputs';self.inputs.mkdir()
        self.commands=[];self.tasks={};templates={};cohort=[];self.crab={}
        for index,(task,system) in enumerate((('cancel-async-tasks','nocp'),('build-cython-ext','crab'))):
            identity='terminal-bench:'+task;preparation=self.work/'tasks'/task;source=preparation/'source';source.mkdir(parents=True);source.chmod(0o777)
            payload=source/'public';payload.write_bytes(b'original public input');payload.chmod(0o600)
            os.link(payload,source/'hardlink');(source/'link').symlink_to('public')
            template=dict(identity=identity,system=system,workspace=str(source),workdir='/app',
                model=dict(provider='fixture',id='fixture',fixture=True,maxTokens=16),runtime_profile='linux-criu',
                workspace_metadata=dict(schema_version=1,image_id='sha256:'+'a'*64,workdir='/app',uid=os.getuid(),gid=os.getgid(),mode=0o777))
            if system=='crab':
                directory=self.work/'crab-env'/task;directory.mkdir(parents=True,mode=0o700)
                environment=dict(directory=str(directory),image='sha256:'+'b'*64)
                template['native_environment']=environment
                for name in self.row.CRAB_FILES:(directory/name).write_text(json.dumps(environment) if name=='environment.json' else 'pure original config\n')
                self.crab[identity]=self.archive(task+'-crab',[directory])
            templates[task]=template;cohort.append(dict(template=task,system=system,arm=None))
            self.tasks[identity]=self.archive(task,[preparation])
        protocol=dict(evaluation=dict(schema_version=1,phase='readiness',purpose='timing',
            campaign_id='row-init-local-only',block_id='fixture',repeat=1,order_seed=1,model_release='fixture'))
        frozen=self.work/'frozen';materialize_plan(cohort,templates,protocol,frozen)
        self.plan=frozen/'plan.json';capture=self.work/'capture';capture.mkdir()
        args=cli.parser().parse_args(['experiment','--runtime-profile','linux-criu'])
        trials=plan_trials(self.plan,args=args)
        captured=[dict(spec=spec,output=str(parent/'host'/str(i)),limits=limits) for i,(spec,_,limits) in enumerate(trials)]
        self.capture=capture/'captured-trials.json';self.capture.write_text(json.dumps(captured,indent=2)+'\n')
        self.captured=copy.deepcopy(captured);self.plan_bytes=self.plan.read_bytes();self.capture_bytes=self.capture.read_bytes()
        for name in ('execution.json','templates.json','capture-reference.json'):(capture/name).write_text('{}\n')
        self.frozen=self.archive('frozen',[frozen,capture])
        self.bindings=dict(root=str(ROOT),guest_init_helper=str(ROOT/'debian13-qemu/experiment-guest-init.py'),
            plan_path=str(self.plan),captured_trials_path=str(self.capture),frozen_assets=self.frozen,
            task_assets=self.tasks,crab_assets=self.crab,crab_pool_bytes=64*1024**3)
        for child in self.work.iterdir():shutil.rmtree(child)

    def archive(self,label,roots):
        archive=self.inputs/(label+'.tar')
        with tarfile.open(archive,'w') as bundle:
            for root in roots:bundle.add(root,arcname=str(root.relative_to('/')))
        return dict(archive=str(archive),sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),
            archive_restore_roots=[str(root) for root in roots],existing_path_dependencies=[])

    def run_row(self,index,**overrides):
        bindings={**self.bindings,**overrides}
        def disk_init(argv,**kwargs):
            self.commands.append(argv);self.assertTrue(kwargs['check'])
        with patch.object(self.row,'WORK',self.work),\
             patch.object(self.row,'os',SimpleNamespace(geteuid=lambda:0)),\
             patch.object(self.row,'sys',SimpleNamespace(platform='linux',path=sys.path,executable=sys.executable)),\
             patch.object(self.row,'subprocess',SimpleNamespace(run=disk_init)),\
             patch.object(runtime_setup,'inspect_runtime',return_value={'ready':True}),\
             patch('native_environment.inspect_crab_environment',return_value={}) as crab:
            result=self.row.initialize(bindings,index,'afseval-0123456789ab',128*1024**3)
        return result,crab

    def test_selected_assets_full_plan_numeric_metadata_and_original_resolution(self):
        for index in (0,1):
            with self.subTest(index=index),tempfile.TemporaryDirectory() as temporary:
                self.fixture(Path(temporary).resolve());result,crab=self.run_row(index)
                self.assertEqual(len(self.commands),1)
                self.assertEqual(self.commands[0][:5],[sys.executable,'-I','-B',self.bindings['guest_init_helper'],'prepare'])
                self.assertEqual('--crab-pool' in self.commands[0],index==1)
                if index==1:self.assertEqual(self.commands[0][-4:],['--crab-pool','afsexperiment','--crab-pool-bytes',str(64*1024**3)])
                selected=self.captured[index]['spec'];other=self.captured[1-index]['spec']
                source=Path(selected['workspace']);self.assertTrue(source.is_dir());self.assertFalse(Path(other['workspace']).exists())
                self.assertEqual((source.stat().st_uid,source.stat().st_gid,source.stat().st_mode & 0o7777),(os.getuid(),os.getgid(),0o777))
                self.assertEqual((source/'public').stat().st_mode & 0o7777,0o600)
                self.assertEqual((source/'public').stat().st_ino,(source/'hardlink').stat().st_ino)
                self.assertEqual(os.readlink(source/'link'),'public')
                self.assertEqual(self.plan.read_bytes(),self.plan_bytes);self.assertEqual(self.capture.read_bytes(),self.capture_bytes)
                self.assertEqual(result['limits'],self.captured[index]['limits']);self.assertEqual(result['spec_sha256'],selected['evaluation']['spec_sha256'])
                self.assertEqual(crab.call_count,index)
                self.assertTrue((self.plan.parent/'specs/0.json').is_file());self.assertTrue((self.plan.parent/'specs/1.json').is_file())

    def test_corrupt_archive_and_crab_runtime_member_refuse_before_disk_init(self):
        for fault in ('checksum','escape','crab-runtime'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as temporary:
                self.fixture(Path(temporary).resolve());bindings=copy.deepcopy(self.bindings)
                if fault=='checksum':bindings['frozen_assets']['sha256']='0'*64
                else:
                    description=bindings['task_assets']['terminal-bench:cancel-async-tasks'] if fault=='escape' else bindings['crab_assets']['terminal-bench:build-cython-ext']
                    archive=Path(description['archive'])
                    with tarfile.open(archive,'a') as bundle:
                        name='../escape' if fault=='escape' else str((Path(description['archive_restore_roots'][0])/'daemon.log').relative_to('/'))
                        member=tarfile.TarInfo(name);member.size=1;bundle.addfile(member,io.BytesIO(b'x'))
                    description['sha256']=hashlib.sha256(archive.read_bytes()).hexdigest()
                with self.assertRaises(ValueError):self.run_row(1 if fault=='crab-runtime' else 0,**bindings)
                self.assertEqual(self.commands,[])

    def test_existing_task_root_and_captured_limits_drift_are_not_repaired(self):
        for fault in ('existing','limits'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as temporary:
                self.fixture(Path(temporary).resolve());bindings=copy.deepcopy(self.bindings)
                if fault=='existing':
                    root=Path(self.tasks['terminal-bench:cancel-async-tasks']['archive_restore_roots'][0]);root.mkdir(parents=True)
                    preserved=root/'do-not-overwrite';preserved.write_text('unknown old task data')
                else:
                    archive=Path(bindings['frozen_assets']['archive']);replacement=archive.with_suffix('.replacement')
                    with tarfile.open(archive) as source,tarfile.open(replacement,'w') as destination:
                        for member in source.getmembers():
                            content=source.extractfile(member).read() if member.isfile() else None
                            if member.name==str(self.capture.relative_to('/')):
                                value=json.loads(content);value[0]['limits']['wall_seconds']+=1
                                content=json.dumps(value).encode();member.size=len(content)
                            destination.addfile(member,io.BytesIO(content) if content is not None else None)
                    replacement.replace(archive);bindings['frozen_assets']['sha256']=hashlib.sha256(archive.read_bytes()).hexdigest()
                with self.assertRaisesRegex(ValueError,'already exists|resolution/limits changed'):self.run_row(0,**bindings)
                self.assertEqual(len(self.commands),1,'failed restore/resolve must not repeat initialization')
                if fault=='existing':self.assertEqual(preserved.read_text(),'unknown old task data')


if __name__=='__main__':unittest.main()
