"""Portable checks; real native permission qualification is a separate Linux run."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[3]
sys.path.insert(0,str(ROOT/'benchmark/harness'))
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
managed=load('permissions_managed','agentfs/scripts/agentfs-managed.py')
delta=load('permissions_delta','baseline/deltafs/deltafs_core.py')
common=load('permissions_common','baseline/harness/common.py')
from auditing.evidence import entries_only

def metadata(path):
    value=Path(path).lstat();return dict(uid=value.st_uid,gid=value.st_gid,mode=stat.S_IMODE(value.st_mode))

class PermissionLifecycleTests(unittest.TestCase):
    def test_standalone_checkpoint_and_restore_bind_target_root_before_native(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);base=root/'base';mnt=root/'mnt';mnt.mkdir();mnt.chmod(0o775)
            upper=base/'upper';upper.mkdir(parents=True);upper.chmod(0o775)
            (base/'sidecar').mkdir();state=base/'.agentfs-state';state.write_text(str(upper)+'\n')
            plan=root/'plan.json';plan.write_text(json.dumps(dict(contracts=[])))
            args=SimpleNamespace(base=str(base),mnt=str(mnt),state=None,mode='safe',plan=str(plan),
                                 checkpoint_bin='checkpoint',target_gen='5',restore_bin='restore')
            wanted=metadata(mnt);calls=[]
            def run(argv,**kwargs):
                calls.append(argv)
                self.assertEqual(metadata(argv[2] if argv[0]=='checkpoint' else argv[3]),wanted)
                return SimpleNamespace(stdout='5\n' if argv[0]=='checkpoint' else '8\n')
            old=os.umask(0o077)
            try:
                with patch.dict(os.environ,{},clear=True),patch.object(managed,'run_checked',side_effect=run),contextlib.redirect_stdout(io.StringIO()):
                    managed.cmd_checkpoint(args)
                    receipt=json.loads((base/'.agentfs/generations/5.json').read_text())
                    self.assertEqual(receipt['root_metadata'],wanted)
                    self.assertEqual(receipt['frozen_upper_path'],str(upper))
                    mnt.chmod(0o711)
                    managed.cmd_restore(args)
            finally:os.umask(old)
            self.assertEqual([x[0] for x in calls],['checkpoint','restore'])
            self.assertEqual(metadata(root)['mode'],0o700)

    def test_standalone_checkpoint_metadata_failure_never_calls_or_publishes(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);base=root/'base';mnt=root/'mnt';mnt.mkdir();base.mkdir()
            upper=base/'upper';upper.mkdir();pointer=base/'.agentfs-state';pointer.write_text(str(upper)+'\n')
            plan=root/'plan.json';plan.write_text(json.dumps(dict(contracts=[])))
            args=SimpleNamespace(base=str(base),mnt=str(mnt),state=None,plan=str(plan),checkpoint_bin='checkpoint')
            with patch.object(managed.os,'chown',side_effect=PermissionError('metadata')),patch.object(managed,'run_checked',return_value=SimpleNamespace(stdout='5\n')) as run, \
                 self.assertRaises(PermissionError):managed.cmd_checkpoint(args)
            run.assert_not_called();self.assertEqual(pointer.read_text(),str(upper)+'\n')
            self.assertFalse((base/'.agentfs/generations').exists());self.assertFalse((base/'u1').exists())

    def test_standalone_restore_without_bound_target_never_calls_or_creates_pair(self):
        for receipt in (None, dict(generation=5)):
            with self.subTest(receipt=receipt), tempfile.TemporaryDirectory() as directory:
                base=Path(directory);mnt=base/'mnt';mnt.mkdir();upper=base/'upper';upper.mkdir()
                pointer=base/'.agentfs-state';pointer.write_text(str(upper)+'\n')
                if receipt is not None:
                    path=base/'.agentfs/generations/5.json';path.parent.mkdir(parents=True)
                    path.write_text(json.dumps(receipt))
                args=SimpleNamespace(base=str(base),mnt=str(mnt),state=None,mode='safe',target_gen='5',restore_bin='restore')
                with patch.dict(os.environ,{},clear=True),patch.object(managed,'run_checked') as run, self.assertRaises(managed.AgentFSError):
                    managed.cmd_restore(args)
                run.assert_not_called();self.assertEqual(pointer.read_text(),str(upper)+'\n')
                self.assertFalse((base/'r1').exists());self.assertFalse((base/'rw1').exists())

    def test_delta_init_save_restore_preserve_current_then_target_root(self):
        with tempfile.TemporaryDirectory() as directory:
            parent=Path(directory);root=parent/'delta';source=parent/'source';source.mkdir();source.chmod(0o755)
            def process(argv,**kwargs):
                if argv[0]=='cp':
                    # Only mount is substituted; use the real archive copy for this public fixture.
                    return real_run(argv,**kwargs)
                if argv[0]=='mount':
                    upper=Path(argv[argv.index('-o')+1].split('upperdir=')[1].split(',')[0])
                    self.assertEqual(metadata(upper),metadata(source))
                    Path(argv[-1]).chmod(metadata(upper)['mode'])
                return SimpleNamespace(returncode=0)
            real_run=delta.subprocess.run;old=os.umask(0o077)
            try:
                with patch.object(delta.subprocess,'run',side_effect=process):delta.initialize(root,source)
                mnt=root/'mnt';mnt.chmod(0o775)
                saved=[]
                def invoke(mount,operation,upper,work,tail):
                    wanted=metadata(mnt) if operation=='save' else saved[0]
                    self.assertEqual(metadata(upper),wanted)
                    mnt.chmod(wanted['mode']);return len(saved)+1,1
                with patch.object(delta.os.path,'ismount',return_value=True),patch.object(delta,'invoke',side_effect=invoke):
                    delta.operate(root,'save','first')
                    state=delta.operate(root,'inspect',None,measure=False);saved.append(state['checkpoints']['first']['root_metadata'])
                    self.assertEqual(saved[0]['mode'],0o775)
                    # The fake ioctl does not freeze actual layers; match the real saved root's metadata.
                    Path(state['checkpoints']['first']['lowers'][0]).chmod(0o775)
                    mnt.chmod(0o700)
                    delta.operate(root,'restore','first')
                    self.assertEqual(metadata(mnt)['mode'],0o775)
            finally:os.umask(old)
            self.assertEqual(metadata(parent)['mode'],0o700)

    def test_delta_metadata_failure_precedes_pending_fence_and_ioctl(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/'layers').mkdir();mnt=root/'mnt';mnt.mkdir();upper=root/'upper';upper.mkdir()
            (root/'lock').touch()
            value=dict(schema_version=delta.STATE_SCHEMA,root=str(root),mount=str(mnt),upper=str(upper),base_lowers=[],
                       head=None,checkpoint_log_bytes=0,pending=None)
            (root/delta.CHECKPOINT_LOG).touch();delta.publish(root,value);before=(root/'state.json').read_bytes()
            with patch.object(delta.os.path,'ismount',return_value=True),patch.object(delta.os,'chown',side_effect=PermissionError('metadata')), \
                 patch.object(delta,'invoke',return_value=(1,1)) as invoke,self.assertRaises(PermissionError):delta.operate(root,'save','one')
            invoke.assert_not_called();self.assertEqual((root/'state.json').read_bytes(),before)
            self.assertEqual(list((root/'layers').iterdir()),[])

    def test_root_only_oracle_compares_same_observer_uid_gid_mode_and_projection(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/'file').write_text('public bytes')
            before=common.oracle(root)
            self.assertEqual(before['root_metadata'],metadata(root))
            self.assertNotIn('uid',before['entries']['file']);self.assertNotIn('gid',before['entries']['file'])
            for key in ('uid','gid','mode'):
                changed=json.loads(json.dumps(before));changed['root_metadata'][key]+=1
                result=common.compare_oracles(before,changed)
                self.assertFalse(result['passed']);self.assertTrue(result['root_metadata_changed'])
                self.assertEqual(result['changed'],[])
            self.assertEqual(entries_only(before)['root_metadata'],before['root_metadata'])
            legacy=dict(entries=before['entries'])
            self.assertFalse(common.compare_oracles(legacy,legacy)['passed'])
            self.assertFalse(common.compare_oracles(legacy,legacy)['root_metadata_qualified'])
            root.chmod(0o775)
            self.assertFalse(common.compare_oracles(before,common.oracle(root))['passed'])

if __name__=='__main__':unittest.main()
