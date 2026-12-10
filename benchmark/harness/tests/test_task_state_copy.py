"""Public task-copy semantics; actual nonzero-owner Linux qualification is separate."""
import os
import json
from pathlib import Path
import shutil
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[3]
sys.path.insert(0,str(ROOT/'benchmark/harness'))
import workspace_metadata as metadata
import retained_grading
from audited_runner import method_driver
from methods.crab_task import replace_public_workspace

def tree_copy(source,target,**options):
    # Old caller behavior supplies a semantic red, rather than a missing-import failure.
    copier=getattr(metadata,'copy_task_tree',None)
    return copier(source,target,**options) if copier else shutil.copytree(source,target,symlinks=True,**options)

def fixture(root):
    source=root/'source';source.mkdir();source.chmod(0o775)
    nested=source/'nested';nested.mkdir();nested.chmod(0o2755)
    (nested/'one').write_bytes(b'public task state')
    (nested/'one').chmod(0o6754)
    os.link(nested/'one',source/'two');(source/'link').symlink_to('nested/one')
    return source

def assert_copy(test,source,target):
    for name in ('','nested','nested/one','two','link'):
        before=(source/name).lstat();after=(target/name).lstat()
        test.assertEqual((after.st_uid,after.st_gid,stat.S_IMODE(after.st_mode)),
                         (before.st_uid,before.st_gid,stat.S_IMODE(before.st_mode)),name)
    test.assertEqual((target/'link').readlink(),Path('nested/one'))
    test.assertEqual((target/'two').stat().st_ino,(target/'nested/one').stat().st_ino)
    test.assertNotEqual((source/'two').stat().st_ino,(target/'two').stat().st_ino)

class TaskStateCopyTests(unittest.TestCase):
    def test_fresh_copy_keeps_directory_file_symlink_metadata_and_destination_hardlinks(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);source=fixture(root);old=os.umask(0o077)
            try:tree_copy(source,root/'copy')
            finally:os.umask(old)
            assert_copy(self,source,root/'copy');self.assertEqual(stat.S_IMODE(root.stat().st_mode),0o700)
            with self.assertRaises(FileExistsError):tree_copy(source,root/'copy')

    def test_nocp_real_task_factory_preserves_task_copy(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);source=fixture(root);output=root/'out';output.mkdir()
            _,workspace,*_=method_driver(ROOT,output,dict(system='nocp',workspace=str(source),workdir='/app'),{},None)
            assert_copy(self,source,workspace)

    def test_crab_initialization_keeps_existing_root_inode_and_task_descendants(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);source=fixture(root);rootfs=root/'rootfs';target=rootfs/'app';target.mkdir(parents=True)
            (target/'old').write_text('removed');inode=target.stat().st_ino
            replace_public_workspace(rootfs,'/app',source)
            self.assertEqual(target.stat().st_ino,inode);self.assertFalse((target/'old').exists())
            assert_copy(self,source,target)

    def test_retained_seal_keeps_task_copy_and_existing_special_policy(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);source=fixture(root);os.mkfifo(source/'live-fifo');proof=dict(qualified=True)
            receipt=retained_grading.seal_candidate(source,root/'seal',identity={},drain=proof,publication=proof,channels=proof)
            assert_copy(self,source,root/'seal/candidate')
            self.assertFalse((root/'seal/candidate/live-fifo').exists());self.assertTrue((source/'live-fifo').exists())
            self.assertEqual(receipt['special_state_metadata'][0]['path'],'live-fifo')

    def test_public_verifiers_launch_only_after_copy_fidelity(self):
        import verification
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary).resolve();source=fixture(root);launched=[]
            def launch(argv,**options):
                if argv[0]=='docker':
                    mount=argv[argv.index('--mount')+1]
                    target=Path(mount.split('src=',1)[1].split(',')[0])
                else:target=Path(options['cwd'])
                assert_copy(self,source,target);launched.append(target)
                return SimpleNamespace(pid=123456789,returncode=0,wait=lambda **kwargs:0)
            image='sha256:'+'a'*64
            with patch.object(verification.subprocess,'Popen',side_effect=launch), \
                 patch.object(verification,'drain_group',return_value=dict(drained=True,residual_detected=False)), \
                 patch.object(verification.subprocess,'check_output',return_value=json.dumps([dict(Id='public-copy',Image=image)])), \
                 patch.object(verification.subprocess,'run',return_value=SimpleNamespace(returncode=0)):
                container=verification.container_public_verify(source,['/usr/bin/true'],root/'container',image=image,workdir='/app',environment={})
            self.assertEqual(container['status'],'verified')
            self.assertEqual(len(launched),1)

    def test_public_verifier_container_removal_outlasts_a_slow_disk_write_back(self):
        # Same Docker removal as the worker container ( W4b timing 46 ran
        # past a 30 s bound while its host wrote back the row's data).
        import verification, worker_client
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary).resolve();source=fixture(root);removals=[]
            def run(argv,**options):
                if argv[:2]==['docker','rm']:removals.append(options.get('timeout'))
                return SimpleNamespace(returncode=0)
            image='sha256:'+'a'*64
            with patch.object(verification.subprocess,'Popen',return_value=SimpleNamespace(pid=123456789,returncode=0,wait=lambda **kwargs:0)), \
                 patch.object(verification,'drain_group',return_value=dict(drained=True,residual_detected=False)), \
                 patch.object(verification.subprocess,'check_output',return_value=json.dumps([dict(Id='public-copy',Image=image)])), \
                 patch.object(verification.subprocess,'run',side_effect=run):
                container=verification.container_public_verify(source,['/usr/bin/true'],root/'container',image=image,workdir='/app',environment={})
            self.assertEqual(container['status'],'verified')
            self.assertEqual(removals,[worker_client.READINESS_TIMEOUT_S])
            self.assertGreater(removals[0],30.1)

    def test_owner_before_mode_and_symlink_never_followed(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);source=fixture(root);target=root/'copy';tree_copy(source,target)
            real_lstat=Path.lstat;calls=[];observed={}
            def info(path):
                actual=real_lstat(path)
                if path in (source/'nested',source/'link'):
                    return SimpleNamespace(st_mode=actual.st_mode | (stat.S_ISGID if path == source/'nested' else 0),st_uid=32001,st_gid=32002)
                if path in observed:
                    return SimpleNamespace(**observed[path])
                return actual
            def chown(path,uid,gid,**kwargs):
                calls.append(('owner',(path,uid,gid),kwargs))
                current=info(path)
                # Model the owner mutation and its possible clearing of set-id bits.
                observed[path]=dict(st_mode=current.st_mode & ~(stat.S_ISUID | stat.S_ISGID),st_uid=uid,st_gid=gid)
            def chmod(path,mode,**kwargs):
                calls.append(('mode',path,mode))
                observed[path]['st_mode']=stat.S_IFMT(observed[path]['st_mode']) | mode
            with patch.object(Path,'lstat',info),patch.object(metadata.os,'chown',side_effect=chown),patch.object(Path,'chmod',chmod):
                preserve=getattr(metadata,'preserve_entry',lambda *a:None)
                preserve(source/'nested',target/'nested');preserve(source/'link',target/'link')
                self.assertEqual(metadata.root_metadata(target/'nested'),dict(uid=32001,gid=32002,mode=0o2755))
                self.assertTrue(stat.S_ISLNK((target/'link').lstat().st_mode))
            self.assertEqual(calls[0],('owner',(target/'nested',32001,32002),{'follow_symlinks':False}))
            self.assertEqual(calls[1],('mode',target/'nested',0o2755))
            self.assertEqual(calls[2],('owner',(target/'link',32001,32002),{'follow_symlinks':False}))
            self.assertEqual(len(calls),3)

    def test_metadata_failure_cannot_publish_retained_oracle_or_seal(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);source=fixture(root);proof=dict(qualified=True)
            with patch.object(metadata,'preserve_entry',side_effect=PermissionError('metadata'),create=True),self.assertRaises(PermissionError):
                retained_grading.seal_candidate(source,root/'seal',identity={},drain=proof,publication=proof,channels=proof)
            self.assertFalse((root/'seal/seal.json').exists());self.assertFalse((root/'seal/candidate-oracle.json').exists())

if __name__=='__main__':unittest.main()
