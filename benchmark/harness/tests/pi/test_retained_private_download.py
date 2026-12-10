"""Private download uses the retained execution view and bounded binary bytes."""
import io
import json
import os
import shutil
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
import retained_grading as retained


def archive_bytes(entries):
    stream=io.BytesIO()
    with tarfile.open(fileobj=stream,mode='w') as archive:
        for name,body,mode in entries:
            member=tarfile.TarInfo(name);member.mode=mode
            if body is None:member.type=tarfile.DIRTYPE
            elif isinstance(body,tuple):member.type=body[0];member.linkname=body[1]
            else:member.size=len(body)
            archive.addfile(member,io.BytesIO(body) if isinstance(body,bytes) else None)
    return stream.getvalue()


class PrivateDownloadTests(unittest.TestCase):
    def download(self,root,payload,*,returncode=0,stderr=b''):
        descriptor={'identity':{'transport':'docker','container_id':'a'*64},'pregrade_seal_path':str(root/'seal.json')}
        root=root.resolve();descriptor['pregrade_seal_path']=str(root/'seal.json')
        target=root/'logs';target.mkdir(mode=0o700)
        def execute(handle,command,**kwargs):
            if kwargs.get('stdout_file') is not None:
                kwargs['stdout_file'].write(payload)
                return subprocess.CompletedProcess([],returncode,b'',stderr)
            return subprocess.CompletedProcess([],0,b'1 /logs/verifier\n',b'')
        legacy=subprocess.CompletedProcess([],returncode,b'',stderr)
        with patch.object(retained,'validate_descriptor',return_value=descriptor['identity']),patch.object(retained,'private_exec',side_effect=execute),patch('subprocess.run',return_value=legacy):
            retained.private_copy(descriptor,'/logs/verifier/.',target,upload=False,docker='/not-a-daemon')
        return target

    def test_same_retained_exec_view_transfers_binary_and_modes_without_changing_private_root(self):
        payload=archive_bytes([('verifier',None,0o777),('verifier/reward.txt',b'\x00\xffreward',0o640),('verifier/sub',None,0o750),('verifier/sub/tool',b'public',0o755)])
        with tempfile.TemporaryDirectory() as directory:
            target=self.download(Path(directory),payload)
            self.assertTrue((target/'reward.txt').is_file(),'download must consume the retained exec archive')
            self.assertEqual((target/'reward.txt').read_bytes(),b'\x00\xffreward')
            self.assertEqual((target/'reward.txt').stat().st_mode&0o777,0o640)
            self.assertEqual((target/'sub/tool').stat().st_mode&0o777,0o755)
            self.assertEqual(target.stat().st_mode&0o777,0o700)

    def test_failed_archive_keeps_bounded_private_stderr_out_of_exception(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            with self.assertRaises(RuntimeError) as caught:
                self.download(root,b'',returncode=7,stderr=b'PRIVATE-ERROR-'+b'x'*12000)
            self.assertNotIn('PRIVATE-ERROR',str(caught.exception))
            self.assertTrue(hasattr(caught.exception,'private_transfer_error'),'original private stderr must be retained')
            reference=caught.exception.private_transfer_error
            path=Path(reference['path']);evidence=json.loads(path.read_text())
            self.assertEqual(evidence['returncode'],7)
            self.assertTrue(evidence['stderr_truncated'])
            self.assertLessEqual(len(evidence['stderr'].encode()),8192)
            self.assertEqual(path.stat().st_mode&0o777,0o600)
            self.assertEqual(path.parent.stat().st_mode&0o777,0o700)

    def test_archive_escape_links_specials_and_duplicate_paths_reject_before_host_writes(self):
        bad=[('verifier/../escape',b'x',0o600),('verifier/link',(tarfile.SYMTYPE,'../../escape'),0o777),
             ('verifier/hard',(tarfile.LNKTYPE,'verifier/file'),0o600),('verifier/fifo',(tarfile.FIFOTYPE,''),0o600)]
        for entry in bad:
            with self.subTest(entry=entry[0]),tempfile.TemporaryDirectory() as directory:
                root=Path(directory)
                payload=archive_bytes([('verifier',None,0o777),entry])
                with self.assertRaises(ValueError):self.download(root,payload)
                self.assertEqual(list((root/'logs').iterdir()),[])

    def test_binary_stdout_limit_uses_existing_owned_cancellation(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);client=root/'docker'
            client.write_text('#!'+sys.executable+'\nimport sys\nsys.stdout.buffer.write(b"x"*1025)\n');client.chmod(0o755)
            identity={'transport':'docker','container_id':'a'*64}
            with tempfile.TemporaryFile() as spool,patch.object(retained,'validate_descriptor',return_value=identity),patch.object(retained,'cancel_retained_execution',return_value={'qualified':True}) as cancel:
                with self.assertRaisesRegex(ValueError,'bound'):
                    retained.private_exec({},'unused',cwd='/',user='root',environment={},timeout=5,docker=str(client),stdout_file=spool,stdout_limit=1024)
                self.assertLessEqual(spool.tell(),1024)
                cancel.assert_called_once()

    def test_binary_spool_timeout_keeps_stderr_and_uses_existing_drain(self):
        with tempfile.TemporaryDirectory() as directory:
            client=Path(directory)/'docker'
            client.write_text('#!/bin/sh\nprintf "private timeout detail" >&2\nexec sleep 5\n');client.chmod(0o755)
            with tempfile.TemporaryFile() as spool,patch.object(retained,'validate_descriptor',return_value={'transport':'docker','container_id':'a'*64}),patch.object(retained,'cancel_retained_execution',return_value={'qualified':True}) as cancel:
                with self.assertRaises(subprocess.TimeoutExpired) as caught:
                    retained.private_exec({},'unused',cwd='/',user='root',environment={},timeout=1,docker=str(client),stdout_file=spool,stdout_limit=1024)
                self.assertEqual(caught.exception.stderr,b'private timeout detail')
                self.assertIs(caught.exception.stderr_complete,False)
                cancel.assert_called_once()

    def test_declared_archive_data_cannot_bypass_256_mib_limit(self):
        header=tarfile.TarInfo('verifier');header.size=256*1024*1024+1
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            with self.assertRaisesRegex(ValueError,'bound'):
                self.download(root,header.tobuf()+b'\0'*1024)
            self.assertEqual(list((root/'logs').iterdir()),[])

    def test_duplicate_archive_path_rejects_before_extracting_first_copy(self):
        payload=archive_bytes([('verifier',None,0o777),('verifier/file',b'first',0o600),('verifier/file',b'second',0o600)])
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            with self.assertRaises(ValueError):self.download(root,payload)
            self.assertEqual(list((root/'logs').iterdir()),[])

    def test_real_binary_tar_process_and_spool_transfer_without_docker_daemon(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory).resolve();remote=root/'remote/logs';source=remote/'verifier';source.mkdir(parents=True)
            (source/'binary').write_bytes(bytes(range(256)));(source/'binary').chmod(0o640)
            target=root/'logs';target.mkdir(mode=0o700)
            client=root/'docker'
            client.write_text('#!'+sys.executable+'\nimport os,sys\nos.environ["COPYFILE_DISABLE"]="1"\ncommand=sys.argv[-1].replace("/logs",'+repr(str(remote))+').replace("/bin/tar",'+repr(shutil.which('tar'))+')\nos.execv("/bin/bash",["bash","-c",command])\n')
            client.chmod(0o755)
            descriptor={'identity':{'transport':'docker','container_id':'a'*64},'pregrade_seal_path':str(root/'seal.json')}
            with patch.object(retained,'validate_descriptor',return_value=descriptor['identity']):
                retained.private_copy(descriptor,'/logs/verifier/.',target,upload=False,docker=str(client))
            self.assertEqual((target/'binary').read_bytes(),bytes(range(256)))
            self.assertEqual((target/'binary').stat().st_mode&0o777,0o640)
            self.assertEqual(target.stat().st_mode&0o777,0o700)
            os.link(source/'binary',root/'outside-hardlink')
            rejected=root/'rejected';rejected.mkdir(mode=0o700)
            with patch.object(retained,'validate_descriptor',return_value=descriptor['identity']):
                with self.assertRaises(ValueError):
                    retained.private_copy(descriptor,'/logs/verifier/.',rejected,upload=False,docker=str(client))
            self.assertEqual(list(rejected.iterdir()),[])


if __name__=='__main__':unittest.main()
