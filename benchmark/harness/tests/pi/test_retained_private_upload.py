"""Retained upload after a real-root RW transition with Docker CONFIG still RO."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
import retained_grading as retained

class RetainedPrivateUploadTests(unittest.TestCase):
    def transport(self,source,target,*,tar_rc=0,target_directory=False):
        identity=dict(transport='docker',container_id='a'*64)
        calls=[];archives=[]
        def run(argv,**kwargs):
            calls.append((argv,kwargs))
            if argv[1]=='cp':
                return subprocess.CompletedProcess(argv,1,b'',b'Error response from daemon: container rootfs is marked read-only\n')
            self.assertEqual(argv[1],'exec');self.assertIn('--user',argv)
            self.assertEqual(argv[argv.index('--user')+1],'root')
            if '-i' in argv:
                self.assertEqual(kwargs['stdin'].tell(),0)
                self.assertTrue(kwargs['stdin'].name is None or isinstance(kwargs['stdin'].name,int))
                with tarfile.open(fileobj=kwargs['stdin'],mode='r:') as archive:
                    members=archive.getmembers()
                    archives.append([(m.name,m.mode,archive.extractfile(m).read() if m.isfile() else None) for m in members])
                return subprocess.CompletedProcess(argv,tar_rc,b'',b'public extraction failure' if tar_rc else b'')
            self.assertNotIn('stdin',kwargs)
            return subprocess.CompletedProcess(argv,0 if target_directory or not argv[-1].startswith('test -d ') else 1,b'',b'')
        with patch.object(retained,'validate_descriptor',return_value=identity),patch('subprocess.run',side_effect=run):
            retained.private_copy({},source,target,upload=True)
        return calls,archives

    def test_config_readonly_daemon_rejection_is_avoided_by_original_exec_stdin_file_upload(self):
        with tempfile.TemporaryDirectory() as directory:
            source=Path(directory)/'public-file';source.write_bytes(bytes(range(256)));source.chmod(0o640)
            calls,archives=self.transport(source,'/tests/renamed.bin')
            self.assertEqual(archives,[[('renamed.bin',0o640,bytes(range(256)))]])
            self.assertFalse(any(argv[1]=='cp' for argv,_ in calls))
            self.assertTrue(any('-i' in argv for argv,_ in calls))
            self.assertTrue(next(options['stdin'] for argv,options in calls if '-i' in argv).closed)

    def test_directory_contents_and_modes_go_to_exact_declared_target(self):
        with tempfile.TemporaryDirectory() as directory:
            source=Path(directory)/'public-dir';source.mkdir();source.chmod(0o750)
            (source/'nested').mkdir();(source/'nested/file').write_bytes(b'public\x00bytes');(source/'nested/file').chmod(0o755)
            calls,archives=self.transport(source,'/tests')
            members={name:(mode,data) for name,mode,data in archives[0]}
            self.assertEqual(members['.'],(0o750,None));self.assertEqual(members['nested/file'],(0o755,b'public\x00bytes'))
            self.assertTrue(all(not Path(name).is_absolute() and '..' not in Path(name).parts for name in members))
            command=next(argv[-1] for argv,_ in calls if '-i' in argv)
            self.assertIn('/tests',command)

    def test_file_to_existing_directory_keeps_source_basename(self):
        with tempfile.TemporaryDirectory() as directory:
            source=Path(directory)/'public-file';source.write_text('public')
            calls,archives=self.transport(source,'/tests',target_directory=True)
            self.assertEqual(archives[0][0][0],'public-file')
            self.assertTrue(next(options['stdin'] for argv,options in calls if '-i' in argv).closed)

    def test_upload_timeout_uses_existing_exact_owner_cancellation_and_closes_stdin(self):
        identity=dict(transport='docker',container_id='a'*64);streams=[]
        with tempfile.TemporaryDirectory() as directory:
            source=Path(directory)/'public';source.write_bytes(b'public binary\x00payload')
            def run(argv,**kwargs):
                self.assertNotIn('public binary',str(argv));self.assertNotIn('public binary',str(kwargs.get('env')))
                if '-i' in argv:
                    streams.append(kwargs['stdin'])
                    raise subprocess.TimeoutExpired(argv,60)
                return subprocess.CompletedProcess(argv,1 if argv[-1].startswith('test -d ') else 0,b'',b'')
            with patch.object(retained,'validate_descriptor',return_value=identity), \
                 patch.object(retained,'cancel_retained_execution',return_value=dict(qualified=True)) as cancel, \
                 patch('subprocess.run',side_effect=run),self.assertRaises(subprocess.TimeoutExpired):
                retained.private_copy({},source,'/tests/public',upload=True)
            cancel.assert_called_once();self.assertEqual(len(streams),1);self.assertTrue(streams[0].closed)

    def test_upload_keeps_path_symlink_and_size_guards_before_stream(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);source=root/'public-file';source.write_text('public');link=root/'link';link.symlink_to(source)
            with self.assertRaisesRegex(ValueError,'outside'):
                self.transport(source,'/etc/forbidden')
            with self.assertRaisesRegex(ValueError,'indirect'):
                self.transport(link,'/tests/link')
            source.write_bytes(b'')
            with source.open('wb') as stream:stream.truncate(256*1024*1024+1)
            with self.assertRaisesRegex(ValueError,'bound'):
                self.transport(source,'/tests/large')
            folder=root/'folder';folder.mkdir();(folder/'indirect').symlink_to(source)
            with self.assertRaisesRegex(ValueError,'indirect'):
                self.transport(folder,'/tests/folder')

    def test_extract_failure_remains_infrastructure_error(self):
        with tempfile.TemporaryDirectory() as directory:
            source=Path(directory)/'public-file';source.write_text('public')
            with self.assertRaisesRegex(RuntimeError,'upload'):
                self.transport(source,'/tests/public',tar_rc=2)

    def test_download_uses_retained_exec_archive_without_daemon_copy(self):
        identity=dict(transport='docker',container_id='a'*64);seen=[]
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory).resolve();target=root/'output'
            def execute(*args,**kwargs):
                if kwargs.get('stdout_file') is not None:
                    import io
                    with tarfile.open(fileobj=kwargs['stdout_file'],mode='w') as archive:
                        value=b'public reward metadata';member=tarfile.TarInfo('reward.txt');member.size=len(value)
                        archive.addfile(member,io.BytesIO(value))
                return subprocess.CompletedProcess([],0,b'1 /logs/verifier\n',b'')
            def run(argv,**kwargs):
                seen.append(argv);target.write_text('public reward metadata')
                return subprocess.CompletedProcess(argv,0,b'',b'')
            with patch.object(retained,'validate_descriptor',return_value=identity),patch.object(retained,'private_exec',side_effect=execute),patch('subprocess.run',side_effect=run):
                retained.private_copy({'identity':identity,'pregrade_seal_path':str(root/'seal.json')},'/logs/verifier/reward.txt',target,upload=False)
            self.assertEqual(target.read_bytes(),b'public reward metadata')
            self.assertEqual(seen,[])

if __name__=='__main__':unittest.main()
