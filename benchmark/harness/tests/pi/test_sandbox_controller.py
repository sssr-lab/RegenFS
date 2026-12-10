"""Controller config materialization; the worker process is the external boundary."""
import errno
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from fixtures import sandbox_controller as controller


class ControllerConfigTests(unittest.TestCase):
    def test_normalized_runtime_config_preserves_readonly_payload_and_rootfs_scope(self):
        # Replacing worker-config.json again must fail this test. Actual file
        # contents/inodes are checked; only the worker process and host stdio
        # redirection/parentage are replaced to keep the test process usable.
        bind=os.environ.get('AGENTSFS_TEST_RO_BIND')=='1'
        if bind and (sys.platform!='linux' or os.geteuid()!=0):
            self.fail('real read-only bind check requires an owned Linux root mount namespace')
        with tempfile.TemporaryDirectory() as temporary:
            base=Path(temporary);root=base/'pi-control';root.mkdir(mode=0o700)
            control=base/'external-control';control.mkdir(mode=0o700)
            (control/'inbox').mkdir();(control/'epoch.json').write_text('{"epoch":0}')
            (control/'inbox/stop.json').write_text(json.dumps(dict(id='stop',op='shutdown',epoch=0)))
            execution=dict(collection_enabled=False,resource_sampling_interval_s=0.25)
            document=dict(controlDir=str(control),worker_command=['unchanged-node','worker.js'],
                evaluation_execution=execution,identity={'run':'test'},cwd='/public-project',runtimeProfile='linux-criu',
                transportSocket='/owned/gate.sock',model={'baseUrl':'before-relay','id':'public-fixture'},ledger={'requests':7})
            source=base/'payload.json';source.write_text(json.dumps(document));source.chmod(0o444)
            target=root/'worker-config.json';target.write_bytes(source.read_bytes());target.chmod(0o444)
            if bind:
                subprocess.run(['mount','--bind',str(source),str(target)],check=True)
            try:
                if bind:
                    subprocess.run(['mount','-o','remount,bind,ro',str(target)],check=True)
                    with self.assertRaises(OSError) as denied:
                        with target.open('ab'):pass
                    self.assertEqual(denied.exception.errno,errno.EROFS)
                before=(target.read_bytes(),target.stat().st_ino,stat.S_IMODE(target.stat().st_mode))
                observed={}
                class Worker:
                    def __init__(self,command,config_path,events,stderr_path,**options):
                        observed.update(command=command,path=Path(config_path),config=json.loads(Path(config_path).read_text()),options=options)
                        self.process=types.SimpleNamespace(pid=123)
                    def __enter__(self):return self
                    def __exit__(self,*args):pass
                    def await_ready(self):return {'protocol':1}
                    def call(self,*args,**kwargs):return {'settled':True}
                relay=types.SimpleNamespace(base_url='http://owned-relay/v1',close=lambda:observed.update(relay_closed=True))
                transport=types.SimpleNamespace(Relay=types.SimpleNamespace(container=lambda socket:relay))
                with patch.object(controller,'WorkerClient',Worker),patch.object(controller.os,'getppid',return_value=1), \
                     patch.object(controller,'controller_process',return_value=dict(pid=82,ppid=1,start_ticks=200,worker_pid=123)), \
                     patch.object(controller.os,'dup2'),patch.object(sys,'argv',['controller',str(root)]),patch.dict(sys.modules,transport=transport):
                    controller.main()
                self.assertEqual((target.read_bytes(),target.stat().st_ino,stat.S_IMODE(target.stat().st_mode)),before)
                self.assertEqual(observed['path'].parent,root)
                self.assertNotEqual(observed['path'],target)
                self.assertEqual(observed['config'],dict(identity={'run':'test'},cwd='/public-project',runtimeProfile='linux-criu',
                    model={'baseUrl':'http://owned-relay/v1','id':'public-fixture'},ledger={'requests':7}))
                self.assertEqual(observed['options'],dict(controller_python=None,evaluation_execution=execution))
                self.assertEqual(observed['command'],['unchanged-node','worker.js'])
                self.assertTrue(observed['relay_closed'])
                self.assertEqual(json.loads((control/'ready.json').read_text())['controller_process']['ppid'],1)
                self.assertTrue(json.loads((control/'outbox/stop.json').read_text())['ok'])
                self.assertEqual(stat.S_IMODE(root.stat().st_mode),0o700)
                if bind:
                    print(json.dumps(dict(real_readonly_bind=True,input_sha256=hashlib.sha256(target.read_bytes()).hexdigest(),
                        runtime_config_in_controller_root=True,ready=True,shutdown=True)))
            finally:
                if bind:subprocess.run(['umount',str(target)],check=True)


if __name__=='__main__':unittest.main()
