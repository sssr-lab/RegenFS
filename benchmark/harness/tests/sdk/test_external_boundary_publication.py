"""Actual boundary publication versus original reader; no native cgroup claim."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest

HARNESS=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(HARNESS))
from auditing.tests.managed_runtime import selected_runtime
from agentsfs.scope_proxy import PersistentScope

NODE = r'''
import fs from 'node:fs/promises';
import {mock} from 'node:test';
import {join} from 'node:path';
import {pathToFileURL} from 'node:url';
const root=process.argv[1], harness=process.argv[2], scenario=process.argv[3];
const real={open:fs.open,readFile:fs.readFile,writeFile:fs.writeFile,link:fs.link,unlink:fs.unlink};
const mapped=p=>typeof p==='string'&&p.startsWith('/external-fs/')?join(root,p.slice('/external-fs/'.length)):p;
const delay=ms=>new Promise(resolve=>setTimeout(resolve,ms));
async function delayedWrite(handle,data){
 await real.writeFile(join(root,'writer-opened'),'opened');
 while(true){try{await real.readFile(join(root,'release'));break;}catch(e){if(e.code!=='ENOENT')throw e;}await delay(5);}
 return handle.writeFile(data);
}
mock.module('node:fs/promises',{namedExports:{
 readFile:(p,...args)=>real.readFile(mapped(p),...args),
 writeFile:async(p,data,options)=>{const h=await real.open(mapped(p),options?.flag??'w');try{return await delayedWrite(h,data);}finally{await h.close();}},
 open:async(p,...args)=>{const h=await real.open(mapped(p),...args);return{writeFile:data=>delayedWrite(h,data),close:()=>h.close()};},
 link:(a,b)=>real.link(mapped(a),mapped(b)),unlink:p=>real.unlink(mapped(p)),
}});
mock.module(pathToFileURL(join(harness,'methods/external_rpc.mjs')).href,{namedExports:{rpc:async()=>({key:'scope',scope_control_key:'scope',scope_control_token:'publication-token'})}});
process.env.AGENTFS_EXTERNAL_FS_JSON=JSON.stringify({socket:'not-used-by-this-publication-test',token:'test'});
const {createBoundary}=await import(pathToFileURL(join(harness,'methods/external_boundary.mjs')));
try{await createBoundary().beforeStart(42);await real.writeFile(join(root,'before-start-returned'),'ready');console.log(JSON.stringify({completed:true}));}
catch(error){console.log(JSON.stringify({completed:false,code:error.code,error:String(error)}));process.exitCode=1;}
'''


class ExternalBoundaryDrainTests(unittest.TestCase):
    def test_boundary_accepts_a_drained_violation_and_refuses_anything_unproved(self):
        runtime = selected_runtime(HARNESS)
        script = ('import {pathToFileURL} from "node:url";'
                  'const {drainAccepted}=await import(pathToFileURL(process.argv[1]));'
                  'console.log(JSON.stringify(JSON.parse(process.argv[2]).map(drainAccepted)));')
        clean = dict(scope='cgroup', drained=True, attached=True, attach_error=None, background_violation=False, complete=True)
        cases = [clean, dict(clean, background_violation=True, complete=False),
                 dict(clean, background_violation=True, complete=False, attached=False),
                 dict(clean, background_violation=True, complete=False, attach_error='deadline'),
                 dict(clean, drained=False), dict(clean, scope='process-group'), dict(clean, complete=False)]
        result = subprocess.run([runtime['worker_command'][0], '--input-type=module', '-e', script,
                                 str(HARNESS/'methods/external_boundary.mjs'), json.dumps(cases)],
                                capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), [True, True, False, False, False, False, False])


class ExternalBoundaryPublicationTests(unittest.TestCase):
    def node(self, root, scenario):
        runtime=selected_runtime(HARNESS)
        return subprocess.Popen([runtime['worker_command'][0],'--experimental-test-module-mocks','--input-type=module','-e',
            NODE,str(root),str(HARNESS),scenario],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)

    def wait_open(self, root, process):
        deadline=time.monotonic()+10
        while not (root/'writer-opened').exists() and time.monotonic()<deadline:
            if process.poll() is not None:self.fail(process.communicate())
            time.sleep(.005)
        self.assertTrue((root/'writer-opened').exists(),'managed Node never opened its publication file')

    def scope(self, root):
        scope=PersistentScope.__new__(PersistentScope)
        scope.proc_root=root/'proc';process=scope.proc_root/'100';process.mkdir(parents=True)
        (process/'status').write_text('NSpid:\t100\t42\n')
        (process/'cgroup').write_text('0::/owned-container\n')
        scope.parent_relative='owned-container';scope.path=root/'cgroup';scope.path.mkdir()
        (scope.path/'cgroup.procs').write_text('')
        scope.cgroup_root=root/'cgroups';(scope.cgroup_root/'owned-container').mkdir(parents=True)
        (scope.cgroup_root/'owned-container/cgroup.procs').write_text('100\n');scope.timing={}
        scope.control=root/'scope';scope.token='publication-token';scope.stop=threading.Event()
        scope.attached=False;scope.failure=None;scope.pid=None
        scope.thread=threading.Thread(target=scope._attach,daemon=True)
        return scope

    def cleanup(self, root, process, scope=None):
        (root/'release').touch()
        if scope:
            scope.stop.set()
            if scope.thread.ident is not None:scope.thread.join(timeout=5)
        if process.poll() is None:process.kill()
        process.communicate(timeout=5)

    def test_reader_never_observes_incomplete_assertion_and_before_start_waits_for_ack(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/'scope').mkdir();scope=self.scope(root);process=self.node(root,'fresh')
            try:
                self.wait_open(root,process)
                # Pause at the exact open-before-write window in Node's own
                # fsPromises.writeFile contract; the reader is unmodified.
                scope.thread.start();time.sleep(.1)
                self.assertIsNone(scope.failure,'original reader saw an incomplete published PID/token: '+str(scope.failure))
                self.assertFalse((root/'scope/pid').exists())
                self.assertFalse((root/'before-start-returned').exists())
                (root/'release').touch()
                stdout,stderr=process.communicate(timeout=10);scope.thread.join(timeout=5)
                self.assertEqual(process.returncode,0,stdout+stderr)
                self.assertTrue(json.loads(stdout)['completed'])
                self.assertTrue(scope.attached,scope.failure)
                self.assertEqual(scope.pid,100)
                self.assertEqual((root/'scope/pid').read_text(),'42 publication-token\n')
                self.assertEqual((root/'scope/ready').read_text(),'publication-token\n')
                self.assertTrue((root/'before-start-returned').exists())
                self.assertEqual(sorted(p.name for p in (root/'scope').iterdir()),['pid','ready'])
            finally:self.cleanup(root,process,scope)

    def test_existing_pid_assertion_is_not_overwritten_and_private_temporary_file_is_removed(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/'scope').mkdir();(root/'scope/pid').write_text('preserve-existing-assertion\n')
            process=self.node(root,'existing')
            try:
                # Exclusive final publication must reject an existing assertion.
                # The corrected writer reaches its private file before link().
                deadline=time.monotonic()+10
                while not (root/'writer-opened').exists() and process.poll() is None and time.monotonic()<deadline:time.sleep(.005)
                (root/'release').touch()
                stdout,stderr=process.communicate(timeout=10)
                self.assertNotEqual(process.returncode,0,stdout+stderr)
                self.assertEqual(json.loads(stdout)['code'],'EEXIST')
                self.assertEqual((root/'scope/pid').read_text(),'preserve-existing-assertion\n')
                self.assertEqual(sorted(p.name for p in (root/'scope').iterdir()),['pid'])
                self.assertFalse((root/'before-start-returned').exists())
            finally:self.cleanup(root,process)


if __name__=='__main__':unittest.main()
