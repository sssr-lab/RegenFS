"""Exact finite owner probes for no-wall mailbox waits; public local fixtures."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

HARNESS=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(HARNESS))
from methods.container_worker import ContainerWorker
from methods.crab import Crab
from events import atomic_json


def stat(pid, start, *, ppid=1, state='S'):
    return str(pid)+' (public name (with spaces)) '+ ' '.join([state,str(ppid)]+['0']*17+[str(start)])+'\n'


def timens_offsets(seconds, nanoseconds):
    # The kernel's /proc/<pid>/timens_offsets format; a negative offset keeps 0 <= ns < 1e9.
    return ''.join('%-10s %10d %9d\n'%(name,seconds,nanoseconds) for name in ('monotonic','boottime'))


class MailboxLivenessTests(unittest.TestCase):
    def fixture(self, cls, directory):
        import controller_liveness as live
        root=Path(directory);proc=root/'proc';control=root/'control';control.mkdir()
        (control/'inbox').mkdir();(control/'outbox').mkdir()
        child=subprocess.Popen([sys.executable,'-c','import time; time.sleep(60)'])
        def reap():
            if child.poll() is None:child.kill()
            child.wait(timeout=2)
        self.addCleanup(reap)
        owner=proc/str(child.pid);(owner/'root/proc/82').mkdir(parents=True)
        (owner/'stat').write_text(stat(child.pid,100))
        (owner/'root/proc/82/stat').write_text(stat(82,200))
        worker=object.__new__(cls);worker.control=control;worker.epoch=0
        worker._controller_process=dict(pid=82,ppid=1,start_ticks=200)
        worker._controller_epoch=0
        worker.events=SimpleNamespace(identity={'runId':'public'})
        worker.container_id='a'*64;worker.image='sha256:'+'b'*64
        worker.sandbox=SimpleNamespace(sandbox_id='public-sandbox')
        observed=[]
        def inspect(*a,**kw):
            observed.append(kw.get('timeout',kw.get('timeout_seconds')))
            state=dict(pid=child.pid,status=('paused' if getattr(worker,'_fixture_paused',False) else 'running') if child.poll() is None else 'stopped',runtime_name='runc',sandbox_id='public-sandbox')
            if cls is Crab:return {'runtime_state':state}
            return subprocess.CompletedProcess(a,0,json.dumps(dict(id=worker.container_id,image=worker.image,
                owner='public',running=state['status'] in ('running','paused'),pid=child.pid)), '')
        worker.command=inspect;worker.engine=SimpleNamespace(client=SimpleNamespace(get_json=inspect))
        return worker,child,owner,observed,patch.object(live,'PROC_ROOT',proc),patch.object(live,'PROBE_INTERVAL_SECONDS',.02)

    def mailbox(self, worker):
        result={}
        def call():
            try:result['value']=worker.call('prompt',{'text':'public'},timeout=None)
            except BaseException as error:result['error']=error
        thread=threading.Thread(target=call,daemon=True);thread.start()
        def finish():
            if thread.is_alive():
                import shutil
                existed=worker.control.exists();worker.control.mkdir(parents=True,exist_ok=True)
                atomic_json(worker.control/'controller-completed.json',dict(exit_code=0))
                thread.join(timeout=1)
                if not existed:shutil.rmtree(worker.control.parent)
        self.addCleanup(finish)
        return thread,result

    def wait_for_probe(self, queries):
        until=time.monotonic()+1
        while len(queries)<1 and time.monotonic()<until:time.sleep(.005)
        self.assertTrue(queries,'real call loop must probe its owned runtime')

    def test_hard_owner_death_without_completion_file_wakes_both_transports(self):
        for cls in (ContainerWorker,Crab):
            with self.subTest(cls=cls),tempfile.TemporaryDirectory() as d:
                worker,child,owner,queries,proc,interval=self.fixture(cls,d)
                with proc,interval:
                    thread,result=self.mailbox(worker)
                    until=time.monotonic()+1
                    while not list((worker.control/'inbox').glob('*.json')) and time.monotonic()<until:time.sleep(.005)
                    child.kill();child.wait(timeout=2)
                    thread.join(timeout=1)
                    self.assertFalse(thread.is_alive(),'dead owner must not leave a no-wall waiter')
                    self.assertIsInstance(result.get('error'),RuntimeError)
                    self.assertFalse((worker.control/'controller-completed.json').exists())
                    self.assertTrue(all(value==3 for value in queries))

    def test_controller_death_replacement_and_unavailable_query_are_not_container_health(self):
        for cls in (ContainerWorker,Crab):
            for failure in ('controller','replacement','query'):
                with self.subTest(cls=cls,failure=failure),tempfile.TemporaryDirectory() as d:
                    worker,child,owner,queries,proc,interval=self.fixture(cls,d)
                    with proc,interval:
                        thread,result=self.mailbox(worker);self.wait_for_probe(queries)
                        if failure=='controller':(owner/'root/proc/82/stat').unlink()
                        elif failure=='replacement':(owner/'stat').write_text(stat(child.pid,101))
                        else:
                            def unavailable(*a,**kw):raise TimeoutError('public owner query unavailable')
                            worker.command=unavailable;worker.engine.client.get_json=unavailable
                        thread.join(timeout=1)
                        self.assertFalse(thread.is_alive());self.assertIsInstance(result.get('error'),RuntimeError)
                        self.assertIsNone(child.poll(),'runtime can still be alive when its controller is dead')
                    child.kill();child.wait(timeout=2)

    def test_healthy_frozen_controller_waits_and_epoch_cancellation_is_retained(self):
        for cls in (ContainerWorker,Crab):
            with self.subTest(cls=cls),tempfile.TemporaryDirectory() as d:
                worker,child,owner,queries,proc,interval=self.fixture(cls,d)
                (owner/'root/proc/82/stat').write_text(stat(82,200,state='T'))
                worker._fixture_paused=True
                with proc,interval:
                    thread,result=self.mailbox(worker);self.wait_for_probe(queries)
                    time.sleep(.15)
                    self.assertTrue(thread.is_alive());self.assertGreater(len(queries),1)
                    worker.epoch=1;thread.join(timeout=1)
                    self.assertFalse(thread.is_alive());self.assertIsInstance(result.get('error'),RuntimeError)
                    self.assertIn('epoch',str(result['error']))
                child.kill();child.wait(timeout=2)

    def test_proc_identity_is_exact_and_allows_only_explicit_restore_epoch_rebind(self):
        import controller_liveness as live
        with tempfile.TemporaryDirectory() as d:
            proc=Path(d);(proc/'100/root/proc/82').mkdir(parents=True)
            (proc/'100/stat').write_text(stat(100,100));target=proc/'100/root/proc/82/stat';target.write_text(stat(82,200))
            with patch.object(live,'PROC_ROOT',proc):
                binding=live.controller_binding(100,dict(pid=82,ppid=1,start_ticks=200))
                target.write_text(stat(82,201))
                with self.assertRaises(RuntimeError):live.controller_binding(100,dict(pid=82,ppid=1,start_ticks=201),expected=binding)
                current=live.controller_binding(100,dict(pid=82,ppid=1,start_ticks=201))
                self.assertEqual(current['controller']['start_ticks'],201)
                target.write_text(stat(82,201,state='Z'))
                with self.assertRaises(RuntimeError):live.controller_binding(100,dict(pid=82,ppid=1,start_ticks=201))

    def test_session_info_refreshes_controller_only_after_a_completed_restore(self):
        with tempfile.TemporaryDirectory() as d:
            worker,child,owner,queries,proc,interval=self.fixture(Crab,d)
            with proc,interval:
                worker._check_prompt_owner()
                previous=dict(worker._prompt_owner_binding)
                worker.epoch=1;worker._liveness_rebind_epoch=1
                (owner/'stat').write_text(stat(child.pid,101))
                (owner/'root/proc/82/stat').write_text(stat(82,201))
                def respond():
                    while not list((worker.control/'inbox').glob('*.json')):time.sleep(.005)
                    path=next((worker.control/'inbox').glob('*.json'));request=json.loads(path.read_text())
                    atomic_json(worker.control/'outbox'/path.name,dict(ok=True,result={'settled':True},
                        epoch=1,id=request['id'],controller_process=dict(pid=82,ppid=1,start_ticks=201)))
                thread=threading.Thread(target=respond);thread.start()
                try:self.assertEqual(worker.call('session.info',timeout=.2),{'settled':True})
                finally:thread.join(timeout=1)
                worker._check_prompt_owner()
                self.assertEqual(worker._prompt_owner_binding['init']['start_ticks'],101)
                self.assertNotEqual(worker._prompt_owner_binding,previous)
            child.kill();child.wait(timeout=2)

    def test_controller_receipt_reads_actual_stat_fields_with_parentheses(self):
        from fixtures import sandbox_controller as controller
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'stat';path.write_text(stat(82,200))
            with patch.object(controller,'Path',return_value=path),patch.object(controller.os,'getpid',return_value=82),patch.object(controller.os,'getppid',return_value=1):
                value=controller.controller_process(83)
            self.assertEqual({key:value[key] for key in ('pid','ppid','start_ticks','worker_pid')},dict(pid=82,ppid=1,start_ticks=200,worker_pid=83))

    def test_only_successful_native_restore_authorizes_a_new_binding(self):
        for fails in (False,True):
            with self.subTest(fails=fails),tempfile.TemporaryDirectory() as d:
                worker=object.__new__(Crab);worker.control=Path(d);worker.epoch=0
                worker.drain_events=lambda:None
                worker.events=SimpleNamespace(identity={},emit=lambda *a,**kw:None)
                worker.agent=SimpleNamespace(on_restore=lambda sandbox:None)
                def restore(point):
                    if fails:raise RuntimeError('public native restore failed')
                worker.sandbox=SimpleNamespace(restore=restore)
                if fails:
                    with self.assertRaises(RuntimeError):worker.restore(dict(checkpoint_id='public',scope='fixture'))
                    self.assertFalse(hasattr(worker,'_liveness_rebind_epoch'))
                else:
                    worker.restore(dict(checkpoint_id='public',scope='fixture'))
                    self.assertEqual(worker._liveness_rebind_epoch,1)

    def test_crab_rebind_requires_completed_native_restore_epoch(self):
        worker=object.__new__(Crab);worker.epoch=0;worker._controller_epoch=0
        worker._controller_process=dict(pid=82,ppid=1,start_ticks=200)
        changed=dict(pid=82,ppid=1,start_ticks=201)
        from controller_liveness import accept_controller
        with self.assertRaises(RuntimeError):accept_controller(worker,changed)
        worker.epoch=1
        with self.assertRaises(RuntimeError):accept_controller(worker,changed)
        worker._liveness_rebind_epoch=1
        accept_controller(worker,changed)
        self.assertEqual(worker._controller_epoch,1)
        self.assertEqual(worker._controller_process,changed)

    def test_restored_controller_receipt_is_read_in_its_criu_time_namespace(self):
        # w2-medium (975c4ba): CRIU restored the tree into a time namespace 47.48 s
        # behind the host; the restored worker read its own start as 23442 ticks while
        # the host read the restored init at 28187.
        import controller_liveness as live
        with tempfile.TemporaryDirectory() as d:
            proc=Path(d);(proc/'self').mkdir();(proc/'100/root/proc/64').mkdir(parents=True)
            (proc/'self/timens_offsets').write_text(timens_offsets(0,0))
            (proc/'100/stat').write_text(stat(100,28187))
            host=proc/'100/root/proc/64/stat';host.write_text(stat(64,28190))
            offsets=proc/'100/root/proc/64/timens_offsets';offsets.write_text(timens_offsets(-48,520516185))
            with patch.object(live,'PROC_ROOT',proc):
                binding=live.controller_binding(100,dict(pid=64,ppid=1,start_ticks=23442))
                self.assertEqual(binding['controller'],dict(pid=64,ppid=1,start_ticks=28190),'the binding keeps host reads')
                self.assertEqual(live.controller_binding(100,dict(pid=64,ppid=1,start_ticks=23442),expected=binding),binding)
                # offset -47.479483815 s = -4748 ticks + 516185 ns: only 23442 or 23443 can be read inside.
                live.controller_binding(100,dict(pid=64,ppid=1,start_ticks=23443))
                for receipt in (23441,23444,28190):
                    with self.subTest(receipt=receipt),self.assertRaises(RuntimeError):
                        live.controller_binding(100,dict(pid=64,ppid=1,start_ticks=receipt))
                host.write_text(stat(64,28190,ppid=2))
                with self.assertRaises(RuntimeError):live.controller_binding(100,dict(pid=64,ppid=1,start_ticks=23442))
                host.write_text(stat(64,28191))
                live.controller_binding(100,dict(pid=64,ppid=1,start_ticks=23443))
                with self.assertRaises(RuntimeError):
                    live.controller_binding(100,dict(pid=64,ppid=1,start_ticks=23443),expected=binding)
                # A tick-aligned offset leaves exactly one readable value; no offset means equality.
                offsets.write_text(timens_offsets(-48,0))
                live.controller_binding(100,dict(pid=64,ppid=1,start_ticks=23391))
                with self.assertRaises(RuntimeError):live.controller_binding(100,dict(pid=64,ppid=1,start_ticks=23392))
                offsets.write_text(timens_offsets(0,0))
                live.controller_binding(100,dict(pid=64,ppid=1,start_ticks=28191))
                with self.assertRaises(RuntimeError):live.controller_binding(100,dict(pid=64,ppid=1,start_ticks=28192))
                offsets.unlink()
                with self.assertRaises(RuntimeError):live.controller_binding(100,dict(pid=64,ppid=1,start_ticks=28191))

    def test_crab_no_wall_prompt_survives_restore_into_a_time_namespace(self):
        with tempfile.TemporaryDirectory() as d:
            worker,child,owner,queries,proc,interval=self.fixture(Crab,d)
            root=Path(d)/'proc';(root/'self').mkdir()
            (root/'self/timens_offsets').write_text(timens_offsets(0,0))
            (owner/'root/proc/82/timens_offsets').write_text(timens_offsets(0,0))
            with proc,interval:
                worker._check_prompt_owner()
                # The completed native restore: CRIU's time namespace runs 47.48 s behind.
                worker.epoch=1;worker._liveness_rebind_epoch=1
                (owner/'stat').write_text(stat(child.pid,28187))
                (owner/'root/proc/82/stat').write_text(stat(82,28190))
                (owner/'root/proc/82/timens_offsets').write_text(timens_offsets(-48,520516185))
                def respond():
                    while not list((worker.control/'inbox').glob('*.json')):time.sleep(.005)
                    path=next((worker.control/'inbox').glob('*.json'));request=json.loads(path.read_text())
                    atomic_json(worker.control/'outbox'/path.name,dict(ok=True,result={'settled':True},
                        epoch=1,id=request['id'],controller_process=dict(pid=82,ppid=1,start_ticks=23442)))
                    path.unlink()
                thread=threading.Thread(target=respond);thread.start()
                try:self.assertEqual(worker.call('session.info',timeout=.2),{'settled':True})
                finally:thread.join(timeout=1)
                thread,result=self.mailbox(worker);self.wait_for_probe(queries)
                time.sleep(.15)
                self.assertTrue(thread.is_alive(),result.get('error'))
                self.assertGreater(len(queries),1)
                self.assertEqual(worker._prompt_owner_binding['controller']['start_ticks'],28190)
                worker._controller_process=dict(pid=82,ppid=1,start_ticks=28190)
                with self.assertRaisesRegex(RuntimeError,'liveness unavailable: RuntimeError: owned init/controller incarnation changed'):
                    worker._check_prompt_owner()
            child.kill();child.wait(timeout=2)
