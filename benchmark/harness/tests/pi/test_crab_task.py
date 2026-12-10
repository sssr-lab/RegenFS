"""Public CRAB task-template contracts; no native result is mocked as passed."""
from pathlib import Path
import copy
import os
import sys
import unittest
import tempfile
import json
import threading
import time
import subprocess
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from methods.crab_task import oci_limits, replace_public_workspace, apply_oci_limits, CrabTaskWorker, CrabTaskPlan
from fixtures.common_crab_recovery import recovery_refence_ledger
from goal import Budget
from methods.crab import Crab, agent_class
from events import EventLog, atomic_json
from goal import AGENT_SETTLE_GRACE_S


class CrabTaskContracts(unittest.TestCase):
    def test_temporary_observer_projects_large_inventory_without_weakening_checks(self):
        from test_crab_materialization import CrabImageMaterialization
        from methods.crab_task import TEMPORARY_OBSERVER
        fixture=CrabImageMaterialization();fixture.setUp();self.addCleanup(fixture.doCleanups)
        worker=fixture.live_worker()
        # Model the searchable image paths explicitly, including under umask077.
        # These are fixture directories only; sticky backing modes stay 01777.
        for relative in ('.','var','app','app/.agentsfs-tmp'):
            (fixture.root/'live'/relative).chmod(0o755)
        aliases={'/tmp':'.agentsfs-tmp/tmp','/var/tmp':'.agentsfs-tmp/var-tmp'}
        worker.task_state=dict(identity=dict(uid=0,gid=0),roots=[],temporary_aliases=aliases,install_roots=dict(paths=[]),
            source_sha256='c'*64,seed=dict(archive='public-seed.tar',sha256='d'*64,
                inventory=[dict(path=relative,type='directory',mode=0o1777,uid=0,gid=0) for relative in aliases.values()]+
                    [dict(path='public-'+str(i)+'x'*128,sha256='e'*64) for i in range(1761)]))
        original=copy.deepcopy(worker.task_state)
        self.assertGreater(len(json.dumps(original).encode()),131072)
        run=worker.bridge.sandbox.commands.run;observed=[]
        native_exec=os.environ.get('AGENTSFS_TEST_OBSERVER_EXEC')=='1'
        if native_exec and (sys.platform!='linux' or os.geteuid()!=0):self.fail('real argv check requires Linux root')
        def command(**kwargs):
            argv=kwargs['argv'];observed.append(len(argv[-1].encode()))
            self.assertLess(observed[-1],131072,'unused seed inventory must not enter the observer argv')
            if not native_exec:return run(**kwargs)
            # Run the exact observer with only its test root argument changed.
            program=TEMPORARY_OBSERVER.replace('observe(json.loads(sys.argv[1]))',
                'observe(json.loads(sys.argv[1]),root=Path(sys.argv[2]))')
            response=subprocess.run([sys.executable,'-c',program,argv[-1],str(fixture.root/'live')],
                capture_output=True,text=True,timeout=10)
            if response.returncode:raise RuntimeError(response.stderr)
            return response
        worker.bridge.sandbox.commands.run=command
        with fixture.root_ownership(),patch('os.getuid',return_value=0),patch('os.getgid',return_value=0):
            proof=worker.validate_temporary()
            self.assertEqual(proof['task_state'],dict(identity=dict(uid=0,gid=0),roots=[],temporary_aliases=aliases,install_roots=dict(paths=[]),
                source_sha256='c'*64,seed=dict(archive='public-seed.tar',sha256='d'*64)))
            self.assertIn('seed.inventory omitted',proof['task_state_observation_scope'])
            self.assertEqual(worker.task_state,original)
            worker.task_state['identity']['uid']=99999
            with self.assertRaisesRegex(RuntimeError,'original image USER'):worker.validate_temporary()
            worker.task_state['identity']['uid']=0
            backing=fixture.root/'live/app/.agentsfs-tmp/tmp';backing.chmod(0o755)
            with self.assertRaisesRegex(RuntimeError,'sticky mode'):worker.validate_temporary()
            backing.chmod(0o1777)
            alias=fixture.root/'live/tmp';alias.unlink();alias.symlink_to('app/.agentsfs-tmp/var-tmp')
            with self.assertRaisesRegex(RuntimeError,'alias differs'):worker.validate_temporary()
        if native_exec:print(json.dumps(dict(real_linux_exec=True,inventory_entries=len(original['seed']['inventory']),max_observer_argument_bytes=max(observed))))

    def test_temporary_observer_records_a_backing_the_agent_changed_only_after_it(self):
        # w1-medium 36 (container path); CRAB's own observer follows the same rule.
        from unittest.mock import Mock
        from test_crab_materialization import CrabImageMaterialization
        fixture=CrabImageMaterialization();fixture.setUp();self.addCleanup(fixture.doCleanups)
        worker=fixture.live_worker()
        for relative in ('.','var','app','app/.agentsfs-tmp'):
            (fixture.root/'live'/relative).chmod(0o755)
        aliases={'/tmp':'.agentsfs-tmp/tmp','/var/tmp':'.agentsfs-tmp/var-tmp'}
        worker.task_state=dict(identity=dict(uid=0,gid=0),roots=[],temporary_aliases=aliases,install_roots=dict(paths=[]),
            source_sha256='c'*64,seed=dict(archive='public-seed.tar',sha256='d'*64,
                inventory=[dict(path=relative,type='directory',mode=0o1777,uid=0,gid=0) for relative in aliases.values()]))
        worker.events=Mock()
        backing=fixture.root/'live/app/.agentsfs-tmp/var-tmp'
        with fixture.root_ownership(),patch('os.getuid',return_value=0),patch('os.getgid',return_value=0):
            self.assertNotIn('temporary_backing_changed',worker.validate_temporary())
            self.assertEqual(worker.validate_temporary(record_payload=True)['temporary_backing_changed'],[])
            backing.rmdir()
            with self.assertRaisesRegex(RuntimeError,'confined real directory'):worker.validate_temporary()
            proof=worker.validate_temporary(record_payload=True)
            [change]=proof['temporary_backing_changed']
            self.assertEqual((change['destination'],change['workspace_relative_path'],change['error_type']),
                ('/var/tmp','.agentsfs-tmp/var-tmp','RuntimeError'))
            self.assertEqual([row['path'] for row in proof['aliases']],['/tmp'])
            self.assertEqual([call.args[0] for call in worker.events.emit.call_args_list][-2:],
                ['temporary-backing-changed','temporary-namespace-verified'])
            alias=fixture.root/'live/tmp';alias.unlink();alias.symlink_to('app/.agentsfs-tmp/var-tmp')
            with self.assertRaisesRegex(RuntimeError,'alias differs'):worker.validate_temporary(record_payload=True)

    def test_native_memory_swap_controls_preserve_actual_reference_without_rescaling(self):
        from methods.crab_task import apply_execution_policy
        from task_preparation import owned_runtime_security
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);ident='c'*64;bundle=root/ident;bundle.mkdir()
            observed=dict(cpu=dict(period=100000,quota=200000,shares=1024),
                memory=dict(limit=536870912,swap=805306368,reservation=268435456,swappiness=0,
                    disableOOMKiller=False,useHierarchy=True),pids=dict(limit=4096))
            (bundle/'config.json').write_text(json.dumps(dict(process=dict(user=dict(uid=0,gid=0),capabilities={}),linux=dict(resources=observed))))
            reference=owned_runtime_security(dict(Id=ident,State=dict(Pid=123,Running=True)),bundle_roots=(root,))
            config=dict(process={},root={},linux=dict(resources=dict(memory=dict(swap=-1))))
            policy=dict(security_reference=reference,workdir='/app',entrypoint=None,command=['sleep','infinity'],
                environment={},resources=dict(cpus=2,memory='512m'),network='public',writable_rootfs=True)
            apply_execution_policy(config,policy,{})
            self.assertEqual(config['linux']['resources']['memory'],observed['memory'])
            self.assertEqual(config['linux']['resources']['cpu'],observed['cpu'])
            self.assertEqual(config['linux']['resources']['pids'],observed['pids'])
            # Engine CPU periods need not equal the helper's conventional
            # 100000us period. The source quota is the ratio, not literal units.
            reference['resource_controls']['cpu']=dict(period=50000,quota=100000)
            apply_execution_policy(config,policy,{})
            self.assertEqual(config['linux']['resources']['cpu'],dict(period=50000,quota=100000))
            for controls in ({},dict(memory=None,pids=None)):
                reference['resource_controls']=controls
                policy['resources']={}
                apply_execution_policy(config,policy,{})
                self.assertEqual(config['linux']['resources'],controls)

    def test_nonroot_bootstrap_is_host_sealed_before_task_uid_verification_and_service_release(self):
        from methods.crab import bootstrap_controller_rootfs
        from methods.crab_task import apply_execution_policy
        with tempfile.TemporaryDirectory() as temporary, patch.dict(sys.modules,crab=SimpleNamespace(Agent=object,TaskResult=object)):
            root=Path(temporary).resolve();(root/'app').mkdir();(root/'pi-session').mkdir();calls=[];owners=[]
            caps={key:[] for key in ('bounding','effective','permitted','inheritable','ambient')}
            native=dict(process=dict(user=dict(uid=0,gid=0),capabilities=dict(effective=['CAP_SYS_ADMIN'])))
            policy=dict(security_reference=dict(identity=dict(uid=1001,gid=1002),
                security=dict(process=dict(capabilities=caps),linux={}),resource_controls={}),
                workdir='/app',entrypoint=['/service'],command=['sleep','infinity'],environment={},resources={},
                network='public',writable_rootfs=True)
            apply_execution_policy(native,policy,{})
            config=dict(cwd='/app',sessionDir='/pi-session',agentDir='/pi-session/agent',taskExecutionUser='1001:1002',
                model=dict(api='openai-completions'),worker_command=['/opt/pi/node','/opt/pi/worker.js'])
            harness=Path(__file__).resolve().parents[2];base_url='http://gate.invalid/v1'
            with patch('methods.crab.os.chown',side_effect=lambda path,uid,gid,**kw:owners.append((Path(path),uid,gid))):
                sealed=bootstrap_controller_rootfs(root,harness,config,base_url,dict(uid=1001,gid=1002),'owned')
            self.assertTrue(all(uid==1001 and gid==1002 and path.is_relative_to(root/'pi-control') for path,uid,gid in owners))
            self.assertEqual((root/'pi-control').stat().st_mode & 0o777,0o700)
            self.assertEqual(json.loads((root/'pi-control/worker-config.json').read_text())['model']['baseUrl'],base_url)
            agent=agent_class()(harness,config);agent.llm_base_url=base_url
            def release():
                self.assertTrue(calls);self.assertTrue(all(user=='1001:1002' for argv,user in calls));calls.append(('released',None))
            agent.initializer=lambda sbx:dict(bootstrap=sealed,release=release)
            def command(*,argv,user=None,**kwargs):
                self.assertEqual(user,'1001:1002')
                self.assertNotEqual(argv[0],'chown');self.assertNotEqual(argv[0],'mkdir')
                calls.append((argv,user));return SimpleNamespace(returncode=0,stdout='',stderr='')
            def forbidden_write(*args):raise AssertionError('mapped task cannot use inherited-UID files.write')
            sandbox=SimpleNamespace(sandbox_id='owned',commands=SimpleNamespace(run=command),files=SimpleNamespace(write=forbidden_write))
            agent.install(sandbox)
            self.assertEqual(calls[-1],('released',None))
            self.assertTrue(any(argv[:2]==['python3','-c'] for argv,user in calls[:-1]))
            with self.assertRaisesRegex(ValueError,'already exists'):
                bootstrap_controller_rootfs(root,harness,config,base_url,dict(uid=1001,gid=1002),'owned')
            self.assertEqual(json.loads((root/'pi-control/worker-config.json').read_text())['model']['baseUrl'],base_url)
            calls.clear()
            def failed_probe(**kwargs):
                self.assertEqual(kwargs['user'],'1001:1002')
                raise RuntimeError('task UID cannot read sealed runtime')
            sandbox.commands.run=failed_probe
            with self.assertRaisesRegex(RuntimeError,'cannot read'):
                agent.install(sandbox)
            self.assertEqual(calls,[],'failed task-UID verification must never release service')
            self.assertEqual(native['process']['user'],dict(uid=1001,gid=1002))
            self.assertEqual(native['process']['capabilities'],caps,'host bootstrap must not widen task capabilities')


    def test_runc_spec_denies_core_dumps_like_the_docker_task_containers(self):
        from methods.crab_task import apply_execution_policy, deny_core_dumps
        from task_preparation import CORE_RLIMIT, NO_CORE_DUMPS
        # The Docker flag and the runc rlimit are one limit: core=soft:hard.
        flag, value = NO_CORE_DUMPS
        name, _, limits = value.partition('=')
        soft, hard = (int(part) for part in limits.split(':'))
        self.assertEqual((flag, name, soft, hard), ('--ulimit', 'core', CORE_RLIMIT['soft'], CORE_RLIMIT['hard']))
        self.assertEqual(CORE_RLIMIT, dict(type='RLIMIT_CORE', hard=0, soft=0))
        nofile = dict(type='RLIMIT_NOFILE', hard=1048576, soft=1048576)
        for observed, expected in (([], [CORE_RLIMIT]),
                                   ([nofile, dict(type='RLIMIT_CORE', hard=-1, soft=0)], [nofile, CORE_RLIMIT]),
                                   ([CORE_RLIMIT], [CORE_RLIMIT])):
            with self.subTest(observed=observed):
                config = dict(process=dict(rlimits=[dict(type='RLIMIT_CORE', hard=-1, soft=-1)]), root={}, linux={})
                policy = dict(workdir='/app', entrypoint=None, command=['sleep', 'infinity'], environment={},
                    resources={}, network='public', writable_rootfs=True,
                    security_reference=dict(identity=dict(uid=0, gid=0), resource_controls={},
                        security=dict(process=dict(capabilities={}, **({'rlimits': observed} if observed else {})), linux={})))
                apply_execution_policy(config, policy, {})
                self.assertEqual(config['process']['rlimits'], expected)
        # Without an execution policy the SDK's own spec gets the same limit.
        config = dict(process=dict(rlimits=[nofile]))
        deny_core_dumps(config)
        self.assertEqual(config['process']['rlimits'], [nofile, CORE_RLIMIT])

    def test_optional_original_limits_do_not_invent_pid_cap(self):
        self.assertEqual(oci_limits(dict(cpus=2,memory='512m')),
            dict(cpu=dict(period=100000,quota=200000),memory=dict(limit=536870912)))
        self.assertEqual(oci_limits({}),{})

    def test_oci_original_policy_restores_engine_security_user_and_service_args(self):
        from methods.crab_task import apply_execution_policy
        config=dict(process=dict(args=['sleep','infinity'],user=dict(uid=0,gid=0),
            env=['INJECTED=bad'],capabilities=dict(ambient=['CAP_SYS_ADMIN']),noNewPrivileges=True),
            root=dict(readonly=True),linux=dict(resources=dict(pids=dict(limit=256))))
        policy=dict(user='1001:1002',workdir='/app',entrypoint=['/original-init'],command=['sh','-c','sleep infinity'],
            environment=dict(PATH='/usr/bin:/bin'),resources=dict(cpus=2,memory='512m'),network='public',writable_rootfs=True,
            security_reference=dict(identity=dict(uid=1001,gid=1002),default_pids=None,
                resource_controls=dict(cpu=dict(period=100000,quota=200000),memory=dict(limit=536870912)),
                security=dict(process=dict(capabilities=dict(bounding=['CAP_CHOWN'],effective=['CAP_CHOWN'],
                    permitted=['CAP_CHOWN'],inheritable=[],ambient=[]),noNewPrivileges=False),
                    linux=dict(seccomp=dict(defaultAction='SCMP_ACT_ERRNO'),maskedPaths=['/proc/keys'],readonlyPaths=['/proc/sys']))))
        apply_execution_policy(config,policy,{})
        self.assertEqual(config['process']['args'],['/original-init','sh','-c','sleep infinity'])
        self.assertEqual(config['process']['user'],dict(uid=1001,gid=1002))
        self.assertEqual(config['process']['env'],['PATH=/usr/bin:/bin'])
        self.assertEqual(config['process']['capabilities']['ambient'],[])
        self.assertFalse(config['process']['noNewPrivileges']);self.assertFalse(config['root']['readonly'])
        self.assertNotIn('pids',config['linux']['resources'])
        self.assertEqual(config['linux']['seccomp']['defaultAction'],'SCMP_ACT_ERRNO')

    def test_native_offline_policy_filters_only_owned_namespace_and_survives_restore(self):
        from methods.crab_task import NativeNetworkPolicy
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);namespace=root/'ts-aabbccdd';namespace.touch();commands=[]
            def run(argv,**kwargs):
                commands.append(argv)
                result='-A OUTPUT -j AFS_PI_OFFLINE\n-A AFS_PI_OFFLINE -o lo -j ACCEPT\n-A AFS_PI_OFFLINE -d 10.0.0.1/32 -p tcp --dport 18443 -j ACCEPT\n-A AFS_PI_OFFLINE -j REJECT\n'
                if argv[:2]==['ip','-j']:
                    result=json.dumps([dict(ifindex=10,link_index=20)])
                elif argv[-4:]==['link','show','dev','eth0']:
                    result=json.dumps([dict(ifindex=20,link_index=10)])
                elif argv[-4:]==['address','show','dev','eth0']:
                    result=json.dumps([dict(addr_info=[dict(family='inet',local='10.0.0.2')])])
                elif argv[0]=='nft':
                    if '-f' in argv:
                        self.assertIn('netdev',kwargs['input']);self.assertIn('vh aabbccdd'.replace(' ',''),kwargs['input'])
                    result=json.dumps(dict(nftables=[dict(rule=dict(expr=[dict(drop=None)]))]))
                return SimpleNamespace(returncode=0,stdout=result,stderr='')
            guard=NativeNetworkPolicy(namespace,'http://10.0.0.1:18443',run=run)
            proof=guard.install()
            self.assertEqual(proof['mode'],'no-network')
            self.assertEqual(proof['control_plane'],dict(ip='10.0.0.1',port=18443))
            self.assertFalse(any('--net=/proc' in item for argv in commands for item in argv))
            self.assertTrue(all('--net='+str(namespace) in argv for argv in commands if argv[0]=='nsenter'))
            self.assertTrue(any(argv[:3]==['nft','-j','-f'] for argv in commands))  # JSON rules need -j
            self.assertEqual(proof['host_ingress']['interface'],'vhaabbccdd')
            guard.verify()
            old=root/'old';namespace.rename(old);namespace.touch()
            with self.assertRaisesRegex(RuntimeError,'incarnation'):
                guard.verify()

    def test_service_initializer_execs_exact_quoted_argv_only_after_release(self):
        from methods.crab_task import initializer_barrier
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);marker=root/'initialized';out=root/'service.json'
            argv=[sys.executable,'-c','import json,sys;open(sys.argv[1],"w").write(json.dumps(sys.argv[2:]))',
                str(out),'quote"; $(echo forbidden)','a b']
            process=subprocess.Popen(initializer_barrier(argv,str(marker),timeout_seconds=2))
            try:
                time.sleep(.15);self.assertFalse(out.exists())
                marker.write_text('source sealed')
                self.assertEqual(process.wait(timeout=3),0)
                self.assertEqual(json.loads(out.read_text()),['quote"; $(echo forbidden)','a b'])
            finally:
                if process.poll() is None:process.kill();process.wait()
            marker.unlink();out.unlink()
            failed=subprocess.run(initializer_barrier(argv,str(marker),timeout_seconds=.1),timeout=2)
            self.assertEqual(failed.returncode,124);self.assertFalse(out.exists())

    def test_native_restore_preserves_filter_before_resume_and_rechecks_after_lease_repair(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);calls=[]
            instance=object.__new__(Crab);instance.control=root;instance.epoch=0
            instance.events=EventLog(root/'events.jsonl',dict(recoveryEpoch=0))
            instance.drain_events=lambda:None
            guard=SimpleNamespace(verify=lambda:calls.append('verify'))
            instance.network_guard=lambda:guard
            instance.agent=SimpleNamespace(on_restore=lambda sb:calls.append('agent-rebound'))
            instance.sandbox=SimpleNamespace(restore=lambda checkpoint:calls.append('native-restore-and-lease-repair'))
            instance.restore(dict(checkpoint_id='source-native-point',scope='native-process-and-rootfs'))
            self.assertEqual(calls,['verify','native-restore-and-lease-repair','verify','agent-rebound'])
            calls.clear()
            def unavailable():raise RuntimeError('owned namespace incarnation changed')
            guard.verify=unavailable
            with self.assertRaisesRegex(RuntimeError,'incarnation'):
                instance.restore(dict(checkpoint_id='source-native-point',scope='native-process-and-rootfs'))
            self.assertEqual(calls,[])

    def test_native_restore_reports_the_sdk_restore_time(self):
        # D11: CRAB's own restore is its SDK call, apart from the bridge's
        # namespace checks and agent rebinding around it.
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);clock=SimpleNamespace(now=0)
            instance=object.__new__(Crab);instance.control=root;instance.epoch=0
            instance.events=EventLog(root/'events.jsonl',dict(recoveryEpoch=0))
            instance.drain_events=lambda:None
            instance.network_guard=lambda:SimpleNamespace(verify=lambda:setattr(clock,'now',clock.now+7))
            instance.agent=SimpleNamespace(on_restore=lambda sb:setattr(clock,'now',clock.now+5))
            instance.sandbox=SimpleNamespace(restore=lambda checkpoint:setattr(clock,'now',clock.now+880))
            with patch('methods.crab.time.monotonic_ns',lambda:clock.now):
                native=instance.restore(dict(checkpoint_id='point',scope='native-process-and-rootfs'))
            self.assertEqual(native['elapsed_ns'],880)
            restored=[json.loads(line) for line in (root/'events.jsonl').read_text().splitlines()][-1]
            self.assertEqual((restored['event'],restored['elapsed_ns']),('restored',880))
        worker=object.__new__(CrabTaskWorker);worker.resources=None
        worker.bridge=SimpleNamespace(restore=lambda point:dict(elapsed_ns=880))
        worker.readonly_root_after_restore=lambda:None
        self.assertEqual(worker.restore('point'),dict(elapsed_ns=880))

    def test_controller_materialization_stays_outside_public_task_home(self):
        with tempfile.TemporaryDirectory() as temporary, patch.dict(sys.modules, crab=SimpleNamespace(Agent=object, TaskResult=object)):
            root = Path(temporary)
            config = dict(cwd='/app', sessionDir='/pi-session', agentDir='/pi-session/agent',
                model=dict(api='openai-completions',fixture=True), worker_command=['/opt/pi/node', '/opt/pi/worker.js'])
            agent = agent_class()(Path(__file__).resolve().parents[2], config)
            agent.llm_base_url = 'http://native-gate.invalid/v1'
            def command(*, argv, **kwargs):
                if argv[:2] == ['mkdir', '-p']:
                    (root / argv[2].lstrip('/')).mkdir(parents=True, exist_ok=True)
                return SimpleNamespace(returncode=0)
            def write(path, content):
                (root / path.lstrip('/')).write_text(content)
            sandbox = SimpleNamespace(commands=SimpleNamespace(run=command), files=SimpleNamespace(write=write))
            agent.install(sandbox)
            public_home = root / 'root'; public_home.mkdir(exist_ok=True)
            self.assertEqual(list(public_home.iterdir()), [])
            self.assertTrue((root / 'pi-control/sandbox_controller.py').is_file())
            installed = json.loads((root / 'pi-control/worker-config.json').read_text())
            self.assertEqual(installed['sessionDir'], '/pi-session')
            self.assertEqual(installed['agentDir'], '/pi-session/agent')
            self.assertEqual(installed['controlDir'], '/work')

    def test_native_resource_lifecycle_seals_before_restore_and_rebinds_after(self):
        calls = []
        worker = object.__new__(CrabTaskWorker)
        worker.resources = SimpleNamespace(before_restore=lambda: calls.append("seal"),
            bind=lambda runtime, sid, root, phase: calls.append(("bind", runtime, sid, root, phase)))
        worker.bridge = SimpleNamespace(restore=lambda point: calls.append(("restore", point)),
            engine=SimpleNamespace(runtime="public-runtime-proxy", runtime_root="owned-root"),
            sandbox=SimpleNamespace(sandbox_id="owned-sandbox"))
        worker.readonly_root_after_restore = lambda: calls.append("readonly root")
        worker.restore("native-point")
        self.assertEqual(calls, ["seal", ("restore", "native-point"), "readonly root",
            ("bind", "public-runtime-proxy", "owned-sandbox", "owned-root", "restored")])

    def test_resource_failure_cannot_skip_owned_native_kill(self):
        calls = []
        def failed_sample(**kwargs):
            calls.append("sample")
            self.assertTrue(kwargs["quiescence"]["qualified"])
            raise RuntimeError("sampler unavailable")
        def close(*, before_kill):
            calls.append("shutdown-drained")
            try:
                before_kill(dict(qualified=True))
            finally:
                calls.append("kill")
                worker.bridge.closed = True
        worker = object.__new__(CrabTaskWorker)
        worker.closed = False
        worker.events = SimpleNamespace(resources=None)
        worker.resources = SimpleNamespace(before_stop=failed_sample, end=lambda: calls.append("summary") or {"observed": False})
        worker.bridge = SimpleNamespace(close=close, closed=False)
        with self.assertRaisesRegex(RuntimeError, "sampler unavailable"):
            worker.close()
        self.assertEqual(calls, ["shutdown-drained", "sample", "kill", "summary"])
        self.assertEqual(worker.resource_summary, {"observed": False})
        worker.close()
        self.assertEqual(calls, ["shutdown-drained", "sample", "kill", "summary"])

    def test_launch_owns_bridge_before_wrapper_describe_or_receipt_can_fail(self):
        for failure in ("describe", "receipt"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                calls = []
                plan = object.__new__(CrabTaskPlan)
                plan.output, plan.spec, plan.events = root, dict(workdir="/app"), None
                plan.worker = plan.bridge = None
                plan.resources = SimpleNamespace(before_stop=lambda **kwargs: calls.append("sample"),
                                                  end=lambda: calls.append("summary"))
                def describe(_):
                    if failure == "describe":
                        raise RuntimeError("public describe failure")
                    return SimpleNamespace(metadata=dict(rootfs_path=str(root)))
                def close(*, before_kill):
                    calls.append("drain")
                    before_kill(dict(qualified=False))
                    calls.append("kill")
                bridge = SimpleNamespace(engine=SimpleNamespace(runtime=SimpleNamespace(describe=describe)),
                    sandbox=SimpleNamespace(sandbox_id="owned"), close=close)
                with self.assertRaises(Exception) as raised:
                    plan._adopt_bridge(bridge)
                self.assertIn("describe failure" if failure == "describe" else "oci-task.json", str(raised.exception))
                self.assertEqual(calls, ["drain", "sample", "kill", "summary"])

    def test_pre_kill_resource_endpoint_follows_shutdown_completion_even_when_sampling_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            instance = object.__new__(Crab)
            instance.control = root
            instance.events = EventLog(root / "events.jsonl", {})
            instance.agent = SimpleNamespace(directory="/pi-control")
            calls = []
            def command(op, timeout):
                calls.append(op)
                if op == "shutdown":
                    (root / "controller-completed.json").write_text('{"exit_code":0}')
                return dict(settled=True)
            instance.call = command
            instance.sandbox = SimpleNamespace(kill=lambda: calls.append("kill"),
                commands=SimpleNamespace(run=lambda **kwargs: SimpleNamespace(returncode=1)))
            instance.thread = instance.tail_thread = None
            instance.tail_stop = threading.Event()
            instance.drain_events = lambda: None
            def sample(proof):
                calls.append("sample")
                self.assertTrue(proof["qualified"])
                self.assertEqual(proof["controller_completed"], dict(exit_code=0))
                raise RuntimeError("sampler error")
            with self.assertRaisesRegex(RuntimeError, "sampler error"):
                instance.close(before_kill=sample)
            self.assertEqual(calls, ["abort", "wait.settled", "shutdown", "sample", "kill"])

    def test_close_stops_the_agent_wait_when_the_controller_cannot_complete(self):
        # A failed native restore left no
        # controller to write its completion; the agent thread waited for it
        # and the row's cleanup failed after the bounded join.
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            instance = object.__new__(Crab)
            instance.control = root
            instance.events = EventLog(root / "events.jsonl", {})
            stop = threading.Event()
            instance.agent = SimpleNamespace(directory="/pi-control", stop=stop)
            instance.storage_quiescence = dict(qualified=False, reason="controller gone")
            instance.sandbox = SimpleNamespace(kill=lambda: None,
                commands=SimpleNamespace(run=lambda **kwargs: SimpleNamespace(returncode=255)))
            instance.thread = threading.Thread(target=lambda: stop.wait(60), daemon=True)
            instance.thread.start()
            instance.tail_thread = None
            instance.tail_stop = threading.Event()
            instance.drain_events = lambda: None
            started = time.monotonic()
            instance.close()
            self.assertLess(time.monotonic() - started, 5)
            self.assertFalse(instance.thread.is_alive())
            self.assertTrue(instance.closed)

    def test_shutdown_failure_does_not_qualify_quiescence(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            instance = object.__new__(Crab)
            instance.control = root
            instance.events = EventLog(root / "events.jsonl", {})
            def command(op, timeout):
                if op == "shutdown":
                    (root / "controller-completed.json").write_text('{"exit_code":0}')
                if op == "wait.settled":
                    raise TimeoutError("active tool not drained")
                return dict(settled=True)
            instance.call = command
            proof = instance.quiesce()
            self.assertFalse(proof["qualified"])
            self.assertIn("active tool not drained", str(proof["errors"]))

    def test_pending_mailbox_waiter_exits_when_restore_supersedes_its_epoch(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "inbox").mkdir()
            (root / "outbox").mkdir()
            instance = object.__new__(Crab)
            instance.control, instance.epoch = root, 0
            outcome = {}
            def call():
                try:
                    instance.call("prompt", {"text": "old in-flight prompt"}, timeout=20)
                except RuntimeError as error:
                    outcome["error"] = str(error)
            waiter = threading.Thread(target=call)
            waiter.start()
            deadline = time.monotonic() + 1
            while not list((root / "inbox").iterdir()) and time.monotonic() < deadline:
                time.sleep(.01)
            self.assertTrue(list((root / "inbox").iterdir()))
            instance.epoch = 1
            waiter.join(timeout=1)
            self.assertFalse(waiter.is_alive())
            self.assertIn("superseded by recovery epoch", outcome.get("error", ""))

    def test_external_epoch_advances_before_native_restore_and_stays_fenced_on_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            instance = object.__new__(Crab)
            instance.control = root
            instance.epoch = 0
            (root / "epoch.json").write_text('{"epoch":0}')
            instance.events = EventLog(root / "events.jsonl", dict(recoveryEpoch=0))
            instance.drain_events = lambda: None
            instance.agent = SimpleNamespace(recovery_epoch=0, on_restore=lambda _: self.fail("failed restore cannot rebind"))
            def native_restore(identifier):
                self.assertEqual(identifier, "native-point")
                self.assertEqual(json.loads((root / "epoch.json").read_text())["epoch"], 1)
                self.assertEqual(instance.agent.recovery_epoch, 1)
                raise RuntimeError("native restore failed")
            instance.sandbox = SimpleNamespace(restore=native_restore)
            with self.assertRaisesRegex(RuntimeError, "native restore failed"):
                instance.restore(dict(checkpoint_id="native-point", scope="filesystem+process"))
            self.assertEqual(instance.epoch, 1)
            self.assertEqual(json.loads((root / "epoch.json").read_text())["epoch"], 1)
            self.assertEqual(instance.events.identity["recoveryEpoch"], 1)

    def test_actual_restore_pattern_refences_historical_counters_without_erasing_spend(self):
        checkpoint = dict(requests=2, tokens=30, tools=1, continuations=0, turns=1, unknownUsage=0)
        before_fault = dict(requests=4, tokens=120, tools=3, continuations=0, turns=4, unknownUsage=1)
        restored = dict(checkpoint, unknownUsage=1)
        budget = Budget()
        budget.observe(before_fault)
        with self.assertRaisesRegex(ValueError, "worker ledger regressed"):
            budget.observe(restored)
        merged = recovery_refence_ledger(budget.ledger, checkpoint, restored)
        budget.observe(merged)
        self.assertEqual(budget.ledger["requests"], 4)
        self.assertEqual(budget.ledger["tokens"], 120)
        self.assertEqual(budget.ledger["tools"], 3)
        self.assertEqual(budget.ledger["unknownUsage"], 2)
        self.assertEqual(checkpoint["requests"], 2)
        self.assertEqual(restored["requests"], 2)
        with self.assertRaisesRegex(ValueError, "invalid native recovery ledger"):
            recovery_refence_ledger(budget.ledger, checkpoint, dict(restored, requests=True))

    def test_public_source_replaces_private_image_files_without_unlinking_init_cwd(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            rootfs, source = root / "rootfs", root / "public"
            target = rootfs / "app"
            target.mkdir(parents=True)
            source.mkdir()
            (target / "private.expected").write_text("must not enter model workspace")
            (source / "source.c").write_text("public input")
            inode = target.stat().st_ino
            replace_public_workspace(rootfs, "/app", source)
            self.assertEqual(target.stat().st_ino, inode)
            self.assertEqual(sorted(path.name for path in target.iterdir()), ["source.c"])
            with self.assertRaises(ValueError):
                replace_public_workspace(rootfs, "/pi-control", source)
            with self.assertRaises(ValueError):
                replace_public_workspace(rootfs, "/pi-session", source)
            (rootfs / "escape").symlink_to(source, target_is_directory=True)
            with self.assertRaises(RuntimeError):
                replace_public_workspace(rootfs, "/escape", source)

    def test_native_public_workspace_copy_preserves_sealed_seed_hardlinks_and_permissions(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); source = root / 'public'; rootfs = root / 'rootfs'
            home = source / '.agentsfs-state/home'; home.mkdir(parents=True); rootfs.mkdir()
            first = home / 'tool'; first.write_text('public compiler bytes'); first.chmod(0o750)
            os.link(first, home / 'tool-alias')
            metadata = first.stat()
            inventory = [dict(path='.agentsfs-state/home/tool', type='file', mode=0o750,
                uid=metadata.st_uid, gid=metadata.st_gid), dict(path='.agentsfs-state/home/tool-alias', type='hardlink',
                mode=0o750, uid=metadata.st_uid, gid=metadata.st_gid, link='.agentsfs-state/home/tool')]
            replace_public_workspace(rootfs, '/app', source, task_state=dict(seed=dict(inventory=inventory)))
            copied = rootfs / 'app/.agentsfs-state/home'
            self.assertEqual((copied / 'tool').stat().st_ino, (copied / 'tool-alias').stat().st_ino)
            self.assertEqual((copied / 'tool').stat().st_mode & 0o7777, 0o750)
            self.assertEqual((copied / 'tool-alias').read_text(), 'public compiler bytes')

    def test_resource_limits_are_actual_oci_values_not_metadata(self):
        limits = oci_limits(dict(cpus=1.5, memory="2GiB", pids_limit=128))
        self.assertEqual(limits, dict(cpu=dict(period=100000, quota=150000),
                                     memory=dict(limit=2 * 1024 ** 3), pids=dict(limit=128)))
        devices = [dict(allow=False, access="rwm")]
        actual = apply_oci_limits(dict(linux=dict(resources=dict(devices=devices, cpu=dict(cpus="0-3")))),
                                  dict(cpus=1.5, memory="2GiB", pids_limit=128))
        self.assertEqual(actual["devices"], devices)
        self.assertEqual(actual["cpu"]["cpus"], "0-3")
        self.assertEqual(actual["cpu"]["quota"], 150000)
        for resources in (dict(cpus=float("inf"), memory="2g", pids_limit=128),
                          dict(cpus=1, memory="2g", pids_limit=True),
                          dict(cpus=1, memory="2g", pids_limit=128, gpus=1)):
            with self.assertRaises(ValueError):
                oci_limits(resources)



class PiAgentCompletionWait(unittest.TestCase):
    """The bridge waits for the detached Pi controller as long as the row's agent deadline allows."""

    START = 1_800_000_000.0

    def waiting_agent(self, root, limits, step=1200.0, event=None):
        crab = SimpleNamespace(Agent=object, TaskResult=lambda **fields: SimpleNamespace(**fields))
        with patch.dict(sys.modules, crab=crab):
            agent = agent_class()(Path(__file__).resolve().parents[2], dict(limits=limits))
        agent.control_host = str(root)
        agent.command_env = lambda: {}
        (root / 'inbox').mkdir()
        now = [self.START]
        def clock():
            now[0] += step
            if event:
                event(agent, now[0] - self.START)
            return now[0]
        class Ticking:
            """The agent's stop event; each poll advances the fake clock instead of sleeping."""
            def __init__(self):
                self.event = threading.Event()
            def wait(self, timeout):
                clock()
                return self.event.is_set()
            def set(self):
                self.event.set()
            def clear(self):
                self.event.clear()
            def is_set(self):
                return self.event.is_set()
        agent.stop = Ticking()
        sandbox = SimpleNamespace(commands=SimpleNamespace(run=lambda **kwargs: SimpleNamespace(returncode=0)))
        fake_time = SimpleNamespace(time=clock, monotonic=clock, time_ns=lambda: int(now[0] * 1e9))
        return agent, sandbox, fake_time, now

    def stop_requests(self, root):
        return [json.loads(path.read_text()) for path in (root / 'inbox').iterdir()]

    def test_a_row_without_an_agent_deadline_is_not_cut_at_an_hour(self):
        # SWE rows have no agent deadline: no bridge bound, the controller's exit ends the wait.
        def complete(agent, elapsed):
            if elapsed > 3 * 3600:
                atomic_json(Path(agent.control_host) / 'controller-completed.json', dict(exit_code=0))
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            agent, sandbox, fake_time, now = self.waiting_agent(root, {}, event=complete)
            with patch('methods.crab.time', fake_time):
                result = agent.execute(sandbox, 'task')
            self.assertEqual(result.exit_code, 0)
            self.assertEqual(result.extra, dict(controller_completion=dict(exit_code=0)))
            self.assertGreater(now[0] - self.START, 3 * 3600)
            self.assertEqual(self.stop_requests(root), [])

    def test_a_row_with_an_agent_deadline_runs_past_an_hour_and_stops_after_its_deadline(self):
        # lua's 28800 s: the bridge stops Pi only after the deadline and the runner's grace.
        deadline = self.START + 28800
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            agent, sandbox, fake_time, now = self.waiting_agent(root, dict(deadlineMs=int(deadline * 1000)), step=600.0)
            with patch('methods.crab.time', fake_time), self.assertRaisesRegex(TimeoutError, 'completion deadline'):
                agent.execute(sandbox, 'task')
            self.assertGreaterEqual(now[0], deadline + AGENT_SETTLE_GRACE_S + 10)
            self.assertLess(now[0], deadline + AGENT_SETTLE_GRACE_S + 10 + 3 * 600)
            requests = self.stop_requests(root)
            self.assertEqual([(r['op'], r['args']['reason']) for r in requests], [('abort', 'public_agent_request_stop')])
        # Completed before its deadline: the controller's own result.
        def complete(agent, elapsed):
            if elapsed > 2 * 3600:
                atomic_json(Path(agent.control_host) / 'controller-completed.json', dict(exit_code=0))
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            agent, sandbox, fake_time, now = self.waiting_agent(root, dict(deadlineMs=int(deadline * 1000)), event=complete)
            with patch('methods.crab.time', fake_time):
                self.assertEqual(agent.execute(sandbox, 'task').exit_code, 0)
            self.assertEqual(self.stop_requests(root), [])

    def test_a_stop_request_and_a_restore_behave_as_before(self):
        # Within the old hour, so the same assertions hold before and after the change.
        def stop(agent, elapsed):
            if elapsed > 1800 and not agent.stop.is_set():
                agent.request_stop()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            agent, sandbox, fake_time, now = self.waiting_agent(root, {}, event=stop)
            with patch('methods.crab.time', fake_time):
                result = agent.execute(sandbox, 'task')
            self.assertEqual((result.exit_code, result.extra), (130, dict(stop_requested=True)))
            self.assertEqual([r['args']['reason'] for r in self.stop_requests(root)], ['public_agent_request_stop'])
            agent.on_restore(sandbox)
            self.assertFalse(agent.stop.is_set())


if __name__ == "__main__":
    unittest.main()
