"""Finite probe contract tests; no Docker/FUSE/model/native setup."""
import importlib.util
from pathlib import Path
import unittest
from types import SimpleNamespace
from unittest.mock import Mock

PATH=Path(__file__).resolve().parents[3]/'scripts/qualification/branchfs_cross_uid.py'
spec=importlib.util.spec_from_file_location('branch_cross_uid',PATH)
h=importlib.util.module_from_spec(spec);spec.loader.exec_module(h)


class CrossUIDTests(unittest.TestCase):
    def test_original_image_apt_identity_is_parsed_without_uid_guess(self):
        self.assertEqual(h.parse_apt('_apt:x:42:65534::/nonexistent:/usr/sbin/nologin\n65534 99\n'),dict(uid=42,gid=65534,groups=[99,65534],name='_apt'))
        for text in ('root:x:0:0::/:/bin/sh\n0\n','_apt:x:0:0::/:/bin/sh\n0\n','_apt:x:42:65534::/:/bin/sh\n1\n'):
            with self.subTest(text=text),self.assertRaises(ValueError):h.parse_apt(text)

    def proof(self):
        return dict(owner=dict(uid=0,gid=0,groups=[0]),apt=dict(uid=42,gid=65534,groups=[65534]),
            control=dict(mode=0o1777,uid=0,gid=0),
            routes=[dict(path=path,mode=0o1777,uid=0,gid=0,ancestors_searchable=True) for path in ('/tmp','/var/tmp')],
            attempts=[dict(actor=actor,route=route,ok=(actor=='owner' or route=='control'),errno=None if actor=='owner' or route=='control' else 13)
                for actor in ('owner','apt') for route in ('tmp','var-tmp','control')])

    def test_signature_requires_owner_and_same_apt_plainfs_control_success(self):
        apt=dict(uid=42,gid=65534,groups=[65534],name='_apt');proof=self.proof()
        self.assertTrue(h.before_signature(proof,apt)['reproduced'])
        for change in ('control','ancestor','credentials','owner'):
            with self.subTest(change=change):
                row=self.proof()
                if change=='control':row['attempts'][-1].update(ok=False,errno=13)
                if change=='ancestor':row['routes'][0]['ancestors_searchable']=False
                if change=='credentials':row['apt']['uid']=43
                if change=='owner':row['attempts'][0].update(ok=False,errno=13)
                with self.assertRaises(ValueError):h.before_signature(row,apt)

    def test_owned_network_cleanup_requires_task_removal_and_uses_normal_command(self):
        worker=SimpleNamespace(name='fixture',owned_network='fixture-network',command=Mock(return_value=SimpleNamespace(stdout='fixture-network\n')))
        with self.assertRaises(RuntimeError):h.cleanup_task_network(worker,False)
        worker.command.assert_not_called()
        value=h.cleanup_task_network(worker,True)
        worker.command.assert_called_once_with(['docker','network','rm','fixture-network'])
        self.assertTrue(value['removed']);self.assertIsNone(worker.owned_network)

    def test_after_requires_all_six_creates_and_dac_control_denials(self):
        proof=self.proof()
        for row in proof['attempts']:row.update(ok=True,errno=None)
        proof['checks']=[dict(name=name,ok=expected,errno=None if expected else 13,identity=dict(uid=42,gid=65534,groups=[65534]))
            for name,expected in h.AFTER_EXPECTATIONS.items()]
        proof['control_metadata']=[dict(mode=0o600,uid=0,gid=0) for _ in range(2)]
        proof['mountinfo']=['1 0 0:1 / /app rw - fuse branchfs rw,allow_other,default_permissions',
            '2 0 0:2 / /dev/shm rw - tmpfs shm rw']
        apt=dict(uid=42,gid=65534,groups=[65534],name='_apt')
        self.assertTrue(h.after_signature(proof,apt)['passed'])
        proof['checks'][0].update(ok=True,errno=None)
        with self.assertRaises(ValueError):h.after_signature(proof,apt)

    def test_restored_target_focus_keeps_ownership_mode_bytes_strict_and_reports_mtime(self):
        import copy
        apt=dict(uid=42,gid=65534,groups=[65534],name='_apt')
        wanted=dict(content='before checkpoint\n',file=dict(uid=42,gid=65534,mode=0o640,mtime_ns=1700000000000000000),
            directory=dict(uid=42,gid=65534,mode=0o750),root=dict(uid=0,gid=0,mode=0o755))
        actual=copy.deepcopy(wanted);actual['file']['mtime_ns']=1792665533653812693
        original=copy.deepcopy((wanted,actual))
        result=h.restored_signature(wanted,actual,apt)
        self.assertTrue(result['passed'])
        self.assertEqual(result['timestamp_comparison'],dict(wanted_mtime_ns=1700000000000000000,
            actual_mtime_ns=1792665533653812693,equal=False,accepted=False,scope='supplemental observation only; timestamp preservation not qualified'))
        self.assertNotIn('mtime',result['compared'])
        self.assertEqual((wanted,actual),original)
        for kind in ('file','directory','root'):
            for key in ('uid','gid','mode'):
                with self.subTest(kind=kind,key=key):
                    changed=copy.deepcopy(actual);changed[kind][key]+=1
                    with self.assertRaises(ValueError):h.restored_signature(wanted,changed,apt)
        changed=copy.deepcopy(actual);changed['content']='changed child layer\n'
        with self.assertRaises(ValueError):h.restored_signature(wanted,changed,apt)
        root_owned=copy.deepcopy(wanted);root_owned['directory'].update(uid=0,gid=0)
        with self.assertRaises(ValueError):h.restored_signature(root_owned,root_owned,apt)

    def test_restored_three_real_accesses_require_original_apt_and_root_dac(self):
        import copy
        apt=dict(uid=42,gid=65534,groups=[65534],name='_apt')
        proof=dict(root_private=dict(uid=0,gid=0,mode=0o600),temporary=dict(uid=0,gid=0,mode=0o1777),checks=[
            dict(name='target-read',ok=True,errno=None,identity=apt,content='before checkpoint\n'),
            dict(name='new-tmp-create',ok=True,errno=None,identity=apt,created=dict(uid=42,gid=65534,mode=0o600)),
            dict(name='root-private-read',ok=False,errno=13,identity=apt)])
        self.assertTrue(h.restored_access_signature(proof,apt,'before checkpoint\n')['passed'])
        for change in ('denied-target','root-bypass','changed-identity','missing-create','wrong-bytes'):
            with self.subTest(change=change):
                row=copy.deepcopy(proof)
                if change=='denied-target':row['checks'][0].update(ok=False,errno=13)
                if change=='root-bypass':row['checks'][2].update(ok=True,errno=None)
                if change=='changed-identity':row['checks'][0]['identity']=dict(uid=0,gid=0,groups=[0])
                if change=='missing-create':row['checks'].pop(1)
                if change=='wrong-bytes':row['checks'][0]['content']='changed child layer\n'
                with self.assertRaises(ValueError):h.restored_access_signature(row,apt,'before checkpoint\n')

    def test_scoring_spec_preserves_task_contract_without_formal_parent_binding(self):
        original=dict(identity='terminal-bench:cancel-async-tasks',system='branchfs',task_manifest='manifest',
            task_document='instruction',workspace='source',image='original-derived',verifier_image='base',
            task_state=dict(identity=dict(uid=0,gid=0)),execution_contract=dict(scorer=dict(timeout_sec=900)),
            wall_seconds=900,evaluation=dict(phase='formal',purpose='timing',spec_sha256='old',plan_sha256='parent',trial_index=3),
            budget_configuration=dict(max_attempts=dict(value=None)),max_turns=None,
            evaluation_execution=dict(schema_version=1,purpose='timing',config_sha256='old'))
        import copy
        before=copy.deepcopy(original)
        model=dict(fixture=True,provider='agentsfs-fixture',baseUrl='http://127.0.0.1:123/v1')
        row=h.scoring_spec(original,model,dict(agent='AGENT',auditor='AUDIT',url='URL'))
        self.assertEqual(original,before)
        for key in ('identity','system','task_document','task_manifest','image','verifier_image','task_state','execution_contract','wall_seconds'):
            self.assertEqual(row[key],original[key])
        self.assertEqual(row['evaluation']['phase'],'readiness')
        self.assertNotIn('spec_sha256',row['evaluation']);self.assertNotIn('plan_sha256',row['evaluation'])
        self.assertEqual(row['max_attempts'],1);self.assertFalse(row['paid_model'])
        self.assertNotIn('max_turns',row);self.assertNotIn('config_sha256',row['evaluation_execution'])
        self.assertTrue(row['model']['fixture'])

    def test_whole_fd_acceptance_guest_programs_cover_real_descriptors_and_restore_metadata(self):
        import builtins,contextlib,io,json,os,tempfile
        from unittest.mock import patch
        class LocalOS:
            def __getattr__(self,name):return getattr(os,name)
            def chown(self,*args):pass
            def setgroups(self,*args):pass
            def setgid(self,*args):pass
            def setuid(self,*args):pass
        apt=dict(uid=os.getuid(),gid=os.getgid(),groups=sorted(os.getgroups()),name='_apt')
        original_import=builtins.__import__
        with tempfile.TemporaryDirectory() as directory:
            target=Path(directory)/'fixture'
            def run(mode):
                def importing(name,*args,**kwargs):
                    if name=='os':return LocalOS()
                    if name=='sys':return SimpleNamespace(argv=['probe',json.dumps(apt),str(target),mode,json.dumps(h.FD_ACCEPTANCE_SEEDS)])
                    return original_import(name,*args,**kwargs)
                output=io.StringIO()
                with patch('builtins.__import__',side_effect=importing),contextlib.redirect_stdout(output):
                    exec(compile(h.FD_ACCEPTANCE_PROGRAM,'whole-fd-acceptance','exec'),dict(__name__='fixture-test'))
                return json.loads(output.getvalue())
            seeded=run('setup');self.assertNotIn('probe_error',seeded)
            opened=run('open-only');self.assertTrue(h.fd_edges_signature(opened,apt,'open-only')['passed'])
            self.assertEqual((target/'lazy').read_text(),h.FD_ACCEPTANCE_SEEDS['lazy'])
            edges=run('edges');self.assertTrue(h.fd_edges_signature(edges,apt,'edges')['passed'])
            self.assertEqual((target/'write-only').stat().st_mode&0o777,0o200)
            (target/'write-only').chmod(0o600)  # Local nonroot test only; native proof reads backing as root.
            self.assertEqual((target/'write-only').read_text(),'WO'+h.FD_ACCEPTANCE_SEEDS['write-only'][2:])
            self.assertTrue(all(row['value'] for row in edges['checks']))
            checks={row['name']:row['value'] for row in edges['checks']}
            for name in ('recreate-new-object','truncate-extend-zero','lazy-survivor-visible'):
                self.assertTrue(checks[name])
            steps={row['op']:row for row in edges['steps']}
            self.assertEqual(steps['extended-peer-read']['value'],h.FD_ACCEPTANCE_SEEDS['truncate'][:3]+'\0'*5)
            self.assertNotEqual(steps['recreate-old-stat']['value']['ino'],steps['recreate-new-stat']['value']['ino'])
            self.assertEqual(steps['recreate-new-stat']['value']['nlink'],1)
            self.assertIn('write-only-open',[row['op'] for row in opened['steps']])
            import copy
            bad=copy.deepcopy(edges);bad['checks'][0]['value']=False
            with self.assertRaises(ValueError):h.fd_edges_signature(bad,apt,'edges')
            bad=copy.deepcopy(edges);bad['steps'].pop()
            with self.assertRaises(ValueError):h.fd_edges_signature(bad,apt,'edges')
            restored=run('inspect')
            self.assertEqual(restored['timestamps'],seeded['timestamps'])
            changed=run('mutate');self.assertNotEqual(changed['timestamps'],seeded['timestamps'])

    def test_copy_mtime_is_only_accepted_under_explicit_specialty_flag(self):
        wanted=dict(file=1700000000123456789,directory=1700000000765432109)
        changed=dict(file=wanted['file']+1,directory=wanted['directory'])
        self.assertFalse(h.copy_mtime_signature(wanted,changed,False)['accepted'])
        with self.assertRaises(ValueError):h.copy_mtime_signature(wanted,changed,True)
        self.assertTrue(h.copy_mtime_signature(wanted,wanted,True)['accepted'])
        with self.assertRaises(ValueError):h.copy_mtime_signature(wanted,dict(file=wanted['file']),True)

    def test_backing_evidence_is_only_named_files_and_rejects_indirect_or_missing_parent(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            base=Path(directory);(base/'lazy').write_text('parent bytes')
            before=h.backing_snapshot(base,['lazy'],allow_absent=False)
            self.assertEqual(before['lazy']['content'],'parent bytes')
            absent=h.backing_snapshot(base,['missing'],allow_absent=True)
            self.assertFalse(absent['missing']['exists'])
            with self.assertRaises(ValueError):h.backing_snapshot(base,['missing'],allow_absent=False)
            (base/'link').symlink_to(base/'lazy')
            with self.assertRaises(ValueError):h.backing_snapshot(base,['link'],allow_absent=False)

    def test_whole_fd_lifetime_program_and_aggregation_with_plainfs_controls(self):
        import contextlib,io,json,os,pathlib,stat,tempfile
        with tempfile.TemporaryDirectory() as directory:
            task=Path(directory)/'task';plain=Path(directory)/'plain';task.mkdir();task.chmod(0o1777);plain.mkdir()
            mountinfo=Path(directory)/'mountinfo';mountinfo.write_text('local ordinary-fs fixture only\n')
            def route(value):return task if value=='/tmp' else plain if value=='/dev/shm' else mountinfo if value=='/proc/self/mountinfo' else Path(value)
            # Whole program executes actual file descriptors/fork/aggregation on two ordinary dirs.
            # Credential syscalls alone are no-ops on this nonroot local host.
            proxy=SimpleNamespace(**{name:getattr(os,name) for name in
                ('pipe','fork','close','_exit','fdopen','waitpid','open','write','read','lseek','fstat','stat','lstat','unlink','rename',
                 'getuid','getgid','getgroups','readlink','O_CREAT','O_EXCL','O_RDWR','SEEK_SET','path')},
                setgroups=lambda groups:None,setgid=lambda gid:None,setuid=lambda uid:None)
            apt=dict(uid=os.getuid(),gid=os.getgid(),groups=sorted(os.getgroups()),name='_apt')
            namespace=dict(__name__='fixture-test',__builtins__=__builtins__)
            import builtins
            original_import=builtins.__import__
            def importing(name,*args,**kwargs):
                if name=='os':return proxy
                if name=='pathlib':return SimpleNamespace(Path=route)
                if name=='sys':return SimpleNamespace(argv=['probe',json.dumps(apt),'fixture'])
                return original_import(name,*args,**kwargs)
            from unittest.mock import patch
            captured=io.StringIO()
            with patch('builtins.__import__',side_effect=importing),contextlib.redirect_stdout(captured):
                exec(compile(h.FD_LIFETIME_PROGRAM,'whole-fd-program','exec'),namespace)
            proof=json.loads(captured.getvalue())
            self.assertEqual(len(proof['sequences']),4)
            self.assertEqual({(row['route'],row['pattern']) for row in proof['sequences']},
                {('tmp','unlink'),('tmp','rename'),('control','unlink'),('control','rename')})
            result=h.fd_lifetime_signature(proof,apt)
            self.assertTrue(result['native_passed']);self.assertFalse(result['reproduced'])
            import copy
            incomplete=copy.deepcopy(proof);incomplete['sequences'][0]['steps'].pop()
            with self.assertRaises(ValueError):h.fd_lifetime_signature(incomplete,apt)
            red=copy.deepcopy(proof);red['sequences'][0]['steps'][2].update(status='error',errno=2)
            self.assertTrue(h.fd_lifetime_signature(red,apt)['reproduced'])
            red['sequences'][2]['steps'][2].update(status='error',errno=2)
            with self.assertRaises(ValueError):h.fd_lifetime_signature(red,apt)

    def test_actual_six_attempt_aggregation_accepts_child_path(self):
        import ast,pathlib
        tree=ast.parse(h.PROGRAM)
        loop=next(node for node in tree.body if isinstance(node,ast.For) and isinstance(node.target,ast.Name) and node.target.id=='actor')
        namespace=dict(pathlib=pathlib,control=Path('/dev/shm/fixture'),nonce='fixture',attempts=[],
            child=lambda actor,path:dict(path=path,ok=True,errno=None,operation='fstat',identity=dict(uid=42 if actor=='apt' else 0)))
        exec(compile(ast.Module(body=[loop],type_ignores=[]),'actual-six-attempt-loop','exec'),namespace)
        self.assertEqual(len(namespace['attempts']),6)
        for row in namespace['attempts']:
            parent={'tmp':'/tmp','var-tmp':'/var/tmp','control':'/dev/shm/fixture'}[row['route']]
            self.assertEqual(row['path'],str(Path(parent)/('cross-uid-fixture-'+row['actor'])))
            self.assertTrue(row['ok']);self.assertEqual(row['operation'],'fstat')

    def test_failed_sticky_create_serializes_prior_proof_and_errno(self):
        import ast,contextlib,io,json,os,stat,tempfile
        # Execute the actual after-segment with only credential/FUSE boundaries stubbed.
        tree=ast.parse(h.PROGRAM)
        segment=next(node for node in tree.body if isinstance(node,ast.If) and ast.unparse(node.test)=='len(sys.argv) > 3')
        publish=tree.body[-1]
        with tempfile.TemporaryDirectory() as directory:
            tmp=Path(directory)/'tmp';tmp.mkdir()
            def path(value):return tmp if value=='/tmp' else Path(value)
            def metadata(value):
                info=os.stat(value)
                return dict(path=str(value),uid=info.st_uid,gid=info.st_gid,mode=stat.S_IMODE(info.st_mode),device=info.st_dev,inode=info.st_ino)
            captured=io.StringIO()
            namespace=dict(json=json,os=os,pathlib=SimpleNamespace(Path=path),stat=stat,
                sys=SimpleNamespace(argv=['probe','apt','nonce','main',directory],exit=__import__('sys').exit),
                nonce='fixture',apt=dict(uid=42,gid=65534,groups=[65534]),metadata=metadata,
                child=lambda actor,where:dict(ok=False,errno=13,identity=dict(uid=42,gid=65534,groups=[65534])),
                result=dict(attempts=[dict(actor='apt',route='tmp',ok=True)],mountinfo=['retained-native-options']))
            with contextlib.redirect_stdout(captured):
                try:exec(compile(ast.Module(body=[segment,publish],type_ignores=[]),'actual-after-segment','exec'),namespace)
                except SystemExit as error:self.assertEqual(error.code,0)
            proof=json.loads(captured.getvalue())
            self.assertEqual(proof['attempts'],[dict(actor='apt',route='tmp',ok=True)])
            self.assertEqual(proof['mountinfo'],['retained-native-options'])
            self.assertEqual(proof['sticky_setup']['create']['errno'],13)
            self.assertEqual(proof['sticky_setup']['metadata'][-1]['mode'],0o1777)
            self.assertEqual(proof['probe_error']['stage'],'sticky-own-create')
            with self.assertRaises(RuntimeError):h.require_complete_observation(proof)
            # Execute the actual forked owner child, forcing only its file write to fail.
            definition=next(node for node in tree.body if isinstance(node,ast.FunctionDef) and node.name=='child')
            def failed_write(fd,data):
                if stat.S_ISREG(os.fstat(fd).st_mode):raise PermissionError(13,'fixture write denial')
                return os.write(fd,data)
            proxy=SimpleNamespace(**{name:getattr(os,name) for name in
                ('pipe','fork','close','_exit','fdopen','waitpid','open','fstat','stat','setgroups','setgid','setuid','O_WRONLY','O_CREAT','O_EXCL')},write=failed_write)
            child_namespace=dict(os=proxy,json=json,stat=stat,identity=lambda:dict(uid=os.getuid(),gid=os.getgid(),groups=sorted(os.getgroups())))
            exec(compile(ast.Module(body=[definition],type_ignores=[]),'actual-probe-child','exec'),child_namespace)
            failed=child_namespace['child']('owner',str(tmp/'created-before-write-error'))
            self.assertEqual(failed['operation'],'write');self.assertEqual(failed['errno'],13)
            self.assertTrue(failed['file_observation']['exists']);self.assertEqual(failed['file_observation']['method'],'fstat')
            self.assertEqual(failed['file_observation']['mode'],0o600);self.assertEqual(failed['file_observation']['size'],0)

    def test_embedded_programs_compile_and_lookup_has_no_auto_remove(self):
        import ast
        compile(h.PROGRAM,'task-namespace-probe','exec')
        compile(h.TARGET_PROGRAM,'bounded-metadata-probe','exec')
        ast.parse(PATH.read_text())
        self.assertNotIn("'--rm'",PATH.read_text())
        compile(h.PUBLIC_STUB,'public-run.py','exec')

    def test_successful_cross_uid_is_not_claimed_as_before_red(self):
        row=self.proof()
        for item in row['attempts']:item.update(ok=True,errno=None)
        self.assertFalse(h.before_signature(row,dict(uid=42,gid=65534,groups=[65534],name='_apt'))['reproduced'])


if __name__=='__main__':unittest.main()
