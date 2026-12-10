"""Independent recovery validation does not inherit Goal correctness hooks."""
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
import hashlib
import os
import struct
import ast
import contextlib
import io
import importlib.machinery
import shutil
from types import ModuleType
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / 'benchmark/harness'))
import public_task_hooks
from registered_recovery import RegisteredRecovery, resolve
from task_preparation import component


class RegisteredRecoveryValidationTests(unittest.TestCase):
    def build_hook(self, task):
        directory=ROOT/'benchmark/harness/vm-scripts/task-hooks.d/terminal-bench'
        return component('public_build_'+task.replace('-','_'),directory/(task+'.recovery.py'))

    def elf(self, kind=3):
        return struct.pack('<16sHHIQQQIHHHHHH',b'\x7fELF\x02\x01\x01'+b'\0'*9,kind,62,1,0,64,0,0,64,56,1,64,0,0)+b'\0'*56+b'public compiled fixture'

    def test_build_registrations_are_fixed_installed_targets_and_nocp_stays_disabled(self):
        for task in ('build-cython-ext','sqlite-with-gcov'):
            case=resolve(ROOT,self.specification(identity='terminal-bench:'+task))
            hook=self.build_hook(task)
            self.assertEqual(case['fault_paths'],list(hook.FAULT_PATHS))
            self.assertEqual(case['approved_regenerable_paths'], ['pyknotid/build'] if task == 'build-cython-ext' else [])
            self.assertEqual(case['validation_sha256'],hashlib.sha256(Path(case['validation_path']).read_bytes()).hexdigest())
            self.assertTrue(all(name.startswith('.agentsfs-state/install-') for name in case['fault_paths']))
            with self.assertRaises(NotImplementedError):resolve(ROOT,self.specification(identity='terminal-bench:'+task,system='nocp'))
            self.assertIsNone(resolve(ROOT,self.specification(identity='terminal-bench:'+task,system='nocp',recovery={'enabled':False})))

    def test_cython_declared_build_omission_uses_actual_strict_recovery_oracle(self):
        from agentsfs.driver import AgentSfsDriver, adapter_class
        common = component('cython_declared_build_oracle', ROOT/'baseline/harness/common.py')
        case = resolve(ROOT, self.specification(identity='terminal-bench:build-cython-ext'))
        installed = case['fault_paths'][0]
        contents = {'pyknotid/setup.py': b'public project source',
                    'pyknotid/pyknotid/cinvariants.pyx': b'public extension source',
                    'pyknotid/build/temp/object.o': b'derived object',
                    'pyknotid/build/lib/module.so': self.elf(),
                    installed: self.elf(), '.agentsfs-tmp/tmp/required': b'temporary state'}
        mutations = ('build_missing', 'source_missing', 'source_changed', 'build_changed',
                     'installed_missing', 'installed_changed', 'tmp_missing', 'root_mode')
        for mutation in mutations:
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary); workspace = root/'workspace'; workspace.mkdir()
                for name, data in contents.items():
                    path = workspace/name; path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(data)
                expected = common.oracle(workspace)
                adapter = object.__new__(adapter_class(ROOT))
                adapter.points = {'selected': 7}; adapter.policy_mode = 'dynamic'; adapter.state = root/'state'
                adapter.required_persistent_paths = ['.agentsfs-tmp']
                adapter.approved_regenerable_paths = case['approved_regenerable_paths']
                generations = adapter.state/'generations'; generations.mkdir(parents=True)
                (generations/'7.json').write_text(json.dumps({'committed_routes': [
                    {'operation': 'add', 'path': 'pyknotid/build', 'scope': 'subtree'}]}))
                driver = object.__new__(AgentSfsDriver); driver.adapter = adapter
                if mutation == 'build_missing': shutil.rmtree(workspace/'pyknotid/build')
                elif mutation == 'source_missing': (workspace/'pyknotid/pyknotid/cinvariants.pyx').unlink()
                elif mutation == 'source_changed': (workspace/'pyknotid/setup.py').write_bytes(b'changed source')
                elif mutation == 'build_changed': (workspace/'pyknotid/build/temp/object.o').write_bytes(b'changed object')
                elif mutation == 'installed_missing': (workspace/installed).unlink()
                elif mutation == 'installed_changed': (workspace/installed).write_bytes(b'changed ELF')
                elif mutation == 'tmp_missing': (workspace/'.agentsfs-tmp/tmp/required').unlink()
                else: workspace.chmod(0o700 if expected['root_metadata']['mode'] != 0o700 else 0o755)
                result = driver.recovery_oracle('selected', expected, common.oracle(workspace))
                self.assertEqual(result['passed'], mutation == 'build_missing')
                if mutation == 'build_missing':
                    self.assertTrue(result['task_declared_regeneration_conformance']['qualified'])
                    self.assertEqual(result['independent_recovery_correctness']['unexpected_missing'], [])
                    self.assertIn('pyknotid/build/temp/object.o', result['independent_recovery_correctness']['missing'])
                else:
                    self.assertFalse(result['independent_recovery_correctness']['passed'])

    def test_cython_compiled_but_unsolved_boundary_and_exact_fault(self):
        hook=self.build_hook('build-cython-ext')
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);(root/'pyknotid').mkdir()
            self.assertFalse(hook.action('trigger',root)['passed'])
            for name in hook.FAULT_PATHS:
                path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(self.elf());path.chmod(0o755)
            self.assertTrue(hook.action('trigger',root)['passed'])
            modes={name:(root/name).stat().st_mode for name in hook.FAULT_PATHS}
            untouched=root/'pyknotid/public.py';untouched.write_text('public source remains required')
            self.assertTrue(hook.action('fault',root)['passed']);self.assertTrue(hook.action('negative',root)['passed'])
            self.assertTrue(all((root/name).stat().st_size==0 and (root/name).stat().st_mode==modes[name] for name in hook.FAULT_PATHS))
            self.assertEqual(untouched.read_text(),'public source remains required')

    def test_cython_wrong_header_link_and_missing_one_module_refuse_without_writes(self):
        hook=self.build_hook('build-cython-ext')
        for mutation in ('header','architecture','symlink','hardlink','missing'):
            with self.subTest(mutation=mutation),tempfile.TemporaryDirectory() as temporary:
                root=Path(temporary);(root/'pyknotid').mkdir()
                for name in hook.FAULT_PATHS:
                    path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(self.elf());path.chmod(0o755)
                last=root/hook.FAULT_PATHS[-1]
                if mutation=='header':last.write_bytes(b'not ELF')
                elif mutation=='architecture':data=bytearray(last.read_bytes());data[18:20]=b'\xb7\0';last.write_bytes(data)
                else:
                    last.unlink()
                    if mutation=='symlink':last.symlink_to(root/hook.FAULT_PATHS[0])
                    elif mutation=='hardlink':os.link(root/hook.FAULT_PATHS[0],last)
                self.assertFalse(hook.action('trigger',root)['passed'])
                first=(root/hook.FAULT_PATHS[0]).read_bytes()
                with self.assertRaises((ValueError,OSError)):hook.action('fault',root)
                self.assertEqual((root/hook.FAULT_PATHS[0]).read_bytes(),first)

    def test_sqlite_vendor_notes_and_exact_fault_are_static(self):
        hook=self.build_hook('sqlite-with-gcov')
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);(root/'sqlite').mkdir();(root/'vendor').mkdir()
            vendor=root/'vendor/sqlite-fossil-release.tar.gz';vendor.write_bytes(b'public vendor fixture')
            hook.VENDOR_SHA256=hashlib.sha256(vendor.read_bytes()).hexdigest()
            binary=root/hook.FAULT_PATHS[0];binary.parent.mkdir(parents=True);binary.write_bytes(self.elf(2));binary.chmod(0o755)
            self.assertFalse(hook.action('trigger',root)['passed'])
            note=root/'sqlite/sqlite3.gcno';note.write_bytes(b'oncg*22B'+b'\x01\0\0\0'+b'\0'*16)
            self.assertTrue(hook.action('trigger',root)['passed'])
            note.write_bytes(b'bad');self.assertFalse(hook.action('trigger',root)['passed'])
            note.write_bytes(b'oncg*22B'+b'\x01\0\0\0'+b'\0'*16)
            self.assertTrue(hook.action('fault',root)['passed']);self.assertTrue(hook.action('negative',root)['passed'])
            self.assertEqual(vendor.read_bytes(),b'public vendor fixture');self.assertEqual(note.stat().st_size,28)

    def test_sqlite_wrong_vendor_symlink_notes_and_nonexecutables_refuse(self):
        for mutation in ('vendor','note_link','note_version','binary_mode','ancestor_link'):
            hook=self.build_hook('sqlite-with-gcov')
            with self.subTest(mutation=mutation),tempfile.TemporaryDirectory() as temporary:
                root=Path(temporary);(root/'sqlite').mkdir();(root/'vendor').mkdir()
                vendor=root/'vendor/sqlite-fossil-release.tar.gz';vendor.write_bytes(b'public vendor fixture')
                hook.VENDOR_SHA256=hashlib.sha256(vendor.read_bytes()).hexdigest()
                binary=root/hook.FAULT_PATHS[0];binary.parent.mkdir(parents=True);binary.write_bytes(self.elf(2));binary.chmod(0o755)
                note=root/'sqlite/sqlite3.gcno';note.write_bytes(b'oncg*22B'+b'\x01\0\0\0')
                if mutation=='vendor':vendor.write_bytes(b'wrong source')
                elif mutation=='note_link':note.unlink();note.symlink_to(vendor)
                elif mutation=='note_version':note.write_bytes(b'oncg\0\0\0\0'+b'\x01\0\0\0')
                elif mutation=='binary_mode':binary.chmod(0o644)
                else:
                    binary.parent.rename(root/'elsewhere');binary.parent.symlink_to(root/'elsewhere',target_is_directory=True)
                self.assertFalse(hook.action('trigger',root)['passed'])
                before=binary.read_bytes()
                with self.assertRaises((OSError,ValueError)):hook.action('fault',root)
                self.assertEqual(binary.read_bytes(),before)

    def test_cython_public_child_checks_native_global_context_and_readme_failure(self):
        script=(ROOT/'benchmark/harness/vm-scripts/task-hooks.d/terminal-bench/build-cython-ext.recovery-validation.sh').read_text()
        wrapper=script.split("<<'PY'\n",1)[1].rsplit('\nPY',1)[0]
        child=next(node.value.value for node in ast.parse(wrapper).body if isinstance(node,ast.Assign) and
                   any(isinstance(target,ast.Name) and target.id=='child' for target in node.targets))
        names=('pyknotid.spacecurves.chelpers','pyknotid.spacecurves.ccomplexity','pyknotid.cinvariants')
        for failure in (False,True):
            modules={name:ModuleType(name) for name in ('pyknotid','pyknotid.spacecurves','pyknotid.make',*names)}
            for name in ('pyknotid','pyknotid.spacecurves'):modules[name].__path__=[]
            modules['numpy']=SimpleNamespace(__version__='2.3.0')
            package=modules['pyknotid'];space=modules['pyknotid.spacecurves'];make=modules['pyknotid.make']
            package.spacecurves=space;package.make=make;package.cinvariants=modules[names[2]]
            space.chelpers=modules[names[0]];space.ccomplexity=modules[names[1]]
            calls=[]
            make.three_twist=lambda *,num_points:calls.append(('points',num_points)) or [1,2,3]
            def knot(points):
                if failure:raise RuntimeError('authored public compatibility failure')
                return SimpleNamespace(alexander_polynomial=lambda value:calls.append(('alexander',value)))
            space.Knot=knot
            for name in names:
                path='/app/.agentsfs-state/install-0/lib/python3.13/site-packages/'+name.replace('.','/')+'.cpython-313-x86_64-linux-gnu.so'
                modules[name].__file__=path;modules[name].__loader__=importlib.machinery.ExtensionFileLoader(name,path)
            output=io.StringIO()
            with patch.dict(sys.modules,modules),patch.object(Path,'resolve',lambda self,*args,**kwargs:self),contextlib.redirect_stdout(output):
                with self.assertRaises(SystemExit) as stopped:exec(compile(child,'public-authored-fixture','exec'),{})
            result=json.loads(output.getvalue());self.assertTrue(all(result['native_modules'].values()));self.assertTrue(all(result['global_origins'].values()))
            self.assertEqual(result['readme_completed'],not failure);self.assertEqual(stopped.exception.code,1 if failure else 0)
            self.assertIn(('points',100),calls)
            if not failure:self.assertIn(('alexander',-1),calls)

    def test_build_hook_and_validation_sources_remain_bound(self):
        for task in ('build-cython-ext','sqlite-with-gcov'):
            with self.subTest(task=task),tempfile.TemporaryDirectory() as temporary:
                root=Path(temporary);directory=root/'benchmark/harness/vm-scripts/task-hooks.d/terminal-bench'
                directory.mkdir(parents=True)
                original=ROOT/'benchmark/harness/vm-scripts/task-hooks.d/terminal-bench'
                for suffix in ('.recovery.json','.recovery.py','.recovery-validation.sh'):
                    shutil.copyfile(original/(task+suffix),directory/(task+suffix))
                case=resolve(root,self.specification(identity='terminal-bench:'+task))
                instance=object.__new__(RegisteredRecovery);instance.case=case
                instance.check_sources()
                validation=Path(case['validation_path']);validation.write_text(validation.read_text()+'\n# changed bytes\n')
                with self.assertRaisesRegex(ValueError,'source changed'):instance.check_sources()
    def specification(self, **changes):
        spec = dict(identity='terminal-bench:cancel-async-tasks', system='agentsfs',
                    recovery=dict(enabled=True), goal_capture=dict(enabled=True, max_rounds=1))
        spec.update(changes)
        if spec.get('identity') in ('terminal-bench:build-cython-ext','terminal-bench:sqlite-with-gcov'):
            roots=['/usr/local']
            spec.setdefault('task_state_profile',dict(id='workspace-home-alias-v1',backing_root='.agentsfs-state',
                install_roots=dict(schema_version=1,paths=sorted(roots))))
        return spec

    def test_fixed_install_layout_is_rejected_before_fault_when_prepared_mapping_differs(self):
        for task in ('build-cython-ext','sqlite-with-gcov'):
            spec=self.specification(identity='terminal-bench:'+task)
            paths=spec['task_state_profile']['install_roots']['paths']
            spec['task_state']=dict(managed_paths={path:'.agentsfs-state/install-'+str(index) for index,path in enumerate(paths)})
            self.assertIsNotNone(resolve(ROOT,spec))
            spec['task_state']['managed_paths'][paths[0]]='.agentsfs-state/install-99'
            with self.assertRaisesRegex(ValueError,'install.*layout'):resolve(ROOT,spec)
            spec.pop('task_state');spec['task_state_profile']['install_roots']['paths']=['/different/prefix']
            with self.assertRaisesRegex(ValueError,'install.*layout'):resolve(ROOT,spec)

    def test_cancel_async_recovery_needs_no_semantic_checker_or_second_audit_round(self):
        case = resolve(ROOT, self.specification())
        self.assertEqual(case['fault_paths'], ['run.py'])
        self.assertEqual(case['approved_regenerable_paths'], [])
        self.assertNotIn('validation_path', case)
        self.assertNotIn('sandbox_validation', case)
        instance = object.__new__(RegisteredRecovery)
        instance.case = case
        with patch('registered_recovery.container_public_verify') as container:
            self.assertIsNone(instance.public_copy(Path('/unused'), 'before'))
        container.assert_not_called()
        contract = public_task_hooks.public_contract(case['identity'])
        self.assertNotIn('public_definitions', contract)

    def test_incomplete_candidate_still_has_exact_injectable_source_boundary(self):
        case = resolve(ROOT, self.specification())
        hook = component('cancel_async_recovery_test', case['hook_path'])
        with tempfile.TemporaryDirectory() as temporary:
            candidate = Path(temporary) / 'run.py'
            candidate.write_text('async def run_tasks(tasks, max_concurrent):\n    pass\n')
            self.assertTrue(hook.source_boundary(candidate))
            candidate.write_bytes(b'')
            self.assertFalse(hook.source_boundary(candidate))

    def test_approved_omission_still_requires_independent_registered_validation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory = root / 'benchmark/harness/vm-scripts/task-hooks.d/terminal-bench'
            directory.mkdir(parents=True)
            (directory / 'fault.py').write_text('# fault implementation\n')
            case = dict(schema_version=1, identity='terminal-bench:cancel-async-tasks', hook='fault.py',
                        fault_paths=['run.py'], approved_regenerable_paths=['compiled'])
            registration = directory / 'cancel-async-tasks.recovery.json'
            registration.write_text(json.dumps(case))
            with self.assertRaisesRegex(ValueError, 'approved omission requires independent registered sandbox validation'):
                resolve(root, self.specification())

    def test_actual_public_copy_preserves_only_declared_optional_resource_limits(self):
        for limits in ({'cpus':2,'memory':'4096m'}, {'cpus':2}, {'memory':'4096m'}, {}, None,
                       {'cpus':2,'memory':'4096m','pids_limit':None},
                       {'cpus':2,'memory':'4096m','pids_limit':256}):
            with self.subTest(limits=limits), tempfile.TemporaryDirectory() as directory:
                root = Path(directory); workspace = root/'workspace'; workspace.mkdir(); workspace.chmod(0o775)
                (workspace/'source.py').write_text('public source')
                script = root/'validation.sh'; script.write_text('# public validation fixture')
                instance = object.__new__(RegisteredRecovery)
                instance.root, instance.output = ROOT, root/'observations'; instance.output.mkdir()
                instance.spec = dict(image='sha256:'+'a'*64,workdir='/app',environment={'BUILD_MODE':'offline'},resources=limits)
                instance.case = dict(validation_path=str(script))
                instance.shared = SimpleNamespace(require_time=lambda:30)
                instance.check_sources = lambda:None
                instance.probe = lambda *args:dict(passed=True)
                instance.event = lambda *args,**kwargs:None
                commands=[]
                def execute(argv, output, **kwargs):
                    commands.append(argv)
                    self.assertEqual(kwargs, dict(timeout=30,maximum_bytes=1024*1024))
                    output.write_text(json.dumps(dict(infrastructure_passed=True,public_result=dict(rebuilt=False)))+'\n')
                    return dict(timed_out=False,exit_code=0,truncated=False,
                                process_group_drain=dict(drained=True,residual_detected=False))
                with patch('verification.bounded_command_output',side_effect=execute), \
                     patch('verification.subprocess.check_output',return_value=json.dumps([dict(Image=instance.spec['image'],Id='owned-container')])), \
                     patch('verification.subprocess.run',return_value=SimpleNamespace(returncode=0,stderr='')) as cleanup:
                    self.assertEqual(instance.public_copy(workspace,'before'),dict(rebuilt=False))
                self.assertEqual(len(commands),1); argv=commands[0]
                for key,flag in (('cpus','--cpus'),('memory','--memory'),('pids_limit','--pids-limit')):
                    if (limits or {}).get(key) is not None:self.assertEqual(argv[argv.index(flag)+1],str(limits[key]))
                    else:self.assertNotIn(flag,argv)
                self.assertIn('--read-only',argv); self.assertIn('--cap-drop',argv)
                self.assertIn('no-new-privileges',argv); self.assertEqual(argv[argv.index('--network')+1],'none')
                self.assertIn('BUILD_MODE=offline',argv)
                self.assertEqual(argv[-5:],['--entrypoint','/bin/bash',instance.spec['image'],'-c',script.read_text()])
                cleanup.assert_called_once(); self.assertEqual(cleanup.call_args.args[0][:3],['docker','rm','-f'])
                self.assertFalse(list((instance.output/'public-validation-before').glob('public-verify-*')))
                self.assertEqual((workspace/'source.py').read_text(),'public source')
                self.assertEqual(workspace.stat().st_mode&0o777,0o775)


if __name__ == '__main__':
    unittest.main()
