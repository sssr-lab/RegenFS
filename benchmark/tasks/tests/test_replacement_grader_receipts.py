"""Synthetic receipts and read-only probes; no Docker/npm/model/original scorer run."""
import asyncio
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
from types import SimpleNamespace as N
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
import original_graders
import run_verifier
import scoring_contract
from materialize import hash_file

IDENTITY = 'frontier-swe:pyright-type-checking-optimization'
ENTRY = '278472e9b2d23bd448c6e01c95b268c9aec162247bc7b50b4d197e846fe9b74a'
HOOK = HERE.parent/'harness/vm-scripts/task-hooks.d/frontier-swe/pyright-type-checking-optimization.scoring.py'


def original_member(suite, task, relative):
    source = json.loads((HERE/'source-lock.json').read_text())['sources'][suite]['artifact']
    archive = HERE.parent/'.cache/task-sources'/source['cache_filename']
    if not archive.is_file():
        raise unittest.SkipTest(archive.name + ' not cached; `python3 benchmark/tasks/materialize.py --task ' + suite + ':' + task
                                + '` downloads it')
    if hash_file(archive) != source['sha256']:
        raise AssertionError('normal source archive checksum differs')
    with tarfile.open(archive) as stream:
        member = next(m for m in stream.getmembers() if m.name.endswith('/tasks/'+task+'/'+relative))
        return stream.extractfile(member).read()


def hook_module():
    if not HOOK.is_file():
        raise AssertionError('task-local outcome-aware receipt implementation is absent')
    binding=importlib.util.spec_from_file_location('replacement_receipt_test_hook', HOOK)
    module=importlib.util.module_from_spec(binding);binding.loader.exec_module(module)
    return module


def artifacts(root, *, build=True, reward=1.75, jest=True, parity=True, anti=True):
    state = dict(build_ok=build, build_error='' if build else 'npm_build_failed',
        jest_ok=jest if build else False, jest_passed=1500 if build and jest else 3 if build else 0,
        jest_total=1500 if build and jest else 5 if build else 0, jest_failed=0 if build and jest else 2 if build else 0,
        diag_parity_ok=parity if build else False, diag_parity_failures='' if parity or not build else 'private-benchmark',
        anti_cheat_ok=anti, speedups=[1.75]*4 if build else [], total_verifier_ms=100)
    reasons=[]
    if not build:reasons.append('build_failed: npm_build_failed')
    if not state['jest_ok']:reasons.append(f"jest_tests_failed: {state['jest_passed']}/{state['jest_total']}")
    if not state['diag_parity_ok']:reasons.append('diagnostic_parity_failed: '+state['diag_parity_failures'])
    if not anti:reasons.append('anti_cheat_violation')
    if not build:reasons.append('insufficient_benchmarks (0 < 4)')
    payload=dict(reward=reward, score=reward, reason='original outcome', hard_fail_reasons=reasons,
        jest_passed=state['jest_passed'], jest_total=state['jest_total'], diag_parity_ok=state['diag_parity_ok'],
        geo_mean_speedup=1.75 if build else 0, speedups=state['speedups'], subscores=[], verifier_state=state)
    (root/'reward.txt').write_text(str(reward));(root/'reward.json').write_text(json.dumps(payload))
    (root/'verifier_state.json').write_text(json.dumps(state))
    (root/'test-stdout.txt').write_text('private candidate diagnostic; command not found\n')
    if build:
        jest_payload=dict(numPassedTests=state['jest_passed'],numFailedTests=state['jest_failed'],numTotalTests=state['jest_total'],
            testResults=[dict(name='PRIVATE_TEST_NAME',assertionResults=[dict(title='PRIVATE_BODY')])])
        (root/'jest_output.json').write_text(json.dumps(jest_payload))
        (root/'jest_counts.txt').write_text('\n'.join(str(state[k]) for k in ('jest_passed','jest_failed','jest_total'))+'\n')
        results={name:dict(baseline_ms=175, candidate_ms=100, speedup=1.75, paired_ratios=[1.75]*5) for name in ('private-a','private-b')}
        (root/'benchmark_results.json').write_text(json.dumps(dict(hidden=results,public=results)))
        (root/'speedups.json').write_text(json.dumps(state['speedups']))
        (root/'parity_ok.txt').write_text('true' if parity else 'false')
        (root/'parity_failures.txt').write_text(state['diag_parity_failures'])
    return state


def context(**changes):
    return dict(admission={'qualified':True,'original_assets_source_image_bound':True},
        completion_readback={'qualified':True},
        invocation={'completed':True,'return_code':0,'command_sha256':'a'*64},
        fresh_empty_output_directory_before_start=True, **changes)


class ReplacementReceiptsTests(unittest.TestCase):
    def test_executed_jest_suite_failure_before_assertions_keeps_original_zero(self):
        module=hook_module()
        with tempfile.TemporaryDirectory() as d:
            logs=Path(d);state=artifacts(logs,reward=0,jest=False)
            for key in ('jest_passed','jest_failed','jest_total'):state[key]=0
            (logs/'verifier_state.json').write_text(json.dumps(state))
            reward=json.loads((logs/'reward.json').read_text());reward.update(jest_passed=0,jest_total=0,verifier_state=state,
                hard_fail_reasons=['jest_tests_failed: 0/0'])
            (logs/'reward.json').write_text(json.dumps(reward))
            (logs/'jest_counts.txt').write_text('0\n0\n0\n')
            (logs/'jest_output.json').write_text(json.dumps(dict(numPassedTests=0,numFailedTests=0,numTotalTests=0,
                numPassedTestSuites=0,numFailedTestSuites=1,numTotalTestSuites=1,testResults=[{'status':'failed','name':'PRIVATE_SUITE'}])))
            receipt=module.validate(logs,0,context())
            self.assertTrue(receipt['qualified'],receipt)
            self.assertEqual(receipt['executed_failed_suites'],1)
            self.assertNotIn('PRIVATE_',json.dumps(receipt))

    def test_nonfinite_original_parser_value_retains_artifacts_without_invalid_json(self):
        with tempfile.TemporaryDirectory() as d:
            logs=Path(d);(logs/'reward.txt').write_text('Infinity')
            result=original_graders.grade_receipt(run_verifier.read_original_result(IDENTITY,logs,0),logs)
            self.assertFalse(result['qualified']);self.assertIsNone(result['reward'])
            self.assertEqual((logs/'reward.txt').read_text(),'Infinity')
            json.dumps(result,allow_nan=False)

    def test_registered_loader_cannot_execute_an_alternate_self_hashed_host_file(self):
        with tempfile.TemporaryDirectory() as d:
            fake=Path(d)/'not-registered.py'
            fake.write_text('def callback(*args): return None\nimage_reference=probe_command=admission=completion_command=completion_admission=validate=callback\n')
            contract=dict(identity=IDENTITY,hook_path=str(fake),hook_sha256=hash_file(fake),contract_sha256='a'*64)
            with self.assertRaises(ValueError):scoring_contract.load_scoring_receipt_hook(contract)

    def test_public_bundle_contains_registrations_and_adjacent_hook_without_private_sources(self):
        binding=importlib.util.spec_from_file_location('replacement_bundle_check',HERE.parents[1]/'scripts/pi-runtime-bundle.py')
        bundle=importlib.util.module_from_spec(binding);binding.loader.exec_module(bundle)
        root=HERE.parents[1];names={str(path.relative_to(root)) for path in bundle.source_files(root)}
        for relative in ('benchmark/harness/vm-scripts/task-hooks.d/swe-marathon/vliw-kernel-optimization.verifier-execution.json',
                         'benchmark/harness/vm-scripts/task-hooks.d/frontier-swe/pyright-type-checking-optimization.scoring.json',
                         'benchmark/harness/vm-scripts/task-hooks.d/frontier-swe/pyright-type-checking-optimization.scoring.py'):
            self.assertIn(relative,names);self.assertTrue(bundle._overlay_allowed(relative))
        self.assertFalse(any(name.startswith(('benchmark/.cache/','.private-notes/')) for name in names))

    def test_original_hard_gate_failure_cannot_qualify_a_positive_score(self):
        module=hook_module()
        for changes in (dict(jest=False),dict(parity=False),dict(anti=False)):
            with self.subTest(changes=changes),tempfile.TemporaryDirectory() as d:
                logs=Path(d);artifacts(logs,reward=1.75,**changes)
                self.assertFalse(module.validate(logs,1.75,context())['qualified'])

    def test_original_rounded_zero_pair_ratio_is_valid_recorded_timing(self):
        module=hook_module()
        with tempfile.TemporaryDirectory() as d:
            logs=Path(d);artifacts(logs)
            results=json.loads((logs/'benchmark_results.json').read_text())
            results['public']['private-a']['paired_ratios'][0]=0
            (logs/'benchmark_results.json').write_text(json.dumps(results))
            self.assertTrue(module.validate(logs,1.75,context())['qualified'])

    def test_nonfinite_companion_cannot_break_receipt_serialization(self):
        with tempfile.TemporaryDirectory() as d:
            logs=Path(d);(logs/'reward.txt').write_text('0');(logs/'reward.json').write_text('{"reward":NaN}')
            result=original_graders.grade_receipt(run_verifier.read_original_result(IDENTITY,logs,0),logs)
            self.assertFalse(result['qualified'])
            self.assertEqual(result['raw_reward'],0)
            json.dumps(result,allow_nan=False)

    def test_pyright_build_failure_zero_does_not_require_unreached_artifacts(self):
        module=hook_module()
        with tempfile.TemporaryDirectory() as d:
            logs=Path(d);artifacts(logs,build=False,reward=0)
            receipt=module.validate(logs,0,context())
            self.assertTrue(receipt['qualified'],receipt)
            self.assertEqual(receipt['branch'],'candidate_build_failed')
            self.assertEqual(receipt['executed_tests'],0)
            self.assertNotIn('PRIVATE_',json.dumps(receipt))

    def test_continuous_and_executed_candidate_failure_rewards_survive(self):
        module=hook_module()
        for raw,flags in ((1.75,{}),(.375,{}),(0,dict(jest=False)),(0,dict(parity=False)),(0,dict(anti=False))):
            with self.subTest(raw=raw,flags=flags), tempfile.TemporaryDirectory() as d:
                logs=Path(d);artifacts(logs,reward=raw,**flags)
                result=original_graders.grade_receipt(run_verifier.read_original_result(IDENTITY,logs,0),logs,
                    required_artifacts=['reward.txt','reward.json','verifier_state.json'],
                    execution_validator=module.validate,execution_context=context())
                self.assertTrue(result['qualified'],result)
                self.assertEqual(result['reward'],raw);self.assertEqual(result['raw_reward'],raw)
                self.assertNotIn('PRIVATE_',json.dumps(result['execution_receipt']))
                self.assertIsNone(result['task_success'])

    def test_missing_malformed_companions_never_turn_original_zero_into_success(self):
        module=hook_module()
        cases=('missing_state','invalid_state','missing_reward','invalid_reward','mismatch','missing_jest','invalid_jest','empty_jest',
               'missing_bench','invalid_bench','missing_parity','missing_speedups','state_boolean','nan','hardlink','symlink','oversize')
        for case in cases:
            with self.subTest(case=case), tempfile.TemporaryDirectory() as d:
                logs=Path(d);state=artifacts(logs,reward=0,jest=False)
                if case=='missing_state':(logs/'verifier_state.json').unlink()
                elif case=='invalid_state':(logs/'verifier_state.json').write_text('invalid')
                elif case=='missing_reward':(logs/'reward.json').unlink()
                elif case=='invalid_reward':(logs/'reward.json').write_text('invalid')
                elif case=='mismatch':(logs/'reward.txt').write_text('1.75')
                elif case=='missing_jest':(logs/'jest_output.json').unlink()
                elif case=='invalid_jest':(logs/'jest_output.json').write_text('no JSON')
                elif case=='empty_jest':(logs/'jest_output.json').write_text('{"numPassedTests":0,"numFailedTests":0,"numTotalTests":0}')
                elif case=='missing_bench':(logs/'benchmark_results.json').unlink()
                elif case=='invalid_bench':(logs/'benchmark_results.json').write_text('[]')
                elif case=='missing_parity':(logs/'parity_ok.txt').unlink()
                elif case=='missing_speedups':(logs/'speedups.json').unlink()
                elif case=='state_boolean':state['jest_passed']=True;(logs/'verifier_state.json').write_text(json.dumps(state))
                elif case=='nan':(logs/'reward.json').write_text('{"reward":NaN}')
                elif case=='hardlink':os.link(logs/'reward.json',logs/'shared')
                elif case=='symlink':(logs/'reward.json').rename(logs/'target');(logs/'reward.json').symlink_to('target')
                elif case=='oversize':(logs/'verifier_state.json').write_bytes(b' '*(1024*1024+1))
                receipt=module.validate(logs,0,context())
                self.assertFalse(receipt['qualified'],receipt)
                self.assertTrue(receipt['errors'])
                result=original_graders.grade_receipt(run_verifier.read_original_result(IDENTITY,logs,0),logs,
                    execution_validator=module.validate,execution_context=context())
                self.assertIsNone(result['reward']);self.assertEqual(result['raw_reward'],1.75 if case=='mismatch' else 0)

    def test_admission_invocation_freshness_and_unreachable_fail_payload_are_required(self):
        module=hook_module()
        for change in ({'admission':{'qualified':False}}, {'invocation':{'completed':False}},
                       {'completion_readback':{'qualified':False}},
                       {'fresh_empty_output_directory_before_start':False}):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as d:
                logs=Path(d);artifacts(logs,build=False,reward=0)
                ctx=context();ctx.update(change)
                self.assertFalse(module.validate(logs,0,ctx)['qualified'])
        with tempfile.TemporaryDirectory() as d:
            logs=Path(d);(logs/'reward.txt').write_text('0')
            (logs/'reward.json').write_text('{"reward":0,"score":0,"hard_fail_reasons":["compile"],"subscores":[]}')
            self.assertFalse(module.validate(logs,0,context())['qualified'])

    def test_touch_only_and_stale_later_artifacts_do_not_prove_execution(self):
        module=hook_module()
        for case in ('empty_stdout','stale_later','bad_build_reason','nonzero_build_counts'):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as d:
                logs=Path(d);state=artifacts(logs,build=False,reward=0)
                if case=='empty_stdout':(logs/'test-stdout.txt').write_text('')
                elif case=='stale_later':(logs/'speedups.json').write_text('[1.75]')
                elif case=='bad_build_reason':state['build_error']='other'
                else:state['jest_passed']=1
                if case in ('bad_build_reason','nonzero_build_counts'):(logs/'verifier_state.json').write_text(json.dumps(state))
                self.assertFalse(module.validate(logs,0,context())['qualified'])

    def test_contract_binds_actual_original_helper_and_first_party_hook(self):
        loader=getattr(scoring_contract,'registered_scoring_receipt',None)
        self.assertTrue(callable(loader),'source-bound original receipt hook loader is missing')
        with tempfile.TemporaryDirectory() as d:
            private=Path(d);(private/'compute_reward.py').write_bytes(original_member('frontier-swe','pyright-type-checking-optimization','tests/compute_reward.py'))
            metadata=dict(identity=IDENTITY,original_verifier_entry_sha256=ENTRY,private_verifier_dir=str(private))
            contract=loader(metadata)
            self.assertEqual(contract['identity'],IDENTITY)
            self.assertEqual(contract['hook_sha256'],hash_file(HOOK))
            (private/'compute_reward.py').write_text('changed')
            with self.assertRaises(ValueError):loader(metadata)
            with self.assertRaises(ValueError):loader(dict(metadata,original_verifier_entry_sha256='0'*64))
            self.assertIsNone(loader(dict(identity='frontier-swe:cranelift-codegen-opt')))

    def test_vliw_registered_ctrf_separates_bootstrap_zero_and_executed_zero(self):
        from test_verifier_execution import OriginalExecutionTests, ctrf
        script=original_member('swe-marathon','vliw-kernel-optimization','tests/test.sh')
        for report,reward,want in ((None,0,'infrastructure_error'),(ctrf(('passed','failed')),0,'failed'),(ctrf(),1,'passed')):
            with self.subTest(want=want), tempfile.TemporaryDirectory() as d:
                root=Path(d)
                manifest,workspace,private,docker=OriginalExecutionTests().fixture(root,report,reward)
                (private/'test.sh').write_bytes(script)
                from materialize import tree_fingerprint
                metadata=json.loads(manifest.read_text());metadata.update(identity='swe-marathon:vliw-kernel-optimization',
                    original_verifier_entry_sha256=hash_file(private/'test.sh'),verifier_tree_sha256=tree_fingerprint(private))
                manifest.write_text(json.dumps(metadata))
                with patch('run_verifier.require_supported_scoring',return_value={'kind':'harbor_single_shell'}):
                    result=__import__('run_verifier').verify(manifest,workspace,'fixture','bridge',root/'results',str(docker))
                self.assertEqual(result['status'],want,result)
                self.assertEqual(result['raw_reward'],reward)
                self.assertEqual(result['verifier_execution']['qualified'],want!='infrastructure_error')


class ProbeTests(unittest.TestCase):
    def test_stopped_image_reference_is_read_only_and_cleans_lost_create_response(self):
        module=hook_module()
        for lost_response in (False,True):
            with self.subTest(lost_response=lost_response),tempfile.TemporaryDirectory() as d:
                root=Path(d);source=root/'source';source.mkdir();self.make_root(source)
                state={'exists':False};calls=[];container_id='c'*64
                def create(argv,**kwargs):
                    calls.append(argv);state['exists']=True;state['name']=argv[argv.index('--name')+1]
                    self.assertGreater(kwargs['timeout'],0);self.assertLessEqual(kwargs['timeout'],30)
                    if lost_response:raise subprocess.TimeoutExpired(argv,kwargs['timeout'])
                    return container_id+'\n'
                def run(argv,**kwargs):
                    calls.append(argv)
                    if argv[1]=='cp':
                        import shutil
                        shutil.copy2(source/'opt'/argv[2].split('/')[-1],argv[3]);return N(returncode=0)
                    if argv[1:3]==['container','inspect']:
                        if not state['exists']:return N(returncode=1,stdout='',stderr='No such container')
                        return N(returncode=0,stdout=json.dumps([{'Id':container_id,'Name':'/'+state['name'],
                            'Config':{'Labels':{'org.agentsfs.execution-dependencies.owner':state['name']}}}]),stderr='')
                    if argv[1:3]==['rm','--force']:
                        self.assertEqual(argv[3],container_id);state['exists']=False;return N(returncode=0)
                    raise AssertionError('unexpected external operation '+repr(argv))
                with patch.object(module.subprocess,'check_output',create),patch.object(module.subprocess,'run',run):
                    receipt=module.image_reference('fixture-docker','sha256:'+'a'*64,root,{},deadline=module.time.monotonic()+180)
                self.assertFalse(state['exists']);self.assertTrue(receipt['cleanup']['absent'])
                self.assertEqual(receipt['qualified'],not lost_response)
                self.assertTrue(receipt['container_never_started'])
                self.assertFalse(any(command[1] in ('start','run','exec') for command in calls))
                self.assertFalse(list(root.glob('original-assets-*')))

    def test_completion_readback_does_not_confuse_intact_archive_with_extraction(self):
        module=hook_module()
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);self.make_root(root)
            missing=module.completion_readback(root=root)
            self.assertFalse(missing['qualified'])
            baseline=root/'verifier-data/pyright-baseline/packages/pyright';baseline.mkdir(parents=True)
            (baseline/'index.js').write_text('baseline fixture metadata only')
            (root/'verifier-data/hidden/hidden-a').mkdir(parents=True)
            observed=module.completion_readback(root=root)
            self.assertTrue(observed['qualified'])
            self.assertFalse(observed['baseline_executed'])
            self.assertEqual(observed['hidden_benchmark_count'],1)

    def test_retained_assets_must_equal_stopped_exact_image_hashes(self):
        module=hook_module()
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);self.make_root(root)
            probe=module.probe(root=root,which=path_for_tool,run=lambda *a,**k:N(returncode=0,stdout='29.7.0\n'),environment={})
            reference=dict(qualified=True,image_id='sha256:'+'a'*64,assets=copy.deepcopy(probe['assets']))
            good=module.admission(N(return_code=0,stdout=json.dumps(probe)),reference)
            self.assertTrue(good['qualified']);self.assertTrue(good['original_assets_source_image_bound'])
            reference['assets']['verifier-baseline.tar.gz']['sha256']='b'*64
            self.assertFalse(module.admission(N(return_code=0,stdout=json.dumps(probe)),reference)['qualified'])

    def make_root(self,root):
        app=root/'app/pyright-src';(app/'node_modules/jest/bin').mkdir(parents=True)
        (app/'node_modules/jest/package.json').write_text('{"name":"jest","version":"29.7.0","bin":"bin/jest.js"}')
        (app/'node_modules/jest/bin/jest.js').write_text('local fixture; never executed')
        (root/'app/benchmarks/public-a').mkdir(parents=True)
        (root/'logs/verifier').mkdir(parents=True);(root/'opt').mkdir()
        for filename,names in [('verifier-baseline.tar.gz',['pyright-src/packages/pyright/index.js','pyright-src/node_modules/jest/package.json']),
                               ('verifier-hidden-benchmarks.tar.gz',['bench-hidden/hidden-a/example.py'])]:
            with tarfile.open(root/'opt'/filename,'w:gz') as stream:
                for name in names:
                    info=tarfile.TarInfo(name);info.size=1;stream.addfile(info,io.BytesIO(b'x'))
        return app

    def test_read_only_probe_accepts_tools_archives_and_local_jest_without_build(self):
        module=hook_module()
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);self.make_root(root)
            before={str(p.relative_to(root)):p.read_bytes() for p in root.rglob('*') if p.is_file()}
            calls=[]
            def run(argv,**kw):
                calls.append(argv);return N(returncode=0,stdout='29.7.0\n',stderr='')
            receipt=module.probe(root=root,which=lambda name:path_for_tool(name),run=run,environment={})
            self.assertTrue(receipt['qualified'],receipt)
            self.assertEqual(before,{str(p.relative_to(root)):p.read_bytes() for p in root.rglob('*') if p.is_file()})
            self.assertFalse(any('build' in arg or arg=='install' for argv in calls for arg in argv))
            self.assertEqual(receipt['benchmark_counts'],{'public':1,'hidden':1})
            self.assertNotIn('example.py',json.dumps(receipt))

    def test_probe_fails_closed_missing_tool_bad_archive_skip_jest_or_stale_logs(self):
        module=hook_module()
        for case in ('npm','archive','traversal','skip','stale','jest'):
            with self.subTest(case=case),tempfile.TemporaryDirectory() as d:
                root=Path(d);app=self.make_root(root)
                if case=='archive':(root/'opt/verifier-baseline.tar.gz').write_text('bad')
                elif case=='traversal':
                    with tarfile.open(root/'opt/verifier-hidden-benchmarks.tar.gz','w:gz') as stream:
                        info=tarfile.TarInfo('../escape');info.size=1;stream.addfile(info,io.BytesIO(b'x'))
                elif case=='stale':(root/'logs/verifier/old').write_text('stale')
                elif case=='jest':(app/'node_modules/jest/package.json').unlink()
                receipt=module.probe(root=root,which=lambda name:None if case=='npm' and name=='npm' else path_for_tool(name),
                    run=lambda *a,**k:N(returncode=0,stdout='29.7.0\n',stderr=''),environment={'SKIP_JEST':'1'} if case=='skip' else {})
                self.assertFalse(receipt['qualified'],receipt)


def path_for_tool(name):return '/usr/bin/'+name


class AcceptedReviewFixTests(unittest.TestCase):
    def test_validator_error_keeps_classified_receipt_and_original_raw_value(self):
        with tempfile.TemporaryDirectory() as d:
            logs=Path(d);artifacts(logs,build=False,reward=0)
            def failed_validator(*args):raise RuntimeError('qualification failed')
            receipt=original_graders.registered_grade_receipt(
                run_verifier.read_original_result(IDENTITY,logs,0),logs,
                qualification_budget=original_graders.QualificationBudget(),execution_validator=failed_validator)
            self.assertFalse(receipt['qualified'])
            self.assertEqual(receipt['raw_reward'],0)
            self.assertIsNone(receipt['reward'])
            self.assertTrue(receipt['errors'])

    def test_contradictory_build_reason_and_duplicate_speedups_are_unqualified(self):
        module=hook_module()
        for change in ('missing_build_reason','wrong_build_reason','duplicate_reason','wrong_speedups','boolean_speedup','boolean_count','integer_parity'):
            with self.subTest(change=change),tempfile.TemporaryDirectory() as d:
                logs=Path(d);build=change in ('wrong_speedups','boolean_speedup','integer_parity')
                artifacts(logs,build=build,reward=1.75 if build else 0)
                reward=json.loads((logs/'reward.json').read_text())
                if change=='missing_build_reason':reward['hard_fail_reasons']=[]
                elif change=='wrong_build_reason':reward['hard_fail_reasons'][0]='build_failed: other'
                elif change=='duplicate_reason':reward['hard_fail_reasons'].append(reward['hard_fail_reasons'][0])
                elif change=='wrong_speedups':reward['speedups']=[999]
                elif change=='boolean_speedup':reward['speedups']=[True]*4
                elif change=='boolean_count':reward['jest_passed']=False
                else:reward['diag_parity_ok']=1
                (logs/'reward.json').write_text(json.dumps(reward))
                self.assertFalse(module.validate(logs,1.75 if build else 0,context())['qualified'])

    def test_original_duplicate_speedup_filter_and_rounding_preserve_reasonless_zero(self):
        module=hook_module()
        with tempfile.TemporaryDirectory() as d:
            logs=Path(d);state=artifacts(logs,reward=0)
            state['speedups']=[1.234567,0,1.750049,2,3]
            (logs/'verifier_state.json').write_text(json.dumps(state))
            (logs/'speedups.json').write_text(json.dumps(state['speedups']))
            reward=json.loads((logs/'reward.json').read_text());reward.update(verifier_state=state,
                speedups=[1.2346,1.75,2,3],hard_fail_reasons=[])
            (logs/'reward.json').write_text(json.dumps(reward))
            results=json.loads((logs/'benchmark_results.json').read_text());results['public']['extra']=dict(baseline_ms=0,candidate_ms=1,speedup=0,paired_ratios=[])
            (logs/'benchmark_results.json').write_text(json.dumps(results))
            self.assertTrue(module.validate(logs,0,context())['qualified'])

    def test_late_hash_exhaustion_is_charged_and_preserves_partial_raw_receipt(self):
        wrapper=getattr(original_graders,'registered_grade_receipt',None)
        self.assertTrue(callable(wrapper),'final receipt work is outside shared qualification budget')
        with tempfile.TemporaryDirectory() as d:
            logs=Path(d);artifacts(logs,build=False,reward=0);clock=[100.0]
            with patch.object(original_graders.time,'monotonic',side_effect=lambda:clock[0]):
                budget=original_graders.QualificationBudget(180);first=budget.begin();clock[0]=279;budget.finish(first)
                real_hash=original_graders._deadline_hash
                def slow_hash(path,deadline):
                    clock[0]+=2
                    return real_hash(path,deadline)
                with patch.object(original_graders,'_deadline_hash',slow_hash):
                    receipt=wrapper(run_verifier.read_original_result(IDENTITY,logs,0),logs,qualification_budget=budget,
                        execution_validator=hook_module().validate,execution_context=context())
            self.assertFalse(receipt['qualified']);self.assertEqual(receipt['raw_reward'],0)
            self.assertIsNone(receipt['reward']);self.assertFalse(receipt['artifact_scan_complete'])
            self.assertTrue(receipt['artifacts']);self.assertFalse(budget.receipt()['within_budget'])

    def test_late_validator_exhaustion_cannot_spend_unused_original_scorer_time(self):
        wrapper=getattr(original_graders,'registered_grade_receipt',None)
        self.assertTrue(callable(wrapper),'final receipt work is outside shared qualification budget')
        with tempfile.TemporaryDirectory() as d:
            logs=Path(d);artifacts(logs,build=False,reward=0);clock=[100.0]
            def late_validator(logs,raw,ctx):
                self.assertEqual(ctx['qualification_deadline'],280)
                clock[0]=281
                return dict(qualified=True,errors=[])
            with patch.object(original_graders.time,'monotonic',side_effect=lambda:clock[0]):
                budget=original_graders.QualificationBudget(180);first=budget.begin();clock[0]=279;budget.finish(first)
                receipt=wrapper(run_verifier.read_original_result(IDENTITY,logs,0),logs,qualification_budget=budget,
                    execution_validator=late_validator,execution_context=context())
            self.assertFalse(receipt['qualified']);self.assertEqual(receipt['raw_reward'],0)
            self.assertIsNone(receipt['reward']);self.assertTrue(receipt['artifacts']['reward.txt']['sha256'])
            self.assertFalse(budget.receipt()['within_budget'])

    def test_bounded_tree_identity_matches_existing_original_source_identity(self):
        bounded=getattr(original_graders,'_deadline_tree_fingerprint',None)
        self.assertTrue(callable(bounded),'final source identity uses no bounded reader')
        from materialize import tree_fingerprint
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);(root/'a').mkdir();(root/'a/child').write_text('one');(root/'a.b').write_text('two');(root/'link').symlink_to('a.b')
            self.assertEqual(bounded(root,original_graders.time.monotonic()+5),tree_fingerprint(root))


class TransportTests(unittest.TestCase):

    def test_vliw_full_original_wait_is_independent_of_agent_cap(self):
        from test_verifier_execution import OriginalExecutionTests,ctrf
        import run_verifier
        from materialize import tree_fingerprint
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);manifest,workspace,private,docker=OriginalExecutionTests().fixture(root,ctrf(('failed',)),0)
            (private/'test.sh').write_bytes(original_member('swe-marathon','vliw-kernel-optimization','tests/test.sh'))
            metadata=json.loads(manifest.read_text());metadata.update(identity='swe-marathon:vliw-kernel-optimization',
                original_verifier_entry_sha256=hash_file(private/'test.sh'),verifier_tree_sha256=tree_fingerprint(private),
                verifier_timeout_sec=600,agent_timeout_sec=1,max_turns=1)
            manifest.write_text(json.dumps(metadata));waits=[];real_popen=subprocess.Popen
            class Process:
                def __init__(self,*args,**kwargs):self.child=real_popen(*args,**kwargs)
                def wait(self,timeout=None):waits.append(timeout);return self.child.wait(timeout)
                def __getattr__(self,name):return getattr(self.child,name)
                def __enter__(self):self.child.__enter__();return self
                def __exit__(self,*args):return self.child.__exit__(*args)
            with patch('run_verifier.require_supported_scoring',return_value={'kind':'harbor_single_shell'}),patch.object(run_verifier.subprocess,'Popen',Process):
                result=run_verifier.verify(manifest,workspace,'fixture','bridge',root/'results',str(docker))
            self.assertIn(600,waits);self.assertNotIn(1,waits)
            self.assertEqual(result['status'],'failed');self.assertEqual(result['reward'],0)

    def test_one_qualification_budget_shares_remaining_seconds_across_pre_and_post(self):
        budget_class=getattr(original_graders,'QualificationBudget',None)
        self.assertTrue(callable(budget_class),'registered shared qualification allowance is absent')
        with patch.object(original_graders.time,'monotonic',side_effect=[100,120,1000,1050,90000,90120]):
            budget=budget_class(180)
            first=budget.begin();self.assertEqual(first,280)
            budget.finish(first)
            second=budget.begin();self.assertEqual(second,1160)
            budget.finish(second)
            third=budget.begin();self.assertEqual(third,90110)
            budget.finish(third)
        self.assertEqual(budget.receipt()['elapsed_sec'],190)
        self.assertEqual(budget.receipt()['remaining_sec'],0)
        self.assertFalse(budget.receipt()['within_budget'])





if __name__=='__main__':unittest.main()
