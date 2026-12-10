"""Real trusted setup shell and canonical scorer behind fake Docker, no network."""
import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

TASKS=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(TASKS))
import verifier_bootstrap as bootstrap
import run_verifier
from materialize import hash_file,tree_fingerprint
HOOK=TASKS.parent/'harness/vm-scripts/task-hooks.d/swe-marathon/rust-c-compiler.sh'
CONTRACT=HOOK.with_name('rust-c-compiler.verifier-bootstrap.json')

DOCKER=r'''#!/usr/bin/env python3
import json,os,pathlib,subprocess,sys
root=pathlib.Path(os.environ['FIXTURE']);args=sys.argv[1:]
with (root/'calls.jsonl').open('a') as out:out.write(json.dumps(args)+'\n')
if args[:2]==['image','inspect']:print(json.dumps([{'Id':'sha256:fixture'}]))
elif args[0]=='run':
 fields=[]
 for i,value in enumerate(args):
  if value=='--mount':fields.append(dict(part.split('=',1) for part in args[i+1].split(',') if '=' in part))
 mounts={f['dst']:pathlib.Path(f['src']) for f in fields}
 assert mounts['/app'] != root/'final'
 assert args[args.index('--network')+1]=='bridge'
 assert args[-2]=='-c'
 assert any(f['dst']=='/tests' and 'readonly' in args[i+1] for i,value in enumerate(args) if value=='--mount' for f in [dict(part.split('=',1) for part in args[i+1].split(',') if '=' in part)])
 hook=mounts['/agentsfs-verifier-bootstrap/task.sh']
 adapted=root/'adapted-hook.sh'
 adapted.write_text(hook.read_text().replace('/etc/apt',str(root/'etc/apt')).replace('/app/compiler',str(mounts['/app']/'compiler')).replace('/usr/local/cargo/bin/cargo',str(root/'cargo')))
 code=args[-1].replace('/agentsfs-verifier-bootstrap/task.sh',str(adapted)).replace('/logs/verifier',str(mounts['/logs/verifier'])).replace('/tests/test.sh',str(mounts['/tests']/'test.sh'))
 env={**os.environ,'LOG_DIR':str(mounts['/logs/verifier'])}
 rc=subprocess.run(['/bin/bash','-c',code],env=env).returncode
 if os.environ.get('BAD_RECEIPT'):
  path=mounts['/logs/verifier']/'agentfs-bootstrap-receipt.json';value=json.loads(path.read_text());value['receipt_id']='foreign';path.write_text(json.dumps(value))
 sys.exit(rc)
elif args[0]=='ps':
 if os.environ.get('CLEANUP_FAIL'):print('owned-fixture')
elif args[0]=='rm':
 if os.environ.get('CLEANUP_FAIL'):sys.exit(1)
else:sys.exit(2)
'''

class RustBootstrapTests(unittest.TestCase):
    def fixture(self,root,*,mirror=None,sources=None,reward=1,metrics=1,settings=None,timeout=5):
        private=root/'private';private.mkdir();workspace=root/'final';workspace.mkdir();(workspace/'public').write_text('unchanged')
        script=private/'test.sh'
        script.write_text('#!/bin/bash\nprintf "original grader ran\\n"\nprintf "%s\\n" "'+str(reward)+'" > "$LOG_DIR/reward.txt"\n'+
            ('' if metrics is None else 'printf \'%s\\n\' \'{"reward":'+str(metrics)+'}\' > "$LOG_DIR/metrics.json"\n'))
        apt=root/'etc/apt';apt.mkdir(parents=True)
        for name,body in (sources or {}).items():
            path=apt/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_text(body)
        for tool,body in {'apt-get':'printf "apt called\\n"\nsleep "${APT_DELAY:-0}"\n[ "${APT_FAIL:-}" != 1 ] || exit 100',
                          'curl':'[ "${CURL_FAIL:-}" != 1 ] || exit 7',
                          'cargo':'printf "%s\\n" "$*" >> "$FIXTURE/cargo-calls"\n'
                                  'if [ "$1" = metadata ] && [ "${METADATA_FAIL:-}" = 1 ]; then exit 1; fi\n'
                                  'if [ "$1" = fetch ] && [ "${FETCH_FAIL:-}" = 1 ]; then exit 2; fi'}.items():
            path=root/tool;path.write_text('#!/bin/bash\n'+body+'\n');path.chmod(0o755)
        timer=root/'timeout'
        timer.write_text('#!'+sys.executable+'\nimport subprocess,sys\nargs=sys.argv[1:]\n'
                         'if args[0].startswith("--kill-after="):args.pop(0)\n'
                         'seconds=float(args.pop(0).rstrip("s"))\n'
                         'try:sys.exit(subprocess.run(args,timeout=seconds).returncode)\n'
                         'except subprocess.TimeoutExpired:sys.exit(124)\n')
        timer.chmod(0o755)
        docker=root/'docker';docker.write_text('#!'+sys.executable+'\n'+DOCKER.split('\n',1)[1]);docker.chmod(0o755)
        hooks=root/'hooks/swe-marathon';hooks.mkdir(parents=True);copied=hooks/HOOK.name;copied.write_bytes(HOOK.read_bytes())
        contract=json.loads(CONTRACT.read_text());contract['entrypoint_sha256']=hash_file(script);contract['hook_sha256']=hash_file(copied)
        (hooks/CONTRACT.name).write_text(json.dumps(contract))
        metadata={'identity':'swe-marathon:rust-c-compiler','private_verifier_dir':str(private),
            'scoring_contract':{'kind':'harbor_single_shell'},'original_verifier_entry_sha256':hash_file(script),
            'verifier_tree_sha256':tree_fingerprint(private),'declared_workdir':'/app',
            'declared_resources':{'cpus':1,'memory':'2G'},'verifier_timeout_sec':timeout}
        if (settings or {}).get('HAS_CARGO_LOCK'):
            (workspace/'compiler').mkdir();(workspace/'compiler/Cargo.lock').write_text('fixture lock')
        if mirror is not None:metadata['verifier_bootstrap']={'parameters':{'apt_mirror':mirror}}
        manifest=root/'task.json';manifest.write_text(json.dumps(metadata))
        env={**os.environ,'FIXTURE':str(root),'PATH':str(root)+os.pathsep+os.environ['PATH'],**(settings or {})}
        return manifest,workspace,private,docker,env

    def run_fixture(self,root,*,network='bridge',options=None,**kwargs):
        manifest,workspace,private,docker,env=self.fixture(root,**kwargs)
        before=tree_fingerprint(private);work_before=tree_fingerprint(workspace)
        with patch.object(bootstrap,'HOOKS',root/'hooks'),patch.dict(os.environ,env,clear=True), \
                patch.object(run_verifier,'require_supported_scoring',return_value={'kind':'harbor_single_shell'}):
            result=run_verifier.verify(manifest,workspace,'fixture',network,root/'results',str(docker),bootstrap_options=options)
        self.assertEqual(tree_fingerprint(private),before);self.assertEqual(tree_fingerprint(workspace),work_before)
        return result

    def test_registered_original_entrypoint_matches_catalog_and_hook_hash(self):
        contract=json.loads(CONTRACT.read_text())
        catalog=json.loads((TASKS/'catalog.json').read_text())
        task=next(row for row in catalog['tasks'] if row['identity']==contract['identity'])
        self.assertEqual(task['verifier_entry_sha256'],contract['entrypoint_sha256'])
        self.assertEqual(hash_file(HOOK),contract['hook_sha256'])
        self.assertNotIn('agentfs_task_upstream_verify',HOOK.read_text())
        admitted=bootstrap.validate_launch({
            'identity':task['identity'],
            'original_verifier_entry_sha256':task['verifier_entry_sha256'],
        },contract['required_network'])
        self.assertEqual(admitted['hook_path'],str(HOOK.resolve()))
        self.assertEqual(admitted['contract_sha256'],hash_file(CONTRACT))

    def test_default_mirror_keeps_the_original_official_sources(self):
        original=('deb http://archive.ubuntu.com/ubuntu/ jammy main\n'
                  'deb-src https://security.ubuntu.com/ubuntu jammy-security main\n'
                  'deb http://ports.ubuntu.com/ubuntu-ports jammy main\n'
                  'deb https://ppa.example/ubuntu jammy main\n'
                  'deb https://archive.ubuntu.com.example/ubuntu jammy main\n')
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);result=self.run_fixture(root,sources={'sources.list':original})
            self.assertEqual(result['status'],'passed',result)
            self.assertEqual((root/'etc/apt/sources.list').read_text(),original)
            self.assertEqual(result['verifier_bootstrap']['parameter_sources']['apt_mirror'],'registered_default')
            self.assertFalse(result['source_workspace_mounted'])
            self.assertEqual(result['bootstrap_phase'],'original_verifier')

    def test_explicit_mirror_rewrites_only_official_roots_preserving_suffixes(self):
        original=('deb http://archive.ubuntu.com/ubuntu/ jammy main\n'
                  'deb-src https://security.ubuntu.com/ubuntu jammy-security main\n'
                  'deb http://ports.ubuntu.com/ubuntu-ports jammy main\n'
                  'deb https://ppa.example/ubuntu jammy main\n'
                  'deb https://archive.ubuntu.com.example/ubuntu jammy main\n')
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);result=self.run_fixture(root,sources={'sources.list':original},
                options={'apt_mirror':'https://mirror.example/ubuntu'})
            self.assertEqual(result['status'],'passed',result)
            expected=original.replace('http://archive.ubuntu.com/ubuntu','https://mirror.example/ubuntu').replace('https://security.ubuntu.com/ubuntu','https://mirror.example/ubuntu')
            self.assertEqual((root/'etc/apt/sources.list').read_text(),expected)
            self.assertEqual(result['verifier_bootstrap']['parameter_sources']['apt_mirror'],'cli')
            self.assertEqual(result['bootstrap_phase'],'original_verifier')

    def test_explicit_empty_and_custom_mirror_manifest_cli_precedence(self):
        original='Types: deb deb-src\nURIs: http://archive.ubuntu.com/ubuntu/ https://security.ubuntu.com/ubuntu\nSuites: noble\nSigned-By: /keys/key\n'
        for mirror,options,expected in [('',None,original),('https://manifest.example/ubuntu',{'apt_mirror':'https://custom.example/ubuntu/'},
            original.replace('http://archive.ubuntu.com/ubuntu','https://custom.example/ubuntu').replace('https://security.ubuntu.com/ubuntu','https://custom.example/ubuntu'))]:
            with self.subTest(mirror=mirror),tempfile.TemporaryDirectory() as temp:
                root=Path(temp);result=self.run_fixture(root,mirror=mirror,options=options,sources={'sources.list.d/ubuntu.sources':original},
                    settings={'AGENTFS_VERIFIER_APT_MIRROR':'https://foreign.example/ignore'})
                self.assertEqual(result['status'],'passed',result)
                self.assertEqual((root/'etc/apt/sources.list.d/ubuntu.sources').read_text(),expected)
                self.assertEqual(result['verifier_bootstrap']['parameter_sources']['apt_mirror'],'cli' if options else 'manifest')

    def test_apt_preflight_failure_blocks_unchanged_original_and_is_infrastructure(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);result=self.run_fixture(root,settings={'APT_FAIL':'1'})
            self.assertEqual(result['status'],'infrastructure_error');self.assertIsNone(result['reward'])
            self.assertEqual(result['bootstrap_phase'],'apt_update')
            self.assertEqual(result['verifier_bootstrap']['receipt']['exit_code'],100)
            self.assertTrue(result['container_removed']);self.assertFalse(result['verifier_bootstrap']['prepared'])
            self.assertNotIn('original grader ran',(Path(result['run_dir'])/'verifier-output.log').read_text())
            self.assertIn('120s apt-get update',HOOK.read_text());self.assertIn('APT::Update::Error-Mode=any',HOOK.read_text())

    def test_network_disabled_never_starts_container_or_original(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);result=self.run_fixture(root,network='none')
            self.assertEqual(result['status'],'infrastructure_error');self.assertEqual(result['bootstrap_phase'],'network')
            calls=[json.loads(line) for line in (root/'calls.jsonl').read_text().splitlines()]
            self.assertFalse(any(row[0]=='run' for row in calls));self.assertTrue(result['container_removed'])

    def test_git_dependency_failure_has_real_phase_and_missing_metrics_cannot_pass(self):
        for kwargs,phase in [({'settings':{'CURL_FAIL':'1'}},'network_dependencies'),({'metrics':None},'original_verifier')]:
            with self.subTest(kwargs=kwargs),tempfile.TemporaryDirectory() as temp:
                result=self.run_fixture(Path(temp),**kwargs)
                self.assertEqual(result['status'],'infrastructure_error');self.assertEqual(result['bootstrap_phase'],phase)
                self.assertTrue(result['container_removed'])

    def test_original_zero_and_postcheck_minimum_remain_task_failure_raw_values_retained(self):
        for reward,metrics in [(0,1),(1,0),(0,0)]:
            with self.subTest(reward=reward,metrics=metrics),tempfile.TemporaryDirectory() as temp:
                result=self.run_fixture(Path(temp),reward=reward,metrics=metrics)
                self.assertEqual(result['status'],'failed',result);self.assertEqual(result['reward'],0)
                self.assertEqual(result['raw_reward'],reward)
                self.assertEqual(result['verifier_bootstrap']['original_score_receipt']['score'],metrics)
                self.assertEqual(result['reward_basis'],'minimum_of_original_reward_txt_and_registered_original_metrics')
                self.assertTrue(result['verifier_bootstrap']['original_execution_qualified'])

    def test_invalid_original_metrics_preserves_artifact_hash_without_a_score(self):
        with tempfile.TemporaryDirectory() as temp:
            result=self.run_fixture(Path(temp),metrics='true',reward=0)
            self.assertEqual(result['status'],'infrastructure_error');self.assertIsNone(result['reward'])
            self.assertEqual(result['raw_reward'],0)
            observed=result['verifier_bootstrap']['original_score_receipt']
            self.assertFalse(observed['qualified']);self.assertIsNone(observed['score'])
            path=Path(result['run_dir'])/'logs'/observed['artifact']
            self.assertEqual(observed['artifact_sha256'],hash_file(path))
            self.assertEqual(json.loads(path.read_text())['reward'],True)

    def test_original_cargo_offline_metadata_and_locked_fetch_preflight_are_preserved(self):
        for fetch_fail in (False,True):
            with self.subTest(fetch_fail=fetch_fail),tempfile.TemporaryDirectory() as temp:
                root=Path(temp);result=self.run_fixture(root,settings={'HAS_CARGO_LOCK':'1','METADATA_FAIL':'1',
                                                                     'FETCH_FAIL':'1' if fetch_fail else ''})
                self.assertEqual((root/'cargo-calls').read_text().splitlines(),
                    ['metadata --offline --locked --format-version 1','fetch --locked'])
                self.assertEqual(result['status'],'infrastructure_error' if fetch_fail else 'passed')
                if fetch_fail:self.assertEqual(result['bootstrap_phase'],'network_dependencies')

    def test_foreign_receipt_never_qualifies(self):
        with tempfile.TemporaryDirectory() as temp:
            result=self.run_fixture(Path(temp),settings={'BAD_RECEIPT':'1'})
            self.assertEqual(result['status'],'infrastructure_error');self.assertIsNone(result['reward'])
            self.assertFalse(result['verifier_bootstrap']['original_execution_qualified'])

    def test_cleanup_failure_preserves_completed_original_score(self):
        with tempfile.TemporaryDirectory() as temp:
            result=self.run_fixture(Path(temp),settings={'CLEANUP_FAIL':'1'})
            self.assertEqual(result['status'],'passed');self.assertEqual(result['reward'],1)
            self.assertTrue(result['verifier_bootstrap']['original_execution_qualified'])
            self.assertFalse(result['verifier_bootstrap']['cleanup_confirmed'])
            self.assertFalse(result['container_removed']);self.assertIn('cleanup_error',result)

    def test_unknown_parameters_wrong_original_and_modified_hook_fail_before_execution(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);manifest,workspace,private,docker,env=self.fixture(root)
            metadata=json.loads(manifest.read_text())
            with patch.object(bootstrap,'HOOKS',root/'hooks'):
                for changes in ({'parameters':{'unknown':'x'}},{'parameters':{'apt_mirror':'https://user:secret@example/path'}}):
                    with self.subTest(changes=changes),self.assertRaises(ValueError):bootstrap.resolve({**metadata,'verifier_bootstrap':changes})
                with self.assertRaises(ValueError):bootstrap.resolve({**metadata,'original_verifier_entry_sha256':'0'*64})
                (root/'hooks/swe-marathon'/HOOK.name).write_text('changed')
                with self.assertRaises(ValueError):bootstrap.resolve(metadata)

    def test_readonly_launch_admission_reuses_contract_and_network_before_provider(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);manifest,workspace,private,docker,env=self.fixture(root)
            metadata=json.loads(manifest.read_text())
            with patch.object(bootstrap,'HOOKS',root/'hooks'):
                self.assertIsNotNone(bootstrap.validate_launch(metadata,'bridge'))
                with self.assertRaisesRegex(ValueError,'network'):bootstrap.validate_launch(metadata,'none')
                for change in ({'parameters':{'apt_mirror':True}},{'contract_sha256':'f'*64}):
                    with self.subTest(change=change),self.assertRaises(ValueError):
                        bootstrap.validate_launch({**metadata,'verifier_bootstrap':change},'bridge')
            for metadata in ({},{'identity':'unregistered:fixture'},{'identity':'swe-bench-verified:fixture'}):
                self.assertIsNone(bootstrap.validate_launch(metadata,'none'))

    def test_shared_original_timeout_stops_bootstrap_without_running_grader(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);result=self.run_fixture(root,settings={'APT_DELAY':'3'},timeout=0.5)
            self.assertEqual(result['status'],'infrastructure_error');self.assertTrue(result['timed_out'])
            self.assertEqual(result['bootstrap_phase'],'apt_update')
            self.assertEqual(result['verifier_bootstrap']['receipt']['status'],'running')
            self.assertTrue(result['container_removed'])
            self.assertNotIn('original grader ran',(Path(result['run_dir'])/'verifier-output.log').read_text())

    def test_mirror_rewrite_is_idempotent_across_fresh_verifier_invocations(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);manifest,workspace,private,docker,env=self.fixture(root,
                mirror='https://custom.example/ubuntu/',sources={'sources.list.d/ubuntu.sources':
                'Types: deb\nURIs: http://archive.ubuntu.com/ubuntu/\nSuites: noble\nSigned-By: /keys/key\n'})
            with patch.object(bootstrap,'HOOKS',root/'hooks'),patch.dict(os.environ,env,clear=True), \
                    patch.object(run_verifier,'require_supported_scoring',return_value={'kind':'harbor_single_shell'}):
                first=run_verifier.verify(manifest,workspace,'fixture','bridge',root/'results',str(docker))
                before=(root/'etc/apt/sources.list.d/ubuntu.sources').read_bytes()
                second=run_verifier.verify(manifest,workspace,'fixture','bridge',root/'results',str(docker))
            self.assertEqual(first['status'],'passed');self.assertEqual(second['status'],'passed')
            self.assertEqual((root/'etc/apt/sources.list.d/ubuntu.sources').read_bytes(),before)
            self.assertNotEqual(first['run_dir'],second['run_dir'])
            self.assertNotEqual(first['verifier_bootstrap']['receipt_id'],second['verifier_bootstrap']['receipt_id'])

if __name__=='__main__':unittest.main()
