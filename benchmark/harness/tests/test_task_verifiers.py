"""Canonical original scoring and task preparation; retired hook graders removed.

Rust apt/network/metrics/postcheck cases moved to tasks/tests/test_verifier_bootstrap.
Zstd's former extra public precheck is not an alternative official score. The
unchanged private grader owns task reward. Cranelift is explicitly unsupported.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[3]
TASKS=ROOT/'benchmark/tasks';sys.path.insert(0,str(TASKS))
from materialize import hash_file,tree_fingerprint
from run_verifier import verify
from scoring_contract import require_supported_scoring
HOOKS=ROOT/'benchmark/harness/vm-scripts/task-hooks.d'

class TaskVerifierTests(unittest.TestCase):
    def test_public_network_declarations_remain_without_any_alternative_grader(self):
        for suite,task,network in [('swe-marathon','rust-c-compiler','bridge'),('swe-marathon','zstd-decoder','none'),
                                   ('frontier-swe','cranelift-codegen-opt','none')]:
            with self.subTest(task=task):
                hook=HOOKS/suite/(task+'.sh')
                result=subprocess.run(['bash','-euc','source "$1"; agentfs_task_verifier_network','hook-test',str(hook)],capture_output=True,text=True)
                self.assertEqual(result.returncode,0,result.stderr);self.assertEqual(result.stdout,network+'\n')
                self.assertNotIn('agentfs_task_upstream_verify',hook.read_text())

    def test_cranelift_requires_source_bound_scoring_contract_before_docker(self):
        identity='frontier-swe:cranelift-codegen-opt'
        with self.assertRaisesRegex(ValueError,'checksum-bound public task.toml'):
            require_supported_scoring({'identity':identity})
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);manifest=root/'manifest.json';manifest.write_text(json.dumps({'identity':identity}))
            with patch('run_verifier.checked') as external,self.assertRaisesRegex(ValueError,'checksum-bound public task.toml'):
                verify(manifest,root/'absent-workspace','image','none',root/'results')
            external.assert_not_called();self.assertFalse((root/'results').exists())

    def fixture(self,root,reward='1',exit_code=0,*,missing=False,cleanup=False):
        workspace=root/'final';workspace.mkdir();(workspace/'public.c').write_text('unchanged public source')
        private=root/'private';private.mkdir();script=private/'test.sh';script.write_text('#!/bin/bash\n# unchanged fixture grader\n')
        metadata={'identity':'swe-marathon:zstd-decoder','private_verifier_dir':str(private),
            'scoring_contract':{'kind':'harbor_single_shell'},'original_verifier_entry_sha256':hash_file(script),
            'verifier_tree_sha256':tree_fingerprint(private),'declared_workdir':'/app',
            'declared_resources':{'cpus':1,'memory':'2G'},'verifier_timeout_sec':5}
        manifest=root/'manifest.json';manifest.write_text(json.dumps(metadata))
        docker=root/'docker';docker.write_text('#!'+sys.executable+'\n'+r'''
import json,pathlib,sys
args=sys.argv[1:]
if args[:2]==['image','inspect']:print(json.dumps([{'Id':'sha256:fixture'}]))
elif args[0]=='run':
 assert args[-1]=='/tests/test.sh' and args[args.index('--entrypoint')+1]=='/bin/bash'
 for i,value in enumerate(args):
  if value=='--mount':
   mount=args[i+1];fields=dict(part.split('=',1) for part in mount.split(',') if '=' in part)
   path=pathlib.Path(fields['src'])
   if fields['dst']=='/tests':assert 'readonly' in mount and (path/'test.sh').is_file()
   if fields['dst']=='/app':(path/'grader-mutated-copy').write_text('only private copy')
   if fields['dst']=='/logs/verifier':
    logs=path
''' + ('    (logs/"reward.txt").write_text('+repr(reward+'\n')+')\n' if not missing else '')+
                ' print("unchanged original grader stdout")\n sys.exit('+str(exit_code)+')\n'+
                ('elif args[0]=="ps":print("owned")\nelif args[0]=="rm":sys.exit(1)\n' if cleanup else ''))
        docker.chmod(0o755)
        return manifest,workspace,private,docker

    def test_zstd_canonical_private_copy_preserves_originals_and_fresh_original_reward_failures(self):
        for reward,code,expected in [('1',0,'passed'),('0',0,'failed'),('1',2,'failed'),('NaN',0,'infrastructure_error')]:
            with self.subTest(reward=reward,code=code),tempfile.TemporaryDirectory() as temp:
                root=Path(temp);manifest,workspace,private,docker=self.fixture(root,reward,code)
                before=tree_fingerprint(workspace);tests=tree_fingerprint(private)
                with patch('run_verifier.require_supported_scoring',return_value={'kind':'harbor_single_shell'}):
                    result=verify(manifest,workspace,'image','none',root/'results',str(docker))
                self.assertEqual(result['status'],expected,result);self.assertEqual(result['exit_code'],code)
                if reward=='NaN':
                    self.assertIsNone(result['reward']);self.assertFalse(result['qualified'])
                    self.assertEqual(result['infrastructure_reason'],'original_result_malformed')
                    self.assertIsNone(result['task_success'])
                else:
                    self.assertTrue(result['qualified']);self.assertEqual(result['reward'],float(reward))
                    self.assertEqual(result['task_success'],expected=='passed')
                self.assertTrue(result['container_removed']);self.assertFalse(result['source_workspace_mounted'])
                self.assertEqual(tree_fingerprint(workspace),before);self.assertEqual(tree_fingerprint(private),tests)
                self.assertTrue((Path(result['verifier_workspace'])/'grader-mutated-copy').is_file())
                self.assertEqual(result['test_sh_sha256'],hash_file(private/'test.sh'))

    def test_zstd_missing_reward_is_unqualified_and_failed_cleanup_retains_original_score(self):
        for missing,cleanup in [(True,False),(False,True)]:
            with self.subTest(missing=missing,cleanup=cleanup),tempfile.TemporaryDirectory() as temp:
                root=Path(temp);manifest,workspace,private,docker=self.fixture(root,missing=missing,cleanup=cleanup)
                with patch('run_verifier.require_supported_scoring',return_value={'kind':'harbor_single_shell'}):
                    result=verify(manifest,workspace,'image','none',root/'results',str(docker))
                if missing:
                    self.assertEqual(result['status'],'infrastructure_error')
                    self.assertIsNone(result['reward']);self.assertFalse(result['qualified'])
                    self.assertIsNone(result['task_success']);self.assertTrue(result['container_removed'])
                else:
                    self.assertEqual(result['status'],'passed');self.assertEqual(result['reward'],1)
                    self.assertTrue(result['qualified']);self.assertTrue(result['task_success'])
                    self.assertFalse(result['container_removed']);self.assertTrue(result['cleanup_error'])
                self.assertTrue((Path(result['run_dir'])/'result.json').is_file())

if __name__=='__main__':unittest.main()
