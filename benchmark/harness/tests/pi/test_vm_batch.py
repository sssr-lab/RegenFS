"""Host ledger and per-row VM boundary; no guest, native driver or model."""
import copy
import contextlib
import hashlib
import importlib.util
import inspect
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import batch
from evaluation import spec_hash


class VMBatchTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('vm_batch'), 'per-row VM batch consumer is not implemented')
        import vm_batch
        self.consumer = vm_batch.run_vm_batch
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.plan = self.root/'plan.json'
        self.state = self.root/'state.json'
        self.trials, rows = [], []
        for index in range(2):
            spec = dict(identity='task:'+str(index), system='nocp', runtime_profile='linux-criu',
                        wall_seconds=900, max_attempts=None, max_continuations=None,
                        max_model_requests=None, max_tools=None, max_tokens=None,
                        max_turns=None, max_total_output_tokens=None,
                        evaluation=dict(phase='formal', repeat=1, order_seed=20261021))
            digest = spec_hash(spec)
            spec['evaluation']['spec_sha256'] = digest
            rows.append(dict(spec='/mnt/experiment/frozen/specs/'+str(index)+'.json',
                             output='/mnt/experiment/results/'+str(index), spec_sha256=digest))
            self.trials.append((spec, self.root/'results'/str(index), dict(wall_seconds=900)))
        value = dict(trials=rows)
        digest = batch.digest(value)
        for index, (spec, _, _) in enumerate(self.trials):
            spec['evaluation'].update(plan_sha256=digest, trial_index=index)
        self.plan.write_text(json.dumps(value))
        self.options = [dict(base='/host/base.json', runs_root=str(self.root/'vms'),
                             run_id='row-'+str(index), size='64G', guest_init_command=['/init-row', str(index)],
                             known_commitment_bytes=0, reserve_bytes=1024, margin_bytes=1024)
                        for index in range(2)]
        self.execution = dict(source_sha256='a'*64, runtime_artifact_id='fixed',
                              kernel='guest-kernel', scope='host wrapper using verified guest base')
        self.seen = []

    def lifecycle(self, config, acceptance='budget_exhausted', **changes):
        """Only the real external VM boundary is replaced; evidence files are real."""
        index = int(config['run_id'].split('-')[-1])
        self.seen.append(copy.deepcopy(config))
        self.assertEqual(json.loads(self.state.read_text())['rows'][index]['execution_state'], 'attempted')
        run = Path(config['runs_root'])/config['run_id']
        run.mkdir(parents=True)
        manifest = dict(acceptance=acceptance, official_score=dict(
            qualified=True, grader_execution='completed', reward=0 if index == 0 else None,
            task_success=False if index == 0 else None), runtime_cleanup=dict(state='confirmed'))
        raw = (json.dumps(manifest, indent=1)+'\n').encode()
        (run/'manifest.json').write_bytes(raw)
        guest_output = '/mnt/experiment/results/'+str(index)
        closure = dict(owner=batch.OWNER, binding=dict(output=guest_output,
            spec_sha256=spec_hash(self.trials[index][0])), cleanup=dict(state='confirmed'),
            manifest_sha256=hashlib.sha256(raw).hexdigest(), completed_ns=1,
            cli_row_timing=dict(scope='guest run_spec', clock='guest-cli',
                begin_monotonic_ns=100, end_monotonic_ns=150))
        (run/'guest.row-closure.json').write_text(json.dumps(closure, indent=3)+'\n')
        disk = run/'work.raw'
        disk.touch()
        receipt = dict(manifest_path=str(run/'manifest.json'), guest_closure_path=str(run/'guest.row-closure.json'),
                       export_confirmed=True, vm_closed=True, workdisk_deleted=True,
                       workdisk_retained=False, unresolved_failure=False, state_path=str(run/'state.json'))
        receipt.update(changes)
        if receipt['workdisk_deleted']:
            disk.unlink()
        return self.add_export(receipt, {})

    def add_export(self, receipt, contents):
        run = Path(receipt['manifest_path']).parent
        index = int(run.name.split('-')[-1])
        guest = 'mnt/experiment/results/'+str(index)
        export = run/'export'
        files = {}
        logs = []
        for name, raw in contents.items():
            path = export/'files'/guest/name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
            record = dict(type='file', bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
            files[guest+'/'+name] = record
            logs.append(dict(relative_path=name, bytes=record['bytes'], sha256=record['sha256']))
        raw = (json.dumps(dict(raw_logs=logs))+'\n').encode()
        path = export/'files'/guest/'evidence-export.json'
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        files[guest+'/evidence-export.json'] = dict(type='file', bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
        index_path = run/'export-manifest.json'
        index_path.write_text(json.dumps(dict(export_directory=str(export), files=files)))
        receipt['export_manifest_path'] = str(index_path)
        return receipt

    def rebind_declared_credentials(self, *, base_url=None, key_env='DEEPSEEK_API_KEY'):
        plan = json.loads(self.plan.read_text())
        for i, (spec, _, _) in enumerate(self.trials):
            spec['model'] = dict(apiKeyEnv=key_env)
            if base_url is not None:
                spec['model']['baseUrl'] = base_url
            spec['goal_capture'] = dict(enabled=True, max_rounds=3, auditor=dict(model='deepseek-flash',
                key_env='AUDITOR_KEY', base_url_env='AUDITOR_URL', max_output_tokens=4000, timeout_seconds=120))
            digest = spec_hash(spec)
            spec['evaluation']['spec_sha256'] = digest
            plan['trials'][i]['spec_sha256'] = digest
        digest = batch.digest(plan)
        for spec, _, _ in self.trials:
            spec['evaluation']['plan_sha256'] = digest
        self.plan.write_text(json.dumps(plan))

    def launch_inputs(self, *, execution=None):
        values = {'captured.json': [dict(spec=spec, output=str(output), limits=limits) for spec,output,limits in self.trials],
                  'execution.json': execution or self.execution, 'configs.json': self.options}
        for name,value in values.items():
            (self.root/name).write_text(json.dumps(value))
        names = sorted(set().union(*(self.private_names(spec) for spec,_,_ in self.trials)))
        inputs = dict(plan=str(self.plan), captured_trials=str(self.root/'captured.json'),
            execution=str(self.root/'execution.json'), trial_configs=str(self.root/'configs.json'),
            batch_state=str(self.state), guest_run_sh='/opt/agentsfs/benchmark/run.sh', env_names=names)
        path = self.root/'inputs.json'; path.write_text(json.dumps(inputs))
        return path, {file:file.read_bytes() for file in [path,self.plan,*[self.root/name for name in values]]}

    def private_names(self, spec):
        return {spec['model']['apiKeyEnv'], spec['goal_capture']['auditor']['key_env'],
                spec['goal_capture']['auditor']['base_url_env']}

    def invoke_main(self, inputs, private, runner):
        import vm_batch
        stdout,stderr = io.StringIO(),io.StringIO()
        with patch.dict(os.environ, private, clear=True), patch.object(vm_batch, '_run_trial', runner), \
                contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = vm_batch.main(['run','--inputs',str(inputs)])
        return code,stdout.getvalue(),stderr.getvalue()

    def test_a_goal_the_agent_declared_complete_without_a_verifier_exits_zero_like_a_verified_row(self):
        # Plan: with the verifier disabled the agent's completion claim is the row's success.
        self.rebind_declared_credentials()
        private = dict(DEEPSEEK_API_KEY='sentinel-agent-1b2', AUDITOR_KEY='sentinel-auditor-3d4',
                       AUDITOR_URL='http://127.0.0.1:1/v1')
        inputs,_ = self.launch_inputs()
        acceptances = ('goal_complete', 'verified')
        code,stdout,stderr = self.invoke_main(inputs, private, lambda config, private_env=None:
            self.lifecycle(config, acceptance=acceptances[int(config['run_id'].split('-')[-1])]))
        self.assertEqual(code, 0, stderr)
        self.assertEqual([row['acceptance'] for row in json.loads(stdout)['rows']], list(acceptances))

    def test_a_row_run_alone_exits_by_its_own_end_not_by_an_earlier_row_of_the_ledger(self):
        # w4j: once a W4 ledger held a budget_exhausted row, every later
        # `vm run --rows N` exited 1 even when its own script completed.
        import vm_batch
        self.rebind_declared_credentials()
        private = dict(DEEPSEEK_API_KEY='sentinel-agent-1b2', AUDITOR_KEY='sentinel-auditor-3d4',
                       AUDITOR_URL='http://127.0.0.1:1/v1')
        inputs,_ = self.launch_inputs()
        acceptances = ('budget_exhausted', 'script_completed')
        def run(rows):
            stderr = io.StringIO()
            with patch.dict(os.environ, private, clear=True), patch.object(vm_batch, '_run_trial',
                    lambda config, private_env=None: self.lifecycle(
                        config, acceptance=acceptances[int(config['run_id'].split('-')[-1])])), \
                    contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(stderr):
                return vm_batch.main(['run', '--inputs', str(inputs), '--rows', rows]), stderr.getvalue()
        self.assertEqual(run('0')[0], 1)
        code, stderr = run('1')
        self.assertEqual(code, 0, stderr)

    def test_main_accepts_identical_public_https_endpoint_without_rewriting_frozen_inputs(self):
        endpoint = 'https://api.deepseek.com/v1'
        self.rebind_declared_credentials(base_url=endpoint, key_env='PROVIDER_VALUE')
        private = dict(PROVIDER_VALUE='sentinel-agent-6e7',AUDITOR_KEY='sentinel-auditor-4c1',AUDITOR_URL=endpoint)
        inputs,before = self.launch_inputs()
        def invoke(config, private_env=None):
            self.assertEqual(private_env, private)
            return self.lifecycle(config, reason='public provider '+endpoint+' private '+private['PROVIDER_VALUE'])
        code,stdout,stderr = self.invoke_main(inputs, private, invoke)
        self.assertEqual(code, 1, stderr)  # The original fixture rows are budget_exhausted, not verified.
        self.assertEqual(json.loads(stdout)['state'], 'completed'); self.assertEqual(len(self.seen), 2)
        for spec,output,_ in self.trials:
            reason = json.loads((output/'vm-lifecycle.json').read_text())['reason']
            self.assertIn(endpoint, reason); self.assertNotIn(private['PROVIDER_VALUE'], reason)
        self.assertEqual({path:path.read_bytes() for path in before}, before)
        self.assertEqual(stderr, '')

    def test_main_rejects_private_or_unsafe_urls_and_key_aliases_before_ledger_or_vm(self):
        public = 'https://api.deepseek.com/v1'
        cases = [('private',public,'https://private.example/v1','sentinel-agent','sentinel-auditor'),
                 *[(name,url,url,'sentinel-agent','sentinel-auditor') for name,url in [
                     ('credentials','https://user:pass@api.deepseek.com/v1'),
                     ('query',public+'?secret=hidden'),('fragment',public+'#hidden'),
                     ('http','http://api.deepseek.com/v1'),('control',public+'\n'),
                     ('zero-port','https://api.deepseek.com:0/v1')]],
                 ('agent-key-alias',public,public,public,'sentinel-auditor'),
                 ('auditor-key-alias',public,public,'sentinel-agent',public),
                 ('same-env-key-alias',public,public,'sentinel-agent','unused'),
                 ('disabled-auditor',public,public,'sentinel-agent','sentinel-auditor'),
                 ('cross-row',public,public,'sentinel-agent','sentinel-auditor'),
                 ('conflicting-alias',public,public,'sentinel-agent','sentinel-auditor'),
                 ('actual-key',public,public,'sentinel-agent','sentinel-auditor')]
        for name,base_url,endpoint,key,auditor_key in cases:
            with self.subTest(case=name):
                self.rebind_declared_credentials(base_url=base_url,key_env='PROVIDER_VALUE')
                if name in ('same-env-key-alias','disabled-auditor','cross-row','conflicting-alias'):
                    if name == 'same-env-key-alias':
                        for spec,_,_ in self.trials: spec['goal_capture']['auditor']['key_env'] = 'AUDITOR_URL'
                    elif name == 'disabled-auditor':
                        for spec,_,_ in self.trials: spec['goal_capture']['enabled'] = False
                    elif name == 'cross-row':
                        self.trials[1][0]['model']['baseUrl'] = 'https://other-public.example/v1'
                    else:
                        for spec,_,_ in self.trials: spec['model']['base_url'] = 'https://other-public.example/v1'
                    plan = json.loads(self.plan.read_text())
                    for index,(spec,_,_) in enumerate(self.trials):
                        spec['evaluation']['spec_sha256'] = plan['trials'][index]['spec_sha256'] = spec_hash(spec)
                    for spec,_,_ in self.trials: spec['evaluation']['plan_sha256'] = batch.digest(plan)
                    self.plan.write_text(json.dumps(plan))
                execution = dict(self.execution)
                if name == 'private': execution['unexpected_public_value'] = endpoint
                if name == 'actual-key': execution['unexpected_public_value'] = key
                inputs,before = self.launch_inputs(execution=execution)
                private = dict(PROVIDER_VALUE=key,AUDITOR_KEY=auditor_key,AUDITOR_URL=endpoint)
                if name == 'same-env-key-alias': del private['AUDITOR_KEY']
                code,stdout,stderr = self.invoke_main(inputs,private,lambda *a,**kw:self.fail('preflight reached VM'))
                self.assertEqual(code, 2); self.assertEqual(stdout, '')
                for secret in private.values(): self.assertNotIn(secret, stderr)
                self.assertFalse(self.state.exists()); self.assertFalse((self.root/'vms').exists())
                self.assertEqual({path:path.read_bytes() for path in before},before)

    def test_main_row_errors_keep_public_endpoint_but_redact_private_endpoint_and_keys(self):
        public = 'https://api.deepseek.com/v1'; private_url = 'https://private.example/v1'
        self.rebind_declared_credentials(base_url=public)
        private = dict(DEEPSEEK_API_KEY='sentinel-key',AUDITOR_KEY='sentinel-auditor',AUDITOR_URL=private_url)
        inputs,before = self.launch_inputs()
        def failed(config, private_env=None):
            raise RuntimeError('provider '+public+' private '+private_env['AUDITOR_URL']+' key '+private_env['DEEPSEEK_API_KEY'])
        code,stdout,stderr = self.invoke_main(inputs,private,failed)
        self.assertEqual(code, 2); self.assertEqual(json.loads(stdout)['state'], 'paused')
        self.assertIn(public,self.state.read_text())
        for secret in private.values():
            self.assertNotIn(secret,self.state.read_text()); self.assertNotIn(secret,stdout+stderr)
        self.assertEqual({path:path.read_bytes() for path in before},before)

    def run_consumer(self, runner=None):
        return self.consumer(self.plan, self.state, self.trials, self.execution, self.options,
                             guest_run_sh='/opt/agentsfs/benchmark/run.sh', run_trial=runner or self.lifecycle)

    def test_private_environment_is_separate_and_not_persisted_or_bound_by_value(self):
        self.assertIn('private_env', inspect.signature(self.consumer).parameters)
        self.rebind_declared_credentials()
        private = dict(DEEPSEEK_API_KEY='sentinel-agent-private-3e7',
                       AUDITOR_KEY='sentinel-auditor-private-96d', AUDITOR_URL='https://sentinel-private.example/v1')
        received = []
        def invoke(config, private_env=None):
            received.append(copy.deepcopy(private_env))
            self.assertEqual(config['env_names'], ['AUDITOR_KEY', 'AUDITOR_URL', 'DEEPSEEK_API_KEY'])
            return self.lifecycle(config)
        result = self.consumer(self.plan, self.state, self.trials, self.execution, self.options,
                               guest_run_sh='/opt/agentsfs/benchmark/run.sh', run_trial=invoke, private_env=private)
        self.assertEqual(received, [private, private])
        config_hash = result['binding']['execution']['vm_configuration_sha256']
        changed = {key: value+'-rotated' for key, value in private.items()}
        resumed = self.consumer(self.plan, self.state, self.trials, self.execution, self.options,
            guest_run_sh='/opt/agentsfs/benchmark/run.sh', private_env=changed,
            run_trial=lambda *args, **kwargs: self.fail('rotated private values retried completed row'))
        self.assertEqual(resumed['binding']['execution']['vm_configuration_sha256'], config_hash)
        for path in self.root.rglob('*'):
            if path.is_file():
                raw = path.read_bytes()
                for value in private.values():
                    self.assertNotIn(value.encode(), raw, str(path))

    def test_private_environment_rejects_undeclared_names_without_exposing_values(self):
        self.assertIn('private_env', inspect.signature(self.consumer).parameters)
        with self.assertRaises(ValueError) as error:
            self.consumer(self.plan, self.state, self.trials, self.execution, self.options,
                guest_run_sh='/opt/agentsfs/benchmark/run.sh', private_env={'UNDECLARED': 'sentinel-not-public'},
                run_trial=lambda *args, **kwargs: self.fail('undeclared environment reached VM'))
        self.assertNotIn('sentinel-not-public', str(error.exception))
        self.assertFalse(self.state.exists())
        self.options[0]['private_env'] = {'DEEPSEEK_API_KEY': 'sentinel-not-public'}
        with self.assertRaises(ValueError):
            self.run_consumer(lambda config: self.fail('private values in public config reached VM'))
        self.assertFalse(self.state.exists())

    def test_guest_cli_timing_reaches_host_ledger_and_report(self):
        from reporting import batch_report
        value = self.run_consumer()
        for saved, (spec, output, _) in zip(value['rows'], self.trials):
            guest = json.loads((output/'guest-row-closure.json').read_text())
            self.assertEqual(batch.read_closure(spec, output)['cli_row_timing'], guest['cli_row_timing'])
            self.assertEqual(saved['cli_row_timing'], guest['cli_row_timing'])
        report = batch_report(Path(__file__).resolve().parents[4], self.state, self.root/'report')
        self.assertEqual([m['value'] for m in report['metrics'] if m['metric']=='timing.cli_row'], [50, 50])
        self.assertIn('timing.cli_row', (self.root/'report/metrics.csv').read_text())

    def test_bad_guest_binding_or_hash_never_publishes_guest_timing(self):
        import vm_batch
        for mode in ('binding', 'hash', 'missing-binding'):
            self.state = self.root/(mode+'-state.json')
            self.options = [dict(x, runs_root=str(self.root/mode)) for x in self.options]
            with batch.Batch(self.plan, self.state, self.trials, self.execution) as ledger:
                ledger.begin(0)
                receipt = self.lifecycle(self.options[0])
            path = Path(receipt['guest_closure_path'])
            guest = json.loads(path.read_text())
            if mode == 'binding': guest['binding']['spec_sha256'] = 'bad'
            elif mode == 'hash': guest['manifest_sha256'] = 'bad'
            else: guest.pop('binding')
            path.write_text(json.dumps(guest))
            output = self.root/('capture-'+mode)
            vm_batch._capture_export(receipt, self.trials[0][0], '/mnt/experiment/results/0', output)
            self.assertIsNone(batch.read_closure(self.trials[0][0], output)['cli_row_timing'])

    def test_verified_named_exports_reach_existing_report_consumer_without_rewriting(self):
        from reporting import trial_data
        root = Path(__file__).resolve().parents[4]
        storage = dict(final=dict(per_run=dict(total_retained_bytes=dict(status='ok', value=8192, unit='bytes'),
            current_state_only_bytes=dict(status='unavailable', value=None, unit='bytes', reason='original missing'))))
        resources = dict(roles=dict(host=dict(metrics=dict(observed_cpu_seconds=.25))),
                         whole_trial_totals=dict(status='unavailable', value=None, reason='original missing'))
        contents = {'storage-metrics.json': json.dumps(storage).encode(),
                    'trial-resources.json': json.dumps(resources).encode(),
                    'native/task-resources.json': b'{"scope":"original native interval","task_observed_interval":{"qualified":true}}',
                    'events.jsonl': b'{"event":"checkpoint-completed","monotonic_ns":99,"checkpoint":"cp-original"}\n',
                    'raw/stdout': b'original raw tool output\n'}
        def with_metrics(config):
            return self.add_export(self.lifecycle(config), contents)
        result = self.run_consumer(with_metrics)
        self.assertEqual(result['state'], 'completed')
        for _, output, _ in self.trials:
            for name, raw in contents.items():
                self.assertTrue((output/name).is_file(), 'verified original artifact was not published: '+name)
                self.assertEqual((output/name).read_bytes(), raw)
            manifest = json.loads((output/'manifest.json').read_text())
            reported = trial_data(root, output, manifest)
            self.assertEqual(reported['storage']['metrics']['final.per_run.total_retained_bytes']['value'], 8192)
            unavailable = reported['storage']['metrics']['final.per_run.current_state_only_bytes']
            self.assertEqual(unavailable['status'], 'unavailable'); self.assertIsNone(unavailable['value'])
            self.assertEqual(reported['trial_resources']['roles']['host']['metrics']['observed_cpu_seconds'], .25)
            self.assertEqual(reported['resources'][0]['scope'], 'original native interval')
            self.assertEqual(reported['native_save_restore_events'][0]['checkpoint_id'], 'cp-original')

    def test_untrusted_export_paths_or_hashes_pause_without_copying_outside_row(self):
        for number, mode in enumerate(('traversal', 'hash')):
            with self.subTest(mode=mode):
                self.state = self.root/('bad-export-'+mode+'.json')
                self.trials = [(s, self.root/('bad-'+mode)/str(i), lim) for i, (s, _, lim) in enumerate(self.trials)]
                self.options = [dict(x, runs_root=str(self.root/('vms-'+mode))) for x in self.options]
                def corrupt(config):
                    receipt = self.add_export(self.lifecycle(config), {'storage-metrics.json': b'{}'})
                    index_path = Path(receipt['export_manifest_path'])
                    index = json.loads(index_path.read_text())
                    if mode == 'hash':
                        index['files']['mnt/experiment/results/0/storage-metrics.json']['sha256'] = 'f'*64
                    else:
                        index['files']['mnt/experiment/results/0/../escaped'] = dict(type='file', bytes=0, sha256='0'*64)
                    index_path.write_text(json.dumps(index))
                    return receipt
                result = self.run_consumer(corrupt)
                self.assertEqual(result['state'], 'paused')
                self.assertEqual(result['rows'][1]['execution_state'], 'planned')
                self.assertFalse((self.trials[0][1].parent/'escaped').exists())

    def test_each_row_uses_single_run_and_preserves_zero_null_and_original_guest_closure(self):
        value = self.run_consumer()
        self.assertEqual(value['state'], 'completed')
        self.assertEqual([row['score']['reward'] for row in value['rows']], [0, None])
        for index, config in enumerate(self.seen):
            self.assertEqual(config['command'], ['/opt/agentsfs/benchmark/run.sh', 'run', '--spec',
                '/mnt/experiment/frozen/specs/'+str(index)+'.json', '--output',
                '/mnt/experiment/results/'+str(index), '--runtime-profile', 'linux-criu', '--start-owned-daemon'])
            self.assertEqual(config.get('expected_spec_sha256'), self.trials[index][0]['evaluation']['spec_sha256'])
            self.assertEqual(config['qualification'], '/mnt/experiment/results/'+str(index)+'/manifest.json')
            self.assertEqual(config['guest_closure'], '/mnt/experiment/results/'+str(index)+'.row-closure.json')
            spec, output, _ = self.trials[index]
            raw_guest = self.root/'vms'/('row-'+str(index))/'guest.row-closure.json'
            self.assertEqual((output/'guest-row-closure.json').read_bytes(), raw_guest.read_bytes())
            self.assertEqual((output/'manifest.json').read_bytes(), raw_guest.with_name('manifest.json').read_bytes())
            host = batch.read_closure(spec, output)
            self.assertEqual(host['binding']['output'], str(output))
            self.assertEqual(host['cleanup']['state'], 'confirmed')
            self.assertEqual(host['cleanup']['guest_cleanup']['state'], 'confirmed')
        self.run_consumer(lambda config: self.fail('completed row was submitted again'))

    def test_unknown_export_vm_or_disk_disposition_pauses_before_next_vm_and_retains_score(self):
        cases = [dict(export_confirmed=False), dict(vm_closed=False),
                 dict(workdisk_deleted=False, workdisk_retained=True),
                 dict(unresolved_failure=True, reason='native failure not diagnosed', workdisk_deleted=False)]
        for index, changes in enumerate(cases):
            with self.subTest(changes=changes):
                self.state = self.root/('case-'+str(index)+'.json')
                self.trials = [(s, self.root/('case-'+str(index))/str(i), lim)
                               for i, (s, _, lim) in enumerate(self.trials)]
                self.options = [dict(x, run_id='row-'+str(i), runs_root=str(self.root/('case-vms-'+str(index))))
                                for i, x in enumerate(self.options)]
                self.seen = []
                result = self.run_consumer(lambda config: self.lifecycle(config, **changes))
                self.assertEqual(result['state'], 'paused')
                self.assertEqual(len(self.seen), 1)
                self.assertEqual(result['rows'][0]['score']['reward'], 0)
                self.assertEqual(result['rows'][1]['execution_state'], 'planned')

    def test_a_disk_kept_for_a_differing_restore_is_a_resolved_disposition_and_the_ledger_continues(self):
        kept = dict(state='retained_for_diagnosis', reason='recovery_filesystem_differs',
                    workdisk_deleted=False, workdisk_retained=True)
        result = self.run_consumer(lambda config: self.lifecycle(config, **kept))
        self.assertEqual(result['state'], 'completed')
        self.assertEqual(len(self.seen), 2)
        self.assertEqual(result['rows'][0]['cleanup']['state'], 'confirmed')
        self.assertEqual(result['rows'][0]['cleanup']['reason'], 'recovery_filesystem_differs')
        self.assertTrue((self.root/'vms'/'row-0'/'work.raw').exists())

    def test_corrupt_guest_closure_cannot_publish_safe_host_closure(self):
        def corrupt(config):
            receipt = self.lifecycle(config)
            path = Path(receipt['guest_closure_path'])
            value = json.loads(path.read_text())
            value['binding']['spec_sha256'] = 'f'*64
            path.write_text(json.dumps(value))
            return receipt
        result = self.run_consumer(corrupt)
        self.assertEqual(result['state'], 'paused')
        self.assertEqual(len(self.seen), 1)
        self.assertEqual(result['rows'][0]['cleanup']['state'], 'unknown')

    def test_malformed_guest_cleanup_preserves_score_and_pauses(self):
        def malformed(config):
            receipt = self.lifecycle(config, workdisk_deleted=False, workdisk_retained=True)
            path = Path(receipt['guest_closure_path'])
            value = json.loads(path.read_text())
            value['cleanup'] = []
            path.write_text(json.dumps(value))
            return receipt
        result = self.run_consumer(malformed)
        self.assertEqual(result['state'], 'paused')
        self.assertEqual(result['rows'][0]['score']['reward'], 0)
        self.assertEqual(len(self.seen), 1)

    def test_guest_manifest_bytes_must_match_exported_closure(self):
        def corrupt(config):
            receipt = self.lifecycle(config)
            with Path(receipt['manifest_path']).open('a') as stream:
                stream.write('\n')
            return receipt
        result = self.run_consumer(corrupt)
        self.assertEqual(result['state'], 'paused')
        self.assertEqual(len(self.seen), 1)

    def test_uncertain_external_submission_is_not_repeated_after_resume(self):
        def uncertain(config):
            self.seen.append(config)
            raise RuntimeError('transport lost after VM submission')
        result = self.run_consumer(uncertain)
        self.assertEqual(result['state'], 'paused')
        self.assertEqual(len(self.seen), 1)
        self.run_consumer(lambda config: self.fail('unknown submission was repeated'))

    def test_all_frozen_rows_checked_before_first_vm(self):
        self.trials[1][0]['wall_seconds'] = 12
        with self.assertRaises(ValueError):
            self.run_consumer(lambda config: self.fail('invalid frozen plan started a VM'))
        self.assertFalse(self.state.exists())

    def test_duplicate_vm_identity_rejected_before_first_vm(self):
        self.options[1]['run_id'] = 'row-0'
        with self.assertRaises(ValueError):
            self.run_consumer(lambda config: self.fail('duplicate VM identity started'))
        self.assertFalse(self.state.exists())

    def test_changed_vm_configuration_cannot_resume_bound_batch(self):
        self.run_consumer()
        self.options[0]['base'] = '/host/other-base.json'
        with self.assertRaisesRegex(ValueError, 'identity differs'):
            self.run_consumer(lambda config: self.fail('changed VM configuration started'))


class MemoryAdmissionTests(unittest.TestCase):
    def test_a_row_waits_for_its_vm_and_what_running_vms_have_yet_to_touch(self):
        import vm_batch
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root/'base').mkdir()
            (root/'base/base.json').write_text(json.dumps(dict(memory_mb=1024)))
            configs = [dict(base=str(root/'base'), runs_root=str(root/'rows'), run_id='r-'+str(index)) for index in range(3)]
            gib = 1 << 30
            for running, enough in (([], 9 * gib), ([0], 10 * gib)):
                with self.subTest(running=running):
                    readings = [enough - 1, enough]
                    admit = vm_batch.memory_admission(configs, available=lambda: readings.pop(0), pause=0)
                    admit(2, lambda: set(running))  # row 0 has not booted: its whole 1 GiB is still ahead
                    self.assertEqual(readings, [])


if __name__ == '__main__':
    unittest.main()
