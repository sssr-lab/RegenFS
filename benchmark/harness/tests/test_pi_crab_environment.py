"""CRAB readiness uses functional dependencies, not setup build proofs."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import native_environment as native
from methods.crab import isolated_config


class CrabEnvironmentTests(unittest.TestCase):
    def test_explicit_package_reuse_and_standalone_setup_keep_per_task_image_builds(self):
        for bootstrap in (False, True):
            with self.subTest(bootstrap=bootstrap), tempfile.TemporaryDirectory(dir='/tmp') as temporary:
                root = Path(temporary).resolve(); artifact = root/'artifact'; (artifact/'worker').mkdir(parents=True)
                node = root/'node/bin/node'; node.parent.mkdir(parents=True); node.write_text('fixed node')
                runtime = dict(artifact_id='fixed', manifest_sha256='manifest', artifact_dir=str(artifact), worker_command=[str(node)])
                source = dict(source='/fixed/crab', source_commit='pin', source_policy='pinned-unmodified')
                receipt = dict(source, ready=True, python='/owned/venv/bin/python', installed_package='/owned/venv/lib/crab')
                base = 'sha256:'+'a'*64
                def docker_output(command, **kwargs):
                    if command[:3] == ['docker', 'image', 'inspect']: return json.dumps([dict(Id=base)])
                    return 'procps\t1\n'
                toolchain = dict(tools=dict(runc=dict(checkpoint_capabilities=[])))
                with patch('methods.source.source_receipt', return_value=source), \
                        patch('methods.crab.inspect_package') as inspect, \
                        patch('methods.crab.setup', return_value=receipt) as setup, \
                        patch.object(native, 'native_toolchain', return_value=toolchain), \
                        patch.object(native.subprocess, 'check_output', side_effect=docker_output), \
                        patch.object(native.subprocess, 'run', return_value=subprocess.CompletedProcess([],0,json.dumps([dict(Id=base)]),'') ) as run:
                    selected = receipt if bootstrap else None
                    for index in range(2):
                        config = dict(directory=str(root/str(index)), base_image=base,
                            dataset_prefix='pool/pi-harness-'+str(index), image_packages=['procps=1'])
                        result = native.prepare_crab_environment(root, runtime, config, native_setup=selected)
                        self.assertEqual(result['native_setup'], receipt)
                        self.assertEqual(result['image_requested_packages'], ['procps=1'])
                        selected = result['native_setup']
                    self.assertEqual(setup.call_count, 0 if bootstrap else 1)
                    self.assertEqual(inspect.call_count, 2 if bootstrap else 1)
                    self.assertEqual(sum(call.args[0][:2]==['docker','build'] for call in run.call_args_list), 2)

    def test_a_declared_control_python_lets_an_image_without_python_or_dpkg_through(self):
        with tempfile.TemporaryDirectory(dir='/tmp') as temporary:
            root = Path(temporary).resolve(); artifact = root/'artifact'; (artifact/'worker').mkdir(parents=True)
            node = root/'node/bin/node'; node.parent.mkdir(parents=True); node.write_text('fixed node')
            runtime = dict(artifact_id='fixed', manifest_sha256='manifest', artifact_dir=str(artifact), worker_command=[str(node)])
            source = dict(source='/fixed/crab', source_commit='pin', source_policy='pinned-unmodified')
            receipt = dict(source, ready=True, python='/owned/venv/bin/python', installed_package='/owned/venv/lib/crab')
            base = 'sha256:'+'a'*64; recipes = []
            def docker_output(command, **kwargs):
                if command[:3] == ['docker', 'image', 'inspect']: return json.dumps([dict(Id=base)])
                return 'unmanaged: no dpkg in the task image\n'
            def build(command, **kwargs):
                if command[:2] == ['docker', 'build']: recipes.append((Path(command[-1])/'Dockerfile').read_text())
                return subprocess.CompletedProcess([], 0, json.dumps([dict(Id=base)]), '')
            with patch('methods.source.source_receipt', return_value=source), patch('methods.crab.inspect_package'), \
                    patch.object(native, 'native_toolchain', return_value=dict(tools=dict(runc=dict(checkpoint_capabilities=[])))), \
                    patch.object(native.subprocess, 'check_output', side_effect=docker_output), \
                    patch.object(native.subprocess, 'run', side_effect=build):
                for index, declared in enumerate((True, False)):
                    config = dict(directory=str(root/str(index)), base_image=base, dataset_prefix='pool/pi-harness-'+str(index),
                                  control_python=declared)
                    native.prepare_crab_environment(root, runtime, config, native_setup=receipt)
            self.assertNotIn('python3 --version', recipes[0])
            self.assertIn('python3 --version && test', recipes[1])
            for recipe in recipes:
                self.assertIn("{ dpkg-query -W || echo 'unmanaged: no dpkg in the task image'; } > /opt/agentsfs-pi/image-packages.txt", recipe)

    def test_worker_image_consumes_same_offline_execution_lock_and_reuses_verified_inventory(self):
        import execution_dependencies as dependencies
        with tempfile.TemporaryDirectory(dir='/tmp') as temporary:
            root = Path(temporary).resolve(); artifact = root/'artifact'; (artifact/'worker').mkdir(parents=True)
            node = root/'node/bin/node'; node.parent.mkdir(parents=True); node.write_text('fixed node')
            runtime = dict(artifact_id='fixed', manifest_sha256='manifest', artifact_dir=str(artifact), worker_command=[str(node)])
            source = dict(source='/fixed/crab', source_commit='pin', source_policy='pinned-unmodified')
            package = dict(source, ready=True, python='/owned/venv/bin/python', installed_package='/owned/venv/lib/crab')
            base, derived = 'sha256:'+'a'*64, 'sha256:'+'b'*64
            locked = root/'locked'; (locked/'debs').mkdir(parents=True)
            deb = locked/'debs/python3_1_amd64.deb'; deb.write_bytes(b'same downloaded Python closure')
            row = dict(filename=deb.name, package='python3', version='1', architecture='amd64',
                bytes=deb.stat().st_size, sha256=dependencies.digest(deb))
            manifest = locked/'dependencies.json'; manifest.write_text(json.dumps(dict(schema_version=1,
                base_image_id=base, requested_packages=['python3'], packages=[row])))
            reference = dict(manifest=str(manifest), sha256=dependencies.digest(manifest))
            config = dict(directory=str(root/'env'), base_image=base, dataset_prefix='pool/pi-harness-locked',
                execution_dependencies=reference)
            builds = []
            def output(argv, **kwargs):
                if argv[1:3] == ['image', 'inspect']:
                    return json.dumps([dict(Id=derived if argv[3].startswith('agentsfs-pi-native:') or argv[3]==derived else base)])
                if argv[1] == 'run': return 'python3\t1\n'
                self.fail('unexpected Docker read: '+repr(argv))
            def run(argv, **kwargs):
                if argv[1] == 'build':
                    context = Path(argv[-1]); builds.append(argv)
                    self.assertEqual((context/'execution-debs'/deb.name).read_bytes(), deb.read_bytes())
                    recipe = (context/'Dockerfile').read_text()
                    self.assertIn('--no-download', recipe); self.assertNotIn('apt-get update', recipe)
                    self.assertEqual(argv[argv.index('--network')+1], 'none')
                    self.assertIn('BASE=agentsfs-pi-owned-base:'+base.removeprefix('sha256:')[:24], argv)
                return subprocess.CompletedProcess(argv,0,json.dumps([dict(Id=base)]),'')
            toolchain = dict(tools=dict(runc=dict(checkpoint_capabilities=[])))
            with patch('methods.source.source_receipt', return_value=source), patch('methods.crab.inspect_package'), \
                    patch('methods.crab.setup', side_effect=AssertionError('native package already prepared')), \
                    patch.object(dependencies, 'prepare', side_effect=AssertionError('must not resolve packages twice')), \
                    patch.object(native, 'native_toolchain', return_value=toolchain), \
                    patch.object(native.subprocess, 'check_output', side_effect=output), \
                    patch.object(native.subprocess, 'run', side_effect=run), \
                    patch('native_resource_collection.inspect_crab_delegation', return_value=dict(status='not_requested')):
                result = native.prepare_crab_environment(root, runtime, config, native_setup=package)
                record = result['execution_dependencies']
                self.assertEqual(record['input'], reference)
                self.assertEqual(record['downloaded_packages'], [row])
                self.assertTrue(record['exact_downloaded_versions_verified'])
                self.assertEqual(record['installed_inventory']['path'], 'image-packages.txt')
                self.assertEqual(result['base_image_id'], base)
                self.assertEqual(result['image'], derived)
                self.assertEqual(json.loads((root/'env/environment.json').read_text())['execution_dependencies'], record)
                reused = native.prepare_crab_environment(root, runtime, config, native_setup=package)
                self.assertEqual(reused['execution_dependencies'], record)
                self.assertEqual(len(builds), 1)
                with self.assertRaises((ValueError, RuntimeError)):
                    native.prepare_crab_environment(root, runtime, {key:value for key,value in config.items() if key!='execution_dependencies'}, native_setup=package)
                inventory = root/'env'/record['installed_inventory']['path']
                inventory.write_text('python3\twrong\n')
                with self.assertRaises((ValueError, RuntimeError)):
                    native.inspect_crab_environment(root, runtime, result)
                # Even self-consistent hashes/ready booleans cannot authorize a
                # different installed version from the downloaded package lock.
                result['installed_package_manifest_sha256'] = dependencies.digest(inventory)
                record['installed_inventory']['sha256'] = dependencies.digest(inventory)
                with self.assertRaises((ValueError, RuntimeError)):
                    native.inspect_crab_environment(root, runtime, result)
                deb.write_bytes(b'changed after setup')
                with self.assertRaises((ValueError, RuntimeError)):
                    native.prepare_crab_environment(root, runtime, dict(config, directory=str(root/'bad')), native_setup=package)
                self.assertFalse((root/'bad').exists())

    def test_bad_explicit_package_fails_without_setup_fallback_or_image_work(self):
        source = dict(source='/fixed/crab', source_commit='pin', source_policy='pinned-unmodified')
        receipt = dict(source, ready=True, python='/owned/venv/bin/python', installed_package='/owned/venv/lib/crab')
        bad = [dict(receipt, **{name:'different'}) for name in source]
        bad += [dict(receipt, ready=False), dict(receipt, python='relative/python'), dict(receipt, installed_package='relative/crab')]
        with tempfile.TemporaryDirectory(dir='/tmp') as temporary:
            config = dict(directory=str(Path(temporary)/'env'), base_image='sha256:'+'a'*64, dataset_prefix='pool/pi-harness-test')
            with patch('methods.source.source_receipt', return_value=source), \
                    patch('methods.crab.setup') as setup, patch('methods.crab.inspect_package') as inspect, \
                    patch.object(native.subprocess, 'check_output') as docker:
                for provided in bad:
                    with self.subTest(provided=provided), self.assertRaisesRegex((ValueError, RuntimeError), 'CRAB'):
                        native.prepare_crab_environment(Path(temporary), dict(artifact_id='fixed'), config, native_setup=provided)
                inspect.side_effect = RuntimeError('CRAB helper unavailable')
                with self.assertRaisesRegex(RuntimeError, 'helper unavailable'):
                    native.prepare_crab_environment(Path(temporary), dict(artifact_id='fixed'), config, native_setup=receipt)
                setup.assert_not_called(); docker.assert_not_called()

    def test_existing_environment_cannot_ignore_explicit_package_selection(self):
        source = dict(source='/fixed/crab', source_commit='pin', source_policy='pinned-unmodified')
        receipt = dict(source, ready=True, python='/owned/venv/bin/python', installed_package='/owned/venv/lib/crab')
        with tempfile.TemporaryDirectory(dir='/tmp') as temporary:
            directory = Path(temporary).resolve(); base = 'sha256:'+'a'*64
            config = dict(directory=str(directory), base_image=base, dataset_prefix='pool/pi-harness-test')
            (directory/'preparation-owner.json').write_text(json.dumps(dict(owner='agentsfs-pi-native-preparation',
                directory=str(directory), runtime_artifact_id='fixed', base_image_id=base, dataset_prefix=config['dataset_prefix'])))
            (directory/'environment.json').write_text(json.dumps(dict(directory=str(directory), base_image_id=base,
                dataset_prefix=config['dataset_prefix'], image_requested_packages=[], native_setup=dict(receipt, python='/other/venv/bin/python'))))
            with patch('methods.source.source_receipt', return_value=source), patch('methods.crab.inspect_package'), \
                    patch('methods.crab.setup') as setup, patch.object(native, 'inspect_crab_environment') as inspect, \
                    patch.object(native.subprocess, 'check_output', return_value=json.dumps([dict(Id=base)])):
                with self.assertRaisesRegex(RuntimeError, 'requested setup'):
                    native.prepare_crab_environment(directory, dict(artifact_id='fixed'), config, native_setup=receipt)
                setup.assert_not_called(); inspect.assert_not_called()

    def test_tool_readiness_keeps_checkpoint_capabilities_without_collecting_binary_proofs(self):
        def run(argv, **kwargs):
            text = '--tcp-established --shell-job --ext-unix-sk' if 'checkpoint' in argv else 'available tool'
            return subprocess.CompletedProcess(argv, 0, text, '')
        with patch.object(native.shutil, 'which', side_effect=lambda name: '/existing/' + name), \
                patch.object(native.subprocess, 'run', side_effect=run), \
                patch.object(Path, 'read_bytes', side_effect=AssertionError('tool build hash')):
            result = native.native_toolchain()
        self.assertNotIn('kernel', result)
        self.assertEqual(result['tools']['runc']['path'], '/existing/runc')
        for tool in result['tools'].values():
            self.assertNotIn('sha256', tool)
            self.assertNotIn('version', tool)
        with patch.object(native.shutil, 'which', return_value='/existing/tool'), \
                patch.object(native.subprocess, 'run', return_value=subprocess.CompletedProcess([],0,'missing checkpoint flags','')):
            with self.assertRaisesRegex(RuntimeError, 'checkpoint capabilities'):
                native.native_toolchain()

    def test_engine_logs_at_upstream_level_and_telemetry_keeps_the_finish_events_the_harness_reads(self):
        # The engine logged at debug, about 150 logger.debug sites on CRAB's
        # interceptor/scheduler/inspector/worker paths that upstream
        # config/crab.yaml (level: info) does not write inside measured work.
        import re
        upstream = (Path(__file__).resolve().parents[3] / 'baseline/crab/config/crab.yaml').read_text()
        level = re.search(r'^logging:\n(?:  .*\n)*?  level: (\S+)$', upstream, re.M).group(1)
        config = isolated_config(Path(tempfile.gettempdir()) / 'engine', 'pool/pi-harness-test', 'sha256:' + 'a' * 64, 'run')
        self.assertEqual((level, config['logging']['level']), ('info', 'info'))
        # Telemetry stays detailed (upstream's default is basic): basic drops every
        # TelemetryOperation start/finish event, and checkpoint completion and the
        # native durations are read from those finish events.
        self.assertEqual(config['telemetry']['detail_level'], 'detailed')
        from methods.crab import export_checkpoint_inventory
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / 'manifests/box').mkdir(parents=True)
            line = dict(kind='metric', name='checkpoint.flow.duration_ms', value=3.0, timestamp='t',
                        attributes=dict(sandbox_id='box', checkpoint_id='c1', status='succeeded', op_id='op'))
            finish = dict(line, kind='event', name='checkpoint.flow.finish')
            finish.pop('value')
            (directory / 'telemetry.jsonl').write_text(json.dumps(line) + '\n' + json.dumps(finish) + '\n')
            inventory = export_checkpoint_inventory(directory, 'box', directory / 'telemetry.jsonl', directory)
        self.assertEqual([row['name'] for row in inventory['telemetry']['records']],
                         ['checkpoint.flow.duration_ms', 'checkpoint.flow.finish'])

    def fixture(self):
        temporary = tempfile.TemporaryDirectory(); self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        engine = root / 'engine.json'
        image = 'sha256:' + 'a' * 64
        config = isolated_config(root / 'engine', 'pool/pi-harness-test', image, 'owned-test')
        engine.write_text(json.dumps(config))
        environment = dict(owner='agentsfs-pi-native', runtime_artifact_id='runtime', runtime_manifest_sha256='manifest',
            engine_config=str(engine), engine_config_sha256=hashlib.sha256(engine.read_bytes()).hexdigest(),
            image=image, dataset_prefix=config['zfs_dataset_prefix'], daemon_python='/owned/venv/bin/python',
            installed_package='/owned/venv/lib/site-packages/crab', native_setup=dict(ready=True),
            native_setup_receipt_sha256='obsolete-setup-proof', native_setup_receipt={'obsolete':'proof'})
        runtime=dict(artifact_id='runtime', manifest_sha256='manifest')
        toolchain=dict(tools=dict(runc=dict(path='/actual/runc', checkpoint_capabilities=[])))
        return root, runtime, environment, toolchain

    def inspect(self, root, runtime, environment, toolchain, image=None):
        with patch('methods.source.source_receipt', return_value=dict(source='/fixed/crab', source_commit='pin', source_policy='pinned-unmodified')), \
                patch.object(native, 'native_toolchain', return_value=toolchain), \
                patch('methods.crab.inspect_package') as package, \
                patch.object(native.subprocess, 'check_output', return_value=json.dumps([dict(Id=image or environment['image'])])), \
                patch('native_resource_collection.inspect_crab_delegation', return_value=dict(status='not_requested')):
            result = native.inspect_crab_environment(root, runtime, environment)
        package.assert_called_once_with(environment['daemon_python'], environment['installed_package'])
        return result

    def test_inspect_requires_selected_runtime_image_engine_and_package_without_legacy_proofs(self):
        root, runtime, environment, toolchain = self.fixture()
        result = self.inspect(root, runtime, environment, toolchain)
        self.assertEqual(result['native_toolchain'], toolchain)
        self.assertNotIn('native_setup_receipt', result)
        self.assertNotIn('native_setup_receipt_sha256', result)
        for wrong in (dict(environment, runtime_manifest_sha256='other'),
                      dict(environment, engine_config_sha256='other')):
            with self.assertRaises(RuntimeError):
                self.inspect(root, runtime, wrong, toolchain)
        with self.assertRaisesRegex(RuntimeError, 'image'):
            self.inspect(root, runtime, environment, toolchain, image='sha256:' + 'b' * 64)


if __name__ == '__main__':
    unittest.main()
