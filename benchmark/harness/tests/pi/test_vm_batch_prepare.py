"""Real frozen asset production/resolution; external native setup is not exercised."""
import copy
import errno
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import contextlib
import io

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
METHODS = {'nocp': ['nocp', None], 'crab': ['crab', None], 'agentsfs-opt': ['agentsfs', 'opt']}


def catalog(parent, tasks, methods, *, blocks=None, options=None, **block):
    """A catalog beside its templates, of one block over tasks x methods (one repeat) or of the given blocks:
    (path, {batch: [entry ids]}) for preparation inputs."""
    from experiments import Catalog
    block = dict(dict(name='b', campaign='c', id='{task}.{method}.r{repeat}', purpose='timing', tasks=tasks, methods=methods,
                      repeats=[1], group=['task']), **block)
    path = Path(parent)/'catalog.json'
    path.write_text(json.dumps(dict(methods=METHODS, templates='.', task_options=options or {}, blocks=blocks or [block])))
    loaded = Catalog(path)
    return path, loaded.batches(list(loaded.entries))


def batches(path, found):
    return {name: dict(catalog=str(path), entries=ids) for name, ids in found.items()}


class PreparationTests(unittest.TestCase):
    def setUp(self):
        if not hasattr(os,'listxattr'):
            # macOS Python has no xattr API. Timestamp/link tests isolate that
            # boundary; actual binary attribute preservation is Linux-only below.
            observer=patch.object(os,'listxattr',return_value=[],create=True)
            observer.start();self.addCleanup(observer.stop)

    def test_batch_reuses_the_bootstrap_package_or_makes_one_setup_for_every_task(self):
        import vm_batch_prepare as prep
        for bootstrap in (False, True):
            with self.subTest(bootstrap=bootstrap), tempfile.TemporaryDirectory() as temporary:
                parent = Path(temporary).resolve(); mount = parent/'mount'; mount.mkdir()
                source = dict(source='/fixed/crab', source_commit='pin', source_policy='pinned-unmodified')
                receipt = dict(source, ready=True, python='/owned/venv/bin/python', installed_package='/owned/venv/lib/crab')
                package_file = parent/'bootstrap-package.json'
                if bootstrap: package_file.write_text(json.dumps(dict(package=receipt)))
                (parent/'template.json').write_text('{}')
                path, found = catalog(parent, ['terminal-bench:a', 'terminal-bench:b'], ['crab'], template='template.json',
                    options={'terminal-bench:': dict(image_artifact='/explicit/image', crab=dict(dataset_prefix='pool/pi-harness-test'))})
                inputs = dict(work_root=str(mount/'owned'), output=str(parent/'output'), cohorts=batches(path, found))
                def task_preparation(root, **kwargs):
                    return dict(image='sha256:'+'d'*64, verifier_image='sha256:'+'a'*64,
                        temporary_state_profile=dict(base_image_id='sha256:'+'a'*64),
                        task_state=dict(source_binding=dict(base_image_id='sha256:'+'a'*64)))
                selected = []
                def native_preparation(root, runtime, config, *, native_setup=None):
                    selected.append(native_setup)
                    return dict(directory=config['directory'], native_setup=receipt)
                with patch.object(prep, 'WORK', mount), patch.object(prep, 'CRAB_PACKAGE_RECEIPT', package_file), \
                        patch('runtime_setup.inspect_runtime', return_value=dict(ready=True)), \
                        patch('task_preparation.prepare_task', task_preparation), \
                        patch('native_environment.prepare_crab_environment', native_preparation), \
                        patch('native_environment.inspect_crab_environment'), \
                        patch('methods.crab.setup', return_value=receipt) as setup, \
                        patch.object(prep, 'prepared_templates', return_value={}), patch.object(prep, 'freeze_prepared', return_value={'rows':2}):
                    self.assertEqual(prep.prepare(inputs), {'rows':2})
                self.assertEqual(selected, [receipt, receipt])
                self.assertEqual(setup.call_count, int(not bootstrap))

    def test_isolated_cli_imports_normal_repository_modules(self):
        root = Path(__file__).resolve().parents[4]
        for name, arguments in (('vm_batch.py', ['--help']), ('vm_batch.py', ['prepare', '--help']),
                                ('vm_batch_prepare.py', ['--help']), ('vm_row_init.py', ['--help'])):
            with self.subTest(script=name, arguments=arguments):
                result = subprocess.run([sys.executable, '-I', '-B', str(root/'benchmark/harness'/name), *arguments],
                    cwd='/', text=True, capture_output=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn('--inputs' if name != 'vm_row_init.py' else '--bindings', result.stdout)

    def test_asset_archive_roundtrips_exact_nanoseconds_links_and_numeric_metadata(self):
        import vm_batch_prepare as prep
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary).resolve(); root = parent/'task'; root.mkdir(mode=0o755)
            long_path = root/('a'*90)/('b'*90)/'input.txt'; long_path.parent.mkdir(parents=True)
            long_path.write_bytes(b'actual long-path initial bytes'); long_path.chmod(0o640)
            os.link(long_path, root/'hardlink'); (root/'symlink').symlink_to('hardlink')
            for entry in (long_path, root, root/'symlink'):
                os.utime(entry, ns=(1792768109016301173,1792768109016301173), follow_symlinks=False)
            description = prep.archive_assets(parent/'assets.tar', [root])
            destination = parent/'restored'; destination.mkdir()
            helper = prep.guest_helper()
            with tarfile.open(description['archive']) as archive:
                members = helper.archive_members(archive, description)
                self.assertEqual(archive.getmember(str(long_path.relative_to('/'))).pax_headers.get('mtime'), '1792768109.016301173')
                names = {item.name for item in members}
                self.assertIn(str(long_path.relative_to('/')), names)
                helper.restore_dependencies(archive, members, destination=str(destination))
            restored = destination/long_path.relative_to('/')
            self.assertEqual(restored.read_bytes(), b'actual long-path initial bytes')
            self.assertEqual((restored.stat().st_uid, restored.stat().st_gid, restored.stat().st_mode & 0o7777),
                             (os.getuid(), os.getgid(), 0o640))
            restored_root=destination/root.relative_to('/')
            for entry in (restored,restored_root,restored_root/'symlink'):
                self.assertEqual(entry.lstat().st_mtime_ns,1792768109016301173)
            self.assertEqual(restored.stat().st_ino,(restored_root/'hardlink').stat().st_ino)
            self.assertEqual(os.readlink(restored_root/'symlink'),'hardlink')

    def test_task_archive_keeps_benchmark_control_links_into_the_control_mount(self):
        import vm_batch_prepare as prep
        import benchmark_control as control
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary).resolve(); root = parent/'task'; source = root/'agent-source'; source.mkdir(parents=True)
            (source/'code.lua').write_text('print(1)')
            (source/'timer.sh').symlink_to(control.MOUNT+'/app/timer.sh')
            (source/'.timer').symlink_to(control.MOUNT+'/app/.timer', target_is_directory=True)
            # The base's own dependencies alone reject them: the 23:41 base build failure.
            with self.assertRaisesRegex(ValueError, 'archive link escapes declared retained dependencies'):
                prep.archive_assets(parent/'plain.tar', [root], existing=[prep.ROOT])
            description = prep.archive_assets(parent/'task.tar', [root], existing=prep.task_link_targets([prep.ROOT]))
            helper = prep.guest_helper(); destination = parent/'restored'; destination.mkdir()
            with tarfile.open(description['archive']) as archive:
                helper.restore_dependencies(archive, helper.archive_members(archive, description), destination=str(destination))
            restored = destination/source.relative_to('/')
            self.assertEqual(os.readlink(restored/'timer.sh'), control.MOUNT+'/app/timer.sh')
            self.assertEqual(os.readlink(restored/'.timer'), control.MOUNT+'/app/.timer')
            # Only the control mount is added: any other outside link still escapes.
            (source/'escape').symlink_to('/etc/passwd')
            with self.assertRaisesRegex(ValueError, 'archive link escapes declared retained dependencies'):
                prep.archive_assets(parent/'escape.tar', [root], existing=prep.task_link_targets([prep.ROOT]))

    @unittest.skipUnless(hasattr(os,'setxattr'),'real binary xattr roundtrip requires the native OS API')
    def test_asset_archive_roundtrips_binary_xattrs_and_observed_empty(self):
        import vm_batch_prepare as prep
        with tempfile.TemporaryDirectory() as temporary:
            parent=Path(temporary).resolve();root=parent/'task';root.mkdir()
            payload=root/'input';payload.write_bytes(b'original input')
            try:os.setxattr(payload,'user.agentsfs-test',b'\x00\xffbinary\x00')
            except OSError as error:
                if error.errno in (errno.ENOTSUP,errno.EOPNOTSUPP):self.skipTest('local filesystem xattrs unsupported')
                raise
            description=prep.archive_assets(parent/'assets.tar',[root]);helper=prep.guest_helper()
            destination=parent/'restored';destination.mkdir()
            with tarfile.open(description['archive']) as archive:
                self.assertEqual(json.loads(archive.getmember(str(root.relative_to('/'))).pax_headers.get('agentsfs.xattrs','null')), {})
                members=helper.archive_members(archive,description)
                helper.restore_dependencies(archive,members,destination)
            restored=destination/payload.relative_to('/')
            self.assertEqual(os.getxattr(restored,'user.agentsfs-test'),b'\x00\xffbinary\x00')
            self.assertEqual(os.listxattr(destination/root.relative_to('/')),os.listxattr(root))

    def test_source_xattr_errors_are_not_exported_as_successful_empty(self):
        import vm_batch_prepare as prep
        for number in (errno.ENOTSUP,errno.EACCES,errno.EIO):
            with self.subTest(errno=number),tempfile.TemporaryDirectory() as temporary:
                root=Path(temporary).resolve();source=root/'task';source.mkdir()
                with patch.object(prep.os,'listxattr',side_effect=OSError(number,'source xattr observation failed')):
                    with self.assertRaises(OSError) as error:prep.archive_assets(root/'assets.tar',[source])
                self.assertEqual(error.exception.errno,number)

    def test_real_prepared_paths_all_methods_and_launch_assets_survive_workspace_removal(self):
        self.assertIsNotNone(importlib.util.find_spec('vm_batch_prepare'), 'normal preparation module is missing')
        import vm_batch_prepare as prep
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary).resolve()
            work = parent/'work'; work.mkdir()
            output = parent/'baked'
            task = work/'tasks/original'; source = task/'source'; source.mkdir(parents=True)
            source.chmod(0o755)
            (source/'input').write_text('source-bound initial state')
            original = dict(identity='terminal-bench:original', workspace=str(source), workdir='/app',
                workspace_metadata=dict(schema_version=1, image_id='sha256:'+'a'*64, workdir='/app',
                    uid=os.getuid(), gid=os.getgid(), mode=0o755),
                model=dict(provider='fixture', id='fixture', fixture=True, maxTokens=16),
                system='nocp', runtime_profile='linux-criu')
            (task/'spec.json').write_text(json.dumps(original))
            configurations = [('nocp',None),('contextfs',None),('branchfs',None),('deltafs-core',None),
                              ('crab',None),('agentsfs','base'),('agentsfs','opt')]
            crab = work/'crab-env/original'; crab.mkdir(parents=True)
            environment = dict(directory=str(crab), base_image_id=original['workspace_metadata']['image_id'], dataset_prefix='afsexperiment/original')
            for name in prep.CRAB_FILES:
                (crab/name).write_text(json.dumps(environment) if name == 'environment.json' else 'pure config')
            cohort = [dict(template=str(i), system=system, arm=arm, block_id=original['identity'])
                      for i,(system,arm) in enumerate(configurations)]
            protocol = dict(evaluation=dict(schema_version=1, phase='readiness',
                purpose='timing', campaign_id='local-assets', block_id='fixture', repeat=1, order_seed=17, model_release='fixture'))
            inputs = dict(work_root=str(work), output=str(output), host_output=str(parent/'host'),
                host_capture=str(parent/'exported'), base='/host/base', runs_root='/host/runs', run_id_prefix='fixture',
                size='8G', known_commitment_bytes=0, reserve_bytes=4096, margin_bytes=4096, crab_pool_bytes=4096)
            templates = {row['template']: copy.deepcopy(original) for row in cohort}
            templates['1']['native_build_dir'] = '/owned/contextfs'
            templates['4']['native_environment'] = environment
            # One base serves several cohorts: the task is archived once and each cohort freezes its own rows.
            result = prep.freeze_prepared(inputs, dict(all=(cohort, protocol, templates),
                                                       nocp=(cohort[:1], protocol, {'0': templates['0']})),
                {original['identity']:task}, {original['identity']:crab}, dict(artifact_id='fixture'))
            self.assertEqual({name: value['rows'] for name, value in result['cohorts'].items()}, dict(all=7, nocp=1))
            shared = [json.loads((output/'cohorts'/name/'row-bindings.json').read_text()) for name in ('all', 'nocp')]
            self.assertEqual(shared[0]['task_assets'], shared[1]['task_assets'])
            self.assertEqual((list(shared[0]['crab_assets']), shared[1]['crab_assets']), ([original['identity']], {}))
            self.assertNotEqual(shared[0]['frozen_assets'], shared[1]['frozen_assets'])
            self.assertEqual(json.loads((output/'cohorts/nocp/host/launch-inputs.json').read_text())['batch_state'],
                             str(parent/'exported/nocp/batch-state.json'))
            output = output/'cohorts/all'
            launch = json.loads((output/'host/launch-inputs.json').read_text())
            self.assertEqual(launch['guest_run_sh'], str(prep.ROOT/'benchmark/run.sh'))
            self.assertEqual(launch['env_names'], [])
            captured = json.loads((output/'host/captured-trials.json').read_text())
            # A real frozen preparation must resolve identically when the VM
            # later enters through the ordinary internal run command.
            from cli import parser, resolve_spec
            from evaluation import verify_spec_binding
            for row in captured:
                before=copy.deepcopy(row['spec'])
                self.assertNotIn('logging_command',before)
                resolved,limits=resolve_spec(parser().parse_args(['run','--runtime-profile','linux-criu']),copy.deepcopy(before))
                verify_spec_binding(resolved)
                self.assertEqual(resolved,before)
                self.assertEqual(limits,row['limits'])
            self.assertEqual([row['spec']['system'] for row in captured], [pair[0] for pair in configurations])
            self.assertEqual([row['spec']['arm'] for row in captured], [pair[1] for pair in configurations])
            self.assertTrue(all(row['spec']['workspace']==str(source) for row in captured))
            self.assertTrue(all(row['spec']['evaluation']['order_seed']==17 for row in captured))
            self.assertTrue(all(row['limits']==captured[0]['limits'] for row in captured))
            bindings = json.loads((output/'row-bindings.json').read_text())
            with tarfile.open(bindings['task_assets'][original['identity']]['archive']) as archive:
                self.assertEqual(archive.extractfile(str((source/'input').relative_to('/'))).read(), b'source-bound initial state')
            configs = json.loads((output/'host/trial-configs.json').read_text())
            self.assertEqual(configs[6]['guest_init_command'][-2:], ['--row','6'])
            self.assertEqual(configs[6]['runs_root'], '/host/runs/all')
            self.assertEqual(captured[6]['output'], str(parent/'host/all/6'))
            self.assertEqual(configs[0]['guest_init_command'][3], str(prep.ROOT/'benchmark/harness/vm_row_init.py'))
            self.assertTrue((task/'spec.json').exists(), 'capture must not delete preparation evidence implicitly')

    def test_prepare_cli_uses_actual_preparation_output_and_cleans_only_its_work_root(self):
        import vm_batch_prepare as prep
        import vm_batch
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary).resolve(); mount = parent/'mount'; mount.mkdir()
            other = mount/'unrelated'; other.write_text('retain')
            (parent/'template.json').write_text(json.dumps(dict(model=dict(provider='fixture',id='fixture',fixture=True,maxTokens=16))))
            path, found = catalog(parent, ['terminal-bench:actual'], ['nocp', 'crab'], campaign='local', template='template.json', order_seed=3,
                evaluation=dict(schema_version=1, phase='readiness', model_release='fixture'),
                options={'terminal-bench:actual': dict(image_artifact='/explicit/original-image',
                    crab=dict(dataset_prefix='afsexperiment/actual', image_packages=[]))})
            inputs = dict(work_root=str(mount/'owned'), output=str(parent/'baked'), host_output=str(parent/'host'),
                host_capture=str(parent/'exported'), base='/host/base', runs_root='/host/runs', run_id_prefix='fixture',
                size='8G', known_commitment_bytes=0, reserve_bytes=4096, margin_bytes=4096, cohorts=batches(path, found))
            (parent/'inputs.json').write_text(json.dumps(inputs))
            def original_preparation(root, *, suite, task, template, output, **kwargs):
                # Only the external image/container preparation boundary is replaced.
                source = output/'source'; source.mkdir(parents=True); source.chmod(0o755)
                (source/'actual-input').write_text('prepared by original adapter')
                dependency = output/'python3-dependencies'; (dependency/'debs').mkdir(parents=True)
                deb = dependency/'debs/python3_1_amd64.deb'; deb.write_bytes(b'locked original-image Python')
                manifest = dependency/'dependencies.json'
                manifest.write_text(json.dumps(dict(schema_version=1, base_image_id='sha256:'+'a'*64,
                    requested_packages=['python3'], packages=[dict(filename=deb.name, package='python3', version='1',
                        architecture='amd64', bytes=deb.stat().st_size, sha256=hashlib.sha256(deb.read_bytes()).hexdigest())])))
                reference = dict(manifest=str(manifest), sha256=hashlib.sha256(manifest.read_bytes()).hexdigest())
                spec = dict(template, identity=suite+':'+task, system='nocp', workspace=str(source), workdir='/app',
                    execution_dependencies=reference,
                    image='sha256:'+'d'*64, verifier_image='sha256:'+'a'*64,
                    temporary_state_profile=dict(base_image_id='sha256:'+'a'*64),
                    task_state=dict(source_binding=dict(base_image_id='sha256:'+'a'*64)),
                    control_python=dict(executable='/readonly/control-python/bin/python3', flags=['-S','-B']),
                    runtime_profile='linux-criu', workspace_metadata=dict(schema_version=1,image_id='sha256:'+'a'*64,
                        workdir='/app',uid=os.getuid(),gid=os.getgid(),mode=0o755))
                (output/'spec.json').write_text(json.dumps(spec)); return spec
            def native_preparation(root, runtime, config, *, native_setup=None):
                # Docker/native setup alone is replaced; real config capture and archives remain.
                self.assertEqual(native_setup, dict(ready=True))  # made once, before tasks run at once
                self.assertEqual(config['base_image'], 'sha256:'+'a'*64)
                self.assertEqual(config['image_packages'], [])
                import execution_dependencies
                reference = config.get('execution_dependencies')
                self.assertIsNotNone(reference, 'same prepared execution lock missing from CRAB worker config')
                _, dependency_lock = execution_dependencies.load(reference, config['base_image'])
                directory = Path(config['directory']); directory.mkdir(parents=True)
                environment = dict(directory=str(directory), base_image_id=config['base_image'],
                                   dataset_prefix=config['dataset_prefix'], native_setup=dict(ready=True))
                inventory = 'python3\t1\n'
                environment['execution_dependencies'] = dict(input=reference, downloaded_packages=dependency_lock['packages'],
                    installed_inventory=dict(path='image-packages.txt', sha256=hashlib.sha256(inventory.encode()).hexdigest()),
                    exact_downloaded_versions_verified=True)
                for name in prep.CRAB_FILES:
                    (directory/name).write_text(json.dumps(environment) if name == 'environment.json' else inventory if name == 'image-packages.txt' else 'pure config')
                return environment
            with patch.object(prep, 'WORK', mount), patch('runtime_setup.inspect_runtime', return_value=dict(ready=True)), \
                    patch('task_preparation.prepare_task', original_preparation), \
                    patch('native_environment.prepare_crab_environment', native_preparation), \
                    patch('methods.crab.setup', return_value=dict(ready=True)), \
                    patch('native_environment.inspect_crab_environment'), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(vm_batch.main(['prepare', '--inputs', str(parent/'inputs.json')]), 0)
            self.assertEqual(other.read_text(), 'retain')
            self.assertFalse(Path(inputs['work_root']).exists())
            bindings = json.loads((parent/'baked/cohorts/local/row-bindings.json').read_text())
            description = bindings['task_assets']['terminal-bench:actual']
            with tarfile.open(description['archive']) as archive:
                member = str((mount/'owned/tasks/0/source/actual-input').relative_to('/'))
                self.assertEqual(archive.extractfile(member).read(), b'prepared by original adapter')
                task_root = (mount/'owned/tasks/0/python3-dependencies').relative_to('/')
                locked_manifest = archive.extractfile(str(task_root/'dependencies.json')).read()
                self.assertEqual(archive.extractfile(str(task_root/'debs/python3_1_amd64.deb')).read(), b'locked original-image Python')
            captured = json.loads((parent/'baked/cohorts/local/host/captured-trials.json').read_text())
            captured.sort(key=lambda row: row['spec']['system'] != 'nocp')    # the seed orders the methods
            self.assertEqual(captured[0]['spec']['workspace'], str(mount/'owned/tasks/0/source'))
            self.assertEqual(captured[1]['spec']['native_environment']['base_image_id'], 'sha256:'+'a'*64)
            self.assertTrue(all(row['spec']['image']=='sha256:'+'d'*64 for row in captured))
            self.assertTrue(all(row['spec']['control_python']['flags']==['-S','-B'] for row in captured))
            self.assertEqual(captured[1]['spec']['native_environment']['execution_dependencies']['input'], captured[0]['spec']['execution_dependencies'])
            self.assertEqual(hashlib.sha256(locked_manifest).hexdigest(), captured[0]['spec']['execution_dependencies']['sha256'])
            with tarfile.open(bindings['crab_assets']['terminal-bench:actual']['archive']) as archive:
                files = {Path(member.name).name for member in archive if member.isfile()}
                self.assertEqual(files, {'environment.json', 'engine-config.json', 'image-packages.txt', 'preparation-owner.json'})
            self.assertEqual(captured[0]['limits'], captured[1]['limits'])

    def test_tasks_are_prepared_concurrently_and_a_failure_is_raised(self):
        import threading
        import vm_batch_prepare as prep
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary).resolve(); mount = parent/'mount'; mount.mkdir()
            tasks = ['terminal-bench:t%d' % index for index in range(6)]
            (parent/'template.json').write_text(json.dumps(dict(model=dict(provider='fixture', id='fixture', fixture=True))))
            path, found = catalog(parent, tasks, ['nocp'], template='template.json', options={'terminal-bench:': dict(image_artifact='/explicit/image')})
            inputs = dict(work_root=str(mount/'owned'), output=str(parent/'baked'), cohorts=batches(path, found))
            together = threading.Barrier(2, timeout=30)
            def preparation(root, *, task, output, **kwargs):
                if task in ('t0', 't1'):
                    together.wait()  # both are in preparation at the same time
                if task == 't2':
                    raise RuntimeError('broken t2')
                return {}
            with patch.object(prep, 'WORK', mount), patch('runtime_setup.inspect_runtime', return_value=dict(ready=True)), \
                    patch('task_preparation.prepare_task', preparation), contextlib.redirect_stderr(io.StringIO()) as errors:
                with self.assertRaisesRegex(RuntimeError, 'broken t2'):
                    prep.prepare(inputs)
            self.assertIn('terminal-bench:t2', errors.getvalue())
            self.assertTrue((mount/'owned').is_dir())  # evidence is kept

    def test_default_crab_dataset_prefix_is_accepted_by_crab(self):
        import vm_batch_prepare as prep
        from methods.crab import validate_dataset_prefix
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            (parent/'default.template.json').write_text('{}')
            path, found = catalog(parent, ['swe-bench-verified:scikit-learn__scikit-learn-12682'], ['crab'])
            _, _, _, tasks = prep.load_batch('c', batches(path, found)['c'])
            prefix = tasks['swe-bench-verified:scikit-learn__scikit-learn-12682']['crab']['dataset_prefix']
            validate_dataset_prefix(prefix)
            self.assertEqual(prefix, 'afsexperiment/pi-harness-base/scikit-learn__scikit-learn-12682')

    def test_execution_profile_option_loads_the_named_file_and_keeps_the_crab_default(self):
        import vm_batch_prepare as prep
        identity = 'swe-bench-verified:pytest-dev__pytest-6197'
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            (parent/'default.template.json').write_text('{}')
            (parent/'swe.profile.json').write_text(json.dumps(dict(basis='ours', cpus=2)))
            path, found = catalog(parent, [identity], ['crab'], options={identity: dict(execution_profile='swe.profile.json')})
            _, _, _, tasks = prep.load_batch('c', batches(path, found)['c'])
            self.assertEqual(tasks[identity], dict(crab=dict(dataset_prefix='afsexperiment/pi-harness-base/pytest-dev__pytest-6197'),
                                                   execution_profile=dict(basis='ours', cpus=2)))

    def test_committed_swe_profile_sets_no_undeclared_limit_and_keeps_the_official_scorer(self):
        root = Path(__file__).resolve().parents[4]
        sys.path.insert(0, str(root/'benchmark/tasks'))
        from swe_adapter import validate_profile
        profile = validate_profile(json.loads((root/'configs/pi/evaluation/swe.profile.json').read_text()))
        self.assertEqual([profile[key] for key in ('cpus', 'memory_mb', 'storage_mb', 'agent_timeout_sec')], [None] * 4)
        self.assertEqual((profile['verifier_timeout_sec'], profile['network']), (1800, 'bridge'))

    def test_cohort_recovery_block_reaches_the_protocol_of_every_row(self):
        import vm_batch_prepare as prep
        from evaluation import materialize_plan
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            recovery = dict(enabled=True, boundary='tool', selection=dict(kind='seeded-progress'))
            (parent/'default.template.json').write_text('{}')
            path, found = catalog(parent, ['terminal-bench:a'], ['nocp'], campaign='r', purpose='recovery', recovery=recovery)
            _, protocol, _, _ = prep.load_batch('r', batches(path, found)['r'])
            self.assertEqual(protocol, dict(evaluation=dict(campaign_id='r', purpose='recovery'), recovery=recovery))
            with self.assertRaisesRegex(ValueError, 'optional recovery block'):
                materialize_plan([dict(template='a', system='nocp', arm=None)], {}, dict(protocol, budget={}), parent/'plan')

    def test_cohort_evaluation_execution_reaches_every_row_of_that_cohort_only(self):
        # R5: a collection-off cohort shares the base, template and task options of its on twin.
        import vm_batch_prepare as prep
        from evaluation import materialize_plan
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary).resolve()
            (parent/'default.template.json').write_text('{}')
            block = dict(id='{task}.{method}.r{repeat}', purpose='timing', tasks=['terminal-bench:a'], methods=['nocp'], repeats=[1],
                         group=['task'], evaluation=dict(phase='readiness', model_release='fixture'))
            path, found = catalog(parent, None, None, blocks=[dict(block, name='on', campaign='on'),
                dict(block, name='off', campaign='off', id='off.{task}.{method}.r{repeat}', evaluation_execution=dict(collection_enabled=False))])
            rows = [dict(block_id='terminal-bench:a', system='nocp', arm=None, template='a__nocp')]
            template = dict(identity='terminal-bench:a', system='nocp', workspace=str(parent), workdir='/app',
                model=dict(provider='fixture', id='fixture', fixture=True, maxTokens=16), runtime_profile='linux-criu',
                workspace_metadata=dict(schema_version=1, image_id='sha256:'+'a'*64, workdir='/app',
                                        uid=os.getuid(), gid=os.getgid(), mode=0o777))
            loaded, controls = {}, {}
            for name in ('on', 'off'):
                loaded[name] = prep.load_batch(name, batches(path, found)[name])
                cohort, protocol, cohort_template, tasks = loaded[name]
                plan = materialize_plan(cohort, {'a__nocp': template}, protocol, parent/(name+'-plan'))
                controls[name] = json.loads(Path(plan['trials'][0]['spec']).read_text())['evaluation_execution']
            self.assertEqual(loaded['on'][2:], loaded['off'][2:])
            self.assertEqual(loaded['off'][1]['evaluation_execution'], dict(collection_enabled=False))
            self.assertEqual((controls['on']['collection_enabled'], controls['off']['collection_enabled']), (True, False))
            self.assertEqual(controls['on']['resource_sampling_interval_s'], controls['off']['resource_sampling_interval_s'])
            with self.assertRaisesRegex(ValueError, "template's measurement controls"):
                materialize_plan(rows, {'a__nocp': dict(template, evaluation_execution=dict(collection_enabled=True))},
                                 loaded['off'][1], parent/'both-plan')

    def test_cohort_route_policy_reaches_every_agentsfs_row_and_nothing_else(self):
        # Plan D33: one base, one template, and the policy in the cohort file alone.
        import vm_batch_prepare as prep
        from evaluation import materialize_plan
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary).resolve()
            (parent/'default.template.json').write_text('{}')
            route = dict(policy='lru', route_limit=32)
            path, found = catalog(parent, ['terminal-bench:a'], ['agentsfs-opt'], campaign='policy', policies=['lru'], capacities=[32],
                                  id='{task}.{policy}.c{capacity}.r{repeat}', evaluation=dict(phase='readiness', model_release='fixture'))
            template = dict(identity='terminal-bench:a', system='agentsfs', arm='opt', workspace=str(parent), workdir='/app',
                model=dict(provider='fixture', id='fixture', fixture=True, maxTokens=16), runtime_profile='linux-criu',
                workspace_metadata=dict(schema_version=1, image_id='sha256:'+'a'*64, workdir='/app',
                                        uid=os.getuid(), gid=os.getgid(), mode=0o777))
            self.assertEqual(list(found), ['policy-lru-c32'])
            cohort, protocol, _, _ = prep.load_batch('policy-lru-c32', batches(path, found)['policy-lru-c32'])
            self.assertEqual(protocol['agentfs_route_policy'], route)
            template = dict(template)
            cohort = [dict(row, template='a') for row in cohort]
            plan = materialize_plan(cohort, {'a': template}, protocol, parent/'plan')
            self.assertEqual(json.loads(Path(plan['trials'][0]['spec']).read_text())['agentfs_route_policy'], route)
            # Without the key a row's spec has none: M2 rows stay byte for byte what they were.
            plain = {key: value for key, value in protocol.items() if key != 'agentfs_route_policy'}
            plan = materialize_plan(cohort, {'a': template}, plain, parent/'plain')
            self.assertNotIn('agentfs_route_policy', json.loads(Path(plan['trials'][0]['spec']).read_text()))
            for bad, message in ((dict(policy='belady'), 'unknown replacement policy'),
                                 (dict(route_limit=1), 'route limit'), (dict(route_limit=129), 'route limit'),
                                 (dict(route_limit='32'), 'route limit'), (dict(limit=32), 'names only')):
                with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, message):
                    materialize_plan(cohort, {'a': template}, dict(protocol, agentfs_route_policy=bad), parent/'bad')
            nocp = [dict(block_id='terminal-bench:a', system='nocp', arm=None, template='a')]
            with self.assertRaisesRegex(ValueError, 'AgentSFS rows only'):
                materialize_plan(nocp, {'a': dict(template, system='nocp', arm=None)}, protocol, parent/'nocp')

    def test_bash_limit_is_frozen_for_agent_rows_and_absent_from_script_rows(self):
        import vm_batch_prepare as prep
        from evaluation import BASH_TIMEOUT_SECONDS, materialize_plan, spec_hash
        self.assertEqual(BASH_TIMEOUT_SECONDS, 1800)
        with tempfile.TemporaryDirectory() as raw:
            parent = Path(raw)
            rows = [dict(block_id='terminal-bench:a', system='nocp', arm=None, template='a')]
            model = dict(provider='fixture', id='fixture', fixture=True, maxTokens=16)
            agent = dict(identity='terminal-bench:a', system='nocp', arm=None, workspace=str(parent), workdir='/app', model=model, runtime_profile='linux-criu',
                workspace_metadata=dict(schema_version=1, image_id='sha256:'+'a'*64, workdir='/app',
                                        uid=os.getuid(), gid=os.getgid(), mode=0o777))
            script = dict(agent, model=dict(model, script='/x/script.json', script_sha256='0'*64))
            protocol = dict(evaluation=dict(campaign_id='t', purpose='timing', phase='readiness', model_release='fixture'))
            def spec(name, template, **extra):
                plan = materialize_plan(rows, {'a': template}, dict(protocol, **extra), parent/name)
                return json.loads(Path(plan['trials'][0]['spec']).read_text())
            self.assertEqual(spec('agent', agent)['bash_timeout_seconds'], 1800)
            # A script row has no key, so its spec and hash are what they were.
            plain = spec('script', script)
            self.assertNotIn('bash_timeout_seconds', plain)
            self.assertEqual(plain['evaluation']['spec_sha256'], spec_hash(plain))
            # A cohort's own value replaces the default on any row.
            self.assertEqual(spec('override', agent, bash_timeout_seconds=5)['bash_timeout_seconds'], 5)
            self.assertEqual(spec('override-script', script, bash_timeout_seconds=5)['bash_timeout_seconds'], 5)
            for bad in (0, -1, 1.5, '60', True, None):
                with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, 'positive integer'):
                    spec('bad', agent, bash_timeout_seconds=bad)
            (parent/'default.template.json').write_text('{}')
            path, found = catalog(parent, ['terminal-bench:a'], ['nocp'], campaign='o', bash_timeout_seconds=5)
            self.assertEqual(prep.load_batch('o', batches(path, found)['o'])[1]['bash_timeout_seconds'], 5)

    def test_cohorts_sharing_a_base_must_agree_on_template_before_any_preparation_state(self):
        import vm_batch_prepare as prep
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary).resolve(); mount = parent/'mount'; mount.mkdir()
            for name, model in (('one', 'first'), ('two', 'second')):
                (parent/(name+'.template.json')).write_text(json.dumps(dict(model=dict(id=model))))
            block = dict(purpose='timing', tasks=['terminal-bench:a'], methods=['nocp'], repeats=[1], group=['task'])
            path, found = catalog(parent, None, None, blocks=[dict(block, name=name, campaign=name, id=name + '.{task}.{method}.r{repeat}',
                                                                    template=name + '.template.json') for name in ('one', 'two')])
            inputs = dict(work_root=str(mount/'owned'), output=str(parent/'output'), cohorts=batches(path, found))
            with patch.object(prep, 'WORK', mount), patch('runtime_setup.inspect_runtime', return_value=dict(ready=True)):
                with self.assertRaisesRegex(ValueError, 'same template'):
                    prep.prepare(inputs)
            self.assertFalse((mount/'owned').exists())

    def test_crab_templates_validate_original_base_without_changing_task_image(self):
        import vm_batch_prepare as prep
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve(); task = root/'task'; source = task/'source'; source.mkdir(parents=True)
            crab = root/'crab'; crab.mkdir()
            original = dict(identity='terminal-bench:actual', workspace=str(source), image='sha256:'+'d'*64,
                verifier_image='sha256:'+'a'*64, temporary_state_profile=dict(base_image_id='sha256:'+'a'*64),
                task_state=dict(source_binding=dict(base_image_id='sha256:'+'a'*64)))
            environment = dict(directory=str(crab), base_image_id='sha256:'+'a'*64)
            cohort = [dict(template='crab', block_id=original['identity'], system='crab', arm=None)]
            def templates(spec, env):
                (task/'spec.json').write_text(json.dumps(spec)); (crab/'environment.json').write_text(json.dumps(env))
                return prep.prepared_templates(cohort, {original['identity']:task}, {original['identity']:crab}, context_build=None)
            self.assertEqual(templates(original, environment)['crab']['image'], 'sha256:'+'d'*64)
            self.assertEqual(json.loads((task/'spec.json').read_text()), original)
            with self.assertRaisesRegex(ValueError, 'CRAB'):
                templates(original, dict(environment, base_image_id=original['image']))
            for field in ('verifier_image', 'temporary_state_profile', 'task_state'):
                for invalid in ('missing', 'different', 'tag'):
                    with self.subTest(field=field, invalid=invalid):
                        spec = copy.deepcopy(original)
                        if invalid == 'missing':
                            del spec[field]
                        else:
                            value = 'sha256:'+'b'*64 if invalid == 'different' else 'task:latest'
                            if field == 'verifier_image': spec[field] = value
                            elif field == 'temporary_state_profile': spec[field]['base_image_id'] = value
                            else: spec[field]['source_binding']['base_image_id'] = value
                        with self.assertRaisesRegex(ValueError, 'CRAB'):
                            templates(spec, environment)

    def test_inline_credentials_are_rejected_before_creating_preparation_state(self):
        import vm_batch_prepare as prep
        with tempfile.TemporaryDirectory() as temporary:
            inputs = dict(work_root=str(Path(temporary)/'work'), model=dict(apiKey='sentinel-private-not-public'))
            with self.assertRaisesRegex(ValueError, 'credential') as error:
                prep.prepare(inputs)
            self.assertNotIn('sentinel-private-not-public', str(error.exception))
            self.assertFalse(Path(inputs['work_root']).exists())

    def test_foreign_prepared_spec_is_rejected_without_path_rewriting(self):
        self.assertIsNotNone(importlib.util.find_spec('vm_batch_prepare'), 'normal preparation module is missing')
        import vm_batch_prepare as prep
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve(); task = root/'task'; task.mkdir()
            (task/'spec.json').write_text(json.dumps(dict(identity='terminal-bench:actual', workspace='/foreign/source')))
            with self.assertRaisesRegex(ValueError, 'prepared'):
                prep.prepared_templates([dict(template='x', block_id='terminal-bench:actual', system='nocp', arm=None)],
                    {'terminal-bench:actual':task}, {}, context_build=None)


if __name__ == '__main__': unittest.main()
