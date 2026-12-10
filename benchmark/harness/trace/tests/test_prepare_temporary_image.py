"""Builder pins a local reference rather than resolving image IDs as registries."""
import copy
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

TRACE = Path(__file__).resolve().parents[1]
# live/ imports auditing, which imports goal from benchmark/harness: the module
# must import on its own, not only after another test added that path.
sys.path[:0] = [str(TRACE), str(TRACE.parent / 'live'), str(TRACE.parent)]
import prepare_temporary_image as builder
from temporary_workspace import PROFILE_ID, temporary_profile, image_labels, profile_dockerfile


class TemporaryImageBuilderTests(unittest.TestCase):
    def test_public_seed_reads_only_owned_stopped_base_container_and_cleans_it(self):
        spec, base, _ = self.fixture()
        spec['sandbox']['task_state_profile'] = dict(id='workspace-home-alias-v1', backing_root='.agentsfs-state')
        base['Config'].update(User='dev', Env=['HOME=/home/dev', 'CARGO_HOME=/home/dev/.cargo'])
        container = 'c' * 64
        owned = {}; copied = []
        def archived(path):
            payload = io.BytesIO()
            with tarfile.open(fileobj=payload, mode='w') as archive:
                if path in ('/etc/passwd', '/etc/group'):
                    content = b'dev:x:1000:1001::/home/dev:/bin/sh\n' if path.endswith('passwd') else b'dev:x:1001:\n'
                    member = tarfile.TarInfo(Path(path).name); member.size = len(content)
                    archive.addfile(member, io.BytesIO(content))
                else:
                    self.assertIn(path, ('/home/dev', '/tmp', '/var/tmp'))
                    member = tarfile.TarInfo(Path(path).name); member.type = tarfile.DIRTYPE
                    member.mode, member.uid, member.gid = (0o700, 1000, 1001) if path == '/home/dev' else (0o1777, 0, 0)
                    archive.addfile(member)
            return payload.getvalue()
        def read(argv, **kwargs):
            if argv[1] == 'create':
                owned['name'] = argv[argv.index('--name') + 1]; owned['removed'] = False
                self.assertEqual(argv[-1], base['Id']); return container
            self.assertEqual(argv[1], 'cp'); self.assertTrue(argv[2].startswith(container + ':'))
            path = argv[2].split(':', 1)[1]; copied.append(path)
            return archived(path)
        ownership = builder.dependency_module()
        def run(argv, **kwargs):
            if argv[1] == 'rm':
                owned['removed'] = True
                return SimpleNamespace(returncode=0)
            if owned.get('removed'):
                return SimpleNamespace(returncode=1, stderr='No such container')
            return SimpleNamespace(returncode=0, stdout=json.dumps([dict(Id=container, Name='/' + owned['name'],
                Config=dict(Labels={ownership.OWNER_LABEL: owned['name']}))]))
        with tempfile.TemporaryDirectory() as temp, patch.object(builder.subprocess, 'check_output', side_effect=read), \
                patch.object(builder.subprocess, 'run', side_effect=run):
            state = builder.collect_task_seed('docker', {}, spec['sandbox'], base, Path(temp))
            self.assertEqual(state['seed']['inventory'][0]['uid'], 1000)
            self.assertEqual(state['seed']['inventory'][0]['mode'], 0o700)
            self.assertEqual(copied, ['/etc/passwd', '/etc/group', '/home/dev', '/tmp', '/var/tmp'])
            self.assertEqual([row['path'] for row in state['roots']], ['/home/dev'])
            self.assertTrue(temporary_profile(dict(spec['sandbox'], task_state=state))['seed']['empty'])
            for volume in ('/tmp', '/tmp/cache', '/var', '/var/tmp'):
                base['Config']['Volumes'] = {volume: {}}
                copied.clear()
                with self.subTest(volume=volume), self.assertRaisesRegex(ValueError, 'VOLUME'):
                    builder.collect_task_seed('docker', {}, spec['sandbox'], base, Path(temp))
                self.assertEqual(copied, ['/etc/passwd', '/etc/group'])
            self.assertTrue(json.loads((Path(temp) / 'task-state-container-cleanup.json').read_text())['absent'])

    def fixture(self):
        base_id, derived_id = 'sha256:' + 'a' * 64, 'sha256:' + 'd' * 64
        sandbox = {'workdir': '/testbed', 'image_id': derived_id,
            'temporary_state_profile': {'id': PROFILE_ID, 'backing_root': '.tox/.agentsfs-tmp',
                                        'base_image_id': base_id}}
        config = {'User': '1000:1000', 'Env': ['PATH=/usr/bin:/bin'], 'Cmd': ['sleep', 'infinity'],
                  'Entrypoint': None, 'WorkingDir': '/testbed', 'Volumes': None, 'Labels': {'original': 'retained'}}
        base = {'Id': base_id, 'Config': config, 'RootFS': {'Type': 'layers', 'Layers': ['sha256:' + '1' * 64]}}
        derived = copy.deepcopy(base)
        derived['Id'] = derived_id
        derived['Config']['Labels'].update(image_labels(temporary_profile(sandbox)))
        derived['RootFS']['Layers'].append('sha256:' + '2' * 64)
        return {'sandbox': sandbox}, base, derived

    def execute(self, output, *, existing=False, tag_drift=False, prefix_drift=False):
        spec, base, derived = self.fixture()
        tag = 'agentsfs-temporary-base:' + 'b' * 32
        calls, tag_inspections = [], 0
        if prefix_drift:
            derived['RootFS']['Layers'][0] = 'sha256:' + '3' * 64
        def check_output(argv, **kwargs):
            nonlocal tag_inspections
            calls.append(argv)
            if argv[1:3] == ['image', 'ls']:
                return base['Id'] + '\n' if existing else ''
            self.assertEqual(argv[1:3], ['image', 'inspect'])
            identity = argv[-1]
            if identity == derived['Id']:
                value = derived
            elif identity == tag:
                tag_inspections += 1
                value = copy.deepcopy(base)
                if tag_drift and tag_inspections == 2:
                    value['Id'] = 'sha256:' + 'f' * 64
            else:
                self.assertEqual(identity, base['Id'])
                value = base
            return json.dumps([value])
        def run(argv, **kwargs):
            calls.append(argv)
            if argv[1] == 'tag':
                self.assertEqual(argv, ['docker', 'tag', base['Id'], tag])
            else:
                self.assertEqual(argv[1], 'build')
                self.assertIn('--pull=false', argv)
                self.assertEqual(argv[argv.index('--network') + 1], 'none')
                with tarfile.open(fileobj=io.BytesIO(kwargs['input'])) as archive:
                    dockerfile = archive.extractfile('Dockerfile').read().decode()
                self.assertEqual(dockerfile.splitlines()[0], 'FROM ' + tag)
                self.assertNotIn('FROM sha256:', dockerfile)
                self.assertIn('USER 1000:1000', dockerfile)
                self.assertIn(base['Id'], dockerfile)  # provenance label retains immutable ID
                Path(argv[argv.index('--iidfile') + 1]).write_text(derived['Id'])
            return subprocess.CompletedProcess(argv, 0)
        with patch.object(builder.uuid, 'uuid4', return_value=SimpleNamespace(hex='b' * 32)), \
             patch.object(builder.subprocess, 'check_output', side_effect=check_output), \
             patch.object(builder.subprocess, 'run', side_effect=run):
            result = builder.prepare_image(spec, output)
        return result, calls

    def test_exact_local_tag_command_contract_and_rootfs_prefix_are_recorded(self):
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / 'image'
            result, calls = self.execute(output)
            self.assertEqual(calls[1][1:3], ['image', 'ls'])
            self.assertEqual(calls[2][1], 'tag')
            self.assertTrue(result['base_tag_provenance']['tag_verified_before_build'])
            self.assertTrue(result['base_tag_provenance']['tag_verified_after_build'])
            self.assertTrue(result['rootfs_provenance']['complete_base_prefix_verified'])
            self.assertTrue(result['base_execution_contract_preserved'])
            self.assertEqual(result['scoring_image_id'], 'sha256:' + 'a' * 64)
            self.assertEqual(json.loads((output / 'profile.json').read_text()), result)

    def test_existing_owned_tag_is_never_overwritten(self):
        with tempfile.TemporaryDirectory() as temp, self.assertRaisesRegex(ValueError, 'refusing overwrite'):
            self.execute(Path(temp) / 'image', existing=True)

    def test_post_build_tag_drift_is_a_provenance_failure(self):
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / 'image'
            with self.assertRaisesRegex(ValueError, 'tag changed'):
                self.execute(output, tag_drift=True)
            self.assertFalse((output / 'profile.json').exists())
            self.assertTrue((output / 'base-tag.json').exists())

    def test_matching_labels_cannot_hide_a_changed_base_layer_prefix(self):
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / 'image'
            with self.assertRaisesRegex(ValueError, 'base layer prefix'):
                self.execute(output, prefix_drift=True)
            self.assertFalse((output / 'profile.json').exists())

    def test_dockerfile_requires_explicit_owned_reference(self):
        spec, _, _ = self.fixture()
        for reference in ('sha256:' + 'a' * 64, 'ubuntu:latest', 'agentsfs-temporary-base:old'):
            with self.subTest(reference=reference), self.assertRaisesRegex(ValueError, 'owned local base tag'):
                profile_dockerfile(spec['sandbox'], base_ref=reference)


if __name__ == '__main__':
    unittest.main()
