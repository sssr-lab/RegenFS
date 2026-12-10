"""Task image transport keeps exact platform checks on older Docker CLIs."""
from argparse import Namespace
import gzip
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


HARNESS = Path(__file__).resolve().parents[1]
IMAGE = "sha256:" + "a" * 64


def module(name, path):
    definition = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(definition)
    definition.loader.exec_module(result)
    return result


builder = module("pi_test_task_image_builder", HARNESS / "prepare-task-image.py")
stager = module("pi_test_task_image_stager", HARNESS / "vm-scripts/stage-task-image.py")


def image_config(**changes):
    return dict(Id=IMAGE, Os="linux", Architecture="amd64", Config={"WorkingDir": "/app"}, **changes)


class TaskImagePlatformTests(unittest.TestCase):
    def test_build_accepts_old_inspect_cli_and_verifies_config_platform(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            iid = directory / "iid"
            calls = []

            def run(command, **kwargs):
                calls.append(command)
                if command[1] == "build":
                    iid.write_text(IMAGE + "\n")
                    return SimpleNamespace(stdout="")
                self.assertNotIn("--platform", command)
                self.assertEqual(command[-1], IMAGE)
                return SimpleNamespace(stdout=json.dumps(image_config()))

            with patch.object(builder, "run", side_effect=run):
                self.assertEqual(builder.build_image("docker", directory, directory / "Dockerfile", "owned:task", iid), IMAGE)
            self.assertEqual(calls[0][2:4], ["--platform", "linux/amd64"])
            self.assertEqual(calls[1][1:5], ["image", "inspect", "--format", "{{json .}}"])

    def test_build_rejects_wrong_or_missing_platform_and_content_identity(self):
        invalid = [dict(Id="sha256:" + "b" * 64), dict(Architecture="arm64"), dict(Os="windows"),
                   dict(Architecture=None), dict(Os=None)]
        for changes in invalid:
            with self.subTest(changes=changes), tempfile.TemporaryDirectory() as temporary:
                directory = Path(temporary)
                iid = directory / "iid"
                actual = image_config()
                actual.update(changes)

                def run(command, **kwargs):
                    if command[1] == "build":
                        iid.write_text(IMAGE)
                    return SimpleNamespace(stdout=json.dumps(actual))

                with patch.object(builder, "run", side_effect=run), self.assertRaises(ValueError):
                    builder.build_image("docker", directory, directory / "Dockerfile", "owned:task", iid)

    def test_export_uses_immutable_id_without_new_save_flag_and_binds_platform(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "artifact"
            process = SimpleNamespace(stdout=io.BytesIO(b"actual-docker-archive"), wait=lambda: 0, returncode=0)
            with patch.object(builder, "run", return_value=SimpleNamespace(stdout=json.dumps(image_config()))) as inspect, \
                    patch.object(builder.subprocess, "Popen", return_value=process) as save:
                builder.export_image("docker", IMAGE, "owned:task", "terminal-bench", "task", "context", output,
                                     {"identity": "terminal-bench:task", "source_artifact_sha256": "c" * 64})
            inspect.assert_called_once_with(["docker", "image", "inspect", "--format", "{{json .}}", IMAGE],
                                            text=True, capture_output=True)
            save.assert_called_once_with(["docker", "save", IMAGE], stdout=subprocess.PIPE)
            self.assertEqual(gzip.decompress((output / "image.tar.gz").read_bytes()), b"actual-docker-archive")
            metadata = stager.read_metadata(output)
            self.assertEqual((metadata["image_id"], metadata["os"], metadata["architecture"]), (IMAGE, "linux", "amd64"))
            self.assertEqual(metadata["identity"], "terminal-bench:task")

    def test_export_rejects_wrong_platform_before_save_or_artifact_publication(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "artifact"
            actual = image_config()
            actual["Architecture"] = "arm64"
            with patch.object(builder, "run", return_value=SimpleNamespace(stdout=json.dumps(actual))), \
                    patch.object(builder.subprocess, "Popen") as save, self.assertRaisesRegex(ValueError, "linux/amd64"):
                builder.export_image("docker", IMAGE, "owned:task", "terminal-bench", "task", "context", output)
            save.assert_not_called()
            self.assertFalse(output.exists())

    def test_failed_save_publishes_no_valid_artifact(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "artifact"
            process = SimpleNamespace(stdout=io.BytesIO(b"partial"), wait=lambda: 1, returncode=1)
            with patch.object(builder, "run", return_value=SimpleNamespace(stdout=json.dumps(image_config()))), \
                    patch.object(builder.subprocess, "Popen", return_value=process), self.assertRaises(subprocess.CalledProcessError):
                builder.export_image("docker", IMAGE, "owned:task", "terminal-bench", "task", "context", output)
            self.assertEqual(list(output.iterdir()), [])

    def artifact(self, directory):
        artifact = directory / "artifact"
        artifact.mkdir()
        payload = b"checksum-bound-docker-archive"
        (artifact / "image.tar.gz").write_bytes(payload)
        metadata = dict(schema_version=2, image_id=IMAGE, image_ref="owned:task",
                        archive_sha256=hashlib.sha256(payload).hexdigest())
        (artifact / "metadata.json").write_text(json.dumps(metadata))
        return artifact

    def test_load_old_cli_then_validates_actual_platform_before_owned_copy(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            artifact = self.artifact(directory)
            calls = []

            def run(command, **kwargs):
                calls.append(command)
                self.assertNotIn("--platform", command)
                if command[1:3] == ["image", "inspect"]:
                    return SimpleNamespace(stdout=json.dumps(image_config()))
                if command[1] == "cp":
                    (Path(command[-1]) / "app").mkdir(mode=0o755)
                return SimpleNamespace(stdout="owned-container\n")

            with patch.object(stager, "run", side_effect=run):
                result = stager.stage(Namespace(artifact_dir=artifact, baseline_root=directory / "workspace", docker_bin="docker"))
            self.assertEqual(result["image_id"], IMAGE)
            self.assertEqual(result["workdir"], "/app")
            self.assertEqual([c[1] for c in calls], ["image", "image", "create", "cp", "rm"])
            self.assertEqual(calls[2], ["docker", "create", IMAGE])
            self.assertEqual(calls[-1], ["docker", "rm", "-f", "owned-container"])

    def test_loaded_wrong_platform_or_id_is_rejected_before_container_creation(self):
        for changes in [dict(Architecture="arm64"), dict(Os="windows"), dict(Id="sha256:" + "b" * 64), dict(Os=None)]:
            with self.subTest(changes=changes), tempfile.TemporaryDirectory() as temporary:
                directory = Path(temporary)
                artifact = self.artifact(directory)
                actual = image_config()
                actual.update(changes)
                calls = []

                def run(command, **kwargs):
                    calls.append(command)
                    return SimpleNamespace(stdout=json.dumps(actual))

                with patch.object(stager, "run", side_effect=run), self.assertRaises(ValueError):
                    stager.stage(Namespace(artifact_dir=artifact, baseline_root=directory / "workspace", docker_bin="docker"))
                self.assertEqual([c[1] for c in calls], ["image", "image"])
                self.assertFalse((directory / "workspace").exists())


class TaskImageExecutionContractTests(unittest.TestCase):
    def contract(self, **effective):
        return {'schema_version': 1, 'identity': 'terminal-bench:fixture', 'source': {'artifact_sha256': 'a' * 64},
                'runner': {'lock_sha256': 'b' * 64}, 'unsupported': [], 'phases': {'build': {
                    'effective': {'timeout_sec': 12, 'network': {'mode': 'daemon-default'}, 'resources': {}, **effective},
                    'provenance': {'resources': {'semantics': 'original builder has no runtime resource caps'}}}}}

    def test_base_observation_retains_local_ids_and_explicit_dynamic_unknowns_without_pull(self):
        observer = getattr(builder, 'observe_base_images', None)
        self.assertTrue(callable(observer), 'build base-reference observation is missing')
        with tempfile.TemporaryDirectory() as temporary:
            dockerfile = Path(temporary) / 'Dockerfile'
            dockerfile.write_text('FROM ubuntu:22.04 AS base\nFROM base AS intermediate\nFROM ${FINAL_BASE}\n')
            actual = {**image_config(), 'RepoDigests': ['ubuntu@sha256:' + 'd' * 64]}
            with patch.object(builder, 'run', return_value=SimpleNamespace(stdout=json.dumps(actual))) as docker:
                observed = observer('docker', dockerfile)
            docker.assert_called_once_with(['docker', 'image', 'inspect', '--format', '{{json .}}', 'ubuntu:22.04'],
                                           text=True, capture_output=True)
            self.assertEqual(observed[0]['image_id'], IMAGE)
            self.assertFalse(observed[0]['original_historical_pin_proven'])
            self.assertEqual(observed[1]['status'], 'scratch_or_local_stage')
            self.assertEqual(observed[2]['status'], 'unresolved')

    def test_prebuilt_local_hit_binds_declared_ref_immutable_id_and_config_without_build(self):
        acquire = getattr(builder, 'acquire_prebuilt_image', None)
        self.assertTrue(callable(acquire), 'original prebuilt image acquisition is missing')
        receipt = {}; calls = []
        contract = self.contract()
        contract['phases']['build']['effective']['acquisition'] = {'mode': 'prebuilt', 'declared_reference': 'registry/original:v4', 'force_build': False}
        def run(command, **kwargs):
            calls.append((command, kwargs)); return SimpleNamespace(stdout=json.dumps(image_config()))
        with patch.object(builder, 'run', side_effect=run):
            actual = acquire('docker', contract, receipt=receipt, offline=True)
        self.assertEqual(actual, IMAGE)
        self.assertEqual([command[-1] for command, _ in calls], ['registry/original:v4', IMAGE])
        self.assertTrue(all('timeout' in kwargs for _, kwargs in calls))
        self.assertEqual(receipt['acquisition']['mode'], 'prebuilt')
        self.assertEqual(receipt['image_config'], image_config()['Config'])
        self.assertTrue(receipt['local_cache_hit'])
        self.assertEqual(receipt['acquisition']['selected_image_id'], IMAGE)
        self.assertFalse(receipt['formal_qualified'])

    def test_prebuilt_missing_offline_or_failed_pull_never_falls_back_to_build(self):
        acquire = getattr(builder, 'acquire_prebuilt_image', None)
        self.assertTrue(callable(acquire), 'original prebuilt image acquisition is missing')
        contract = self.contract(); contract['phases']['build']['effective']['acquisition'] = {
            'mode': 'prebuilt', 'declared_reference': 'registry/original:v4', 'force_build': False}
        missing = subprocess.CalledProcessError(1, ['docker', 'image', 'inspect'])
        with patch.object(builder, 'run', side_effect=missing) as docker:
            with self.assertRaisesRegex(FileNotFoundError, 'offline'):
                acquire('docker', contract, offline=True)
            self.assertEqual(docker.call_count, 1)
        receipt = {}
        with patch.object(builder, 'run', side_effect=[missing, subprocess.TimeoutExpired(['docker', 'pull'], 12)]) as docker:
            with self.assertRaises(subprocess.TimeoutExpired): acquire('docker', contract, receipt=receipt)
            self.assertEqual(docker.call_args.args[0], ['docker', 'pull', '--platform', 'linux/amd64', 'registry/original:v4'])
            self.assertEqual(receipt['status'], 'timed_out')
            self.assertEqual(docker.call_count, 2)

    def test_prebuilt_pull_only_on_missing_local_ref_then_reinspect_immutable_image(self):
        acquire = getattr(builder, 'acquire_prebuilt_image', None)
        self.assertTrue(callable(acquire), 'original prebuilt image acquisition is missing')
        contract = self.contract(); contract['phases']['build']['effective']['acquisition'] = {
            'mode': 'prebuilt', 'declared_reference': 'registry/original:v4', 'force_build': False}
        missing = subprocess.CalledProcessError(1, ['docker', 'image', 'inspect'])
        receipt = {}
        with patch.object(builder, 'run', side_effect=[missing, SimpleNamespace(stdout=''),
                SimpleNamespace(stdout=json.dumps(image_config())), SimpleNamespace(stdout=json.dumps(image_config()))]) as docker:
            self.assertEqual(acquire('docker', contract, receipt=receipt), IMAGE)
        self.assertEqual(docker.call_count, 4)
        self.assertFalse(receipt['local_cache_hit'])
        self.assertEqual(receipt['commands'][1], ['docker', 'pull', '--platform', 'linux/amd64', 'registry/original:v4'])
        # A slow setup download is bounded by its own stall limit, not the task's build timeout.
        self.assertEqual(docker.call_args_list[1].kwargs['timeout'], builder.PREBUILT_PULL_TIMEOUT_SEC)
        self.assertIsInstance(receipt['pull_seconds'], float)

    def test_resolved_build_constraints_reach_actual_argv_and_timeout_receipt(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary); iid = directory / 'iid'; calls = []; receipt = {}
            contract = self.contract(network={'mode': 'no-network'}, resources={'cpus': 2, 'memory_mb': 512})
            def run(command, **kwargs):
                calls.append((command, kwargs))
                if command[1] == 'build': iid.write_text(IMAGE)
                return SimpleNamespace(stdout=json.dumps(image_config()))
            with patch.object(builder, 'run', side_effect=run):
                builder.build_image('docker', directory, directory / 'Dockerfile', 'owned:task', iid,
                                    execution_contract=contract, receipt=receipt)
            argv, options = calls[0]
            self.assertEqual(argv, ['docker', 'build', '--platform', 'linux/amd64', '--pull=false',
                '--network', 'none', '--cpu-period', '100000', '--cpu-quota', '200000', '--memory', '536870912',
                '--file', str(directory / 'Dockerfile'), '--tag', 'owned:task', '--iidfile', str(iid), str(directory)])
            # The declared bound is recorded; preparation itself allows at least an hour.
            self.assertEqual(options['timeout'], 3600)
            self.assertEqual(options['env']['DOCKER_BUILDKIT'], '0')
            self.assertEqual(receipt['command'], argv)
            self.assertEqual((receipt['timeout_sec'], receipt['preparation_timeout_sec']), (12, 3600))
            self.assertIsNone(receipt['http_proxy'])  # no-network builds never get the proxy
            self.assertEqual(receipt['enforcement']['resources'], {'cpus': True, 'memory_mb': True})
            self.assertFalse(receipt['formal_qualified'])

    def test_default_build_does_not_inherit_runtime_resources_or_network(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary); iid = directory / 'iid'; receipt = {}; calls = []
            contract = self.contract()
            contract['phases']['agent'] = {'effective': {'network': {'mode': 'no-network'}, 'resources': {'cpus': 8}}}
            def run(command, **kwargs):
                calls.append(command)
                if command[1] == 'build': iid.write_text(IMAGE)
                return SimpleNamespace(stdout=json.dumps(image_config()))
            with patch.object(builder, 'run', side_effect=run):
                builder.build_image('docker', directory, directory / 'Dockerfile', 'owned:task', iid,
                                    execution_contract=contract, receipt=receipt)
            self.assertNotIn('--network', calls[0]); self.assertNotIn('--cpu-quota', calls[0])
            self.assertEqual(receipt['enforcement']['resources'], {})
            self.assertIn('original builder', receipt['provenance']['resources']['semantics'])

    def test_unknown_build_limits_are_rejected_before_any_docker_call(self):
        for effective in ({'resources': {'storage_mb': 100}}, {'network': {'mode': 'allowlist'}},
                          {'timeout_sec': True}, {'resources': {'memory_mb': '100'}}):
            with self.subTest(effective=effective), patch.object(builder, 'run') as docker:
                with self.assertRaisesRegex(ValueError, 'build'):
                    builder.build_image('docker', Path('/unused'), Path('/unused/Dockerfile'), 'owned:task', Path('/unused/iid'),
                                        execution_contract=self.contract(**effective))
                docker.assert_not_called()

    def test_build_timeout_removes_partial_iid_and_never_inspects_or_publishes(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary); iid = directory / 'iid'; iid.write_text(IMAGE); receipt = {}
            with patch.object(builder, 'run', side_effect=subprocess.TimeoutExpired(['docker', 'build'], 12)) as docker:
                with self.assertRaises(subprocess.TimeoutExpired):
                    builder.build_image('docker', directory, directory / 'Dockerfile', 'owned:task', iid,
                                        execution_contract=self.contract(), receipt=receipt)
            self.assertEqual(docker.call_count, 1); self.assertFalse(iid.exists())
            self.assertEqual(receipt['status'], 'timed_out')

    def test_timeout_stops_and_drains_owned_build_process_group(self):
        process = SimpleNamespace(pid=12345, returncode=-15,
            communicate=__import__('unittest.mock', fromlist=['Mock']).Mock(side_effect=[subprocess.TimeoutExpired(['fake'], 0.1), ('partial', '')]))
        with patch.object(builder.subprocess, 'Popen', return_value=process) as popen, \
                patch.object(builder.os, 'killpg') as killpg:
            with self.assertRaises(subprocess.TimeoutExpired): builder.run(['fake', 'build'], timeout=0.1)
        self.assertTrue(popen.call_args.kwargs['start_new_session'])
        self.assertEqual(killpg.call_args_list[0].args[0], 12345)
        self.assertEqual(process.communicate.call_count, 2)
        killpg.assert_any_call(12345, __import__('signal').SIGKILL)


if __name__ == "__main__":
    unittest.main()
