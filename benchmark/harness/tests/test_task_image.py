#!/usr/bin/env python3
import json
import hashlib
import importlib.util
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from argparse import Namespace
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[3]
PREPARE_IMAGE = ROOT / "benchmark" / "harness" / "prepare-task-image.py"
STAGE_IMAGE = ROOT / "benchmark" / "harness" / "vm-scripts" / "stage-task-image.py"

def module(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    loaded = importlib.util.module_from_spec(spec); spec.loader.exec_module(loaded)
    return loaded


class TaskImagePreparationTests(unittest.TestCase):
    def make_fixture(self, root: Path) -> tuple[Path, Path]:
        project = root / "project"
        environment = project / "benchmark" / "swe-marathon" / "tasks" / "demo" / "environment"
        environment.mkdir(parents=True)
        (environment / "Dockerfile").write_text(
            "FROM scratch\nCOPY app /app\nWORKDIR /app\n", encoding="utf-8"
        )
        (environment / "app").mkdir()
        (environment / "app" / "main.txt").write_text("version one\n", encoding="utf-8")

        docker_log = root / "docker.log"
        docker = root / "fake-docker"
        docker.write_text(
            """#!/bin/sh
set -eu
printf '%s\\n' "$*" >> "$FAKE_DOCKER_LOG"
if [ "$1" = build ]; then
    shift
    if [ -n "${FAKE_DOCKER_FAIL_ONCE:-}" ] && [ ! -e "$FAKE_DOCKER_FAIL_ONCE" ]; then
        : > "$FAKE_DOCKER_FAIL_ONCE"
        exit 1
    fi
    while [ "$#" -gt 0 ]; do
        if [ "$1" = --iidfile ]; then
            printf 'sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210\\n' > "$2"
            exit 0
        fi
        shift
    done
fi
if [ "$1 ${2:-}" = 'image inspect' ]; then
    printf '%s\\n' '{"Id":"sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210","Os":"linux","Architecture":"amd64","Config":{"WorkingDir":"/app"}}'
    exit 0
fi
if [ "$1" = save ]; then
    printf 'fake-docker-image-archive'
    exit 0
fi
exit 2
""",
            encoding="utf-8",
        )
        docker.chmod(0o755)
        return project, docker_log

    def run_prepare(self, project: Path, docker: Path, docker_log: Path) -> dict:
        env = os.environ.copy()
        env["FAKE_DOCKER_LOG"] = str(docker_log)
        result = subprocess.run(
            [
                "python3",
                str(PREPARE_IMAGE),
                "swe-marathon",
                "demo",
                "--project-root",
                str(project),
                "--docker-bin",
                str(docker),
            ],
            check=True,
            text=True,
            capture_output=True,
            env=env,
        )
        return json.loads(result.stdout)

    def test_exports_fake_archive_with_image_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            project, docker_log = self.make_fixture(root)
            docker = root / "fake-docker"

            result = self.run_prepare(project, docker, docker_log)
            cache_dir = Path(result["cache_dir"])
            metadata = json.loads((cache_dir / "metadata.json").read_text(encoding="utf-8"))
            archive = cache_dir / "image.tar.gz"
            archive_exists = archive.is_file()
            current_is_symlink = Path(result["current_dir"]).is_symlink()

        self.assertEqual(result["status"], "exported")
        self.assertEqual(metadata["schema_version"], 2)
        self.assertEqual(metadata["image_id"], "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210")
        self.assertEqual(metadata["image_ref"], result["image_ref"])
        self.assertTrue(archive_exists)
        self.assertTrue(current_is_symlink)

    def test_reuses_export_for_same_built_image(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            project, docker_log = self.make_fixture(root)
            docker = root / "fake-docker"

            first = self.run_prepare(project, docker, docker_log)
            second = self.run_prepare(project, docker, docker_log)
            commands = docker_log.read_text(encoding="utf-8").splitlines()

        self.assertEqual(first["cache_dir"], second["cache_dir"])
        self.assertEqual(second["status"], "cached")
        self.assertEqual(sum(line.startswith("build ") for line in commands), 2)
        self.assertEqual(sum(line.startswith("save ") for line in commands), 1)
        self.assertTrue(
            any(
                line.startswith("save sha256:")
                for line in commands
            )
        )

    def test_context_change_produces_a_distinct_context_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            project, docker_log = self.make_fixture(root)
            docker = root / "fake-docker"

            first = self.run_prepare(project, docker, docker_log)
            task_file = (
                project
                / "benchmark"
                / "swe-marathon"
                / "tasks"
                / "demo"
                / "environment"
                / "app"
                / "main.txt"
            )
            task_file.write_text("version two\n", encoding="utf-8")
            second = self.run_prepare(project, docker, docker_log)

        self.assertNotEqual(first["context_hash"], second["context_hash"])

    def test_legacy_cache_upgrade_publishes_new_artifact_without_overwriting_history(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);project,log=self.make_fixture(root)
            cache=project/'benchmark/.cache/task-images/swe-marathon/demo';legacy=cache/'old-schema-1';legacy.mkdir(parents=True)
            old={'schema_version':1,'image_id':'old-immutable','image_ref':'old-tag'}
            (legacy/'metadata.json').write_text(json.dumps(old));(legacy/'image.tar.gz').write_bytes(b'old archive')
            (cache/'current').symlink_to(legacy.name)
            result=self.run_prepare(project,root/'fake-docker',log)
            self.assertNotEqual(Path(result['cache_dir']),legacy)
            self.assertEqual(json.loads((legacy/'metadata.json').read_text()),old)
            self.assertEqual((legacy/'image.tar.gz').read_bytes(),b'old archive')
            meta=json.loads(Path(result['metadata']).read_text())
            self.assertEqual(meta['archive_sha256'],hashlib.sha256(Path(result['archive']).read_bytes()).hexdigest())

    def test_changed_non_dockerfile_public_context_is_rejected_before_build(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);project,log=self.make_fixture(root)
            context=project/'benchmark/swe-marathon/tasks/demo/environment'
            import sys
            sys.path.insert(0,str(ROOT/'benchmark/tasks'))
            from materialize import tree_fingerprint
            manifest={'identity':'swe-marathon:demo','public_dir':str(context.parent),'environment_dir':str(context),
                'definition_checksums':{'environment/Dockerfile':hashlib.sha256((context/'Dockerfile').read_bytes()).hexdigest()},
                'source_artifact_sha256':'a'*64,'environment_tree_sha256':tree_fingerprint(context)}
            path=root/'manifest.json';path.write_text(json.dumps(manifest))
            (context/'app/main.txt').write_text('different revision')
            helper=module(PREPARE_IMAGE,'image_complete_context')
            with patch.object(helper,'build_image') as build:
                with self.assertRaisesRegex(ValueError,'complete original environment'):
                    helper.prepare(Namespace(suite='swe-marathon',task_id='demo',project_root=project,
                        materialized_task=path,docker_bin='docker',force=False))
            build.assert_not_called();self.assertFalse(log.exists())

    def materialized_fixture(self, root, *, prebuilt=None):
        project, log = self.make_fixture(root)
        context = project / 'benchmark/swe-marathon/tasks/demo/environment'
        public = context.parent
        (public / 'instruction.md').write_text('original instruction')
        (public / 'task.toml').write_text('[environment]\nbuild_timeout_sec=7\nallow_internet=false\ncpus=2\nmemory_mb=1024\n' + ('docker_image=' + json.dumps(prebuilt) + '\n' if prebuilt else ''))
        import sys
        sys.path.insert(0, str(ROOT / 'benchmark/tasks'))
        from materialize import tree_fingerprint, execution_public_task
        from scoring_contract import load_runner_contract, parse_task_toml, resolve_execution_contract
        manifest = {'identity': 'swe-marathon:demo', 'public_dir': str(public), 'environment_dir': str(context),
            'definition_checksums': {name: hashlib.sha256((public / name).read_bytes()).hexdigest()
                for name in ('environment/Dockerfile', 'instruction.md', 'task.toml')},
            'source_artifact_sha256': 'a' * 64, 'environment_tree_sha256': tree_fingerprint(context)}
        manifest['public_execution_input'] = execution_public_task(manifest, parse_task_toml((public / 'task.toml').read_text()))
        manifest['execution_contract'] = resolve_execution_contract(manifest['public_execution_input'], None, load_runner_contract('swe-marathon'))
        path = root / 'materialized-task.json'; path.write_text(json.dumps(manifest))
        return project, log, path

    def test_materialized_build_binds_instruction_runner_and_actual_image_contract(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); project, log, manifest = self.materialized_fixture(root)
            helper = module(PREPARE_IMAGE, 'resolved_image_prepare')
            with patch.dict(os.environ, {'FAKE_DOCKER_LOG': str(log)}):
                result = helper.prepare(Namespace(suite='swe-marathon', task_id='demo', project_root=project,
                    materialized_task=manifest, docker_bin=str(root / 'fake-docker'), force=False))
            metadata = json.loads(Path(result['metadata']).read_text())
            self.assertIn('execution_contract', metadata)
            self.assertEqual(metadata['execution_contract']['phases']['agent']['effective']['network']['mode'], 'no-network')
            self.assertEqual(metadata['build_receipt']['timeout_sec'], 7)
            # Preparation builds once, outside measurement: at least an hour, the declared bound recorded.
            self.assertEqual(metadata['build_receipt']['preparation_timeout_sec'], 3600)
            self.assertIs(metadata['build_receipt']['exceeded_declared_timeout'], False)
            self.assertIsNone(metadata['build_receipt']['http_proxy'])
            self.assertNotIn('--build-arg', metadata['build_receipt']['command'])
            self.assertEqual(metadata['build_receipt']['enforcement']['resources'], {})
            self.assertEqual(metadata['execution_contract']['image']['id'], metadata['image_id'])
            self.assertFalse(metadata['execution_contract']['image']['inspection_pending'])
            self.assertFalse(metadata['formal_qualified'])
            self.assertEqual(metadata['definition_checksums']['instruction.md'], hashlib.sha256(b'original instruction').hexdigest())
            self.assertFalse((Path(metadata['build_receipt']['command'][-1])).exists())

    def test_the_guest_build_proxy_reaches_the_build_as_the_predefined_http_proxy_argument(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); project, log, manifest = self.materialized_fixture(root)
            helper = module(PREPARE_IMAGE, 'proxied_image_prepare')
            with patch.dict(os.environ, {'FAKE_DOCKER_LOG': str(log), 'AGENTSFS_BUILD_HTTP_PROXY': 'http://172.17.0.1:3142'}):
                result = helper.prepare(Namespace(suite='swe-marathon', task_id='demo', project_root=project,
                    materialized_task=manifest, docker_bin=str(root / 'fake-docker'), force=False))
            receipt = json.loads(Path(result['metadata']).read_text())['build_receipt']
            self.assertEqual(receipt['http_proxy'], 'http://172.17.0.1:3142')
            command = receipt['command']
            self.assertEqual(command[command.index('--build-arg') + 1], 'http_proxy=http://172.17.0.1:3142')
            self.assertIn('build --platform linux/amd64 --pull=false --build-arg http_proxy=http://172.17.0.1:3142',
                          log.read_text())

    def test_a_build_that_fails_once_is_run_again_and_the_receipt_keeps_the_first_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); project, log, manifest = self.materialized_fixture(root)
            helper = module(PREPARE_IMAGE, 'retried_image_prepare')
            with patch.dict(os.environ, {'FAKE_DOCKER_LOG': str(log), 'FAKE_DOCKER_FAIL_ONCE': str(root / 'failed-once')}):
                result = helper.prepare(Namespace(suite='swe-marathon', task_id='demo', project_root=project,
                    materialized_task=manifest, docker_bin=str(root / 'fake-docker'), force=False))
            receipt = json.loads(Path(result['metadata']).read_text())['build_receipt']
            self.assertEqual(receipt['status'], 'built')
            self.assertEqual(receipt['retried_after']['returncode'], 1)
            self.assertEqual(log.read_text().count('build --platform'), 2)

    def test_materialized_original_prebuilt_default_and_explicit_force_build_take_distinct_branches(self):
        for force_build, expected_mode in ((None, 'prebuilt'), (True, 'dockerfile')):
            with self.subTest(force_build=force_build), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary); project, log, manifest = self.materialized_fixture(root, prebuilt='registry/original:v4')
                helper = module(PREPARE_IMAGE, 'original_image_selection_' + expected_mode)
                with patch.dict(os.environ, {'FAKE_DOCKER_LOG': str(log)}):
                    result = helper.prepare(Namespace(suite='swe-marathon', task_id='demo', project_root=project,
                        materialized_task=manifest, docker_bin=str(root / 'fake-docker'), force=False,
                        force_build=force_build, offline=True))
                metadata = json.loads(Path(result['metadata']).read_text())
                policy = metadata['execution_contract']['phases']['build']['effective']['acquisition']
                self.assertEqual(policy['mode'], expected_mode)
                self.assertEqual(policy['selected_image_id'], metadata['image_id'])
                commands = log.read_text().splitlines()
                self.assertEqual(any(command.startswith('build ') for command in commands), force_build is True)
                self.assertFalse(any(command.startswith('pull ') for command in commands))
                if force_build is None:
                    self.assertEqual(metadata['build_receipt']['acquisition']['declared_reference'], 'registry/original:v4')
                else:
                    self.assertTrue(metadata['execution_contract']['raw']['profile']['runner_environment']['force_build'])

    def test_source_bound_prebuilt_without_dockerfile_uses_original_helper_fallback(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); project, log, path = self.materialized_fixture(root, prebuilt='registry/original:v4')
            manifest = json.loads(path.read_text()); context = Path(manifest['environment_dir'])
            (context / 'Dockerfile').unlink(); manifest['definition_checksums'].pop('environment/Dockerfile')
            from materialize import execution_public_task, tree_fingerprint
            from scoring_contract import parse_task_toml, resolve_execution_contract, load_runner_contract
            manifest['environment_tree_sha256'] = tree_fingerprint(context)
            manifest['public_execution_input'] = execution_public_task(manifest, parse_task_toml((context.parent / 'task.toml').read_text()))
            manifest['execution_contract'] = resolve_execution_contract(manifest['public_execution_input'], None, load_runner_contract('swe-marathon'))
            path.write_text(json.dumps(manifest)); helper = module(PREPARE_IMAGE, 'original_prebuilt_no_dockerfile')
            with patch.dict(os.environ, {'FAKE_DOCKER_LOG': str(log)}):
                result = helper.prepare(Namespace(suite='swe-marathon', task_id='demo', project_root=project,
                    materialized_task=path, docker_bin=str(root / 'fake-docker'), force=False, force_build=True, offline=True))
            self.assertEqual(result['build_receipt']['acquisition']['mode'], 'prebuilt')
            self.assertFalse(any(line.startswith('build ') for line in log.read_text().splitlines()))

    def test_changed_instruction_descriptor_or_runner_binding_stops_before_build(self):
        for change in ('instruction', 'descriptor', 'runner'):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary); project, log, path = self.materialized_fixture(root)
                manifest = json.loads(path.read_text())
                if change == 'instruction': (Path(manifest['public_dir']) / 'instruction.md').write_text('changed')
                elif change == 'descriptor': (Path(manifest['public_dir']) / 'task.toml').write_text('[environment]\nallow_internet=true\n')
                else:
                    manifest['execution_contract']['runner']['lock_sha256'] = '0' * 64
                    path.write_text(json.dumps(manifest))
                helper = module(PREPARE_IMAGE, 'bound_image_' + change)
                with patch.object(helper, 'build_image') as build:
                    with self.assertRaisesRegex(ValueError, 'execution|definition|instruction|runner'):
                        helper.prepare(Namespace(suite='swe-marathon', task_id='demo', project_root=project,
                            materialized_task=path, docker_bin='docker', force=False))
                build.assert_not_called()


class TaskImageStagingTests(unittest.TestCase):
    def test_corrupt_or_legacy_archive_stops_before_any_docker_operation(self):
        stage=module(STAGE_IMAGE,'qualified_stage')
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);artifact=root/'artifact';artifact.mkdir();(artifact/'image.tar.gz').write_bytes(b'archive')
            valid={'schema_version':2,'image_id':'sha256:'+'a'*64,'image_ref':'mutable-tag',
                   'archive_sha256':hashlib.sha256(b'archive').hexdigest()}
            for change in ({'schema_version':1},{'archive_sha256':None},{'archive_sha256':'0'*64}):
                with self.subTest(change=change),patch.object(stage,'run') as docker:
                    (artifact/'metadata.json').write_text(json.dumps({**valid,**change}))
                    with self.assertRaises((ValueError,SystemExit)):
                        stage.stage(Namespace(artifact_dir=artifact,baseline_root=root/'lower',docker_bin='docker'))
                    docker.assert_not_called()

    def test_loaded_identity_mismatch_is_not_resolved_by_mutable_tag(self):
        from types import SimpleNamespace
        stage=module(STAGE_IMAGE,'qualified_stage_identity')
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);artifact=root/'artifact';artifact.mkdir();(artifact/'image.tar.gz').write_bytes(b'archive')
            metadata={'schema_version':2,'image_id':'sha256:'+'a'*64,'image_ref':'mutable-tag',
                'archive_sha256':hashlib.sha256(b'archive').hexdigest()}
            (artifact/'metadata.json').write_text(json.dumps(metadata))
            with patch.object(stage,'run',side_effect=[SimpleNamespace(stdout='loaded'),SimpleNamespace(stdout=json.dumps(
                    {'Id':'sha256:'+'b'*64,'Config':{'WorkingDir':'/app'}}))]) as docker:
                with self.assertRaisesRegex(ValueError,'loaded task image identity differs'):
                    stage.stage(Namespace(artifact_dir=artifact,baseline_root=root/'lower',docker_bin='docker'))
            self.assertEqual(docker.call_args_list[1].args[0][-1],metadata['image_id'])
            self.assertFalse((root/'lower').exists())

    def test_loads_image_and_stages_its_workdir_into_agentfs_lower(self):
        for workdir in ("/app", "/opt/project"):
            with self.subTest(workdir=workdir):
                self.check_workdir_staging(workdir)

    def check_workdir_staging(self, workdir):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            artifact = root / "current"
            artifact.mkdir()
            (artifact / "image.tar.gz").write_bytes(b"archive")
            (artifact / "metadata.json").write_text(
                json.dumps(
                    {
                        "schema_version": 2,
                        "archive_sha256": hashlib.sha256(b"archive").hexdigest(),
                        "image_id": "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
                        "image_ref": "agentsfs-benchmark-swe-marathon:demo",
                    }
                ),
                encoding="utf-8",
            )
            source = root / "container-app"
            source.mkdir(); source.chmod(0o751)
            root.chmod(0o700)
            (source / "main.txt").write_text("from Dockerfile RUN\n", encoding="utf-8")
            docker_log = root / "docker.log"
            docker = root / "fake-docker"
            docker.write_text(
                """#!/bin/sh
set -eu
printf '%s\\n' "$*" >> "$FAKE_DOCKER_LOG"
if [ "$1 $2" = 'image load' ]; then printf 'Loaded image: demo\\n'; exit 0; fi
if [ "$1 $2" = 'image inspect' ]; then
    printf '{"Id":"sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210","Os":"linux","Architecture":"amd64","Config":{"WorkingDir":"%s"}}\\n' "$FAKE_CONTAINER_WORKDIR"
    exit 0
fi
if [ "$1" = create ]; then printf 'container-for-test\\n'; exit 0; fi
if [ "$1" = cp ]; then
    if [ "$2" = -a ]; then cp -a "$FAKE_WORKDIR_SOURCE" "$4/${3##*/}"; else cp -a "$FAKE_WORKDIR_SOURCE/." "$3"; fi
    exit 0
fi
if [ "$1" = rm ]; then exit 0; fi
exit 2
""",
                encoding="utf-8",
            )
            docker.chmod(0o755)
            lower = root / "lower"
            env = os.environ.copy()
            env["FAKE_DOCKER_LOG"] = str(docker_log)
            env["FAKE_WORKDIR_SOURCE"] = str(source)
            env["FAKE_CONTAINER_WORKDIR"] = workdir

            result = subprocess.run(
                [
                    "python3",
                    str(STAGE_IMAGE),
                    str(artifact),
                    str(lower),
                    "--docker-bin",
                    str(docker),
                ],
                check=True,
                text=True,
                capture_output=True,
                env=env,
                preexec_fn=lambda: os.umask(0o077),
            )
            payload = json.loads(result.stdout)
            commands = docker_log.read_text(encoding="utf-8").splitlines()
            self.assertEqual(root.stat().st_mode & 0o7777, 0o700)
            self.assertFalse(list(root.glob(".workdir-stage-*")))

            self.assertEqual(lower.stat().st_mode & 0o7777, source.stat().st_mode & 0o7777)
            self.assertEqual(payload["workspace_metadata"], dict(schema_version=1, image_id=payload["image_id"], workdir=workdir,
                uid=source.stat().st_uid, gid=source.stat().st_gid, mode=source.stat().st_mode & 0o7777))
            self.assertEqual(payload["workdir"], workdir)
            self.assertEqual(payload["workspace_host_path"], str(lower.resolve()))
            self.assertFalse((lower / workdir.lstrip("/")).exists())
            repeated = subprocess.run(
                ["python3", str(STAGE_IMAGE), str(artifact), str(lower),
                 "--docker-bin", str(docker)], env=env, text=True, capture_output=True)
            self.assertNotEqual(repeated.returncode, 0)
            self.assertIn("must be empty", repeated.stderr)

            self.assertEqual(
                (lower / "main.txt").read_text(encoding="utf-8"),
                "from Dockerfile RUN\n",
            )
            self.assertTrue(any(line.startswith("image load --input ") for line in commands))
        self.assertIn(
            "create sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
            commands,
        )
        self.assertTrue(any(line.startswith(f"cp -a container-for-test:{workdir} ") for line in commands))


if __name__ == "__main__":
    unittest.main()
