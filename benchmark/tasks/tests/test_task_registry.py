import copy
import hashlib
import io
import importlib.util
import json
import os
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
from select_tasks import build_selection, COUNTS, DEEP, digest
from materialize import acquire, copy_git_task


class TaskRegistryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.catalog = json.loads((HERE / "catalog.json").read_text())
        cls.lock = json.loads((HERE / "source-lock.json").read_text())
        cls.selection = json.loads((HERE / "selection.json").read_text())

    def test_actual_cohort_and_deep_subset_use_only_official_catalog_ids(self):
        known = {task["identity"]: task for task in self.catalog["tasks"]}
        selected = self.selection["task_identities"]
        deep = self.selection["deep_subset_identities"]
        self.assertEqual(len(selected), 100)
        self.assertEqual(len(set(selected)), 100)
        self.assertEqual(len(deep), 20)
        self.assertTrue(set(deep) <= set(selected) <= set(known))
        for suite, count in COUNTS.items():
            self.assertEqual(sum(known[identity]["suite"] == suite for identity in selected), count)
            self.assertEqual(sum(known[identity]["suite"] == suite for identity in deep), DEEP[suite])
        self.assertFalse(self.selection["runtime_qualified"])
        self.assertFalse(self.selection["canonical_dedup"]["cross_suite_dedup_complete"])
        self.assertTrue(all(known[identity]["runtime_status"] == "unvalidated" for identity in selected))

    def test_determinism_is_independent_of_catalog_order(self):
        changed = copy.deepcopy(self.catalog)
        changed["tasks"].reverse()
        actual = build_selection(changed, digest(HERE / "source-lock.json"), digest(HERE / "catalog.json"))
        self.assertEqual(actual, self.selection)

    def test_coverage_retains_swe_balance_and_reports_coding_tb_categories(self):
        coverage = self.selection["coverage"]
        self.assertEqual(len(coverage["swe-bench-verified"]["repository_or_category"]), 12)
        self.assertEqual(len(coverage["swe-bench-verified"]["difficulty"]), 4)
        policy = json.loads((HERE / "coding-cohort-20261019.json").read_text())
        included = {row["identity"] for row in policy["tasks"] if row["class"] == "A"} | set(policy["support_identities"])
        self.assertEqual(set(coverage["terminal-bench"]["repository_or_category"]),
                         {row["category"] for row in self.catalog["tasks"] if row["identity"] in included})
        self.assertEqual(set(coverage["terminal-bench"]["difficulty"]), {"easy", "medium", "hard"})

    def test_tb20_uses_registry_commit_not_current_main(self):
        source = self.lock["sources"]["terminal-bench"]
        registry = json.loads((HERE / source["registry_entry_file"]).read_text())
        self.assertEqual(registry["version"], "2.0")
        self.assertEqual(len(registry["tasks"]), 89)
        self.assertEqual({task["git_commit_id"] for task in registry["tasks"]}, {source["git_commit"]})
        self.assertEqual(source["git_commit"], "69671fbaac6d67a7ef0dfec016cc38a64ef7a77c")
        self.assertEqual(digest(HERE / source["registry_entry_file"]), source["registry"]["entry_sha256"])

    def test_catalog_has_no_gold_or_hidden_test_bodies(self):
        forbidden = {"patch", "test_patch", "solution", "FAIL_TO_PASS", "PASS_TO_PASS", "test_body"}
        self.assertFalse(self.catalog["contains_gold_solution_or_test_bodies"])
        self.assertTrue(all(not forbidden.intersection(task) for task in self.catalog["tasks"]))

    def test_corrupted_cache_is_not_reused_or_silently_downloaded(self):
        with tempfile.TemporaryDirectory() as directory:
            cache = Path(directory)
            (cache / "source.tar.gz").write_bytes(b"corrupted")
            artifact = {"cache_filename": "source.tar.gz", "sha256": hashlib.sha256(b"expected").hexdigest(), "url": "https://invalid.example/source"}
            with self.assertRaisesRegex(ValueError, "cached source checksum differs"):
                acquire(artifact, cache, offline=True)
            self.assertEqual((cache / "source.tar.gz").read_bytes(), b"corrupted")

    def test_offline_miss_creates_no_cache_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            cache = Path(directory) / "task-sources"
            artifact = {"cache_filename": "source.tar.gz", "sha256": hashlib.sha256(b"expected").hexdigest(), "url": "https://invalid.example/source"}
            with self.assertRaisesRegex(FileNotFoundError, "not cached"):
                acquire(artifact, cache, offline=True)
            self.assertFalse(cache.exists())

    def archive(self, path, entries):
        with tarfile.open(path, "w:gz") as output:
            for name, contents, link in entries:
                member = tarfile.TarInfo(name)
                if link is not None:
                    member.type = tarfile.SYMTYPE
                    member.linkname = link
                    output.addfile(member)
                else:
                    data = contents.encode()
                    member.size = len(data)
                    member.mode = 0o755
                    output.addfile(member, io.BytesIO(data))

    def test_materializer_separates_private_tests_and_oracle_from_public(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / "source.tar.gz"
            self.archive(archive, [("repo-sha/task/instruction.md", "original task", None),
                                   ("repo-sha/task/environment/Dockerfile", "FROM fixture", None),
                                   ("repo-sha/task/tests/test.sh", "private verifier", None),
                                   ("repo-sha/task/solution/solve.sh", "oracle solution", None)])
            output = root / "output"
            output.mkdir()
            copy_git_task(archive, "task", output)
            self.assertEqual((output / "public/instruction.md").read_text(), "original task")
            self.assertTrue((output / "private/tests/test.sh").is_file())
            self.assertTrue((output / "private/solution/solve.sh").is_file())
            self.assertFalse((output / "public/tests").exists())
            self.assertFalse((output / "public/solution").exists())

    def test_archive_traversal_and_public_symlink_escape_fail(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for member, link in [("repo-sha/task/../../escape", None), ("repo-sha/task/environment/escape", "/tmp/outside")]:
                archive = root / "source.tar.gz"
                self.archive(archive, [(member, "bad", link)])
                output = root / ("link" if link else "traversal")
                output.mkdir()
                with self.assertRaises(ValueError):
                    copy_git_task(archive, "task", output)

    def test_original_context_modes_and_hash_are_independent_of_host_umask(self):
        image_spec = importlib.util.spec_from_file_location("task_image_context", HERE.parent / "harness/prepare-task-image.py")
        image = importlib.util.module_from_spec(image_spec); image_spec.loader.exec_module(image)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); archive = root / "source.tar.gz"
            with tarfile.open(archive, "w:gz") as out:
                for name, mode, content in (("environment", 0o755, None), ("environment/subdir", 0o750, None),
                        ("environment/subdir/public", 0o644, b"public source"), ("environment/Dockerfile", 0o644, b"FROM scratch"),
                        ("instruction.md", 0o644, b"public task"), ("tests/test.sh", 0o755, b"private verifier")):
                    member = tarfile.TarInfo("repo-sha/task/" + name); member.mode = mode
                    if content is None:
                        member.type = tarfile.DIRTYPE; out.addfile(member)
                    else:
                        member.size = len(content); out.addfile(member, io.BytesIO(content))
            contexts = []
            for mask in (0o077, 0o022):
                old = os.umask(mask)
                try:
                    output = root / str(mask); output.mkdir()
                    copy_git_task(archive, "task", output)
                finally:
                    os.umask(old)
                context = output / "public/environment"; contexts.append(image.context_hash(context))
                self.assertEqual((context / "subdir").stat().st_mode & 0o777, 0o750)
            self.assertEqual(contexts[0], contexts[1])


class ExecutionContractTests(unittest.TestCase):
    def resolve(self, environment=None, *, suite='terminal-bench', profile=None, **document):
        import scoring_contract as contracts
        resolver = getattr(contracts, 'resolve_execution_contract', None)
        self.assertTrue(callable(resolver), 'public execution contract resolver is missing')
        runner = contracts.load_runner_contract(suite)
        return resolver({'identity': suite + ':fixture', 'suite': suite,
                         'document': {'environment': environment or {}, **document},
                         'source': {'artifact_sha256': 'a' * 64, 'definition_checksums': {'instruction.md': 'b' * 64, 'environment/Dockerfile': 'd' * 64}}},
                        {'Id': 'sha256:' + 'c' * 64, 'Config': {'User': '1001:1002', 'WorkingDir': '/work',
                         'Env': ['PATH=/bin'], 'Entrypoint': ['/entry'], 'Cmd': ['serve'], 'ExposedPorts': {'8000/tcp': {}}}}, runner, profile=profile)

    def test_network_three_states_preserve_missing_and_do_not_apply_runtime_to_build(self):
        for raw, effective in ((None, 'public'), (True, 'public'), (False, 'no-network')):
            with self.subTest(raw=raw):
                contract = self.resolve({} if raw is None else {'allow_internet': raw})
                self.assertEqual(contract['phases']['agent']['effective']['network']['mode'], effective)
                self.assertEqual(contract['phases']['scorer']['effective']['network']['mode'], effective)
                self.assertEqual(contract['phases']['build']['effective']['network']['mode'], 'daemon-default')
                self.assertEqual('allow_internet' in contract['raw']['document']['environment'], raw is not None)
                self.assertIn('runner', contract['phases']['agent']['provenance']['network'])
                self.assertFalse(contract['formal_qualified'])

    def test_phase_override_and_image_identity_keep_private_scorer_env_separate(self):
        contract = self.resolve({'allow_internet': False, 'cpus': 4, 'memory': '2G', 'env': {'PUBLIC': 'one'}},
                                agent={'network_mode': 'public', 'user': '2000'},
                                verifier={'timeout_sec': 123, 'network_mode': 'no-network', 'env': {'JUDGE_KEY': '${JUDGE_KEY}'}})
        agent, scorer, build = (contract['phases'][phase]['effective'] for phase in ('agent', 'scorer', 'build'))
        self.assertEqual(agent['network']['mode'], 'public')
        self.assertEqual(scorer['network']['mode'], 'no-network')
        self.assertEqual(agent['user'], '2000')
        self.assertEqual(scorer['user'], '1001:1002')
        self.assertEqual(agent['entrypoint'], ['/entry'])
        self.assertEqual(agent['command'], ['sh', '-c', 'sleep infinity'])
        self.assertEqual(agent['image_command'], ['serve'])
        self.assertEqual(agent['workdir'], '/work')
        self.assertEqual(contract['phases']['agent']['provenance']['user']['task_field'], 'agent.user')
        self.assertEqual(contract['phases']['agent']['provenance']['entrypoint']['image_id'], 'sha256:' + 'c' * 64)
        self.assertEqual(agent['resources']['memory_mb'], 2048)
        self.assertNotIn('JUDGE_KEY', agent['env'])
        self.assertEqual(scorer['env']['JUDGE_KEY'], '${JUDGE_KEY}')
        self.assertEqual(scorer['timeout_sec'], 123)
        self.assertEqual(build['resources'], {})
        self.assertEqual(contract['image']['id'], 'sha256:' + 'c' * 64)
        self.assertFalse(contract['phases']['build']['enforcement']['runtime_resources_inherited'])
        self.assertEqual(contract['source']['definition_checksums']['instruction.md'], 'b' * 64)

    def test_unknown_fields_and_invalid_types_are_explicit_not_privilege_passthrough(self):
        for environment, field in (({'privileged': True}, 'environment.privileged'),
                                   ({'allow_internet': 'false'}, 'environment.allow_internet'),
                                   ({'cpus': True}, 'environment.cpus'),
                                   ({'memory_mb': -1}, 'environment.memory_mb'),
                                   ({'cpus': 1.5}, 'environment.cpus'),
                                   ({'memory_mb': '1024'}, 'environment.memory_mb'),
                                   ({'build_timeout_sec': False}, 'environment.build_timeout_sec'),
                                   ({'env': []}, 'environment.env'),
                                   ({'memory': '2G', 'memory_mb': 1}, 'environment.memory_mb')):
            with self.subTest(environment=environment):
                contract = self.resolve(environment)
                self.assertTrue(any(item['field'] == field for item in contract['unsupported']))
                self.assertEqual(contract['status'], 'unsupported')
                self.assertNotIn('--privileged', json.dumps(contract['phases']))
        contract = self.resolve({'cpus': 2})
        self.assertIsNone(contract['phases']['agent']['effective']['resources']['memory_mb'])
        self.assertIsNone(contract['phases']['agent']['effective']['resources']['storage_mb'])

    def test_restore_declaration_is_retained_as_unresolved_fixed_schema_metadata(self):
        contract = self.resolve(grader={'restore_paths': [{'from': 'artifacts/src', 'to': '/app/src'}]})
        self.assertEqual(contract['raw']['document']['grader']['restore_paths'][0]['to'], '/app/src')
        self.assertTrue(any(item['field'] == 'grader.restore_paths' and 'unresolved' in item['reason'] for item in contract['unsupported']))

    def test_runner_snapshots_and_canonical_lock_binding_are_verified(self):
        import scoring_contract as contracts
        loader = getattr(contracts, 'load_runner_contract', None)
        self.assertTrue(callable(loader), 'source-bound original runner loader is missing')
        runner = loader('frontier-swe')
        self.assertEqual(runner['version'], '0.2.0')
        self.assertEqual(runner['distribution']['wheel_sha256'], '68ad44c1940afc57c6ea8117e6e646ba811536f1a8afc4d5c1f7b47cd9ce7c31')
        self.assertEqual(len(runner['lock_sha256']), 64)
        self.assertTrue(runner['source_snapshots'])
        with tempfile.TemporaryDirectory() as temporary:
            lock = json.loads(contracts.RUNNER_LOCK_PATH.read_text())
            lock['runners']['frontier-swe']['source_snapshots'][0]['sha256'] = '0' * 64
            path = Path(temporary) / 'lock.json'; path.write_text(json.dumps(lock))
            with self.assertRaisesRegex(ValueError, 'runner source snapshot'):
                loader('frontier-swe', lock_path=path)

    def test_plural_scorer_phase_is_resolved_without_changing_raw_input(self):
        declaration = {'name': 'judge', 'type': 'cua', 'timeout_sec': 100, 'network_mode': 'no-network',
                       'env': {'JUDGE': '${JUDGE}'}, 'cua': {'model': 'original/model'}}
        contract = self.resolve({'allow_internet': True}, suite='swe-marathon', verifiers=[declaration], aggregator={'strategy': 'weighted_sum'})
        stage = contract['phases']['scorer']['stages'][0]
        self.assertEqual(stage['effective']['network']['mode'], 'no-network')
        self.assertEqual(stage['effective']['timeout_sec'], 100)
        self.assertEqual(stage['effective']['env']['JUDGE'], '${JUDGE}')
        self.assertEqual(contract['raw']['document']['verifiers'][0], declaration)
        self.assertNotIn('JUDGE', contract['phases']['agent']['effective']['env'])

    def test_marathon_plural_uses_sum_watchdog_and_original_stage_timeouts(self):
        stages = [{'name': 'correctness', 'timeout_sec': 6000}, {'name': 'ux', 'timeout_sec': 1800}]
        contract = self.resolve(suite='swe-marathon', verifier={'timeout_sec': 8000}, verifiers=stages)
        self.assertEqual(contract['phases']['scorer']['effective']['timeout_sec'], 7800)
        self.assertEqual(contract['raw']['document']['verifier']['timeout_sec'], 8000)
        self.assertEqual([stage['effective']['timeout_sec'] for stage in contract['phases']['scorer']['stages']], [6000, 1800])
        incompatible = self.resolve(verifiers=stages)
        self.assertTrue(any(item['field'] == 'verifiers' for item in incompatible['unsupported']))

    def test_unmapped_nested_phase_features_are_retained_and_explicit(self):
        contract = self.resolve(suite='swe-marathon',
            verifier={'environment': {'cpus': 8, 'allow_internet': False}},
            verifiers=[{'name': 'judge', 'privileged': True}])
        fields = {item['field'] for item in contract['unsupported']}
        self.assertIn('verifier.environment', fields)
        self.assertIn('verifiers.0.privileged', fields)
        self.assertEqual(contract['raw']['document']['verifier']['environment']['cpus'], 8)

    def test_plural_stage_user_and_uid_gid_share_validated_stage_identity(self):
        contract = self.resolve(suite='swe-marathon', verifier={'user': '1000'},
            verifiers=[{'name': 'a', 'user': '2000'}, {'name': 'b'}, {'name': 'bad', 'user': True}])
        stages = contract['phases']['scorer']['stages']
        self.assertEqual(stages[0]['effective']['user'], '2000')
        self.assertEqual(stages[0]['effective']['uid_gid']['identity'], '2000')
        self.assertEqual(stages[0]['provenance']['user']['task_field'], 'verifiers.0.user')
        self.assertEqual(stages[1]['effective']['user'], '1001:1002')
        self.assertEqual(stages[1]['effective']['uid_gid']['identity'], '1001:1002')
        self.assertTrue(any(item['field'] == 'verifiers.2.user' for item in contract['unsupported']))

    def test_original_image_acquisition_defaults_prebuilt_and_requires_explicit_rebuild(self):
        for suite in ('terminal-bench', 'frontier-swe', 'swe-marathon'):
            with self.subTest(suite=suite):
                ordinary = self.resolve({'docker_image': 'registry/original:v4'}, suite=suite)
                acquisition = ordinary['phases']['build']['effective']['acquisition']
                self.assertEqual(acquisition['mode'], 'prebuilt')
                self.assertEqual(acquisition['declared_reference'], 'registry/original:v4')
                self.assertFalse(acquisition['force_build'])
                self.assertIn('original runner default', ordinary['phases']['build']['provenance']['acquisition']['basis'])
                forced = self.resolve({'docker_image': 'registry/original:v4'}, suite=suite,
                    profile={'basis': 'explicit_original_runner_environment_override', 'runner_environment': {'force_build': True}})
                self.assertEqual(forced['phases']['build']['effective']['acquisition']['mode'], 'dockerfile')
                self.assertEqual(forced['raw']['profile']['runner_environment']['force_build'], True)
        invalid = self.resolve({'docker_image': 'registry/original:v4'}, profile={
            'basis': 'explicit_original_runner_environment_override', 'runner_environment': {'force_build': 'true'}})
        self.assertTrue(any(item['field'] == 'profile.runner_environment.force_build' for item in invalid['unsupported']))

    def test_swe_missing_original_fields_require_explicit_our_profile(self):
        import scoring_contract as contracts
        resolver = getattr(contracts, 'resolve_execution_contract', None)
        self.assertTrue(callable(resolver), 'public execution contract resolver is missing')
        task = {'suite': 'swe-bench-verified', 'identity': 'swe-bench-verified:fixture', 'document': {}, 'source': {}}
        runner = contracts.load_runner_contract(task['suite'])
        unknown = resolver(task, None, runner)
        self.assertIsNone(unknown['phases']['agent']['effective']['timeout_sec'])
        self.assertTrue(any(item['field'] == 'profile' for item in unknown['unsupported']))
        profile = {'basis': 'our_explicit_experiment_profile_not_official_task_requirement', 'cpus': 4,
                   'memory_mb': 4096, 'storage_mb': 10240, 'network': 'none', 'agent_timeout_sec': 3600,
                   'verifier_timeout_sec': 900}
        actual = resolver(task, None, runner, profile=profile)
        self.assertEqual(actual['phases']['agent']['effective']['timeout_sec'], 3600)
        self.assertNotIn('cpus', actual['raw']['document'])
        self.assertEqual(actual['phases']['agent']['provenance']['resources']['basis'], profile['basis'])


if __name__ == "__main__":
    unittest.main()
