"""Local process/receipt contracts, without SSH or native checkpoint claims."""
import base64
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch


HARNESS = Path(__file__).resolve().parents[1]
ROOT = HARNESS.parents[1]
SPEC = importlib.util.spec_from_file_location("detached_jobs_under_test", HARNESS / "detached_jobs.py")
jobs = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(jobs)
PYTHON = str(Path(sys.executable).resolve())


class RemoteJobsTests(unittest.TestCase):
    def setUp(self):
        cache = ROOT / "benchmark/.cache/detached-jobs-tests"
        cache.mkdir(parents=True, exist_ok=True)
        self.temporary = tempfile.TemporaryDirectory(prefix="owned-", dir=cache)
        self.base = Path(self.temporary.name).resolve()
        self.workspace = self.base / "workspace"
        self.workspace.mkdir()
        self.job_root = self.base / "jobs"
        self.source_manifest = self.base / "source.json"
        self.source_manifest.write_text('{"source": "fixture-only"}\n')
        self.runtime_manifest = self.base / "runtime.json"
        self.runtime_manifest.write_text('{"artifact_id": "fixture-artifact"}\n')
        self.environment = {"PATH": "/usr/bin:/bin", "HOME": str(self.base), "LC_ALL": "C"}
        self.references = []

    def tearDown(self):
        for ref in self.references:
            current = jobs.wait(ref, timeout_s=8, poll_s=.05)
            self.assertNotIn(current["state"], {"running", "starting", "orphaned_running"})
        self.temporary.cleanup()

    def request(self, code="print('done')", *, output="trial", env_names=()):
        return {
            "argv": [PYTHON, "-c", code],
            "cwd": str(self.workspace),
            "workspace": str(self.workspace),
            "output_dir": str(self.base / output),
            "source_manifest": {"path": str(self.source_manifest), "sha256": jobs.file_digest(self.source_manifest)},
            "runtime_manifest": {"path": str(self.runtime_manifest), "sha256": jobs.file_digest(self.runtime_manifest)},
            "runtime_artifact_id": "fixture-artifact",
            "env_names": list(env_names),
            "profile": "linux" if sys.platform == "linux" else "posix-development",
        }

    def submit(self, request=None, *, key="fixture-1", environment=None):
        result = jobs.submit(self.job_root, key, request or self.request(),
                             environment=self.environment if environment is None else environment)
        self.references.append(result["reference"])
        return result

    def finished(self, result):
        final = jobs.wait(result["reference"], timeout_s=8, poll_s=.025)
        self.assertEqual(final["state"], "exited", final)
        return final

    def log(self, ref, stream="stdout"):
        return base64.b64decode(jobs.tail(ref, stream=stream)["data_base64"])

    def test_real_exit_receipt_and_read_only_reattach(self):
        result = self.submit(self.request("import sys; print('out'); print('err', file=sys.stderr); sys.exit(3)"))
        final = self.finished(result)
        self.assertEqual(final["exit_code"], 3)
        self.assertEqual(self.log(result["reference"]), b"out\n")
        self.assertEqual(self.log(result["reference"], "stderr"), b"err\n")
        self.assertEqual(final["binding"]["executable_sha256"], jobs.file_digest(PYTHON))
        directory = self.job_root / result["reference"]["job_id"]
        started = json.loads((directory / "started.json").read_text())
        for name in ("process", "supervisor"):
            self.assertGreater(started[name]["pid"], 0)
            self.assertTrue(started[name]["start_identity"])
            self.assertEqual(final[name], started[name])
        before = {path.name: path.stat().st_mtime_ns for path in directory.iterdir()}
        looked_up = jobs.lookup(self.job_root, "fixture-1")
        self.assertEqual(looked_up["reference"], result["reference"])
        self.assertEqual(jobs.status(result["reference"])["exit_code"], 3)
        cursor = jobs.tail(result["reference"], offset=1, maximum=1)
        self.assertEqual(base64.b64decode(cursor["data_base64"]), b"u")
        self.assertEqual(cursor["next_offset"], 2)
        self.assertEqual(before, {path.name: path.stat().st_mtime_ns for path in directory.iterdir()})

    def test_same_key_never_relaunches_even_after_trial_output_exists(self):
        code = "from pathlib import Path; p=Path('../trial'); p.mkdir(); (p/'count').write_text('one')"
        request = self.request(code)
        first = self.submit(request)
        self.finished(first)
        again = self.submit(request)
        self.assertTrue(again["duplicate"])
        self.assertEqual(first["reference"], again["reference"])
        self.assertEqual((self.base / "trial/count").read_text(), "one")
        with self.assertRaisesRegex(ValueError, "different command/source/artifact"):
            self.submit(self.request("print('different')"))

    def test_different_key_cannot_reuse_reserved_trial_output(self):
        first = self.submit(self.request("import time; time.sleep(.3); print('first')"))
        with self.assertRaises(FileExistsError):
            self.submit(self.request("print('must not start')"), key="fixture-2")
        second = jobs.lookup(self.job_root, "fixture-2")
        self.assertEqual(second["status"]["state"], "submission_failed")
        self.assertFalse((self.job_root / second["reference"]["job_id"] / "started.json").exists())
        self.finished(first)

    def test_existing_output_is_preserved_and_failure_receipt_retained(self):
        output = self.base / "trial"
        output.mkdir()
        (output / "evidence").write_text("retain")
        with self.assertRaises(FileExistsError):
            self.submit()
        current = jobs.lookup(self.job_root, "fixture-1")["status"]
        self.assertEqual(current["state"], "submission_failed")
        self.assertEqual((output / "evidence").read_text(), "retain")

    def test_durable_uncertain_intent_cannot_be_retried_as_another_launch(self):
        root = jobs.owned_root(self.job_root, create=True)
        request = self.request("raise RuntimeError('must not run')")
        binding, _, _ = jobs.validate_request(request, root, self.environment)
        directory = root / ("job-" + jobs.digest(b"interrupted"))
        directory.mkdir(mode=0o700)
        jobs.atomic_json(directory / "intent.json", {"job_id": directory.name, "binding": binding})
        result = jobs.submit(root, "interrupted", request, environment=self.environment)
        self.assertTrue(result["duplicate"])
        self.assertEqual(result["status"]["state"], "submission_uncertain")
        self.assertEqual(jobs.lookup(root, "interrupted")["status"]["state"], "submission_uncertain")
        self.assertEqual(jobs.wait(result["reference"], timeout_s=.03, poll_s=.01)["state"], "submission_uncertain")
        self.assertFalse((directory / "supervisor.json").exists())

    def test_partial_directory_without_intent_fails_closed(self):
        root = jobs.owned_root(self.job_root, create=True)
        directory = root / ("job-" + jobs.digest(b"interrupted"))
        directory.mkdir(mode=0o700)
        self.assertEqual(jobs.lookup(root, "interrupted")["state"], "submission_uncertain")
        with self.assertRaisesRegex(RuntimeError, "do not relaunch"):
            jobs.submit(root, "interrupted", self.request(), environment=self.environment)
        missing_root = self.base / "missing"
        self.assertEqual(jobs.lookup(missing_root, "interrupted")["state"], "not_found")
        self.assertFalse(missing_root.exists())

    def test_known_credential_aliases_are_redacted_across_log_chunks(self):
        secret = "fixture-private-value-123456789"
        environment = {**self.environment, "MODEL_API_KEY": secret, "PLAIN_ALIAS": secret, "UNSELECTED": "not inherited"}
        code = ("import os,time,sys; v=os.environ['PLAIN_ALIAS']; "
                "sys.stdout.write(v[:8]); sys.stdout.flush(); time.sleep(.05); "
                "sys.stdout.write(v[8:]+'\\n'); sys.stdout.flush(); "
                "print(v,file=sys.stderr); print('UNSELECTED' in os.environ)")
        result = self.submit(self.request(code, env_names=["PLAIN_ALIAS"]), environment=environment)
        self.finished(result)
        self.assertEqual(self.log(result["reference"]), b"[REDACTED]\nFalse\n")
        self.assertEqual(self.log(result["reference"], "stderr"), b"[REDACTED]\n")
        for path in self.job_root.rglob("*"):
            if path.is_file():
                self.assertNotIn(secret.encode(), path.read_bytes(), path)
        self.assertEqual(environment["PLAIN_ALIAS"], secret)
        self.assertNotIn("PLAIN_ALIAS", os.environ)

    def test_credentials_and_environment_values_are_not_accepted_in_requests(self):
        root = jobs.owned_root(self.job_root, create=True)
        environment = {**self.environment, "MODEL_API_KEY": "fixture-private-value-123456789"}
        variants = [
            {**self.request(), "env": {"API_KEY": "untrusted"}},
            {**self.request(), "argv": [PYTHON, "--api-key=anything"]},
            {**self.request(), "argv": [PYTHON, "-c", "print('fixture-private-value-123456789')"]},
            {**self.request(), "argv": [PYTHON, "--url=https://u:p@example.invalid"]},
            {**self.request(), "env_names": ["MISSING_KEY"]},
        ]
        for request in variants:
            with self.subTest(request_keys=sorted(request)):
                with self.assertRaises(ValueError):
                    jobs.validate_request(request, root, environment)
        with self.assertRaisesRegex(ValueError, "credential material"):
            jobs.submit(root, environment["MODEL_API_KEY"], self.request(), environment=environment)

    def test_explicit_secret_name_protects_alias_without_sensitive_name(self):
        secret = "selected-alias-private-fixture-123456789"
        request = self.request("import os; print(os.environ['PLAIN_ALIAS'])", env_names=["PLAIN_ALIAS"])
        request["secret_env_names"] = ["PLAIN_ALIAS"]
        result = self.submit(request, environment={**self.environment, "PLAIN_ALIAS": secret})
        self.finished(result)
        self.assertEqual(self.log(result["reference"]), b"[REDACTED]\n")
        self.assertEqual(jobs.status(result["reference"])["binding"]["secret_env_names"], ["PLAIN_ALIAS"])

    def test_source_runtime_and_reference_bindings_are_checked(self):
        root = jobs.owned_root(self.job_root, create=True)
        for field in ("source_manifest", "runtime_manifest"):
            request = self.request()
            request[field]["sha256"] = "0" * 64
            with self.assertRaisesRegex(ValueError, "fingerprint mismatch"):
                jobs.validate_request(request, root, self.environment)
        request = {**self.request(), "runtime_artifact_id": "another-artifact"}
        with self.assertRaisesRegex(ValueError, "does not match its manifest"):
            jobs.validate_request(request, root, self.environment)
        result = self.submit()
        self.finished(result)
        with self.assertRaisesRegex(ValueError, "fingerprint mismatch"):
            jobs.status({**result["reference"], "intent_sha256": "0" * 64})

    def test_changed_source_between_intent_and_launch_cannot_start_trial(self):
        root = jobs.owned_root(self.job_root, create=True)
        binding, environment, secrets = jobs.validate_request(self.request(), root, self.environment)
        directory = root / ("job-" + jobs.digest(b"changed-source"))
        directory.mkdir(mode=0o700)
        intent = {"job_id": directory.name, "binding": binding}
        jobs.atomic_json(directory / "intent.json", intent)
        self.source_manifest.write_text("changed")
        jobs.supervise(directory, intent, environment, secrets)
        current = jobs.status(jobs.reference(root, directory))
        self.assertEqual(current["state"], "launch_failed")
        self.assertEqual(current["error_type"], "ValueError")
        self.assertFalse((directory / "started.json").exists())

    def test_unrelated_or_shared_root_and_workspace_receipts_are_rejected(self):
        self.job_root.mkdir(mode=0o700)
        (self.job_root / ".owner-unrelated").write_text("do not adopt")
        with self.assertRaisesRegex(ValueError, "unrelated"):
            jobs.owned_root(self.job_root, create=True)
        root = jobs.owned_root(self.base / "owned", create=True)
        with self.assertRaisesRegex(ValueError, "outside the task workspace"):
            jobs.validate_request({**self.request(), "workspace": str(self.base)}, root, self.environment)
        root.chmod(0o755)
        with self.assertRaisesRegex(ValueError, "private"):
            jobs.owned_root(root)

    def test_pid_reuse_or_dead_identity_is_not_reported_as_live(self):
        identity = jobs.process_identity(os.getpid(), self.request()["profile"])
        self.assertTrue(jobs.alive(identity, self.request()["profile"]))
        self.assertFalse(jobs.alive({**identity, "start_identity": "different-start"}, self.request()["profile"]))
        with patch.object(jobs, "process_identity", return_value={**identity, "state": "Z"}):
            self.assertFalse(jobs.alive(identity, self.request()["profile"]))

    def test_atomic_exit_published_during_liveness_check_wins_over_unknown(self):
        root = jobs.owned_root(self.job_root, create=True)
        binding, _, _ = jobs.validate_request(self.request(), root, self.environment)
        directory = root / ("job-" + jobs.digest(b"completion-race"))
        directory.mkdir(mode=0o700)
        jobs.atomic_json(directory / "intent.json", {"job_id": directory.name, "binding": binding})
        identity = {"pid": 123, "start_identity": "recorded-start", "boot_id": "recorded-boot"}
        jobs.atomic_json(directory / "started.json", {"supervisor": identity, "process": identity, "started_ns": 1})

        def finish_during_observation(*_args):
            jobs.atomic_json(directory / "exit.json", {"state": "exited", "exit_code": 0, "finished_ns": 2})
            return False

        with patch.object(jobs, "alive", side_effect=finish_during_observation):
            current = jobs.status(jobs.reference(root, directory))
        self.assertEqual(current["state"], "exited")
        self.assertEqual(current["exit_code"], 0)
        self.assertEqual(current["process"], identity)

    def test_detached_job_survives_loss_of_owned_submitter_process(self):
        request = self.request("import time; time.sleep(.4); print('survived')")
        request_file = self.base / "request.json"
        request_file.write_text(json.dumps(request))
        script = (
            "import json,sys,time; sys.path.insert(0,sys.argv[1]); import detached_jobs; "
            "result=detached_jobs.submit(sys.argv[2],'lost-channel',json.load(open(sys.argv[3]))); "
            "print(json.dumps(result),flush=True); time.sleep(15)"
        )
        submitter = subprocess.Popen([PYTHON, "-c", script, str(HARNESS), str(self.job_root), str(request_file)],
                                     env=self.environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            result = json.loads(submitter.stdout.readline())
            self.references.append(result["reference"])
            submitter.kill()  # Only this exact test-owned process, never a name scan.
            submitter.wait(timeout=3)
            final = self.finished(result)
            self.assertEqual(final["exit_code"], 0)
            self.assertEqual(self.log(result["reference"]), b"survived\n")
            self.assertEqual(jobs.lookup(self.job_root, "lost-channel")["reference"], result["reference"])
        finally:
            if submitter.poll() is None:
                submitter.kill()
                submitter.wait(timeout=3)
            submitter.stdout.close()
            submitter.stderr.close()

    def test_concurrent_same_key_submissions_launch_exactly_once(self):
        jobs.owned_root(self.job_root, create=True)
        request = self.request("from pathlib import Path; import time; p=Path('../trial'); "
                               "p.mkdir(); (p/'count').write_text('one'); time.sleep(.1)")
        request_file = self.base / "request.json"
        request_file.write_text(json.dumps(request))
        command = [PYTHON, str(HARNESS / "detached_jobs.py"), "submit", "--root", str(self.job_root),
                   "--key", "concurrent", "--request", str(request_file)]
        submitters = [subprocess.Popen(command, env=self.environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                      for _ in range(2)]
        results = []
        for submitter in submitters:
            stdout, stderr = submitter.communicate(timeout=5)
            self.assertEqual(submitter.returncode, 0, stderr)
            results.append(json.loads(stdout))
        self.references.append(results[0]["reference"])
        self.assertEqual(results[0]["reference"], results[1]["reference"])
        self.assertEqual(sorted(result["duplicate"] for result in results), [False, True])
        self.finished(results[0])
        self.assertEqual((self.base / "trial/count").read_text(), "one")


if __name__ == "__main__":
    unittest.main()
