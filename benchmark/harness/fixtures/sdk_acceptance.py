"""Run protocol/SDK suites against the verified managed runtime, with no paid API."""
import json
import ast
from pathlib import Path
import os
import shutil
import subprocess
import tempfile
import signal
import re
import sys

from events import atomic_json
from verification import drain_group


def run_owned_suite(command, *, cwd, environment, log, timeout):
    with Path(log).open("wb") as stream:
        process = subprocess.Popen(command, cwd=cwd, stdout=stream, stderr=subprocess.STDOUT,
                                   env=environment, start_new_session=True)
        timed_out = False
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait(timeout=10)
        finally:
            drained = drain_group(process.pid)
    return dict(exit_code=process.returncode, timed_out=timed_out, process_group_drain=drained,
                passed=process.returncode == 0 and not timed_out and drained["drained"] and not drained["residual_detected"])


def acceptance(root, runtime, output):
    root, output = Path(root), Path(output)
    output.mkdir(parents=True, exist_ok=False)
    result = dict(system="pi-sdk", paid_model=False, native_recovery_qualified=False,
                  runtime_artifact_id=runtime["artifact_id"], runtime_manifest_sha256=runtime["manifest_sha256"],
                  status="failed", scope="real selected Pi SDK/HTTP/Goal protocol; native controller receipts in SDK contract tests are explicit fixtures")
    artifact = Path(runtime["artifact_dir"]) / "worker"
    try:
        with tempfile.TemporaryDirectory(prefix="pi-sdk-cohort-") as temporary:
            stage = Path(temporary)
            harness = stage / "benchmark/harness"
            pi = harness / "pi"
            pi.mkdir(parents=True)
            shutil.copytree(artifact / "dist", pi / "dist", symlinks=True)
            (pi / "node_modules").symlink_to(artifact / "node_modules", target_is_directory=True)
            shutil.copyfile(artifact / "package.json", pi / "package.json")
            shutil.copytree(root / "benchmark/harness/pi/test", pi / "test")
            shutil.copytree(root / "benchmark/harness/agentsfs", harness / "agentsfs",
                            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
            (harness / "node_modules").symlink_to(artifact / "node_modules", target_is_directory=True)
            (stage / "baseline").mkdir()
            (stage / "baseline/contextfs").symlink_to(root / "baseline/contextfs", target_is_directory=True)
            suites = [*sorted((pi / "test").glob("*.test.mjs")),
                      *sorted((harness / "agentsfs/tests").glob("*.test.mjs"))]
            if not suites:
                raise RuntimeError("selected SDK contract suites are absent from the curated source")
            environment = dict(os.environ, PI_TEST_RUNTIME_JSON=json.dumps(runtime))
            # Cross-language Node fixtures consume the verified first-party
            # source, which is intentionally not copied into the worker cohort.
            node_environment = dict(environment, PYTHONPATH=str((root / 'benchmark/harness').resolve()),
                AGENTSFS_TEST_PYTHON=sys.executable, PYTHONDONTWRITEBYTECODE='1')
            command = [runtime["worker_command"][0], "--test", *map(str, suites)]
            completed = run_owned_suite(command, cwd=pi, environment=node_environment, log=output / "sdk-tests.log", timeout=180)
            result.update(status="passed" if completed["passed"] else "failed", execution=completed,
                          suites=[str(path.relative_to(stage)) for path in suites], log=str(output / "sdk-tests.log"))
            actual_tests = root / "benchmark/harness/auditing/tests"
            selected = ("test_real_pi",)
            expected = sum(sum(isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test_")
                               for node in ast.walk(ast.parse((actual_tests / (name + ".py")).read_text()))) for name in selected)
            audit_log = output / "auditing-sdk-tests.log"
            audited = run_owned_suite([sys.executable, "-m", "unittest", "-v", *selected], cwd=actual_tests,
                                     environment=environment, log=audit_log, timeout=180)
            report = audit_log.read_text(errors="replace")
            count = re.search(r"Ran (\d+) tests?", report)
            actual_count = int(count.group(1)) if count else 0
            complete = audited["passed"] and expected > 0 and actual_count == expected and not re.search(r"\bskipped\b", report)
            result["auditing_sdk"] = dict(execution=audited, expected_tests=expected, actual_tests=actual_count,
                                          no_skips=not bool(re.search(r"\bskipped\b", report)), log=str(audit_log))
            if not complete:
                result["status"] = "failed"
            recorder_tests = root / "benchmark/harness/tests/sdk"
            recorder_expected = sum(sum(isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test_")
                                       for node in ast.walk(ast.parse(path.read_text()))) for path in recorder_tests.glob("test_*.py"))
            recorder_log = output / "production-sdk-tests.log"
            recorder = run_owned_suite([sys.executable, "-m", "unittest", "discover", "-s", str(recorder_tests), "-v"],
                cwd=root, environment=environment, log=recorder_log, timeout=120)
            recorder_report = recorder_log.read_text(errors="replace")
            recorder_count = re.search(r"Ran (\d+) tests?", recorder_report)
            recorder_actual = int(recorder_count.group(1)) if recorder_count else 0
            recorder_no_skips = not bool(re.search(r"\bskipped\b", recorder_report))
            result["production_python_sdk"] = dict(execution=recorder, expected_tests=recorder_expected,
                actual_tests=recorder_actual, no_skips=recorder_no_skips, log=str(recorder_log),
                suites=[path.name for path in sorted(recorder_tests.glob("test_*.py"))],
                scope="actual production Python SDK bridges; no native qualification")
            if not (recorder["passed"] and recorder_expected > 0 and recorder_actual == recorder_expected and recorder_no_skips):
                result["status"] = "failed"
    except Exception as error:
        result["error"] = str(error)
    atomic_json(output / "manifest.json", result)
    return result
