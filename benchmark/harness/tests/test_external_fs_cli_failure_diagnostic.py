"""Native CLI failure evidence only; no mount, model or benchmark execution."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'benchmark/harness'))
from auditing.environment import EnvironmentPlan, RedactedEvents
from methods.external_fs import ExternalFS, TIMELINE, recorded


class FileEvents:
    """Keep forwarded fields verbatim so implicit event filtering cannot hide leaks."""
    def __init__(self, path):
        self.path = path

    def emit(self, event, **fields):
        with self.path.open('a') as stream:
            stream.write(json.dumps(dict(event=event, **fields)) + '\n')


class FailedSave(ExternalFS):
    system, scope = 'fixture', 'checkpoint diagnostic fixture'

    def _save(self, identifier):
        if self.failure is not None:
            raise self.failure
        subprocess.run([sys.executable, '-c',
            "import sys; sys.stdout.write('MODEL_OUTPUT_MUST_NOT_BE_SAVED'); "
            "sys.stderr.write('native denied token=fixture-private-credential\\n' + 'x'*6000); "
            "sys.exit(17)"], check=True, capture_output=True, text=self.text_mode)


class CheckpointCLIDiagnostics(unittest.TestCase):
    def fixture(self, *, environment=True):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        directory = Path(temporary.name)
        events = FileEvents(directory/'events.jsonl')
        if environment:
            events = RedactedEvents(events, EnvironmentPlan({}, {}, {}, ('fixture-private-credential',)))
        driver = FailedSave(ROOT, directory/'native', events)
        driver.workspace = directory/'workspace'
        driver.workspace.mkdir()
        driver.failure, driver.text_mode = None, True
        return driver, directory

    def test_cli_failure_retains_redacted_bounded_stderr_before_timeline_write(self):
        for text_mode in (True, False):
            with self.subTest(text_mode=text_mode):
                driver, directory = self.fixture()
                driver.text_mode = text_mode
                with self.assertRaises(subprocess.CalledProcessError) as caught:
                    driver.checkpoint('failed')
                self.assertEqual(caught.exception.returncode, 17)
                self.assertEqual(driver.points, {})
                self.assertFalse((driver.output/'native-checkpoints.json').exists())
                row = driver.timeline[-1]
                self.assertEqual(row['event'], 'external-native-fenced')
                self.assertTrue(row['uncertain_outcome'])
                self.assertEqual(row.get('native_cli_returncode'), 17)
                self.assertTrue(row['native_cli_stderr'].startswith('native denied token=[REDACTED]\n'))
                self.assertLessEqual(len(row['native_cli_stderr']), 2000)
                # The open run's timeline on disk is its append journal.
                for path in (driver.output/'native-schedule-timeline.jsonl', directory/'events.jsonl'):
                    saved = path.read_text()
                    self.assertNotIn('fixture-private-credential', saved)
                    self.assertNotIn('MODEL_OUTPUT_MUST_NOT_BE_SAVED', saved)
                self.assertEqual(recorded(driver.output, TIMELINE)[-1], row)
                forwarded = json.loads((directory/'events.jsonl').read_text().splitlines()[-1])
                self.assertEqual(forwarded['native_cli_stderr'], row['native_cli_stderr'])
                self.assertNotIn('fixture-private-credential', driver.fenced)
                with self.assertRaisesRegex(RuntimeError, 'fenced'):
                    driver.checkpoint('later')

    def test_cli_stderr_is_not_published_without_the_environment_redactor(self):
        driver, _ = self.fixture(environment=False)
        with self.assertRaises(subprocess.CalledProcessError):
            driver.checkpoint('failed')
        row = driver.timeline[-1]
        self.assertEqual(row.get('native_cli_returncode'), 17)
        self.assertNotIn('native_cli_stderr', row)
        self.assertNotIn('fixture-private-credential', (driver.output/'native-schedule-timeline.jsonl').read_text())

    def test_redaction_precedes_truncation_so_boundary_cannot_expose_a_secret_prefix(self):
        driver, _ = self.fixture()
        driver.failure = subprocess.CalledProcessError(9, ['native-cli'],
            stderr='x'*1990 + 'fixture-private-credential' + 'tail')
        with self.assertRaises(subprocess.CalledProcessError):
            driver.checkpoint('failed')
        self.assertEqual(driver.timeline[-1]['native_cli_stderr'], 'x'*1990 + '[REDACTED]')

    def test_non_cli_failure_keeps_original_exception_fence_and_uncertain_event(self):
        driver, _ = self.fixture()
        failure = RuntimeError('native save remains uncertain')
        driver.failure = failure
        with self.assertRaises(RuntimeError) as caught:
            driver.checkpoint('failed')
        self.assertIs(caught.exception, failure)
        self.assertEqual(driver.fenced, 'native save remains uncertain')
        row = driver.timeline[-1]
        self.assertEqual(row['error'], 'native save remains uncertain')
        self.assertTrue(row['uncertain_outcome'])
        self.assertNotIn('native_cli_returncode', row)
        self.assertNotIn('native_cli_stderr', row)


if __name__ == '__main__':
    unittest.main()
