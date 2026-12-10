"""A row stop ends the prompt wait when Pi cannot settle.
The row disk filled during a BranchFS save: the save failed (ENOSPC) and fenced the run, the storage
guard tripped, and the Pi controller could no longer answer the prompt, so the harness waited for
the agent deadline. The mailbox wait now ends on the row's own stop after a bounded grace, while a
Pi that settles within the grace still gives the ordinary result."""
import json
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest

HARNESS = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(HARNESS))
from events import atomic_json
from methods.container_worker import ContainerWorker
from methods.crab import Crab


class RowStopWaitTests(unittest.TestCase):
    def worker(self, cls, directory):
        control = Path(directory) / 'control'
        (control / 'inbox').mkdir(parents=True)
        (control / 'outbox').mkdir()
        worker = object.__new__(cls)
        worker.control, worker.epoch = control, 0
        worker._check_prompt_owner = lambda: None
        return worker

    def test_the_prompt_wait_ends_on_a_row_stop_after_the_grace(self):
        from storage_guard import RowStopped
        for cls in (ContainerWorker, Crab):
            with self.subTest(worker=cls.__name__), tempfile.TemporaryDirectory() as directory:
                worker = self.worker(cls, directory)
                stops = []
                timer = threading.Timer(.1, lambda: stops.append('storage_exhausted'))
                timer.start()
                started = time.monotonic()
                with self.assertRaises(RowStopped) as raised:
                    worker.call('prompt', {'text': 'public'}, timeout=5, stop_when=lambda: stops[-1] if stops else None,
                                stop_grace_s=.3)
                timer.join()
                self.assertEqual(raised.exception.status, 'storage_exhausted')
                self.assertGreaterEqual(time.monotonic() - started, .4)
                self.assertLess(time.monotonic() - started, 3)

    def test_pi_settling_within_the_grace_is_still_its_result(self):
        for cls in (ContainerWorker, Crab):
            with self.subTest(worker=cls.__name__), tempfile.TemporaryDirectory() as directory:
                worker = self.worker(cls, directory)
                def answer():
                    deadline = time.monotonic() + 3
                    # Only the published request: atomic_json's temporary file is renamed away.
                    while time.monotonic() < deadline and not any((worker.control / 'inbox').glob('*.json')):
                        time.sleep(.01)
                    path = next((worker.control / 'inbox').glob('*.json'))
                    request = json.loads(path.read_text())
                    time.sleep(.2)
                    atomic_json(worker.control / 'outbox' / path.name, dict(id=request['id'], epoch=0, ok=True,
                                                                            result=dict(settled=True)))
                thread = threading.Thread(target=answer, daemon=True)
                thread.start()
                self.assertEqual(worker.call('prompt', {'text': 'public'}, timeout=5,
                                             stop_when=lambda: 'native_checkpoint_failed', stop_grace_s=5),
                                 dict(settled=True))
                thread.join(timeout=5)


if __name__ == '__main__':
    unittest.main()
