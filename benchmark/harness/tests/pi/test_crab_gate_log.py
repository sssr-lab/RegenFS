"""CRAB rollback pairing reads the SDK's response-gate records; the engine logs at INFO."""
import logging
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from methods.crab_daemon import GATE_LOGGER, GATE_MESSAGES, install_gate_log
from methods.crab_gate import collect, latest_armed, request_released
from native_environment import daemon_command
from registered_recovery import enabled as recovery_enabled

REPOSITORY = Path(__file__).resolve().parents[4]
ARMED = "Armed response gate: sandbox_id=%s request_id=%s generation=%s"
RELEASED = "Released pending response gate: sandbox_id=%s request_id=%s generation=%s"
WAITING = "Waiting for response gate release: sandbox_id=%s generation=%s timeout=%s"
FINISHED = "Finished waiting for response gate: sandbox_id=%s generation=%s released=%s"
# The registered point's native manifest as the SDK writes it for a request-window checkpoint.
MANIFEST = dict(checkpoint_id="ckpt-1", metadata=dict(reason="llm_request_window_available", captures_inflight_llm=True,
                                                      captured_request_id="request-1", captured_request_generation=7))


class CrabGateLog(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        for name in ("", "crab", GATE_LOGGER):
            logger = logging.getLogger(name)
            saved = (logger.level, list(logger.handlers), list(logger.filters), logger.propagate)
            self.addCleanup(self.restore, logger, saved)
        # The owned daemon: basicConfig(INFO) on stderr, which is the daemon log;
        # the engine then sets "crab" to its configured INFO with its own file.
        self.daemon_log, self.engine_log = self.directory / "daemon.log", self.directory / "engine.log"
        root = logging.getLogger()
        root.handlers, root.filters = [], []
        root.addHandler(logging.FileHandler(self.daemon_log))
        root.setLevel(logging.INFO)
        engine = logging.FileHandler(self.engine_log)
        engine.setLevel(logging.INFO)
        crab = logging.getLogger("crab")
        crab.handlers, crab.filters = [engine], []
        crab.setLevel(logging.INFO)
        gate = logging.getLogger(GATE_LOGGER)
        gate.handlers, gate.filters = [], []
        gate.setLevel(logging.NOTSET)

    @staticmethod
    def restore(logger, saved):
        for handler in logger.handlers:
            if handler not in saved[1]:
                handler.close()
        logger.level, logger.handlers, logger.filters, logger.propagate = saved[0], saved[1], saved[2], saved[3]

    def interceptor_records(self):
        log = logging.getLogger(GATE_LOGGER)
        log.debug(ARMED, "sandbox-a", "request-1", 7)
        log.debug("Intercepting request start: request_id=%s sandbox_id=%s", "request-1", "sandbox-a")
        log.debug("Intercepted request response of request_id=request-1: (200, [], b'model response body')")
        log.debug(WAITING, "sandbox-a", 7, None)
        log.debug(RELEASED, "sandbox-a", "request-1", 7)
        log.debug(FINISHED, "sandbox-a", 7, True)
        log.info("Response-ready callback registered")
        for handler in logging.getLogger().handlers + logging.getLogger("crab").handlers:
            handler.flush()
        return [self.daemon_log, self.engine_log]

    def test_gate_records_reach_the_daemon_log_while_the_engine_log_stays_info(self):
        install_gate_log()
        paths = self.interceptor_records()
        daemon, engine = self.daemon_log.read_text(), self.engine_log.read_text()
        self.assertIn("Armed response gate: sandbox_id=sandbox-a request_id=request-1 generation=7", daemon)
        self.assertIn("Released pending response gate: sandbox_id=sandbox-a request_id=request-1 generation=7", daemon)
        self.assertNotIn("Intercepting request start", daemon)
        self.assertNotIn("model response body", daemon)
        self.assertIn("Response-ready callback registered", daemon)
        self.assertNotIn("response gate", engine)
        self.assertIn("Response-ready callback registered", engine)
        self.assertEqual(latest_armed(paths, {}, "sandbox-a"), dict(generation=7, request_id="request-1"))
        self.assertTrue(request_released(paths, {}, "sandbox-a", "request-1", 7))
        # The registered rollback's prefix check (crab_recovery.validate_prefix): the 
        # 394c934 pilot let only the arm and release through and stopped here.
        gate = collect(paths, {}, "sandbox-a", MANIFEST)
        self.assertTrue(gate["qualified"], gate.get("error"))
        pair = gate["matching_wait_release_pairs"][0]
        self.assertEqual({pair[k]["source"] for k in ("armed", "wait_started", "wait_finished")}, {str(self.daemon_log)})

    def test_without_the_gate_log_an_info_engine_leaves_no_pairing_witness(self):
        # The A/B rows: every CRAB rollback became not_triggered.
        paths = self.interceptor_records()
        with self.assertRaisesRegex(RuntimeError, "without a scoped native gate arm log"):
            latest_armed(paths, {}, "sandbox-a")
        self.assertFalse(request_released(paths, {}, "sandbox-a", "request-1", 7))
        self.assertFalse(collect(paths, {}, "sandbox-a", MANIFEST)["qualified"])

    def test_gate_messages_are_the_pinned_sdk_format_strings(self):
        source = REPOSITORY / "baseline/crab/crab/interceptor.py"
        if not source.is_file():
            self.skipTest("CRAB submodule not initialized")
        text = source.read_text()
        self.assertEqual(GATE_MESSAGES, {ARMED, WAITING, FINISHED, RELEASED})
        for message in GATE_MESSAGES:
            self.assertIn('"%s"' % message, text)
            # Still DEBUG in the pin: the reason the daemon must let them through.
            line = text.index('"%s"' % message)
            self.assertTrue(text[:line].rstrip().endswith("logger.debug("))

    def test_only_rows_that_roll_back_start_the_daemon_with_the_gate_log(self):
        self.assertTrue(recovery_enabled(dict(recovery=dict(enabled=True))))
        self.assertTrue(recovery_enabled(dict(recovery=dict(selection=dict(kind="seeded")))))
        self.assertFalse(recovery_enabled(dict(recovery=dict(enabled=True), evaluation=dict(purpose="timing"))))
        self.assertFalse(recovery_enabled(dict(recovery=dict(enabled=False))))
        self.assertFalse(recovery_enabled({}))
        environment = dict(daemon_python="/usr/bin/python3", engine_config="/run/engine.json")
        self.assertEqual(daemon_command(environment, "/run/crab.sock", gate_log=True)[-1], "--gate-log")
        self.assertNotIn("--gate-log", daemon_command(environment, "/run/crab.sock"))
        self.assertNotIn("--gate-log", daemon_command(environment, "/run/crab.sock", checkpoint_storage_config="/run/s.json"))


if __name__ == "__main__":
    unittest.main()
