"""Actual SDK tests require the caller's verified managed runtime receipt."""
import json
import os
from pathlib import Path
import unittest


def selected_runtime(harness):
    receipt = os.environ.get("PI_TEST_RUNTIME_JSON")
    if not receipt:
        raise unittest.SkipTest("PI_TEST_RUNTIME_JSON absent; run common managed SDK integration explicitly")
    selected = json.loads(receipt)
    from runtime_setup import inspect_runtime
    actual = inspect_runtime(Path(harness).parents[1])
    fields = ("ready", "artifact_id", "manifest_sha256", "artifact_dir", "worker_command", "goal_extension_path", "platform")
    if actual.get("ready") is not True or any(selected.get(field) != actual.get(field) for field in fields):
        raise RuntimeError("PI_TEST_RUNTIME_JSON does not match the verified managed runtime")
    return actual
