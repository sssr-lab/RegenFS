"""The trial entry: every trial runs under the audited common controller."""
from __future__ import annotations

from goal import Budget


def run_trial(root, spec, runtime, output, budget=None, *, prompt_hook=None, logging_command="run"):
    # A Goal row has its LLM verifier; a W4 script row has no verifier but the
    # same audited controller.
    if not (spec.get("goal_capture", {}).get("enabled") or spec.get("model", {}).get("script")):
        raise ValueError("a trial needs goal_capture (Goal row) or a model script (W4 row); "
                         "the audited controller is the only runner")
    from audited_runner import run_trial as audited_trial
    return audited_trial(root, spec, runtime, output, budget or Budget(), prompt_hook=prompt_hook, logging_command=logging_command)
