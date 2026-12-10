"""No-paid acceptance of the actual common Docker/gate/GoalAuditor controller."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import json
import os
from pathlib import Path
import threading
import uuid

from events import atomic_json
from fixtures.scripted_provider import ScriptedProvider, goal_script
from goal import Budget
from runner import run_trial
from auditing import pi_transcript

FEEDBACK = "Read the original task and correct answer.txt."
REBUTTAL = "I disagree with the earlier assessment: the current answer.txt contains the requested output. Reassess the current evidence."
MISTAKEN_FEEDBACK = "answer.txt is missing the requested output."
REBUTTAL_ONLY = "The earlier verdict is mistaken: answer.txt already contains exactly correct followed by newline. No workspace edit is needed."
CONTROLS = {
    "true-stop": dict(contents=("correct\n",), agent_requests=4, audits=1, status="verified"),
    "false-then-true": dict(contents=("wrong\n", "correct\n"), agent_requests=7, audits=2, status="verified"),
    "all-false-limit": dict(contents=("wrong\n", "still wrong\n"), agent_requests=7, audits=2, status="incomplete"),
    "malformed": dict(contents=("correct\n",), agent_requests=4, audits=1, status="audit_error"),
    "http-failure": dict(contents=("correct\n",), agent_requests=4, audits=1, status="audit_error"),
    "budget-no-next-request": dict(contents=("wrong\n", "correct\n"), agent_requests=4, audits=1, status="budget_exhausted"),
    "agent-exhausted-final-audit": dict(contents=("correct\n",), agent_requests=2, audits=1, status="budget_exhausted", max_agent_requests=2),
    "rebuttal-only": dict(contents=("correct\n", "correct\n"), agent_requests=6, audits=2, status="verified"),
    "wall-deadline-final-audit": dict(contents=("correct\n",), agent_requests=3, audits=1,
        status="budget_exhausted", wall_seconds=60, expected_agent_charge=84),
}


def audit_evidence_receipt(evidence, instruction, task_identity, round_index, *, expected_content=None,
                           require_write=True, latest_text=REBUTTAL, previous_feedback=FEEDBACK):
    """Reject an auditor fixture call without the actual public artifact chain."""
    if round_index not in (0, 1):
        raise ValueError("fixture permits exactly two public audit rounds")
    if evidence.get("goal") != instruction or evidence.get("task_identity") != task_identity:
        raise ValueError("auditor transport changed the original instruction or task identity")
    content = expected_content if expected_content is not None else ("wrong\n" if round_index == 0 else "correct\n")
    digest = hashlib.sha256(content.encode()).hexdigest()
    excerpt = evidence.get("changed_file_contents", {}).get("answer.txt", {})
    entry = evidence.get("workspace_changes", {}).get("answer.txt", {}).get("after", {})
    if (excerpt.get("text") != content or excerpt.get("truncated") is not False or
            entry.get("type") != "file" or entry.get("sha256") != digest):
        raise ValueError("public evidence lacks the declared round's actual answer.txt contents and hash")
    if evidence.get("source_integrity", {}).get("instruction_sha256") != hashlib.sha256(instruction.encode()).hexdigest():
        raise ValueError("public evidence instruction source hash does not match the original task")
    writes = [row for row in evidence.get("native_transcript", [])
              if row.get("event_type") == "tool_end" and row.get("tool") == "write" and
              row.get("arguments", {}).get("path") == "answer.txt" and
              row.get("arguments", {}).get("content") == content and
              row.get("result", {}).get("isError") is False and not row.get("error")]
    if require_write and not writes:
        raise ValueError("public evidence lacks a successful real-Pi write tool receipt for this answer")
    if not require_write and any(row.get("event_type") == "tool_end" and row.get("tool") in ("write", "edit", "bash")
                                 for row in evidence.get("native_transcript", [])):
        raise ValueError("rebuttal-only fixture unexpectedly executed a workspace tool")
    if round_index:
        if (evidence.get("latestAssistantText") != latest_text or
                evidence.get("previous_verdict") != dict(achieved=False, feedback=previous_feedback)):
            raise ValueError("second verifier request lacks the complete latest rebuttal and exact prior feedback")
    elif evidence.get("previous_verdict") is not None:
        raise ValueError("first verifier request unexpectedly carries a prior verdict")
    return dict(round_index=round_index, answer_sha256=digest,
                instruction_sha256=hashlib.sha256(instruction.encode()).hexdigest(),
                successful_write_receipts=len(writes), achieved=content == "correct\n",
                latest_rebuttal_and_prior_feedback_verified=bool(round_index))


def credential_boundary(records, command):
    rows, _ = pi_transcript(records)
    matches = [row for row in rows if row.get("event_type") == "tool_end" and row.get("tool") == "bash" and
               row.get("arguments", {}).get("command") == command and row.get("result", {}).get("details", {}).get("exitCode") == 0 and
               row.get("result", {}).get("isError") is not True]
    return dict(qualified=bool(matches), status="verified" if matches else "unverified",
                authority="actual real-Pi Bash tool_execution_end structured exit receipt",
                source_events=[row["source_event_sha256"] for row in matches],
                scope="fixture model/auditor key, URL and alias variable names absent from the task environment")


def feedback_request_receipt(request, instruction, feedback):
    users = [row for row in request.get("messages", []) if row.get("role") == "user"]
    content = users[-1].get("content") if users else None
    text = (content if isinstance(content, str) else
            "".join(block["text"] for block in content if isinstance(block, dict) and block.get("type") == "text")
            if isinstance(content, list) else "")
    return dict(qualified=instruction in text and feedback in text,
                latest_user_prompt_sha256=hashlib.sha256(text.encode()).hexdigest(),
                authority="latest actual HTTP user message, excluding earlier task/session/tool history")


def acceptance(root, runtime, output, config, runtime_profile="native"):
    control = config.get("verifier_control", "false-then-true")
    case = CONTROLS[control]
    fixture_feedback = MISTAKEN_FEEDBACK if control == "rebuttal-only" else FEEDBACK
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    source = output / "source"
    source.mkdir()
    instruction = "Write answer.txt containing exactly correct followed by newline.\n"
    document = output / "original-task.md"
    document.write_text(instruction)
    suffix = uuid.uuid4().hex.upper()
    names = dict(agent="PI_FIXTURE_MODEL_KEY_" + suffix, auditor="PI_FIXTURE_AUDIT_KEY_" + suffix,
                 endpoint="PI_FIXTURE_AUDIT_URL_" + suffix, alias="PI_FIXTURE_ALIAS_" + suffix)
    values = {names["agent"]: "fixture-model-" + suffix, names["auditor"]: "fixture-audit-" + suffix,
              names["alias"]: "fixture-audit-" + suffix}
    if any(name in os.environ for name in [*values, names["endpoint"]]):
        raise RuntimeError("fresh fixture environment identity unexpectedly already exists")
    audits = []
    audit_receipts = []
    errors = []
    task_identity = dict(suite="pi-common-fixture", task_id="bounded-public-audit")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_POST(self):
            try:
                payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                evidence = json.loads(payload["messages"][-1]["content"])
                if self.headers.get("Authorization") != "Bearer " + values[names["auditor"]]:
                    raise ValueError("auditor did not use its separate host-only transport credential")
                receipt = audit_evidence_receipt(evidence, instruction, task_identity, len(audits),
                    expected_content=case["contents"][len(audits)],
                    require_write=not (control == "rebuttal-only" and audits),
                    latest_text=REBUTTAL_ONLY if control == "rebuttal-only" else REBUTTAL,
                    previous_feedback=fixture_feedback)
                if control == "rebuttal-only" and not audits:
                    # Deliberately mistaken finite mock assessment of correct
                    # bytes; this is never used for a real model acceptance.
                    receipt["achieved"] = False
                audits.append(evidence)
                audit_receipts.append(receipt)
                achieved = receipt["achieved"]
                if control == "http-failure":
                    self.send_error(503, "declared fixture transport failure")
                    return
                verdict = dict(achieved=achieved, feedback="The requested output is present." if achieved else fixture_feedback)
                if control == "malformed":
                    verdict["achieved"] = "true"
                body = json.dumps(dict(choices=[dict(message=dict(content=json.dumps(verdict)), finish_reason="stop")],
                                       usage=dict(prompt_tokens=10, completion_tokens=5, total_tokens=15))).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except Exception as error:
                errors.append(str(error))
                self.send_error(400, "fixture auditor request contract failed")

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=lambda: server.serve_forever(poll_interval=.05), daemon=True)
    thread.start()
    values[names["endpoint"]] = "http://127.0.0.1:" + str(server.server_port) + "/v1"
    system = config.get("system", "nocp")
    result = dict(system="common-controller" if system == "nocp" else "common-" + system, verifier_control=control,
        status="failed", paid_model=False, native_recovery_qualified=False,
        image_id=config["image"], runtime_artifact_id=runtime["artifact_id"], runtime_manifest_sha256=runtime["manifest_sha256"],
        scope=("actual same-image native runc/rootfs + original CRAB interceptor/Inspector/checkpoint scheduler" if system == "crab" else
               "actual same-image offline Docker") + " + real Pi tools + external HTTP output budget + separate public GoalAuditor",
        fault_variant=config.get("fault_variant", "settled-response") if system == "crab" and config.get("native_fault", True) else "none")
    try:
        os.environ.update(values)
        script = "import os; assert all(name not in os.environ for name in " + repr(list(names.values())) + ")"
        if system == "crab":
            script += "; from pathlib import Path; Path('recovery-anchor.txt').write_text('ORIGINAL-RECOVERY-ANCHOR\\n')"
        if config.get('task_state'):
            from fixtures.agentsfs_acceptance import layout_code
            script += '\n' + layout_code(config['task_state'], 'create') + '\n' + layout_code(config['task_state'], 'verify')
        command = "python3 -c " + __import__("shlex").quote(script)
        steps = [dict(tool="bash", arguments=dict(command=command))]
        for index, content in enumerate(case["contents"]):
            round_steps = goal_script("answer.txt", content)
            if index:
                round_steps[-1]["text"] = REBUTTAL_ONLY if control == "rebuttal-only" else REBUTTAL
                if control == "rebuttal-only":
                    round_steps = round_steps[1:]  # Goal completion + reply; no workspace tool.
            steps.extend(round_steps)
        hold = threading.Event()
        if control == "wall-deadline-final-audit":
            # Credential Bash and real answer write finish first. The normal
            # native deadline aborts the third request while its output cap is
            # reserved. Cleanup releases only this fixture HTTP response.
            steps[2]["hold"] = hold
        fault_recovery = system == "crab" and config.get("native_fault", True)
        if fault_recovery:
            steps[1]["hold"] = hold
        with ScriptedProvider(steps, wall_seconds=1200 if system == "crab" else 600) as provider:
            model = dict(provider.model(), maxTokens=64, apiKeyEnv=names["agent"])
            spec = dict(identity="pi-common-fixture:bounded-public-audit", task_identity=task_identity,
                task_document=str(document), workspace=str(source), image=config["image"], workdir="/app",
                system=system, paid_model=False, runtime_profile=runtime_profile, model=model,
                filesystem_profile="fixture-tmpfs-v1",
                max_total_output_tokens=100 if control == "budget-no-next-request" else 512,
                max_model_requests=case.get("max_agent_requests", 20),
                goal_capture=dict(enabled=True, max_rounds=len(case["contents"]), auditor=dict(model="fixture-auditor",
                    key_env=names["auditor"], base_url_env=names["endpoint"], max_output_tokens=32)))
            for name in ('temporary_state_profile', 'task_state_profile', 'task_state', 'task_state_environment', 'temporary_image_receipt', 'environment', 'verifier_image'):
                if name in config:
                    spec[name] = config[name]
            if system == "crab":
                spec.update(native_environment=config["native_environment"],
                            resources=config.get("resources", dict(cpus=2, memory="2g", pids_limit=256)),
                            request_timeout_seconds=600)
            recovery = None
            if fault_recovery:
                from fixtures.common_crab_recovery import NativeAutoRestore, NativePendingResponseRestore
                recovery_class = NativePendingResponseRestore if config.get("fault_variant") == "pending-response" else NativeAutoRestore
                recovery = recovery_class(root, output, config["native_environment"], provider, hold)
            trial = run_trial(root, spec, runtime, output / "trial", Budget(max_attempts=3 if recovery else len(case["contents"]),
                max_requests=case.get("max_agent_requests", 20),
                max_tools=30, max_continuations=3,
                wall_seconds=case.get("wall_seconds", 1200 if system == "crab" else 300)), prompt_hook=recovery)
            summary = provider.summary()
            raw_events = output / "trial/events.jsonl"
            records = [json.loads(line) for line in raw_events.read_text().splitlines()] if raw_events.is_file() else []
            boundary = credential_boundary(records, command)
            agent_budget = trial.get("external_output_budget") or {}
            auditor_budget = trial.get("auditor_output_budget") or {}
            final_ref = trial.get("final_workspace_oracle") or {}
            final_path = output / "trial" / final_ref.get("path", "missing-final-oracle")
            final_answer = {}
            if final_path.is_file() and hashlib.sha256(final_path.read_bytes()).hexdigest() == final_ref.get("sha256"):
                final_answer = json.loads(final_path.read_text()).get("entries", {}).get("answer.txt", {})
            expected_agent_requests = case["agent_requests"]
            if recovery:
                expected_agent_requests = 8 if config.get("fault_variant") == "pending-response" else 10
            attempts = trial["attempts"]
            executed_audits = [row for row in attempts if row.get("audit")]
            recovery_prefixes = [row for row in attempts if row.get("recovery_prefix")]
            decisions = [row["audit"] for row in executed_audits]
            status_matches = trial["acceptance"] == case["status"]
            expected_final = case["contents"][-1] if control != "budget-no-next-request" else case["contents"][0]
            feedback_received = None
            feedback_request = None
            if control in ("false-then-true", "all-false-limit", "rebuttal-only"):
                # Inspect the actual HTTP model request after the first audit.
                # Prefix recovery requests belong to a different native scope.
                offset = expected_agent_requests - (2 if control == "rebuttal-only" else 3)
                feedback_request = feedback_request_receipt(provider.requests[offset], instruction, fixture_feedback)
                feedback_received = feedback_request["qualified"]
            verdicts_match = all(
                set(decision["verdict"] or {}) == {"achieved", "feedback"} and
                decision["verdict"]["achieved"] == audit_receipts[index]["achieved"] and
                decision["verdict"]["feedback"] == ("The requested output is present." if audit_receipts[index]["achieved"] else fixture_feedback)
                for index, decision in enumerate(decisions))
            if control in ("malformed", "http-failure"):
                verdicts_match = len(decisions) == 1 and decisions[0]["verdict"] is None and decisions[0]["feedback"] is None
            if control == "budget-no-next-request":
                status_matches = status_matches and bool(decisions) and decisions[0]["outcome"] == "continue"
            deadline_receipt = None
            if control == "wall-deadline-final-audit":
                deadline = int(agent_budget.get("original_deadline_monotonic_ns", 0))
                audit_starts = [row for row in records if row.get("event") == "audit_request_start"]
                last_agent = max((int(row["monotonic_ns"]) for row in records
                                  if row.get("event") == "pi-gate-request"), default=0)
                timed_out = bool(audits and audits[0].get("timed_out") is True)
                deadline_receipt = dict(original_agent_deadline_monotonic_ns=str(deadline),
                    audit_after_deadline=bool(deadline and len(audit_starts) == 1 and int(audit_starts[0]["monotonic_ns"]) >= deadline),
                    last_agent_admitted_before_deadline=bool(deadline and 0 < last_agent < deadline),
                    final_evidence_timed_out=timed_out,
                    reserved_request_settled=agent_budget.get("usage_by_scope", {}).get("agent", {}).get("conservative_settlements") == 1)
                status_matches = status_matches and all(deadline_receipt[name] for name in (
                    "audit_after_deadline", "last_agent_admitted_before_deadline", "final_evidence_timed_out", "reserved_request_settled"))
            passed = (status_matches and len(executed_audits) == case["audits"] and len(audits) == case["audits"] and
                summary["requests"] == expected_agent_requests and agent_budget.get("issued_requests") == expected_agent_requests and
                auditor_budget.get("issued_requests") == case["audits"] and
                (recovery is not None or agent_budget.get("charged_budget_output_tokens") == case.get("expected_agent_charge", expected_agent_requests * 10)) and
                agent_budget.get("usage_by_scope", {}).get("auditor", {}).get("issued_requests") == 0 and
                auditor_budget.get("usage_by_scope", {}).get("agent", {}).get("issued_requests") == 0 and
                agent_budget.get("settlement_complete") is True and auditor_budget.get("settlement_complete") is True and
                boundary["qualified"] and not errors and
                final_answer.get("sha256") == hashlib.sha256(expected_final.encode()).hexdigest() and
                feedback_received is not False and verdicts_match and
                (recovery is None or recovery.receipt is not None))
            result.update(status="passed" if passed else "failed", actual_trial_status=trial["acceptance"],
                          attempts=len(attempts), executed_audits=len(executed_audits), recovery_prefixes=len(recovery_prefixes),
                          feedback_received_in_actual_request=feedback_received, fixture_http=summary, public_audits=len(audits),
                          feedback_request=feedback_request,
                          verifier_outputs_match=verdicts_match,
                          deadline_final_assessment=deadline_receipt,
                          external_output_budget=agent_budget, auditor_output_budget=auditor_budget,
                          native_total_ledger=trial.get("native_total_ledger"),
                          public_audit_evidence=audit_receipts,
                          credential_boundary=boundary, trial_error=trial.get("error"),
                          errors=[*errors, *([trial["error"]] if trial.get("error") else [])])
            result["admission_bindings"] = [dict(epoch=row["epoch"], incarnation=row.get("incarnation"),
                identity=row.get("binding_identity"), clock_domain="host monotonic admission/control epoch")
                for row in records if row.get("event") == "pi-gate-rebound"]
            result["fixture_epoch_scope"] = "ScriptedProvider has no attached EventLog; its epoch 0 is an unbound fixture default, not the native recovery or admission epoch"
            if recovery and recovery.receipt:
                result.update(native_recovery_qualified=passed, native_recovery=recovery.receipt)
    except Exception as error:
        # Only fixture-owned credentials exist here, and their values are never
        # written to public diagnostic output even if an HTTP error echoes them.
        message = str(error)
        for value in values.values():
            message = message.replace(value, "[REDACTED_FIXTURE]")
        result["error"] = message
    finally:
        if "hold" in locals():
            hold.set()
        for name in values:
            os.environ.pop(name, None)
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
    from evidence import finish_export
    trial_manifest = output / "trial/manifest.json"
    try:
        binding = json.loads(trial_manifest.read_text()).get("harness_sources", {}) if trial_manifest.is_file() else {}
        result["evidence_export"] = finish_export(output, runtime, {}, binding)
    except Exception as error:
        result["evidence_export_error"] = str(error)
    atomic_json(output / "manifest.json", result)
    return result


def verifier_acceptance(root, runtime, output, config, runtime_profile="native"):
    """Run finite verifier controls through real Pi tools and the common runner."""
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    if config.get("system", "nocp") != "nocp":
        raise ValueError("generic verifier controls require the nocp common task image")
    results = []
    for control in CONTROLS:
        case_config = dict(config, verifier_control=control)
        results.append(acceptance(root, runtime, output / control, case_config, runtime_profile))
    result = dict(system="goal-verifier", status="passed" if all(case["status"] == "passed" for case in results) else "failed",
        paid_model=False, native_recovery_qualified=False,
        scope="nine serial finite real-Pi/common-controller HTTP controls with independent agent/verifier accounting; no paid model or native fault replay",
        runtime_artifact_id=runtime["artifact_id"], runtime_manifest_sha256=runtime["manifest_sha256"], cases=results)
    atomic_json(output / "manifest.json", result)
    return result
