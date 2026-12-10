"""Read-only collection of the unmodified CRAB SDK response-gate logs."""
import json
from pathlib import Path
import re


def log_paths(config):
    engine = json.loads(Path(config["engine_config"]).read_text())
    return list(dict.fromkeys([Path(config["directory"]) / "daemon.log", Path(engine["logging"]["file"])]))


def offsets(paths):
    return {str(path): path.stat().st_size if path.exists() else 0 for path in paths}


def latest_armed(paths, starts, sandbox_id):
    pattern = re.compile(r"Armed response gate: sandbox_id=(\S+) request_id=(\S+) generation=(\d+)")
    values = {}
    for path in paths:
        if not path.exists():
            continue
        with path.open("rb") as stream:
            stream.seek(starts.get(str(path), 0))
            for raw in stream:
                found = pattern.search(raw.decode("utf-8", errors="replace"))
                if found and found[1] == sandbox_id:
                    values[int(found[3])] = found[2]
    if not values:
        raise RuntimeError("current native request reached fixture without a scoped native gate arm log")
    generation = max(values)
    return dict(generation=generation, request_id=values[generation])


def request_released(paths, starts, sandbox_id, request_id, generation):
    """An exact native release can finish a policy window without a save."""
    pattern = re.compile(r"Released pending response gate: sandbox_id=(\S+) request_id=(\S+) generation=(\d+)")
    for path in paths:
        if not path.exists():
            continue
        with path.open("rb") as stream:
            stream.seek(starts.get(str(path), 0))
            for raw in stream:
                found = pattern.search(raw.decode("utf-8", errors="replace"))
                if found and (found[1], found[2], int(found[3])) == (sandbox_id, request_id, generation):
                    return True
    return False


def collect(paths, starts, sandbox_id, manifest):
    metadata = manifest.get("metadata", {})
    generation, request_id = metadata.get("captured_request_generation"), metadata.get("captured_request_id")
    result = dict(sandbox_id=sandbox_id, checkpoint_id=manifest.get("checkpoint_id"),
                  native_checkpoint_reason=metadata.get("reason"), request_id=request_id, generation=generation,
                  source="original SDK DEBUG response gate logger; externally collected, no SDK patch",
                  clock_domain="original logger wall clock text; no inferred monotonic gate duration",
                  sdk_gate_metric=dict(value=None, unavailable_reason="fixed SDK Engine does not pass telemetry to its interceptor"),
                  matching_wait_release_pairs=[], qualified=False)
    if (metadata.get("reason") != "llm_request_window_available" or not metadata.get("captures_inflight_llm") or
            not request_id or not isinstance(generation, int)):
        result["error"] = "selected automatic point lacks native model-window reason and captured request/generation identity"
        return result
    armed = re.compile(r"Armed response gate: sandbox_id=(\S+) request_id=(\S+) generation=(\d+)")
    waited = re.compile(r"Waiting for response gate release: sandbox_id=(\S+) generation=(\d+) timeout=(\S+)")
    finished = re.compile(r"Finished waiting for response gate: sandbox_id=(\S+) generation=(\d+) released=(True|False)")
    for path in paths:
        if not path.exists():
            continue
        start = starts.get(str(path), 0)
        with path.open("rb") as stream:
            stream.seek(start)
            data = stream.read(max(0, path.stat().st_size - start))
        state = {}
        offset = start
        for raw in data.splitlines(keepends=True):
            if not raw.endswith(b"\n"):
                break
            line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
            record = dict(source=str(path), byte_offset=offset, line=line)
            offset += len(raw)
            arm, wait, finish = armed.search(line), waited.search(line), finished.search(line)
            if arm and arm[1] == sandbox_id and arm[2] == request_id and int(arm[3]) == generation:
                state = dict(armed=record)
            elif wait and wait[1] == sandbox_id and int(wait[2]) == generation and state.get("armed"):
                state["wait_started"] = record
            elif finish and finish[1] == sandbox_id and int(finish[2]) == generation and state.get("wait_started"):
                if finish[3] == "True":
                    result["matching_wait_release_pairs"].append(dict(state, wait_finished=record))
                state = {}
    result["qualified"] = bool(result["matching_wait_release_pairs"])
    if not result["qualified"]:
        result["error"] = "no current-sandbox captured-generation request arm/wait/released=True pair in scoped native logs"
    return result
