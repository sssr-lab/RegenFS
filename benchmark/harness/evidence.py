"""Bind first-party launch sources and settled raw evidence without log contents."""
import hashlib
import json
from pathlib import Path

from collection import export_manifest
from events import atomic_json

BENCHMARK_CONTROL_ARTIFACTS = tuple('benchmark-control/'+name for name in
    ('control-contract.json', 'owner.json', 'cleanup.json', 'natural-completion.json'))


def bind_sources(root, output):
    root, output = Path(root), Path(output)
    from agentsfs_setup import firstparty_source_files
    paths = firstparty_source_files(root)
    files = []
    for path in sorted(set(paths)):
        content = path.read_bytes()
        files.append(dict(path=str(path.relative_to(root)), sha256=hashlib.sha256(content).hexdigest(), bytes=len(content)))
    digest = hashlib.sha256(json.dumps(files, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    result = dict(schema_version=1, scope="first-party harness/build inputs, not a Git tree", sha256=digest, files=files)
    atomic_json(output / "harness-sources.json", result)
    return dict(path="harness-sources.json", sha256=digest, file_count=len(files))


def finish_export(output, runtime, sources, binding, *, artifacts=None):
    output = Path(output)
    if artifacts is not None:
        output = output.resolve()
        paths = []
        for value in dict.fromkeys(map(str, artifacts)):
            path = Path(value)
            if not path.is_absolute(): path = output / path
            if path.is_symlink() or not path.resolve().is_relative_to(output.resolve()):
                raise ValueError('export artifact outside owned output')
            relative = str(path.resolve().relative_to(output))
            if relative.startswith('benchmark-control/') and relative not in BENCHMARK_CONTROL_ARTIFACTS:
                raise ValueError('benchmark control export permits only exact owned metadata JSON')
            if path.is_file(): paths.append(path.resolve())
        paths.sort()
    else:
        paths = sorted(path for path in output.rglob("*") if path.is_file() and
                       ((str(path.relative_to(output)) in BENCHMARK_CONTROL_ARTIFACTS and not path.is_symlink()) or
                        (path.relative_to(output).parts[0] != 'benchmark-control' and
                        (path.suffix in (".jsonl", ".log") or
                        (any(part in ("wire", "auditor-wire") for part in path.relative_to(output).parts)
                         and path.name in ("request.body", "response.body", "metadata.json", "declaration.json")) or
                        ("bundle" in path.relative_to(output).parts and path.suffix in (".json", ".jsonl", ".body", ".txt")) or
                        (path.parent.name.startswith("public-evidence-") and path.suffix == ".json") or
                        (path.name.startswith("session-attempt-") and path.suffix == ".json") or
                        (path.name.startswith("native-resource-segment-") and path.suffix == ".json") or
                        ("registered-recovery" in path.relative_to(output).parts and path.suffix == ".json") or
                        (path.parent.name == "generations" and path.suffix == ".json") or path.name in
                        ("session-original.json", "session-restored.json", "session-final.json", "harness-sources.json",
                         "session-before-recovery.json", "session-after-recovery.json", "session-native-boundary.json",
                         "session-final-native-recovery.json", "common-native-recovery.json", "oci-task.json",
                         "pending-response-proof.json", "public-task-progress.json",
                         "checkpoint.json", "checkpoints.json", "native-gate-debug.json", "process-profile.json",
                         "native-held-request.json", "recovery-pair.json", "native-restore.json", "native-inspect.json",
                         "workspace-before-recovery.json", "workspace-after-recovery.json", "workspace-final-oracle.json", "independent-recovery-oracle.json",
                         "native-schedule-timeline.json",
                         "selective-history-proof.json", "namespace-inventory-probe.json",
                         "controller.json", "controller.journal", "metrics.json", "metrics.jsonl", "replay-points.json",
                         "event-slice.json", "receipt.json", "prompt.txt", "execution-workspace-binding.json",
                         "resources.json", "task-resources.json", "trial-resources.json", "storage-metrics.json", "owned-crab-parent.json", "crab-accounting-probe.json", "temporary-namespace.json", "temporary-spill-proof.json", "failure-diagnostics.json")))))
    result = export_manifest(runtime, sources, paths)
    # Names are relative to this output, avoiding ambiguous duplicate basenames.
    for row, path in zip(result["raw_logs"], paths):
        row["relative_path"] = str(path.relative_to(output))
    result["harness_source_binding"] = binding
    result["scope"] = "immutable captured log prefixes and settled owned writer outputs; no full replay qualification"
    atomic_json(output / "evidence-export.json", result)
    return dict(path="evidence-export.json", raw_file_count=len(paths), harness_source_sha256=binding["sha256"])


def lightweight_artifacts(output, events_path, attempts, worker, driver, *, worker_outputs=(), score=None):
    """Producer-known paths only; never enumerate source, native stores or output."""
    output = Path(output)
    names = ['events.jsonl', 'harness-sources.json', 'protocol-integrity.json',
        'trial-resources.json', 'storage-metrics.json', 'owned-crab-parent.json', 'checkpoints.json',
        'official-score.json', 'controller.log', 'worker-stderr.log', 'resources.json', 'process-profile.json',
        'failure-diagnostics.json', 'native/task-resources.json', 'native/native-root.json', 'native/checkpoints.json', 'native/oci-task.json',
        'native/initialization.json', 'native/image-root-reference.json',
        'native/metrics.json', 'native/metrics.jsonl', 'native/controller/service-events.jsonl',
        'native/native-schedule-timeline.json',
        'pregrade-seal/seal.json', 'pregrade-seal/owned-handle.json']
    paths = [output/name for name in names]
    paths.extend(output/name for name in BENCHMARK_CONTROL_ARTIFACTS)
    for row in attempts:
        index = row.get('attempt', row.get('attempt_id'))
        if type(index) is int:
            paths.append(output/('session-attempt-'+str(index)+'.json'))
            paths.extend(output/('public-evidence-'+str(index))/name for name in
                ('instruction.md','public-spec.json','verifier-context.json','native-events.jsonl',
                 'pi-transcript-provenance.json','public-evidence.json'))
    for directory in worker_outputs:
        paths.extend(Path(directory)/name for name in ('task-resources.json', 'controller.json',
            'controller.journal', 'controller.log', 'resources.json', 'process-profile.json', 'worker-events.jsonl', 'worker-stderr.log', 'failure-diagnostics.json'))
    # Exact wire paths are declared by settled gate events, not discovered from
    # directories. Original event logs stay intact and are hashed once below.
    if Path(events_path).is_file():
        with Path(events_path).open() as stream:
            for line in stream:
                row = json.loads(line)
                call = row.get('call_id')
                if row.get('event') == 'pi-gate-settled' and isinstance(call, str) and Path(call).name == call:
                    paths.extend(output/'wire'/call/name for name in ('request.body','response.body','metadata.json'))
    paths.extend(getattr(driver, 'checkpoint_storage_ledgers', ()))
    adapter = getattr(driver, 'adapter', None)
    state, metrics = getattr(adapter, 'state', None), getattr(adapter, 'metrics', None)
    if isinstance(state, (str, Path)):
        paths.extend(Path(state)/name for name in ('controller.json', 'controller.journal'))
        if isinstance(metrics, (str, Path)):
            metrics = Path(metrics)
            if metrics.resolve().is_relative_to(output.resolve()) and not metrics.is_symlink() and metrics.is_file():
                # The native saver already records each completed generation;
                # never discover manifests by listing its history directory.
                rows = json.loads(metrics.read_text()).get('checkpoint_events', [])
                for row in rows:
                    generation = row.get('generation')
                    if row.get('hot_success') is True and str(generation).isdecimal():
                        paths.append(Path(state)/'generations'/(str(generation)+'.json'))
    def declared_artifact(base, name):
        if not isinstance(name, str) or not name or Path(name).is_absolute() or '..' in Path(name).parts:
            raise ValueError('unsafe declared scorer artifact')
        path = Path(base)/name
        if not path.resolve().is_relative_to(output.resolve()):
            raise ValueError('declared scorer artifact outside owned output')
        paths.append(path)
    if isinstance(score, dict) and isinstance(score.get('run_dir'), str):
        paths.extend(Path(score['run_dir'])/name for name in ('result.json','verifier-output.log',
            'dispatcher-output.log','original-grader.log','retained-cleanup.json','logs/reward.txt','logs/ctrf.json'))
        for name in ((score.get('verifier_execution') or {}).get('artifact'), score.get('raw_reward_artifact')):
            if name is not None: declared_artifact(score['run_dir'], name)
        if score.get('verifier_artifact_root') is not None:
            for name in score.get('artifacts', {}):
                declared_artifact(score['verifier_artifact_root'], name)
    if isinstance(score, dict):
        # SWE already declares these absolute producer paths. Keep the exact
        # references; do not discover its nested grader directory or candidate.
        for reference in (score.get('official_report_path'), (score.get('patch_export') or {}).get('path')):
            if reference is None:
                continue
            if not isinstance(reference, str) or not Path(reference).is_absolute() or '..' in Path(reference).parts:
                raise ValueError('unsafe absolute scorer artifact')
            path = Path(reference)
            owned = output.resolve()
            if not path.is_relative_to(owned):
                raise ValueError('declared scorer artifact outside owned output')
            relative = path.relative_to(owned)
            current = owned
            for part in relative.parts:
                current = current / part
                if current.is_symlink():
                    raise ValueError('declared scorer artifact has a symlink path')
            declared_artifact(owned, str(relative))
    return [path for path in paths if Path(path).resolve().is_relative_to(output.resolve())]
