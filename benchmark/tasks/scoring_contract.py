"""Public scoring discovery and narrowly source-bound private execution receipts.

Discovery never reads private tests. Runtime CTRF validation exports only compact
counts and hashes, never test names, messages or expected-output data.
"""
from collections import Counter
import hashlib
import json
import math
from pathlib import Path
import re
import stat
import time

HERE = Path(__file__).resolve().parent
CTRF_MAX_BYTES = 32 * 1024 * 1024


def verifier_execution_contract(metadata):
    """Load an explicitly registered, original-entrypoint-bound task contract."""
    identity = metadata.get('identity')
    if not isinstance(identity, str) or identity.count(':') != 1:
        return None
    suite, task = identity.split(':')
    if any(not re.fullmatch(r'[A-Za-z0-9_-]+', part) for part in (suite, task)):
        raise ValueError('invalid task identity for verifier execution contract')
    path = HERE.parent / 'harness/vm-scripts/task-hooks.d' / suite / (task + '.verifier-execution.json')
    if path.is_symlink():
        raise ValueError('verifier execution contract must be a registered regular file')
    if not path.exists():
        return None
    if not path.is_file():
        raise ValueError('verifier execution contract must be a registered regular file')
    raw = path.read_bytes()
    contract = json.loads(raw)
    required = {'schema_version', 'identity', 'id', 'entrypoint_sha256', 'report_relative_path', 'expected_tool', 'source_provenance'}
    if (not isinstance(contract, dict) or set(contract) != required or type(contract.get('schema_version')) is not int or
            contract.get('schema_version') != 1 or contract.get('identity') != identity):
        raise ValueError('verifier execution contract identity/schema differs')
    expected_tool = contract.get('expected_tool')
    if (not isinstance(contract.get('id'), str) or not re.fullmatch(r'[A-Za-z0-9_.-]+', contract['id']) or
            not isinstance(contract.get('report_relative_path'), str) or not isinstance(contract.get('source_provenance'), dict)):
        raise ValueError('verifier execution artifact/provenance declaration is invalid')
    artifact = Path(contract['report_relative_path'])
    if (not isinstance(expected_tool, dict) or set(expected_tool) != {'name', 'version'} or
            any(not isinstance(value, str) or not value for value in expected_tool.values()) or
            artifact.is_absolute() or len(artifact.parts) != 1 or '..' in artifact.parts or
            not re.fullmatch(r'[A-Za-z0-9_.-]+', str(artifact))):
        raise ValueError('verifier execution artifact/tool declaration is invalid')
    entry = metadata.get('original_verifier_entry_sha256') or metadata.get('test_sh_sha256')
    if not isinstance(entry, str) or re.fullmatch(r'[0-9a-f]{64}', entry) is None or entry != contract['entrypoint_sha256']:
        raise ValueError('verifier execution contract requires the exact pinned original test.sh')
    if any(metadata.get(key) is not None and metadata[key] != entry for key in ('original_verifier_entry_sha256', 'test_sh_sha256')):
        raise ValueError('verifier execution entrypoint identity fields disagree')
    return {**contract, 'contract_sha256': hashlib.sha256(raw).hexdigest()}


def ctrf_execution_receipt(path, *, expected_tool):
    """Validate only recorded test execution; caller must bind freshness/context.

    Historical callers can use the same parser and freeze its artifact hash.
    This helper alone does not prove a new run or an immutable grader identity.
    """
    path = Path(path)
    receipt = {'schema_version': 1, 'passed': False, 'error': None, 'artifact_sha256': None,
        'artifact_bytes': None, 'recorded_tests': None, 'executed_tests': None,
        'summary': None, 'tool': None, 'private_test_names_or_messages_retained': False,
        'scope': 'original test execution evidence only, not candidate score or run freshness'}
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError('original CTRF report is not a private regular singly linked artifact')
        receipt['artifact_bytes'] = info.st_size
        if info.st_size > CTRF_MAX_BYTES:
            raise ValueError('original CTRF report exceeds bounded validation size')
        raw = path.read_bytes()
        receipt['artifact_sha256'] = hashlib.sha256(raw).hexdigest()
        try:
            report = json.loads(raw)
        except (ValueError, UnicodeDecodeError):
            raise ValueError('original CTRF report is not valid JSON') from None
        results = report.get('results') if isinstance(report, dict) else None
        if not isinstance(results, dict):
            raise ValueError('original CTRF results object is absent')
        tool, summary, tests = results.get('tool'), results.get('summary'), results.get('tests')
        if (not isinstance(tool, dict) or not isinstance(expected_tool, dict) or set(expected_tool) != {'name', 'version'} or
                any(not isinstance(expected_tool[key], str) or not expected_tool[key] for key in ('name', 'version')) or
                any(tool.get(key) != expected_tool[key] for key in ('name', 'version'))):
            raise ValueError('original CTRF runner/version differs from pinned invocation')
        receipt['tool'] = {'name': tool['name'], 'version': tool['version']}
        statuses = ('passed', 'failed', 'pending', 'skipped', 'other')
        if not isinstance(summary, dict) or any(type(summary.get(key)) is not int or summary[key] < 0 for key in ('tests', *statuses)):
            raise ValueError('original CTRF summary counts are missing or invalid')
        if not isinstance(tests, list) or summary['tests'] != len(tests) or summary['tests'] != sum(summary[key] for key in statuses):
            raise ValueError('original CTRF summary/test count is inconsistent')
        if any(not isinstance(test, dict) or test.get('status') not in statuses or
               not isinstance(test.get('name'), str) or not test['name'] for test in tests):
            raise ValueError('original CTRF test record identity/status is missing or unknown')
        observed = Counter(test['status'] for test in tests)
        if any(observed[key] != summary[key] for key in statuses):
            raise ValueError('original CTRF test statuses differ from summary counts')
        for key in ('start', 'stop'):
            stamp = summary.get(key)
            if isinstance(stamp, bool) or not isinstance(stamp, (int, float)) or not math.isfinite(stamp) or stamp < 0:
                raise ValueError('original CTRF timing fields are invalid')
        if summary['stop'] < summary['start']:
            raise ValueError('original CTRF timing order is invalid')
        receipt.update(recorded_tests=len(tests), executed_tests=summary['passed'] + summary['failed'],
                       summary={key: summary[key] for key in ('tests', *statuses)})
        if not receipt['executed_tests']:
            raise ValueError('original CTRF contains no actually executed passed/failed tests')
        receipt['passed'] = True
    except FileNotFoundError:
        receipt['error'] = 'original grader did not produce a fresh CTRF report'
    except OSError:
        receipt['error'] = 'original CTRF report could not be read'
    except ValueError as exc:
        receipt['error'] = str(exc)
    return receipt


def parse_task_toml(text):
    try:
        import tomllib
    except ImportError:
        try:
            import tomli as tomllib
        except ImportError as exc:
            raise RuntimeError("public task TOML discovery requires Python 3.11+ or tomli") from exc
    return tomllib.loads(text)


def discover_scoring(document, suite):
    if suite == "swe-bench-verified":
        return {"kind": "swe_official_harness", "adapter_status": "missing",
                "stages": [], "environment_names": [], "reason": "official SWE image/harness adapter is not implemented"}
    stages = document.get("verifiers", [])
    if not isinstance(stages, list):
        raise ValueError("public verifiers must be an array of stage tables")
    names = set(document.get("verifier", {}).get("env", {}))
    safe_stages = []
    for stage in stages:
        names.update(stage.get("env", {}))
        safe = {key: stage[key] for key in ("name", "type", "timeout_sec", "weight", "required") if key in stage}
        if "cua" in stage:
            safe["cua"] = {key: stage["cua"][key] for key in ("model", "max_turns", "start_url") if key in stage["cua"]}
        safe_stages.append(safe)
    multistage = bool(stages) or bool(document.get("aggregator")) or document.get('verifier', {}).get('type', 'shell') != 'shell'
    return {"kind": "harbor_multistage" if multistage else "harbor_single_shell",
            "adapter_status": "unsupported_multistage" if multistage else "supported_shape",
            "stages": safe_stages, "environment_names": sorted(names),
            "aggregator": {key: document["aggregator"][key] for key in ("strategy",) if key in document.get("aggregator", {})},
            "reason": "single test.sh cannot represent required stages/aggregation" if multistage else "original single shell entrypoint shape; per-task runtime qualification still required"}


def require_supported_scoring(metadata, *, allow_swe=False):
    """Fail before task work; re-discover legacy public definitions when available.

    Registered real tasks require checksum-bound public metadata. Unregistered
    synthetic fixtures must supply an explicit contract for regression tests.
    No environment values or private test contents are inspected.
    """
    identity = metadata.get("identity", "")
    suite = identity.split(":", 1)[0]
    if isinstance(identity, str) and re.fullmatch(r'[A-Za-z0-9_-]+:[A-Za-z0-9_-]+', identity):
        task = identity.split(':',1)[1]
        capability = HERE.parent/'harness/vm-scripts/task-hooks.d'/suite/(task+'.scoring.json')
        if capability.is_symlink():raise ValueError('task scoring capability must be a registered regular file')
        if capability.exists():
            declared_capability=json.loads(capability.read_text())
            if declared_capability.get('identity') != identity or declared_capability.get('schema_version') != 1:
                raise ValueError('task scoring capability identity/schema differs')
            if declared_capability.get('status') == 'unsupported':
                raise ValueError('unsupported official scoring: '+declared_capability['reason'])
    if suite == "swe-bench-verified":
        if allow_swe:
            return validate_swe_dispatch(metadata)
        raise ValueError("unsupported official scoring: SWE requires the dedicated pinned adapter dispatch")
    declared = metadata.get("scoring_contract")
    if declared is not None and (not isinstance(declared, dict) or declared.get("kind") != "harbor_single_shell"):
        raise ValueError("unsupported official scoring: multi-stage/CUA/aggregator requires the complete official adapter")
    catalog = json.loads((HERE / "catalog.json").read_text())
    registered = next((row for row in catalog["tasks"] if row["identity"] == identity), None)
    public = metadata.get("public_dir")
    if registered or public:
        if not public:
            raise ValueError("registered task requires its checksum-bound public task.toml for scoring discovery")
        path = Path(public) / "task.toml"
        from materialize import hash_file
        expected = registered.get("definition_checksums", {}).get("task.toml") if registered else metadata.get("definition_checksums", {}).get("task.toml")
        if not expected or not path.is_file() or hash_file(path) != expected:
            raise ValueError("public task.toml missing or differs from the pinned scoring definition")
        actual = discover_scoring(parse_task_toml(path.read_text()), suite)
        if actual["adapter_status"] == "unsupported_multistage":
            raise ValueError("unsupported official scoring: original public definition requires multi-stage/CUA/aggregation")
        if declared is not None and declared != actual:
            raise ValueError("materialized scoring contract differs from original public definition")
        return actual
    if declared and declared.get("kind") == "harbor_multistage":
        raise ValueError("original multi-stage scorer requires checksum-bound public definition")
    if not declared:
        raise ValueError("scoring contract absent: rematerialize before official scoring")
    return declared


def validate_swe_dispatch(metadata):
    """Dependency-free public/manifest guard before preparation/provider calls."""
    from materialize import hash_file
    from swe_adapter import LOCK_PATH, validate_profile
    contract = metadata.get("scoring_contract", {})
    if contract.get("kind") != "swe_official_harness" or contract.get("adapter_status") != "implemented_shape_runtime_unvalidated":
        raise ValueError("SWE requires rematerialization with the pinned dedicated adapter")
    if metadata.get("swe_harness_lock_sha256") != hash_file(LOCK_PATH) or metadata.get("declared_workdir") != "/testbed":
        raise ValueError("SWE harness/workdir identity binding differs")
    validate_profile(metadata.get("experimental_resource_profile", {}))
    catalog = json.loads((HERE / "catalog.json").read_text())
    row = next((entry for entry in catalog["tasks"] if entry["identity"] == metadata.get("identity")), None)
    if row is None or row["suite"] != "swe-bench-verified":
        raise ValueError("SWE dispatch identity must exist in the pinned official catalog")
    public = Path(metadata["public_dir"])
    if hash_file(public / "instruction.md") != row["instruction_sha256"]:
        raise ValueError("SWE public original instruction checksum differs")
    task = json.loads((public / "task.json").read_text())
    expected = {"instance_id": row["task_id"], "repo": row["repository"], "base_commit": row["base_commit"],
                "environment_setup_commit": row["environment_setup_commit"], "version": row["project_version"]}
    if task != expected:
        raise ValueError("SWE public repository/base metadata differs from pinned catalog")
    if hash_file(metadata["private_eval_script"]) != metadata["private_eval_script_sha256"]:
        raise ValueError("SWE private generated original evaluator checksum differs")
    return contract


def validate_public_execution_source(metadata):
    """Bind permission input to actual original files, catalog and source lock.

    A self-consistent serialized contract is not authority to grant permissions
    or resolve host credential names. This helper never expands environment.
    """
    from materialize import hash_file, tree_fingerprint, execution_public_task, registered_task
    if not isinstance(metadata, dict):raise ValueError('original task manifest must be an object')
    manifest=Path(metadata.get('task_manifest_path',''))
    if manifest.is_symlink() or not manifest.is_file() or json.loads(manifest.read_text())!=metadata:
        raise ValueError('actual original task manifest bytes/identity differ')
    try:
        row,source=registered_task(metadata.get('identity',''))
    except ValueError as error:
        raise ValueError('original execution identity is absent from pinned catalog') from error
    if metadata.get('source_version')!=source['dataset_version'] or metadata.get('source_artifact_sha256')!=source['artifact']['sha256']:
        raise ValueError('original execution source version/artifact differs from source lock')
    if metadata.get('definition_checksums')!=row['definition_checksums'] or metadata.get('instruction_sha256')!=row.get('instruction_sha256'):
        raise ValueError('original execution definition checksums differ from catalog')
    public=Path(metadata.get('public_dir',''))
    if public.is_symlink() or not public.is_dir():raise ValueError('actual original public task directory absent')
    # SWE records semantic field hashes; its public files are bound below by
    # instruction_sha256 and validate_swe_dispatch, not by these keys as paths.
    if row['suite']!='swe-bench-verified':
        for relative,digest in row['definition_checksums'].items():
            path=public/relative
            if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(public.resolve()) or hash_file(path)!=digest:
                raise ValueError('actual original public definition checksum differs: '+relative)
    if hash_file(public/'instruction.md')!=row['instruction_sha256']:
        raise ValueError('actual original instruction differs from catalog')
    if row['suite']=='swe-bench-verified':
        validate_swe_dispatch(metadata)
        document={}
    else:
        if metadata.get('declared_resources')!=row['declared_resources'] or any(metadata.get(key)!=row.get(key) for key in ('agent_timeout_sec','verifier_timeout_sec','build_timeout_sec')):
            raise ValueError('original execution resource/timeout metadata differs from catalog')
        private=Path(metadata.get('private_verifier_dir',''))
        if metadata.get('original_verifier_entry_sha256')!=row['verifier_entry_sha256'] or hash_file(private/'test.sh')!=row['verifier_entry_sha256']:
            raise ValueError('actual original scorer entrypoint differs from catalog')
        if tree_fingerprint(private)!=metadata.get('verifier_tree_sha256'):
            raise ValueError('actual private original grader tree differs from materialized manifest')
        if tree_fingerprint(public/'environment')!=metadata.get('environment_tree_sha256'):
            raise ValueError('actual original public environment tree differs from materialized manifest')
        document=parse_task_toml((public/'task.toml').read_text())
    return execution_public_task(metadata,document)


def scoring_artifact_requirements(metadata):
    """Task-local original multi-receipt declaration, bound to its entrypoint."""
    identity=metadata.get('identity','')
    if not re.fullmatch(r'[A-Za-z0-9_-]+:[A-Za-z0-9_-]+',identity):
        raise ValueError('invalid registered original scorer identity')
    suite,task=identity.split(':')
    path=HERE.parent/'harness/vm-scripts/task-hooks.d'/suite/(task+'.scoring.json')
    if not path.exists():return []
    if path.is_symlink() or not path.is_file():raise ValueError('original scoring capability is not a regular registration')
    declaration=json.loads(path.read_text());required=declaration.get('required_artifacts',[])
    if not required:return []
    if (declaration.get('identity')!=identity or declaration.get('entrypoint_sha256')!=metadata.get('original_verifier_entry_sha256') or
            not isinstance(required,list) or any(not isinstance(name,str) or not re.fullmatch(r'[A-Za-z0-9_.-]+',name) or name in ('.','..') for name in required)):
        raise ValueError('original required scoring artifacts differ from registered entrypoint')
    return required


def registered_scoring_receipt(metadata, *, deadline=None):
    """Load only an adjacent registered hook bound to actual original sources.

    A manifest cannot select Python code. The first-party registration selects
    it, and both original helper files and executable hook bytes are rehashed.
    """
    identity = metadata.get('identity', '')
    if not re.fullmatch(r'[A-Za-z0-9_-]+:[A-Za-z0-9_-]+', identity):
        raise ValueError('invalid registered original scorer identity')
    suite, task = identity.split(':')
    directory = HERE.parent / 'harness/vm-scripts/task-hooks.d' / suite
    path = directory / (task + '.scoring.json')
    if not path.exists():
        return None
    def regular_bytes(source, limit):
        if deadline is not None and time.monotonic() >= deadline:
            raise TimeoutError('shared original qualification allowance exhausted')
        info = source.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > limit:
            raise ValueError('registered scoring receipt source is indirect, shared or oversized')
        chunks, total = [], 0
        with source.open('rb') as stream:
            while True:
                if deadline is not None and time.monotonic() >= deadline:
                    raise TimeoutError('shared original qualification allowance exhausted')
                block = stream.read(min(65536, limit-total+1))
                if not block:break
                chunks.append(block);total += len(block)
                if total > limit:raise ValueError('registered scoring receipt source grew beyond bound')
        raw = b''.join(chunks)
        if deadline is not None and time.monotonic() >= deadline:
            raise TimeoutError('shared original qualification allowance exhausted')
        if len(raw) > limit:
            raise ValueError('registered scoring receipt source grew beyond bound')
        return raw
    raw = regular_bytes(path, 65536)
    declaration = json.loads(raw)
    hook = declaration.get('execution_receipt')
    if hook is None:
        return None
    if (type(declaration.get('schema_version')) is not int or declaration.get('schema_version') != 1 or declaration.get('identity') != identity or
            declaration.get('entrypoint_sha256') != metadata.get('original_verifier_entry_sha256') or
            not isinstance(hook, dict) or set(hook) != {'schema_version', 'id', 'hook', 'hook_sha256', 'original_files'} or
            type(hook.get('schema_version')) is not int or hook['schema_version'] != 1 or
            not isinstance(hook.get('id'), str) or not re.fullmatch(r'[A-Za-z0-9_.-]+', hook['id']) or
            hook.get('hook') != task + '.scoring.py' or
            not isinstance(hook.get('hook_sha256'), str) or not re.fullmatch(r'[0-9a-f]{64}', hook['hook_sha256']) or
            not isinstance(hook.get('original_files'), dict) or not hook['original_files']):
        raise ValueError('registered scoring execution receipt identity/source binding differs')
    private = Path(metadata.get('private_verifier_dir', ''))
    if private.is_symlink() or not private.is_dir():
        raise ValueError('actual original helper source directory is absent or indirect')
    for name, digest in hook['original_files'].items():
        if (not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9_-]+\.py', name) or
                not isinstance(digest, str) or not re.fullmatch(r'[0-9a-f]{64}', digest) or
                hashlib.sha256(regular_bytes(private / name, 1024 * 1024)).hexdigest() != digest):
            raise ValueError('registered scoring receipt original helper source differs')
    hook_path = directory / hook['hook']
    if directory.is_symlink() or not hook_path.resolve().is_relative_to(directory.resolve()):
        raise ValueError('registered scoring execution hook escapes its task directory')
    hook_raw = regular_bytes(hook_path, 256 * 1024)
    if hashlib.sha256(hook_raw).hexdigest() != hook['hook_sha256']:
        raise ValueError('registered first-party scoring execution hook changed')
    if deadline is not None and time.monotonic() >= deadline:
        raise TimeoutError('shared original qualification allowance exhausted')
    return dict(hook, identity=identity, entrypoint_sha256=declaration['entrypoint_sha256'],
                contract_sha256=hashlib.sha256(raw).hexdigest(), hook_path=str(hook_path))


def load_scoring_receipt_hook(contract):
    """Execute exactly the hash-checked source, never ambient/stale bytecode."""
    import types
    identity = contract.get('identity', '')
    if not re.fullmatch(r'[A-Za-z0-9_-]+:[A-Za-z0-9_-]+', identity):
        raise ValueError('registered first-party scoring hook identity differs')
    suite, task = identity.split(':')
    registered = HERE.parent / 'harness/vm-scripts/task-hooks.d' / suite
    path = Path(contract['hook_path'])
    declaration = registered / (task + '.scoring.json')
    if (path != registered / (task + '.scoring.py') or declaration.is_symlink() or not declaration.is_file() or
            declaration.stat().st_nlink != 1 or declaration.stat().st_size > 65536 or
            hashlib.sha256(declaration.read_bytes()).hexdigest() != contract['contract_sha256']):
        raise ValueError('scoring hook is not the current adjacent first-party registration')
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 256 * 1024:
        raise ValueError('registered first-party scoring hook is no longer regular')
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != contract['hook_sha256']:
        raise ValueError('registered first-party scoring hook changed before load')
    module = types.ModuleType('registered_original_receipt')
    module.__file__ = str(path)
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    if any(not callable(getattr(module, name, None)) for name in ('image_reference', 'probe_command', 'admission',
            'completion_command', 'completion_admission', 'validate')):
        raise ValueError('registered first-party scoring hook API differs')
    return module


def resources_for_scoring(metadata):
    if metadata.get("identity", "").startswith("swe-bench-verified:"):
        validate_swe_dispatch(metadata)
        profile = metadata["experimental_resource_profile"]
        return {key: profile.get(key) for key in ("cpus", "memory_mb", "storage_mb")}
    require_supported_scoring(metadata)
    return metadata["declared_resources"]


def grader_identity(metadata):
    if metadata.get("identity", "").startswith("swe-bench-verified:"):
        validate_swe_dispatch(metadata)
        return metadata["private_eval_script_sha256"]
    require_supported_scoring(metadata)
    return metadata["original_verifier_entry_sha256"]

# Public execution discovery shares this existing task-contract entry point.
from execution_contract import RUNNER_LOCK_PATH, load_runner_contract, resolve_execution_contract
