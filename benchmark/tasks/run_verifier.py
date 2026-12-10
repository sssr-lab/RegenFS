#!/usr/bin/env python3
"""Run unchanged test.sh outside measured work in retained or private task state."""
import argparse
import hashlib
import json
import math
import os
import sys
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import tempfile
import time
import uuid

from materialize import hash_file, tree_fingerprint
from scoring_contract import (require_supported_scoring, resources_for_scoring, grader_identity,
                              verifier_execution_contract, ctrf_execution_receipt)
import verifier_bootstrap

def isolated_sdk_command(interpreter,script,*arguments):
    # -I removes ambient user/PYTHONPATH imports. Add only the exact first-party
    # script directory; /dev/null is deliberately not a cache directory, so
    # existing donor bytecode cannot override inspected source. -B writes none.
    script=Path(script)
    bootstrap="import runpy,sys;sys.path.insert(0,sys.argv.pop(1));runpy.run_path(sys.argv.pop(1),run_name='__main__')"
    return [interpreter,'-I','-B','-X','pycache_prefix=/dev/null','-c',bootstrap,str(script.parent),str(script),*map(str,arguments)]


def accepted(returncode, reward_path, timed_out=False):
    path = Path(reward_path)
    if not path.is_file():
        return False, None, "original verifier did not produce a fresh reward.txt"
    try:
        text = path.read_text().strip()
        reward = float(text)
        if not math.isfinite(reward) or not 0 <= reward <= 1:
            raise ValueError("reward must be finite and between zero and one")
    except (OSError, ValueError) as exc:
        return False, None, "invalid fresh verifier reward: " + str(exc)
    passed = returncode == 0 and reward == 1 and not timed_out
    return passed, reward, None if passed else "original verifier exit, reward or timeout indicates failure"


def read_original_result(identity, logs, returncode, *, timed_out=False):
    """Read the original single-shell result without calculating a new score.

    The fixed Frontier Verifier uses reward.txt first, then reward.json. The
    Notebook producer additionally defines literal ``fail`` paired with its
    JSON null, and Pyright/Notebook define duplicate numeric fields. Keep the
    complete JSON private, including fields that do not determine the reward.
    Execution/source/branch qualification remains the caller's responsibility.
    """
    logs = Path(logs)
    notebook = identity == 'frontier-swe:notebook-compression'
    pyright = identity == 'frontier-swe:pyright-type-checking-optimization'
    continuous = identity.startswith('frontier-swe:')
    result = dict(qualified=False, grader_execution='infrastructure_error',
        status='infrastructure_error', reward=None, raw_reward=None,
        original_rewards=None, task_success=None,
        task_success_basis='no original task success threshold declared; original result retained'
            if continuous else 'unchanged original accepted(exit_code, reward, timeout) outcome',
        artifacts={})

    def number(value):
        try:
            return type(value) in (int, float) and math.isfinite(value)
        except OverflowError:
            return False

    def fail(reason):
        result['infrastructure_reason'] = reason
        return result

    text = payload = None
    malformed = False
    for name, limit in (('reward.txt', 4096), ('reward.json', 1024 * 1024)):
        path = logs / name
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue
        try:
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > limit:
                raise ValueError('indirect, shared or oversized original result')
            with path.open('rb') as stream:
                raw = stream.read(limit + 1)
            if len(raw) > limit:
                raise ValueError('original result grew beyond bound')
            result['artifacts'][name] = dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
            if name == 'reward.txt':
                text = raw.decode()
            else:
                parsed = json.loads(raw)
                # Reject overflow and nonfinite JSON at any depth; do not strip
                # private subscores or silently rewrite them into null.
                json.dumps(parsed, allow_nan=False)
                if not isinstance(parsed, dict):
                    raise ValueError('original result JSON is not an object')
                payload = parsed
                result['original_rewards'] = payload
        except (OSError, ValueError, UnicodeError):
            malformed = True
    if notebook and isinstance(payload, dict):
        for key in ('status', 'metric_direction', 'reason', 'subscores'):
            if key in payload:
                result['original_status' if key == 'status' else key] = payload[key]
    null_failure = (notebook and isinstance(payload, dict) and
        payload.get('status') == 'fail' and 'reward' in payload and payload['reward'] is None and
        payload.get('score', False) is None and payload.get('raw_score', False) is None and
        payload.get('metric_direction') == 'lower_is_better' and
        isinstance(payload.get('reason'), str) and bool(payload['reason']))
    if not result['artifacts'] and not malformed:
        return fail('original_verifier_timeout' if timed_out else 'original_result_missing')
    try:
        if text is not None:
            raw_reward = None if text.strip() == 'fail' and null_failure else float(text)
            basis = 'reward.txt'
        elif isinstance(payload, dict) and 'reward' in payload:
            raw_reward = payload['reward']
            basis = 'reward.json'
        else:
            raise ValueError('original reward absent')
        if not number(raw_reward) and not (raw_reward is None and null_failure):
            raise ValueError('original reward is neither finite nor source-defined null')
        result.update(raw_reward=raw_reward, reward_artifact='logs/' + basis,
            raw_reward_artifact='logs/' + basis,
            raw_reward_sha256=result['artifacts'][basis]['sha256'])
        if payload is None and not malformed:
            result['original_rewards'] = {'reward': raw_reward}
    except (ValueError, TypeError, KeyError):
        malformed = True
    # A leftover output after timeout or failed continuous invocation is never
    # proof of original completion. Its private payload/raw value remains.
    if timed_out:
        return fail('original_verifier_timeout')
    if type(returncode) is not int or returncode < 0 or continuous and returncode != 0:
        return fail('original_verifier_incomplete')
    if malformed:
        return fail('original_result_malformed')
    if notebook:
        if (not isinstance(payload, dict) or
                not all(key in payload for key in ('reward', 'score', 'raw_score', 'status', 'reason', 'subscores')) or
                not isinstance(payload['reason'], str) or not isinstance(payload['subscores'], list) or
                payload.get('metric_direction') != 'lower_is_better' or
                payload.get('status') != ('fail' if null_failure else 'ok')):
            return fail('original_result_malformed')
    if isinstance(payload, dict):
        duplicate_keys = ('reward', 'score', 'raw_score') if notebook else ('reward', 'score') if pyright else ('reward',)
        for key in duplicate_keys:
            if key in payload and (payload[key] != result['raw_reward'] or
                    payload[key] is not None and not number(payload[key])):
                return fail('original_result_conflict')
    if notebook:
        reason = payload.get('reason', '') if isinstance(payload, dict) else ''
        if reason == 'reward_computation_failed':
            return fail('original_computation_failed')
        # These exact branches in original compute_reward.py refer to the
        # original data assets, not candidate run/round-trip/fit failures.
        if (reason in ('Hidden input directory not found in holdout_dir', 'Hidden input set is empty') or
                reason.startswith(('Non-regular files in hidden input set:', 'Visible fit corpus not found under '))):
            return fail('original_inputs_unavailable')
    if not continuous:
        passed, effective, error = accepted(returncode, logs / 'reward.txt')
        if effective is None:
            result['error'] = error
            return fail('original_result_malformed')
        result.update(task_success=passed, status='passed' if passed else 'failed')
    else:
        result['status'] = 'completed'
    result.update(qualified=True, grader_execution='completed', reward=result['raw_reward'])
    return result

def checked(argv, timeout=60):
    process = subprocess.run([str(value) for value in argv], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=timeout)
    if process.returncode:
        raise RuntimeError(f"command failed {argv!r}: {process.stdout[-2000:]}")
    return process.stdout

def public_execution_environment(image_info, declared, public_layout=None, *, workdir=None):
    if declared is None:
        return None
    workdir=workdir or (public_layout or {}).get('task_state',{}).get('workdir') or image_info['Config'].get('WorkingDir') or '/app'
    paths = [row.split("=", 1)[1] for row in image_info["Config"].get("Env", []) if row.startswith("PATH=")]
    state_env = (public_layout or {}).get('task_state', {}).get('environment', {})
    if (not isinstance(declared, dict) or not declared or set(declared) - {'PATH', *state_env} or
            any(declared.get(key) != value for key, value in state_env.items()) or
            ('PATH' in declared and (len(paths) != 1 or declared['PATH'] != paths[0] + ":" + workdir.rstrip("/") + "/.local/bin"))):
        raise ValueError("official verifier only accepts declared original PATH plus workspace bin")
    return dict(declared)


def verify(task_manifest, workspace, image, network, output_parent, docker="docker", *, bootstrap_options=None, public_environment=None, resource_observer=None, public_layout=None, execution_contract=None, original_grader_runtime=None, retained_environment=None, native_root_excludes=None, benchmark_control=None):
    metadata = json.loads(Path(task_manifest).read_text())
    if metadata.get("identity", "").startswith("swe-bench-verified:"):
        if retained_environment is not None:
            raise ValueError("SWE original patch scorer requires a fresh official image")
        if bootstrap_options:
            raise ValueError('unregistered bootstrap parameters for SWE scorer')
        return verify_swe_dispatch(task_manifest,workspace,image,network,output_parent,docker,
            resource_observer=resource_observer, public_environment=public_environment, public_layout=public_layout,
            **({"original_grader_runtime":original_grader_runtime} if original_grader_runtime is not None else {}),
            **({"native_root_excludes":native_root_excludes} if native_root_excludes is not None else {}))
    scoring = require_supported_scoring(metadata)
    if metadata.get('public_dir'):
        __import__('scoring_contract').validate_public_execution_source(metadata)
    private = Path(metadata["private_verifier_dir"]).resolve(strict=True)
    original = private / "test.sh"
    if hash_file(original) != metadata.get("original_verifier_entry_sha256") or tree_fingerprint(private) != metadata.get("verifier_tree_sha256"):
        raise ValueError("private verifier differs from the materialized original source; rematerialize rather than modifying tests")
    source_execution_contract = execution_contract
    execution_contract = verifier_execution_contract(metadata)
    bootstrap = verifier_bootstrap.resolve(metadata, bootstrap_options)
    from original_graders import (QualificationBudget, registered_grade_receipt,
        infrastructure_environment, _deadline_tree_fingerprint)
    from scoring_contract import registered_scoring_receipt, load_scoring_receipt_hook, scoring_artifact_requirements
    receipt_contract = registered_scoring_receipt(metadata)
    receipt_hook = load_scoring_receipt_hook(receipt_contract) if receipt_contract else None
    qualification_budget = QualificationBudget() if receipt_hook is not None else None
    workdir=metadata.get('declared_workdir')
    if not isinstance(workdir,str) or not workdir.startswith('/') or '..' in Path(workdir).parts or workdir in ('/','/tests','/logs','/run','/dev','/proc','/sys'):
        raise ValueError('official original scorer requires a confined absolute task workspace')
    if network not in ("bridge", "none"):
        raise ValueError("explicit verifier network must be bridge or none")
    workspace = Path(workspace).resolve(strict=True)
    if not workspace.is_dir():
        raise ValueError("final workspace must be a directory")
    parent = Path(output_parent).resolve()
    parent.mkdir(parents=True, exist_ok=True)
    root = Path(tempfile.mkdtemp(prefix="verify-", dir=parent))
    root.chmod(0o700)
    logs = root / "logs"
    logs.mkdir()
    if retained_environment is None:
        copy = root / "verifier-workspace"
        copy.mkdir()
        checked(["cp", "-a", str(workspace) + "/.", str(copy)])
    # This host parent stays 0700; only the guest bind root inherits the public
    # workspace metadata. Retained live roots are checked without mutation.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "harness"))
    from workspace_metadata import preserve_root
    expected_root = (public_layout or {}).get('workspace_metadata')
    if retained_environment is None:
        copied_root = preserve_root(workspace, copy)
    info = json.loads(checked([docker, "image", "inspect", image]))[0]
    public_environment = public_execution_environment(info, public_environment, public_layout, workdir=workdir)
    from benchmark_control import attachment_options
    control_mounts, control_env = attachment_options(benchmark_control)
    public_environment = {**(public_environment or {}), **control_env} if benchmark_control else public_environment
    if public_layout is not None:
        if expected_root is not None:
            from workspace_metadata import validate_binding
            validate_binding(expected_root, info['Id'], workdir)
        state = public_layout['task_state']
        if public_layout.get('base_image_id') != info['Id'] or state.get('workdir') != workdir:
            raise ValueError('scorer layout differs from original public base image/workdir')
    if retained_environment is None:
        layout_mounts = []
        for source, destination, _ in control_mounts:
            layout_mounts += ['--mount', f'type=bind,src={source},dst={destination},readonly']
        # A private scorer has no checkpoints. These views are newly bound from
        # the final export, so no resident restore can retain an older dentry.
        state = (public_layout or {}).get('task_state', {})
        temporary_aliases = state.get('temporary_aliases', {})
        views = [] if public_layout is None else [*state['roots'], *[dict(path=path, relative=relative) for path, relative in temporary_aliases.items()]]
        for row in views:
            relative, alias = Path(row['relative']), row['path']
            source = copy / relative
            temporary = alias in ('/tmp', '/var/tmp') and temporary_aliases.get(alias) == row['relative']
            if (relative.is_absolute() or '..' in relative.parts or not relative.parts or
                    (relative.parts[0] != '.agentsfs-state' and not temporary) or
                    not alias.startswith('/') or '..' in Path(alias).parts or
                    alias in ('/', workdir, '/tests', '/logs', '/run', '/dev') or
                    source.is_symlink() or not source.is_dir() or not source.resolve().is_relative_to(copy)):
                raise ValueError('scorer managed HOME/cache export is not confined')
            layout_mounts += ['--mount', f'type=bind,src={source},dst={alias}']
    resources = metadata["declared_resources"]
    cpu = resources.get("cpus")
    memory = resources.get("memory") or (str(resources["memory_mb"]) + "m" if resources.get("memory_mb") else None)
    timeout = metadata.get("verifier_timeout_sec")
    phase_policy = None
    if source_execution_contract is not None:
        from original_graders import scorer_policy, resolve_stage_environment
        document = __import__('scoring_contract').parse_task_toml((Path(metadata['public_dir'])/'task.toml').read_text())
        phase_policy = scorer_policy(metadata, document, source_execution_contract, info['Id'], network)['effective']
        if info['Config'] != source_execution_contract['image']['config']:
            raise ValueError('actual original scorer image CONFIG differs')
        if phase_policy['workdir']!=workdir:raise ValueError('original scorer WORKDIR differs from prepared task workspace')
        timeout = phase_policy['timeout_sec']
        cpu = phase_policy['resources']['cpus']
        memory = str(phase_policy['resources']['memory_mb'])+'m'
    if not cpu or not memory or not timeout:
        raise ValueError("original task CPU, memory and verifier timeout must be declared")
    if receipt_hook is not None and phase_policy is None:
        raise ValueError('registered original qualification requires source-bound scorer phases')
    if retained_environment is not None:
        from original_graders import retained_module
        if source_execution_contract is None or phase_policy is None:
            raise ValueError('retained original grading requires source-bound scorer phases')
        retained_module().validate_descriptor(retained_environment,docker=docker)
        if retained_environment['binding']['task_identity']!=metadata['identity'] or retained_environment['phase_contract_sha256']!=source_execution_contract['contract_sha256']:
            raise ValueError('retained original task/source policy binding differs')
        retained_module().require_phase_mapping(source_execution_contract['phases']['agent']['effective'],
            source_execution_contract['phases']['scorer'])
        from retained_grading import sealed_workspace_root
        copied_root = sealed_workspace_root(retained_environment, workspace)

    argv = None
    bootstrap_id = uuid.uuid4().hex if bootstrap is not None else None
    if retained_environment is None:
        name = "standard-verifier-" + uuid.uuid4().hex
        argv = [docker, "run", "--rm", "--init", "--name", name, "--network", network,
            "--cpus", str(cpu), "--memory", str(memory), "--pids-limit", "256",
            "--mount", f"type=bind,src={copy},dst={workdir}",
            "--mount", f"type=bind,src={private},dst=/tests,readonly",
            "--mount", f"type=bind,src={logs},dst=/logs/verifier",
            "--workdir", workdir, "--entrypoint", "/bin/bash", info["Id"], "/tests/test.sh"]
        if phase_policy is not None:
            argv[-2:-2] = ['--user', str(phase_policy['user'])]
            declared_env = resolve_stage_environment(phase_policy['env'])
            argv[-2:-2] = [part for key, value in declared_env.items() for part in ('--env', key+'='+value)]
        if public_environment is not None:
            argv[-2:-2] = [part for key, value in public_environment.items() for part in ('--env', key + '=' + value)]
        argv[-2:-2] = layout_mounts
        if resource_observer is not None:
            argv[2:2] = resource_observer.docker_options("official_scorer", docker)
        if bootstrap is not None:
            # Bootstrap control lives outside /app, so candidate files cannot shadow
            # the registered hook. The original /tests tree remains read-only.
            argv[-2:-2] = ['--mount', 'type=bind,src=' + bootstrap['hook_path'] + ',dst=/agentsfs-verifier-bootstrap/task.sh,readonly']
            argv[-1:] = ['-c', verifier_bootstrap.command(bootstrap, bootstrap_id)]
    result = {"identity": metadata["identity"], "status": "failed", "reward": None,
              "phase": "private_original_verifier_outside_measured_tool_and_checkpoint_phase",
              "source_workspace": str(workspace), "verifier_workspace": str(workspace if retained_environment is not None else copy),
              "source_workspace_mounted": retained_environment is not None, "workspace_metadata": copied_root, "network": network, "image_id": info["Id"],
              "test_sh_sha256": hash_file(original), "verifier_tree_sha256": tree_fingerprint(private),
              "resources": {"cpus": cpu, "memory": memory, "timeout_sec": timeout},
              "original_declared_resources": resources, "build_timeout_sec": metadata.get("build_timeout_sec"),
              "storage_quota_enforced": False, "run_dir": str(root), "argv": ["<private-original-phase-env>" if phase_policy is not None else value for value in argv] if argv is not None else None}
    result['verifier_artifact_root'] = str(logs)
    if public_environment is not None:
        result["public_execution_environment"] = dict(public_environment)
        result["public_execution_environment_scope"] = "original image PATH with declared appended workspace bin; original tests unchanged"
    if public_layout is not None:
        result['public_task_layout'] = dict(public_layout,
            export_views='actual retained task mappings; no fresh export views' if retained_environment is not None else 'fresh private scorer binds from final workspace; no native checkpoint or resident restore',
            original_scoring_image_preserved=True)
    if bootstrap is not None:
        result.update(status='infrastructure_error', bootstrap_phase='network',
                      verifier_bootstrap={**bootstrap, 'receipt_id': bootstrap_id, 'prepared': False,
                         'phase_timeout_scope': 'all phases and original grader share the original verifier timeout'})
    if execution_contract is not None:
        if any(logs.iterdir()):
            raise ValueError('original grader requires a fresh empty private output directory')
        result['status'] = 'infrastructure_error'
        result['verifier_execution'] = {'contract': execution_contract, 'qualified': False,
            'fresh_empty_output_directory_before_start': True, 'artifact': 'logs/' + execution_contract['report_relative_path'],
            'test_sh_sha256': result['test_sh_sha256'], 'verifier_tree_sha256': result['verifier_tree_sha256'],
            'image_id': info['Id'], 'network': network,
            'invocation_provenance': 'unchanged checksum-bound /tests/test.sh in exact retained task environment' if retained_environment is not None else 'unchanged checksum-bound /tests/test.sh in exact private docker invocation'}
    (root / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    start = time.monotonic_ns()
    process = None
    timed_out = False
    admission = completion_readback = None
    environment = {**(resolve_stage_environment(phase_policy['env']) if phase_policy else {}), **(public_environment or {})}

    def private_phase(command, seconds):
        if retained_environment is not None:
            observed = retained_module().private_exec(retained_environment, command, cwd=workdir,
                user=phase_policy['user'], environment=environment, timeout=seconds, docker=docker)
        else:
            command_argv = [docker, 'exec', '--user', str(phase_policy['user']), '--workdir', workdir]
            command_argv += [part for key, value in environment.items() for part in ('--env', key+'='+value)]
            observed = subprocess.run([*command_argv, name, '/bin/bash', '-c', command],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=seconds, env=infrastructure_environment())
        return __import__('types').SimpleNamespace(return_code=observed.returncode,
            stdout=observed.stdout.decode(errors='replace'), stderr=observed.stderr.decode(errors='replace'))

    def prequalification():
        nonlocal admission
        reference = None
        deadline = qualification_budget.begin()
        try:
            reference = receipt_hook.image_reference(docker, info['Id'], root, infrastructure_environment(), deadline=deadline)
        finally:
            qualification_budget.finish(deadline, existing_cleanup_wall_sec=(reference or {}).get('existing_cleanup_wall_sec', 0))
        deadline = qualification_budget.begin()
        try:
            remaining = deadline-time.monotonic()
            admission = receipt_hook.admission(private_phase(receipt_hook.probe_command(remaining), remaining), reference)
            result['original_prerequisites'] = admission
            result['scoring_receipt_contract'] = receipt_contract
            if admission.get('qualified') is not True:
                raise ValueError('registered original prerequisites did not qualify')
        finally:
            qualification_budget.finish(deadline)

    def source_check(deadline):
        return dict(private_original_tests_unchanged=_deadline_tree_fingerprint(private, deadline)==metadata['verifier_tree_sha256'],
            scoring_receipt_source_unchanged=registered_scoring_receipt(metadata, deadline=deadline)==receipt_contract)

    def save_companion(name, content):
        path = logs/name
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError('original stdout/stderr companion is indirect or shared')
            stream.truncate(0)
            if isinstance(content, bytes):
                stream.write(content)
            else:
                with content.open('rb') as source:
                    shutil.copyfileobj(source, stream)
        parsed['artifacts'][name] = dict(bytes=path.stat().st_size, sha256=hash_file(path))

    try:
        if bootstrap is not None and network != bootstrap['required_network']:
            raise ValueError('explicit verifier network differs from registered bootstrap requirement')
        if retained_environment is not None:
            from original_graders import retained_module
            transport=retained_module()
            transport.prepare_private_roots(retained_environment,docker=docker)
            transport.private_copy(retained_environment,private,'/tests',upload=True,docker=docker)
            if bootstrap is not None:
                # The original registered hook remains outside candidate state.
                transport.private_copy(retained_environment,bootstrap['hook_path'],'/agentsfs-verifier-bootstrap/task.sh',upload=True,docker=docker)
            if receipt_hook is not None:
                prequalification()
            original_start = time.monotonic()
            command=verifier_bootstrap.command(bootstrap,bootstrap_id) if bootstrap is not None else '/bin/bash /tests/test.sh'
            try:
                process=transport.private_exec(retained_environment,command,cwd=workdir,user=phase_policy['user'],
                    environment=environment,timeout=float(timeout),docker=docker)
                (root/'verifier-output.log').write_bytes(process.stdout+process.stderr)
                if receipt_hook is not None:
                    original_stdout, original_stderr = process.stdout, process.stderr
            except subprocess.TimeoutExpired:
                timed_out=True
                process=__import__('types').SimpleNamespace(returncode=-9)
                (root/'verifier-output.log').write_bytes(b'original retained verifier timed out')
            result.update(exit_code=process.returncode,timed_out=timed_out,wall_ns=time.monotonic_ns()-start,
                          output_sha256=hash_file(root/'verifier-output.log'))
            (root/'result.json').write_text(json.dumps(result,indent=2)+'\n')
            try:
                transport.private_copy(retained_environment,'/logs/verifier/.',logs,upload=False,docker=docker)
            except Exception as error:
                # The timed-out exec's owner watchdog has already revoked this handle: a
                # leftover-output download then fails and must not replace the timeout cause.
                if not timed_out:
                    raise
                result['post_timeout_transfer_error']=f'{type(error).__name__}: {error}'
        else:
            if receipt_hook is not None:
                # Keep the exact same original image, private binds and declared
                # environment for read-only admission, original shell and readback.
                checked([*argv[:2], '-d', *argv[2:-1], '-c', 'sleep infinity'])
                prequalification()
                exec_argv = [docker, 'exec', '--user', str(phase_policy['user']), '--workdir', workdir]
                exec_argv += [part for key, value in environment.items() for part in ('--env', key+'='+value)]
                argv = [*exec_argv, name, '/bin/bash', '/tests/test.sh']
            original_start = time.monotonic()
            with (root / "verifier-output.log").open("wb") as output, (root / 'verifier-error.log').open('wb') as stderr:
                if bootstrap is not None:
                    result['bootstrap_phase'] = 'launch'
                process = subprocess.Popen(argv, stdout=output, stderr=stderr if receipt_hook is not None else subprocess.STDOUT, start_new_session=True, env=infrastructure_environment() if phase_policy is not None else None)
                if resource_observer is not None:
                    resource_observer.register_process("official_scorer_launcher", process.pid, owner_reference="original scorer Docker CLI Popen; container subtree measured separately")
                try:
                    process.wait(timeout=float(timeout))
                except subprocess.TimeoutExpired:
                    timed_out = True
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait()
        result.update(exit_code=process.returncode, timed_out=timed_out, wall_ns=time.monotonic_ns() - start)
        result['original_grader_wall_sec'] = time.monotonic()-original_start
        parsed = read_original_result(metadata['identity'], logs, process.returncode, timed_out=timed_out)
        result.update(parsed)
        if receipt_hook is not None:
            if retained_environment is None:
                original_stdout, original_stderr = root/'verifier-output.log', root/'verifier-error.log'
            if not timed_out:
                # These are the original Verifier's stdout/stderr companions,
                # captured from the actual unchanged shell invocation.
                save_companion('test-stdout.txt', original_stdout)
                save_companion('test-stderr.txt', original_stderr)
                deadline = None
                try:
                    deadline = qualification_budget.begin()
                    completion_readback = receipt_hook.completion_admission(
                        private_phase(receipt_hook.completion_command(), deadline-time.monotonic()), admission)
                except Exception as exc:
                    completion_readback = dict(qualified=False, error=type(exc).__name__)
                finally:
                    if deadline is not None:
                        qualification_budget.finish(deadline)
                result['original_extraction_readback'] = completion_readback
        if bootstrap is not None:
            phase = verifier_bootstrap.receipt(logs / verifier_bootstrap.RECEIPT, bootstrap, bootstrap_id)
            result['verifier_bootstrap']['receipt'] = phase
            result['bootstrap_phase'] = phase['phase']
            result['verifier_bootstrap']['prepared'] = phase['status'] == 'prepared'
            if phase['status'] != 'prepared':
                raise ValueError('registered original verifier bootstrap did not complete')
            reward_path = logs / 'reward.txt'
            if (reward_path.is_symlink() or not reward_path.is_file() or reward_path.stat().st_nlink != 1 or
                    reward_path.stat().st_size > 4096):
                raise ValueError('fresh original reward is not a bounded private regular artifact')
        if receipt_hook is not None:
            parsed = registered_grade_receipt(parsed, logs, qualification_budget=qualification_budget,
                source_check=source_check, required_artifacts=scoring_artifact_requirements(metadata),
                optional_artifacts=getattr(receipt_hook, 'LATER', ()),
                execution_validator=receipt_hook.validate,
                execution_context=dict(admission=admission, completion_readback=completion_readback,
                    invocation=dict(completed=not timed_out and process.returncode >= 0, return_code=process.returncode,
                        command_sha256=hashlib.sha256(b'/bin/bash /tests/test.sh').hexdigest()),
                    fresh_empty_output_directory_before_start=True))
        result.update(parsed)
        if metadata['identity'] == 'frontier-swe:pyright-type-checking-optimization':
            result.update(metric_direction='higher_is_better', primary_metric='geo_mean_speedup')
        passed, reward, error = parsed.get('task_success') is True, parsed.get('raw_reward'), parsed.get('error')
        if error:
            result['error'] = error
        if bootstrap is not None:
            result.update(raw_reward=reward, raw_reward_artifact='logs/reward.txt',
                          raw_reward_basis='unchanged original reward.txt',
                          raw_reward_sha256=hash_file(logs / 'reward.txt') if (logs / 'reward.txt').is_file() else None)
            recorded=verifier_bootstrap.score_receipt(logs,bootstrap)
            result['verifier_bootstrap']['original_score_receipt']=recorded
            if timed_out or reward is None or not recorded['qualified']:
                raise ValueError('original verifier completion or fresh reward/metrics unavailable')
            effective=min(reward,recorded['score'])
            passed=process.returncode==0 and effective==1
            result.update(status='passed' if passed else 'failed',reward=effective,
                          reward_basis='minimum_of_original_reward_txt_and_registered_original_metrics')
            result['verifier_bootstrap']['original_execution_qualified']=True
        if execution_contract is not None:
            receipt = ctrf_execution_receipt(logs / execution_contract['report_relative_path'],
                expected_tool=execution_contract['expected_tool'])
            result['raw_reward'] = reward
            result['raw_reward_artifact'] = 'logs/reward.txt'
            result['raw_reward_sha256'] = hash_file(logs / 'reward.txt') if (logs / 'reward.txt').is_file() else None
            result['verifier_execution']['report'] = receipt
            expected_reward = 0 if (receipt.get('summary') or {}).get('failed', 0) else 1
            infrastructure = ('original grader timed out before confirmed completion' if timed_out else
                'original grader process did not exit cleanly' if process.returncode != 0 else
                receipt['error'] if not receipt['passed'] else
                'original reward missing or invalid' if reward is None else
                'original reward differs from recorded original test failures' if reward != expected_reward else None)
            result['verifier_execution']['qualified'] = infrastructure is None
            if infrastructure:
                if error:
                    result['original_reward_error'] = error
                result.update(status='infrastructure_error', reward=None, error=infrastructure,
                              infrastructure_reason='original_verifier_execution_unqualified')
        # Generic shells have no registered completion/test-count contract:
        # retain their original accepted() reward even on an ordinary nonzero exit.
        result['qualified'] = (type(process.returncode) is int and process.returncode >= 0 and
            not timed_out and result.get('qualified') is True and result.get('status') != 'infrastructure_error' and
            (process.returncode == 0 or (execution_contract is None and bootstrap is None)))
    except Exception as exc:
        result['qualified'] = False
        result["error"] = type(exc).__name__ if receipt_hook is not None else f"{type(exc).__name__}: {exc}"
        if getattr(exc,'private_transfer_error',None) is not None:
            result['private_transfer_error']=exc.private_transfer_error
        if execution_contract is not None or bootstrap is not None:
            result.update(status='infrastructure_error', reward=None, infrastructure_reason='original_verifier_execution_error')
        if bootstrap is not None:
            result['verifier_bootstrap']['original_execution_qualified']=False
    finally:
        if retained_environment is not None:
            result.update(container_removed=False,retained_owner_cleanup_required=True,
                retained_environment=retained_environment,phase='private_original_grading_in_exact_retained_task_after_measurement_seal')
            if execution_contract is not None:result['verifier_execution']['cleanup_confirmed']=False
        else:
            try:
                if checked([docker, "ps", "-aq", "--filter", f"name=^/{name}$"]).strip():
                    checked([docker, "rm", "--force", name])
                if checked([docker, "ps", "-aq", "--filter", f"name=^/{name}$"]).strip():
                    raise RuntimeError("original verifier container did not drain")
                result["container_removed"] = True
                if bootstrap is not None:
                    result['verifier_bootstrap']['cleanup_confirmed']=True
                if execution_contract is not None:
                    result['verifier_execution']['cleanup_confirmed'] = True
            except Exception as exc:
                result.update(cleanup_error=str(exc), container_removed=False)
                if execution_contract is not None:
                    result['verifier_execution']['cleanup_confirmed'] = False
                if bootstrap is not None:
                    result['verifier_bootstrap']['cleanup_confirmed'] = False
        if qualification_budget is not None:
            if 'scoring_receipt_source_unchanged' not in result:
                deadline = None
                try:
                    deadline = qualification_budget.begin()
                    result.update(source_check(deadline))
                except Exception:
                    result.update(private_original_tests_unchanged=False, scoring_receipt_source_unchanged=False)
                finally:
                    if deadline is not None:
                        qualification_budget.finish(deadline)
            result['qualification_budget'] = qualification_budget.receipt()
            if not result['qualification_budget']['within_budget'] or not result.get('scoring_receipt_source_unchanged'):
                result.update(qualified=False, status='infrastructure_error', reward=None)
        else:
            result['private_original_tests_unchanged'] = tree_fingerprint(private) == metadata['verifier_tree_sha256']
        if not result['private_original_tests_unchanged']:
            result['qualified'] = False
            result.update(status="failed", error="private original verifier changed during execution")
            if execution_contract is not None or bootstrap is not None:
                result.update(status='infrastructure_error', reward=None)
            if execution_contract is not None:
                result['verifier_execution'].update(qualified=False, integrity_unchanged=False)
        elif execution_contract is not None:
            result['verifier_execution']['integrity_unchanged'] = True
        if bootstrap is not None:
            result['verifier_bootstrap']['integrity_unchanged']=tree_fingerprint(private)==metadata['verifier_tree_sha256']
            if not result['verifier_bootstrap']['integrity_unchanged']:
                result['verifier_bootstrap']['original_execution_qualified']=False
            try:
                current = verifier_bootstrap.resolve(metadata, bootstrap_options)
                unchanged = current == bootstrap
            except Exception:
                unchanged = False
            result['verifier_bootstrap']['bootstrap_source_integrity_unchanged']=unchanged
            if not unchanged:
                result.update(status='infrastructure_error', reward=None,
                              infrastructure_reason='registered_bootstrap_source_changed')
                result['verifier_bootstrap']['original_execution_qualified']=False
        # Only the time limit failed while the original grader itself ran: the unchanged tests,
        # qualification budget, receipt source and bootstrap source all held, and any registered
        # bootstrap had finished (a timeout inside the bootstrap never reached the original grader).
        timeout_failure = (timed_out and result['private_original_tests_unchanged'] is True and
            (bootstrap is None or (result.get('verifier_bootstrap') or {}).get('prepared') is True) and
            (result.get('qualification_budget') or {}).get('within_budget', True) is True and
            result.get('scoring_receipt_source_unchanged', True) is True and
            (result.get('verifier_bootstrap') or {}).get('bootstrap_source_integrity_unchanged', True) is True)
        result['qualified'] = (result.get('qualified') is True and result['private_original_tests_unchanged'] and
            result.get('status') != 'infrastructure_error')
        result['grader_execution'] = 'completed' if result['qualified'] else 'infrastructure_error'
        if not result['qualified']:
            result.update(status='infrastructure_error', reward=None)
        if not metadata['identity'].startswith('frontier-swe:'):
            result['task_success'] = result['status'] == 'passed' if result['qualified'] else None
        else:
            result['task_success'] = None
        if timeout_failure:
            # The original verifier exceeded the task's own declared timeout: a scored task
            # failure with no reward, as the official runner records it.
            result.pop('infrastructure_reason', None)
            result.update(status='failed', reward=None, task_success=False, qualified=True,
                          grader_execution='timed_out', failure_reason='original_verifier_timeout')
        result["output_sha256"] = hash_file(root / "verifier-output.log") if (root / "verifier-output.log").exists() else None
        (root / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    return result

def cleanup_swe_record(record, docker="docker"):
    """Exact owned SDK-container cleanup; no measured workspace bind exists."""
    name = record.get("container_name")
    labels = record.get("ownership_labels", {})
    if not name or labels != {"agentsfs.scorer":"swe-official", "agentsfs.scoring_container":name}:
        raise ValueError("SWE scorer ownership record absent; refuse broad cleanup")
    ids = checked([docker,"ps","-aq","--filter","name=^/"+name+"$"]).strip().splitlines()
    if not ids:
        return True
    if len(ids) != 1:
        raise ValueError("SWE scorer exact name matches multiple containers")
    info = json.loads(checked([docker,"inspect",ids[0]]))[0]
    if info.get("Image") != record.get("image_id") or any(info.get("Config",{}).get("Labels",{}).get(key) != value for key,value in labels.items()):
        raise ValueError("SWE scorer container image/labels differ; retained")
    checked([docker,"rm","--force",info["Id"]])
    return not checked([docker,"ps","-aq","--filter","name=^/"+name+"$"]).strip()


def verify_swe_dispatch(task_manifest, workspace, image, network, output_parent, docker="docker", *, resource_observer=None, public_layout=None, public_environment=None, original_grader_runtime=None, native_root_excludes=None):
    metadata = json.loads(Path(task_manifest).read_text())
    require_supported_scoring(metadata,allow_swe=True)
    from swe_adapter import validate_profile
    profile = validate_profile(metadata["experimental_resource_profile"])
    if network != profile["network"]:
        raise ValueError("explicit SWE verifier network differs from prepared OUR profile")
    from original_graders import _runtime_script
    runtime = _runtime_script().inspect(Path(__file__).resolve().parents[2], 'swe-bench-verified')
    if original_grader_runtime != runtime:
        raise ValueError('prepared original SWE scorer SDK receipt absent or differs; explicit setup required')
    interpreter = runtime['python']
    if os.environ.get('AGENTFS_SWE_SCORER_PYTHON') not in (None, interpreter):
        raise ValueError('SWE scorer Python override differs from inspected isolated interpreter')
    if not Path(interpreter).is_file():
        raise ValueError("configured isolated SWE scorer Python is absent; no global install fallback")
    info = json.loads(checked([docker,"image","inspect",image]))[0]
    image_id = info["Id"]
    parent=Path(output_parent).resolve();parent.mkdir(parents=True,exist_ok=True);parent.chmod(0o700)
    before=set(parent.glob("verify-*"))
    argv=isolated_sdk_command(interpreter,Path(__file__).with_name("swe_adapter.py"),"verify-workspace",
          "--task-manifest",str(Path(task_manifest).resolve()),"--workspace",str(Path(workspace).resolve()),
          "--image-id",image_id,"--output-parent",str(parent),"--network",network)
    # Sidecars are host-owned inputs outside the measured candidate namespace.
    # The isolated interpreter revalidates their preparation/manifest bindings.
    sidecars = []
    try:
        for flag, value in (('--public-layout', public_layout), ('--public-environment', public_environment),
                            ('--native-root-excludes', native_root_excludes)):
            if value is not None:
                descriptor, spelling = tempfile.mkstemp(prefix='swe-dispatch-', suffix='.json', dir=parent)
                path = Path(spelling);sidecars.append(path)
                with os.fdopen(descriptor, 'w') as stream:
                    json.dump(value, stream)
                argv += [flag, str(path)]
        environment = {key:value for key,value in os.environ.items() if key in {
            'PATH', 'HOME', 'TMPDIR', 'LANG', 'LC_ALL', 'LC_CTYPE', 'SSL_CERT_FILE', 'SSL_CERT_DIR',
            'DOCKER_HOST', 'DOCKER_TLS_VERIFY', 'DOCKER_CERT_PATH', 'DOCKER_CONTEXT', 'DOCKER_CONFIG'}}
        process=subprocess.Popen(argv,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,start_new_session=False,env=environment)
    except BaseException:
        for path in sidecars:
            path.unlink(missing_ok=True)
        raise
    if resource_observer is not None:
        resource_observer.register_process("official_scorer_dispatcher", process.pid, owner_reference="SWE official adapter dispatcher Popen; SDK container resources separate/unavailable")
    outer_timeout=False
    try:
        output,_=process.communicate(timeout=float(profile["verifier_timeout_sec"])+180)
    except subprocess.TimeoutExpired:
        outer_timeout=True
        # Inherit the dispatcher group so the matrix outer fence reaches us.
        # Internal expiry stops this exact adapter PID, then verifies Docker cleanup.
        process.kill()
        output,_=process.communicate(timeout=10)
    finally:
        for path in sidecars:
            path.unlink(missing_ok=True)
    directories=set(parent.glob("verify-*"))-before
    if len(directories)!=1:
        raise RuntimeError("SWE dispatch did not create one fresh owned verifier result directory")
    root=directories.pop()
    (root/"dispatcher-output.log").write_text(output)
    (root/"dispatcher-output.log").chmod(0o600)
    result_path=root/"result.json"
    result=json.loads(result_path.read_text()) if result_path.exists() else {"identity":metadata["identity"],"status":"infrastructure_error","reward":None,"container_removed":False}
    if outer_timeout:
        result.update(status="infrastructure_error",reward=None,timed_out=True,error="SWE adapter outer evaluation/cleanup bound exceeded")
        try:result["container_removed"]=cleanup_swe_record(result,docker)
        except Exception as exc:result.update(container_removed=False,cleanup_error=str(exc))
    result.update(dispatcher_exit_code=process.returncode,exit_code=process.returncode,
                  exit_code_basis="adapter process status; official resolved score comes from fresh report",
                  timed_out=outer_timeout,source_workspace=str(Path(workspace).resolve()),
                  original_verifier_entry_sha256=grader_identity(metadata),run_dir=str(root))
    if result.get("status") in ("passed","failed") and (type(result.get("reward")) not in (int,float) or result["reward"] not in (0,1)):
        result.update(status="infrastructure_error",reward=None,qualified=False,error="SWE outcome lacks fresh official reward proof")
    result_path.write_text(json.dumps(result,indent=2)+"\n")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--task-manifest", type=Path, required=True)
    parser.add_argument("--workspace", type=Path, required=True)
    parser.add_argument("--image", required=True)
    parser.add_argument("--network", choices=("bridge", "none"), required=True, help="original bootstrap may require bridge; this phase is outside measured work")
    parser.add_argument("--output", type=Path, default=Path("/var/tmp/standard-verifiers"))
    parser.add_argument("--docker", default="docker")
    parser.add_argument('--bootstrap-option', action='append', default=[], metavar='NAME=VALUE',
                        help='explicit registered verifier-only parameter; empty values remain meaningful')
    args = parser.parse_args()
    options = {}
    for item in args.bootstrap_option:
        key, sep, value = item.partition('=')
        if not sep or key in options:
            parser.error('unique --bootstrap-option NAME=VALUE declarations required')
        options[key] = value
    result = verify(args.task_manifest, args.workspace, args.image, args.network, args.output, args.docker, bootstrap_options=options)
    print(json.dumps(result, sort_keys=True))
    return 0 if result["status"] == "passed" else 1

if __name__ == "__main__":
    raise SystemExit(main())
