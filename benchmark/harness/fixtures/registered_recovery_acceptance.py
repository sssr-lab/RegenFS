"""Zero-paid registered fault through the maintained task controller/native driver.

This fixture supplies real HTTP responses and a separate original GoalAuditor
endpoint. It never substitutes a native save/restore, public session or tool.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import threading
import sys
import time
import uuid

from events import atomic_json
from fixtures.scripted_provider import ScriptedProvider
from goal import Budget
from runner import run_trial
from fixtures.agentsfs_acceptance import layout_code

REQUIRED = b'LIVE_PARITY_REQUIRED_OK\n'
CONTINUED = b'REGISTERED-RECOVERY-CONTINUED\n'
IDENTITY = dict(suite='acceptance', task_id='live-parity')


def cpu_probe_code(phase):
    """Small real CPU work in the existing fixture's native task tools/helper."""
    return ("import json,time,os; from pathlib import Path\n"
            "begin=time.monotonic_ns(); cpu=time.process_time()\n"
            "while time.process_time()-cpu < .15: pass\n"
            "row=dict(cpu_seconds=time.process_time()-cpu, begin_monotonic_ns=begin, "
            "end_monotonic_ns=time.monotonic_ns(), pid=os.getpid(), "
            "membership=Path('/proc/self/cgroup').read_text() if Path('/proc/self/cgroup').exists() else None)\n"
            "path=Path('crab-accounting-cpu.json'); rows=json.loads(path.read_text()) if path.exists() else {}\n"
            "rows[" + repr(phase) + "]=row; path.write_text(json.dumps(rows))\n"
            "print('CRAB_ACCOUNTING_CPU '+json.dumps(dict(phase=" + repr(phase) + ",**row)))")


class AccountingGapProbe:
    """Observe existing restore events; run one real owned helper in the gap."""
    def __init__(self, root, output, receipt):
        self.root, self.output, self.receipt = Path(root), Path(output), receipt
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.run, name='fixture-accounting-gap', daemon=True)
        self.result = dict(qualified=False, reason='native restore gap/helper proof absent')
        self.thread.start()

    def records(self):
        path = self.output/'trial/events.jsonl'
        if not path.is_file():
            return []
        content = path.read_bytes()
        return [json.loads(line) for line in content.split(b'\n')[:-1] if line]

    def run(self):
        try:
            while not self.stop.wait(.01):
                if not any(row.get('event')=='native-task-resource-sealed' and row.get('boundary')=='before_restore'
                           for row in self.records()):
                    continue
                from native_resource_collection import validate_parent_receipt, observed_cgroup_mount
                cg = Path(self.receipt['cgroup_root'])
                parent = validate_parent_receipt(self.receipt, cg, observed_cgroup_mount(cg, Path('/proc/self/mountinfo')))
                command = [sys.executable, str(self.root/'benchmark/harness/trace/resource_metrics.py'),
                    'exec-in-cgroup', str(parent/'native-helpers'), '--', sys.executable, '-c', cpu_probe_code('restore-helper')]
                # The helper writes only its fixture-owned output directory.
                observed = subprocess.run(command, cwd=self.output, capture_output=True, text=True, timeout=15)
                if observed.returncode:
                    raise RuntimeError('owned fixture helper failed: '+observed.stderr[-1000:])
                lines = [line.removeprefix('CRAB_ACCOUNTING_CPU ') for line in observed.stdout.splitlines()
                         if line.startswith('CRAB_ACCOUNTING_CPU ')]
                self.result['helper'] = json.loads(lines[-1])
                return
        except Exception as error:
            self.result['reason'] = type(error).__name__+': '+str(error)

    def finish(self):
        self.stop.set()
        self.thread.join(timeout=20)
        records = self.records()
        starts = [row['monotonic_ns'] for row in records if row.get('event')=='native-task-resource-sealed' and row.get('boundary')=='before_restore']
        ends = [row['monotonic_ns'] for row in records if row.get('event')=='native-task-resource-bound' and row.get('phase')=='restored']
        helper = self.result.get('helper', {})
        phases = {}
        def scan(value):
            if isinstance(value, dict):
                for item in value.values(): scan(item)
            elif isinstance(value, list):
                for item in value: scan(item)
            elif isinstance(value, str):
                for line in value.splitlines():
                    if line.startswith('CRAB_ACCOUNTING_CPU '):
                        row = json.loads(line.removeprefix('CRAB_ACCOUNTING_CPU '))
                        phases[row['phase']] = row
        scan(records)
        expected_helper = str(Path(self.receipt['mount']['root']) /
            Path(self.receipt['cgroup_path']).relative_to(self.receipt['cgroup_root'])/'native-helpers')
        qualified = (not self.thread.is_alive() and len(starts)==len(ends)==1 and
            starts[0] <= helper.get('begin_monotonic_ns',0) < helper.get('end_monotonic_ns',0) <= ends[0] and
            helper.get('membership') == '0::'+expected_helper+'\n' and helper.get('cpu_seconds',0)>=.1 and
            all(phases.get(phase,{}).get('cpu_seconds',0)>=.1 for phase in ('create','verify')))
        self.result.update(qualified=qualified, reason=None if qualified else self.result['reason'],
            task_phases=phases, restore_sealed_monotonic_ns=starts, restore_bound_monotonic_ns=ends)
        atomic_json(self.output/'crab-accounting-probe.json', self.result)
        return self.result


def commands(state=None, *, accounting_cpu=False):
    initial = "from pathlib import Path; Path('required-output').write_bytes(" + repr(REQUIRED) + ")"
    continued = ("from pathlib import Path; assert Path('required-output').read_bytes() == " + repr(REQUIRED) +
                 "; Path('continuation-proof').write_bytes(" + repr(CONTINUED) + ")")
    return ['python3 -c ' + shlex.quote(value + ('\n' + layout_code(state, phase) if state else '') +
            ('\n' + cpu_probe_code(phase) if accounting_cpu else ''))
            for value, phase in ((initial, 'create'), (continued, 'verify'))]


def script(boundary, state=None, *, accounting_cpu=False):
    if boundary not in ('round', 'tool'):
        raise ValueError('registered fixture boundary must be round or tool')
    first, continued = commands(state, accounting_cpu=accounting_cpu)
    complete = [dict(tool='update_goal', arguments=dict(status='complete')), dict(text='Public fixture completed.')]
    return [dict(tool='bash', arguments=dict(command=first)),
            *(complete if boundary == 'round' else []),
            dict(tool='bash', arguments=dict(command=continued)), *complete]


def audit_receipt(evidence, instruction, state=None, *, accounting_cpu=False):
    """A completion response requires actual task bytes and real validation."""
    if evidence.get('goal') != instruction or evidence.get('task_identity') != IDENTITY:
        raise ValueError('registered auditor changed the original public task identity')
    if evidence.get('source_integrity', {}).get('instruction_sha256') != hashlib.sha256(instruction.encode()).hexdigest():
        raise ValueError('registered auditor lacks the exact original instruction hash')
    hashes = {}
    for name, content in (('required-output', REQUIRED), ('continuation-proof', CONTINUED)):
        digest = hashlib.sha256(content).hexdigest()
        entry = evidence.get('workspace_changes', {}).get(name, {}).get('after', {})
        excerpt = evidence.get('changed_file_contents', {}).get(name, {})
        if (entry.get('type') != 'file' or entry.get('sha256') != digest or
                excerpt.get('text') != content.decode() or excerpt.get('truncated') is not False):
            raise ValueError('registered auditor lacks exact restored/continued public bytes: ' + name)
        hashes[name] = digest
    successful = [row for row in evidence.get('native_transcript', [])
                  if row.get('event_type') == 'tool_end' and row.get('tool') == 'bash'
                  and row.get('arguments', {}).get('command') == commands(state, accounting_cpu=accounting_cpu)[1]
                  and row.get('result', {}).get('details', {}).get('exitCode') == 0
                  and row.get('result', {}).get('isError') is not True and not row.get('error')]
    if not successful:
        raise ValueError('registered auditor lacks the actual successful post-restore Pi Bash validation')
    return dict(task_identity=IDENTITY, instruction_sha256=hashlib.sha256(instruction.encode()).hexdigest(),
                artifact_sha256=hashes, successful_continuation_receipts=len(successful))


def removed_containers(records, expected_count=2):
    names = sorted({row['container'] for row in records if row.get('event') == 'container-worker-ready'})
    receipts = []
    for name in names:
        probe = subprocess.run(['docker', 'container', 'inspect', name], capture_output=True, text=True, timeout=15)
        absent = probe.returncode != 0 and ('No such container:' in probe.stderr or 'No such object:' in probe.stderr)
        receipts.append(dict(container=name, removed=absent, inspection_exit_code=probe.returncode,
                             authority='actual Docker container inspect after maintained owner cleanup'))
    return dict(qualified=len(receipts) == expected_count and all(row['removed'] for row in receipts), containers=receipts)


def crab_cleanup(config, records, recovery):
    """Observe the exact owned runc sandbox after original SDK cleanup."""
    native = config['native_environment']
    point = recovery.get('native_point') or {}
    sandbox = point.get('sandbox_id')
    restored = [row for row in records if row.get('event') == 'registered-recovery-restored']
    if (not isinstance(sandbox, str) or re.fullmatch(r'[A-Za-z0-9_-]{1,80}', sandbox) is None or
            len(restored) != 1 or any(restored[0].get(key) != sandbox for key in ('original_container', 'restored_container'))):
        return dict(qualified=False, reason='no restored native point bound to the exact original sandbox; absence not inferred')
    directory = Path(native['directory']).resolve(strict=True)
    engine_path = Path(native['engine_config']).resolve(strict=True)
    if (engine_path.parent != directory or
            hashlib.sha256(engine_path.read_bytes()).hexdigest() != native['engine_config_sha256']):
        raise ValueError('owned native cleanup engine configuration binding differs')
    engine = json.loads(engine_path.read_text())
    runtime_root = Path(engine['storage_planes']['runtime_root']).resolve(strict=True)
    # prepare_crab_environment passes directory/'engine' to isolated_config;
    # the original Engine appends runtime-state/bundles to that runtime root.
    if runtime_root != directory / 'engine/runtime' or engine.get('runc', {}).get('paths'):
        raise ValueError('native cleanup requires the declared owned runtime path, without custom path overrides')
    prefix = native['dataset_prefix']
    if (engine.get('zfs_dataset_prefix') != prefix or not isinstance(prefix, str) or
            re.fullmatch(r'[A-Za-z0-9_.:/-]+', prefix) is None or
            'pi-harness-' not in prefix or '/' not in prefix):
        raise ValueError('native cleanup dataset differs from the declared owned namespace')
    tool = native['native_toolchain']['tools']['runc']
    executable = Path(tool['path']).resolve(strict=True)
    if not executable.is_file() or not os.access(executable, os.X_OK):
        raise ValueError('native cleanup runc executable unavailable')
    command = [str(executable), '--root', str(runtime_root / 'runtime-state'), 'state', sandbox]
    observed = subprocess.run(command, capture_output=True, text=True, timeout=30)
    # Permission/daemon/tool failures are not an absence receipt. Original runc
    # emits this explicit diagnostic for an already deleted container.
    absent = observed.returncode != 0 and bool(re.search(r'\bcontainer (?:does not exist|not found)\b', observed.stderr.lower()))
    state = runtime_root / 'runtime-state' / sandbox
    bundle = runtime_root / 'bundles' / sandbox
    state_absent = not state.exists() and not state.is_symlink()
    bundle_absent = not bundle.exists() and not bundle.is_symlink()
    # Original RuncRuntime.delete destroys the live dataset and runtime state,
    # but retains the OCI bundle directory/config. Do not delete or require
    # absence of those static artifacts (or separate checkpoint evidence).
    zfs = native['native_toolchain']['tools']['zfs']
    zfs_binary = Path(zfs['path']).resolve(strict=True)
    if not zfs_binary.is_file() or not os.access(zfs_binary, os.X_OK):
        raise ValueError('native cleanup zfs executable unavailable')
    dataset = prefix + '/' + sandbox
    zfs_command = [str(zfs_binary), 'list', '-H', '-o', 'name', dataset]
    zfs_observed = subprocess.run(zfs_command, capture_output=True, text=True, timeout=30)
    dataset_absent = zfs_observed.returncode != 0 and bool(re.search(
        r"cannot open ['\"]" + re.escape(dataset) + r"['\"]: dataset does not exist", zfs_observed.stderr))
    mountinfo = Path('/proc/self/mountinfo').read_text()
    mounts = []
    for line in mountinfo.splitlines():
        before, after = line.split(' - ', 1)
        fields, filesystem = before.split(), after.split()
        decode = lambda text: re.sub(r'\\([0-7]{3})', lambda value: chr(int(value[1], 8)), text)
        mountpoint, source = decode(fields[4]), decode(filesystem[1])
        if (mountpoint == str(bundle) or mountpoint.startswith(str(bundle) + '/') or
                source == dataset or source.startswith(dataset + '/') or source.startswith(dataset + '@')):
            mounts.append(dict(mount_id=fields[0], mountpoint=mountpoint, source=source, filesystem=filesystem[0]))
    unmounted = not mounts and not bundle.is_symlink()
    return dict(qualified=absent and state_absent and dataset_absent and unmounted, sandbox_id=sandbox,
        authority='pinned runc missing, exact runtime state and ZFS dataset absent, and no owned bundle/dataset mount; static OCI bundle may remain',
        command=command, exit_code=observed.returncode,
        explicit_container_missing=absent, stderr_sha256=hashlib.sha256(observed.stderr.encode()).hexdigest(),
        runtime_state_absent=state_absent, owned_bundle_absent=bundle_absent,
        static_bundle_retained=not bundle_absent, owned_mounts_absent=unmounted, owned_mounts=mounts,
        mountinfo_sha256=hashlib.sha256(mountinfo.encode()).hexdigest(),
        dataset=dataset, dataset_absent=dataset_absent, zfs_command=zfs_command,
        zfs_exit_code=zfs_observed.returncode,
        zfs_stderr_sha256=hashlib.sha256(zfs_observed.stderr.encode()).hexdigest())


def session_receipt(output, system, recovery):
    directory = Path(output) / 'trial/registered-recovery'
    original, restored, final = [json.loads((directory / name).read_text()) for name in
                                 ('session-original.json', 'session-restored.json', 'session-final.json')]
    goals = [(row.get('nativeGoal') or {}).get('goal') or {} for row in (original, restored, final)]
    resident = system in ('contextfs', 'crab')
    same_session = original.get('id') == restored.get('id') == final.get('id') and bool(original.get('id'))
    same_incarnation = original.get('incarnation') == restored.get('incarnation') == final.get('incarnation') and bool(original.get('incarnation'))
    execution_matches = same_incarnation if resident else (
        bool(restored.get('incarnation')) and original.get('incarnation') != restored.get('incarnation') and
        restored.get('incarnation') == final.get('incarnation'))
    expected = (recovery.get('validation_goal') or {}).get('goal_id', goals[0].get('goalId'))
    goal_matches = (bool(goals[0].get('goalId')) and goals[0].get('goalId') == goals[1].get('goalId') and
                    goals[0].get('objective') == goals[1].get('objective') and goals[2].get('goalId') == expected and
                    goals[2].get('status') == 'complete')
    exact_context = (system != 'contextfs' or original.get('leafId') == restored.get('leafId') and goals[0] == goals[1])
    return dict(qualified=same_session and goal_matches and exact_context and execution_matches,
        session_id=original.get('id'), original_incarnation=original.get('incarnation'),
        restored_incarnation=restored.get('incarnation'), final_incarnation=final.get('incarnation'),
        same_incarnation=same_incarnation, process_restore=system == 'crab',
        original_goal_id=goals[0].get('goalId'), restored_goal_id=goals[1].get('goalId'), final_goal_id=goals[2].get('goalId'),
        original_leaf_id=original.get('leafId'), restored_leaf_id=restored.get('leafId'),
        exact_original_contextfs_goal_and_leaf=exact_context if system == 'contextfs' else None)


def post_restore_checkpoint(recovery, sessions):
    proof = recovery.get('continuation_checkpoint') or {}
    return (proof.get('qualified') is True and type(proof.get('recovery_epoch')) is int and proof['recovery_epoch'] > 0
        and bool(proof.get('tool_call_id')) and proof['tool_call_id'] in recovery.get('continuation_tool_call_ids', [])
        and proof.get('session_id') == sessions.get('session_id') and bool(proof.get('incarnation'))
        and proof['incarnation'] == sessions.get('final_incarnation') and bool(proof.get('original_point'))
        and proof['original_point'] == recovery.get('native_point') and bool(proof.get('subsequent_point'))
        and proof['subsequent_point'] != proof['original_point'])


def acceptance(root, runtime, output, config, boundary='round', runtime_profile='native'):
    parent_receipt = config.get('native_environment', {}).get('owned_parent_resources', {})
    accounting = config.get('resource_accounting', config.get('native_environment', {}).get('resource_accounting', {}))
    accounting_required = config.get('system') == 'crab' and accounting.get('delegated_parent') is not None
    accounting_cpu = config.get('system') == 'crab' and (accounting_required or parent_receipt.get('status') == 'observing')
    steps = script(boundary, config.get('task_state'), accounting_cpu=accounting_cpu)
    system = config.get('system', 'agentsfs')
    output = Path(output).resolve()
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    source = output / 'source'
    source.mkdir()
    source.chmod(0o755)  # Public task root; the enclosing evidence directory stays private.
    instruction = ('Write required-output with exactly LIVE_PARITY_REQUIRED_OK followed by newline. '
                   'Preserve these required task bytes and perform fresh real validation after controlled recovery.\n')
    document = output / 'original-task.md'
    document.write_text(instruction)
    suffix = uuid.uuid4().hex.upper()
    names = dict(agent='PI_REGISTERED_AGENT_' + suffix, auditor='PI_REGISTERED_AUDITOR_' + suffix,
                 endpoint='PI_REGISTERED_AUDIT_URL_' + suffix)
    values = {names['agent']: 'fixture-agent-' + suffix, names['auditor']: 'fixture-auditor-' + suffix}
    if any(name in os.environ for name in names.values()):
        raise RuntimeError('fresh fixture host credential names already exist')
    audits, errors = [], []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_POST(self):
            try:
                size = int(self.headers.get('Content-Length', '0'))
                if self.path != '/v1/chat/completions' or size <= 0 or size > 16 * 1024 * 1024 or audits:
                    raise ValueError('registered fixture permits one bounded original public audit')
                if self.headers.get('Authorization') != 'Bearer ' + values[names['auditor']]:
                    raise ValueError('registered auditor did not use its separate host credential')
                payload = json.loads(self.rfile.read(size))
                observed = audit_receipt(json.loads(payload['messages'][-1]['content']), instruction, config.get('task_state'), accounting_cpu=accounting_cpu)
                audits.append(observed)
                verdict = dict(achieved=True, feedback='Actual restored bytes and real continuation verified.')
                body = json.dumps(dict(choices=[dict(message=dict(content=json.dumps(verdict)), finish_reason='stop')],
                    usage=dict(prompt_tokens=10, completion_tokens=5, total_tokens=15))).encode()
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except Exception as error:
                errors.append(str(error))
                self.send_error(400, 'registered fixture public evidence contract failed')

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=lambda: server.serve_forever(poll_interval=.05), daemon=True)
    thread.start()
    values[names['endpoint']] = 'http://127.0.0.1:' + str(server.server_port) + '/v1'
    result = dict(system='registered-recovery', method=system, arm=config.get('arm', 'observe'),
        boundary=boundary, status='failed', paid_model=False, native_recovery_qualified=False,
        image_id=config['image'], runtime_artifact_id=runtime['artifact_id'], runtime_manifest_sha256=runtime['manifest_sha256'],
        qualification='target acceptance pending until actual maintained controller/native evidence passes',
        scope=('registered public fault, native filesystem/process checkpoint and restored Pi memory' if system == 'crab' else
               'registered public fault, native filesystem point and authoritative Pi session; no process restore'))
    if accounting_required:
        result['required_parent_accounting'] = dict(required=True, status='pending_outer_finalization')
    probe = AccountingGapProbe(root, output, parent_receipt) if accounting_cpu and parent_receipt.get('status') == 'observing' else None
    try:
        os.environ.update(values)
        wall_seconds = 1200 if system == 'crab' else 600
        with ScriptedProvider(steps, max_requests=12, wall_seconds=wall_seconds) as provider:
            spec = dict(identity='acceptance:live-parity', task_identity=IDENTITY, task_document=str(document),
                workspace=str(source), image=config['image'], workdir='/app', system=system,
                arm=config.get('arm', 'observe'), paid_model=False, runtime_profile=runtime_profile,
                model=dict(provider.model(), maxTokens=64, apiKeyEnv=names['agent']),
                filesystem_profile='fixture-tmpfs-v1', resources=config.get('resources', dict(cpus=2, memory='2g', pids_limit=256)),
                max_total_output_tokens=512, max_model_requests=16,
                goal_capture=dict(enabled=True, max_rounds=1, auditor=dict(model='fixture-auditor',
                    key_env=names['auditor'], base_url_env=names['endpoint'], max_output_tokens=32)),
                recovery=dict(enabled=True, **(dict(boundary='tool') if boundary == 'tool' else {})))
            for name in ('native_environment', 'native_build_dir', 'native_setup', 'temporary_state_profile',
                         'task_state_profile', 'task_state', 'temporary_image_receipt', 'environment', 'verifier_image'):
                if name in config:
                    spec[name] = config[name]
            if 'task_state_environment' in config:
                spec['task_state_environment'] = config['task_state_environment']
            if system == 'crab':
                spec['request_timeout_seconds'] = 600
            trial = run_trial(root, spec, runtime, output / 'trial',
                Budget(max_attempts=3, max_requests=16, max_tools=20, max_continuations=3, wall_seconds=wall_seconds))
            summary = provider.summary()
        recovery = trial.get('recovery', {})
        shared = trial.get('external_output_budget') or {}
        auditor_budget = trial.get('auditor_output_budget') or {}
        result.update(actual_trial_status=trial.get('acceptance'), trial_error=trial.get('error'),
                      recovery=recovery, cleanup_errors=trial.get('cleanup_errors', []))
        records_path = output / 'trial/events.jsonl'
        records = [json.loads(line) for line in records_path.read_text().splitlines()] if records_path.is_file() else []
        snapshots = [row['global_budget'] for row in records
                     if row.get('event') == 'pi-gate-settled' and isinstance(row.get('global_budget'), dict)] + [shared]
        continuity = dict(
            agent_snapshots=len(snapshots),
            original_deadline_preserved=(len(snapshots) > 1 and
                all(str(row.get('original_deadline_monotonic_ns', '')).isdigit() for row in snapshots) and
                len({row.get('original_deadline_monotonic_ns') for row in snapshots}) == 1),
            original_started_preserved=(len(snapshots) > 1 and
                all(str(row.get('original_started_monotonic_ns', '')).isdigit() for row in snapshots) and
                len({row.get('original_started_monotonic_ns') for row in snapshots}) == 1),
            agent_counters_monotone=all(
                before.get(key, -1) <= after.get(key, -1)
                for before, after in zip(snapshots, snapshots[1:])
                for key in ('issued_requests', 'charged_budget_output_tokens')),
            verifier_rounds=auditor_budget.get('audit_calls'),
            verifier_deadline_kind=auditor_budget.get('deadline_kind'))
        try:
            cleanup = crab_cleanup(config, records, recovery) if system == 'crab' else removed_containers(
                records, expected_count=1 if system == 'contextfs' else 2)
        except Exception as error:
            cleanup = dict(qualified=False, observation_error_type=type(error).__name__, observation_error=str(error),
                           scope='post-trial owned-resource observation; original trial result retained separately')
        session_files = output / 'trial/registered-recovery'
        sessions = session_receipt(output, system, recovery) if (session_files / 'session-final.json').is_file() else dict(
            qualified=False, reason='no completed original/restored/final public session chain')
        ref = trial.get('final_workspace_oracle') or {}
        oracle_path = output / 'trial' / ref.get('path', 'missing-oracle')
        final_entries = {}
        if oracle_path.is_file() and hashlib.sha256(oracle_path.read_bytes()).hexdigest() == ref.get('sha256'):
            final_entries = json.loads(oracle_path.read_text()).get('entries', {})
        bytes_match = all(final_entries.get(name, {}).get('sha256') == hashlib.sha256(content).hexdigest()
                          for name, content in (('required-output', REQUIRED), ('continuation-proof', CONTINUED)))
        boundaries = [row for row in records if row.get('event') == 'pi-gate-boundary']
        expected_requests = 6 if boundary == 'round' else 4
        contract = recovery.get('continuation_contract')
        linked = contract == 'linked_completed_goal_validation'
        goal_scope = (recovery.get('linked_validation_goal_executed') is True and
                      recovery.get('original_completed_goal_restored') is True) if linked else (
                          contract == 'same_goal' and recovery.get('same_goal_continued') is True)
        if system != 'crab':
            goal_scope = goal_scope and linked == (boundary == 'round')
        tool_boundary = boundary != 'tool' or (len(boundaries) == 1 and boundaries[0].get('reservation_created') is False
                                             and boundaries[0].get('upstream_sent') is False)
        native_scope = system != 'crab' or (recovery.get('full_process_restore') is True and
            recovery.get('native_gate', {}).get('qualified') is True and bool(recovery.get('ledger_refence')))
        if system == 'contextfs':
            context = (recovery.get('restored') or {}).get('receipt') or {}
            native_scope = (context.get('restore_contract') == 'public-two-hop-original-leaf-v1' and
                            len(context.get('navigation', [])) == 2 and context.get('process_restore') is False and
                            all(context.get(name) is True for name in ('original_leaf_restored',
                                'exact_original_goal_restored', 'external_budget_unchanged')))
        next_checkpoint = post_restore_checkpoint(recovery, sessions)
        passed = (trial.get('acceptance') == 'verified' and trial.get('native_recovery_qualified') is True
            and recovery.get('status') == 'restored_and_continued' and recovery.get('boundary') == boundary
            and recovery.get('independent_oracle', {}).get('passed') is True and goal_scope and tool_boundary
            and len(trial.get('attempts', [])) == 2 and trial['attempts'][0].get('recovery_prefix') is True
            and trial['attempts'][1].get('audit_attempt_id') == 1
            and len(audits) == 1 and not errors and bytes_match and cleanup['qualified'] and sessions['qualified']
            and native_scope and next_checkpoint and not trial.get('cleanup_errors')
            and summary['requests'] == expected_requests and summary['produced_responses'] == expected_requests
            and summary['rejected_requests'] == 0 and shared.get('issued_requests') == expected_requests
            and auditor_budget.get('issued_requests') == 1 and auditor_budget.get('audit_calls') == 1
            and shared.get('charged_budget_output_tokens') == expected_requests * 10
            and auditor_budget.get('charged_budget_output_tokens') == 5
            and continuity['verifier_deadline_kind'] == 'per_assessment'
            and shared.get('usage_by_scope', {}).get('auditor', {}).get('issued_requests') == 0
            and auditor_budget.get('usage_by_scope', {}).get('agent', {}).get('issued_requests') == 0
            and auditor_budget.get('settlement_complete') is True
            and all(continuity[name] for name in ('original_deadline_preserved', 'original_started_preserved', 'agent_counters_monotone'))
            and shared.get('settlement_complete') is True and trial.get('native_total_ledger', {}).get('recoveries') == 1)
        result.update(status='passed' if passed else 'failed', native_recovery_qualified=passed,
            actual_trial_status=trial.get('acceptance'), recovery=recovery, fixture_http=summary,
            public_audits=audits, external_output_budget=shared, auditor_output_budget=auditor_budget,
            budget_continuity=continuity, native_total_ledger=trial.get('native_total_ledger'),
            post_restore_checkpoint_qualified=next_checkpoint,
            executed_audits=sum(bool(row.get('audit')) for row in trial.get('attempts', [])),
            recovery_prefixes=sum(row.get('recovery_prefix') is True for row in trial.get('attempts', [])),
            goal_audit_max_rounds=1,
            final_artifact_hashes_match=bytes_match, owner_cleanup=cleanup, public_session_chain=sessions,
            fault_injected=any(row.get('event') == 'registered-recovery-fault-confirmed' for row in records),
            trial_error=trial.get('error'),
            cleanup_errors=trial.get('cleanup_errors', []), errors=errors,
            continuation_scope=('exact completed Goal restored; explicitly linked fresh validation Goal in same Pi session'
                                if linked else 'same original native-checkpoint active/paused Goal and session resumed'),
            qualification='actual target mechanism receipt; no official benchmark/task score claim')
        if not passed:
            result['failure_phase'] = 'after_registered_fault' if result['fault_injected'] else 'before_registered_fault'
            if system == 'crab' and not result['fault_injected']:
                result['native_point_eligibility_reason'] = trial.get('error') or 'native point/session pairing did not produce a restorable receipt; no fault was injected'
    except Exception as error:
        message = str(error)
        for value in values.values():
            message = message.replace(value, '[REDACTED_FIXTURE]')
        result['error'] = message
    finally:
        for name in values:
            os.environ.pop(name, None)
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
    functional_status = result['status']
    if accounting_required and not probe:
        result['accounting_probe'] = dict(qualified=False, status='unavailable',
            reason=parent_receipt.get('reason') or 'explicit parent accounting owner is unavailable')
        atomic_json(output/'crab-accounting-probe.json', result['accounting_probe'])
        result['status'] = 'failed'
    if probe:
        result['accounting_probe'] = probe.finish()
        if not result['accounting_probe']['qualified']:
            result['status'] = 'failed'
    if accounting_required:
        result['required_parent_accounting']['functional_status'] = functional_status
        if result['status'] == 'passed':
            result['status'] = 'pending_parent_accounting'
    try:
        from evidence import finish_export
        manifest = output / 'trial/manifest.json'
        binding = json.loads(manifest.read_text()).get('harness_sources', {}) if manifest.is_file() else {}
        result['evidence_export'] = finish_export(output, runtime, {}, binding)
    except Exception as error:
        result['evidence_export_error'] = str(error)
    atomic_json(output / 'manifest.json', result)
    return result
