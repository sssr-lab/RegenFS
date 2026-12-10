"""Small durable ledger around the existing run_spec call, one or several rows at a time."""
from __future__ import annotations

import fcntl
import hashlib
import json
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
import os
from pathlib import Path
import threading
import time

from detached_jobs import atomic_json

OWNER = 'agentsfs-experiment-batch-v1'
SAFE = {'confirmed', 'isolated'}


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()).hexdigest()


def file_hash(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def closure_path(output):
    output = Path(output)
    return output.with_name(output.name + '.row-closure.json')


def row_binding(spec, output):
    from evaluation import spec_hash
    return dict(output=str(Path(output).resolve()), spec_sha256=spec_hash(spec))


def write_closure(spec, output, cleanup, manifest=None, *, timing=None):
    """Publish after run_spec's outer owner exits, independently of its manifest."""
    path = closure_path(output)
    path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path = Path(output) / 'manifest.json'
    value = dict(owner=OWNER, binding=row_binding(spec, output), cleanup=cleanup,
                 manifest_sha256=file_hash(manifest_path) if manifest is not None and manifest_path.is_file() else None,
                 completed_ns=time.time_ns(), cli_row_timing=timing)
    atomic_json(path, value)
    return value


def read_closure(spec, output):
    path = closure_path(output)
    if not path.is_file():
        return dict(cleanup=dict(state='unknown', reason='row_closure_absent'))
    value = json.loads(path.read_text())
    if value.get('owner') != OWNER or value.get('binding') != row_binding(spec, output):
        raise ValueError('row closure identity differs from frozen row')
    if not isinstance(value.get('cleanup'), dict) or value['cleanup'].get('state') not in SAFE | {'failed', 'unknown'}:
        raise ValueError('row cleanup declaration is invalid')
    expected = value.get('manifest_sha256')
    if expected is not None and file_hash(Path(output) / 'manifest.json') != expected:
        raise ValueError('row terminal manifest identity differs from closure')
    return value


def execution_identity(root, prepared):
    """Read the existing canonical source closure; no runtime inspection added."""
    from agentsfs_setup import firstparty_source_files
    root = Path(root)
    sources = [(str(path.relative_to(root)), file_hash(path)) for path in firstparty_source_files(root)]
    deployment = root / 'deployment.json'
    return dict(source_sha256=digest(sources), deployment_sha256=file_hash(deployment) if deployment.is_file() else None,
                runtime_artifact_id=prepared.get('artifact_id'), runtime_manifest_sha256=prepared.get('manifest_sha256'),
                kernel=os.uname().release, execution_host=os.uname().nodename)


def durable_owner(root, prepared=None):
    """This CLI process owns the batch; there are no remote stage job receipts."""
    return dict(pid=os.getpid(), host=os.uname().nodename, job_reference=None)


def score_summary(result):
    score = result.get('official_score') or {}
    summary = {key: score.get(key) for key in ('status', 'qualified', 'grader_execution', 'reward', 'raw_reward',
        'task_success', 'task_success_basis', 'original_status', 'metric_direction', 'primary_metric')}
    if isinstance(score.get('original_rewards'), dict):
        summary['original_rewards'] = {key: value for key, value in score['original_rewards'].items()
            if value is None or type(value) in (int, float)}
    return summary


def exception_reason(error, spec):
    from auditing.core import sensitive_values
    from auditing.environment import EnvironmentPlan
    environment = EnvironmentPlan({}, {}, {}, tuple(sensitive_values(os.environ, spec)))
    return environment.redact(str(error))[:1024]


# A W4 script row has no verifier, nor has a Goal row whose verifier is disabled:
# the agent declared its Goal complete.
SUCCESS = ('verified', 'script_completed', 'goal_complete')
# A row that reached its end: the verifier accepted it, the agent declared its
# Goal complete with the verifier disabled, or a W4 script ran
# to its last step. An entry exits 0 when every row did; the score is separate.
COMPLETED = SUCCESS


def outcome_kind(acceptance, error):
    if acceptance in SUCCESS:
        return 'success'
    if isinstance(error, NotImplementedError):
        return 'unsupported'
    if acceptance:
        return acceptance
    return 'row_exception' if error else 'unknown'


class Batch:
    def __init__(self, plan, state_path, trials, execution, owner=None):
        self.path = Path(state_path).resolve()
        self.trials = trials
        self.owner = owner or dict(pid=os.getpid(), host=os.uname().nodename, job_reference=None)
        rows = []
        for index, (spec, output, limits) in enumerate(trials):
            rows.append(dict(index=index, **row_binding(spec, output), limits=limits,
                             identity=spec.get('identity'), system=spec.get('system'), arm=spec.get('arm'),
                             evaluation=spec.get('evaluation', {}), evaluation_execution=spec.get('evaluation_execution')))
            if 'agentfs_route_policy' in spec:
                rows[-1]['agentfs_route_policy'] = spec['agentfs_route_policy']
            if 'bash_timeout_seconds' in spec:
                rows[-1]['bash_timeout_seconds'] = spec['bash_timeout_seconds']
            if 'selection' in (spec.get('recovery') or {}):
                rows[-1]['recovery'] = spec['recovery']
            if 'checkpoint_storage_scan' in spec:
                rows[-1]['checkpoint_storage_scan'] = spec['checkpoint_storage_scan']
        self.binding = dict(plan=str(Path(plan).resolve()), plan_file_sha256=file_hash(plan), execution=execution, rows=rows)
        self.lock = None

    def __enter__(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = self.path.with_name(self.path.name+'.lock').open('a')
        try:
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            self.lock.close()
            raise RuntimeError('batch already has an active controller owner') from None
        try:
            if self.path.exists():
                self.value = json.loads(self.path.read_text())
                if self.value.get('owner') != OWNER or self.value.get('binding') != self.binding:
                    raise ValueError('batch frozen plan/source/runtime/output identity differs')
                self._check_previous_owner()
                self._reconcile()
            else:
                for _, output, _ in self.trials:
                    if Path(output).exists() or closure_path(output).exists():
                        raise FileExistsError('new batch cannot adopt existing row artifacts')
                self.value = dict(schema_version=1, owner=OWNER, binding=self.binding, state='running',
                                  controllers=[], rows=[dict(row, execution_state='planned', acceptance=None,
                                  outcome_kind=None, execution_exit_code=None, score=score_summary({}), cleanup=dict(state='not_started'))
                                  for row in self.binding['rows']])
            self.value['controllers'].append(self.owner)
            self.save()
            return self
        except BaseException:
            self.lock.close()
            raise

    def __exit__(self, *exc):
        self.lock.close()

    def save(self):
        atomic_json(self.path, self.value)

    def _check_previous_owner(self):
        import detached_jobs as jobs
        previous = self.value.get('controllers', [])
        ref = previous[-1].get('job_reference') if previous else None
        if ref is None or ref == self.owner.get('job_reference'):
            return
        try:
            status = jobs.status(ref)
        except Exception:
            raise RuntimeError('previous durable batch owner requires read-only reconciliation') from None
        if status.get('state') not in {'exited', 'launch_failed', 'submission_failed'}:
            raise RuntimeError('previous durable batch owner is active or uncertain; reattach original job')

    def _reconcile(self):
        self.value.update(state='running', pause_reason=None)
        for index, row in enumerate(self.value['rows']):
            if row['execution_state'] == 'planned':
                continue
            spec, output, _ = self.trials[index]
            if row.get('closure_sha256'):
                if file_hash(closure_path(output)) != row['closure_sha256']:
                    raise ValueError('completed row closure identity changed')
                read_closure(spec, output)
            if row['execution_state'] in {'attempted', 'interrupted'}:
                closure = read_closure(spec, output)
                manifest_path = Path(output)/'manifest.json'
                if closure.get('manifest_sha256') and manifest_path.is_file():
                    manifest = json.loads(manifest_path.read_text())
                    if manifest.get('acceptance') not in (None, 'pending'):
                        self.finish(index, manifest)
                        continue
                self.pause(index, 'attempted_row_requires_reconciliation')
            elif row.get('cleanup', {}).get('state') not in SAFE:
                self.pause(index, 'row_cleanup_not_confirmed')

    def begin(self, index, concurrent=0):
        row = self.value['rows'][index]
        if row['execution_state'] != 'planned':
            raise RuntimeError('attempted row cannot be submitted again')
        row.update(execution_state='attempted', attempted_ns=time.time_ns(), controller=self.owner,
                   concurrent_rows=concurrent)
        self.value.update(state='running', pause_reason=None)
        self.save()

    def pause(self, index, reason):
        if self.value.get('state') != 'paused':  # rows running alongside keep the first reason
            self.value.update(state='paused', paused_row=index, pause_reason=reason)
        self.save()

    def finish(self, index, result=None, error=None, interrupted=False):
        row = self.value['rows'][index]
        spec, output, _ = self.trials[index]
        try:
            closure = read_closure(spec, output)
        except (OSError, ValueError):
            closure = dict(cleanup=dict(state='unknown', reason='row_closure_invalid'))
        if result is None and closure.get('manifest_sha256'):
            result = json.loads((Path(output)/'manifest.json').read_text())
        result = result or {}
        interrupted = interrupted or result.get('acceptance') == 'cancelled'
        state = 'completed'
        if error:
            state = 'exception'
        if interrupted:
            state = 'interrupted'
        row.update(execution_state=state, outcome_kind=outcome_kind(result.get('acceptance'), error),
                   acceptance=result.get('acceptance'), score=score_summary(result),
                   execution_exit_code=(0 if result.get('acceptance') in SUCCESS else 1) if result else None,
                   execution_exit_scope='equivalent single-row CLI acceptance policy; not a separate OS process',
                   error_type=type(error).__name__ if error else None, cleanup=closure.get('cleanup', {}),
                   error_reason=exception_reason(error, spec) if error else None,
                   cli_row_timing=closure.get('cli_row_timing'), completed_ns=time.time_ns())
        path = closure_path(output)
        row['closure_sha256'] = file_hash(path) if path.is_file() else None
        if interrupted or row['cleanup'].get('state') not in SAFE:
            self.pause(index, 'interrupted' if interrupted else 'row_cleanup_not_confirmed')
        else:
            self.save()


def run_batch(plan, state_path, trials, execution, run, *, owner=None, rows=None, jobs=1, admit=None):
    """Run planned rows in plan order, up to jobs at once; rows, when given, limits
    this call to those indexes. admit(index, running) returns once the host can
    start that row beside the running ones (running() gives their indexes).
    After a pause no further row starts; rows already running finish and are
    recorded. With one job each row runs in this thread, as before."""
    if rows is not None and not set(rows) <= set(range(len(trials))):
        raise ValueError('selected rows must be indexes of the frozen plan')
    with Batch(plan, state_path, trials, execution, owner) as ledger:
        if ledger.value['state'] == 'paused':
            return ledger.value
        guard, active = threading.Lock(), set()

        def running():
            with guard:
                return set(active)

        def attempt(index):
            spec, output, limits = trials[index]
            try:
                result = run(spec, output, limits)
                if not isinstance(result, dict):
                    raise TypeError('run_spec returned no terminal object')
                outcome = dict(result=result)
            except KeyboardInterrupt as error:
                outcome = dict(error=error, interrupted=True)
            except Exception as error:
                outcome = dict(error=error)
            with guard:
                ledger.finish(index, **outcome)
                active.discard(index)

        with ThreadPoolExecutor(jobs) as pool:
            futures = []
            for index in range(len(trials)):
                if ledger.value['rows'][index]['execution_state'] != 'planned' or rows is not None and index not in rows:
                    continue
                while len(running()) >= jobs:
                    wait([future for future in futures if not future.done()], return_when=FIRST_COMPLETED)
                if ledger.value['state'] == 'paused':
                    break
                if admit:
                    admit(index, running)
                with guard:
                    ledger.begin(index, concurrent=len(active))
                    active.add(index)
                if jobs == 1:
                    attempt(index)
                else:
                    futures.append(pool.submit(attempt, index))
        if ledger.value['state'] != 'paused':
            planned = any(row['execution_state'] == 'planned' for row in ledger.value['rows'])
            ledger.value['state'] = 'partial' if planned else 'completed'
            ledger.save()
        return ledger.value
