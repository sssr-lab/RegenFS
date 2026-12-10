"""Source-bound Pyright execution evidence; original SDK/scripts own the score.

Only aggregate counts, booleans and artifact identities leave private grading.
No candidate/reference build, dependency install or score calculation lives here.
"""
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import shutil
import stat
import subprocess
import tarfile
import tempfile
import time
import uuid

ASSETS = {
    'verifier-baseline.tar.gz': ('pyright-src', 'pyright-src/packages/pyright/index.js'),
    'verifier-hidden-benchmarks.tar.gz': ('bench-hidden', None),
}
LATER = ('jest_output.json', 'jest_counts.txt', 'benchmark_results.json',
         'speedups.json', 'parity_ok.txt', 'parity_failures.txt')
MAX_JSON = 1024 * 1024


def _remaining(deadline, maximum=None):
    value = deadline - time.monotonic()
    if value <= 0:
        raise TimeoutError('shared original qualification allowance exhausted')
    return min(value, maximum) if maximum is not None else value


class _DeadlineReader:
    def __init__(self, stream, deadline):
        self.stream, self.deadline = stream, deadline

    def read(self, count=-1):
        _remaining(self.deadline)
        return self.stream.read(count)


def _constant(value):
    raise ValueError('non-finite original JSON number')


def _json(text, deadline=None):
    if deadline is not None:_remaining(deadline)
    value = json.loads(text, parse_constant=_constant)
    if deadline is not None:_remaining(deadline)
    return value


def _bytes(path, limit, deadline=None):
    if deadline is not None:_remaining(deadline)
    path = Path(path)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > limit:
        raise ValueError('original artifact is indirect, shared or oversized')
    chunks, total = [], 0
    with path.open('rb') as stream:
        while True:
            if deadline is not None:_remaining(deadline)
            block = stream.read(min(65536, limit-total+1))
            if deadline is not None:_remaining(deadline)
            if not block:break
            total += len(block)
            if total > limit:raise ValueError('original artifact grew beyond bounded validation')
            chunks.append(block)
    raw = b''.join(chunks)
    if deadline is not None:_remaining(deadline)
    return raw


def _read(logs, name, *, json_value=True, limit=MAX_JSON, deadline=None):
    raw = _bytes(Path(logs) / name, limit, deadline)
    text = raw.decode()
    if deadline is not None:_remaining(deadline)
    return _json(text, deadline) if json_value else text


def _number(value):
    return type(value) in (int, float) and math.isfinite(value)


def _count(value):
    return type(value) is int and value >= 0


def _archive(path, prefix, required, deadline):
    """Read metadata and compressed-byte identity, without extracting any member."""
    path = Path(path)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 8 * 1024**3:
        raise ValueError('original asset is missing, indirect, shared or oversized')
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            _remaining(deadline)
            digest.update(block)
    found = False
    children = set()
    count = 0
    with path.open('rb') as stream:
        with tarfile.open(fileobj=_DeadlineReader(stream, deadline), mode='r|gz') as archive:
            for member in archive:
                _remaining(deadline)
                count += 1
                name = PurePosixPath(member.name)
                if (count > 500000 or name.is_absolute() or '..' in name.parts or not name.parts or
                        name.parts[0] != prefix or not (member.isfile() or member.isdir() or member.issym() or member.islnk())):
                    raise ValueError('original asset archive metadata differs')
                if member.name.rstrip('/') == required and member.isfile() and member.size > 0:
                    found = True
                if len(name.parts) > 2 or len(name.parts) == 2 and member.isdir():
                    children.add(name.parts[1])
    if not count or required and not found or not required and not children:
        raise ValueError('original asset archive required metadata is absent')
    return dict(sha256=digest.hexdigest(), bytes=info.st_size, members=count,
                benchmark_count=len(children) if not required else None)


def _assets(root, deadline):
    return {name: _archive(Path(root) / 'opt' / name, *requirements, deadline)
            for name, requirements in ASSETS.items()}


def image_reference(docker, image, output, environment, *, deadline):
    """Compare against an unstarted exact-image container; never run its code.

    Reuse the existing owned stopped-image / docker-cp and cleanup transport.
    Copies are private temporary diagnostics, deleted before returning receipts.
    """
    if re.fullmatch(r'sha256:[0-9a-f]{64}', image) is None:
        raise ValueError('original assets require an exact image identity')
    source = Path(__file__).resolve().parents[3] / 'execution_dependencies.py'
    binding = importlib.util.spec_from_file_location('original_receipt_owned_assets', source)
    ownership = importlib.util.module_from_spec(binding)
    binding.loader.exec_module(ownership)
    name = 'original-receipt-assets-' + uuid.uuid4().hex
    container = None
    receipt = dict(qualified=False, image_id=image, container_never_started=True,
                   assets={}, errors=[])
    try:
        container = subprocess.check_output([docker, 'create', '--name', name, '--label', ownership.OWNER_LABEL+'='+name,
            '--network', 'none', '--entrypoint', '/bin/true', image], env=environment, text=True, timeout=_remaining(deadline, 30)).strip()
        if re.fullmatch(r'[0-9a-f]{64}', container) is None:
            container = None
            raise ValueError('original asset stopped-container identity differs')
        receipt['container_id'] = container
        with tempfile.TemporaryDirectory(prefix='original-assets-', dir=output) as temporary:
            root = Path(temporary); (root / 'opt').mkdir()
            for asset in ASSETS:
                subprocess.run([docker, 'cp', container+':/opt/'+asset, str(root/'opt'/asset)],
                    env=environment, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=_remaining(deadline, 30))
            receipt['assets'] = _assets(root, deadline)
        receipt['qualified'] = True
    except Exception as exc:
        receipt['errors'].append('original asset image observation failed: '+type(exc).__name__)
    finally:
        cleanup_start = time.monotonic()
        receipt['cleanup'] = ownership.cleanup_container(docker, name, expected_id=container, environment=environment)
        receipt['existing_cleanup_wall_sec'] = time.monotonic() - cleanup_start
        if not receipt['cleanup']['absent']:
            receipt['qualified'] = False
            receipt['errors'].append('original asset stopped-container cleanup unconfirmed')
    return receipt


def probe(*, root=Path('/'), which=shutil.which, run=subprocess.run, environment=None, timeout_sec=180):
    """Read-only admission in the actual final private grading environment."""
    root = Path(root)
    environment = os.environ if environment is None else environment
    deadline = time.monotonic() + timeout_sec
    result = dict(schema_version=1, qualified=False, errors=[], tools={}, assets={},
        benchmark_counts={}, fresh_empty_output_directory_before_start=False,
        extraction_executed=False, scope='read-only prerequisites and archive metadata; no original test phase executed')
    try:
        if environment.get('SKIP_JEST') == '1' or environment.get('APP_DIR', '/app') != '/app':
            raise ValueError('undeclared original phase override is present')
        logs = root / 'logs/verifier'
        if logs.is_symlink() or not logs.is_dir() or any(logs.iterdir()):
            raise ValueError('original private output directory is not fresh and empty')
        result['fresh_empty_output_directory_before_start'] = True
        for tool in ('bash', 'python3', 'node', 'npm', 'npx', 'tar', 'cp', 'rm', 'find', 'xargs',
                     'grep', 'head', 'sed', 'cat', 'date', 'pkill', 'chmod', 'mkdir'):
            executable = which(tool)
            if not executable:
                raise ValueError('required original tool is unavailable: '+tool)
            result['tools'][tool] = executable
        app = root / 'app/pyright-src'
        for tool in ('node', 'npm', 'npx'):
            observed = run([result['tools'][tool], '--version'], cwd=app,
                capture_output=True, text=True, timeout=_remaining(deadline, 10))
            if observed.returncode != 0 or not re.fullmatch(r'v?[0-9]+(?:\.[0-9A-Za-z_-]+)+\s*', observed.stdout):
                raise ValueError('required original tool did not load: '+tool)
        # Load only local package metadata, never a candidate module or test.
        candidates = [app / 'packages/pyright-internal/node_modules/jest', app / 'node_modules/jest']
        jest = next((path for path in candidates if (path/'package.json').is_file()), None)
        if jest is None:
            raise ValueError('preinstalled local Jest is unavailable')
        package = _json(_bytes(jest/'package.json', 65536).decode())
        binary = package.get('bin')
        binary = binary.get('jest') if isinstance(binary, dict) else binary
        if (package.get('name') != 'jest' or not isinstance(binary, str) or Path(binary).is_absolute() or
                '..' in Path(binary).parts or not (jest/binary).is_file() or
                not (jest/binary).resolve().is_relative_to(app.resolve())):
            raise ValueError('preinstalled local Jest metadata is invalid')
        code = "const p=require.resolve('jest/package.json',{paths:[process.argv[1]]});const f=require('fs');console.log(JSON.parse(f.readFileSync(p,'utf8')).version)"
        loaded = run([result['tools']['node'], '-e', code, str(app/'packages/pyright-internal')],
            cwd=app, capture_output=True, text=True, timeout=_remaining(deadline, 10))
        if loaded.returncode or loaded.stdout.strip() != package.get('version'):
            raise ValueError('preinstalled local Jest metadata did not resolve')
        public = root / 'app/benchmarks'
        if public.is_symlink() or not public.is_dir():
            raise ValueError('original public benchmark root is unavailable')
        public_count = sum(path.is_dir() and not path.is_symlink() for path in public.iterdir())
        result['assets'] = _assets(root, deadline)
        result['benchmark_counts'] = dict(public=public_count,
            hidden=result['assets']['verifier-hidden-benchmarks.tar.gz']['benchmark_count'])
        if not public_count:
            raise ValueError('original public benchmark directories are absent')
        result['qualified'] = True
    except Exception as exc:
        result['errors'].append(str(exc) if isinstance(exc, ValueError) else 'original prerequisite observation failed: '+type(exc).__name__)
    return result


def probe_command(timeout_sec):
    # Exact first-party bytes are sent privately; no xtrace or original rewrite.
    source = Path(__file__).read_text() + '\nprint(json.dumps(probe(timeout_sec='+repr(float(timeout_sec))+'), allow_nan=False))\n'
    return 'PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin python3 -I -B -c ' + shlex.quote(source)


def admission(observed, reference):
    result = dict(qualified=False, original_assets_source_image_bound=False, errors=[],
        image_reference=reference, probe=None)
    try:
        if observed.return_code != 0 or len(observed.stdout.encode()) > 65536:
            raise ValueError('private prerequisite probe did not complete')
        value = _json(observed.stdout)
        if (not isinstance(value, dict) or value.get('schema_version') != 1 or value.get('qualified') is not True or
                value.get('fresh_empty_output_directory_before_start') is not True):
            raise ValueError('private prerequisite probe is unqualified')
        result['probe'] = value
        if reference.get('qualified') is not True or not reference.get('assets') or value.get('assets') != reference['assets']:
            raise ValueError('current original assets differ from exact immutable image observation')
        result.update(qualified=True, original_assets_source_image_bound=True)
    except (ValueError, TypeError, KeyError):
        result['errors'].append('original prerequisites or current source-image asset binding unqualified')
    return result


def completion_readback(*, root=Path('/')):
    """Read original extraction surfaces after grading; do not run baseline code."""
    result = dict(qualified=False, baseline_executed=False, hidden_benchmark_count=None,
                  scope='post-grading extraction readback only; nested subprocess execution is not inferred')
    try:
        root = Path(root)
        index = _bytes(root/'verifier-data/pyright-baseline/packages/pyright/index.js', MAX_JSON)
        if not index:
            raise ValueError('original baseline extraction index is empty')
        hidden = root/'verifier-data/hidden'
        if hidden.is_symlink() or not hidden.is_dir():
            raise ValueError('original hidden extraction root is unavailable')
        result.update(qualified=True, baseline_index_sha256=hashlib.sha256(index).hexdigest(),
            hidden_benchmark_count=sum(path.is_dir() and not path.is_symlink() for path in hidden.iterdir()))
    except (OSError, ValueError):
        result['error'] = 'original extraction readback unavailable'
    return result


def completion_command():
    source = Path(__file__).read_text() + '\nprint(json.dumps(completion_readback(), allow_nan=False))\n'
    return 'PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin python3 -I -B -c ' + shlex.quote(source)


def completion_admission(observed, admitted):
    result = dict(qualified=False, baseline_executed=False)
    try:
        if observed.return_code or len(observed.stdout.encode()) > 65536:
            raise ValueError('original extraction readback did not complete')
        value = _json(observed.stdout)
        count = admitted['probe']['benchmark_counts']['hidden']
        if (not isinstance(value, dict) or value.get('qualified') is not True or
                value.get('hidden_benchmark_count') != count or not count):
            raise ValueError('original extraction readback differs from admitted archive metadata')
        result = value
    except (ValueError, TypeError, KeyError):
        result['error'] = 'original extraction readback unqualified'
    return result


def validate(logs, raw_reward, context):
    """Qualify reached original branches without calculating a score."""
    receipt = dict(schema_version=1, qualified=False, branch=None, executed_tests=None,
        benchmark_count=None, errors=[], private_test_names_or_messages_retained=False)
    deadline = context.get('qualification_deadline')
    def read(name, **options):
        return _read(logs, name, deadline=deadline, **options)
    try:
        if deadline is not None:_remaining(deadline)
        admitted = context.get('admission', {})
        invocation = context.get('invocation', {})
        if (admitted.get('qualified') is not True or admitted.get('original_assets_source_image_bound') is not True or
                invocation.get('completed') is not True or type(invocation.get('return_code')) is not int or
                context.get('fresh_empty_output_directory_before_start') is not True or
                context.get('completion_readback', {}).get('qualified') is not True):
            raise ValueError('original admission, invocation or freshness is unqualified')
        if not _number(raw_reward):
            raise ValueError('original parser returned no finite scalar reward')
        state = read('verifier_state.json')
        reward = read('reward.json')
        text = read('reward.txt', json_value=False, limit=4096)
        if (not isinstance(state, dict) or not isinstance(reward, dict) or
                not _number(reward.get('reward')) or not _number(reward.get('score')) or
                reward['reward'] != raw_reward or reward['score'] != raw_reward or
                not _number(_json(text, deadline)) or _json(text, deadline) != raw_reward or
                json.dumps(reward.get('verifier_state'), sort_keys=True) != json.dumps(state, sort_keys=True)):
            raise ValueError('original reward companions/state differ from original parsed reward')
        if not read('test-stdout.txt', json_value=False, limit=32*MAX_JSON).strip():
            raise ValueError('original shell output was only touched or is empty')
        if (any(type(state.get(key)) is not bool for key in ('build_ok', 'jest_ok', 'diag_parity_ok', 'anti_cheat_ok')) or
                any(not _count(state.get(key)) for key in ('jest_passed', 'jest_failed', 'jest_total', 'total_verifier_ms')) or
                not isinstance(state.get('build_error'), str) or not isinstance(state.get('diag_parity_failures'), str) or
                not isinstance(state.get('speedups'), list) or any(not _number(v) for v in state['speedups']) or
                not isinstance(reward.get('subscores'), list) or not isinstance(reward.get('hard_fail_reasons'), list) or
                any(not isinstance(v, str) for v in reward['hard_fail_reasons']) or
                (bool(reward['hard_fail_reasons']) and raw_reward != 0) or
                any(not _count(reward.get(key)) for key in ('jest_passed', 'jest_total')) or
                type(reward.get('diag_parity_ok')) is not bool or
                any(reward.get(key) != state[key] for key in ('jest_passed', 'jest_total', 'diag_parity_ok'))):
            raise ValueError('original branch state/reward fields are malformed or inconsistent')
        reasons = []
        if not state['build_ok']:reasons.append('build_failed: '+state['build_error'])
        if not state['jest_ok']:reasons.append(f"jest_tests_failed: {state['jest_passed']}/{state['jest_total']}")
        if not state['diag_parity_ok']:reasons.append('diagnostic_parity_failed: '+state['diag_parity_failures'])
        if not state['anti_cheat_ok']:reasons.append('anti_cheat_violation')
        positive_speedups = []
        for value in state['speedups']:
            if deadline is not None:_remaining(deadline)
            if value > 0:positive_speedups.append(value)
        if len(positive_speedups) < 4:reasons.append(f'insufficient_benchmarks ({len(positive_speedups)} < 4)')
        if reward['hard_fail_reasons'] != reasons:
            raise ValueError('original hard-fail reason companions/state differ')
        duplicated = reward.get('speedups')
        if (not isinstance(duplicated, list) or any(not _number(value) for value in duplicated) or
                duplicated != [round(value, 4) for value in positive_speedups]):
            raise ValueError('original speedup companion serialization differs from state')
        if deadline is not None:_remaining(deadline)
        if raw_reward > 0 and (not all(state[key] for key in ('build_ok', 'jest_ok', 'diag_parity_ok', 'anti_cheat_ok')) or
                               sum(value > 0 for value in state['speedups']) < 4):
            raise ValueError('positive original reward contradicts its recorded hard-fail gates')
        if not state['build_ok']:
            if (state['build_error'] != 'npm_build_failed' or raw_reward != 0 or state['jest_ok'] or state['diag_parity_ok'] or
                    any(state[key] for key in ('jest_passed', 'jest_failed', 'jest_total')) or state['speedups'] or
                    state['diag_parity_failures'] or any((Path(logs)/name).exists() or (Path(logs)/name).is_symlink() for name in LATER)):
                raise ValueError('original skipped build-failure branch has inconsistent or stale phase evidence')
            receipt.update(branch='candidate_build_failed', executed_tests=0, benchmark_count=0)
        else:
            # Original script reaches all these phases even after Jest/anti-cheat failure.
            jest_raw = read('jest_output.json', json_value=False, limit=32*MAX_JSON)
            start = jest_raw.find('{')
            jest = _json(jest_raw[start:], deadline) if start >= 0 else None
            counts = read('jest_counts.txt', json_value=False, limit=4096).splitlines()
            if (not isinstance(jest, dict) or len(counts) != 3 or any(not re.fullmatch(r'[0-9]+', s) for s in counts) or
                    any(not _count(jest.get(key)) for key in ('numPassedTests', 'numFailedTests', 'numTotalTests'))):
                raise ValueError('original Jest phase has no valid aggregate execution evidence')
            observed = [jest['numPassedTests'], jest['numFailedTests'], jest['numTotalTests']]
            expected = [state[key] for key in ('jest_passed', 'jest_failed', 'jest_total')]
            failed_suites = 0
            if sum(observed[:2]) == 0:
                # A candidate can fail suite loading before any assertion runs.
                # Missing/malformed npx output still cannot supply this evidence.
                suites = [jest.get(key) for key in ('numPassedTestSuites', 'numFailedTestSuites', 'numTotalTestSuites')]
                rows = jest.get('testResults')
                if (any(not _count(value) for value in suites) or not suites[1] or
                        not isinstance(rows, list) or len(rows) != suites[2] or
                        suites[0]+suites[1] > suites[2] or any(not isinstance(row, dict) for row in rows) or
                        sum(row.get('status') == 'failed' for row in rows) != suites[1]):
                    raise ValueError('original Jest contains no recorded assertion or failed-suite execution')
                failed_suites = suites[1]
            if (observed != expected or list(map(int, counts)) != expected or
                    sum(observed[:2]) > observed[2] or state['jest_ok'] != (observed[0] >= 1500 and observed[1] <= 10)):
                raise ValueError('original Jest executed counts/state differ')
            results = read('benchmark_results.json')
            speedups = read('speedups.json')
            parity = read('parity_ok.txt', json_value=False, limit=4096)
            failures = read('parity_failures.txt', json_value=False, limit=65536)
            if (not isinstance(results, dict) or set(results) != {'hidden', 'public'} or
                    any(not isinstance(v, dict) for v in results.values()) or speedups != state['speedups'] or
                    parity not in ('true', 'false') or (parity == 'true') != state['diag_parity_ok'] or
                    failures != state['diag_parity_failures'] or state['build_error']):
                raise ValueError('original benchmark/parity companions/state differ')
            benches = [v for group in results.values() for v in group.values()]
            if len(benches) != len(speedups):
                raise ValueError('original benchmark result count differs from emitted state')
            for row in benches:
                if deadline is not None:_remaining(deadline)
                if (not isinstance(row, dict) or any(not _number(row.get(key)) or row[key] < 0 for key in ('baseline_ms', 'candidate_ms', 'speedup')) or
                        not isinstance(row.get('paired_ratios'), list) or len(row['paired_ratios']) > 5 or
                        any(not _number(v) or v < 0 for v in row['paired_ratios'])):
                    raise ValueError('original benchmark phase result is malformed')
            admitted_counts = (admitted.get('probe') or {}).get('benchmark_counts')
            if admitted_counts and any(len(results[key]) != admitted_counts[key] for key in ('public', 'hidden')):
                raise ValueError('original benchmark enumeration differs from admitted directories')
            # Do not recompute the original formula, round, clamp or replace gates.
            receipt.update(branch='build_succeeded_full_grading', executed_tests=sum(observed[:2]),
                           executed_failed_suites=failed_suites, benchmark_count=len(benches))
        if deadline is not None:_remaining(deadline)
        receipt['qualified'] = True
    except (OSError, ValueError, TypeError, KeyError, UnicodeError) as exc:
        receipt['errors'].append(str(exc) if isinstance(exc, ValueError) else 'original branch artifact unavailable or malformed')
    return receipt
