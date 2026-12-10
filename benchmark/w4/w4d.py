"""Poco affected-component source replay workloads.

Frozen workload definitions and public source deltas are included under tasks/.
Optional source regeneration reads explicitly supplied window/plan inputs and
checks their fixed digests. Execution uses the included immutable replay payload;
no measurement reports or private planning directories are needed to run it.
"""
from collections import Counter
import hashlib
import importlib.util
import io
import json
import lzma
from pathlib import Path
import tarfile
import tempfile
import urllib.request

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
INPUTS = 'benchmark/.cache/w4-poco-inputs'
REPOSITORY = 'https://github.com/pocoproject/poco'
ARCHIVE = 'https://codeload.github.com/pocoproject/poco/tar.gz/'
# The screen's Debian toolchain (scripts/Dockerfile) without strace, the storage
# model's own tracer, plus curl and ca-certificates to fetch the pinned archive.
PACKAGES = 'python3 curl ca-certificates g++ cmake ninja-build git libssl-dev'
CONFIGURE = ('cmake -S /app -B /app/cmake-build -G Ninja -DCMAKE_BUILD_TYPE=Debug -DENABLE_TESTS=ON '
             '-DENABLE_DATA_MYSQL=OFF -DENABLE_DATA_POSTGRESQL=OFF -DENABLE_DATA_ODBC=OFF -DENABLE_APACHECONNECTOR=OFF')
PAYLOAD = '/opt/commit-replay'
STEPS = 40
# The screen's first window, the only one the evaluation keeps; sha256
# as preregistration.txt records it (an empty extra-options file: W1 uses the common options).
EMPTY = hashlib.sha256(b'').hexdigest()
WINDOWS = {
    'w4d-poco-w1': dict(window='w1', window_sha256='d300c4aff0a77cae93891ef8f9f29060a8662a9ffc585f9355400f03bf575d36',
                        plan_sha256='5eb649fd776c2b053a9738625aab24879292494ef249989140843148064c4d36',
                        extra_options_sha256=EMPTY),
}
AGENT = 21600
RESOURCES = dict(cpus=8, memory=16384, storage=40960)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def exporter():
    spec = importlib.util.spec_from_file_location('w4d_commit_replay', ROOT / 'scripts/make-commit-replay.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_window(inputs, name):
    """The window's frozen inputs, checked against their pre-registered sha256 and each other."""
    spec = WINDOWS[name]
    directory = Path(inputs) / spec['window']
    raw = {key: (directory / key).read_bytes() for key in ('window.json', 'plan.json', 'extra-options.txt')}
    for key, field in (('window.json', 'window_sha256'), ('plan.json', 'plan_sha256'),
                       ('extra-options.txt', 'extra_options_sha256')):
        if digest(raw[key]) != spec[field]:
            raise ValueError('%s %s differs from its pre-registered sha256' % (spec['window'], key))
    window, plan = json.loads(raw['window.json']), json.loads(raw['plan.json'])
    extra = raw['extra-options.txt'].decode().split()
    steps = plan['steps']
    if (plan['start'] != window['start'] or len(steps) != STEPS or plan['build_dir'] != 'cmake-build'
            or [s['next'] for s in steps] != [s['next'] for s in window['steps']]
            or [s['step'] for s in steps] != list(range(1, STEPS + 1))
            or [s['prev'] for s in steps] != [plan['start']] + [s['next'] for s in steps[:-1]]):
        raise ValueError('%s plan.json and window.json disagree' % spec['window'])
    if plan['extra_options'] != extra or plan['configure'] != ' '.join([CONFIGURE] + extra):
        raise ValueError('%s configure command differs from the common and extra options' % spec['window'])
    for step in steps:
        if not step['build'].startswith('cmake --build cmake-build --target ') or not (
                step['test'] == 'true' or step['test'].startswith('ctest --test-dir cmake-build -R ')):
            raise ValueError('%s step %d has an unexpected command' % (spec['window'], step['step']))
    return window, plan, raw


# The third call of a step: the testsuites are built by the build call and not run.
NO_TEST = 'true'


def step_commands(plan):
    """Replay v3: the configure command on the existing cache, then the step's build; no test run."""
    return [dict(build=plan['configure'] + ' && ' + step['build'], test=NO_TEST) for step in plan['steps']]


def payload(export):
    """The applier and step files, staged at /opt/commit-replay by the image: a
    deterministic tar (sorted, owner 0, mtime 0) in xz, and its sha256 list.
    script.json stays private at the task root; replay.json is the task's record."""
    names = ['apply_commit.py'] + sorted('steps/' + path.name for path in (export / 'steps').iterdir())
    buffer, sums = io.BytesIO(), []
    with tarfile.open(fileobj=buffer, mode='w', format=tarfile.USTAR_FORMAT) as archive:
        for name in names:
            data = (export / name).read_bytes()
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime, info.uid, info.gid, info.uname, info.gname = len(data), 0o644, 0, 0, 0, '', ''
            archive.addfile(info, io.BytesIO(data))
            sums.append('%s  %s\n' % (digest(data), name))
    return lzma.compress(buffer.getvalue(), format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC64, preset=6), ''.join(sums)


def qualify_archive(path, export):
    """The start archive's bytes are the start commit's tracked source (no attribute transformation)."""
    spec = importlib.util.spec_from_file_location('w4d_apply_commit', export / 'apply_commit.py')
    apply = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(apply)
    step = json.loads((export / 'steps/001.json').read_text())
    with tempfile.TemporaryDirectory(prefix='w4d-archive-') as temporary:
        root = Path(temporary) / 'app'
        with tarfile.open(path) as archive:
            members = []
            for member in archive.getmembers():
                parts = member.name.split('/', 1)
                if len(parts) == 2 and parts[1]:
                    member.name = parts[1]
                    members.append(member)
            archive.extractall(root, members=members, filter='data')
        apply.verify_entries(root, step['before'])
        apply.verify_absences(root, step['before'], step['after'].keys() - step['before'].keys())
    return len(step['before'])


def dockerfile(base, start, archive_sha256, plan):
    """Payload staged read-only, the fixed applier checked, the start archive by sha256 and
    qualified, then the screen's setup: configure and build the start commit's libraries."""
    return '\n'.join([
        'FROM ' + base,
        'RUN apt-get update && apt-get install -y --no-install-recommends %s \\' % PACKAGES,
        '    && rm -rf /var/lib/apt/lists/*',
        'ENV CMAKE_BUILD_PARALLEL_LEVEL=8',
        'COPY commit-replay.tar.xz commit-replay.sha256 /tmp/',
        'RUN set -eu; mkdir %s; \\' % PAYLOAD,
        '    python3 -I -c "import sys, tarfile; tarfile.open(sys.argv[1]).extractall(sys.argv[2], filter=\'data\')" \\',
        '      /tmp/commit-replay.tar.xz %s; \\' % PAYLOAD,
        '    cd %s; sha256sum --strict --quiet -c /tmp/commit-replay.sha256; \\' % PAYLOAD,
        '    test "$(find . -type f | wc -l)" = "$(wc -l < /tmp/commit-replay.sha256)"; \\',
        '    chmod -R a-w %s; rm /tmp/commit-replay.tar.xz /tmp/commit-replay.sha256; \\' % PAYLOAD,
        '    test "$(command -v git)" = /usr/bin/git; test -z "$(ldd /usr/bin/git | grep -e \'not found\' -e /app/)"',
        'RUN set -eu; mkdir /app; curl -fsSL %s%s -o /tmp/%s.tgz; \\' % (ARCHIVE, start, start),
        '    echo "%s  /tmp/%s.tgz" | sha256sum -c -; tar -xzf /tmp/%s.tgz -C /app --strip-components=1; rm /tmp/%s.tgz; \\'
        % (archive_sha256, start, start, start),
        '    python3 %s/apply_commit.py verify --root /app --step %s/steps/001.json --state before' % (PAYLOAD, PAYLOAD),
        'WORKDIR /app',
        'RUN %s >/dev/null && %s >/dev/null' % (plan['configure'], plan['setup_build']),
    ]) + '\n'


def fetch(url, cache):
    """The archive at url, downloaded once into cache (the W4a tarball naming), and its sha256."""
    path = Path(cache) / (url.rstrip('/').replace('https://', '').replace('/', '_') + '.tar.gz')
    if not path.exists():
        with urllib.request.urlopen(url, timeout=300) as response:
            data = response.read()
        partial = path.with_name(path.name + '.part')
        partial.write_bytes(data)
        partial.rename(path)
    return path, digest(path.read_bytes())


def render(base, repository, cache, inputs):
    """{task name: (files, case)} for every window, from a local poco clone and the screen's inputs."""
    module = exporter()
    tasks = {}
    for name in WINDOWS:
        window, plan, raw = load_window(inputs, name)
        commands = step_commands(plan)
        with tempfile.TemporaryDirectory(prefix='w4d-export-') as temporary:
            temporary = Path(temporary)
            (temporary / 'step-commands.json').write_text(json.dumps(commands, indent=1) + '\n')
            argv = ['--repo', str(repository), '--start', plan['start'], '--step-commands',
                    str(temporary / 'step-commands.json'), '--strict-first-parent', '--output', str(temporary / 'export')]
            for step in plan['steps']:
                argv += ['--commit', step['next']]
            if module.main(argv) != 0:
                raise ValueError('commit replay export failed for ' + name)
            export = temporary / 'export'
            script = json.loads((export / 'script.json').read_text())
            replay = json.loads((export / 'replay.json').read_text())
            bash = [step['arguments']['command'] for step in script['steps'][:-1]]
            if (script['delay_seconds'] != 1.97 or len(bash) != 3 * STEPS or replay['commands']['per_step'] != commands
                    or replay['commits'] != [s['next'] for s in plan['steps']] or replay['start'] != plan['start']
                    or bash[1::3] != ['cd /app && ' + c['build'] for c in commands]
                    or bash[2::3] != ['cd /app && ' + c['test'] for c in commands]
                    or not replay['lineage']['all_forward_first_parent']):
                raise ValueError('exported script differs from the window plan: ' + name)
            archive_path, sha = fetch(ARCHIVE + plan['start'], cache)
            qualify_archive(archive_path, export)
            archive, sums = payload(export)
            replay_text = (export / 'replay.json').read_text()
        selected = window['selected']
        counts = Counter(component for commit in selected for component in commit['components'])
        top, top_count = counts.most_common(1)[0]
        label = 'W' + name[-1]
        dates = selected[0]['committer_date'][:10], selected[-1]['committer_date'][:10]
        about = ('%d pocoproject/poco main commits of %s to %s (affected-component window %s, top component %s '
                 '%d/%d): apply each endpoint\'s source delta, reconfigure, build the libraries and the affected '
                 'testsuite runners (not run)' % (STEPS, dates[0], dates[1], label, top, top_count, STEPS))
        provenance = dict(
            repository=REPOSITORY, branch=window['branch'], head_at_clone=window['head_at_clone'],
            cutoff_utc=window['cutoff_utc'], window=label, ranks=window['ranks'], rule=window['rule'],
            start=plan['start'], steps=[s['next'] for s in plan['steps']],
            folded={str(s['step']): s['folded_commits'][:-1] for s in window['steps'] if len(s['folded_commits']) > 1},
            archive=ARCHIVE, archives={plan['start']: sha}, configure=plan['configure'],
            extra_options=plan['extra_options'], setup_build=plan['setup_build'], tools_after_step=replay['tools_after_step'],
            inputs=dict(window_sha256=digest(raw['window.json']),
                        plan_sha256=digest(raw['plan.json']), extra_options_sha256=digest(raw['extra-options.txt'])),
            replay_sha256=digest(replay_text.encode()), payload_sha256=digest(archive))
        last = commands[-1]['build']
        check = ('python3 %s/apply_commit.py verify --root /app --step %s/steps/%03d.json --state after && cd /app && %s'
                 % (PAYLOAD, PAYLOAD, STEPS, last))
        files = {'environment/Dockerfile': dockerfile(base, plan['start'], sha, plan),
                 'environment/commit-replay.tar.xz': archive, 'environment/commit-replay.sha256': sums,
                 'replay.json': replay_text}
        tasks[name] = (files, dict(about=about, steps=script['steps'], branches={}, restores=[], provenance=provenance,
                                   resources=dict(RESOURCES), agent=AGENT, check=check))
    return tasks
