"""W4a scripted edit-build-test tasks from pinned upstream history.
A project's steps are the first 15 first-parent commits after its tag that
change source files. Each step turns the previous step's tree into its commit's
tree (commits in between fold into it), the way an agent would: one edit per
changed file (a write for a new file), then rm/chmod, an incremental build and
the fixed test subset. Every edit is checked to reproduce the commit's bytes.
Needs bare clones of the projects under UPSTREAM (benchmark/.cache/w4-upstream).
fmt (C++, CMake and Ninja) and zstd (C, clang and make) were added on."""
from difflib import SequenceMatcher
import hashlib
from pathlib import Path
import re
import shlex
import subprocess
import urllib.request

COUNT, RESTORE_FROM, RESTORE_TO = 15, 10, 5
GIT_TESTS = ('t0001-init.sh', 't1400-update-ref.sh', 't3200-branch.sh', 't4001-diff-rename.sh',
             't6400-merge-df.sh', 't4015-diff-whitespace.sh', 't1450-fsck.sh')
PROJECTS = {
    'w4a-git': dict(
        repository='git', archive='https://codeload.github.com/git/git/tar.gz/', tag='v2.49.0', source=r'\.(c|h)$',
        packages='make gcc libc6-dev zlib1g-dev perl',
        setup="printf 'NO_CURL=1\\nNO_EXPAT=1\\nNO_GETTEXT=1\\nNO_TCLTK=1\\nNO_PYTHON=1\\nNO_OPENSSL=1\\n' > /app/config.mak",
        prebuild='make -j8 all >/dev/null', build='make -j8',
        test='cd /app/t && for t in %s; do ./$t || exit 1; done' % ' '.join(GIT_TESTS),
        about='15 upstream git commits after v2.49.0: edit, make -j8, a fixed test subset'),
    'w4a-ripgrep': dict(
        repository='ripgrep', archive='https://codeload.github.com/BurntSushi/ripgrep/tar.gz/', tag='14.1.1',
        # The minimal toolchain for every step: rust-version reaches 1.88 at step 6.
        toolchain=('https://static.rust-lang.org/dist/rust-1.88.0-x86_64-unknown-linux-gnu.tar.xz',
                   '7b5437c1d18a174faae253a18eac22c32288dccfc09ff78d5ee99b7467e21bca'),
        source=r'\.rs$', packages='gcc libc6-dev xz-utils', setup='', prebuild=(
            'cargo build --offline >/dev/null 2>&1 && '
            'cargo test --offline --no-run -p globset -p ignore -p grep-searcher >/dev/null 2>&1'),
        build='cargo build --offline', test='cd /app && cargo test --offline -q -p globset -p ignore -p grep-searcher',
        about='15 upstream ripgrep commits after 14.1.1: edit, cargo build, a fixed test subset'),
    # : a C++ project built by CMake and Ninja; its
    # test dependency (GoogleTest, fused) is in its own tree. The tests are the
    # ones its CMake build registers (21, 20 from step 13).
    'w4a-fmt': dict(
        repository='fmt', archive='https://codeload.github.com/fmtlib/fmt/tar.gz/', tag='12.1.0', source=r'\.(cc|cpp|h|hpp)$',
        packages='g++ cmake ninja-build', setup='cmake -S /app -B /app/build -G Ninja >/dev/null',
        prebuild='ninja -C build >/dev/null', build='ninja -C build',
        test='cd /app && ctest --test-dir build -j8 --output-on-failure',
        about='15 upstream fmt commits after 12.1.0: edit, ninja (CMake), the registered test suite'),
    # And a C project built by make with clang, which links through GNU ld:
    # zstd's CLI and two of its own test programs, run with a fixed seed and
    # iteration count (in memory; playTests.sh would need a FIFO). The tag is
    # on the release branch; the steps are the dev branch's commits after it.
    'w4a-zstd': dict(
        repository='zstd', archive='https://codeload.github.com/facebook/zstd/tar.gz/', tag='v1.5.7', source=r'\.(c|h)$',
        packages='make clang libc6-dev', setup='',
        prebuild='make -j8 CC=clang zstd >/dev/null && make -j8 -C tests CC=clang fuzzer zstreamtest >/dev/null',
        build='make -j8 CC=clang zstd && make -j8 -C tests CC=clang fuzzer zstreamtest',
        test='cd /app && ./tests/fuzzer -s1 -i50 && ./tests/zstreamtest -s1 -i50',
        about='15 upstream zstd commits after v1.5.7: edit, make with clang, the fixed-seed fuzzer and zstreamtest'),
}


def git(repository, *arguments, binary=False):
    output = subprocess.run(['git', '-C', str(repository), *arguments], check=True, capture_output=True).stdout
    return output if binary else output.decode()


def select(repository, tag, source):
    steps = []
    for commit in git(repository, 'rev-list', '--reverse', '--first-parent', tag + '..HEAD').split():
        changed = git(repository, 'diff', '--name-only', commit + '^1', commit).split('\n')
        if any(re.search(source, name) for name in changed):
            steps.append(commit)
        if len(steps) == COUNT:
            return steps
    raise ValueError('fewer than %d source commits after %s' % (COUNT, tag))


def occurrences(text, part):
    """Occurrences of part in text, overlapping ones included."""
    count, start = 0, text.find(part)
    while start != -1:
        count, start = count + 1, text.find(part, start + 1)
    return count


def apply(old, edits):
    """Check exact replay: every oldText unique in the original, no overlaps."""
    spans = []
    for edit in edits:
        if not edit['oldText'] or occurrences(old, edit['oldText']) != 1:
            return None
        start = old.index(edit['oldText'])
        spans.append((start, start + len(edit['oldText']), edit['newText']))
    spans.sort()
    if any(left[1] > right[0] for left, right in zip(spans, spans[1:])):
        return None
    result, position = [], 0
    for start, end, text in spans:
        result += [old[position:start], text]
        position = end
    return ''.join(result + [old[position:]])


def fix_zstd_edit_context(script):
    """Give the zstd whitespace edit unique unchanged context; safe to repeat."""
    path = '/app/build/cmake/lib/CMakeLists.txt'
    [arguments] = [step['arguments'] for step in script['steps']
                   if step.get('tool') == 'edit' and step['arguments']['path'] == path]
    hunks = [edit for edit in arguments['edits']
             if edit == dict(oldText='            \n', newText='\n')]
    # Pi counts occurrences after trimming trailing whitespace, so the bare
    # blank line matches hundreds of times. The preceding line is unchanged and
    # identifies this occurrence without changing what the edit produces.
    for hunk in hunks:
        for key in ('oldText', 'newText'):
            hunk[key] = '            SOVERSION ${zstd_VERSION_MAJOR})\n' + hunk[key]
    return script


def hunks(old, new):
    """Edit entries turning old into new; each old block is widened until unique."""
    a, b = old.splitlines(keepends=True), new.splitlines(keepends=True)
    codes = SequenceMatcher(None, a, b, autojunk=False).get_opcodes()
    regions = []
    for tag, low, high, _, _ in codes:
        if tag == 'equal':
            continue
        while not (low < high and occurrences(old, ''.join(a[low:high])) == 1) and (low > 0 or high < len(a)):
            low, high = max(0, low - 1), min(len(a), high + 1)
        if regions and low <= regions[-1][1]:
            previous = regions.pop()
            low, high = previous[0], max(high, previous[1])
        regions.append([low, high])

    def start(x):
        for tag, i1, i2, j1, j2 in codes:
            if tag == 'equal' and i1 <= x < i2 or tag != 'equal' and x == i1:
                return j1 + (x - i1 if tag == 'equal' else 0)
        return len(b)

    def end(x):
        changed = [j2 for tag, i1, i2, j1, j2 in codes if tag != 'equal' and x == i2]
        if changed:
            return changed[-1]
        for tag, i1, i2, j1, j2 in codes:
            if tag == 'equal' and i1 < x <= i2:
                return j1 + x - i1
        return 0
    return [dict(oldText=''.join(a[low:high]), newText=''.join(b[start(low):end(high)])) for low, high in regions]


def step_tools(repository, previous, commit):
    tools, remove, links, executable, plain = [], [], [], [], []
    raw = git(repository, 'diff', '--raw', '--no-renames', '-z', previous, commit).split('\0')
    for meta, path in zip(raw[0::2], raw[1::2]):
        old_mode, new_mode, _, _, status = meta.lstrip(':').split()
        target = '/app/' + path
        if '160000' in (old_mode, new_mode):
            continue  # a submodule gitlink has no content in the source archive
        if status == 'D':
            remove.append(target)
            continue
        content = git(repository, 'show', commit + ':' + path, binary=True).decode()
        if new_mode == '120000' or old_mode == '120000':
            if status not in ('A', 'M', 'T'):
                raise ValueError('unsupported change %s for %s' % (status, path))
            if new_mode == '120000':
                links.append('ln -sfn %s %s' % (shlex.quote(content), shlex.quote(target)))
            else:
                tools += [dict(tool='bash', arguments=dict(command='rm -f ' + shlex.quote(target))),
                          dict(tool='write', arguments=dict(path=target, content=content))]
            continue
        if status == 'A':
            tools.append(dict(tool='write', arguments=dict(path=target, content=content)))
        elif status == 'M':
            original = git(repository, 'show', previous + ':' + path, binary=True).decode()
            if original != content:
                edits = hunks(original, content)
                if apply(original, edits) == content:
                    tools.append(dict(tool='edit', arguments=dict(path=target, edits=edits)))
                else:
                    tools.append(dict(tool='write', arguments=dict(path=target, content=content)))
        else:
            raise ValueError('unsupported change %s for %s' % (status, path))
        if new_mode == '100755' and old_mode != '100755':
            executable.append(target)
        elif old_mode == '100755' and new_mode == '100644':
            plain.append(target)
    commands = (['rm -f ' + shlex.join(remove)] if remove else []) + links + \
        (['chmod +x ' + shlex.join(executable)] if executable else []) + (['chmod -x ' + shlex.join(plain)] if plain else [])
    if commands:
        tools.append(dict(tool='bash', arguments=dict(command=' && '.join(commands))))
    return tools


def archive_sha256(url, cache):
    path = Path(cache) / (url.rstrip('/').replace('https://', '').replace('/', '_') + '.tar.gz')
    if not path.exists():
        with urllib.request.urlopen(url, timeout=300) as response:
            path.write_bytes(response.read())
    return hashlib.sha256(path.read_bytes()).hexdigest()


def dockerfile(base, project, archives):
    """Fetch the pinned archives by hash, prepare offline dependencies, build the start commit once."""
    pairs = ' '.join('%s:%s' % pair for pair in archives)
    start = archives[0][0]
    lines = ['FROM ' + base,
             'RUN apt-get update && apt-get install -y --no-install-recommends python3 curl ca-certificates %s \\' % project['packages'],
             '    && rm -rf /var/lib/apt/lists/*',
             'RUN set -eu; mkdir -p /app /tmp/sources; \\',
             '    for pair in %s; do \\' % pairs,
             '      commit=${pair%%%%:*}; curl -fsSL %s$commit -o /tmp/$commit.tgz; \\' % project['archive'],
             '      echo "${pair#*:}  /tmp/$commit.tgz" | sha256sum -c -; mkdir /tmp/sources/$commit; \\',
             '      tar -xzf /tmp/$commit.tgz -C /tmp/sources/$commit --strip-components=1; done; \\',
             '    cp -a /tmp/sources/%s/. /app/; \\' % start]
    if 'toolchain' in project:
        lines[3:3] = ['RUN set -eu; curl -fsSL %s -o /tmp/rust.tar.xz; \\' % project['toolchain'][0],
                      '    echo "%s  /tmp/rust.tar.xz" | sha256sum -c -; mkdir /tmp/rust; \\' % project['toolchain'][1],
                      '    tar -xJf /tmp/rust.tar.xz -C /tmp/rust --strip-components=1; \\',
                      '    /tmp/rust/install.sh --prefix=/opt/rust --components=rustc,cargo,rust-std-x86_64-unknown-linux-gnu >/dev/null; \\',
                      '    rm -rf /tmp/rust /tmp/rust.tar.xz',
                      'ENV PATH=/opt/rust/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin']
    if project['repository'] == 'ripgrep':
        # Vendor the dependency union of every Cargo.lock the steps pass through.
        lines += ['    cargo vendor --versioned-dirs --manifest-path /app/Cargo.toml \\',
                  '      $(for d in /tmp/sources/*; do printf -- "--sync %s/Cargo.toml " $d; done) /opt/vendor >/dev/null; \\',
                  '    mkdir /.cargo; printf \'[source.crates-io]\\nreplace-with = "vendored-sources"\\n\\n'
                  '[source.vendored-sources]\\ndirectory = "/opt/vendor"\\n\' > /.cargo/config.toml; \\',
                  '    rm -rf /root/.cargo/registry; \\']
    lines += ['    rm -rf /tmp/sources /tmp/*.tgz' + ('; ' + project['setup'] if project['setup'] else ''),
              'WORKDIR /app', 'RUN ' + project['prebuild']]
    return '\n'.join(lines) + '\n'


def render(base, upstream, cache):
    """{task name: (files, meta)} for every project."""
    tasks = {}
    for name, project in PROJECTS.items():
        repository = Path(upstream) / (project['repository'] + '.git')
        start = git(repository, 'rev-parse', project['tag'] + '^{commit}').strip()
        commits = select(repository, project['tag'], project['source'])
        steps, previous, counts = [], start, []
        for commit in commits:
            tools = step_tools(repository, previous, commit)
            steps += tools + [dict(tool='bash', arguments=dict(command='cd /app && ' + project['build'])),
                              dict(tool='bash', arguments=dict(command=project['test']))]
            counts.append(len(steps))
            previous = commit
        lock_states = [start]
        if project['repository'] == 'ripgrep':
            prior = start
            for commit in commits:
                if git(repository, 'diff', '--name-only', prior, commit, '--', 'Cargo.lock').strip():
                    lock_states.append(commit)
                prior = commit
        archives = [(commit, archive_sha256(project['archive'] + commit, cache)) for commit in lock_states]
        restores = [[counts[RESTORE_FROM - 1], counts[RESTORE_TO - 1]]]
        after = [dict(tool='bash', arguments=dict(command='cd /app && ' + project['build'])),
                 dict(tool='bash', arguments=dict(command=project['test']))]
        files = {'environment/Dockerfile': dockerfile(base, project, archives)}
        provenance = dict(repository=project['archive'], tag=project['tag'], start=start, steps=commits,
                          tools_after_step=counts, archives=dict(archives))
        tasks[name] = (files, dict(about=project['about'], steps=steps + [dict(text='The scripted W4 sequence is complete.')],
                                   branches={1: (restores[0][1], after + [dict(text='The scripted W4 sequence is complete.')])},
                                   restores=restores, provenance=provenance, resources=dict(cpus=8, memory=16384, storage=40960),
                                   agent=7200, check='cd /app && %s && %s' % (project['build'], project['test'])))
    return tasks
