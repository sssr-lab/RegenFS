#!/usr/bin/env python3
"""Generate the first-party W4 suite: task files, model scripts, catalog.
Every file under benchmark/w4/tasks and catalog.json is written from this file
and lib/; --check fails when the committed files differ. A task's script is an
open-loop model: one response per model turn, branches by recovery epoch.
"""
import argparse
import filecmp
import hashlib
import importlib.util
import json
import math
from pathlib import Path
import shutil
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'tasks'))
sys.path.insert(0, str(HERE.parent / 'harness/vm-scripts'))
from materialize import repository_fingerprint  # noqa: E402
from sidecar_e2e_scenarios import CALCULATE, MAIN, MAKEFILE, MESSAGE  # noqa: E402
sys.path.insert(0, str(HERE))
from w4a import PROJECTS, fix_zstd_edit_context  # noqa: E402

BASE = 'debian:trixie-slim@sha256:62bd423aeee912639ca8ee681c2b762cb3e25137e0a92b20be455898a9f034ad'
DELAY = 1.97  # Fixed scripted inter-response delay.
SEED = 20261028
SCHEMA = 'agentsfs-w4-script-v1'

BASIC_DOCKERFILE = f"""FROM {BASE}
RUN apt-get update && apt-get install -y --no-install-recommends python3 make gcc libc6-dev \\
    && rm -rf /var/lib/apt/lists/*
COPY check.py w4c.py /opt/w4/
WORKDIR /app
"""
# e3a-sidecar-rename builds with clang, which writes each object to a
# temporary file and renames it onto the object.
CLANG_DOCKERFILE = BASIC_DOCKERFILE.replace(' gcc ', ' clang ')
# W4s has the packages of W4c, and its own script: the E3A and W4c images stay as they were.
W4S_DOCKERFILE = BASIC_DOCKERFILE.replace('COPY check.py w4c.py /opt/w4/', 'COPY w4s.py /opt/w4/')
W4B_IO_LIGHT_DOCKERFILE = f"""FROM {BASE}
RUN apt-get update && apt-get install -y --no-install-recommends python3 fio \\
    && rm -rf /var/lib/apt/lists/*
COPY w4b_io.py /opt/w4/
WORKDIR /app
"""
# W4m: one engine, built as a standalone program and as a GNU
# make loadable object; the image fails to build when its make cannot load one.
W4M_DOCKERFILE = f"""FROM {BASE}
RUN apt-get update && apt-get install -y --no-install-recommends python3 make gcc libc6-dev \\
    && rm -rf /var/lib/apt/lists/*
COPY w4m-io.c w4m.mk w4m.py /opt/w4/
RUN gcc -O2 -o /opt/w4/w4m-io /opt/w4/w4m-io.c \\
    && gcc -O2 -shared -fPIC -DW4M_MAKE_PLUGIN -o /opt/w4/w4m.so /opt/w4/w4m-io.c \\
    && test "$(cd /tmp && make -s -f /opt/w4/w4m.mk W4M=selftest)" = '{{"ok":true}}'
WORKDIR /app
"""
W4M_FILES = ('w4m-io.c', 'w4m.mk', 'w4m.py')
# e3a-sidecar-rust: the official Rust toolchain of W4a ripgrep in /opt/rust,
# without rustup (cargo and rustc are known by their installer manifests).
RUST_DOCKERFILE = BASIC_DOCKERFILE.replace(
    ' make gcc libc6-dev ', ' curl ca-certificates gcc libc6-dev xz-utils ').replace('COPY check.py', '''RUN set -eu; \\
    curl -fsSL {0} -o /tmp/rust.tar.xz; \\
    echo "{1}  /tmp/rust.tar.xz" | sha256sum -c -; mkdir /tmp/rust; \\
    tar -xJf /tmp/rust.tar.xz -C /tmp/rust --strip-components=1; \\
    /tmp/rust/install.sh --prefix=/opt/rust --components=rustc,cargo,rust-std-x86_64-unknown-linux-gnu >/dev/null; \\
    rm -rf /tmp/rust /tmp/rust.tar.xz
ENV PATH=/opt/rust/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
COPY check.py'''.format(*PROJECTS['w4a-ripgrep']['toolchain']))


def w4b_start(root, name):
    meta = json.loads((root / 'tasks' / name / 'w4.json').read_text())['provenance']
    return meta['start'], meta['archives'][meta['start']]


def w4b_fetch(project, commit, sha, dest):
    return ('    curl -fsSL %s%s -o /tmp/%s.tgz; echo "%s  /tmp/%s.tgz" | sha256sum -c -; \\\n'
            '    mkdir -p %s; tar -xzf /tmp/%s.tgz -C %s --strip-components=1; rm /tmp/%s.tgz; \\\n'
            % (project['archive'], commit, commit, sha, commit, dest, commit, dest, commit))


def w4b_dockerfile(root):
    """Both W4a projects at their start commits in one image: git at /app/git
    (built, made a repository), ripgrep at /app/ripgrep (official toolchain,
    vendored dependencies, built), and fio. The archives are the ones the
    committed W4a tasks pin."""
    import w4a
    git, rg = w4a.PROJECTS['w4a-git'], w4a.PROJECTS['w4a-ripgrep']
    (git_commit, git_sha), (rg_commit, rg_sha) = w4b_start(root, 'w4a-git'), w4b_start(root, 'w4a-ripgrep')
    return (f"FROM {BASE}\n"
            f"RUN apt-get update && apt-get install -y --no-install-recommends python3 curl ca-certificates fio {git['packages']} {rg['packages']} \\\n"
            "    && rm -rf /var/lib/apt/lists/*\n"
            f"RUN set -eu; curl -fsSL {rg['toolchain'][0]} -o /tmp/rust.tar.xz; \\\n"
            f"    echo \"{rg['toolchain'][1]}  /tmp/rust.tar.xz\" | sha256sum -c -; mkdir /tmp/rust; \\\n"
            "    tar -xJf /tmp/rust.tar.xz -C /tmp/rust --strip-components=1; \\\n"
            "    /tmp/rust/install.sh --prefix=/opt/rust --components=rustc,cargo,rust-std-x86_64-unknown-linux-gnu >/dev/null; \\\n"
            "    rm -rf /tmp/rust /tmp/rust.tar.xz\n"
            "ENV PATH=/opt/rust/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"
            "RUN set -eu; \\\n"
            + w4b_fetch(git, git_commit, git_sha, '/app/git') + w4b_fetch(rg, rg_commit, rg_sha, '/app/ripgrep')
            + "    " + git['setup'].replace('/app/', '/app/git/') + "; \\\n"
            "    cargo vendor --versioned-dirs --manifest-path /app/ripgrep/Cargo.toml /opt/vendor >/dev/null; \\\n"
            "    mkdir /.cargo; printf '[source.crates-io]\\nreplace-with = \"vendored-sources\"\\n\\n"
            "[source.vendored-sources]\\ndirectory = \"/opt/vendor\"\\n' > /.cargo/config.toml; \\\n"
            "    rm -rf /root/.cargo/registry\n"
            f"RUN cd /app/git && {git['prebuild']} && ./git init -q && ./git add -A && "
            "./git -c user.name=W4 -c user.email=w4@agentsfs.invalid commit -q -m 'W4b start'\n"
            f"RUN cd /app/ripgrep && {rg['prebuild']}\n"
            "COPY w4b.py /opt/w4/\n"
            "WORKDIR /app\n")


def w4b_io_build_dockerfile(root):
    """The W4b image with the two W4a projects added: fmt at
    /app/fmt (CMake and Ninja, configured and built) and zstd at /app/zstd
    (make with clang, built), and Poco at /app/poco: W4d's
    start commit, configured as W4d configures it and built with the targets
    w4b_io builds. The script is w4b_io's; fio is not needed."""
    import w4a
    fmt, zstd = w4a.PROJECTS['w4a-fmt'], w4a.PROJECTS['w4a-zstd']
    (fmt_commit, fmt_sha), (zstd_commit, zstd_sha) = w4b_start(root, 'w4a-fmt'), w4b_start(root, 'w4a-zstd')
    poco = json.loads((root / 'tasks' / 'w4d-poco-w1' / 'w4.json').read_text())['provenance']
    poco_commit, poco_sha = w4b_start(root, 'w4d-poco-w1')
    targets = w4b_io_module().POCO_TARGETS
    text = w4b_dockerfile(root).replace(' fio ', ' %s %s libssl-dev ' % (fmt['packages'], zstd['packages']))
    head, tail = text.split('COPY w4b.py /opt/w4/\n')
    return (head + 'RUN set -eu; \\\n'
            + w4b_fetch(fmt, fmt_commit, fmt_sha, '/app/fmt') + w4b_fetch(zstd, zstd_commit, zstd_sha, '/app/zstd')
            + '    ' + fmt['setup'].replace('/app', '/app/fmt') + '\n'
            + 'RUN cd /app/fmt && %s\n' % fmt['prebuild'] + 'RUN cd /app/zstd && %s\n' % zstd['prebuild']
            + 'RUN set -eu; \\\n' + w4b_fetch(dict(archive=poco['archive']), poco_commit, poco_sha, '/app/poco')
            + '    ' + poco['configure'].replace('-S /app ', '-S /app/poco ').replace('-B /app/cmake-build', '-B /app/poco/cmake-build') + ' >/dev/null\n'
            + 'RUN cd /app/poco && cmake --build cmake-build -j8 --target %s >/dev/null\n' % targets
            + 'COPY w4b_io.py /opt/w4/\n' + tail)


def w4b_io_module():
    """lib/w4b_io.py as a module, for the Poco targets its build step and the image share."""
    spec = importlib.util.spec_from_file_location('w4b_io', HERE / 'lib' / 'w4b_io.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


TOML = """version = "1.0"

[metadata]
author_name = "Anonymous Authors"
difficulty = "easy"
category = "{family}"
tags = ["w4", "{family}"]

[verifier]
timeout_sec = {verifier}.0

[agent]
timeout_sec = {agent}.0

[environment]
build_timeout_sec = 1800.0
cpus = {cpus}
memory_mb = {memory}
storage_mb = {storage}
gpus = 0
allow_internet = false
"""
REWARD = 'if [ $? -eq 0 ]; then echo 1 > /logs/verifier/reward.txt; else echo 0 > /logs/verifier/reward.txt; fi\n'


def W(path, content):
    return dict(tool='write', arguments=dict(path='/app/' + path, content=content))


def E(path, old, new):
    return dict(tool='edit', arguments=dict(path='/app/' + path, edits=[dict(oldText=old, newText=new)]))


def B(command):
    return dict(tool='bash', arguments=dict(command=command))


def T(text='The scripted W4 sequence is complete.'):
    return dict(text=text)


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def files(**contents):
    return {name.replace('__', '.'): dict(sha256=digest(text)) for name, text in contents.items()}


SOURCES = [W('main.c', MAIN), W('calculate.c', CALCULATE), W('message.c', MESSAGE), W('Makefile', MAKEFILE)]
BUILD = B('make -C /app -f /app/Makefile -j2 check')
SOURCE_FILES = {'main.c': dict(sha256=digest(MAIN)), 'calculate.c': dict(sha256=digest(CALCULATE)),
                'message.c': dict(sha256=digest(MESSAGE)), 'Makefile': dict(sha256=digest(MAKEFILE))}
CLANG_MAKEFILE = MAKEFILE.replace('gcc ', 'clang ')
CLANG_SOURCES = SOURCES[:3] + [W('Makefile', CLANG_MAKEFILE)]
CLANG_SOURCE_FILES = dict(SOURCE_FILES, Makefile=dict(sha256=digest(CLANG_MAKEFILE)))
PATTERN = "python3 -c \"open('/app/f.bin','wb').write(bytes(range(256))*256)\""

#  E3A cases for the generic admission rule and the 128-route
# replacement. The controller constants they are sized by:
# SMALL_ROUTE_BYTES 8192, SMALL_ROUTE_RESERVE 64, MAX_ROUTES 128.
# e3a-sidecar-evict: 140 cold objects of 12 KiB fill the routes, then four hot
# objects of 2 MiB, rewritten every step, displace four cold routes: a hot object's
# value stays far above a cold route's loss of 16 KiB.
EVICT_GEN = """#!/usr/bin/env python3
\"\"\"E3A eviction workload: cold objects fill the routes, then a few large ones are rewritten every step.

Each object holds one array in section cold or hot; main.c walks both sections
through the linker's __start_/__stop_ symbols, so main.o stays small and the
program's line covers every linked object.
\"\"\"
import hashlib
import json
from pathlib import Path
import sys

SRC, BUILD, COLD, HOT = Path('/app/src'), Path('/app/build'), 140, 4
MAIN = '''#include <stdio.h>
extern const char __start_cold[], __stop_cold[];
extern const char __start_hot[] __attribute__((weak)), __stop_hot[] __attribute__((weak));
int main(void) {
    long count = 0, sum = 0;
    for (const char *p = __start_cold; p < __stop_cold; p += 12288) count++, sum += *p;
    for (const char *p = __start_hot; p < __stop_hot; p += 2097152) count++, sum += *p;
    printf("OBJECTS=%ld SUM=%ld\\\\n", count, sum);
    return 0;
}
'''


def write(name, text):
    SRC.mkdir(exist_ok=True)
    (SRC / name).write_text(text)


if sys.argv[1] == 'cold':
    for i in range(COLD):
        write('c%03d.c' % i, '__attribute__((section("cold"))) const char cold_%03d[12288] = {%d};\\n' % (i, i % 127 + 1))
    write('main.c', MAIN)
elif sys.argv[1] == 'hot':
    for i in range(HOT):
        write('h%d.c' % i, '__attribute__((section("hot"))) const char hot_%d[2097152] = {%d};\\n' % (i, int(sys.argv[2])))
elif sys.argv[1] == 'present':
    # Evidence after a restore: the objects present and their content.
    found = {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in sorted(BUILD.glob('*.o'))}
    print('PRESENT_OBJECTS=' + json.dumps(dict(
        cold=[name for name in found if name.startswith('c')], hot=[name for name in found if name.startswith('h')],
        sha256=found), sort_keys=True))
"""
EVICT_MAKEFILE = """SRCS := $(sort $(wildcard src/*.c))
OBJS := $(patsubst src/%.c,build/%.o,$(SRCS))
.PHONY: all
all: build/prog
build:
\tmkdir -p build
build/%.o: src/%.c | build
\tgcc -c $< -o $@
build/prog: $(OBJS)
\tgcc $(OBJS) -o $@
"""
EVICT_BUILD = 'make -C /app -j2 && /app/build/prog'
# The program's line at the end: 144 objects; cold i holds i % 127 + 1, each hot one round 1.
EVICT_RESULT = 'OBJECTS=144 SUM=%d' % (sum(i % 127 + 1 for i in range(140)) + 4)
# e3a-sidecar-reclaim: a foreign build/x.o reaches a checkpoint, clang renames
# a new object onto it (admitted), then make deletes it after a failing recipe
# (.DELETE_ON_ERROR): a dead route over a persistent older version.
RECLAIM_X = 'int x(void) { return 7; }\n'
RECLAIM_MAIN = '#include <stdio.h>\nint x(void);\nint main(void) { printf("X=%d\\n", x()); return 0; }\n'
RECLAIM_MAKEFILE = """.DELETE_ON_ERROR:
.PHONY: all
all: build/prog
build/x.o: x.c
\tmkdir -p build
\tclang -c x.c -o build/x.o
\t$(if $(FAIL),false)
build/main.o: main.c
\tmkdir -p build
\tclang -c main.c -o build/main.o
build/prog: build/main.o build/x.o
\tclang build/main.o build/x.o -o build/prog
"""
RECLAIM_BUILD = 'ls -la /app/build; make -C /app && /app/build/prog'
# e3a-sidecar-rust: two crates, no external crate; rustc publishes rlib and rmeta
# from temporary directories, cargo hardlinks deps/ products into target/debug/,
# and every build opens a new incremental session and collects the previous one.
RUST_CARGO = '[package]\nname = "e3a"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\nutil = { path = "util" }\n'
RUST_UTIL_CARGO = '[package]\nname = "util"\nversion = "0.1.0"\nedition = "2021"\n'
RUST_UTIL = ('pub fn scale(x: u64) -> u64 {\n    x * 2\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n'
             '    fn scales_by_a_whole_factor() {\n        assert_eq!(super::scale(5) % 5, 0);\n    }\n}\n')
RUST_LIB = ('pub fn message() -> &\'static str {\n    "v1"\n}\n\npub fn line() -> String {\n'
            '    format!("{}:{}", message(), util::scale(5))\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n'
            '    fn line_starts_with_the_message() {\n        assert!(super::line().starts_with(super::message()));\n    }\n}\n')
RUST_MAIN = 'fn main() {\n    println!("{}", e3a::line());\n}\n'
# The first cargo build after a restore is timed for E4.
RUST_BUILD = ('cd /app && start=$(date +%s.%N) && cargo build --offline && end=$(date +%s.%N) && '
              'python3 -c "import sys; print(\'CARGO_BUILD_SECONDS=%.3f\' % (float(sys.argv[2]) - float(sys.argv[1])))" '
              '$start $end && ./target/debug/e3a')
RUST_TEST = 'cd /app && cargo test --offline -q'
RUST_LEFTOVERS = ("find /app/target \\( -name '*.tmp' -o -name '*-working' -o -name '*-working.lock' -o "
                  "\\( -type d \\( -name 'rmeta*' -o -name 'rustc*' \\) \\) \\) -print")


def e3a():
    """Each case: steps, restores [[after tool k, back to after tool j]], branches, final state.

    Tool counts run on across restores. A restore discards everything after its
    target, so a later restore reaches only a point on the current branch; a
    branch starts at the number of tools left on that branch.
    """
    one, two = 'first version\n', 'second, longer version\n'
    return {
        'e3a-create': dict(
            about='a file created after the target is gone after the restore',
            steps=[W('a.txt', 'A\n'), W('b.txt', 'B\n'), T()], restores=[[2, 1]],
            branches={1: (1, [W('c.txt', 'C\n'), T()])},
            expected=dict(files=files(a__txt='A\n', c__txt='C\n'), absent=['b.txt'])),
        'e3a-overwrite': dict(
            about='an overwritten file returns to its earlier content',
            steps=[W('a.txt', one), W('a.txt', two), T()], restores=[[2, 1]],
            branches={1: (1, [B('cat /app/a.txt'), T()])}, expected=dict(files=files(a__txt=one))),
        'e3a-edit': dict(
            about='an in-place edit is undone',
            steps=[W('f.txt', 'alpha\nbeta\n'), E('f.txt', 'beta', 'gamma'), T()], restores=[[2, 1]],
            branches={1: (1, [B('cat /app/f.txt'), T()])}, expected=dict(files=files(f__txt='alpha\nbeta\n'))),
        'e3a-delete': dict(
            about='a deleted file comes back',
            steps=[W('a.txt', 'A\n'), W('b.txt', 'B\n'), B('rm /app/a.txt'), T()], restores=[[3, 2]],
            branches={1: (2, [B('ls -la /app'), T()])}, expected=dict(files=files(a__txt='A\n', b__txt='B\n'))),
        'e3a-rename': dict(
            about='a rename is undone',
            steps=[W('a.txt', 'A\n'), B('mv /app/a.txt /app/b.txt'), T()], restores=[[2, 1]],
            branches={1: (1, [B('ls -la /app'), T()])}, expected=dict(files=files(a__txt='A\n'), absent=['b.txt'])),
        'e3a-truncate': dict(
            about='a truncated file regains its full content',
            steps=[B(PATTERN), B('truncate -s 100 /app/f.bin'), T()], restores=[[2, 1]],
            branches={1: (1, [B('wc -c /app/f.bin'), T()])},
            expected=dict(files={'f.bin': dict(sha256=hashlib.sha256(bytes(range(256)) * 256).hexdigest())})),
        'e3a-chmod': dict(
            about='file modes return to the target state',
            steps=[W('s.sh', '#!/bin/sh\necho hi\n'), B('chmod 0755 /app/s.sh'), B('chmod 0600 /app/s.sh'), T()],
            restores=[[3, 2]], branches={1: (2, [B('/app/s.sh'), T()])},
            expected=dict(files={'s.sh': dict(sha256=digest('#!/bin/sh\necho hi\n'), mode=0o755)})),
        'e3a-hardlink': dict(
            about='a hardlink pair and its shared content survive a write through one name',
            steps=[W('a.txt', 'one\n'), B('ln /app/a.txt /app/h.txt'), B('printf "two\\n" > /app/h.txt'), T()],
            restores=[[3, 2]], branches={1: (2, [B('cat /app/a.txt /app/h.txt'), T()])},
            expected=dict(files=files(a__txt='one\n', h__txt='one\n'), hardlinks=[['a.txt', 'h.txt']])),
        'e3a-symlink': dict(
            about='symlinks, including a dangling one, keep their targets',
            steps=[W('a.txt', 'target\n'), B('ln -s a.txt /app/s && ln -s missing /app/dangling'),
                   B('rm /app/s /app/dangling && ln -s /etc/hostname /app/s'), T()],
            restores=[[3, 2]], branches={1: (2, [B('ls -la /app'), T()])},
            expected=dict(files=files(a__txt='target\n'), symlinks=dict(s='a.txt', dangling='missing'))),
        'e3a-tree': dict(
            about='a removed directory tree comes back',
            steps=[B('mkdir -p /app/d/e/f && for i in 0 1 2 3 4 5 6 7 8 9; do echo $i > /app/d/e/f/$i; done'),
                   B('rm -rf /app/d'), T()], restores=[[2, 1]], branches={1: (1, [B('find /app/d | sort'), T()])},
            expected=dict(files={'d/e/f/%d' % i: dict(sha256=digest('%d\n' % i)) for i in range(10)})),
        'e3a-earlier': dict(
            about='a restore reaches an earlier checkpoint, not the latest',
            steps=[W('%d.txt' % i, '%d\n' % i) for i in range(1, 5)] + [T()], restores=[[4, 1]],
            branches={1: (1, [B('ls -la /app'), T()])},
            expected=dict(files=files(**{'1__txt': '1\n'}), absent=['2.txt', '3.txt', '4.txt'])),
        'e3a-chain': dict(
            about='two restores in a row on the current branch: A, B, back to A, C, D, back to C, E; '
                  'the discarded B and D never return',
            steps=[W('a.txt', 'A\n'), W('b.txt', 'B\n'), T()], restores=[[2, 1], [4, 3]],
            branches={1: (1, [W('c.txt', 'C\n'), W('d.txt', 'D\n'), T()]), 2: (2, [W('e.txt', 'E\n'), T()])},
            expected=dict(files=files(a__txt='A\n', c__txt='C\n', e__txt='E\n'), absent=['b.txt', 'd.txt'])),
        'e3a-sidecar-build': dict(
            about='sources return to the first build and the build runs again (sidecar artifacts may be rebuilt)',
            steps=SOURCES + [BUILD, E('calculate.c', 'x * 2', 'x * 3'), BUILD, E('message.c', '"v1"', '"v2"'), BUILD, T()],
            restores=[[9, 5]], branches={1: (5, [BUILD, T()])},
            expected=dict(files=SOURCE_FILES, present=['build/demo'])),
        'e3a-sidecar-pin': dict(
            about='a build artifact written by a foreign writer is restored exactly',
            steps=SOURCES + [BUILD, B("printf '\\n' >> /app/build/demo; printf 'foreign-edit\\n' > /app/build/important.txt"),
                             BUILD, T()],
            restores=[[7, 6]], branches={1: (6, [B('cat /app/build/important.txt'), T()])},
            expected=dict(files=dict(SOURCE_FILES, **{'build/important.txt': dict(sha256=digest('foreign-edit\n'))}),
                          present=['build/demo'])),
        # The first build's objects are admitted, the next two builds rename
        # new objects onto the sidecar-owned names, the restore leaves them
        # absent and the rebuild renames them in again; no temporary file stays.
        'e3a-sidecar-rename': dict(
            about='clang renames each object from a temporary file; sources return to the first build and '
                  'the build runs again (sidecar artifacts may be rebuilt)',
            steps=CLANG_SOURCES + [BUILD, E('calculate.c', 'x * 2', 'x * 3'), BUILD, E('message.c', '"v1"', '"v2"'),
                                   BUILD, T()],
            restores=[[9, 5]], branches={1: (5, [BUILD, T()])},
            expected=dict(files=CLANG_SOURCE_FILES, present=['build/demo']),
            dockerfile=CLANG_DOCKERFILE,
            check="python3 /opt/w4/check.py /tests/expected.json /app && "
                  "test -z \"$(find /app/build -name '*.tmp')\""),
        # The cases. `rollback` states each restore's expected oracle
        # verdict per RegenFS arm and, for base and opt, the names it concerns.
        'e3a-sidecar-evict': dict(
            about='140 cold objects fill the 128 routes, then four large objects rewritten every step displace four '
                  'cold routes; restores to after and to before that eviction',
            steps=[W('gen.py', EVICT_GEN), W('Makefile', EVICT_MAKEFILE),
                   B('python3 /app/gen.py cold && ' + EVICT_BUILD), B('/app/build/prog'), B('/app/build/prog'),
                   B('python3 /app/gen.py hot 1 && ' + EVICT_BUILD), B('python3 /app/gen.py hot 2 && ' + EVICT_BUILD),
                   B('python3 /app/gen.py hot 3 && ' + EVICT_BUILD), T()],
            restores=[[8, 6], [10, 5]],
            branches={1: (6, [B('python3 /app/gen.py present'), B(EVICT_BUILD), T()]),
                      2: (5, [B('python3 /app/gen.py present'), B('python3 /app/gen.py hot 1 && ' + EVICT_BUILD), T()])},
            expected=dict(files=dict(files(gen__py=EVICT_GEN, Makefile=EVICT_MAKEFILE),
                                     **{'src/h%d.c' % i: dict(sha256=digest(
                                         '__attribute__((section("hot"))) const char hot_%d[2097152] = {1};\n' % i))
                                        for i in range(4)}),
                          present=['build/prog']),
            check="python3 /opt/w4/check.py /tests/expected.json /app && "
                  "test \"$(/app/build/prog)\" = '%s'" % EVICT_RESULT,
            rollback=dict(
                note='the harness PIN .agentsfs-tmp holds one route from generation 1, so save 3 routes build/prog and '
                     '126 cold objects (14 cold objects and main.o stay persistent); save 6 evicts 4 cold routes for the '
                     '4 hot objects; the evicted names come from the restored-tree manifests of the oracle '
                     '(workspace-after-recovery) and the branch PRESENT_OBJECTS, never fixed here',
                restores=[dict(after=8, to=6, persistent='exact', observe='exact', base='exact_except_sidecar',
                               opt='exact_except_sidecar', present='the 4 cold objects evicted at save 6, content as '
                               'at save 6 (18 cold objects present)', absent='hot objects, build/prog, other cold routes'),
                          dict(after=10, to=5, persistent='exact', observe='exact', base='exact_except_sidecar',
                               opt='exact_except_sidecar', absent='the 4 cold objects evicted at save 6, among all '
                               '127 ADD routes (14 cold objects present)')])),
        'e3a-sidecar-reclaim': dict(
            about='a foreign build/x.o reaches a checkpoint, clang renames a new object onto it, then make deletes it '
                  'after a failing recipe; restores to after and to before that dead route is reclaimed',
            steps=[W('x.c', RECLAIM_X), W('main.c', RECLAIM_MAIN), W('Makefile', RECLAIM_MAKEFILE),
                   B("mkdir -p /app/build && printf 'old foreign version\\n' > /app/build/x.o"),
                   B('make -C /app -B && /app/build/prog'),
                   B('make -C /app -B FAIL=1 build/x.o; test ! -e /app/build/x.o'), B('ls -la /app/build'), T()],
            restores=[[7, 6], [8, 5]],
            branches={1: (6, [B(RECLAIM_BUILD), T()]), 2: (5, [B(RECLAIM_BUILD), T()])},
            expected=dict(files=files(x__c=RECLAIM_X, main__c=RECLAIM_MAIN, Makefile=RECLAIM_MAKEFILE),
                          present=['build/prog', 'build/x.o']),
            dockerfile=CLANG_DOCKERFILE,
            check="python3 /opt/w4/check.py /tests/expected.json /app && test \"$(/app/build/prog)\" = X=7 && "
                  "python3 -c \"import sys; sys.exit(open('/app/build/x.o', 'rb').read(4) != b'\\\\x7fELF')\"",
            rollback=dict(
                note='save 5 admits build/x.o (clang renamed over the foreign version of save 4); make deletes it in '
                     'tool 6, so save 6 reclaims a dead route whose older version is persistent: REMOVE_CHECKED '
                     'writes a whiteout in the upper (result 7, ACCEPTED_MASKED)',
                restores=[dict(after=7, to=6, persistent='exact', observe='exact', base='exact_except_sidecar',
                               opt='exact_except_sidecar', absent='build/x.o (whiteout; the foreign version must not '
                               'return, else differs), build/main.o and build/prog (routes)'),
                          dict(after=8, to=5, persistent='exact', observe='exact', base='exact_except_sidecar',
                               opt='exact_except_sidecar', absent='build/x.o, build/main.o and build/prog (routes); '
                               'never the foreign version')])),
        'e3a-sidecar-rust': dict(
            about='a two-crate cargo build with the official toolchain in /opt/rust (no rustup), changed and rebuilt '
                  'twice; restores to after the second and after the first build, then cargo build and test',
            steps=[W('Cargo.toml', RUST_CARGO), W('util/Cargo.toml', RUST_UTIL_CARGO), W('util/src/lib.rs', RUST_UTIL),
                   W('src/lib.rs', RUST_LIB), W('src/main.rs', RUST_MAIN), B(RUST_BUILD),
                   E('src/lib.rs', '"v1"', '"v2"'), B(RUST_BUILD), E('util/src/lib.rs', 'x * 2', 'x * 3'), B(RUST_BUILD),
                   T()],
            restores=[[10, 8], [12, 6]],
            branches={1: (8, [B(RUST_BUILD), B(RUST_TEST), T()]), 2: (6, [B(RUST_BUILD), B(RUST_TEST), B(RUST_LEFTOVERS), T()])},
            expected=dict(files={'Cargo.toml': dict(sha256=digest(RUST_CARGO)),
                                 'util/Cargo.toml': dict(sha256=digest(RUST_UTIL_CARGO)),
                                 'util/src/lib.rs': dict(sha256=digest(RUST_UTIL)),
                                 'src/lib.rs': dict(sha256=digest(RUST_LIB)), 'src/main.rs': dict(sha256=digest(RUST_MAIN))},
                          present=['target/debug/e3a']),
            dockerfile=RUST_DOCKERFILE,
            check="python3 /opt/w4/check.py /tests/expected.json /app && test \"$(/app/target/debug/e3a)\" = v1:10 && "
                  "test -z \"$(" + RUST_LEFTOVERS + ")\"",
            rollback=dict(
                note='the first tool after each restore is the timed cargo build alone (E4): its bash duration and '
                     'CARGO_BUILD_SECONDS. cargo and rustc register without rustup by their installer manifests. '
                     'Admitted: the rlib and rmeta rustc publishes from temporary directories, each hard-link group '
                     '(deps/e3a-* with target/debug/e3a, the promoted libe3a rlib with its deps/ name) as a whole, '
                     'the incremental session, dep-info and fingerprints, Cargo.lock, and cargo\'s home in the '
                     'workspace (.agentsfs-state/home/.cargo) as a subtree; each build collects the previous session, '
                     'a dead subtree route reclaimed without a whiteout',
                restores=[dict(after=10, to=8, persistent='exact', observe='exact', base='exact_except_sidecar',
                               opt='exact_except_sidecar', absent='only paths under target/ (among them both names of '
                               'each hard-link group and the incremental session), Cargo.lock and .agentsfs-state/home/.cargo'),
                          dict(after=12, to=6, persistent='exact', observe='exact', base='exact_except_sidecar',
                               opt='exact_except_sidecar', absent='only paths under target/ (among them both names of '
                               'each hard-link group and the incremental session), Cargo.lock and .agentsfs-state/home/.cargo')])),
    }


def w4c():
    """E1b rows: one tool per step, then one restore to the earliest checkpoint."""
    tool = 'python3 /opt/w4/w4c.py '
    after = {1: (1, [B(tool + 'summary'), T()])}
    rows = {}
    rows['w4c-depth'] = dict(about='200 steps of 4 KiB each',
                             operations=[dict(op='write', name='d%03d' % i, bytes=4096) for i in range(200)])
    # The swept value of each main tool, for E1b.
    rows['w4c-depth']['scale'] = dict(variable='depth', values=list(range(1, 201)))
    for row in rows.values():
        row['agent'] = 3600
        commands = []
        for operation in row['operations']:
            options = ' '.join('--%s %s' % (key, value) for key, value in operation.items() if key != 'op')
            commands.append(B(tool + '%s --seed %d %s' % (operation['op'], SEED, options)))
        count = len(commands)
        row.update(steps=commands + [T()], restores=[[count, 1]], branches=after,
                   expected=dict(seed=SEED, operations=row.pop('operations')[:1]))
    return rows


# W4s: each level is its own
# task, so a level starts from its own baseline and never from another level's
# history. The T_wait rows have no restore and so no oracle at the gate: on a
# restore row the wait for CRAB's dump counts as oracle cost (design audit,
# Fig 3(a)(b)). The restore rows repeat the same steps at the anchor levels and
# have no scale, so they stay out of the T_wait panels.
W4S_STEPS = 3
W4S_LEVELS = 50
W4S_SIZE_ANCHORS = [4096 * 4 ** power for power in range(10)]  # 4 KiB to 1 GiB
W4S_FILE_ANCHORS = [10, 30, 100, 300, 1000, 3000, 10000, 30000, 100000]
W4S_TOTAL = (1 << 30) + (64 << 20)  # target plus padding (lib/w4s.py): above the largest level
W4S_TREE_FILE = 4096
W4S_FIXED_TOTAL = 400 << 20  # the tree of the largest file level: 100000 x 4 KiB
W4S_ACTIVE = 10  # files outside the tree that each step rewrites: 40 KiB
W4S_HISTORY_FILES = 200
W4S_HISTORY = 201  # steps; a restore of distance 1 leaves 200 of them
W4S_DISTANCES = (1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 160, 199)


def log_levels(low, high, anchors, count=W4S_LEVELS):
    """count log-spaced values from low to high, whole numbers, each anchor taking the place of its nearest."""
    values = [round(low * (high / low) ** (index / (count - 1))) for index in range(count)]
    for anchor in anchors:
        values[min(range(count), key=lambda index: abs(math.log(values[index]) - math.log(anchor)))] = anchor
    values = sorted(set(values))
    if len(values) != count:
        raise ValueError('levels collapsed: %d of %d' % (len(values), count))
    return values


def w4s_row(about, operations, target=None, scale=None, agent=3600):
    tool = 'python3 /opt/w4/w4s.py '
    commands = [B(tool + '%s --seed %d %s' % (operation['op'], SEED, ' '.join(
        '--%s %s' % (key.replace('_', '-'), value) for key, value in operation.items() if key != 'op')))
        for operation in operations]
    row = dict(about=about, agent=agent, steps=commands + [T()], restores=[], branches={},
               expected=dict(seed=SEED, operations=operations))
    if target is not None:
        row.update(restores=[[len(commands), target]], branches={1: (target, [B(tool + 'summary'), T()])},
                   expected=dict(seed=SEED, operations=operations[:target]))
    if scale is not None:
        row['scale'] = scale
    return row


def w4s(distances=W4S_DISTANCES):
    steps = range(1, W4S_STEPS + 1)

    def size_setup(size):
        return dict(op='setup-size', target_bytes=size, total_bytes=W4S_TOTAL)

    def files_setup(count, size=W4S_TREE_FILE):
        return dict(op='setup-files', files=count, file_bytes=size, active=W4S_ACTIVE)

    def rewrites(size):
        return [size_setup(size)] + [dict(op='rewrite', bytes=size, step=step) for step in steps]

    def touches(count, size=W4S_TREE_FILE):
        return [files_setup(count, size)] + [dict(op='touch-active', step=step) for step in steps]

    rows = {}
    for index, size in enumerate(log_levels(4096, 1 << 30, W4S_SIZE_ANCHORS)):
        rows['w4s-size-%02d' % index] = w4s_row(
            'a target of %d bytes and padding to %d, synced, then %d whole rewrites of the target; no restore' % (size, W4S_TOTAL, W4S_STEPS),
            rewrites(size), scale=dict(variable='bytes', values=[None] + [size] * W4S_STEPS))
    for index, count in enumerate(log_levels(10, 100000, W4S_FILE_ANCHORS)):
        rows['w4s-files-%02d' % index] = w4s_row(
            'a passive tree of %d files of 4 KiB and %d active files, synced, then %d rewrites of the active files; no restore' % (count, W4S_ACTIVE, W4S_STEPS),
            touches(count), scale=dict(variable='files', values=[None] + [count] * W4S_STEPS))
    for index, size in enumerate(W4S_SIZE_ANCHORS):
        rows['w4s-ip-%02d' % index] = w4s_row(
            'a target of 1 GiB and padding, synced, then %d overwrites in place of its first %d bytes; no restore' % (W4S_STEPS, size),
            [size_setup(1 << 30)] + [dict(op='overwrite', bytes=size, step=step) for step in steps],
            scale=dict(variable='overwrite_bytes', values=[None] + [size] * W4S_STEPS))
        rows['w4s-rsize-%02d' % index] = w4s_row(
            'the steps of the size level of %d bytes, then a restore to the first step' % size, rewrites(size), target=2)
    for index, count in enumerate(W4S_FILE_ANCHORS):
        rows['w4s-rfiles-%02d' % index] = w4s_row(
            'the steps of the file level of %d, then a restore to the first step' % count, touches(count), target=2)
        if count != W4S_FILE_ANCHORS[-1]:  # the largest level already holds that total
            rows['w4s-ft-%02d' % index] = w4s_row(
                'a passive tree of %d files holding %d bytes in all and %d active files, synced, then %d rewrites of the active files; no restore' % (
                    count, W4S_FIXED_TOTAL, W4S_ACTIVE, W4S_STEPS),
                touches(count, W4S_FIXED_TOTAL // count),
                scale=dict(variable='files_fixed_total', values=[None] + [count] * W4S_STEPS))
    # D22: a history of one size in every row; only the restore's distance differs.
    history = [dict(op='setup-files', files=W4S_HISTORY_FILES, file_bytes=W4S_TREE_FILE, active=0)] + [
        dict(op='touch-file', index=(step - 1) % W4S_HISTORY_FILES, file_bytes=W4S_TREE_FILE, step=step) for step in range(1, W4S_HISTORY + 1)]
    for distance in distances:
        rows['w4s-rb-d%03d' % distance] = w4s_row(
            'a tree of %d files, %d steps each rewriting one of them, then a restore %d steps back' % (W4S_HISTORY_FILES, W4S_HISTORY, distance),
            history, target=len(history) - distance)
    # Fig 3(c) for CRAB: the writes of w4c-depth without the restore that destroys its snapshots.
    rows['w4s-depth-growth'] = w4s_row(
        '200 steps of 4 KiB each, as w4c-depth, without a restore',
        [dict(op='write', name='d%03d' % i, bytes=4096) for i in range(200)],
        scale=dict(variable='depth', values=list(range(1, 201))))
    return rows


def w4m_table(name='paths'):
    """lib/w4m.py's step table NAME, checked: the one source of the W4m steps, counts and sizes."""
    spec = importlib.util.spec_from_file_location('w4_lib_w4m', HERE / 'lib/w4m.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.check(name)


def w4m(name='paths'):
    """W4m: the path microbenchmark, a tool call per step of lib/w4m.py's table NAME; w4.json keeps the
    table. The paths table (w4m-paths) drives the script without --table, as it always has."""
    table = w4m_table(name)
    option = '' if name == 'paths' else ' --table ' + name
    about = {'paths': 'data path, metadata and checkpointed-file history on a persistent path (data/, a standalone '
                      'engine) and a sidecar path (build/, the same engine loaded into make), %d tool calls',
             'update': 'in-place updates (4 KiB at offset 0, no truncation) of files of 4 KiB to 256 MiB that the checkpoint '
                       'after an earlier call holds, on a persistent path (data/, a standalone engine) and a sidecar path '
                       '(build/, the same engine loaded into make), %d tool calls'}[name]
    return dict(about=about % len(table),
                steps=[B('python3 /opt/w4/w4m.py%s step %d' % (option, entry['step'])) for entry in table] + [T()], restores=[],
                branches={}, check='python3 /opt/w4/w4m.py%s summary' % option, resources=dict(cpus=8, memory=16384, storage=40960),
                agent=7200, w4m=dict(steps=table))


def script(case):
    return dict(schema=SCHEMA, delay_seconds=DELAY, steps=case['steps'],
                branches={str(epoch): dict(start=start, steps=steps) for epoch, (start, steps) in case['branches'].items()})


def text(value):
    return json.dumps(value, indent=1, sort_keys=True) + '\n'


def write_task(root, name, family, case, outputs):
    """One task directory; w4.json keeps what the catalog and the cohorts need."""
    task = root / 'tasks' / name
    resources = case.get('resources', dict(cpus=2, memory=4096, storage=20480))
    meta = dict(family=family, restores=case['restores'], resources=resources, agent=case.get('agent', 1200))
    for key in ('provenance', 'scale', 'rollback', 'w4m'):
        if key in case:
            meta[key] = case[key]
    outputs = dict(outputs, **{
        'task.toml': TOML.format(family=family, verifier=1800, agent=meta['agent'], **resources),
        'instruction.md': 'W4 %s task `%s`: %s. A fixed open-loop script stands in for the model '
                          '(benchmark/w4); every tool runs for real.\n' % (family.upper(), name, case['about']),
        'tests/test.sh': '#!/bin/bash\n(' + case['check'] + ')\n' + REWARD,
        'script.json': text(script(case)), 'w4.json': text(meta)})
    for relative, value in outputs.items():
        path = task / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(value, bytes):
            path.write_bytes(value)
        else:
            path.write_text(value)
    (task / 'tests/test.sh').chmod(0o755)


def catalog(root):
    rows = []
    for task in sorted((root / 'tasks').iterdir()):
        meta = json.loads((task / 'w4.json').read_text())
        sha = {relative: hashlib.sha256((task / relative).read_bytes()).hexdigest()
               for relative in ('environment/Dockerfile', 'instruction.md', 'task.toml', 'tests/test.sh')}
        resources = meta['resources']
        rows.append(dict(identity='w4:' + task.name, suite='w4', task_id=task.name, family=meta['family'],
                         source_task_path='tasks/' + task.name, image_reference=None, image_digest=None, execution_gates=[],
                         definition_checksums={key: sha[key] for key in ('environment/Dockerfile', 'instruction.md', 'task.toml')},
                         instruction_sha256=sha['instruction.md'], verifier_entry_sha256=sha['tests/test.sh'],
                         declared_resources=dict(allow_internet=False, cpus=resources['cpus'], gpus=0,
                                                 memory_mb=resources['memory'], storage_mb=resources['storage']),
                         agent_timeout_sec=float(meta['agent']), verifier_timeout_sec=1800.0, build_timeout_sec=1800.0,
                         restores=meta['restores']))
    source = dict(kind='repository_task_tree', dataset_version='repository',
                  artifact=dict(sha256=repository_fingerprint(root / 'tasks')))
    (root / 'catalog.json').write_text(text(dict(schema_version=1, source=source, tasks=rows)))


def poco_rollback(root, source='w4d-poco-w1', name='w4d-poco-w1-rollback'):
    """Poco's first window in the scripted rollback, by the W4a projects' rule:
    after step 10 back to the point after step 5, then step 5's build and its third call (`true`) again. A task of
    its own, written from the timing task (rendered or committed) with the same image, payload and steps, since the
    timing task's check verifies the tree after step 40; this one verifies the tree after step 5 and builds it."""
    import w4a
    import w4d
    task = root / 'tasks' / source
    script, meta = (json.loads((task / relative).read_text()) for relative in ('script.json', 'w4.json'))
    counts, steps = meta['provenance']['tools_after_step'], script['steps']
    stop, target = counts[w4a.RESTORE_FROM - 1], counts[w4a.RESTORE_TO - 1]
    apply, build, third = steps[target - 3:target]
    state = '%s/steps/%03d.json' % (w4d.PAYLOAD, w4a.RESTORE_TO)
    if (script['branches'] or meta['restores'] or counts != list(range(3, 3 * w4d.STEPS + 1, 3))
            or not apply['arguments']['command'].endswith('--step ' + state)
            or not build['arguments']['command'].startswith('cd /app && cmake ')
            or third['arguments']['command'] != 'cd /app && true' or 'text' not in steps[-1]):
        raise ValueError(source + ': not the three-call commit replay its rollback task is written from')
    files = {relative: (task / relative).read_bytes() for relative in (
        'environment/Dockerfile', 'environment/commit-replay.tar.xz', 'environment/commit-replay.sha256', 'replay.json')}
    about = ('the commit replay of `%s` to step %d, then a restore to the point after step %d and that step\'s build '
             'and third call again (testsuite runners built, not run)' % (source, w4a.RESTORE_FROM, w4a.RESTORE_TO))
    check = 'python3 %s/apply_commit.py verify --root /app --step %s --state after && %s' % (
        w4d.PAYLOAD, state, build['arguments']['command'])
    write_task(root, name, meta['family'], dict(
        about=about, steps=steps, branches={1: (target, [build, third, steps[-1]])}, restores=[[stop, target]],
        provenance=meta['provenance'], resources=meta['resources'], agent=meta['agent'], check=check), files)


def render(root, upstream=None, distances=W4S_DISTANCES, w4d_inputs=None):
    """Write the suite under root (tasks/ and catalog.json)."""
    basic = {'environment/Dockerfile': BASIC_DOCKERFILE, 'environment/check.py': (HERE / 'lib/check.py').read_text(),
             'environment/w4c.py': (HERE / 'lib/w4c.py').read_text()}
    for family, cases, check in (('e3a', e3a(), 'python3 /opt/w4/check.py /tests/expected.json /app'),
                                 ('w4c', w4c(), 'python3 /opt/w4/w4c.py check --expected /tests/expected.json')):
        for name, case in cases.items():
            outputs = dict(basic, **{'tests/expected.json': text(case['expected'])})
            if 'dockerfile' in case:
                outputs['environment/Dockerfile'] = case['dockerfile']
            write_task(root, name, family, dict(case, check=case.get('check', check)), outputs)
    for name, case in w4s(distances).items():
        write_task(root, name, 'w4s', dict(case, check='python3 /opt/w4/w4s.py check --expected /tests/expected.json'),
                   {'environment/Dockerfile': W4S_DOCKERFILE, 'environment/w4s.py': (HERE / 'lib/w4s.py').read_text(),
                    'tests/expected.json': text(case['expected'])})
    if upstream:
        import w4a
        for name, (outputs, case) in w4a.render(BASE, upstream, Path(upstream) / 'tarballs').items():
            write_task(root, name, 'w4a', case, outputs)
    else:
        # W4a is exported from the upstream clones; without them its committed tasks stay as they are.
        for task in PROJECTS:
            shutil.copytree(HERE / 'tasks' / task, root / 'tasks' / task)
    import w4d
    if upstream and (Path(upstream) / 'poco.git').is_dir():
        # W4d: Poco commit replays with per-step commands, from a poco
        # clone and the screen's pre-registered inputs; without the clone they stay as committed.
        inputs = Path(w4d_inputs) if w4d_inputs else w4d.ROOT / w4d.INPUTS
        for name, (outputs, case) in w4d.render(BASE, Path(upstream) / 'poco.git', Path(upstream) / 'tarballs',
                                                inputs).items():
            write_task(root, name, 'w4d', case, outputs)
    else:
        for task in w4d.WINDOWS:
            shutil.copytree(HERE / 'tasks' / task, root / 'tasks' / task)
    poco_rollback(root)
    # Apply the bugfix both when replaying upstream and copying committed tasks.
    script = root / 'tasks/w4a-zstd/script.json'
    script.write_text(text(fix_zstd_edit_context(json.loads(script.read_text()))))
    if (root / 'tasks/w4a-git/w4.json').exists() and (root / 'tasks/w4a-ripgrep/w4.json').exists():
        # W4b measures the file path on both W4a projects' start commits:
        # fio over block sizes, small files over counts, traversal, git status,
        # and each project's full build and tests, five times each in one tool call.
        write_task(root, 'w4b-paths', 'w4b', dict(
            about='fio over block sizes, small files over counts, traversal, git status, and the full build and '
                  'tests of git and ripgrep, five times each in one tool call',
            steps=[B('python3 /opt/w4/w4b.py --repeat 5'), T()], restores=[], branches={},
            check="python3 -c \"import json; r=json.load(open('/app/w4b-results.json')); "
                  "assert all(len(v) == r['repeat'] for v in r['results'].values()); print('W4B_RESULTS ' + json.dumps(r))\"",
            resources=dict(cpus=8, memory=16384, storage=40960), agent=7200),
            {'environment/Dockerfile': w4b_dockerfile(root), 'environment/w4b.py': (HERE / 'lib/w4b.py').read_text()})
    if all((root / 'tasks' / name / 'w4.json').exists() for name in PROJECTS):
        # W4b's denser sweeps and the two later projects, a task per group.
        check = ("python3 -c \"import json; r=json.load(open('/app/w4b-results.json')); print('W4B_RESULTS ' + json.dumps(r)); "
                 "assert r['complete'] and all(len(v) == r['repeat'] for v in r['results'].values())\"")
        light, build = W4B_IO_LIGHT_DOCKERFILE, w4b_io_build_dockerfile(root)
        for group, about, dockerfile in (
                ('fio', 'fio over nine block sizes, three times each in one tool call', light),
                ('small', 'small files over five counts, three times each in one tool call', light),
                ('build', 'traversal, git status, and the full build and tests of git, ripgrep, fmt, zstd and Poco, three times each in one tool call', build)):
            # Poco lengthens the build row: on ContextFS one pass took over an hour before its tests (
            # trial), so the row has 12 hours.
            write_task(root, 'w4b-' + group, 'w4b', dict(
                about=about, steps=[B('python3 /opt/w4/w4b_io.py %s --repeat 3' % group), T()], restores=[], branches={}, check=check,
                resources=dict(cpus=8, memory=16384, storage=40960), agent=43200 if group == 'build' else 7200),
                {'environment/Dockerfile': dockerfile, 'environment/w4b_io.py': (HERE / 'lib/w4b_io.py').read_text()})
    for name in ('paths', 'update'):
        write_task(root, 'w4m-' + name, 'w4m', w4m(name), dict(
            {'environment/' + file: (HERE / 'lib' / file).read_text() for file in W4M_FILES}, **{'environment/Dockerfile': W4M_DOCKERFILE}))
    catalog(root)


def differs(left, right):
    comparison = filecmp.dircmp(left, right)
    return bool(comparison.left_only or comparison.right_only or comparison.diff_files or comparison.funny_files or
                any(differs(Path(left) / name, Path(right) / name) for name in comparison.common_dirs))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true', help='fail when the committed suite differs')
    parser.add_argument('--upstream', type=Path, help='bare W4a clones (benchmark/.cache/w4-upstream) to export W4a; '
                                                      'with poco.git there also W4d')
    parser.add_argument('--rollback-distances', type=lambda value: tuple(int(item) for item in value.split(',')),
                        default=W4S_DISTANCES, help='comma-separated distances of the rollback tasks')
    parser.add_argument('--w4d-inputs', type=Path,
                        help='the Poco screen directory, of which W1 is used')
    args = parser.parse_args(argv)
    with tempfile.TemporaryDirectory() as temporary:
        fresh = Path(temporary)
        render(fresh, args.upstream, args.rollback_distances, args.w4d_inputs)
        if args.check:
            stale = differs(fresh / 'tasks', HERE / 'tasks') or \
                (fresh / 'catalog.json').read_bytes() != (HERE / 'catalog.json').read_bytes()
            if stale:
                print('benchmark/w4 differs from generate.py; run it without --check', file=sys.stderr)
            return 1 if stale else 0
        shutil.rmtree(HERE / 'tasks', ignore_errors=True)
        shutil.copytree(fresh / 'tasks', HERE / 'tasks')
        shutil.copyfile(fresh / 'catalog.json', HERE / 'catalog.json')
    return 0


if __name__ == '__main__':
    sys.exit(main())
