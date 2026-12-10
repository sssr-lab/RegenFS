#!/usr/bin/env python3
"""W4b file-path benchmark over denser sweeps: one group, one tool call.
The groups are separate tasks so that a method too slow for one of them still
gets the others. A checkpoint happens only between tool calls or in a model
request window, so none falls inside these measurements. Each item repeats; the
results file is replaced after every item, so a row that runs out of budget
keeps what it measured. Durations are seconds, fio items also carry bytes per second.

fio compares one state on every method. Each block size starts from a new file,
so its write allocates and what follows overwrites or reads that file. Writes are
buffered and sync(2) is timed apart: the path's throughput, then with the device
(a method may not implement fsync, sync reaches its backing store anyway). Reads
are of a file already read once, without invalidation, so none depends on which
caches an invalidation happens to reach. Block sizes run from the largest down:
a method's cost per write can grow with the file (ContextFS: 622 s at 64 KiB, 2468 s
at 16 KiB, trial of ), so a row short of budget measures as many sizes as
it can; each size has a new file, so the order does not change what a size writes on.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import time

APP = Path('/app')
RESULTS = 'w4b-results.json'
BLOCK_SIZES = ('4k', '8k', '16k', '32k', '64k', '128k', '256k', '512k', '1M')
FILE_COUNTS = (1000, 3000, 10000, 30000, 100000)
FIO_SIZE = '512M'
SERIAL = 'jobserver unavailable: using -j1'
GIT_TESTS = ('t0001-init.sh', 't1400-update-ref.sh', 't3200-branch.sh', 't4001-diff-rename.sh',
             't6400-merge-df.sh', 't4015-diff-whitespace.sh', 't1450-fsck.sh')
RG_TESTS = '-p globset -p ignore -p grep-searcher'
POCO_LIBRARIES = ('ActiveRecord CodeGeneration CppParser Crypto Data DataSQLite Encodings Foundation Geo JSON JWT MongoDB Net '
                  'NetSSL Prometheus Redis RemotingNG RemotingNGHTTP RemotingNGJSONRPC RemotingNGREST RemotingNGSOAP RemotingNGTCP '
                  'Serial Util XML XSDParser XSDTypes Zip')
POCO_TESTS = ('Foundation', 'JSON', 'XML', 'Util')
POCO_TARGETS = POCO_LIBRARIES + ' ' + ' '.join(name + '-testrunner' for name in POCO_TESTS)
# Poco's own per-test limit (include(CTest) writes TimeOut: 1500), stated so that no configuration changes it. On
# ContextFS the Foundation suite ran past 1500 s, and in a second trial past 80 minutes: a test
# that fails or times out is recorded (failed) and the passes go on, so the time is a lower bound, not a lost row.
POCO_TEST_TIMEOUT = 1500
# ctest keeps each test's output in its build directory: the end of it names the test a failed suite was running.
TEST_LOGS = {'fmt': 'build/Testing/Temporary/LastTest.log', 'poco': 'cmake-build/Testing/Temporary/LastTest.log'}
TAIL_LINES = 40
# Each project's full build and tests, from clean, as its W4a task builds and tests it.
PROJECTS = (
    ('git', 'git', 'make clean >/dev/null && make -j8 all >/dev/null',
     'cd t && for t in %s; do ./$t || exit 1; done' % ' '.join(GIT_TESTS)),
    ('rg', 'ripgrep', 'cargo clean && cargo build --offline && cargo test --offline --no-run ' + RG_TESTS,
     'cargo test --offline -q ' + RG_TESTS),
    ('fmt', 'fmt', 'ninja -C build clean >/dev/null && ninja -C build >/dev/null',
     'ctest --test-dir build -j8 --output-on-failure'),
    ('zstd', 'zstd', 'make clean >/dev/null && make -j8 CC=clang zstd >/dev/null && '
     'make -j8 -C tests CC=clang fuzzer zstreamtest >/dev/null',
     './tests/fuzzer -s1 -i50 && ./tests/zstreamtest -s1 -i50'),
    # Poco at W4d's start commit: the libraries W4d builds, and the four test
    # suites its CMake registers with ctest that need no network or database server (each runs with Poco's own
    # Linux ignore list); W4d itself runs no tests. Last, so the four projects above measure as before.
    ('poco', 'poco', 'ninja -C cmake-build clean >/dev/null && cmake --build cmake-build -j8 --target %s >/dev/null' % POCO_TARGETS,
     'ctest --test-dir cmake-build -R "^(%s)$" --no-tests=error --timeout %d -j8 --output-on-failure' % ('|'.join(POCO_TESTS), POCO_TEST_TIMEOUT)),
)


def timed(function):
    started = time.monotonic()
    function()
    return time.monotonic() - started


def fio(work, rw, bs):
    output = subprocess.run(['fio', '--name=w4b', '--filename=' + str(work / 'fio'), '--rw=' + rw, '--bs=' + bs,
                             '--size=' + FIO_SIZE, '--ioengine=psync', '--invalidate=0', '--output-format=json'],
                            check=True, capture_output=True, text=True).stdout
    job = json.loads(output)['jobs'][0]
    side = job['read'] if 'read' in rw else job['write']
    return dict(seconds=side['runtime'] / 1000, bw_bytes=side['bw_bytes'], iops=side['iops'])


def fio_block_size(work, bs, record):
    target = work / 'fio'
    if target.exists():
        target.unlink()
    os.sync()
    for rw in ('write', 'read', 'randwrite', 'randread'):
        if 'read' in rw:
            fio(work, 'read', '1M')  # warms the file; not recorded
            record('fio-%s-%s' % (rw, bs), fio(work, rw, bs))
        else:
            value = fio(work, rw, bs)
            value['sync_seconds'] = timed(os.sync)
            record('fio-%s-%s' % (rw, bs), value)


def small_files(work, count):
    directory = work / 'small'
    directory.mkdir()
    payload = b'x' * 4096
    paths = [directory / ('f%06d' % index) for index in range(count)]
    create = timed(lambda: [path.write_bytes(payload) for path in paths])
    stat = timed(lambda: [path.stat() for path in paths])
    delete = timed(lambda: [path.unlink() for path in paths])
    directory.rmdir()
    return dict(create=create, stat=stat, delete=delete)


def traverse():
    count = 0
    for root, directories, files in os.walk(APP):
        for name in directories + files:
            os.lstat(os.path.join(root, name))
            count += 1
    return count


def run(command, cwd, report, check=True):
    done = subprocess.run(command, cwd=cwd, shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    if SERIAL.encode() in done.stderr and SERIAL not in report['degraded']:
        report['degraded'].append(SERIAL)
    if check and done.returncode:
        raise subprocess.CalledProcessError(done.returncode, command, stderr=done.stderr)
    return done


def tail(data):
    return data.decode(errors='replace').splitlines()[-TAIL_LINES:]


def test_failed(report, item, done, log):
    """A test command that failed or timed out: its pass's time stays in results, as a lower bound."""
    failure = dict(item=item, index=len(report['results'].get(item, [])), returncode=done.returncode, stderr=tail(done.stderr))
    if log is not None and log.is_file():
        with log.open('rb') as handle:
            handle.seek(max(0, log.stat().st_size - 65536))
            failure['log'] = tail(handle.read())
    report['failed'].append(failure)


def fio_group(record, report, repeat):
    work = APP / 'w4b'
    work.mkdir(exist_ok=True)
    for bs in reversed(BLOCK_SIZES):
        fio_block_size(work, bs, record)
    shutil.rmtree(work)


def small_group(record, report, repeat):
    work = APP / 'w4b'
    work.mkdir(exist_ok=True)
    for count in FILE_COUNTS:
        for name, value in small_files(work, count).items():
            record('small-%s-%d' % (name, count), value)
    shutil.rmtree(work)


def build_group(record, report, repeat):
    started = time.monotonic()
    traverse()
    record('traverse', time.monotonic() - started)
    record('git-status', timed(lambda: run('./git status --porcelain', APP / 'git', report)))
    for name, directory, build, test in PROJECTS:
        # A build that fails stops the row: its tests would not test it.
        record(name + '-build', timed(lambda: run(build, APP / directory, report)))
        outcome = {}
        seconds = timed(lambda: outcome.update(done=run(test, APP / directory, report, check=False)))
        if outcome['done'].returncode:
            test_failed(report, name + '-test', outcome['done'], APP / directory / TEST_LOGS[name] if name in TEST_LOGS else None)
        record(name + '-test', seconds)


GROUPS = dict(fio=fio_group, small=small_group, build=build_group)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('group', choices=sorted(GROUPS))
    parser.add_argument('--repeat', type=int, default=3)
    args = parser.parse_args(argv)
    report = dict(group=args.group, repeat=args.repeat, block_sizes=list(BLOCK_SIZES), file_counts=list(FILE_COUNTS),
                  fio_size=FIO_SIZE, complete=False, degraded=[], failed=[], results={})

    def save():
        temporary = APP / (RESULTS + '.tmp')
        temporary.write_text(json.dumps(report, indent=1) + '\n')
        temporary.replace(APP / RESULTS)

    def record(name, value):
        report['results'].setdefault(name, []).append(value)
        save()

    save()
    for repeat in range(args.repeat):
        GROUPS[args.group](record, report, repeat)
    report['complete'] = True
    save()
    print(json.dumps(report))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
