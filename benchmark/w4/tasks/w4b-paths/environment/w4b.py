#!/usr/bin/env python3
"""W4b file-path benchmark: every measurement in one tool call.
A checkpoint happens only between tool calls or in a model request window, so
none falls inside these measurements. Each item repeats; durations are seconds,
fio items also carry bytes per second. The sweeps are those of the plan's
Fig 5: I/O block size for fio, file count for the small-file operations.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import time

APP = Path('/app')
GIT, RG, WORK = APP / 'git', APP / 'ripgrep', APP / 'w4b'
BLOCK_SIZES = ('4k', '64k', '1M')
FILE_COUNTS = (1000, 10000, 100000)
FIO_SIZE = '512M'
GIT_TESTS = ('t0001-init.sh', 't1400-update-ref.sh', 't3200-branch.sh', 't4001-diff-rename.sh',
             't6400-merge-df.sh', 't4015-diff-whitespace.sh', 't1450-fsck.sh')
RG_TESTS = '-p globset -p ignore -p grep-searcher'


def timed(function):
    started = time.monotonic()
    function()
    return time.monotonic() - started


def fio(rw, bs):
    output = subprocess.run(['fio', '--name=w4b', '--filename=' + str(WORK / 'fio'), '--rw=' + rw, '--bs=' + bs,
                             '--size=' + FIO_SIZE, '--ioengine=psync', '--end_fsync=1', '--output-format=json'],
                            check=True, capture_output=True, text=True).stdout
    job = json.loads(output)['jobs'][0]
    side = job['read'] if 'read' in rw else job['write']
    return dict(seconds=side['runtime'] / 1000, bw_bytes=side['bw_bytes'], iops=side['iops'])


def small_files(count):
    directory = WORK / 'small'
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


def run(command, cwd):
    subprocess.run(command, cwd=cwd, shell=True, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repeat', type=int, default=5)
    args = parser.parse_args(argv)
    results, entries = {}, None

    def record(name, value):
        results.setdefault(name, []).append(value)

    for _ in range(args.repeat):
        WORK.mkdir(exist_ok=True)
        for bs in BLOCK_SIZES:
            for rw in ('write', 'read', 'randwrite', 'randread'):
                record('fio-%s-%s' % (rw, bs), fio(rw, bs))
        for count in FILE_COUNTS:
            for name, value in small_files(count).items():
                record('small-%s-%d' % (name, count), value)
        shutil.rmtree(WORK)
        started = time.monotonic()
        entries = traverse()
        record('traverse', time.monotonic() - started)
        record('git-status', timed(lambda: run('./git status --porcelain', GIT)))
        record('git-build', timed(lambda: run('make clean >/dev/null && make -j8 all >/dev/null', GIT)))
        record('git-test', timed(lambda: run('for t in %s; do ./$t || exit 1; done' % ' '.join(GIT_TESTS), GIT / 't')))
        record('rg-build', timed(lambda: run('cargo clean && cargo build --offline && cargo test --offline --no-run ' + RG_TESTS, RG)))
        record('rg-test', timed(lambda: run('cargo test --offline -q ' + RG_TESTS, RG)))
    report = dict(repeat=args.repeat, traverse_entries=entries, block_sizes=list(BLOCK_SIZES),
                  file_counts=list(FILE_COUNTS), fio_size=FIO_SIZE, results=results)
    (APP / 'w4b-results.json').write_text(json.dumps(report, indent=1) + '\n')
    print(json.dumps(report))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
