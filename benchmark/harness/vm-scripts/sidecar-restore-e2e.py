#!/usr/bin/env python3
"""Real-kernel restore fixture: native births and foreign writes in a drained scope."""
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys


def run(*args, **kwargs):
    return subprocess.check_output(list(map(str, args)), text=True, **kwargs).strip()


def main():
    base, cgroup, controller_path, managed = map(Path, sys.argv[1:5])
    spec = importlib.util.spec_from_file_location('restore_controller', controller_path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    mount = base / 'mnt'
    state = base / 'controller'
    policy = os.environ['AGENTFS_POLICY_TOOL']
    checkpoint = os.environ['AGENTFS_CHECKPOINT_BIN']
    writer = base / 'writer'
    # A distinct native executable makes the producer/foreign identity boundary
    # explicit. The real kernel supplies all flags, IDs and mutation sequences.
    source = base / 'writer.c'
    source.write_text(r'''
#include <stdio.h>
#include <sys/stat.h>
#include <errno.h>
int main(int argc, char **argv) {
    if (argc != 4) return 2;
    if (mkdir(argv[1], 0700) && errno != EEXIST) return 3;
    FILE *f = fopen(argv[2], "w");
    if (!f) return 4;
    if (fprintf(f, "%s\n", argv[3]) < 0) return 5;
    return fclose(f) ? 6 : 0;
}
''')
    run('cc', '-Wall', '-Wextra', '-Werror', '-O2', source, '-o', writer)
    c = module.Controller(state)
    c.recover_mount(str(mount))
    c.ensure_evidence(str(mount))
    identity = writer.stat()
    c.writer_policy_version = 1
    c._evidence_call(['manifest', '1', '--writer',
                      f'{os.major(identity.st_dev)}:{os.minor(identity.st_dev)}:{identity.st_ino}'])
    c._save()

    def observe(call_id, command):
        c.next_scope_id += 1
        observation = dict(call_id=call_id, scope_id=c.next_scope_id,
                           writer_policy_version=1, scope_external=True,
                           scope_cgroup_id=cgroup.stat().st_ino)
        c._begin_evidence_scope(observation)
        def attach():
            (cgroup / 'cgroup.procs').write_text(str(os.getpid()))
        run(*command, preexec_fn=attach)
        assert not (cgroup / 'cgroup.procs').read_text().strip(), 'writer cgroup not drained'
        c.observe_tool_end(call_id, True)

    def migrate(operation):
        delta = c.pending_delta()
        expected_scope, expected_path = (('subtree', 'build') if operation == 'add'
                                         else ('file', 'build/output.o'))
        assert [(d['operation'], d['scope'], d['path']) for d in delta] == [
            (operation, expected_scope, expected_path)], delta
        c._journal_pending_delta(delta)
        item = delta[0]
        result = json.loads(run(policy, 'batch', '--session', c.session_id,
                                '--expected-epoch', c.epoch, '--entry', operation,
                                '--' + item['scope'], item['path'], item['expected_summary_seq'],
                                item['expected_root_id'], '0x' + item['request_id'], '--mount', mount))
        assert result['migrated'] == 1 and result['rejected'] == 0, result
        c.record_policy_outcome(result['policy_epoch'], result)
        return [item['path']]

    def save(label, upper, paths):
        c.checkpoint_reconcile(str(mount))
        new_upper, new_work = base / label, base / (label + 'w')
        new_upper.mkdir()
        new_work.mkdir()
        generation = int(run(checkpoint, mount, new_upper, new_work, upper))
        (base / '.agentfs-state').write_text(str(new_upper) + '\n')
        # The receipt `agentfs-managed checkpoint` writes after the same native
        # call; `agentfs-managed restore` binds its target root to it.
        root = Path(upper).lstat()
        receipt = base / '.agentfs/generations' / f'{generation}.json'
        receipt.parent.mkdir(parents=True, exist_ok=True)
        receipt.write_text(json.dumps(dict(v=1, generation=str(generation), frozen_upper_path=str(upper),
            root_metadata=dict(uid=root.st_uid, gid=root.st_gid, mode=stat.S_IMODE(root.st_mode)))))
        c.acknowledge(c.epoch, paths, c.cursor, generation=generation)
        manifest = json.loads((state / 'generations' / f'{generation}.json').read_text())
        assert manifest['kernel_recovery_descriptor']['generation'] == generation
        return generation

    (mount / 'source.txt').write_text('persistent-at-g\n')
    (mount / 'default-persistent').mkdir()
    (mount / 'default-persistent/value').write_text('not-admitted\n')
    assert (base / 'upper/default-persistent/value').exists()
    assert not (base / 'sidecar/default-persistent').exists()
    observe('admit', [writer, mount / 'build', mount / 'build/output.o', 'derived-at-g'])
    paths = migrate('add')
    assert (base / 'sidecar/build/output.o').exists()
    assert not (base / 'upper/build').exists()
    generation_g = save('u1', base / 'upper', paths)

    (mount / 'source.txt').write_text('persistent-after-g\n')
    observe('foreign', ['/bin/sh', '-c', 'printf "derived-after-g\\n" > "$1"',
                        'foreign-writer', mount / 'build/output.o'])
    paths = migrate('pin')
    assert (base / 'u1/build/output.o').exists()
    assert not (base / 'sidecar/build/output.o').exists()
    generation_h = save('u2', base / 'u1', paths)
    assert generation_h > generation_g

    # Exercise process restart after durable restore intent, before rewind.
    c.begin_restore(generation_g)
    restart = subprocess.run(
        [sys.executable, str(controller_path), '--state-dir', str(state), 'recover',
         '--mount', str(mount)], capture_output=True, text=True)
    assert restart.returncode != 0, 'startup recovery crossed pending generation restore'
    run(sys.executable, managed, '--base', base, '--mnt', mount, 'restore',
        '--target-gen', generation_g, '--mode', 'safe')
    assert (mount / 'source.txt').read_text() == 'persistent-at-g\n'
    assert (mount / 'default-persistent/value').read_text() == 'not-admitted\n'
    assert not (mount / 'build/output.o').exists()
    assert not (base / 'sidecar/build').exists()
    session = json.loads(run(policy, 'status', mount))['session_id']
    route = json.loads(run(policy, 'query', '--subtree', 'build', '--session', session, mount))
    assert route['desired_owner'] == 'sidecar' and route['physical_owner'] == 'none', route
    restored_file = json.loads(run(policy, 'query', '--file', 'build/output.o',
                                    '--session', session, mount))
    assert restored_file['desired_owner'] == 'sidecar', 'future exact-file PIN survived restore'
    (mount / 'build').mkdir(exist_ok=True)
    (mount / 'build/output.o').write_text('rebuilt\n')
    assert (base / 'sidecar/build/output.o').read_text() == 'rebuilt\n'
    assert not (base / 'r1/build/output.o').exists()
    saved = json.loads((state / 'controller.json').read_text())
    assert saved['pending_restore_generation'] is None, saved
    assert saved['roots']['build']['desired_owner'] == 'sidecar', saved
    print('dynamic sidecar generation restore E2E: PASS (native evidence, PIN, descriptor, restart fence, rebuild)')


if __name__ == '__main__':
    main()
