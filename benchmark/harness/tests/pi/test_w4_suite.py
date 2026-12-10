"""The first-party W4 suite: generated tasks, scripts, restores and binding."""
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

HARNESS = Path(__file__).resolve().parents[2]
ROOT = HARNESS.parents[1]
W4 = ROOT / 'benchmark/w4'
sys.path.insert(0, str(HARNESS))
sys.path.insert(0, str(ROOT / 'benchmark/tasks'))
import materialize  # noqa: E402
from fixtures.scripted_provider import validate_script  # noqa: E402
from seeded_recovery import freeze_selection  # noqa: E402


def leading_tools(steps):
    count = 0
    for step in steps:
        if 'tool' not in step:
            break
        count += 1
    return count


class W4SuiteTests(unittest.TestCase):
    def test_committed_suite_is_the_generated_one(self):
        result = subprocess.run([sys.executable, str(W4 / 'generate.py'), '--check'], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_every_script_reaches_each_stop_and_continues_after_each_restore(self):
        catalog = json.loads((W4 / 'catalog.json').read_text())
        for row in catalog['tasks']:
            with self.subTest(task=row['task_id']):
                script = validate_script(json.loads((W4 / row['source_task_path'] / 'script.json').read_text()))
                self.assertEqual(script['delay_seconds'], 1.97)
                self.assertEqual(set(script['steps'][-1]), {'text'})
                restores = row['restores']
                if not restores:
                    self.assertIn(row['family'], ('w4b', 'w4s', 'w4d', 'w4m'))
                    self.assertEqual(script['branches'], {})
                    continue
                spec = dict(identity=row['identity'], recovery=dict(enabled=True, boundary='tool', selection=dict(
                    kind='scripted', task_restores={row['identity']: restores})))
                self.assertEqual(freeze_selection(spec)['recovery']['selection']['restores'], restores)
                # Tool counts run on across restores; a restore discards what
                # follows its target, so each target is on the current branch
                # and the branch starts at the tools left on it. Every restored
                # session continues with at least one tool; every path ends in a text.
                self.assertGreaterEqual(leading_tools(script['steps']), restores[0][0])
                self.assertEqual(sorted(script['branches']), [str(n) for n in range(1, len(restores) + 1)])
                current = list(range(1, restores[0][0] + 1))
                for number, (stop, target) in enumerate(restores, 1):
                    self.assertIn(target, current[:-1])
                    current = current[:current.index(target) + 1]
                    branch = script['branches'][str(number)]
                    self.assertEqual(branch['start'], len(current))
                    tools = leading_tools(branch['steps'])
                    following = restores[number][0] if number < len(restores) else stop + 1
                    self.assertGreaterEqual(stop + tools, following)
                    current += list(range(stop + 1, following + 1))
                for steps in [script['steps'], *(branch['steps'] for branch in script['branches'].values())]:
                    self.assertEqual(set(steps[-1]), {'text'})

    def test_materialized_task_keeps_the_script_private_and_preparation_binds_it(self):
        from task_preparation import bind_script
        from verification import hash_document
        with tempfile.TemporaryDirectory() as temporary:
            report = materialize.materialize('w4:e3a-chain', Path(temporary))
            script = Path(report['private_verifier_dir']).parent / 'script.json'
            self.assertFalse(any('script' in path.name for path in Path(report['public_dir']).rglob('*')))
            self.assertEqual((report['execution_contract']['suite'], report['execution_contract']['unsupported']), ('w4', []))
            spec = json.loads((ROOT / 'configs/pi/evaluation/w4.template.json').read_text())
            bind_script(spec, 'w4', report)
            self.assertEqual((spec['model']['script'], spec['model']['script_sha256']), (str(script), hash_document(script)))

    def test_w4a_edits_reproduce_the_new_text_under_pi_edit_semantics(self):
        import random
        sys.path.insert(0, str(W4))
        import w4a
        generator = random.Random(20261028)
        for case in range(300):
            # Repeated lines force the widening that makes each old block unique.
            lines = [generator.choice(['x\n', 'y\n', '}\n', 'int a;\n', '\n']) for _ in range(generator.randint(0, 40))]
            new = list(lines)
            for _ in range(generator.randint(1, 4)):
                position = generator.randint(0, len(new))
                if generator.random() < 0.5 and position < len(new):
                    del new[position:position + generator.randint(1, 3)]
                else:
                    new[position:position] = ['n%d\n' % generator.randint(0, 9)] * generator.randint(1, 2)
            old, new = ''.join(lines), ''.join(new) + generator.choice(['', 'tail'])
            if not old or old == new:
                continue  # an empty file takes a write
            with self.subTest(case=case):
                self.assertEqual(w4a.apply(old, w4a.hunks(old, new)), new)
        self.assertIsNone(w4a.apply('a\na\n', [dict(oldText='a\n', newText='b\n')]))
        self.assertIsNone(w4a.apply('}\n}\n}\n', [dict(oldText='}\n}\n', newText='')]))  # overlapping occurrences

    def test_zstd_whitespace_edit_has_unique_context_and_is_idempotent(self):
        from copy import deepcopy
        definition = importlib.util.spec_from_file_location('w4a_context', W4 / 'w4a.py')
        w4a = importlib.util.module_from_spec(definition)
        definition.loader.exec_module(w4a)
        new = json.loads((W4 / 'tasks/w4a-zstd/script.json').read_text())
        step = new['steps'][5]
        self.assertEqual((step['tool'], step['arguments']['path']),
                         ('edit', '/app/build/cmake/lib/CMakeLists.txt'))
        corrected = step['arguments']['edits'][3]
        original = dict(oldText='            \n', newText='\n')
        context = '            SOVERSION ${zstd_VERSION_MAJOR})\n'
        self.assertEqual(corrected, {k: context + v for k, v in original.items()})
        old = deepcopy(new)
        old['steps'][5]['arguments']['edits'][3] = original
        self.assertEqual(w4a.fix_zstd_edit_context(old), new)
        self.assertEqual(w4a.fix_zstd_edit_context(deepcopy(new)), new)

    def test_a_task_changed_after_generation_is_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            copy = Path(temporary) / 'w4'
            shutil.copytree(W4, copy, ignore=shutil.ignore_patterns('__pycache__'))
            (copy / 'tasks/e3a-create/script.json').write_text('{}')
            with patch.object(materialize, 'W4', copy), self.assertRaisesRegex(ValueError, 'regenerate'):
                materialize.materialize('w4:e3a-create', Path(temporary) / 'out')

    def test_w4_batches_bind_the_template_and_each_task_restores(self):
        from experiments import Catalog
        catalog = Catalog()
        counts = {}
        for name, ids in catalog.batches([i for i, e in catalog.entries.items() if e['task'].startswith('w4:')]).items():
            rows, protocol, _, tasks = catalog.cohort(name, ids)
            counts[name] = len(rows)
            self.assertTrue(all(options['template']['model']['fixture'] is True for options in tasks.values()))
            if 'recovery' in protocol:
                self.assertEqual(set(protocol['recovery']['selection']['task_restores']), set(tasks))
        # Plan section 3: W4a 4 projects x 9 configurations x 3; W4b 3 x 9 x 3; W4c its depth row on 6 x 3; the scripted rollbacks: 14 cases
        # on 8 configurations x 1 and the four W4a projects on them x 3, the four sidecar cases on the four AgentSFS arms x 1; the sweeps: 6
        # methods x 3 x 50 levels each, anchors x 3 in place, at a fixed total and with a restore, 16 rollback
        # distances, CRAB's growth x 3; Poco's first window on the W4a configurations x 3, in W4a's batch
        #; W4m on the nine configurations x 3, its in-place update likewise; the route
        # policies on the W4a projects and Poco's
        # first window: Opt, one batch per policy and capacity.
        self.assertEqual({k: v for k, v in counts.items() if not k.startswith('policy-')}, {
            'w4a-build': 135, 'w4b-io': 81, 'w4m-paths': 27, 'w4m-update': 27, 'w4c-depth': 18, 'rollback-ops': 112, 'rollback-build': 120, 'rollback-sidecar': 16,
            'w4s-bytes': 900, 'w4s-files': 900, 'w4s-inplace': 180, 'w4s-fixed-total': 144, 'w4s-restore-bytes': 180, 'w4s-restore-files': 162,
            'w4s-distance': 288, 'w4s-growth': 3})
        self.assertEqual({v for k, v in counts.items() if k.startswith('policy-')}, {15})    # five projects x three repeats
        self.assertEqual(len([k for k in counts if k.startswith('policy-')]), 30)

    def test_every_batch_name_leaves_room_for_the_branchfs_daemon_socket(self):
        # A row's output is /mnt/experiment/w/frozen/<batch>/results/<row>; BranchFS
        # puts its daemon socket at <output>/native/pi-branch-XXXXXXXX/store/daemon.sock,
        # which must fit sockaddr_un (methods/branchfs.py, 107 bytes). A 29-character
        # campaign id failed there. experiments.NAME_LIMIT leaves six row digits.
        from experiments import Catalog, NAME_LIMIT
        socket = '/mnt/experiment/w/frozen/%s/results/%d/native/pi-branch-XXXXXXXX/store/daemon.sock' % ('x' * NAME_LIMIT, 999999)
        self.assertLessEqual(len(socket.encode()), 107)
        self.assertTrue(all(len(e['batch']) <= NAME_LIMIT for e in Catalog().entries.values()))

    def test_each_w4_task_runs_in_its_own_block_on_its_methods(self):
        from experiments import Catalog
        catalog = Catalog()
        tasks, methods = {}, {}
        for e in catalog.entries.values():
            tasks.setdefault(e['block'], set()).add(e['task'])
            methods.setdefault(e['block'], set()).add((e['system'], e['arm']))
        w4a = {'w4:w4a-git', 'w4:w4a-ripgrep', 'w4:w4a-fmt', 'w4:w4a-zstd'}
        # Poco's first window is the fifth project of the W4a timing and the route-policy blocks.
        self.assertEqual((tasks['w4a-build'], tasks['policy']), (w4a | {'w4:w4d-poco-w1'}, w4a | {'w4:w4d-poco-w1'}))
        self.assertEqual(len(methods['w4a-build']), 9)
        self.assertEqual(tasks['rollback-ops'] & tasks['rollback-sidecar'], set())
        # The W4a projects' scripted rollbacks run three times in their own block, the other cases once;
        # Poco's first window joins them as its rollback task.
        self.assertEqual((tasks['rollback-build'], tasks['rollback-ops'] & w4a, methods['rollback-build']),
                         (w4a | {'w4:w4d-poco-w1-rollback'}, set(), methods['rollback-ops']))
        self.assertEqual({e['repeat'] for e in catalog.entries.values() if e['block'] == 'rollback-build'}, {1, 2, 3})
        self.assertEqual({e['repeat'] for e in catalog.entries.values() if e['block'] == 'rollback-ops'}, {1})
        sidecar = {'w4:e3a-sidecar-rename', 'w4:e3a-sidecar-evict', 'w4:e3a-sidecar-reclaim', 'w4:e3a-sidecar-rust'}
        self.assertEqual(tasks['rollback-sidecar'], sidecar)
        self.assertEqual(methods['rollback-sidecar'], {('agentsfs', arm) for arm in ('base', 'opt', 'persistent', 'observe')})
        self.assertFalse(sidecar & set().union(*(value for name, value in tasks.items() if name != 'rollback-sidecar')))
        self.assertEqual(methods['w4s-growth'], {('crab', None)})

    def test_w4a_dockerfiles_render_from_their_pinned_provenance(self):
        # Without the upstream clones generate.py keeps the committed W4a tasks;
        # each Dockerfile still renders from its project and w4.json: start
        # archive first, then one per lock state in step order. Base image by
        # digest, archives by SHA-256, the start commit built once.
        sys.path.insert(0, str(W4))
        import w4a
        from generate import BASE
        for name, project in w4a.PROJECTS.items():
            with self.subTest(task=name):
                task = W4 / 'tasks' / name
                meta = json.loads((task / 'w4.json').read_text())['provenance']
                order = [meta['start']] + [commit for commit in meta['steps'] if commit in meta['archives']]
                text = w4a.dockerfile(BASE, project, [(commit, meta['archives'][commit]) for commit in order])
                self.assertEqual(text, (task / 'environment/Dockerfile').read_text())
                self.assertRegex(text.splitlines()[0], r'^FROM debian:trixie-slim@sha256:[0-9a-f]{64}$')
                self.assertEqual(text.splitlines()[-2:], ['WORKDIR /app', 'RUN ' + project['prebuild']])
        # The added C project builds with clang through make, never another linker.
        zstd = w4a.PROJECTS['w4a-zstd']
        self.assertIn('CC=clang', zstd['build'])
        self.assertNotRegex(zstd['build'] + zstd['prebuild'], r'fuse-ld|lld|gold')


class W4dTests(unittest.TestCase):
    """The Poco affected-component replays (benchmark/w4/w4d.py): exported per-step commands, the payload, the image."""

    def setUp(self):
        sys.path.insert(0, str(W4))
        import w4d
        self.w4d = w4d

    def task(self, name):
        task = W4 / 'tasks' / name
        return (task, json.loads((task / 'w4.json').read_text()), validate_script(json.loads((task / 'script.json').read_text())),
                json.loads((task / 'replay.json').read_text()))

    def test_each_window_is_forty_endpoints_of_three_calls_with_its_own_commands(self):
        catalog = {row['task_id']: row for row in json.loads((W4 / 'catalog.json').read_text())['tasks']}
        for name in self.w4d.WINDOWS:
            with self.subTest(task=name):
                task, meta, script, replay = self.task(name)
                provenance = meta['provenance']
                self.assertEqual((meta['family'], meta['restores'], meta['agent'], meta['resources']),
                                 ('w4d', [], 21600, dict(cpus=8, memory=16384, storage=40960)))
                self.assertEqual((catalog[name]['family'], catalog[name]['agent_timeout_sec']), ('w4d', 21600.0))
                self.assertEqual((script['delay_seconds'], script['branches'], script['steps'][-1]),
                                 (1.97, {}, dict(text='The scripted commit replay is complete.')))
                bash = [step['arguments']['command'] for step in script['steps'][:-1]]
                self.assertEqual({step['tool'] for step in script['steps'][:-1]}, {'bash'})
                self.assertEqual(len(bash), 120)
                self.assertEqual(bash[0::3], ['python3 /opt/commit-replay/apply_commit.py apply --root /app --step '
                                              '/opt/commit-replay/steps/%03d.json' % n for n in range(1, 41)])
                commands = replay['commands']['per_step']
                self.assertEqual(bash[1::3], ['cd /app && ' + c['build'] for c in commands])
                self.assertEqual(bash[2::3], ['cd /app && ' + c['test'] for c in commands])
                for command in commands:
                    self.assertTrue(command['build'].startswith(provenance['configure'] + ' && cmake --build cmake-build --target '))
                    self.assertRegex(command['test'], r"^(true|ctest --test-dir cmake-build -R '\^\([A-Za-z0-9_|-]+\)\$' "
                                                      r"--timeout 900 --output-on-failure)$")
                self.assertTrue(provenance['configure'].startswith(self.w4d.CONFIGURE))
                self.assertEqual(provenance['extra_options'], [])    # W1 uses the common options
                self.assertEqual((replay['start'], replay['commits']), (provenance['start'], provenance['steps']))
                self.assertEqual(len(provenance['steps']), 40)
                self.assertEqual(provenance['tools_after_step'], list(range(3, 121, 3)))
                self.assertEqual(replay['tools_after_step'], provenance['tools_after_step'])
                self.assertTrue(replay['lineage']['strict_first_parent'] and replay['lineage']['all_forward_first_parent'])
                self.assertEqual(provenance['inputs'], dict(
                    **{key: self.w4d.WINDOWS[name][key] for key in ('window_sha256', 'plan_sha256', 'extra_options_sha256')}))
                self.assertEqual(provenance['replay_sha256'], hashlib.sha256((task / 'replay.json').read_bytes()).hexdigest())

    def test_payload_holds_the_fixed_applier_and_a_chained_step_per_endpoint(self):
        for name in self.w4d.WINDOWS:
            with self.subTest(task=name):
                task, meta, _, replay = self.task(name)
                archive = (task / 'environment/commit-replay.tar.xz').read_bytes()
                self.assertEqual(meta['provenance']['payload_sha256'], hashlib.sha256(archive).hexdigest())
                with tarfile.open(fileobj=io.BytesIO(archive), mode='r:xz') as stream:
                    members = {member.name: stream.extractfile(member).read() for member in stream.getmembers()}
                listed = [line.split('  ', 1) for line in (task / 'environment/commit-replay.sha256').read_text().splitlines()]
                self.assertEqual([path for _, path in listed], sorted(members))
                self.assertEqual({path: sha for sha, path in listed},
                                 {path: hashlib.sha256(data).hexdigest() for path, data in members.items()})
                self.assertEqual(sorted(members), ['apply_commit.py'] + ['steps/%03d.%s' % (n, kind)
                                                                         for n in range(1, 41) for kind in ('json', 'patch')])
                self.assertEqual(members['apply_commit.py'], (W4 / 'lib/apply_commit.py').read_bytes())
                previous = None
                for number, commit in enumerate(replay['commits'], 1):
                    step = json.loads(members['steps/%03d.json' % number])
                    patch = members['steps/%03d.patch' % number]
                    self.assertEqual(step['patch_sha256'], hashlib.sha256(patch).hexdigest())
                    self.assertEqual((step['after_commit'], step['kind']), (commit, 'whole-commit'))
                    self.assertEqual(step['before_commit'], replay['commits'][number - 2] if number > 1 else replay['start'])
                    if previous is not None:
                        self.assertEqual(step['before'], previous)
                    previous = step['after']

    def test_dockerfile_and_verifier_render_from_the_provenance(self):
        from generate import BASE
        for name in self.w4d.WINDOWS:
            with self.subTest(task=name):
                task, meta, _, replay = self.task(name)
                provenance = meta['provenance']
                start = provenance['start']
                text = self.w4d.dockerfile(BASE, start, provenance['archives'][start], provenance)
                self.assertEqual(text, (task / 'environment/Dockerfile').read_text())
                self.assertRegex(text.splitlines()[0], r'^FROM debian:trixie-slim@sha256:[0-9a-f]{64}$')
                self.assertIn('--state before', text)
                self.assertEqual(text.splitlines()[-1], 'RUN %s >/dev/null && %s >/dev/null' % (
                    provenance['configure'], provenance['setup_build']))
                self.assertNotIn('strace', text)
                check = (task / 'tests/test.sh').read_text().splitlines()[1]
                self.assertEqual(check, '(python3 /opt/commit-replay/apply_commit.py verify --root /app --step '
                                        '/opt/commit-replay/steps/040.json --state after && cd /app && %s)'
                                 % replay['commands']['per_step'][-1]['build'])

    def test_the_rollback_task_is_the_first_window_back_from_step_ten_to_step_five(self):
        # Poco in rollback-build: the W4a rule on the window's own image, payload and steps;
        # after the restore step 5's build and its third call again, and the check holds the tree to step 5.
        source, meta, script, replay = self.task('w4d-poco-w1')
        task, rollback, own, own_replay = self.task('w4d-poco-w1-rollback')
        for relative in ('environment/Dockerfile', 'environment/commit-replay.tar.xz', 'environment/commit-replay.sha256',
                         'replay.json', 'task.toml'):
            self.assertEqual((task / relative).read_bytes(), (source / relative).read_bytes(), relative)
        self.assertEqual((own['steps'], own['delay_seconds'], own_replay), (script['steps'], script['delay_seconds'], replay))
        self.assertEqual({key: rollback[key] for key in rollback if key != 'restores'},
                         {key: meta[key] for key in meta if key != 'restores'})
        self.assertEqual(rollback['restores'], [[30, 15]])
        step5 = replay['commands']['per_step'][4]
        self.assertEqual(own['branches'], {'1': dict(start=15, steps=[
            dict(tool='bash', arguments=dict(command='cd /app && ' + step5['build'])),
            dict(tool='bash', arguments=dict(command='cd /app && true')),
            dict(text='The scripted commit replay is complete.')])})
        self.assertEqual(step5['test'], 'true')
        self.assertEqual((task / 'tests/test.sh').read_text().splitlines()[1],
                         '(python3 /opt/commit-replay/apply_commit.py verify --root /app --step '
                         '/opt/commit-replay/steps/005.json --state after && cd /app && %s)' % step5['build'])


def load_lib(name):
    spec = importlib.util.spec_from_file_location('w4_lib_' + name, W4 / 'lib' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def task_meta(name):
    return (json.loads((W4 / 'tasks' / name / 'w4.json').read_text()),
            json.loads((W4 / 'tasks' / name / 'script.json').read_text()),
            json.loads((W4 / 'tasks' / name / 'tests/expected.json').read_text()))


class W4sTests(unittest.TestCase):
    """The isolated sweeps."""

    def generate(self):
        sys.path.insert(0, str(W4))
        import generate
        return generate

    def tree(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        return Path(temporary.name) / 'data'

    def run_steps(self, module, data, operations, seed=7):
        """The tools of a task, as its script runs them."""
        with patch.object(module, 'DATA', data), patch.object(module.os, 'sync') as sync:
            for operation in operations:
                argv = [operation['op'], '--seed', str(seed)]
                for key, value in operation.items():
                    if key != 'op':
                        argv += ['--' + key.replace('_', '-'), str(value)]
                self.assertEqual(module.main(argv), 0)
        return sync

    def check(self, module, data, operations, seed=7):
        expected = data.parent / 'expected.json'
        expected.write_text(json.dumps(dict(seed=seed, operations=operations)))
        with patch.object(module, 'DATA', data), patch('builtins.print'):
            return module.main(['check', '--expected', str(expected)])

    def test_the_levels_are_fifty_log_spaced_values_that_hold_every_anchor(self):
        generate = self.generate()
        sizes = generate.log_levels(4096, 1 << 30, generate.W4S_SIZE_ANCHORS)
        files = generate.log_levels(10, 100000, generate.W4S_FILE_ANCHORS)
        for values, anchors, low, high in ((sizes, generate.W4S_SIZE_ANCHORS, 4096, 1 << 30),
                                           (files, generate.W4S_FILE_ANCHORS, 10, 100000)):
            self.assertEqual((len(values), values[0], values[-1]), (50, low, high))
            self.assertEqual(values, sorted(set(values)))
            self.assertLessEqual(set(anchors), set(values))
        self.assertEqual(sizes[:3], [4096, 5284, 6816])
        self.assertEqual(files[:3], [10, 12, 15])
        self.assertEqual(len(generate.W4S_SIZE_ANCHORS), 10)
        self.assertEqual(generate.W4S_DISTANCES, (1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 160, 199))

    def test_the_rollback_distances_are_a_parameter(self):
        generate = self.generate()
        self.assertEqual({name for name in generate.w4s((1, 5)) if name.startswith('w4s-rb-')}, {'w4s-rb-d001', 'w4s-rb-d005'})

    def test_a_t_wait_row_has_no_restore_and_its_cohort_no_oracle(self):
        # On a restore row the gate reads the session before each request and the wait
        # for CRAB's dump counts as oracle cost: no T_wait comes from such a row.
        for prefix in ('w4s-size-', 'w4s-files-', 'w4s-ip-', 'w4s-ft-', 'w4s-depth-growth'):
            names = [path.name for path in (W4 / 'tasks').glob(prefix + '*')]
            self.assertTrue(names)
            for name in names:
                meta, script, _ = task_meta(name)
                with self.subTest(task=name):
                    self.assertEqual((meta['restores'], script['branches']), ([], {}))
                    self.assertIn('scale', meta)
        from experiments import Catalog
        blocks = Catalog().blocks
        for name in ('w4s-bytes', 'w4s-files', 'w4s-inplace', 'w4s-fixed-total', 'w4s-growth', 'w4b-io'):
            with self.subTest(block=name):
                self.assertEqual(blocks[name]['purpose'], 'timing')
                self.assertNotIn('recovery', blocks[name])

    def test_a_restore_row_repeats_the_steps_of_its_level_and_stays_out_of_the_t_wait_panels(self):
        generate = self.generate()
        for index, size in enumerate(generate.W4S_SIZE_ANCHORS):
            meta, script, expected = task_meta('w4s-rsize-%02d' % index)
            level = 'w4s-size-%02d' % generate.log_levels(4096, 1 << 30, generate.W4S_SIZE_ANCHORS).index(size)
            _, plain, whole = task_meta(level)
            with self.subTest(size=size):
                self.assertNotIn('scale', meta)
                self.assertEqual(script['steps'], plain['steps'])
                self.assertEqual(meta['restores'], [[4, 2]])
                self.assertEqual(script['branches']['1']['start'], 2)
                self.assertEqual(expected['operations'], whole['operations'][:2])
        for name in [path.name for path in (W4 / 'tasks').glob('w4s-r*')]:
            self.assertNotIn('scale', task_meta(name)[0], name)

    def test_size_levels_change_only_the_rewritten_bytes(self):
        generate = self.generate()
        shapes = set()
        for index in range(50):
            expected = task_meta('w4s-size-%02d' % index)[2]['operations']
            setup, steps = expected[0], expected[1:]
            self.assertEqual([step['op'] for step in steps], ['rewrite'] * generate.W4S_STEPS)
            self.assertTrue(all(step['bytes'] == setup['target_bytes'] for step in steps))
            self.assertEqual(setup['total_bytes'], generate.W4S_TOTAL)
            shapes.add((setup['op'], setup['total_bytes'], len(steps)))
        self.assertEqual(len(shapes), 1)

    def test_a_file_level_changes_only_the_tree_and_each_step_the_same_active_files(self):
        generate = self.generate()
        for index in range(50):
            expected = task_meta('w4s-files-%02d' % index)[2]['operations']
            self.assertEqual((expected[0]['file_bytes'], expected[0]['active']), (4096, generate.W4S_ACTIVE))
            self.assertEqual([step['op'] for step in expected[1:]], ['touch-active'] * generate.W4S_STEPS)
        # The fixed total: the tree's bytes stay put whatever the count; the largest level already holds it.
        totals = []
        for meta_path in (W4 / 'tasks').glob('w4s-ft-*'):
            setup = task_meta(meta_path.name)[2]['operations'][0]
            totals.append(setup['files'] * setup['file_bytes'])
            self.assertNotEqual(setup['files'], 100000)
        self.assertEqual(len(totals), 8)
        self.assertLessEqual(max(totals) - min(totals), 100000)

    def test_a_history_row_keeps_the_file_set_and_differs_only_in_the_distance(self):
        generate = self.generate()
        histories = {}
        for distance in generate.W4S_DISTANCES:
            meta, script, expected = task_meta('w4s-rb-d%03d' % distance)
            histories[distance] = [step['arguments']['command'] for step in script['steps'][:-1]]
            self.assertEqual(meta['restores'], [[202, 202 - distance]])
            self.assertEqual(script['branches']['1']['start'], 202 - distance)
            self.assertEqual(len(expected['operations']), 202 - distance)
            self.assertNotIn('scale', meta)
            self.assertTrue(all('touch-file' in command for command in histories[distance][1:]))
        self.assertEqual(len({tuple(value) for value in histories.values()}), 1)

    def test_growth_writes_what_w4c_depth_writes_and_keeps_its_snapshots(self):
        meta, script, expected = task_meta('w4s-depth-growth')
        depth = json.loads((W4 / 'tasks/w4c-depth/script.json').read_text())
        self.assertEqual(meta['restores'], [])
        self.assertEqual(meta['scale'], dict(variable='depth', values=list(range(1, 201))))
        self.assertEqual([step['arguments']['command'].replace('w4s.py', 'w4c.py') for step in script['steps'][:-1]],
                         [step['arguments']['command'] for step in depth['steps'][:200]])
        self.assertEqual(len(expected['operations']), 200)

    def test_a_size_step_rewrites_the_target_and_nothing_else_and_the_setup_syncs(self):
        module = load_lib('w4s')
        data = self.tree()
        setup = dict(op='setup-size', target_bytes=5000, total_bytes=3 << 20)
        sync = self.run_steps(module, data, [setup])
        sync.assert_called_once_with()
        pad = module.actual(data / 'pad')
        before = (data / 'target.bin').read_bytes()
        self.assertEqual(len(before), 5000)
        self.assertEqual(len(pad), module.PAD_FILES)
        self.assertEqual(sum(size for size, _ in pad.values()), (3 << 20) - 5000)
        self.assertLessEqual(max(size for size, _ in pad.values()) - min(size for size, _ in pad.values()), 1)
        rewrite = dict(op='rewrite', bytes=5000, step=1)
        self.assertEqual(self.run_steps(module, data, [rewrite]).call_count, 0)
        self.assertEqual(module.actual(data / 'pad'), pad)
        self.assertNotEqual((data / 'target.bin').read_bytes(), before)
        self.assertEqual(self.check(module, data, [setup, rewrite]), 0)
        self.assertEqual(self.check(module, data, [setup]), 1)

    def test_every_size_level_has_the_same_files_and_no_large_padding_file(self):
        # ContextFS's cost per byte grows with the file written: at 1 GiB in one file
        # the setup takes 320 s, a cost of the baseline and not of the level.
        module = load_lib('w4s')
        self.assertEqual({name for name, _ in module.pad_files(1000)}, {name for name, _ in module.pad_files(1 << 30)})
        self.assertLess(max(size for _, size in module.pad_files((1 << 30) + (64 << 20))), 20 << 20)
        self.assertEqual(sum(size for _, size in module.pad_files((1 << 30) - 3)), (1 << 30) - 3)

    def test_an_overwrite_changes_only_its_range(self):
        module = load_lib('w4s')
        size = (1 << 20) + 500
        setup = dict(op='setup-size', target_bytes=size, total_bytes=size + 100)
        for changed in (4096, (1 << 20) + 10):
            with self.subTest(changed=changed):
                data = self.tree()
                self.run_steps(module, data, [setup])
                before = (data / 'target.bin').read_bytes()
                step = dict(op='overwrite', bytes=changed, step=1)
                self.run_steps(module, data, [step])
                after = (data / 'target.bin').read_bytes()
                self.assertEqual(len(after), size)
                self.assertNotEqual(after[:changed], before[:changed])
                self.assertEqual(after[changed:], before[changed:])
                self.assertEqual(self.check(module, data, [setup, step]), 0)
                self.assertEqual(self.check(module, data, [setup]), 1)

    def test_an_active_step_leaves_the_tree_and_the_totals_as_they_were(self):
        module = load_lib('w4s')
        data = self.tree()
        setup = dict(op='setup-files', files=25, file_bytes=4096, active=10)
        self.run_steps(module, data, [setup])
        tree = module.actual(data / 'tree')
        names = sorted(path for path in data.rglob('*') if path.is_file())
        active = (data / 'active/a03').read_bytes()
        step = dict(op='touch-active', step=1)
        self.run_steps(module, data, [step])
        self.assertEqual(module.actual(data / 'tree'), tree)
        self.assertEqual(sorted(path for path in data.rglob('*') if path.is_file()), names)
        self.assertNotEqual((data / 'active/a03').read_bytes(), active)
        self.assertEqual(self.check(module, data, [setup, step]), 0)
        (data / 'tree/d000/f000003').write_bytes(b'x' * 4096)
        self.assertEqual(self.check(module, data, [setup, step]), 1)

    def test_a_history_step_rewrites_one_file(self):
        module = load_lib('w4s')
        data = self.tree()
        operations = [dict(op='setup-files', files=5, file_bytes=4096, active=0),
                      dict(op='touch-file', index=2, file_bytes=4096, step=1)]
        self.run_steps(module, data, operations[:1])
        before = module.actual(data)
        self.run_steps(module, data, operations[1:])
        after = module.actual(data)
        self.assertEqual({name for name in before if before[name] != after[name]}, {'tree/d000/f000002'})
        self.assertEqual(self.check(module, data, operations), 0)

    def test_the_summary_after_a_restore_does_not_read_the_tree(self):
        module = load_lib('w4s')
        data = self.tree()
        self.run_steps(module, data, [dict(op='setup-files', files=3, file_bytes=4096, active=1)])
        with patch.object(module, 'DATA', data), patch.object(module, 'actual', side_effect=AssertionError('read')), \
                patch('builtins.print') as output:
            self.assertEqual(module.main(['summary']), 0)
        self.assertEqual(json.loads(output.call_args[0][0]), dict(files=4, bytes=16384))

    def test_the_new_families_stay_out_of_every_other_block_and_task(self):
        from experiments import Catalog
        dense = ('w4b-build', 'w4b-fio', 'w4b-small')    # W4b's denser sweeps; w4b-paths is the earlier W4b
        for e in Catalog().entries.values():
            if e['task'].startswith('w4:w4s-') or e['task'][3:] in dense:
                self.assertIn(e['block'], ('w4b-io', 'w4s-bytes', 'w4s-files', 'w4s-inplace', 'w4s-fixed-total', 'w4s-restore-bytes',
                                           'w4s-restore-files', 'w4s-distance', 'w4s-growth'))
        for task in (W4 / 'tasks').iterdir():
            if task.name.startswith('w4s-') or task.name in dense:
                continue
            with self.subTest(task=task.name):
                self.assertFalse((task / 'environment/w4s.py').exists())
                self.assertFalse((task / 'environment/w4b_io.py').exists())


class W4bIoTests(unittest.TestCase):
    """W4b's denser sweeps: lib/w4b_io.py, the tasks w4b-build, w4b-fio and w4b-small."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.app = Path(temporary.name)
        self.module = load_lib('w4b_io')
        self.calls = []

    def fake_fio(self, command, **_):
        self.calls.append(command)
        rw = next(item.split('=')[1] for item in command if item.startswith('--rw='))
        filename = Path(next(item.split('=')[1] for item in command if item.startswith('--filename=')))
        self.states.append((rw, next(item.split('=')[1] for item in command if item.startswith('--bs=')), filename.exists()))
        filename.write_bytes(b'x')
        side = dict(runtime=1000, bw_bytes=5, iops=1)
        return SimpleNamespace(stdout=json.dumps(dict(jobs=[dict(read=side, write=side)])), stderr=b'')

    def run_group(self, group, repeat=1, fake=None):
        self.states = []
        with patch.object(self.module, 'APP', self.app), patch.object(self.module.subprocess, 'run', fake or self.fake_fio), \
                patch.object(self.module.os, 'sync'), patch('builtins.print'):
            return self.module.main([group, '--repeat', str(repeat)])

    def results(self):
        return json.loads((self.app / 'w4b-results.json').read_text())

    def test_the_grid_is_nine_block_sizes_and_five_file_counts(self):
        self.assertEqual(self.module.BLOCK_SIZES, ('4k', '8k', '16k', '32k', '64k', '128k', '256k', '512k', '1M'))
        self.assertEqual(self.module.FILE_COUNTS, (1000, 3000, 10000, 30000, 100000))
        self.assertEqual([project[0] for project in self.module.PROJECTS], ['git', 'rg', 'fmt', 'zstd', 'poco'])    # Poco last 

    def test_every_block_size_starts_from_a_new_file_so_each_write_allocates(self):
        self.assertEqual(self.run_group('fio', 1), 0)
        writes = [state for state in self.states if state[0] == 'write']
        self.assertEqual(len(writes), 9)
        self.assertTrue(all(exists is False for _, _, exists in writes))
        self.assertEqual(set(self.results()['results']),
                         {'fio-%s-%s' % (rw, bs) for bs in self.module.BLOCK_SIZES for rw in ('write', 'read', 'randwrite', 'randread')})

    def test_fio_never_uses_end_fsync_and_every_read_follows_a_full_read_of_the_file(self):
        self.run_group('fio', 1)
        self.assertTrue(all('--invalidate=0' in command and not any('fsync' in item for item in command) for command in self.calls))
        for start in range(0, len(self.states), 6):
            bs = self.states[start][1]
            self.assertEqual([state[:2] for state in self.states[start:start + 6]],
                             [('write', bs), ('read', '1M'), ('read', bs), ('randwrite', bs), ('read', '1M'), ('randread', bs)])

    def test_a_write_carries_its_sync_time_so_a_method_without_fsync_is_compared_the_same(self):
        self.run_group('fio', 1)
        for key, values in self.results()['results'].items():
            self.assertEqual('sync_seconds' in values[0], 'write' in key, key)

    def test_block_sizes_run_from_the_largest_so_a_row_short_of_budget_measures_the_most_of_them(self):
        self.run_group('fio', 2)
        self.assertEqual([bs for rw, bs, _ in self.states if rw == 'write'], list(reversed(self.module.BLOCK_SIZES)) * 2)

    def test_a_row_that_stops_keeps_what_it_measured(self):
        count = []

        def stops(command, **kwargs):
            count.append(command)
            if len(count) > 5:
                raise KeyboardInterrupt
            return self.fake_fio(command, **kwargs)

        with self.assertRaises(KeyboardInterrupt):
            self.run_group('fio', 1, stops)
        results = self.results()
        self.assertFalse(results['complete'])
        self.assertGreaterEqual(len(results['results']), 2)

    def test_the_check_prints_partial_results_and_then_fails(self):
        check = json.loads((W4 / 'catalog.json').read_text())
        text = (W4 / 'tasks/w4b-fio/tests/test.sh').read_text()
        command = text.splitlines()[1].strip('()').replace('/app/w4b-results.json', str(self.app / 'w4b-results.json'))
        (self.app / 'w4b-results.json').write_text(json.dumps(dict(repeat=3, complete=False, results={'a': [1.0]})))
        partial = subprocess.run(['bash', '-c', command], capture_output=True, text=True)
        self.assertNotEqual(partial.returncode, 0)
        self.assertTrue(partial.stdout.startswith('W4B_RESULTS '))
        (self.app / 'w4b-results.json').write_text(json.dumps(dict(repeat=1, complete=True, results={'a': [1.0]})))
        self.assertEqual(subprocess.run(['bash', '-c', command], capture_output=True, text=True).returncode, 0)
        self.assertIn('w4b-fio', {row['task_id'] for row in check['tasks']})

    def test_a_serial_build_is_flagged_where_degraded_execution_looks(self):
        import reporting
        signature = dict(reporting.DEGRADED_EXECUTION)['make_jobserver_unavailable_serial']

        def fake(command, **_):
            return SimpleNamespace(stdout='', stderr=b'make: warning: jobserver unavailable: using -j1.\n', returncode=0)

        for name in ('git', 'ripgrep', 'fmt', 'zstd'):
            (self.app / name).mkdir()
        self.assertEqual(self.run_group('build', 1, fake), 0)
        results = self.results()
        self.assertIn(signature.decode(), json.dumps(results))
        self.assertEqual(results['degraded'], [signature.decode()])
        self.assertEqual(results['failed'], [])
        self.assertEqual({key.split('-')[0] for key in results['results']} - {'traverse'}, {'git', 'rg', 'fmt', 'zstd', 'poco'})

    def test_a_test_that_times_out_is_recorded_and_the_passes_go_on(self):
        # ContextFS's Poco Foundation suite ran past ctest's limit: the time stays, the failure is named.
        self.assertEqual(self.module.POCO_TEST_TIMEOUT, 1500)
        self.assertIn('--timeout 1500 ', self.module.PROJECTS[-1][3])
        log = self.app / 'poco' / self.module.TEST_LOGS['poco']
        log.parent.mkdir(parents=True)
        log.write_text('\n'.join('line %d' % n for n in range(100)) + '\n  testRunning: \n')
        calls = []

        def fake(command, **_):
            calls.append(command)
            failed = command.startswith('ctest --test-dir cmake-build') and len([c for c in calls if c.startswith('ctest --test-dir cmake-build')]) < 3
            return SimpleNamespace(stdout='', stderr=b'Errors while running CTest\n' if failed else b'', returncode=8 if failed else 0)

        self.assertEqual(self.run_group('build', 3, fake), 0)
        results = self.results()
        self.assertTrue(results['complete'])
        self.assertTrue(all(len(values) == 3 for values in results['results'].values()))
        self.assertEqual([(f['item'], f['index'], f['returncode']) for f in results['failed']], [('poco-test', 0, 8), ('poco-test', 1, 8)])
        self.assertEqual(results['failed'][0]['stderr'], ['Errors while running CTest'])
        self.assertEqual(len(results['failed'][0]['log']), self.module.TAIL_LINES)
        self.assertEqual(results['failed'][0]['log'][-1], '  testRunning: ')

    def test_a_build_that_fails_still_stops_the_row(self):
        def fake(command, **_):
            return SimpleNamespace(stdout='', stderr=b'error\n', returncode=2 if command.startswith('make clean') else 0)

        with self.assertRaises(subprocess.CalledProcessError):
            self.run_group('build', 1, fake)
        results = self.results()
        self.assertFalse(results['complete'])
        self.assertNotIn('git-build', results['results'])

    def test_the_small_files_group_records_each_count(self):
        with patch.object(self.module, 'FILE_COUNTS', (3, 4)):
            self.assertEqual(self.run_group('small', 2), 0)
        results = self.results()
        self.assertTrue(results['complete'])
        self.assertEqual(set(results['results']), {'small-%s-%d' % (name, count) for name in ('create', 'stat', 'delete') for count in (3, 4)})
        self.assertTrue(all(len(values) == 2 for values in results['results'].values()))
        self.assertFalse((self.app / 'w4b').exists())

    def test_the_build_image_holds_all_four_projects_and_the_light_ones_only_fio(self):
        build = (W4 / 'tasks/w4b-build/environment/Dockerfile').read_text()
        for path in ('/app/git', '/app/ripgrep', '/app/fmt', '/app/zstd'):
            self.assertIn(path, build)
        self.assertIn('COPY w4b_io.py /opt/w4/', build)
        self.assertNotIn('w4b.py', build)
        for name in ('w4b-fio', 'w4b-small'):
            light = (W4 / 'tasks' / name / 'environment/Dockerfile').read_text()
            self.assertIn(' fio ', light)
            self.assertNotIn('/app/git', light)

    def test_the_earlier_w4b_image_is_unchanged(self):
        self.assertIn('COPY w4b.py /opt/w4/', (W4 / 'tasks/w4b-paths/environment/Dockerfile').read_text())
        self.assertNotIn('fmt', (W4 / 'tasks/w4b-paths/environment/Dockerfile').read_text())


class W4mTests(unittest.TestCase):
    """The path microbenchmark: one tool call per step of lib/w4m.py's table."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.app = Path(temporary.name)
        self.module = load_lib('w4m')

    def test_the_task_is_a_tool_call_per_step_of_the_table_the_setup_first(self):
        meta, script = (json.loads((W4 / 'tasks/w4m-paths' / name).read_text()) for name in ('w4.json', 'script.json'))
        table = self.module.steps()
        self.assertEqual(meta['w4m']['steps'], table)
        self.assertEqual(len(table), 49)
        self.assertEqual(script['steps'][:-1], [dict(tool='bash', arguments=dict(command='python3 /opt/w4/w4m.py step %d' % n))
                                                for n in range(1, 50)])
        self.assertEqual(set(script['steps'][-1]), {'text'})
        self.assertEqual((table[0]['op'], table[0]['path']), ('setup', None))
        # Each pass: dpmd for both sizes and paths, then each history op; the paths swap their order every pass.
        for number in (1, 2, 3):
            work = [step for step in table if step['pass'] == number]
            self.assertEqual(len(work), 16)
            self.assertEqual([step['op'] for step in work], ['dpmd'] * 4 + ['overwrite'] * 4 + ['rename'] * 4 + ['unlink'] * 4)
            self.assertEqual(work[0]['path'], 'data' if number % 2 else 'build')
            self.assertEqual({(step['op'], step['path'], step['size']) for step in work},
                             {(op, path, size) for op in ('dpmd', 'overwrite', 'rename', 'unlink') for path in ('data', 'build') for size in ('4k', '1m')})
        self.assertEqual({step['files'] for step in table if step['op'] == 'overwrite'}, {256, 16})
        self.assertEqual(meta['resources'], dict(cpus=8, memory=16384, storage=40960))
        self.assertEqual(meta['restores'], [])

    def commands(self, number, table='paths'):
        """The engine commands of one step of TABLE, with the engine replaced."""
        seen = []

        def fake(command, **kwargs):
            seen.append((command, kwargs['cwd']))
            return SimpleNamespace(returncode=0, stdout='{"schema":"w4m-io-v1","engine":"x","errors":0}\n', stderr='')
        with patch.object(self.module, 'APP', self.app), patch.object(self.module.subprocess, 'run', fake), patch('builtins.print'):
            self.assertEqual(self.module.step(number, table), 0)
        return seen

    def test_the_update_task_updates_each_size_and_path_once_a_pass_on_files_an_earlier_call_wrote(self):
        # (user): W4m's in-place update is a task of its own. Call 1 writes 256 files of 4 KiB, 16 of 1 MiB, 4 of
        # 32 MiB and 2 of 256 MiB on each path (build/ through make); then three passes update each size and path once.
        meta, script = (json.loads((W4 / 'tasks/w4m-update' / name).read_text()) for name in ('w4.json', 'script.json'))
        table = self.module.check('update')
        self.assertEqual(meta['w4m']['steps'], table)
        self.assertEqual(len(table), 25)
        self.assertEqual(script['steps'][:-1], [dict(tool='bash', arguments=dict(command='python3 /opt/w4/w4m.py --table update step %d' % n))
                                                for n in range(1, 26)])
        self.assertEqual((W4 / 'tasks/w4m-update/tests/test.sh').read_text().splitlines()[1], '(python3 /opt/w4/w4m.py --table update summary)')
        self.assertEqual(meta['resources'], dict(cpus=8, memory=16384, storage=40960))
        self.assertEqual(self.module.steps(), self.module.check('paths'))    # the paths task's table stays the default
        for number in (1, 2, 3):
            work = [step for step in table if step['pass'] == number]
            paths = ('data', 'build') if number % 2 else ('build', 'data')
            self.assertEqual([(step['op'], step['size'], step['path']) for step in work],
                             [('update', size, path) for size in ('1m', '4k', '32m', '256m') for path in paths])
        self.assertEqual({step['size']: step['files'] for step in table[1:]}, {'4k': 256, '1m': 16, '32m': 4, '256m': 2})
        for step in table[1:]:
            earlier = table[self.module.writer('update', step) - 1]
            self.assertEqual((earlier['op'], earlier['path'], earlier['size'], earlier['pass']),
                             ('setup', None, None, 0) if step['pass'] == 1 else ('update', step['path'], step['size'], step['pass'] - 1))
        setup = self.commands(1, 'update')
        groups = 'h4k:256:4096,h1m:16:1048576,h32m:4:33554432,h256m:2:268435456'
        self.assertEqual(setup[0][0][1:], ['setup', str(self.app / 'data'), 'p', groups])
        self.assertEqual(setup[1][0][5], 'W4M=setup %s/build p %s' % (self.app, groups))
        (update, _), = self.commands(9, 'update')    # hist.update.build.256m.p1
        self.assertEqual(update[5], 'W4M=update %s/build/h256m/p 2 4096 268435456 1' % self.app)
        (update, _), = self.commands(13, 'update')    # hist.update.data.4k.p2
        self.assertEqual(update, ['/opt/w4/w4m-io', 'update', str(self.app / 'data/h4k/p'), '256', '4096', '4096', '2'])
        with patch.object(self.module, 'PASSES', 2), self.assertRaisesRegex(ValueError, '17 calls, expected 25'):
            self.module.check('update')

    def test_build_goes_through_make_and_data_through_the_standalone_engine(self):
        setup = self.commands(1)
        self.assertEqual([command[0] for command, _ in setup], ['/opt/w4/w4m-io', 'make'])
        self.assertEqual(setup[1][0][:5], ['make', '-s', '--no-print-directory', '-f', '/opt/w4/w4m.mk'])
        self.assertEqual(setup[1][0][5], 'W4M=setup %s/build o,r,u1,u2,u3 h4k:256:4096,h1m:16:1048576' % self.app)
        self.assertEqual(setup[0][0][1:], ['setup', str(self.app / 'data'), 'o,r,u1,u2,u3', 'h4k:256:4096,h1m:16:1048576'])
        self.assertEqual({cwd for _, cwd in setup}, {self.app})
        for step in self.module.steps()[1:]:
            (command, _), = self.commands(step['step'])
            self.assertEqual(command[0] == 'make', step['path'] == 'build', step['label'])
            line = command[5][len('W4M='):].split() if command[0] == 'make' else command[1:]
            self.assertEqual(line[0], step['op'])
            self.assertTrue(line[1].startswith(str(self.app / step['path'])))
        dpmd, = self.commands(4)
        self.assertEqual(dpmd[0], ['/opt/w4/w4m-io', 'dpmd', str(self.app / 'data'), '4096', str(32 << 20), '1000', '4096', '1'])
        unlink, = self.commands(49)
        self.assertEqual(unlink[0][5], 'W4M=unlink %s/build/h4k/u3 256 3' % self.app)
        record = json.loads((self.app / 'w4m/results/49.json').read_text())
        self.assertEqual((record['schema'], record['label'], record['ok'], record['results'][0]['path']),
                         ('w4m-step-v1', 'hist.unlink.build.4k.p3', True, 'build'))

    def test_every_history_file_is_held_by_a_checkpoint_after_an_earlier_call(self):
        # Overwritten and renamed-onto files exist from the setup on and the same call comes back fifteen or more calls later;
        # each pass unlinks its own set, which the setup made.
        table = self.module.steps()
        for op in ('overwrite', 'rename', 'unlink'):
            for path in ('data', 'build'):
                for size in ('4k', '1m'):
                    numbers = [step['step'] for step in table if (step['op'], step['path'], step['size']) == (op, path, size)]
                    self.assertEqual(len(numbers), 3)
                    self.assertGreater(min(b - a for a, b in zip([1] + numbers, numbers)), 1)
        self.assertEqual([self.module.arguments(step, step['path'])[1].rsplit('/', 1)[1] for step in table if step['op'] == 'unlink'
                          and step['path'] == 'data' and step['size'] == '4k'], ['u1', 'u2', 'u3'])

    def test_a_failed_engine_fails_the_step_and_keeps_its_record(self):
        def fake(command, **_):
            return SimpleNamespace(returncode=2, stdout='', stderr='w4m.mk:4: *** w4m: the operation failed.  Stop.\n')
        with patch.object(self.module, 'APP', self.app), patch.object(self.module.subprocess, 'run', fake), \
                patch('builtins.print') as output:
            self.assertEqual(self.module.step(3), 1)
        record = json.loads((self.app / 'w4m/results/03.json').read_text())
        self.assertFalse(record['ok'])
        self.assertIn('operation failed', record['results'][0]['stderr'])
        self.assertIn('FAILED', output.call_args[0][0])

    def test_the_summary_prints_every_step_and_fails_on_a_missing_or_failed_one(self):
        results = self.app / 'w4m/results'
        results.mkdir(parents=True)
        for step in self.module.steps():
            (results / ('%02d.json' % step['step'])).write_text(json.dumps(dict(step, results=[], ok=True)))

        def summary():
            with patch.object(self.module, 'APP', self.app), patch('builtins.print') as output:
                code = self.module.summary()
            line = output.call_args[0][0]
            self.assertTrue(line.startswith('W4M_RESULTS '))
            return code, json.loads(line[len('W4M_RESULTS '):])
        code, printed = summary()
        self.assertEqual((code, printed['schema'], printed['complete'], len(printed['steps'])), (0, 'w4m-v1', True, 49))
        (results / '07.json').unlink()
        (results / '08.json').write_text(json.dumps(dict(self.module.steps()[7], results=[], ok=False)))
        code, printed = summary()
        self.assertEqual((code, printed['complete'], printed['steps'][6].get('missing'), printed['steps'][7]['ok']), (1, False, True, False))
        check = (W4 / 'tasks/w4m-paths/tests/test.sh').read_text().splitlines()[1]
        self.assertEqual(check, '(python3 /opt/w4/w4m.py summary)')

    def test_the_image_builds_both_engines_and_fails_without_make_load(self):
        text = (W4 / 'tasks/w4m-paths/environment/Dockerfile').read_text()
        self.assertIn('COPY w4m-io.c w4m.mk w4m.py /opt/w4/', text)
        self.assertIn('gcc -O2 -o /opt/w4/w4m-io /opt/w4/w4m-io.c', text)
        self.assertIn('gcc -O2 -shared -fPIC -DW4M_MAKE_PLUGIN -o /opt/w4/w4m.so /opt/w4/w4m-io.c', text)
        self.assertIn("test \"$(cd /tmp && make -s -f /opt/w4/w4m.mk W4M=selftest)\" = '{\"ok\":true}'", text)
        for name in ('w4m-io.c', 'w4m.mk', 'w4m.py'):
            self.assertEqual((W4 / 'tasks/w4m-paths/environment' / name).read_text(), (W4 / 'lib' / name).read_text())
        self.assertIn('load /opt/w4/w4m.so', (W4 / 'lib/w4m.mk').read_text())

    def test_the_task_runs_only_in_its_block_on_the_nine_configurations(self):
        from experiments import Catalog
        catalog = Catalog()
        for name in ('w4m-paths', 'w4m-update'):
            entries = [e for e in catalog.entries.values() if e['task'] == 'w4:' + name]
            self.assertEqual({e['block'] for e in entries}, {name})
            self.assertEqual({e['task'] for e in catalog.entries.values() if e['block'] == name}, {'w4:' + name})
            self.assertEqual(len({(e['system'], e['arm']) for e in entries}), 9)
            self.assertEqual({e['batch'] for e in entries}, {name})
        for task in (W4 / 'tasks').iterdir():
            if task.name not in ('w4m-paths', 'w4m-update'):
                self.assertFalse((task / 'environment/w4m.py').exists(), task.name)


if __name__ == '__main__':
    unittest.main()
