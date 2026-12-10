"""Controller decisions exercised through a stateful evidence ABI boundary."""
import copy
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / 'vm-scripts' / 'agentfs-sidecar-controller.py'
SPEC = importlib.util.spec_from_file_location('evidence_controller_under_test', SCRIPT)
m = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = m
SPEC.loader.exec_module(m)


def docker_cli_inspect(module):
    """Answer the controller's Engine API inspect through the `docker inspect`
    subprocess fakes these tests install; the transport has its own test."""
    def docker_get(path, timeout=2):
        name = path.split('/')[2]
        result = module.subprocess.run(['docker', 'inspect', name], check=True,
                                       capture_output=True, text=True, timeout=timeout)
        data = json.loads(result.stdout)
        if not isinstance(data, list) or len(data) != 1:
            raise ValueError('ambiguous container identity')
        return json.dumps(data[0]).encode()
    return docker_get


docker_api_get = m._docker_get
m._docker_get = docker_cli_inspect(m)


class DockerEngineApiTests(unittest.TestCase):
    def serve(self, directory, status, body):
        import http.server, socketserver, threading

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.server.paths.append(self.path)
                self.send_response(status)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = socketserver.UnixStreamServer(str(directory / 'docker.sock'), Handler)
        server.paths = []
        thread = threading.Thread(target=server.serve_forever, kwargs=dict(poll_interval=0.01), daemon=True)
        thread.start()
        self.addCleanup(lambda: (server.shutdown(), server.server_close(), thread.join()))
        return server

    def test_inspect_reads_the_engine_api_object_from_the_local_socket(self):
        container = dict(Id='container-one', State=dict(Pid=123))
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            server = self.serve(directory, 200, json.dumps(container).encode())
            with mock.patch.dict(m.os.environ, {'DOCKER_HOST': 'unix://' + str(directory / 'docker.sock')}), \
                 mock.patch.object(m, '_docker_get', docker_api_get), \
                 mock.patch.object(m.subprocess, 'run', side_effect=AssertionError('no docker CLI')):
                self.assertEqual(m.Controller._inspect_container('sandbox'), container)
            self.assertEqual(server.paths, ['/containers/sandbox/json'])

    def test_missing_container_and_remote_daemon_are_errors(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            self.serve(directory, 404, b'{"message":"No such container: sandbox"}')
            with mock.patch.dict(m.os.environ, {'DOCKER_HOST': 'unix://' + str(directory / 'docker.sock')}):
                with self.assertRaisesRegex(RuntimeError, 'HTTP 404'):
                    docker_api_get('/containers/sandbox/json')
            with mock.patch.dict(m.os.environ, {'DOCKER_HOST': 'tcp://127.0.0.1:2375'}):
                with self.assertRaisesRegex(RuntimeError, 'local unix socket'):
                    docker_api_get('/containers/sandbox/json')


FAKE_POLICY = '''#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
with open(os.environ['FAKE_POLICY_LOG'], 'a') as log:
    log.write(' '.join(args) + '\\n')
records = [dict(root_id=i, incarnation=1, birth_scope=1, writer_policy_version=1,
                last_mutation_seq=i, last_producer_seq=i, last_producer_scope=1,
                health_seq=1, flags=0, presence=1, type=1, path='out/%d.o' % i)
           for i in range(1, 41)] if args[0] == 'evidence' else []
cursor = int(args[args.index('--cursor') + 1])
pages = int(args[args.index('--pages') + 1]) if '--pages' in args else 1
while pages:
    page = [r for r in records if r['root_id'] > cursor][:16]
    print(json.dumps(dict(session_id=91, observation_epoch=2, cursor=cursor, status=0,
                          next_cursor=page[-1]['root_id'] if page else cursor,
                          mutation_seq=40, health_seq=1, entries=page)))
    pages -= 1
    if len(page) < 16:
        break
    cursor = page[-1]['root_id']
'''


class PagedExportTests(unittest.TestCase):
    def test_full_export_reads_every_page_in_one_process_and_serves_each_once(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary); tool = directory / 'agentfs-policy'; log = directory / 'calls'
            tool.write_text(FAKE_POLICY); tool.chmod(0o755)
            c = m.Controller(directory / 'state')
            c.session_id, c.observation_epoch, c.health_seq = 91, 2, 1
            with mock.patch.dict(m.os.environ, {'AGENTFS_POLICY_TOOL': str(tool), 'FAKE_POLICY_LOG': str(log)}):
                records = c.read_summary_pages('/mount', export_all=True)
                self.assertEqual([r['root_id'] for r in records], list(range(1, 41)))
                self.assertTrue(c._summary_complete)
                self.assertEqual(len(log.read_text().splitlines()), 1)
                self.assertIn('--pages', log.read_text())
                self.assertEqual(c._export_pages, {})
                # Any other request discards the unread pages of an export.
                first = c._evidence_call(['evidence', '--cursor', '0', '--all'], '/mount')
                c._evidence_call(['exceptions', '--cursor', '0'], '/mount')
                self.assertEqual(c._export_pages, {})
                c._evidence_call(['evidence', '--cursor', str(first['next_cursor']), '--all'], '/mount')
                self.assertEqual(len(log.read_text().splitlines()), 4)


class EvidenceCallTimeoutTests(unittest.TestCase):
    def test_recovery_descriptor_calls_get_the_paged_bound_and_others_keep_five_seconds(self):
        timeouts = {}

        def run(command, **kwargs):
            timeouts[command[1]] = kwargs['timeout']
            payload = dict(session_id=91, observation_epoch=2, cursor=0, next_cursor=0, status=0,
                           mutation_seq=1, health_seq=1, entries=[])
            return mock.Mock(returncode=0, stdout=json.dumps(payload) + '\n', stderr='')
        with tempfile.TemporaryDirectory() as temporary, mock.patch.object(m.subprocess, 'run', side_effect=run):
            c = m.Controller(Path(temporary) / 'state')
            c.session_id, c.observation_epoch = 91, 2
            c._evidence_call(['recovery-export', '--generation', '6', '--file', '/state/x'], '/mount')
            c._evidence_call(['recovery-import', '--generation', '6', '--file', '/state/x'], '/mount')
            c._evidence_call(['evidence', '--cursor', '0', '--all'], '/mount')
            c._evidence_call(['boundary-ack', '--generation', '6'], '/mount')
            c._evidence_call(['caps'], '/mount')
            c._evidence_call(['scope-begin', '7'], '/mount')
        self.assertEqual(timeouts, {'recovery-export': 60, 'recovery-import': 60, 'evidence': 60,
                                    'boundary-ack': 5, 'caps': 5, 'scope-begin': 5})


class StateSaveCostTests(unittest.TestCase):
    def test_identical_state_is_not_rewritten_and_each_step_is_costed(self):
        with tempfile.TemporaryDirectory() as temporary:
            c = m.Controller(temporary)
            c.take_costs()
            c._save()
            first = c.take_costs()
            self.assertEqual((first['fsyncs'], first['steps']['state_save']['calls']), (2, 1))
            c._save()
            self.assertEqual(c.take_costs()['fsyncs'], 0)
            c.next_scope_id += 1
            c._save()
            self.assertEqual(c.take_costs()['fsyncs'], 2)
            self.assertEqual(json.loads(Path(temporary, 'controller.json').read_text())['next_scope_id'], 1)


class EvidenceCapacityTests(unittest.TestCase):
    def export(self, count):
        with tempfile.TemporaryDirectory() as directory:
            controller = m.Controller(directory)
            controller._summary_complete = True
            calls = []

            def page(args, mount):
                cursor = int(args[args.index('--cursor') + 1])
                calls.append(cursor)
                rows = [dict(path=f'out-{index}.o', root_id=index,
                             incarnation=1, birth_scope=1, writer_policy_version=1,
                             last_mutation_seq=index, last_producer_seq=index,
                             last_producer_scope=1, health_seq=7, flags=64 | 128,
                             presence=1, type=1)
                        for index in range(cursor + 1, min(cursor + 16, count) + 1)]
                return dict(entries=rows, next_cursor=rows[-1]['root_id'] if rows else cursor,
                            health_seq=7, status=0)

            controller._evidence_call = page
            records = controller.read_summary_pages('/mount', export_all=True)
            return controller, records, calls

    def test_full_capacity_export_passes_old_record_and_page_limits(self):
        controller, records, calls = self.export(65536 + 256)
        self.assertTrue(controller._summary_complete)
        self.assertEqual(len(records), 65536 + 256)
        self.assertEqual(calls[-1], 65536 + 256)  # Empty final page proves completion.
        self.assertEqual(controller.health_seq, 7)

    def test_paging_limit_covers_more_than_1024_pages(self):
        # Isolate paging from the separately tested record-count guard.
        with mock.patch.object(m, 'MAX_EVIDENCE_RECORDS', 65536 + 256):
            controller, records, calls = self.export(16401)
        self.assertTrue(controller._summary_complete)
        self.assertEqual(len(records), 16401)
        self.assertGreater(len(calls), 1024)

    def test_export_above_new_record_bound_remains_unqualified(self):
        controller, records, _ = self.export(65536 + 256 + 1)
        self.assertFalse(controller._summary_complete)
        self.assertEqual(len(records), 65536 + 256 + 1)

    def test_kernel_tool_and_controller_capacity_constants_agree(self):
        root = Path(__file__).resolve().parents[3]
        # The baseline stack creates the uapi header and the RegenFS stack extends
        # it; rebuild it from the committed patches, so a bare-pin kernel checkout
        # (as on CI) checks the same header as linux-6.12 at pin plus both stacks.
        header = 'include/uapi/linux/overlayfs.h'
        patches = [path for stack in ('baseline', 'agentsfs')
                   for path in sorted((root / 'patches/linux' / stack).glob('*.patch'))]
        env = {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}
        with tempfile.TemporaryDirectory() as directory:
            for argv in (['git', 'init', '-q'], ['git', 'apply', '--include=' + header, *map(str, patches)]):
                subprocess.run(argv, cwd=directory, env=env, check=True)
            kernel = (Path(directory) / header).read_text()
        for source in (kernel, (root / 'agentfs/tools/agentfs-policy.c').read_text()):
            self.assertRegex(source, r'#define OVL_AGENTFS_OPTIONAL_MAX 65536\b')
            self.assertRegex(source, r'#define OVL_AGENTFS_OPTIONAL_BYTES \(32U \* 1024 \* 1024\)')
            self.assertEqual(re.search(r'#define OVL_AGENTFS_PROTECTED_MAX (\d+)', source)[1], '256')
        self.assertEqual(m.MAX_EVIDENCE_RECORDS, 65536 + 256)
        self.assertEqual(m.MAX_EVIDENCE_PAGES, (65536 + 256) // 16 + 1)


class EvidenceKernel:
    """No parser/contract input. Mutation births, sticky negatives and atomic B."""
    def __init__(self):
        self.epoch = 1
        self.seq = 0
        self.health = 1
        self.scope = 0
        self.baseline = 0
        self.version = 0
        self.status = 0
        self.records = {}
        self.calls = []
        self.generation_cuts = {}

    def call(self, args, mount=None, **kwargs):
        self.calls.append(args)
        op = args[0]
        result = {'session_id': 91, 'observation_epoch': self.epoch}
        if op == 'manifest':
            self.version = int(args[1])
        if op == 'manifest-register':
            result.update(manifest_id=len([c for c in self.calls
                                           if c[0] == 'manifest-register']),
                          manifest_version=int(args[1]))
        if op == 'scope-begin':
            self.scope = int(args[1])
            self.version = int(args[3])
            self.baseline = self.seq
            self.status = 2
            result.update(manifest_id=int(args[2]), manifest_version=int(args[3]))
        if op == 'scope-end':
            self.status = 4 | (self.status & 1)
            result.update(manifest_id=int(args[2]), manifest_version=int(args[3]))
        if op == 'scope-ack':
            self.status &= 1
            result.update(manifest_id=int(args[2]), manifest_version=int(args[3]))
            for r in self.records.values():
                if not r['routing_state']:
                    r['flags'] &= ~128
                    r['flags'] |= 32
            self.health += 1
        if op == 'writer-scope-begin':
            self.scope = int(args[1])
            self.baseline = self.seq
            self.status = 2
        if op == 'writer-scope-end':
            self.status = 4 | (self.status & 1)
        if op == 'writer-scope-ack':
            self.status &= 1
            for r in self.records.values():
                if not r['routing_state']:
                    r['flags'] &= ~128
                    r['flags'] |= 32
            self.health += 1
        if op.startswith(('scope-', 'writer-scope-')):
            result.update(scope_id=self.scope, writer_policy_version=self.version,
                          baseline=self.baseline, mutation_seq=self.seq,
                          health_seq=self.health, status=self.status)
        if op == 'caps':
            result.update(version=2, capabilities=255, enabled=1,
                          mutation_seq=self.seq, health_seq=self.health,
                          status=self.status, routes_max=128)
        if op == 'evidence':
            cursor = int(args[args.index('--cursor') + 1])
            all_records = '--all' in args
            key = 'root_id' if all_records else 'last_mutation_seq'
            rows = sorted((dict(r) for r in self.records.values() if r[key] > cursor),
                          key=lambda r: r[key])[:16]
            result.update(entries=rows, next_cursor=rows[-1][key] if rows else cursor,
                          mutation_seq=self.seq, health_seq=self.health, status=self.status)
        if op == 'exceptions':
            cursor = int(args[args.index('--cursor') + 1])
            result.update(entries=[], next_cursor=cursor, mutation_seq=self.seq,
                          health_seq=self.health, status=self.status)
        if op == 'boundary-ack':
            generation = int(args[args.index('--generation') + 1])
            seq, health = self.generation_cuts[generation]
            self.records = {p: r for p, r in self.records.items()
                            if r['routing_state'] or r['last_mutation_seq'] > seq}
            result.update(generation=generation, mutation_seq=seq,
                          health_seq=health, status=self.status)
        if op == 'recovery-export':
            generation = int(args[args.index('--generation') + 1])
            self.generation_cuts.setdefault(generation, (self.seq, self.health))
            blob = json.dumps(self.records, sort_keys=True).encode()
            Path(args[args.index('--file') + 1]).write_bytes(blob)
            result.update(generation=int(args[args.index('--generation') + 1]),
                          data_size=len(blob), mutation_seq=self.seq,
                          health_seq=self.health, status=self.status)
        if op == 'telemetry':
            counts = dict(total=100, producer=100, foreign=0, unresolved=0)
            result.update(scope_id=self.scope, cursor=0, next_cursor=1, nr_buckets=1,
                          flags=0, totals=counts, root_files=counts,
                          unrepresented=counts, unresolved_paths=counts,
                          buckets=[dict(name='discovery-only', counts=counts)])
        return result

    def mutate(self, path='out.o', producer=True, directory=False, absent=False):
        self.seq += 1
        r = self.records.setdefault(path, dict(
            path=path, root_id=len(self.records)+1, incarnation=1,
            birth_scope=self.scope, writer_policy_version=self.version,
            last_mutation_seq=0, last_producer_seq=0, last_producer_scope=0,
            health_seq=self.health, type=2 if directory else 1,
            flags=64 | 128, presence=1, routing_state=0, physical_owner=1,
            first_foreign_seq=0, first_foreign_reason=0, first_foreign_writer={}))
        r['last_mutation_seq'] = self.seq
        r['presence'] = 2 if absent else 1
        if producer and self.status & 2:
            r['last_producer_seq'] = self.seq
            r['last_producer_scope'] = self.scope
        else:
            r['flags'] |= 3
            r['first_foreign_seq'] = r['first_foreign_seq'] or self.seq
        return r


class EvidenceAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.c = m.Controller(self.tmp.name)
        self.k = EvidenceKernel()
        self.c.session_id = 91
        self.c.observation_epoch = 1
        self.c.writer_policy_version = 1
        self.k.version = 1
        self.c._evidence_call = self.k.call

    def begin(self, scope):
        response = self.k.call(['writer-scope-begin', str(scope), '1'])
        self.c._write_observation(str(scope), dict(call_id=str(scope), scope_id=scope,
            writer_policy_version=1, baseline=response['baseline'], health_seq=self.k.health,
            session_id=91, observation_epoch=1, kernel_scope_started=True,
            scope_external=True, roots=[], root_scopes={}))

    def end(self, scope, success=True):
        return self.c.observe_tool_end(str(scope), success)

    def test_failed_producer_then_successful_noop_never_admits(self):
        self.begin(1)
        self.k.mutate()
        self.assertEqual(self.end(1, False)['candidates'], [])
        self.k.call(['writer-scope-ack', '1', '1'])
        self.begin(2)
        self.assertEqual(self.end(2)['candidates'], [])
        self.assertEqual(self.c.pending_delta(), [])

    def test_tombstone_survives_recreation_and_state_reload(self):
        self.begin(1)
        self.k.mutate(producer=False, absent=True)
        self.k.mutate()
        self.assertEqual(self.end(1)['candidates'], [])
        loaded = m.Controller(self.tmp.name)
        self.assertTrue(loaded.roots['out.o'].tainted)

    def test_discovery_counts_never_admit(self):
        self.begin(1)
        self.assertEqual(self.end(1)['candidates'], [])
        self.assertEqual(self.c.discovery['buckets'][0]['name'], 'discovery-only')
        self.assertEqual(self.c.pending_delta(), [])

    def test_saturated_unresolved_discovery_remains_informational(self):
        original = self.k.call
        saturated = {
            'total': m.U64_MAX, 'producer': 0,
            'foreign': 0, 'unresolved': m.U64_MAX,
        }
        def call(args, mount=None, **kwargs):
            if args[0] != 'telemetry':
                return original(args, mount, **kwargs)
            return {
                'session_id': 91, 'observation_epoch': 1,
                'scope_id': 1, 'cursor': 0, 'next_cursor': 0,
                'nr_buckets': 0, 'flags': 1, 'totals': saturated,
                'root_files': {'total': 0, 'producer': 0,
                               'foreign': 0, 'unresolved': 0},
                'unrepresented': {'total': 0, 'producer': 0,
                                  'foreign': 0, 'unresolved': 0},
                'unresolved_paths': saturated, 'buckets': [],
            }
        self.c._evidence_call = call
        self.begin(1)
        result = self.end(1)

        self.assertEqual(result['candidates'], [])
        self.assertEqual(self.c.pending_delta(), [])
        self.assertTrue(self.c.discovery['complete'])
        self.assertFalse(self.c.discovery['admission_input'])
        self.assertEqual(self.c.discovery['flags'], 1)
        self.assertEqual(
            self.c.discovery['unresolved_paths']['unresolved'], m.U64_MAX)

    def test_recovery_fence_denies_fresh_production(self):
        self.c.admission_disabled = True
        self.begin(1)
        self.k.mutate()
        self.assertEqual(self.end(1)['candidates'], [])

    def test_exhaustion_denies_add_but_foreign_owned_root_pins(self):
        self.c.roots['owned'] = m.RootState('owned', physical_owner='sidecar', desired_owner='sidecar')
        self.begin(1)
        r = self.k.mutate('owned', producer=False, directory=True)
        r['physical_owner'] = 2
        self.k.mutate()
        self.k.status |= 1
        self.assertEqual(self.end(1)['candidates'], [])
        self.assertEqual([(d['operation'], d['path']) for d in self.c.pending_delta()], [('pin', 'owned')])

    def test_fresh_complete_subtree_coalesces_only_its_members(self):
        self.begin(1)
        self.k.mutate('build', directory=True)
        self.k.mutate('build/out.o')
        self.k.mutate('src/other.o')
        self.end(1)
        self.assertEqual([(d['path'], d['scope']) for d in self.c.pending_delta()],
                         [('build', 'subtree'), ('src/other.o', 'file')])

    def test_reconcile_preserves_resident_checkpoint_cursor_interface(self):
        self.c.ensure_mount_session = lambda mount: True
        self.c._policy_status = lambda mount: dict(session_id=91, policy_epoch=0,
                                                   nr_rules=0, recovery_required=0)
        result = self.c.checkpoint_reconcile('/mount')
        self.assertEqual(result['summary_seq'], result['mutation_seq'])

    def container_fixture(self):
        root = self.c.state_dir
        self.c.proc_root = root / 'proc'
        self.c.cgroup_root = root / 'cgroups'
        self.c.scope_control_root = root / 'control'
        self.c.scope_control_root.mkdir()
        (self.c.cgroup_root / 'docker/sandbox').mkdir(parents=True)
        proc = self.c.proc_root / '123'
        (proc / 'ns').mkdir(parents=True)
        (proc / 'ns/mnt').touch()
        (proc / 'root/usr/bin').mkdir(parents=True)
        for name in ('make', 'gcc', 'as'):
            executable = proc / 'root/usr/bin' / name
            executable.write_bytes(b'fixture executable')
            executable.chmod(0o755)
        (proc / 'stat').write_text('123 (container init) ' + ' '.join(['0'] * 19 + ['100']))
        (proc / 'cgroup').write_text('0::/docker/sandbox\n')
        (proc / 'mountinfo').write_text('42 1 0:99 / /app rw - overlay overlay rw,upperdir=/u0\n')
        return dict(Id='container-one', Image='sha256:test',
                    State=dict(Pid=123, StartedAt='first-start'),
                    HostConfig=dict(ReadonlyRootfs=True, Tmpfs={}),
                    Config=dict(Env=['PATH=/usr/bin'],
                                Labels={'openclaw.sessionKey': 'agent:main:main',
                                        'agentsfs.runId': 'run'}),
                    Mounts=[dict(Type='bind', Source='/mount', Destination='/app',
                                 RW=True, Propagation='rprivate')])

    def start_container_tool(self, call_id, container_name='sandbox', workspace='/app'):
        def prepared_evidence(mount, **kwargs):
            # This helper isolates tool/cgroup tests from descriptor import, but
            # still supplies the actual fixture ABI's current kernel binding.
            self.c.observation_epoch = self.k.epoch
            self.c._owner_restarted = False
        with mock.patch.dict(m.os.environ, {
                 'AGENTFS_MNT': '/mount',
                 'AGENTFS_EXPECTED_IMAGE_ID': 'sha256:test',
                 'AGENTFS_CONTROLLER_RUN_ID': 'run'}), \
             mock.patch.object(self.c, 'ensure_mount_session', return_value=True), \
             mock.patch.object(self.c, 'ensure_evidence', side_effect=prepared_evidence), \
             mock.patch.object(self.c, '_start_attach_worker'):
            session = ('agent:main:main' if container_name == 'sandbox' else
                       'agent:main:subagent:child')
            if session not in self.c.incarnations:
                inspected = self.c._inspect_container(container_name)
                inspected['Config']['Labels']['openclaw.sessionKey'] = session
                with mock.patch.object(self.c, '_inspect_container', return_value=inspected):
                    self.c.register_incarnation(
                        session, None if container_name == 'sandbox' else 'agent:main:main',
                        container_name, '/mount', workspace)
            return self.c.observe_tool_start(call_id, 'exec', {'command': 'make'},
                                             '/mount', workspace, container_name,
                                             session_id=session)

    def test_incarnation_registration_requires_controller_image_and_run_identity(self):
        container = self.container_fixture()
        with mock.patch.object(self.c, '_inspect_container', return_value=container), \
             mock.patch.dict(m.os.environ, {}, clear=True), \
             self.assertRaisesRegex(RuntimeError, 'image/run identity'):
            self.c.register_incarnation(
                'agent:main:main', None, 'sandbox', '/mount', '/app')

    def test_candidate_incarnation_requires_exact_workspace_scope_and_retains_logical_registry(self):
        container = self.container_fixture()
        logical = 'agent:main:main'
        container['HostConfig']['Init'] = False
        container['Config']['Labels']['agentsfs.sandboxInitProfile'] = 'single-process-v1'
        scope = logical + ':workspace:' + m.hashlib.sha256(b'/mount').hexdigest()[:32]
        env = {'AGENTFS_EXPECTED_IMAGE_ID': 'sha256:test', 'AGENTFS_CONTROLLER_RUN_ID': 'run',
               'AGENTFS_OPENCLAW_SANDBOX_IDENTITY_PROFILE': 'session-workspace-2026.10.3-v1'}
        with mock.patch.dict(m.os.environ, env):
            for label in (logical, logical + ':workspace:' + '0' * 32,
                          'agent:main:another-run:workspace:' + scope.rsplit(':', 1)[1]):
                container['Config']['Labels']['openclaw.sessionKey'] = label
                with self.subTest(label=label), self.assertRaisesRegex(ValueError, 'session label'):
                    self.c.register_incarnation(logical, None, 'sandbox', '/mount', '/app', container_inspect=container)
            container['Config']['Labels']['openclaw.sessionKey'] = scope
            for init, label in ((True, 'single-process-v1'), (False, 'unknown')):
                container['HostConfig']['Init'] = init
                container['Config']['Labels']['agentsfs.sandboxInitProfile'] = label
                with self.subTest(init=init, label=label), self.assertRaisesRegex(ValueError, 'init profile'):
                    self.c.register_incarnation(logical, None, 'sandbox', '/mount', '/app', container_inspect=container)
            container['HostConfig']['Init'] = False
            container['Config']['Labels']['agentsfs.sandboxInitProfile'] = 'single-process-v1'
            with self.assertRaisesRegex(ValueError, 'absolute'):
                self.c.register_incarnation(logical, None, 'sandbox', 'mount', '/app', container_inspect=container)
            self.c.register_incarnation(logical, None, 'sandbox', '/mount', '/app', container_inspect=container)
            self.assertIn(logical, self.c.incarnations)
            self.assertNotIn(scope, self.c.incarnations)
            with mock.patch.dict(m.os.environ, {'AGENTFS_OPENCLAW_SANDBOX_IDENTITY_PROFILE': 'unknown'}), \
                 self.assertRaisesRegex(ValueError, 'unsupported OpenClaw'):
                self.c.register_incarnation(logical, None, 'sandbox', '/mount', '/app', container_inspect=container)

    def test_new_native_namespace_preserves_old_authority_and_rejects_same_key_rebind(self):
        """Real Controller registration with fixture proc/cgroup and ABI evidence."""
        container = self.container_fixture()
        env = {'AGENTFS_EXPECTED_IMAGE_ID': 'sha256:test', 'AGENTFS_CONTROLLER_RUN_ID': 'run'}
        with mock.patch.dict(m.os.environ, env), mock.patch.object(self.c, '_inspect_container', return_value=container):
            self.c.register_incarnation('agent:main:main', None, 'sandbox', '/mount', '/app')
        # A cold owner loads durable membership without trusting it as live.
        loaded = m.Controller(self.tmp.name)
        loaded.proc_root, loaded.cgroup_root = self.c.proc_root, self.c.cgroup_root
        loaded.scope_control_root, loaded._evidence_call = self.c.scope_control_root, self.k.call
        self.assertFalse(loaded.incarnations['agent:main:main']['validated'])
        changed = copy.deepcopy(container)
        changed['Id'] = 'container-after-restore'
        with mock.patch.dict(m.os.environ, env), mock.patch.object(loaded, '_inspect_container', return_value=changed):
            with self.assertRaisesRegex(RuntimeError, 'incarnation changed'):
                loaded.register_incarnation('agent:main:main', None, 'sandbox', '/mount', '/app')
        self.assertTrue(loaded.incarnations['agent:main:main']['revoked'])
        loaded._committed_routes['required-input'] = dict(operation='pin', owner='upper', scope='file',
                                                        path='required-input', request_id='a' * 32)
        previous = copy.deepcopy(loaded.incarnations['agent:main:main'])
        routes = copy.deepcopy(loaded._committed_routes)
        negative = loaded.controller_admission_loss
        self.assertTrue(negative)
        changed['Config']['Labels']['openclaw.sessionKey'] = 'agent:main:main:recovery-fresh'
        with mock.patch.dict(m.os.environ, env), mock.patch.object(loaded, '_inspect_container', return_value=changed):
            result = loaded.register_incarnation('agent:main:main:recovery-fresh', None, 'new-sandbox', '/mount', '/app')
        self.assertGreater(result['incarnation_id'], previous['incarnation_id'])
        self.assertEqual(loaded.incarnations['agent:main:main'], previous)
        self.assertEqual(loaded._committed_routes, routes)
        self.assertEqual(loaded.controller_admission_loss, negative)
        self.assertEqual(loaded.incarnations['agent:main:main:recovery-fresh']['container_id'], 'container-after-restore')

    def finish_container_tool(self, call_id):
        observation = json.loads(self.c._scope_path(call_id).read_text())
        observation['scope_attached'] = True
        self.c._write_observation(call_id, observation)
        (self.c._cgroup_path(observation['scope_cgroup_relative']) / 'cgroup.procs').write_text('')
        result = self.c.observe_tool_end(call_id, True)
        self.c.acknowledge(0, [], self.c.cursor, generation=self.c.next_scope_id)
        return result

    def sibling_fixture(self, container):
        sibling = copy.deepcopy(container)
        sibling['Id'] = 'child-container'
        sibling['State']['Pid'] = 456
        sibling['Config']['Labels']['openclaw.sessionKey'] = 'agent:main:subagent:child'
        shutil.copytree(self.c.proc_root / '123', self.c.proc_root / '456')
        (self.c.proc_root / '456/cgroup').write_text('0::/docker/child\n')
        (self.c.cgroup_root / 'docker/child').mkdir()
        return sibling

    def test_child_tool_uses_independent_manifest_and_its_own_cgroup(self):
        parent = self.container_fixture()
        containers = {'sandbox': parent}
        def inspect(args, **kwargs):
            return m.subprocess.CompletedProcess(args, 0, json.dumps([containers[args[-1]]]))
        with mock.patch.object(m.subprocess, 'run', side_effect=inspect):
            self.assertTrue(self.start_container_tool('parent')['ok'])
            self.finish_container_tool('parent')
            fingerprint = self.c._manifest_cache['fingerprint']
            containers['child'] = self.sibling_fixture(parent)
            result = self.start_container_tool('child', 'child')
            self.assertTrue(result['ok'], result)
            observation = json.loads(self.c._scope_path('child').read_text())
            self.assertEqual(observation['sandbox_cgroup_relative'], 'docker/child')
            self.assertTrue(observation.get('kernel_scope_started', False))
            self.k.mutate('child-output')
            self.assertEqual([r['path'] for r in self.finish_container_tool('child')['candidates']],
                             ['child-output'])
            self.assertFalse(self.c.admission_disabled)
            self.assertTrue(self.start_container_tool('parent-again')['ok'])
            self.k.mutate('parent-output')
            self.assertEqual([r['path'] for r in self.finish_container_tool('parent-again')['candidates']],
                             ['parent-output'])
        self.assertEqual(len([c for c in self.k.calls if c[0] == 'manifest-register']), 2)

    def test_identical_writer_tuples_reuse_one_kernel_manifest(self):
        parent = self.container_fixture()
        child = self.sibling_fixture(parent)
        environment = {
            'AGENTFS_EXPECTED_IMAGE_ID': 'sha256:test',
            'AGENTFS_CONTROLLER_RUN_ID': 'run',
        }
        with mock.patch.dict(m.os.environ, environment), \
             mock.patch.object(self.c, '_inspect_container', side_effect=lambda name:
                               {'sandbox': parent, 'child': child}[name]), \
             mock.patch.object(self.c, 'resolve_writer_identities',
                               return_value=[(8, 1, 42)]):
            parent_result = self.c.register_incarnation(
                'agent:main:main', None, 'sandbox', '/mount', '/app')
            child_result = self.c.register_incarnation(
                'agent:main:subagent:child', 'agent:main:main',
                'child', '/mount', '/app')
        self.assertNotEqual(parent_result['incarnation_id'], child_result['incarnation_id'])
        self.assertEqual(parent_result['manifest_id'], child_result['manifest_id'])
        self.assertEqual(
            len([call for call in self.k.calls
                 if call[0] == 'manifest-register']), 1)

    def test_sibling_spawn_and_volatile_inspect_changes_keep_manifest_valid(self):
        container = self.container_fixture()
        with mock.patch.object(self.c, '_inspect_container', return_value=container):
            self.assertTrue(self.start_container_tool('before')['ok'])
            fingerprint = self.c._manifest_cache['fingerprint']
            self.sibling_fixture(container)
            container['NetworkSettings'] = {'Networks': {'bridge': {'EndpointID': 'new'}}}
            container['Config']['Labels']['child'] = 'created'
            container['HostConfig']['Links'] = ['/child:/sandbox/child']
            container['HostConfig']['Memory'] = 1024
            container['Processes'] = [123, 124]
            self.assertTrue(self.start_container_tool('after')['ok'])
            self.assertEqual(self.c._manifest_cache['fingerprint'], fingerprint)
            self.assertFalse(self.c.admission_disabled)

    def test_one_inspect_per_tool_including_cold_manifest_resolution(self):
        container = self.container_fixture()
        response = m.subprocess.CompletedProcess([], 0, json.dumps([container]))
        with mock.patch.object(m.subprocess, 'run', side_effect=lambda args, **kw:
                m.subprocess.CompletedProcess(args, 0, '123') if '--format' in args else response) as run:
            for call_id in ('first', 'cached'):
                with self.subTest(call_id=call_id):
                    run.reset_mock()
                    result = self.start_container_tool(call_id)
                    self.assertTrue(result['ok'], result)
                    self.assertEqual(run.call_count, 2 if call_id == 'first' else 1)
                    self.assertEqual(run.call_args.args[0], ['docker', 'inspect', 'sandbox'])
                    observation = json.loads(self.c._scope_path(call_id).read_text())
                    self.assertEqual(observation['sandbox_cgroup_relative'], 'docker/sandbox')
                    self.assertGreater(observation['scope_cgroup_id'], 0)
                    self.assertTrue(observation['kernel_scope_started'])
        self.assertEqual(self.c._manifest_cache['families'], ['make', 'gcc'])
        self.assertEqual(len(self.c._manifest_cache['writers']), 3)
        self.assertEqual(len([c for c in self.k.calls if c[0] == 'manifest-register']), 1)

    def test_restart_or_recreation_with_same_cgroup_fences_cached_manifest(self):
        for change in ('process-start', 'container-id', 'init-pid', 'mount-namespace',
                       'mount-layout', 'root-layout', 'root-inode', 'cgroup',
                       'writable-root', 'tmpfs-layout', 'bind-layout', 'writer-path'):
            with (self.subTest(change=change), tempfile.TemporaryDirectory() as td,
                  mock.patch.object(self, 'c', m.Controller(td)),
                  mock.patch.object(self, 'k', EvidenceKernel())):
                self.c.session_id = 91
                self.c._evidence_call = self.k.call
                container = self.container_fixture()
                response = m.subprocess.CompletedProcess([], 0, json.dumps([container]))
                with mock.patch.object(m.subprocess, 'run', return_value=response) as run:
                    self.assertTrue(self.start_container_tool('first')['ok'])
                    self.finish_container_tool('first')
                    proc = self.c.proc_root / '123'
                    if change == 'process-start':
                        (proc / 'stat').write_text('123 (container init) ' + ' '.join(['0'] * 19 + ['101']))
                    elif change == 'container-id':
                        container['Id'] = 'container-two'
                        response.stdout = json.dumps([container])
                    elif change == 'init-pid':
                        shutil.copytree(proc, self.c.proc_root / '456')
                        container['State']['Pid'] = 456
                        response.stdout = json.dumps([container])
                    elif change == 'mount-namespace':
                        (proc / 'ns/mnt').rename(proc / 'ns/old-mnt')
                        (proc / 'ns/mnt').touch()
                    elif change == 'root-layout':
                        (proc / 'mountinfo').write_text('44 1 0:100 / /usr ro - overlay overlay ro\n')
                    elif change == 'root-inode':
                        (proc / 'root').rename(proc / 'old-root')
                        (proc / 'root').mkdir()
                    elif change == 'cgroup':
                        (self.c.cgroup_root / 'docker/replacement').mkdir()
                        (proc / 'cgroup').write_text('0::/docker/replacement\n')
                    elif change == 'writable-root':
                        container['HostConfig']['ReadonlyRootfs'] = False
                        response.stdout = json.dumps([container])
                    elif change == 'tmpfs-layout':
                        container['HostConfig']['Tmpfs'] = {'/usr/bin': 'rw'}
                        response.stdout = json.dumps([container])
                    elif change == 'bind-layout':
                        container['Mounts'].append(dict(Destination='/usr/bin', RW=False))
                        response.stdout = json.dumps([container])
                    elif change == 'writer-path':
                        container['Config']['Env'] = ['PATH=/different/bin']
                        response.stdout = json.dumps([container])
                    else:
                        (proc / 'mountinfo').write_text('43 1 0:99 / /app rw - overlay overlay rw,upperdir=/u0\n')
                    before = len([c for c in self.k.calls if c[0] == 'scope-begin'])
                    result = self.start_container_tool('changed')
                    self.assertTrue(result['ok'], result)
                    self.assertTrue(result['persistent_only'])
                    self.assertTrue(self.c.admission_disabled)
                    self.assertTrue(self.c.controller_admission_loss)
                    self.assertTrue(self.c.incarnations['agent:main:main']['revoked'])
                    self.assertEqual(len([c for c in self.k.calls if c[0] == 'scope-begin']), before)

    def test_revoked_incarnation_cannot_regain_scope_authority(self):
        container = self.container_fixture()
        with mock.patch.object(self.c, '_inspect_container', return_value=container), \
             mock.patch.dict(m.os.environ, {
                 'AGENTFS_EXPECTED_IMAGE_ID': 'sha256:test',
                 'AGENTFS_CONTROLLER_RUN_ID': 'run'}):
            self.c.register_incarnation(
                'agent:main:main', None, 'sandbox', '/mount', '/app')
            container['Id'] = 'replacement'
            first = self.c.revalidate_incarnation(
                'agent:main:main', 'sandbox', '/mount', '/app')
            container['Id'] = 'container-one'
            second = self.c.revalidate_incarnation(
                'agent:main:main', 'sandbox', '/mount', '/app')
        self.assertTrue(first['persistent_only'])
        self.assertTrue(second['persistent_only'])
        self.assertTrue(self.c.incarnations['agent:main:main']['revoked'])

    def test_revocation_journal_survives_crash_before_state_save(self):
        container = self.container_fixture()
        with mock.patch.object(self.c, '_inspect_container', return_value=container), \
             mock.patch.dict(m.os.environ, {
                 'AGENTFS_EXPECTED_IMAGE_ID': 'sha256:test',
                 'AGENTFS_CONTROLLER_RUN_ID': 'run'}):
            self.c.register_incarnation(
                'agent:main:main', None, 'sandbox', '/mount', '/app')
            self.c.roots['pending'] = m.RootState(
                'pending', desired_owner='sidecar', policy_dirty=True)
            self.c._save()
            container['Id'] = 'replacement'
            with mock.patch.object(self.c, '_save', side_effect=KeyboardInterrupt):
                with self.assertRaises(KeyboardInterrupt):
                    self.c.revalidate_incarnation(
                        'agent:main:main', 'sandbox', '/mount', '/app')

        restarted = m.Controller(self.tmp.name)
        incarnation = restarted.incarnations['agent:main:main']
        self.assertTrue(incarnation['revoked'])
        self.assertFalse(incarnation['validated'])
        self.assertTrue(restarted.controller_admission_loss)
        self.assertTrue(restarted.admission_disabled)
        self.assertEqual(restarted.roots['pending'].desired_owner, 'upper')
        self.assertFalse(restarted.roots['pending'].policy_dirty)

    def test_child_request_does_not_revalidate_unselected_parent(self):
        parent = self.container_fixture()
        with mock.patch.object(self.c, '_inspect_container', return_value=parent):
            self.assertTrue(self.start_container_tool('parent')['ok'])
            self.finish_container_tool('parent')
        child = self.sibling_fixture(parent)
        (self.c.proc_root / '123/stat').write_text('123 (init) ' + ' '.join(['0'] * 19 + ['101']))
        with mock.patch.object(self.c, '_inspect_container', side_effect=lambda name:
                               {'sandbox': parent, 'child': child}[name]):
            result = self.start_container_tool('child', 'child')
        self.assertTrue(result['ok'], result)
        self.assertFalse(self.c.controller_admission_loss)
        self.assertFalse(result['persistent_only'])

    def test_child_registration_rejects_mismatched_workspace_mount(self):
        parent = self.container_fixture()
        with mock.patch.object(self.c, '_inspect_container', return_value=parent):
            self.assertTrue(self.start_container_tool('parent')['ok'])
            self.finish_container_tool('parent')
        child = self.sibling_fixture(parent)
        (self.c.proc_root / '123/mountinfo').write_text(
            '42 1 0:99 / /app rw - overlay overlay rw,upperdir=/u1\n')
        with mock.patch.object(self.c, '_inspect_container', side_effect=lambda name:
                               {'sandbox': parent, 'child': child}[name]), \
             self.assertRaisesRegex(ValueError, 'workspace mount'):
            self.start_container_tool('child', 'child', '/different-workspace')

    def test_child_request_does_not_depend_on_parent_revalidation(self):
        parent = self.container_fixture()
        with mock.patch.object(self.c, '_inspect_container', return_value=parent):
            self.assertTrue(self.start_container_tool('parent')['ok'])
            self.finish_container_tool('parent')
        child = self.sibling_fixture(parent)
        def inspect(name):
            if name == 'sandbox':
                raise m.subprocess.CalledProcessError(1, ['docker', 'inspect', name])
            return child
        with mock.patch.object(self.c, '_inspect_container', side_effect=inspect):
            result = self.start_container_tool('child', 'child')
        self.assertTrue(result['ok'], result)
        self.assertFalse(result['persistent_only'])
        self.assertFalse(self.c.controller_admission_loss)
        self.assertEqual(self.finish_container_tool('child')['candidates'], [])
        self.assertTrue(self.c.wait_for_idle(0))

    def test_incarnation_fence_pins_owned_roots_and_preserves_drain_barrier(self):
        container = self.container_fixture()
        with mock.patch.object(self.c, '_inspect_container', return_value=container):
            self.assertTrue(self.start_container_tool('first')['ok'])
            self.finish_container_tool('first')
            self.c.roots['owned'] = m.RootState('owned', physical_owner='sidecar', desired_owner='sidecar')
            self.c.roots['pending'] = m.RootState('pending', desired_owner='sidecar', policy_dirty=True)
            container['Id'] = 'replacement'
            self.assertTrue(self.start_container_tool('fenced')['ok'])
        self.assertEqual([(d['operation'], d['path']) for d in self.c.pending_delta()], [('pin', 'owned')])
        observation = json.loads(self.c._scope_path('fenced').read_text())
        observation['scope_attached'] = True
        self.c._write_observation('fenced', observation)
        (self.c._cgroup_path(observation['scope_cgroup_relative']) / 'cgroup.procs').write_text('789\n')
        self.c.observe_tool_end('fenced', True)
        self.assertFalse(self.c.wait_for_idle(0))
        self.assertTrue(self.c._scope_path('fenced').exists())

    def test_reload_revalidates_selected_child_with_its_own_manifest(self):
        parent = self.container_fixture()
        with mock.patch.object(self.c, '_inspect_container', return_value=parent):
            self.assertTrue(self.start_container_tool('parent')['ok'])
            self.finish_container_tool('parent')
        child = self.sibling_fixture(parent)
        loaded = m.Controller(self.tmp.name, proc_root=self.c.proc_root,
                              cgroup_root=self.c.cgroup_root, scope_control_root=self.c.scope_control_root)
        loaded._evidence_call = self.k.call
        with mock.patch.object(self, 'c', loaded), \
             mock.patch.object(loaded, '_inspect_container', side_effect=lambda name:
                               {'sandbox': parent, 'child': child}[name]):
            result = self.start_container_tool('child', 'child')
        self.assertTrue(result['ok'], result)
        self.assertFalse(result['persistent_only'])
        self.assertFalse(loaded.controller_admission_loss)
        self.assertEqual(loaded._manifest_cache['container_name'], 'child')
        self.assertEqual(len([c for c in self.k.calls if c[0] == 'manifest-register']), 2)

    def test_flush_under_incarnation_fence_saves_and_keeps_tools_available(self):
        spec = importlib.util.spec_from_file_location('v2_service', SCRIPT.with_name('agentfs_controller_service.py'))
        service = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(service)
        container = self.container_fixture()
        saved = []
        def checkpoint():
            self.assertTrue(self.c.wait_for_idle(0))
            self.c.checkpoint_reconcile('/mount')
            self.c.acknowledge(0, [], self.c.cursor, generation=len(saved) + 1)
            saved.append(self.c.cursor)
        # The barrier deadline only bounds a broken run: each flush takes about
        # 1 s here, so a 2 s deadline failed on a loaded host.
        owner = service.CheckpointOwner(self.c, checkpoint, self.tmp.name, 'run', timeout=30)
        self.addCleanup(owner.close)
        def request(op, **data):
            return owner.request(dict(v=1, run_id='run', op=op, **data))
        with mock.patch.dict(m.os.environ, {
                 'AGENTFS_MNT': '/mount',
                 'AGENTFS_EXPECTED_IMAGE_ID': 'sha256:test',
                 'AGENTFS_CONTROLLER_RUN_ID': 'run'}), \
             mock.patch.object(self.c, '_inspect_container', return_value=container), \
             mock.patch.object(self.c, 'ensure_mount_session', return_value=True), \
             mock.patch.object(self.c, '_policy_status', return_value=dict(
                 session_id=91, policy_epoch=0, nr_rules=0, recovery_required=0)), \
             mock.patch.object(self.c, '_start_attach_worker'):
            request('register_incarnation', session_id='agent:main:main',
                    spawner_session_id=None, container_name='sandbox',
                    workspace_root='/mount', container_workspace='/app')
            for index, call in enumerate(('parent', 'restarted', 'still-fenced')):
                if index == 1:
                    container['Id'] = 'replacement'
                result = request('tool_start', call_id=call, tool_name='exec', params={},
                                 workspace_root='/mount', container_workspace='/app',
                                 sandbox_container='sandbox', session_id='agent:main:main')
                self.assertTrue(result['ok'])
                observation = json.loads(self.c._scope_path(call).read_text())
                observation['scope_attached'] = True
                self.c._write_observation(call, observation)
                (self.c._cgroup_path(observation['scope_cgroup_relative']) / 'cgroup.procs').write_text('')
                if index:
                    self.assertTrue(result['directive']['persistent_only'])
                    self.k.mutate(call)
                request('tool_end', call_id=call, tool_name='exec', success=True, exit_code=0)
                self.assertEqual(request('flush')['completed_sequence'], index + 1)
        self.assertEqual(saved, [0, 1, 2])
        self.assertIsNone(owner.failure)
        self.assertEqual(self.c.pending_delta(), [])
        self.assertTrue(self.c.controller_admission_loss)
        self.assertTrue(m.Controller(self.tmp.name).controller_admission_loss)
        self.assertEqual(json.loads((self.c.state_dir / 'service-completion.json').read_text())['completed_sequence'], 3)

    def test_inspect_failure_does_not_use_cached_manifest_or_start_scope(self):
        container = self.container_fixture()
        response = m.subprocess.CompletedProcess([], 0, json.dumps([container]))
        with mock.patch.object(m.subprocess, 'run', return_value=response) as run:
            self.assertTrue(self.start_container_tool('first')['ok'])
            run.side_effect = m.subprocess.CalledProcessError(1, ['docker', 'inspect'])
            before = len(self.k.calls)
            self.assertFalse(self.start_container_tool('unavailable')['ok'])
            self.assertEqual(len(self.k.calls), before)

    def test_workspace_stack_switch_is_not_an_immutable_manifest_change(self):
        before = '42 1 0:99 / /app rw - overlay overlay rw,lowerdir=/l,upperdir=/u0\n'
        after = before.replace('upperdir=/u0', 'upperdir=/u1')
        self.assertEqual(m.Controller._immutable_mount_layout(before, '/app'),
                         m.Controller._immutable_mount_layout(after, '/app'))
        changed = before.replace('42 1', '43 1')
        self.assertNotEqual(m.Controller._immutable_mount_layout(before, '/app'),
                            m.Controller._immutable_mount_layout(changed, '/app'))

    def test_unrouted_tainted_ancestor_does_not_suppress_required_child_pin(self):
        self.c.roots['build'] = m.RootState('build', tainted=True)
        self.c.roots['build/out'] = m.RootState('build/out', scope='file', tainted=True,
            physical_owner='sidecar', desired_owner='upper', policy_dirty=True)
        self.c._committed_routes['build/out'] = dict(operation='add', path='build/out', scope='file')
        self.assertEqual([(d['operation'], d['path']) for d in self.c.pending_delta()],
                         [('pin', 'build/out')])

    def test_ack_is_after_durable_generation_and_failed_ack_keeps_result(self):
        self.begin(1)
        self.k.mutate(producer=False, absent=True)
        self.end(1)
        original = self.k.call
        def ack(args, *a, **kw):
            if args[0] == 'writer-scope-ack':
                generation = json.loads((Path(self.tmp.name) / 'generations/1.json').read_text())
                self.assertNotIn('negative_ledger', generation)
                self.assertIsNotNone(generation['kernel_recovery_descriptor'])
                raise RuntimeError('ACK unavailable')
            return original(args, *a, **kw)
        self.c._evidence_call = ack
        with self.assertRaises(RuntimeError):
            self.c.acknowledge(0, [], self.c.cursor, generation=1)
        self.assertIsNotNone(self.c.sealed_scope)

    def test_durable_scope_ack_replays_after_state_save_crash(self):
        self.begin(1)
        self.end(1)
        self.c._journal('scope-ack', scope_id=1, writer_policy_version=1)
        loaded = m.Controller(self.tmp.name)
        self.assertIsNone(loaded.sealed_scope)

    def test_restart_revalidates_but_does_not_reregister_live_manifest(self):
        self.c.writer_policy_version = 0
        with mock.patch.object(self.c, '_container_incarnation', return_value='same'), \
             mock.patch.object(self.c, 'resolve_writer_identities', return_value=[(8,1,42)]):
            self.c.register_writer_manifest('sandbox', '/app', container_inspect={})
        loaded = m.Controller(self.tmp.name)
        loaded._evidence_call = self.k.call
        with mock.patch.object(loaded, '_container_incarnation', return_value='same'), \
             mock.patch.object(loaded, 'resolve_writer_identities', return_value=[(8,1,42)]) as resolve:
            loaded.register_writer_manifest('sandbox', '/app', container_inspect={})
        self.assertTrue(resolve.called)
        self.assertEqual(len([c for c in self.k.calls if c[0] == 'manifest']), 1)
        self.assertTrue(loaded.admission_disabled)

    def test_route_129_stays_persistent_without_parent_widening(self):
        self.begin(1)
        for i in range(129):
            self.k.mutate(f'mixed/out-{i:03d}.o')
        result = self.end(1)
        self.assertEqual(len(result['candidates']), 128)
        self.assertEqual(len(self.c.pending_delta()), 128)
        self.assertNotIn('mixed', self.c.roots)
        self.assertEqual(self.c.roots['mixed/out-128.o'].desired_owner, 'upper')

    def test_full_route_table_replaces_owner_in_place_for_required_pin(self):
        for i in range(128):
            path = f'owned-{i}'
            self.c._committed_routes[path] = dict(operation='add', scope='subtree', path=path)
            self.c.roots[path] = m.RootState(path, physical_owner='sidecar', desired_owner='sidecar')
        self.c.roots['owned-0/child'] = m.RootState('owned-0/child', scope='file',
            physical_owner='sidecar', desired_owner='upper', policy_dirty=True, tainted=True)
        delta = self.c.pending_delta()
        self.assertEqual([(d['operation'], d['path']) for d in delta], [('pin', 'owned-0')])
        self.assertEqual(delta[0]['expected_root_id'], 0)

    def test_foreign_between_scopes_pins_without_producer_scope(self):
        self.c.roots['owned'] = m.RootState('owned', scope='file',
            physical_owner='sidecar', desired_owner='sidecar')
        self.k.mutate('owned', producer=False)['physical_owner'] = 2
        self.c.ensure_mount_session = lambda mount: True
        self.c._policy_status = lambda mount: dict(session_id=91, policy_epoch=0,
                                                  nr_rules=0, recovery_required=0)
        self.c.checkpoint_reconcile('/mount')
        self.assertEqual(self.c.pending_delta()[0]['operation'], 'pin')

    def test_health_change_at_same_mutation_sequence_pins_owned_record(self):
        self.begin(1)
        r = self.k.mutate('owned')
        self.end(1)
        self.c.roots['owned'].physical_owner = self.c.roots['owned'].desired_owner = 'sidecar'
        self.c.roots['owned'].policy_dirty = False
        r.update(physical_owner=2, flags=r['flags'] | 4, health_seq=self.k.health+1)
        self.k.health += 1
        self.c.ensure_mount_session = lambda mount: True
        self.c._policy_status = lambda mount: dict(session_id=91, policy_epoch=0,
                                                  nr_rules=0, recovery_required=0)
        result = self.c.checkpoint_reconcile('/mount')
        self.assertTrue(result['reconciled'])
        self.assertEqual(self.c.pending_delta()[0]['operation'], 'pin')

    def test_ack_ioctl_success_before_journal_crash_reconciles_from_caps(self):
        self.c.sealed_scope = dict(scope_id=1, writer_policy_version=1, checkpointed=True)
        self.k.status = 0
        self.c.ensure_evidence('/mount')
        self.assertIsNone(self.c.sealed_scope)
        self.assertFalse(any(c[0] == 'writer-scope-ack' for c in self.k.calls))

    def test_toolchain_alias_cannot_register_an_interpreter(self):
        root = Path(self.tmp.name) / 'root'
        bindir = root / 'usr/bin'
        bindir.mkdir(parents=True)
        for name in ('node', 'python3.11', 'perl', 'ruby3.3', 'java', 'bash'):
            with self.subTest(interpreter=name):
                target = bindir / name
                target.write_text('immutable executable fixture')
                target.chmod(0o755)
                alias = bindir / 'gcc'
                alias.symlink_to('/usr/bin/' + name)
                self.assertIsNone(m.Controller._resolve_container_executable(
                    root, '/usr/bin/gcc', '/app', []))
                alias.unlink()

    def test_manifest_over_32_tuples_falls_back_without_truncation(self):
        self.c.writer_policy_version = 0
        with mock.patch.object(self.c, '_container_incarnation', return_value='same'), \
             mock.patch.object(self.c, 'resolve_writer_identities',
                               return_value=[(8,1,i+1) for i in range(33)]):
            self.c.register_writer_manifest('sandbox', '/app', container_inspect={})
        manifest = [c for c in self.k.calls if c[0] == 'manifest'][0]
        self.assertNotIn('--writer', manifest)
        self.assertEqual(self.c._manifest_cache['families'], [])
