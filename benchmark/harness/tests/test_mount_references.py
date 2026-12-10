"""Mount references read from a fake /proc: the BranchFS unmount diagnostic and
the task-container drain an in-place restore requires."""
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from methods.mount_references import RestoreDrainRefused, container_drain, foreign_mounts, mount_holders

HOST = '1 0 8:1 / / rw - ext4 /dev/sda1 rw\n98 1 0:53 / /owned/mnt\\040x rw - fuse branchfs rw\n'
CONTAINER = ('1 0 0:60 / / rw - overlay overlay rw\n326 1 0:53 / /app rw - fuse branchfs rw\n'
             '327 1 0:53 /tmp-alias /tmp rw - fuse branchfs rw\n')


class FakeProc:
    def __init__(self, root):
        self.root = Path(root)
        (self.root / 'self').mkdir()
        (self.root / 'self/mountinfo').write_text(HOST)

    def process(self, pid, comm, cwd, mountinfo, fds=(), maps='', cgroup='/system.slice/docker-c.scope', nspid=None, state='S', start=None):
        entry = self.root / str(pid); (entry / 'fd').mkdir(parents=True); (entry / 'fdinfo').mkdir()
        (entry / 'stat').write_text('%d (%s) %s %s\n' % (pid, comm, state, ' '.join(['0'] * 18 + [str(pid if start is None else start)])))
        (entry / 'comm').write_text(comm + '\n'); (entry / 'mountinfo').write_text(mountinfo)
        (entry / 'maps').write_text(maps); (entry / 'cgroup').write_text('0::%s\n' % cgroup)
        (entry / 'status').write_text('Name:\t%s\nState:\t%s (x)\nNSpid:\t%s\n' % (comm, state, '\t'.join(map(str, [pid, *([nspid] if nspid else [])]))))
        os.symlink(cwd, entry / 'cwd'); os.symlink('/', entry / 'root')
        for number, (target, mount_id) in enumerate(fds):
            os.symlink(target, entry / 'fd' / str(number))
            (entry / 'fdinfo' / str(number)).write_text('pos:\t0\nflags:\t02\nmnt_id:\t%s\n' % mount_id)


class MountHolderTests(unittest.TestCase):
    def test_mount_holders_reads_other_namespaces_by_device_without_touching_the_mount(self):
        with tempfile.TemporaryDirectory() as temporary:
            proc = FakeProc(temporary)
            proc.process(10, 'uv', '/app/project', CONTAINER)
            proc.process(11, 'python3', '/', CONTAINER, fds=[('/app/data.bin', '326')])
            proc.process(12, 'find', '/owned/mnt x/deep', HOST)
            proc.process(13, 'mapper', '/', HOST, maps='7f00-7f01 r--p 00000000 00:35 42 /owned/mnt x/lib.so\n')
            proc.process(14, 'other', '/tmp', '1 0 0:60 / / rw - overlay overlay rw\n', fds=[('pipe:[7]', '9')])
            self.assertEqual(mount_holders('/owned/mnt x', proc=temporary),
                             [dict(pid=10, comm='uv'), dict(pid=11, comm='python3'),
                              dict(pid=12, comm='find'), dict(pid=13, comm='mapper')])


class ForeignMountTests(unittest.TestCase):
    """: RegenFS's in-place restore finds other live sandboxes on its
    workspace in /proc, where Docker's own view held them before."""
    DEVICE = '0:53'

    def proc(self, temporary):
        root = Path(temporary)
        for name in ('proc/self/ns', 'host-root', 'other-rootfs', 'drained-rootfs', 'empty-rootfs'):
            (root / name).mkdir(parents=True)
        os.symlink('mnt:[4026531841]', root / 'proc/self/ns/mnt'); os.symlink(root / 'host-root', root / 'proc/self/root')

        def process(pid, namespace, rootfs, mountinfo, cgroup):
            entry = root / 'proc' / str(pid); (entry / 'ns').mkdir(parents=True)
            os.symlink('mnt:[%d]' % namespace, entry / 'ns/mnt'); os.symlink(root / rootfs, entry / 'root')
            (entry / 'mountinfo').write_text(mountinfo); (entry / 'cgroup').write_text('0::%s\n' % cgroup)
            (entry / 'comm').write_text('p%d\n' % pid)
        return root / 'proc', process

    def test_only_a_container_outside_the_drained_one_mounting_the_workspace_matches(self):
        with tempfile.TemporaryDirectory() as temporary:
            proc, process = self.proc(temporary)
            drained = '/system.slice/docker-kept.scope'
            process(1, 4026531841, 'host-root', HOST, '/init.scope')                     # the harness's namespace
            process(100, 4026532001, 'drained-rootfs', CONTAINER, drained)               # the drained container
            process(101, 4026532001, 'drained-rootfs', CONTAINER, drained + '/tool-1')   # a tool scope inside it
            process(300, 4026532100, 'host-root', HOST, '/system.slice/systemd-timesyncd.service')  # private copy of the host's
            process(400, 4026532200, 'empty-rootfs', '1 0 0:70 / / rw - overlay overlay rw\n', '/system.slice/docker-x.scope')
            receipt = foreign_mounts(self.DEVICE, drained, proc=proc)
            self.assertEqual((receipt['matches'], receipt['container_namespaces'], receipt['processes_outside']), ([], 1, 2))
            # Another sandbox binding the workspace, labelled or not, Docker or not; and one binding a directory in it.
            process(500, 4026532300, 'other-rootfs', CONTAINER, '/system.slice/docker-other.scope')
            process(501, 4026532300, 'other-rootfs', CONTAINER, '/system.slice/docker-other.scope')
            process(600, 4026532400, 'other-rootfs', '1 0 0:71 / / rw - overlay overlay rw\n326 1 0:53 /build /data rw - fuse x rw\n',
                    '/machine.slice/other-runtime.scope')
            receipt = foreign_mounts(self.DEVICE, drained, proc=proc)
            self.assertEqual([(row['pid'], row['mount_points']) for row in receipt['matches']],
                             [(500, ['/app', '/tmp']), (501, ['/app', '/tmp']), (600, ['/data'])])
            self.assertEqual(receipt['matches'][0]['cgroup'], '/system.slice/docker-other.scope')

    def test_a_process_that_exits_while_read_is_skipped(self):
        with tempfile.TemporaryDirectory() as temporary:
            proc, process = self.proc(temporary)
            (proc / '700').mkdir()  # its ns, root and mount table are gone
            self.assertEqual(foreign_mounts(self.DEVICE, '/system.slice/docker-kept.scope', proc=proc)['matches'], [])


class ContainerDrainTests(unittest.TestCase):
    ROLES = {1: 'init', 7: 'controller', 9: 'worker'}

    def drained(self, proc):
        proc.process(100, 'sleep', '/app', CONTAINER, nspid=1)
        proc.process(107, 'python3', '/app', CONTAINER, nspid=7)
        proc.process(109, 'node', '/app', CONTAINER, nspid=9, fds=[('pipe:[3]', '9'), ('/pi-session/s.jsonl', '400')])
        proc.process(200, 'dockerd', '/', HOST, cgroup='/system.slice/docker.service')  # outside the container

    def test_root_cwd_of_the_kept_processes_is_the_only_allowed_reference(self):
        # nre3a row 0: the original `sh -c 'sleep infinity'` PID1
        # keeps its `sleep` child, started before the Pi controller.
        with tempfile.TemporaryDirectory() as temporary:
            proc = FakeProc(temporary); self.drained(proc)
            proc.process(101, 'sleep', '/app', CONTAINER, nspid=3)
            proc.process(150, 'make', '/', CONTAINER, cgroup='/system.slice/docker-c.scope/pi-tool-1', nspid=40, state='Z')
            receipt = container_drain(100, self.ROLES, '/owned/mnt x', proc=temporary)
            self.assertEqual([(row['role'], row['pid']) for row in receipt['processes']],
                             [('init', 100), ('original', 101), ('controller', 107), ('worker', 109)])
            self.assertEqual([row['references'] for row in receipt['processes']],
                             [[dict(kind='cwd', path='/app', at_root=True)]] * 4)
            self.assertEqual((receipt['strays'], receipt['refused_references'], receipt['missing_roles']), ([], [], []))

    def test_every_undrained_reference_is_refused_and_nothing_is_killed(self):
        cases = dict(
            stray=lambda proc: proc.process(150, 'server', '/', CONTAINER, cgroup='/system.slice/docker-c.scope/pi-tool-1', nspid=40),
            # A tool's escaped child, reparented to PID1, started after the controller.
            orphan=lambda proc: proc.process(151, 'sleep', '/app', CONTAINER, nspid=41),
            # A process from before the controller still may not hold the workspace below its root.
            original_holder=lambda proc: proc.process(101, 'sleep', '/app/logs', CONTAINER, nspid=3),
            subdirectory=lambda proc: proc.process(109, 'node', '/app/src', CONTAINER, nspid=9),
            alias=lambda proc: proc.process(109, 'node', '/tmp', CONTAINER, nspid=9),
            fd=lambda proc: proc.process(109, 'node', '/app', CONTAINER, nspid=9, fds=[('/app/data.bin', '326')]),
            mapping=lambda proc: proc.process(109, 'node', '/app', CONTAINER, nspid=9,
                maps='7f00-7f01 r--p 00000000 00:35 42 /app/lib.so\n'),
            missing=lambda proc: None,
            unmounted=lambda proc: proc.process(109, 'node', '/app', CONTAINER, nspid=9))
        for name, change in cases.items():
            with self.subTest(name=name), tempfile.TemporaryDirectory() as temporary:
                proc = FakeProc(temporary)
                proc.process(100, 'sleep', '/app', CONTAINER, nspid=1)
                proc.process(107, 'python3', '/app', CONTAINER, nspid=7)
                if name != 'missing':
                    if name not in ('subdirectory', 'alias', 'fd', 'mapping', 'unmounted'):
                        proc.process(109, 'node', '/app', CONTAINER, nspid=9)
                    change(proc)
                with self.assertRaises(RestoreDrainRefused) as refused:
                    container_drain(100, self.ROLES, '/owned/other' if name == 'unmounted' else '/owned/mnt x', proc=temporary)
                receipt = refused.exception.receipt
                if name == 'unmounted':
                    self.assertIsNone(receipt['device'])
                    continue
                self.assertEqual(bool(receipt['strays']), name in ('stray', 'orphan'))
                self.assertEqual(bool(receipt['missing_roles']), name == 'missing')
                self.assertEqual(bool(receipt['refused_references']), name not in ('stray', 'orphan', 'missing'))


class ContainerWorkerDrainTests(unittest.TestCase):
    def test_the_drain_names_this_running_containers_init_controller_and_worker(self):
        import json
        from unittest.mock import patch
        from methods.container_worker import ContainerWorker
        with tempfile.TemporaryDirectory() as temporary:
            worker = object.__new__(ContainerWorker)
            worker.name, worker.container_id, worker.control = 'pi-owned', 'cid', Path(temporary)
            (Path(temporary) / 'ready.json').write_text(json.dumps(dict(controller_process=dict(pid=7, ppid=1, worker_pid=9))))
            worker.inspect = lambda: dict(Id='cid', State=dict(Running=True, Pid=os.getpid()))
            with patch('methods.mount_references.container_drain', return_value=dict(contract='drain')) as drain:
                receipt = worker.drain_for_restore('/owned/mnt')
            drain.assert_called_once_with(os.getpid(), {1: 'init', 7: 'controller', 9: 'worker'}, '/owned/mnt')
            self.assertEqual((receipt['container'], receipt['container_id'], receipt['init_pid']), ('pi-owned', 'cid', os.getpid()))
            self.assertIsInstance(receipt['init_start_ticks'], int)
            for state in (dict(Id='other', State=dict(Running=True, Pid=1)), dict(Id='cid', State=dict(Running=False, Pid=0))):
                worker.inspect = lambda state=state: state
                with self.subTest(state=state), self.assertRaises(RestoreDrainRefused):
                    worker.drain_for_restore('/owned/mnt')

if __name__ == '__main__':
    unittest.main()
