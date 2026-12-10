"""DeltaFS-core publishes its state at a cost independent of the checkpoint count.

The CLI runs with its kernel ioctl and mount replaced; everything it writes is
real. Earlier, every save and restore rewrote and fsynced one state.json
holding every checkpoint's whole lower chain, which grows with the square of
the number of checkpoints.
"""
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

CORE = Path(__file__).resolve().parents[3] / 'baseline/deltafs/deltafs_core.py'


def load_core():
    spec = importlib.util.spec_from_file_location('deltafs_core_cli_under_test', CORE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class DeltaFSCoreStateTests(unittest.TestCase):
    def setUp(self):
        self.core = load_core()
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve() / 'run'
        self.calls = []
        self.fsyncs = 0
        fsync = os.fsync

        def counted_fsync(fd):
            self.fsyncs += 1
            return fsync(fd)

        def kernel(mount, operation, upper, work, tail):
            self.calls.append((operation, upper, tail))
            return len(self.calls), 1000
        for patcher in (patch.object(self.core, 'invoke', side_effect=kernel),
                        patch.object(self.core.subprocess, 'run'),
                        patch.object(self.core.os.path, 'ismount', return_value=True),
                        patch.object(self.core.os, 'fsync', side_effect=counted_fsync)):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.core.initialize(self.root, None)

    def operate(self, command, checkpoint=None):
        return self.core.operate(self.root, command, checkpoint, measure=False)

    def test_save_and_restore_write_a_constant_amount_however_many_checkpoints(self):
        state, log = self.root / 'state.json', self.root / 'checkpoints.jsonl'

        def size(path):
            return path.stat().st_size if path.exists() else 0
        state_sizes, record_sizes, fsyncs = [], [], {'save': set(), 'restore': set()}
        for index in range(48):
            before, self.fsyncs = size(log), 0
            self.operate('save', 'c%02d' % index)
            fsyncs['save'].add(self.fsyncs)
            record_sizes.append(size(log) - before)
            state_sizes.append(size(state))
        for target in ('c00', 'c47', 'c10', 'c46'):
            before, self.fsyncs = size(log), 0
            self.operate('restore', target)
            fsyncs['restore'].add(self.fsyncs)
            self.assertEqual(size(log), before)
            state_sizes.append(size(state))
        # Only the generation's digits and the parent's name vary.
        self.assertLessEqual(max(state_sizes) - min(state_sizes), 16, state_sizes)
        self.assertLess(max(state_sizes), 2048)
        self.assertLessEqual(max(record_sizes) - min(record_sizes), 16, record_sizes)
        # Fence and final state publication (data and directory each), plus
        # the save's one log record.
        self.assertEqual(fsyncs, {'save': {5}, 'restore': {4}})

    def test_the_published_view_is_unchanged_for_its_readers(self):
        model, current = {}, [str(self.root / 'lower')]

        def check(result=None):
            seen = self.operate('inspect')
            self.assertEqual(list(seen), ['schema_version', 'label', 'durability', 'root', 'mount', 'upper',
                                          'work', 'lowers', 'checkpoints', 'pending', 'kernel_release'])
            self.assertEqual(seen['checkpoints'], model)
            self.assertEqual(list(seen['checkpoints']), list(model))
            self.assertEqual(seen['lowers'], current)
            self.assertIsNone(seen['pending'])
            if result is not None:
                self.assertEqual(result['logical_points'], len(model))
                self.assertEqual(result['kernel_generation'], len(self.calls))
            return seen
        seen = check()
        mode = os.stat(self.root / 'mnt')
        metadata = dict(uid=mode.st_uid, gid=mode.st_gid, mode=mode.st_mode & 0o7777)
        for command, checkpoint in (('save', 'a'), ('save', 'b'), ('restore', 'a'), ('save', 'c'), ('save', 'd'),
                                    ('restore', 'b'), ('restore', 'd'), ('save', 'e'), ('restore', 'c')):
            upper = seen['upper']
            result = self.operate(command, checkpoint)
            operation, new_upper, tail = self.calls[-1]
            if command == 'save':
                model[checkpoint] = dict(lowers=[upper, *current], generation=len(self.calls), root_metadata=metadata)
                self.assertEqual(tail, upper)
            else:
                self.assertEqual(tail, ':'.join(model[checkpoint]['lowers']))
            current = list(model[checkpoint]['lowers'])
            seen = check(result)
            self.assertEqual((operation, seen['upper']), (command, new_upper))
        with self.assertRaisesRegex(ValueError, 'immutable'):
            self.operate('save', 'a')
        with self.assertRaisesRegex(ValueError, 'unknown'):
            self.operate('restore', 'missing')
        check()

    def test_save_and_restore_report_the_published_state_as_inspect_shows_it(self):
        # A caller needs no inspect after either: a save reports its log record
        # and its entry of inspect's checkpoints, a restore the current upper
        # and lowers; each with pending. The earlier fields are unchanged.
        fields = ['label', 'command', 'checkpoint', 'kernel_generation', 'ioctl_ns', 'operation_ns', 'durability',
                  'logical_points']
        for command, checkpoint in (('save', 'a'), ('save', 'b'), ('restore', 'a'), ('save', 'c'), ('restore', 'b'),
                                    ('save', 'd')):
            result = self.operate(command, checkpoint)
            seen = self.operate('inspect')
            added = ['record', 'view', 'pending'] if command == 'save' else ['upper', 'lowers', 'pending']
            self.assertEqual(list(result), fields + added)
            self.assertIsNone(result['pending'])
            if command == 'save':
                record = json.loads((self.root / 'checkpoints.jsonl').read_text().splitlines()[-1])
                self.assertEqual(result['record'], record)
                self.assertEqual(result['view'], seen['checkpoints'][checkpoint])
                self.assertEqual(list(result['view']), list(seen['checkpoints'][checkpoint]))
            else:
                self.assertEqual((result['upper'], result['lowers']), (seen['upper'], seen['lowers']))

    def test_a_crash_before_publication_shows_the_fenced_previous_view(self):
        self.operate('save', 'a')
        before = self.operate('inspect')
        publish = self.core.publish
        published = []

        def crash_on_final(root, state):
            published.append(dict(state))
            if len(published) == 2:
                raise OSError('crash before the final state is published')
            return publish(root, state)
        with patch.object(self.core, 'publish', side_effect=crash_on_final):
            with self.assertRaises(OSError):
                self.operate('save', 'b')
        # A record past the published length, then a torn one, are ignored.
        with (self.root / 'checkpoints.jsonl').open('ab') as log:
            log.write(b'{"id":"torn","gen')
        after = self.operate('inspect')
        self.assertEqual(after, {**before, 'pending': {'command': 'save', 'checkpoint': 'b'}})
        with self.assertRaisesRegex(ValueError, 'fenced'):
            self.operate('restore', 'a')


if __name__ == '__main__':
    unittest.main()
