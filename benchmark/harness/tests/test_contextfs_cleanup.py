"""Owned ContextFS cleanup faults; no native FUSE qualification."""
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from methods.contextfs import ContextFS


class ContextFSCleanupTests(unittest.TestCase):
    def owner(self, root):
        driver = ContextFS.__new__(ContextFS)
        driver.root = root
        driver.mount = root / 'mount'
        driver.mount.mkdir()
        driver.socket_directory = root / 'control'
        driver.socket_directory.mkdir()
        info = driver.socket_directory.stat()
        driver.socket_directory_identity = (info.st_dev, info.st_ino)
        driver.socket = driver.socket_directory / 'control.sock'
        with socket.socket(socket.AF_UNIX) as control:
            control.bind(str(driver.socket))
        driver.log = (root / 'daemon.log').open('ab')
        self.addCleanup(driver.log.close)
        driver.daemon = subprocess.Popen([sys.executable, '-c', 'pass'], start_new_session=True)
        driver.daemon.wait(timeout=10)
        driver.events = Mock()
        return driver

    def test_reaped_daemon_event_failure_still_closes_log_and_socket(self):
        with tempfile.TemporaryDirectory() as temporary:
            driver = self.owner(Path(temporary))
            driver.events.emit.side_effect = OSError('closed event sink failed')
            with patch('methods.contextfs.series_receipt') as source, \
                 self.assertRaisesRegex(Exception, 'closed event sink failed') as caught:
                driver.close()
            self.assertTrue(driver.log.closed)
            self.assertFalse(driver.socket.exists())
            self.assertFalse(driver.socket_directory.exists())
            source.assert_called_once_with(driver.root, 'contextfs')
            self.assertEqual(caught.exception.runtime_cleanup['errors'],
                [dict(resource='closed event', error='closed event sink failed')])

    def test_failed_unmount_retains_live_daemon_log_and_socket(self):
        with tempfile.TemporaryDirectory() as temporary:
            driver = self.owner(Path(temporary))
            daemon = Mock(returncode=None)
            driver.daemon = daemon
            with patch('methods.contextfs.os.path.ismount', return_value=True), \
                 patch('methods.contextfs.shutil.which', return_value='/usr/bin/fusermount3'), \
                 patch('methods.contextfs.subprocess.run', side_effect=subprocess.CalledProcessError(1, 'unmount')), \
                 patch('methods.contextfs.os.killpg') as kill, \
                 self.assertRaises(subprocess.CalledProcessError):
                driver.close()
            kill.assert_not_called()
            daemon.poll.assert_not_called()
            self.assertFalse(driver.log.closed)
            self.assertTrue(driver.socket.exists())
            driver.events.emit.assert_not_called()

    def test_reaped_daemon_keeps_all_independent_cleanup_errors(self):
        with tempfile.TemporaryDirectory() as temporary:
            driver = self.owner(Path(temporary))
            driver.events.emit.side_effect = OSError('closed event sink failed')
            with patch('methods.contextfs.series_receipt', side_effect=RuntimeError('source changed')), \
                 self.assertRaises(RuntimeError) as caught:
                driver.close()
            self.assertEqual(caught.exception.runtime_cleanup['errors'], [
                dict(resource='closed event', error='closed event sink failed'),
                dict(resource='source receipt', error='source changed')])
            self.assertTrue(driver.log.closed)
            self.assertFalse(driver.socket_directory.exists())

    def test_success_preserves_unmount_reap_event_order_and_operation_counts(self):
        with tempfile.TemporaryDirectory() as temporary:
            driver = self.owner(Path(temporary)); calls = []
            class Daemon:
                pid, returncode = 123, 0
                def poll(self): calls.append('poll'); return None
                def wait(self, timeout): calls.append(('wait', timeout))
            driver.daemon = Daemon()
            driver.events.emit.side_effect = lambda *a, **k: calls.append('event')
            with patch('methods.contextfs.os.path.ismount', return_value=True), \
                 patch('methods.contextfs.shutil.which', return_value='/usr/bin/fusermount3'), \
                 patch('methods.contextfs.subprocess.run', side_effect=lambda *a, **k: calls.append('unmount')) as unmount, \
                 patch('methods.contextfs.os.killpg', side_effect=lambda *a: calls.append('kill')) as kill, \
                 patch('methods.contextfs.series_receipt', side_effect=lambda *a: calls.append('source')):
                driver.close()
            self.assertEqual(calls, ['unmount', 'poll', 'kill', ('wait', 10), 'event', 'source'])
            unmount.assert_called_once_with(['/usr/bin/fusermount3', '-u', str(driver.mount)],
                check=True, timeout=20, capture_output=True)
            kill.assert_called_once()
            self.assertTrue(driver.log.closed)
            self.assertFalse(driver.socket_directory.exists())


if __name__ == '__main__':
    unittest.main()
