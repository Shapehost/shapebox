"""Offline subprocess transport tests. Run with Python 3.12 -I -B."""
import hashlib
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

LAB = Path(__file__).resolve().parent
sys.path.insert(0, str(LAB))
import release_n_send as sender  # noqa: E402
from release_n_stage import MAX_BYTES  # noqa: E402


class SendTests(unittest.TestCase):
    def setUp(self):
        base = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.inputs = base / 'inputs'
        self.stage = base / 'stage ; $HOME'
        self.inputs.mkdir(mode=0o700)
        self.stage.mkdir(mode=0o700)
        self.source = self.inputs / 'kernel'
        self.dest = self.stage / 'kernel'
        self.data = bytes(range(256)) * 8193
        self.source.write_bytes(self.data)
        self.args = dict(source_directory=str(self.inputs), directory=str(self.stage), name='kernel',
                         size=len(self.data), pin=hashlib.sha256(self.data).hexdigest(), timeout=10)

    def send(self, **overrides):
        sender.send(**(self.args | overrides))

    def test_large_cli_transfer(self):
        name = 'shapebox-v0.0.0-lab+m5.0123abcd-linux-amd64.tar.gz'
        archive = self.source.rename(self.inputs / name)
        with archive.open('ab') as stream:
            for _ in range(15):
                stream.write(self.data)
        with archive.open('rb') as stream:
            pin = hashlib.file_digest(stream, 'sha256').hexdigest()
        cmd = [sys.executable, '-I', '-B', str(LAB / 'release_n_send.py'),
               '--source-directory', str(self.inputs), '--directory', str(self.stage),
               '--name', name, '--bytes', str(archive.stat().st_size), '--sha256', pin]
        result = subprocess.run(cmd, capture_output=True, timeout=30)
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, b'', b''))
        file = self.stage / name
        self.assertEqual(list(self.stage.iterdir()), [file])
        info = file.lstat()
        self.assertEqual((info.st_uid, info.st_nlink, stat.S_IMODE(info.st_mode)), (os.geteuid(), 1, 0o600))
        with file.open('rb') as stream:
            self.assertEqual(hashlib.file_digest(stream, 'sha256').hexdigest(), pin)

    def test_android_metadata_size_limit_before_open_or_launch(self):
        with patch.object(sender, 'private_directory') as directory, patch.object(subprocess, 'Popen') as launch:
            for name in ('SHA256SUMS', 'android-profile.json'):
                with self.subTest(name=name), self.assertRaisesRegex(sender.Refused, 'invalid byte count'):
                    self.send(name=name, size=4097)
            directory.assert_not_called()
            launch.assert_not_called()

    def test_android_metadata_at_size_limit(self):
        for name in ('SHA256SUMS', 'android-profile.json'):
            with self.subTest(name=name):
                raw = b'x' * 4095 + b'\n'
                (self.inputs / name).write_bytes(raw)
                self.send(name=name, size=len(raw), pin=hashlib.sha256(raw).hexdigest())
                self.assertEqual((self.stage / name).read_bytes(), raw)

    def test_validation_before_launch(self):
        with patch.object(subprocess, 'Popen') as launch:
            for key, values in {
                'name': ['ticket', 'node.ticket', '../kernel', '--help', 'kernel; echo'],
                'size': [0, True, 1, MAX_BYTES + 1],
                'pin': ['0' * 63, 'F' * 64, '0' * 64 + '\n'],
                'timeout': [0, True, 1801],
                'source_directory': ['.', str(self.inputs) + '/..'],
                'directory': ['stage', '/'],
            }.items():
                for value in values:
                    with self.subTest(key=key, value=value), self.assertRaises(sender.Refused):
                        self.send(**{key: value})
            with patch.object(os, 'geteuid', return_value=os.geteuid() + 1), self.assertRaises(sender.Refused):
                self.send()
            self.stage.chmod(0o750)
            with self.assertRaises(sender.Refused):
                self.send()
            self.stage.chmod(0o700)
            self.source.chmod(0o666)
            with self.assertRaises(sender.Refused):
                self.send()
            original = self.source.rename(self.inputs / 'other')
            self.source.symlink_to(original)
            with self.assertRaises(OSError):
                self.send()
            self.source.unlink()
            os.mkfifo(self.source)
            with self.assertRaises(sender.Refused):
                self.send()
            launch.assert_not_called()

    def test_digest_failure_and_no_replace(self):
        with self.assertRaisesRegex(sender.Refused, 'digest'):
            self.send(pin='0' * 64)
        self.assertEqual(list(self.stage.iterdir()), [])
        self.dest.write_bytes(b'old')
        before = self.dest.lstat()
        with self.assertRaises((BrokenPipeError, sender.Refused)):
            self.send()
        self.assertTrue(os.path.samestat(before, self.dest.lstat()))
        self.assertEqual(self.dest.read_bytes(), b'old')
        self.assertEqual(list(self.stage.iterdir()), [self.dest])

    def test_partial_writes(self):
        write = os.write
        with patch.object(os, 'write', side_effect=lambda fd, data: write(fd, data[:4093])):
            self.send()
        self.assertEqual(self.dest.read_bytes(), self.data)

    def test_interruption_then_fresh_retry(self):
        write = os.write
        total = 0

        def interrupt(fd, data):
            nonlocal total
            written = write(fd, data)
            total += written
            if total >= 1 << 20:
                sender.interrupted(signal.SIGTERM, None)
            return written

        with patch.object(os, 'write', side_effect=interrupt), self.assertRaisesRegex(sender.Refused, 'interrupted'):
            self.send()
        self.assertEqual(list(self.stage.iterdir()), [])
        fresh = self.inputs.parent / 'fresh'
        fresh.mkdir(mode=0o700)
        self.send(directory=str(fresh))
        self.assertEqual((fresh / 'kernel').read_bytes(), self.data)
        self.assertEqual(list(self.stage.iterdir()), [])

    def test_receiver_death_at_publication_boundaries(self):
        # Wrap only the child process. The real sender must see a failed
        # handoff even if the full destination already exists on disk.
        child_code = """
import os, runpy, signal, stat, sys
from pathlib import Path

cut, marker = sys.argv[1:3]
sys.argv = sys.argv[3:]
link, sync = os.link, os.fsync

def stop(point):
    if cut == point:
        Path(marker).write_text(point)
        os.kill(os.getpid(), signal.SIGKILL)

def publish(*args, **kwargs):
    stop('before-link')
    link(*args, **kwargs)
    stop('after-link')

def flush(fd):
    sync(fd)
    stop('directory-sync' if stat.S_ISDIR(os.fstat(fd).st_mode) else 'file-sync')

os.link, os.fsync = publish, flush
runpy.run_path(sys.argv[0], run_name='__main__')
"""
        launch = subprocess.Popen
        for cut in ('file-sync', 'before-link', 'after-link', 'directory-sync'):
            with self.subTest(cut=cut):
                stage = self.stage / cut
                stage.mkdir(mode=0o700)
                marker = self.inputs.parent / (cut + '.marker')
                children = []

                def interrupt(command, **kwargs):
                    child = launch([*command[:3], '-c', child_code, cut, str(marker), *command[3:]], **kwargs)
                    children.append(child)
                    return child

                with patch.object(subprocess, 'Popen', side_effect=interrupt), self.assertRaisesRegex(
                        sender.Refused, 'receiver refused transfer'):
                    self.send(directory=str(stage))
                self.assertEqual([child.returncode for child in children], [-signal.SIGKILL])
                self.assertEqual(marker.read_text(), cut)

                final = stage / self.source.name
                published = cut in ('after-link', 'directory-sync')
                named = sys.platform == 'darwin' and cut != 'directory-sync'
                entries = list(stage.iterdir())
                self.assertEqual(final in entries, published)
                self.assertEqual(len(entries), int(published) + int(named))
                for entry in entries:
                    if entry != final:
                        self.assertRegex(entry.name, r'^\.incoming-[0-9a-f]{32}$')
                    info = entry.lstat()
                    self.assertTrue(stat.S_ISREG(info.st_mode))
                    self.assertEqual((info.st_uid, stat.S_IMODE(info.st_mode), info.st_nlink),
                                     (os.geteuid(), 0o600, len(entries)))
                    self.assertEqual(entry.read_bytes(), self.data)
                if len(entries) == 2:
                    self.assertTrue(entries[0].samefile(entries[1]))

                # A retry cannot overwrite or acknowledge an unconfirmed file.
                identities = {entry: entry.lstat() for entry in entries}
                if published:
                    with self.assertRaises((BrokenPipeError, sender.Refused)):
                        self.send(directory=str(stage))
                fresh = self.inputs.parent / ('retry-' + cut)
                fresh.mkdir(mode=0o700)
                self.send(directory=str(fresh))
                recovered = fresh / self.source.name
                self.assertEqual(recovered.read_bytes(), self.data)
                self.assertEqual(recovered.stat().st_nlink, 1)
                self.assertEqual(set(stage.iterdir()), set(identities))
                for entry, before in identities.items():
                    self.assertTrue(os.path.samestat(before, entry.lstat()))
                    self.assertFalse(entry.samefile(recovered))
                    self.assertEqual(entry.read_bytes(), self.data)

    def test_source_exchange(self):
        write = os.write

        def exchange(fd, data):
            if not (self.inputs / 'old').exists():
                self.source.rename(self.inputs / 'old')
                self.source.write_bytes(self.data)
            return write(fd, data)

        with patch.object(os, 'write', side_effect=exchange), self.assertRaises(sender.Refused):
            self.send()
        self.assertEqual(list(self.stage.iterdir()), [])

    def test_source_directory_exchange(self):
        write = os.write
        old = self.inputs.parent / 'old'

        def exchange(fd, data):
            if not old.exists():
                self.inputs.rename(old)
                self.inputs.mkdir(mode=0o700)
                self.source.write_bytes(self.data)
            return write(fd, data)

        with patch.object(os, 'write', side_effect=exchange), self.assertRaisesRegex(
                sender.Refused, 'source directory replaced'):
            self.send()
        self.assertEqual(list(self.stage.iterdir()), [])

    def test_stalled_pipe_times_out_and_reaps_receiver(self):
        launch = subprocess.Popen
        children = []

        def stall(*args, **kwargs):
            child = launch(*args, **kwargs)
            children.append(child)
            os.kill(child.pid, signal.SIGSTOP)
            return child

        start = time.monotonic()
        with patch.object(subprocess, 'Popen', side_effect=stall), self.assertRaisesRegex(sender.Refused, 'timed out'):
            self.send(timeout=1)
        self.assertLess(time.monotonic() - start, 8)
        self.assertEqual(children[0].returncode, -signal.SIGKILL)
        self.assertFalse(self.dest.exists())


if __name__ == '__main__':
    unittest.main()
