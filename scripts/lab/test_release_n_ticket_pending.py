"""Private, disposable, offline staging tests. No issued credentials."""
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
import io
import os
from pathlib import Path
import secrets
import stat
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_n_ticket_pending as pending  # noqa: E402
from release_n_stage import Refused  # noqa: E402


class PendingTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.target, self.logdir = root / 'pending', root / 'journal'
        for directory in (self.target, self.logdir):
            directory.mkdir(mode=0o700)
        self.file = self.target / 'ticket.pending'
        self.log = self.logdir / 'attempt.log'
        self.attempt = pending.Attempt('a' * 64, 'b' * 32, 'c' * 32, 1000, 1100, 'pending')
        self.payload = secrets.token_urlsafe(32).encode()
        self.key = secrets.token_bytes(32)
        self.now = self.enterContext(patch.object(time, 'time', return_value=1010))
        self.frame = pending.seal(self.attempt, self.payload, self.key)
        if sys.platform != 'linux' or os.geteuid() != 0:
            self.guard = self.enterContext(patch.object(pending, '_platform_uid', return_value=os.geteuid()))

    def pipe(self, data, close=True):
        reader, writer = os.pipe()
        self.addCleanup(os.close, reader)
        try:
            os.write(writer, data)
        finally:
            if close:
                os.close(writer)
            else:
                self.addCleanup(os.close, writer)
        return reader

    def stage(self, **args):
        defaults = dict(directory=str(self.target), journal=str(self.logdir), attempt=self.attempt,
                        ticket_fd=self.pipe(self.payload), frame_fd=self.pipe(self.frame),
                        key_fd=self.pipe(self.key))
        return pending.stage_pending(**(defaults | args))

    def refuse(self, error=Refused, **args):
        with self.assertRaises(error), self.stage(**args):
            self.fail('unexpected publication')

    def test_fragmentation_private_lifecycle_no_output_replay(self):
        output = io.StringIO()
        write, readv = os.write, os.readv
        stage = self.stage()
        with redirect_stdout(output), redirect_stderr(output), \
                patch.object(os, 'write', lambda fd, data: write(fd, data[:3])), \
                patch.object(os, 'readv', lambda fd, views: readv(fd, [views[0][:4]])
                             if stat.S_ISFIFO(os.fstat(fd).st_mode) else readv(fd, views)), stage:
            self.assertTrue(self.file.read_bytes() == self.payload)
            self.assertFalse((self.target / 'ticket').exists())
            for path in (self.file, self.log):
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                self.assertEqual(path.stat().st_uid, os.geteuid())
                if sys.platform == 'linux':
                    self.assertEqual(path.stat().st_nlink, 1)
            self.assertTrue(self.log.read_bytes().endswith(b' prepared\npending\n'))
        self.assertFalse(output.getvalue())
        self.assertFalse(list(self.target.iterdir()))
        self.assertTrue(self.log.read_bytes() == b'v1 ' + b'c' * 32 + b' prepared\npending\nremoved\n')
        self.refuse()

    def test_fixed_frame_no_disclosure(self):
        output = io.StringIO()
        with redirect_stdout(output), redirect_stderr(output):
            for name, value in (('ticket_fd', self.payload), ('frame_fd', self.frame), ('key_fd', self.key)):
                for altered in (value[:-1], value + b'x', bytes([value[0] ^ 1]) + value[1:]):
                    with self.assertRaisesRegex(Refused, '^(invalid frame|authentication failed)$'), \
                            self.stage(**{name: self.pipe(altered)}):
                        self.fail('invalid frame accepted')
        self.assertFalse(output.getvalue())
        self.assertFalse(self.log.exists())
        self.assertFalse(list(self.target.iterdir()))

    def test_all_authenticated_fields_and_pending_window(self):
        for field, value in (('review_sha256', 'd' * 64), ('ticket_id', 'e' * 32),
                             ('reserved_node_id', 'f' * 32), ('issued_at', 999), ('expires_at', 1101),
                             ('state', 'used'), ('issued_at', True), ('issued_at', 1011),
                             ('expires_at', 1059), ('expires_at', 4601), ('ticket_id', 'c' * 33)):
            self.refuse(attempt=replace(self.attempt, **{field: value}))
        self.assertFalse(self.log.exists())
        with self.assertRaises(Refused):
            pending.seal(self.attempt, self.payload[:-1] + b'B', self.key)

    def test_deadline_and_private_descriptor(self):
        self.refuse(ticket_fd=self.pipe(self.payload, close=False), timeout=0.01)
        self.refuse(timeout=float('nan'))
        self.refuse(timeout=31)
        with tempfile.TemporaryFile() as f:
            self.refuse(key_fd=f.fileno())
        fd = self.pipe(self.payload)
        os.set_inheritable(fd, True)
        self.refuse(ticket_fd=fd)
        self.assertFalse(self.log.exists())

    def test_permissions_alias_precreation_and_replay(self):
        self.refuse(journal=str(self.target))
        for directory in (self.target, self.logdir):
            directory.chmod(0o750)
            self.refuse()
            directory.chmod(0o700)
        self.file.symlink_to('absent')
        self.refuse()
        self.assertTrue(self.file.is_symlink())
        self.file.unlink()
        self.log.write_bytes(b'v1')
        self.refuse()
        self.assertTrue(self.log.read_bytes() == b'v1')

    def test_no_replace_at_publication(self):
        link = os.link

        def race(*args, **kwargs):
            self.file.write_bytes(b'other')
            link(*args, **kwargs)

        with patch.object(os, 'link', race):
            self.refuse(FileExistsError)
        self.assertTrue(self.file.read_bytes() == b'other')
        self.assertTrue(self.log.read_bytes().endswith(b' prepared\n'))

    def test_consumer_interrupted_after_publication(self):
        with self.assertRaises(KeyboardInterrupt), self.stage():
            raise KeyboardInterrupt
        self.assertFalse(list(self.target.iterdir()))
        self.assertTrue(self.log.read_bytes().endswith(b'pending\n'))
        self.refuse()

    def test_cleanup_synced_on_interruption(self):
        sync = os.fsync
        observed = []

        def observe(fd):
            if os.path.samestat(os.fstat(fd), self.target.stat()):
                observed.append(bool(list(self.target.iterdir())))
            sync(fd)

        with patch.object(os, 'fsync', observe), self.assertRaises(KeyboardInterrupt), self.stage():
            raise KeyboardInterrupt
        self.assertEqual(observed, [True, False])
        self.assertTrue(self.log.read_bytes().endswith(b'pending\n'))
        self.refuse()

    def test_substitution_preserved_on_exit(self):
        with self.assertRaises(Refused), self.stage():
            self.file.rename(self.target / 'moved')
            self.file.write_bytes(b'other')
        self.assertTrue(self.file.read_bytes() == b'other')
        self.assertTrue(self.log.read_bytes().endswith(b'pending\n'))

    def test_extra_link_blocks_unlink(self):
        with self.assertRaises(Refused), self.stage():
            os.link(self.file, self.target / 'other')
        self.assertTrue(self.file.exists())
        self.assertTrue(self.log.read_bytes().endswith(b'pending\n'))

    def test_expiry_after_link_rolls_back(self):
        link = os.link

        def expire(*args, **kwargs):
            link(*args, **kwargs)
            self.now.return_value = 1100

        with patch.object(os, 'link', expire):
            self.refuse()
        self.assertFalse(list(self.target.iterdir()))
        self.assertTrue(self.log.exists())

    def test_journal_failure_after_link_rolls_back(self):
        write = pending._write

        def fail(fd, data):
            if data == b'pending\n':
                raise OSError
            write(fd, data)

        with patch.object(pending, '_write', fail):
            self.refuse(OSError)
        self.assertFalse(list(self.target.iterdir()))
        self.assertTrue(self.log.read_bytes().endswith(b' prepared\n'))
        self.refuse()

    def test_journal_exchange_after_link(self):
        link = os.link

        def replace_log(*args, **kwargs):
            link(*args, **kwargs)
            self.log.rename(self.logdir / 'original')
            self.log.write_bytes(b'other')

        with patch.object(os, 'link', replace_log):
            self.refuse()
        self.assertTrue(self.log.read_bytes() == b'other')
        self.assertFalse(list(self.target.iterdir()))

    def test_unrelated_entry_during_link(self):
        link = os.link
        other = self.target / 'other'

        def add_entry(*args, **kwargs):
            link(*args, **kwargs)
            other.write_bytes(b'other')

        with patch.object(os, 'link', add_entry):
            self.refuse()
        self.assertTrue(other.read_bytes() == b'other')
        self.assertFalse(self.file.exists())

    def test_directory_exchange(self):
        link = os.link

        def replace_target(*args, **kwargs):
            link(*args, **kwargs)
            self.target.rename(self.target.parent / 'old')
            self.target.mkdir(mode=0o700)
            self.file.write_bytes(b'other')

        with patch.object(os, 'link', replace_target):
            self.refuse()
        self.assertTrue(self.file.read_bytes() == b'other')
        self.assertFalse(list((self.target.parent / 'old').iterdir()))


if __name__ == '__main__':
    unittest.main()
