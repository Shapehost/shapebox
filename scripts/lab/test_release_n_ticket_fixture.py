"""Offline enrollment rehearsal tests. Only public synthetic inputs."""
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
import io
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

LAB = Path(__file__).resolve().parent
sys.path.insert(0, str(LAB))
import release_n_ticket_fixture as ticket  # noqa: E402
from release_n_stage import Refused  # noqa: E402
import test_release_n_lab02_install_v4 as install  # noqa: E402


class TicketTests(unittest.TestCase):
    def setUp(self):
        fixture = install.ReviewTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.plan = fixture.review()
        self.attempt = ticket.Attempt(self.plan['review_sha256'], fixture.approval['reserved_node_id'],
                                      'b' * 32, 1000, 1060, 'pending')
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.directory = self.root / 'empty'
        self.directory.mkdir(mode=0o700)
        self.now = self.enterContext(patch.object(ticket.time, 'time', return_value=1000))

    def pipe(self, payload=ticket.VECTOR, *, close=True):
        reader, writer = os.pipe()
        self.addCleanup(os.close, reader)
        if not close:
            self.addCleanup(os.close, writer)
        try:
            os.write(writer, payload)
        finally:
            if close:
                os.close(writer)
        return reader

    def run_frame(self, reader, **changes):
        return ticket.rehearse(self.plan, replace(self.attempt, **changes), str(self.directory), reader)

    def test_fragmented_frame_no_output_or_publication(self):
        read = os.read
        output = io.StringIO()
        with patch.object(ticket.os, 'read', lambda fd, n: read(fd, min(3, n))), \
                redirect_stdout(output), redirect_stderr(output):
            result = self.run_frame(self.pipe())
        self.assertEqual(result, {'scope': 'offline-enrollment-rehearsal', 'applicable': False})
        self.assertEqual(output.getvalue(), '')
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_bad_frame_is_redacted(self):
        for data in (b'', ticket.VECTOR[:-1], ticket.VECTOR + b'\n', ticket.VECTOR + b'x' * 100,
                     b'A' * 43, b'synthetic-private-detail'):
            with self.assertRaisesRegex(Refused, '^invalid fixture frame$'):
                self.run_frame(self.pipe(data))

    def test_issuer_state_ttl_and_binding_before_read(self):
        for change in ({'state': 'cancelled'}, {'state': 'consumed'}, {'issued_at': 1001},
                       {'issued_at': 900, 'expires_at': 1000}, {'expires_at': 1059},
                       {'expires_at': 4601}, {'issued_at': True}, {'ticket_id': 'invalid'},
                       {'reserved_node_id': 'd' * 32}, {'review_sha256': '0' * 64}):
            reader = self.pipe()
            with self.assertRaises(Refused):
                self.run_frame(reader, **change)
            self.assertEqual(os.read(reader, 1), ticket.VECTOR[:1])

    def test_review_changed(self):
        self.plan['approval_sha256'] = '0' * 64
        with self.assertRaisesRegex(Refused, 'review mismatch'):
            self.run_frame(self.pipe())

    def test_expiry_during_transfer(self):
        self.now.side_effect = [1059, 1060]
        with self.assertRaisesRegex(Refused, 'inactive attempt'):
            self.run_frame(self.pipe())

    def test_writer_must_close_before_deadline(self):
        with self.assertRaisesRegex(Refused, 'timed out'):
            ticket.rehearse(self.plan, self.attempt, str(self.directory), self.pipe(close=False), timeout=1)

    def test_regular_file_and_inheritable_pipe_refused(self):
        with tempfile.TemporaryFile() as f, self.assertRaises(Refused):
            self.run_frame(f.fileno())
        reader = self.pipe()
        os.set_inheritable(reader, True)
        with self.assertRaises(Refused):
            self.run_frame(reader)

    def test_precreation_and_directory_permissions(self):
        self.directory.chmod(0o750)
        with self.assertRaises(Refused):
            self.run_frame(self.pipe())
        self.directory.chmod(0o700)
        link = self.directory / 'node.ticket'
        link.symlink_to('absent')
        with self.assertRaises(Refused):
            self.run_frame(self.pipe())
        self.assertTrue(link.is_symlink())

    def test_replacement_during_transfer(self):
        check = ticket.check_pipe

        def substitute(fd, timeout):
            check(fd, timeout)
            self.directory.rename(self.root / 'original')
            self.directory.mkdir(mode=0o700)

        with patch.object(ticket, 'check_pipe', substitute), self.assertRaisesRegex(Refused, 'directory changed'):
            self.run_frame(self.pipe())
        self.assertEqual(list(self.directory.iterdir()), [])


if __name__ == '__main__':
    unittest.main()
