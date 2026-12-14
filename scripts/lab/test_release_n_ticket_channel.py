"""Loopback-only private channel rehearsals, using synthetic inputs exclusively."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, redirect_stdout, redirect_stderr
from dataclasses import replace
import hashlib
import io
import os
from pathlib import Path
import socket
import ssl
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_n_ticket_channel as channel  # noqa: E402
import release_n_ticket_pending as pending  # noqa: E402
from release_n_stage import Refused  # noqa: E402
from release_n_ticket_fixture import Attempt, VECTOR  # noqa: E402
import test_release_n_lab02_install_v4 as install  # noqa: E402
from test_release_n_remote import certificate  # noqa: E402

HOST = '127.0.0.1'
ERRORS = (OSError, Refused)


class PrivateChannelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        keys = Path(cls.enterClassContext(tempfile.TemporaryDirectory())).resolve()
        cls.server, cls.server_der = certificate(keys, 'private-receiver')
        cls.client, cls.client_der = certificate(keys, 'private-sender')
        cls.other, _ = certificate(keys, 'unapproved')
        cls.wrong_ip, cls.wrong_ip_der = certificate(keys, 'wrong-address', '127.0.0.2')

    def setUp(self):
        review = install.ReviewTests()
        self.addCleanup(review.doCleanups)
        review.setUp()
        self.plan = review.review()
        now = int(time.time())
        self.attempt = Attempt(self.plan['review_sha256'], review.approval['reserved_node_id'],
                               'b' * 32, now, now + 120, 'pending')
        self.key = os.urandom(32)
        self.approval = channel.ChannelApproval('a' * 64, hashlib.sha256(self.client_der).hexdigest(),
                                                hashlib.sha256(self.server_der).hexdigest())
        self.frame = channel.seal_channel(self.attempt, self.approval, VECTOR, self.key)
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.directory, self.journal = root / 'pending', root / 'journal'
        for path in (self.directory, self.journal):
            path.mkdir(mode=0o700)
        # Match the pending-file fixture on unprivileged Linux CI. Keep
        # the real staging operations and check ownership against this UID.
        if sys.platform != 'linux' or os.geteuid() != 0:
            self.enterContext(patch.object(pending, '_platform_uid', return_value=os.geteuid()))

    @contextmanager
    def peer(self, *, accepted=False, **changes):
        with socket.create_server((HOST, 0), backlog=1) as listener, \
                socket.create_connection(listener.getsockname(), timeout=5) as raw, \
                listener.accept()[0] as incoming, channel._pipe(self.key) as key_fd, \
                ThreadPoolExecutor(max_workers=1) as executor:
            args = dict(approval=self.approval, identity=self.server, peer_der=self.client_der, plan=self.plan,
                        attempt=self.attempt, directory=str(self.directory), journal=str(self.journal),
                        key_fd=key_fd)
            task = executor.submit(channel.receive, incoming, **(args | changes))
            yield raw
            if accepted:
                task.result(timeout=7)
            else:
                with self.assertRaises(ERRORS):
                    task.result(timeout=7)
        self.assertFalse(any(self.directory.iterdir()))

    def send(self, raw, *, payload=VECTOR, frame=None, **changes):
        with channel._pipe(payload) as data, channel._pipe(self.frame if frame is None else frame) as tag:
            args = dict(approval=self.approval, identity=self.client, peer_der=self.server_der, host=HOST,
                        plan=self.plan, attempt=self.attempt, ticket_fd=data, frame_fd=tag)
            channel.send(raw, **(args | changes))

    def test_completion_and_replay(self):
        output = io.StringIO()
        with redirect_stdout(output), redirect_stderr(output):
            with self.peer(accepted=True) as raw:
                self.send(raw)
            with self.peer() as raw, self.assertRaises(ERRORS):
                self.send(raw)
        self.assertFalse(output.getvalue())
        record = (self.journal / 'attempt.log').read_bytes()
        self.assertTrue(record == b'v1 ' + self.attempt.ticket_id.encode() + b' prepared\npending\nremoved\n')

    def test_peer_pins_address_and_binding_before_pipe_read(self):
        wrong_ip = replace(self.approval, receiver_sha256=hashlib.sha256(self.wrong_ip_der).hexdigest())
        for server, client in [({'identity': self.other}, {}),
                               ({}, {'identity': self.other}),
                               ({'identity': self.wrong_ip, 'approval': wrong_ip},
                                {'peer_der': self.wrong_ip_der, 'approval': wrong_ip}),
                               ({'approval': replace(self.approval, service_plan_sha256='e' * 64)}, {}),
                               ({}, {'approval': replace(self.approval, sender_sha256='e' * 64)}),
                               ({}, {'approval': replace(self.approval, receiver_sha256='e' * 64)}),
                               ({}, {'approval': replace(self.approval, service_plan_sha256='A' * 64)}),
                               ({'attempt': replace(self.attempt, ticket_id='c' * 32)}, {}),
                               ({}, {'attempt': replace(self.attempt, state='consumed')}),
                               ({'plan': self.plan | {'approval_sha256': '0' * 64}}, {})]:
            with channel._pipe(VECTOR) as data, self.peer(**server) as raw:
                with self.assertRaises(ERRORS):
                    self.send(raw, ticket_fd=data, **client)
                self.assertTrue(os.read(data, 1))
        self.assertFalse(any(self.journal.iterdir()))

    def test_sender_refuses_misrouted_frame_before_writing_ticket(self):
        other = replace(self.attempt, reserved_node_id='d' * 32)
        frame = channel.seal_channel(other, self.approval, VECTOR, self.key)
        writes = []
        write = channel._write

        def observe(tls, data, deadline):
            if not tls.server_side:
                writes.append(len(data))
            write(tls, data, deadline)

        with patch.object(channel, '_write', observe), self.peer() as raw, self.assertRaises(Refused):
            self.send(raw, frame=frame)
        self.assertEqual(writes, [])
        self.assertFalse(any(self.journal.iterdir()))

    def test_scope_vector(self):
        # Shared with TestPendingRegistrationChannelVector in serviceinstall.
        approval = channel.ChannelApproval('a' * 64, 'b' * 64, 'c' * 64)
        self.assertEqual(approval.derive(bytes(range(32))).hex(),
                         'cb6662780aad1a7057e4f5b5a8a03f2a4efed006b9eb8b7d405b2712f8d79db6')
        self.assertEqual(len(channel._binding(self.plan, self.attempt, approval)), 176)
        with self.assertRaises(Refused):
            replace(approval, sender_sha256=approval.receiver_sha256).pins()

    def test_authenticated_attempt_cannot_change_approval(self):
        # Both endpoints agree with each other. The sealing authority did
        # not approve that service plan or those ordered TLS identities.
        other = replace(self.approval, service_plan_sha256='d' * 64)
        reversed_peers = replace(self.approval, sender_sha256=self.approval.receiver_sha256,
                                 receiver_sha256=self.approval.sender_sha256)
        for frame in (pending.seal(self.attempt, VECTOR, self.key),
                      channel.seal_channel(self.attempt, other, VECTOR, self.key),
                      channel.seal_channel(self.attempt, reversed_peers, VECTOR, self.key)):
            with self.peer() as raw, self.assertRaises(ERRORS):
                self.send(raw, frame=frame)
        self.assertFalse(any(self.journal.iterdir()))

    def test_private_identity_files(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        (cert, key), der = certificate(root, 'test')
        pin = hashlib.sha256(der).hexdigest()
        with self.assertRaises(Refused), channel._identity_file(cert, certificate_pin='0' * 64):
            self.fail('accepted substitute certificate')
        key.chmod(0o644)
        with self.assertRaises(Refused), channel._identity_file(key):
            self.fail('accepted exposed private key')
        key.chmod(0o600)
        link = root / 'alias'
        link.symlink_to(key)
        with self.assertRaises(ERRORS), channel._identity_file(link):
            self.fail('accepted symbolic link')
        link.unlink()
        link.hardlink_to(key)
        with self.assertRaises(Refused), channel._identity_file(key):
            self.fail('accepted hardlinked private key')
        root.chmod(0o755)
        with self.assertRaises(Refused), channel._identity_file(cert, certificate_pin=pin):
            self.fail('accepted shared directory')

    def test_private_pipe_lengths_and_authentication(self):
        for payload, frame in [(VECTOR[:-1], self.frame), (VECTOR + b'X', self.frame),
                               (VECTOR, self.frame[:-1]), (VECTOR, self.frame + b'X'),
                               (b'A' * 43, self.frame), (VECTOR, bytes(len(self.frame)))]:
            with self.peer() as raw, self.assertRaises(ERRORS):
                self.send(raw, payload=payload, frame=frame)
        self.assertFalse(any(self.journal.iterdir()))

    def test_interruption_trailing_bytes_and_bad_commit(self):
        for suffix in (b'', b'X' + channel.COMMIT, channel.COMMIT, channel.COMMIT + b'X'):
            with self.peer() as raw, channel._channel(raw, self.client, self.server_der, self.approval, 5,
                                                      server=False, host=HOST) as (tls, deadline):
                channel._expect(tls, channel._binding(self.plan, self.attempt, self.approval), deadline)
                channel._write(tls, VECTOR + self.frame + suffix, deadline)
                if suffix.startswith(channel.COMMIT):
                    channel._expect(tls, channel.READY, deadline)
                    if suffix != channel.COMMIT:
                        with self.assertRaises(ERRORS):
                            channel._finish(tls, deadline)
                # No unwrap means no authenticated completion.
        self.assertFalse(any(self.journal.iterdir()))

    def test_different_application_protocol(self):
        # Even with both correct keys, a generic TLS client gets no claim.
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_verify_locations(cadata=self.server_der)
        ctx.load_cert_chain(*self.client)
        with self.peer() as raw, ctx.wrap_socket(raw, server_hostname=HOST,
                                                  suppress_ragged_eofs=False) as tls:
            with self.assertRaises(OSError):
                tls.recv(1)
        self.assertFalse(any(self.journal.iterdir()))

    def test_expiry_before_authenticated_end(self):
        with self.peer() as raw, channel._channel(raw, self.client, self.server_der, self.approval, 5,
                                                  server=False, host=HOST) as (tls, deadline):
            channel._expect(tls, channel._binding(self.plan, self.attempt, self.approval), deadline)
            channel._write(tls, VECTOR + self.frame + channel.COMMIT, deadline)
            channel._expect(tls, channel.READY, deadline)
            with patch.object(time, 'time', return_value=self.attempt.expires_at), self.assertRaises(ERRORS):
                channel._finish(tls, deadline)
        self.assertFalse(any(self.journal.iterdir()))

    def test_loss_of_final_acknowledgement(self):
        finish = channel._finish

        def lose_reply(tls, deadline):
            if tls.server_side:
                raise BrokenPipeError()
            finish(tls, deadline)

        with patch.object(channel, '_finish', lose_reply), self.peer() as raw, self.assertRaises(ERRORS):
            self.send(raw)
        self.assertTrue((self.journal / 'attempt.log').read_bytes().endswith(b'pending\nremoved\n'))

    def test_stalled_frame(self):
        with self.peer(timeout=1) as raw, channel._channel(raw, self.client, self.server_der, self.approval, 5,
                                                         server=False, host=HOST) as (tls, deadline):
            channel._expect(tls, channel._binding(self.plan, self.attempt, self.approval), deadline)
            channel._write(tls, b'X', deadline)
            with self.assertRaises(ERRORS):
                channel._expect(tls, channel.READY, deadline)
        self.assertFalse(any(self.journal.iterdir()))


if __name__ == '__main__':
    unittest.main()
