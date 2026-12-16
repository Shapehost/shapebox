"""Loopback-only release-N transport fixtures. Run with Python 3.12 -I -B."""
from contextlib import contextmanager
import hashlib
import multiprocessing
import os
from pathlib import Path
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_n_remote as remote  # noqa: E402
from release_n_stage import Refused  # noqa: E402


def receiver(listener, args):
    os.umask(0)
    if args.pop('change_after_sync', False):
        sync = os.fsync

        def change(fd):
            sync(fd)
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                (Path(args['directory']) / args['name']).chmod(0o644)

        os.fsync = change
    if args.pop('lose_receipt', False):
        write = remote.write

        def drop_receipt(tls, block, deadline):
            if block == remote.STORED:
                raise BrokenPipeError()
            write(tls, block, deadline)

        remote.write = drop_receipt
    with listener:
        try:
            remote.receive_once(listener, **args)
        except (Refused, OSError):
            sys.exit(2)


def certificate(root, name, ip='127.0.0.1'):
    config, key, cert = (root / f'{name}.{ext}' for ext in ('cnf', 'key', 'pem'))
    config.write_text(f"""[req]
distinguished_name=dn
prompt=no
x509_extensions=leaf
[dn]
CN={name}
[leaf]
basicConstraints=critical,CA:FALSE
subjectAltName=IP:{ip}
""")
    subprocess.run([shutil.which('openssl'), 'req', '-new', '-x509', '-nodes', '-days', '1',
                    '-newkey', 'rsa:2048', '-config', config, '-keyout', key, '-out', cert],
                   check=True, capture_output=True, timeout=15)
    key.chmod(0o600)
    return (cert, key), ssl.PEM_cert_to_DER_cert(cert.read_text())


class ClaimTests(unittest.TestCase):
    def test_android_metadata_claim_limits(self):
        pin = 'a' * 64
        for name in ('SHA256SUMS', 'android-profile.json'):
            for size in (1, 4096):
                self.assertEqual(remote.claim(name, size, pin), f'release-n/1 {name} {size} {pin}\n'.encode())
            for size in (True, 1.0, 0, 4097):
                with self.subTest(name=name, size=size), self.assertRaisesRegex(Refused, 'invalid byte count'):
                    remote.claim(name, size, pin)
            with self.assertRaisesRegex(Refused, 'invalid SHA-256'):
                remote.claim(name, 1, pin.upper())
            with self.assertRaisesRegex(Refused, 'unknown input name'):
                remote.claim(name + '.bak', 1, pin)

    def test_disk_claim_retains_eight_gib_limit(self):
        pin = 'b' * 64
        self.assertEqual(remote.claim('data_disk', 8 << 30, pin), f'release-n/1 data_disk 8589934592 {pin}\n'.encode())
        with self.assertRaisesRegex(Refused, 'invalid byte count'):
            remote.claim('data_disk', (8 << 30) + 1, pin)


class RemoteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        keys = Path(cls.enterClassContext(tempfile.TemporaryDirectory())).resolve()
        cls.server, cls.server_der = certificate(keys, 'receiver')
        cls.client, cls.client_der = certificate(keys, 'sender')
        cls.other, cls.other_der = certificate(keys, 'replacement')
        cls.wrong_ip, cls.wrong_ip_der = certificate(keys, 'wrong-ip', '127.0.0.2')

    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.inputs = self.base / 'source'
        self.stage = self.base / 'stage ; $HOME'
        self.inputs.mkdir(mode=0o700)
        self.stage.mkdir(mode=0o700)
        self.source = self.inputs / 'kernel'
        self.dest = self.stage / 'kernel'
        self.source.write_bytes(bytes(range(256)) * 8193)
        self.update_claim()

    def update_claim(self):
        with self.source.open('rb') as stream:
            pin = hashlib.file_digest(stream, 'sha256').hexdigest()
        self.claim = dict(name='kernel', size=self.source.stat().st_size, pin=pin)

    @contextmanager
    def attempt(self, *, success=False, **overrides):
        args = dict(identity=self.server, client_der=self.client_der, directory=str(self.stage),
                    timeout=10, **self.claim) | overrides
        with remote.listener() as listener:
            port = listener.getsockname()[1]
            child = multiprocessing.get_context('spawn').Process(target=receiver, args=(listener, args))
            child.start()
        try:
            yield port
        finally:
            child.join(12)
            if child.is_alive():
                child.kill()
                child.join()
            self.assertEqual(child.exitcode, 0 if success else 2)
            child.close()

    def send(self, port, **overrides):
        args = dict(identity=self.client, server_der=self.server_der, source_directory=str(self.inputs),
                    timeout=10, **self.claim)
        remote.send(port, **(args | overrides))

    def test_large_transfer_and_no_replacement(self):
        with self.source.open('ab') as stream:
            for _ in range(32):
                stream.write(b'x' * (1 << 20))
        self.update_claim()
        with self.attempt(success=True) as port:
            self.send(port)
        info = self.dest.lstat()
        self.assertEqual((info.st_uid, info.st_nlink, stat.S_IMODE(info.st_mode)), (os.geteuid(), 1, 0o600))
        with self.dest.open('rb') as stream:
            self.assertEqual(hashlib.file_digest(stream, 'sha256').hexdigest(), self.claim['pin'])
        with self.attempt() as port, self.assertRaises((Refused, OSError)):
            self.send(port)
        self.assertTrue(os.path.samestat(info, self.dest.lstat()))
        self.assertEqual(list(self.stage.iterdir()), [self.dest])

    def test_pins_and_host_binding(self):
        for server, client in [
            ({'identity': self.other}, {}),
            ({}, {'identity': self.other}),
            ({'identity': self.wrong_ip}, {'server_der': self.wrong_ip_der}),
        ]:
            with self.subTest(server=server, client=client), self.attempt(**server) as port:
                with self.assertRaises((Refused, OSError)):
                    self.send(port, **client)
            self.assertEqual(list(self.stage.iterdir()), [])

    def test_claim_disagreement_and_unsafe_stage(self):
        with self.attempt(name='rootfs') as port, self.assertRaises(Refused):
            self.send(port)
        self.stage.chmod(0o750)
        with self.attempt() as port, self.assertRaises((Refused, OSError)):
            self.send(port)
        self.assertEqual(list(self.stage.iterdir()), [])

    def test_interruption_and_fresh_retry(self):
        for length in (8192, self.claim['size']):
            with self.attempt() as port, socket.create_connection((remote.HOST, port), timeout=5) as raw:
                deadline = remote.deadline_for(5)
                with remote.authenticated(raw, self.client, self.server_der, deadline, server=False) as tls:
                    remote.expect(tls, remote.claim(**self.claim), deadline)
                    tls.sendall(self.source.read_bytes()[:length])
            self.assertEqual(list(self.stage.iterdir()), [])
        self.stage = self.base / 'fresh'
        self.stage.mkdir(mode=0o700)
        with self.attempt(success=True) as port:
            self.send(port)
        self.assertEqual((self.stage / 'kernel').read_bytes(), self.source.read_bytes())

    def test_corruption_and_bad_completion(self):
        for corrupt in (True, False):
            with self.attempt() as port, socket.create_connection((remote.HOST, port), timeout=5) as raw:
                deadline = remote.deadline_for(5)
                with remote.authenticated(raw, self.client, self.server_der, deadline, server=False) as tls:
                    remote.expect(tls, remote.claim(**self.claim), deadline)
                    data = bytearray(self.source.read_bytes())
                    if corrupt:
                        data[0] ^= 1
                    tls.sendall(data + (remote.COMMIT if corrupt else b'X' + remote.COMMIT))
            self.assertEqual(list(self.stage.iterdir()), [])

    def test_stalled_frame(self):
        with self.attempt(timeout=2) as port, socket.create_connection((remote.HOST, port), timeout=5) as raw:
            deadline = remote.deadline_for(5)
            with remote.authenticated(raw, self.client, self.server_der, deadline, server=False) as tls:
                remote.expect(tls, remote.claim(**self.claim), deadline)
                tls.sendall(b'x')
                with self.assertRaises((Refused, ssl.SSLEOFError, ConnectionResetError)):
                    remote.expect(tls, remote.STORED, deadline)
        self.assertEqual(list(self.stage.iterdir()), [])

    def test_lost_receipt_is_not_success(self):
        with self.attempt(lose_receipt=True) as port, self.assertRaises((Refused, OSError)):
            self.send(port)
        self.assertEqual(list(self.stage.iterdir()), [self.dest])
        self.assertEqual(self.dest.read_bytes(), self.source.read_bytes())

    def test_change_during_directory_sync_withholds_receipt(self):
        with self.attempt(change_after_sync=True) as port, self.assertRaises((Refused, OSError)):
            self.send(port)
        self.assertEqual(stat.S_IMODE(self.dest.stat().st_mode), 0o644)
        self.assertEqual(self.dest.read_bytes(), self.source.read_bytes())

    def test_refuse_before_connect(self):
        with patch.object(socket, 'socket') as connect:
            for name in ('ticket', 'node.ticket', '../kernel'):
                with self.assertRaises(Refused):
                    self.send(1, name=name)
            with patch.object(os, 'geteuid', return_value=os.geteuid() + 1), self.assertRaises(Refused):
                self.send(1)
            self.source.chmod(0o666)
            with self.assertRaises(Refused):
                self.send(1)
            connect.assert_not_called()


if __name__ == '__main__':
    unittest.main()
