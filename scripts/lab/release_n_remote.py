"""One-shot mutually authenticated loopback fixture for non-secret release-N files."""
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from release_n_send import MAX_SECONDS, remaining  # noqa: E402
from release_n_stage import (CHUNK, DIST, INPUTS, MAX_BYTES, private_directory,  # noqa: E402
                             require, same_name, stage)

HOST = '127.0.0.1'
COMMIT = b'COMMIT\n'
STORED = b'STORED\n'


def listener():
    return socket.create_server((HOST, 0), family=socket.AF_INET, backlog=1)


def claim(name, size, pin):
    require(name in INPUTS or DIST.fullmatch(name), 'unknown input name')
    require(type(size) is int and 0 < size <= MAX_BYTES, 'invalid byte count')
    require(re.fullmatch('[a-f0-9]{64}', pin), 'invalid SHA-256')
    return f'release-n/1 {name} {size} {pin}\n'.encode('ascii')


def deadline_for(timeout):
    require(type(timeout) is int and 0 < timeout <= MAX_SECONDS, 'invalid timeout')
    return time.monotonic() + timeout


@contextmanager
def authenticated(raw, identity, peer_der, deadline, *, server):
    # A single independently provisioned self-signed leaf per peer. Never
    # consult system roots or accept another certificate with the same SAN.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_verify_locations(cadata=peer_der)
    cert, key = identity
    context.load_cert_chain(cert, key, password=b'')
    raw.settimeout(remaining(deadline))
    with context.wrap_socket(raw, server_side=server, server_hostname=None if server else HOST,
                             suppress_ragged_eofs=False) as tls:
        require(tls.getpeercert(binary_form=True) == peer_der, 'wrong peer')
        yield tls


def expect(tls, marker, deadline):
    while marker:
        tls.settimeout(remaining(deadline))
        data = tls.recv(len(marker))
        require(data and marker.startswith(data), 'missing or incorrect frame')
        marker = marker[len(data):]


def write(tls, block, deadline):
    tls.settimeout(remaining(deadline))
    tls.sendall(block)


class Frame:
    """Expose exactly one length-delimited frame as the receiver's input."""

    def __init__(self, tls, size, deadline):
        self.tls, self.left, self.deadline = tls, size, deadline

    def read(self, length):
        if not self.left:
            expect(self.tls, COMMIT, self.deadline)
            return b''
        self.tls.settimeout(remaining(self.deadline))
        data = self.tls.recv(min(length, self.left))
        self.left -= len(data)
        return data


def receive_once(listener_socket, identity, client_der, directory, name, size, pin, timeout=30):
    """The receiver takes all claims and paths locally, never from the wire."""
    deadline = deadline_for(timeout)
    header = claim(name, size, pin)
    require(listener_socket.getsockname()[0] == HOST, 'loopback required')
    listener_socket.settimeout(remaining(deadline))
    raw, address = listener_socket.accept()
    with raw:
        require(address[0] == HOST, 'loopback required')
        with authenticated(raw, identity, client_der, deadline, server=True) as tls:
            write(tls, header, deadline)
            stage(Frame(tls, size, deadline), directory, name, size, pin, fixture=True)
            write(tls, STORED, deadline)


def send(port, identity, server_der, source_directory, name, size, pin, timeout=30):
    deadline = deadline_for(timeout)
    header = claim(name, size, pin)
    uid = os.geteuid()
    with private_directory(source_directory, uid) as inputs:
        flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
        with os.fdopen(os.open(name, flags, dir_fd=inputs), 'rb', buffering=0) as source:
            fd = source.fileno()
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_uid == uid and info.st_nlink == 1
                    and not info.st_mode & 0o022 and info.st_size == size, 'unsafe source or wrong size')
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
                raw.settimeout(remaining(deadline))
                raw.connect((HOST, port))
                with authenticated(raw, identity, server_der, deadline, server=False) as tls:
                    expect(tls, header, deadline)
                    digest = hashlib.sha256()
                    left = size
                    while left:
                        block = source.read(min(left, CHUNK))
                        require(block, 'short source')
                        digest.update(block)
                        write(tls, block, deadline)
                        left -= len(block)
                    require(not source.read(1) and digest.hexdigest() == pin, 'source mismatch')
                    with private_directory(source_directory, uid) as current:
                        require(os.path.samestat(os.fstat(inputs), os.fstat(current)), 'source replaced')
                        same_name(current, name, fd)
                    require(os.fstat(fd).st_ctime_ns == info.st_ctime_ns, 'source changed')
                    write(tls, COMMIT, deadline)
                    expect(tls, STORED, deadline)
