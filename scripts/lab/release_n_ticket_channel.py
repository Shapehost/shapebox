"""Private enrollment rehearsal over one already connected socket.

No listener, CLI, issuance, installer or artifact transport. Callers provision
each exact peer leaf, identity and approved attempt independently. The receive
side holds the verification key on a separate local descriptor.
"""
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import hmac
import ipaddress
import os
import re
import socket
import ssl
import stat
import sys
import time

from release_n_stage import Refused, private_directory, require
from release_n_ticket_fixture import check_attempt
from release_n_ticket_pending import FRAME_SIZE, _header, read_pipe, seal, stage_pending


PROTOCOL = 'shapebox-enrollment-pending/2'
TICKET_SIZE = 43
COMMIT = b'finish-pending-v2'
READY = b'ready-for-end-v2'


@dataclass(frozen=True)
class ChannelApproval:
    """Independently approved for this review and attempt on both peers."""
    service_plan_sha256: str
    sender_sha256: str
    receiver_sha256: str

    def pins(self):
        values = (self.service_plan_sha256, self.sender_sha256, self.receiver_sha256)
        require(all(type(pin) is str and re.fullmatch('[0-9a-f]{64}', pin) for pin in values)
                and self.sender_sha256 != self.receiver_sha256, 'invalid enrollment approval')
        return bytes.fromhex(''.join(values))

    def derive(self, key):
        require(isinstance(key, (bytes, bytearray)) and len(key) == 32, 'invalid channel key')
        return bytearray(hmac.digest(key, b'shapebox-enrollment-pending/2\0' + self.pins(), 'sha256'))


def seal_channel(attempt, approval, ticket, key):
    """The issuer seals the existing attempt header under a scope-specific key."""
    scoped = approval.derive(key)
    try:
        return seal(attempt, ticket, scoped)
    finally:
        scoped[:] = bytes(len(scoped))


def _left(deadline):
    remaining = deadline - time.monotonic()
    require(remaining > 0, 'enrollment channel timeout')
    return remaining


def _binding(plan, attempt, approval):
    check_attempt(plan, attempt, time.time())
    return _header(attempt)[8:] + approval.pins()


@contextmanager
def _identity_file(path, *, certificate_pin=None):
    # Load through the open descriptor, never by reopening the supplied name.
    parent, leaf = os.path.split(os.fspath(path))
    uid = os.geteuid()
    with private_directory(parent, uid) as directory:
        fd = os.open(leaf, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=directory)
        try:
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_uid == uid and info.st_nlink == 1
                    and stat.S_IMODE(info.st_mode) in ((0o600, 0o644) if certificate_pin else (0o600,))
                    and 0 < info.st_size <= 65536, 'unsafe channel identity')
            if certificate_pin:
                pem = os.pread(fd, info.st_size, 0)
                try:
                    der = ssl.PEM_cert_to_DER_cert(pem.decode('ascii'))
                except ValueError:
                    raise Refused('invalid channel certificate') from None
                require(ssl.DER_cert_to_PEM_cert(der).encode('ascii') == pem and
                        hashlib.sha256(der).hexdigest() == certificate_pin, 'wrong channel certificate')
            yield f'/proc/self/fd/{fd}' if sys.platform == 'linux' else f'/dev/fd/{fd}'
        finally:
            os.close(fd)


@contextmanager
def _channel(raw, identity, peer_der, approval, timeout, *, server, host=None):
    # A new context for each attempt, no system roots, SSLKEYLOGFILE or PSKs.
    with raw:
        require(type(approval) is ChannelApproval, 'missing channel approval')
        approval.pins()
        peer = approval.sender_sha256 if server else approval.receiver_sha256
        require(type(peer_der) is bytes and hashlib.sha256(peer_der).hexdigest() == peer,
                'unapproved enrollment peer')
        require(type(timeout) is int and 1 <= timeout <= 30, 'invalid channel timeout')
        deadline = time.monotonic() + timeout
        require(raw.family in (socket.AF_INET, socket.AF_INET6) and raw.type == socket.SOCK_STREAM,
                'expected connected TCP socket')
        if not server:
            require(type(host) is str and ipaddress.ip_address(raw.getpeername()[0]) ==
                    ipaddress.ip_address(host), 'wrong enrollment address')
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.verify_mode = ssl.CERT_REQUIRED
        if server:
            ctx.num_tickets = 0
        ctx.set_alpn_protocols([PROTOCOL])
        ctx.load_verify_locations(cadata=peer_der)
        cert, key = identity
        own = approval.receiver_sha256 if server else approval.sender_sha256
        with _identity_file(cert, certificate_pin=own) as leaf, _identity_file(key) as private:
            ctx.load_cert_chain(leaf, private, password=b'')
        raw.settimeout(_left(deadline))
        with ctx.wrap_socket(raw, server_side=server, server_hostname=host,
                             suppress_ragged_eofs=False) as tls:
            require(tls.getpeercert(binary_form=True) == peer_der and
                    tls.selected_alpn_protocol() == PROTOCOL, 'wrong enrollment peer or protocol')
            yield tls, deadline


def _write(tls, data, deadline):
    tls.settimeout(_left(deadline))
    tls.sendall(data)


def _read(tls, size, deadline):
    data = bytearray(size)
    view = memoryview(data)
    try:
        while view:
            tls.settimeout(_left(deadline))
            count = tls.recv_into(view)
            require(count, 'short enrollment frame')
            view = view[count:]
        return data
    except BaseException:
        data[:] = bytes(size)
        raise


def _expect(tls, data, deadline):
    block = _read(tls, len(data), deadline)
    try:
        require(block == data, 'wrong enrollment binding or marker')
    finally:
        block[:] = bytes(len(block))


def _finish(tls, deadline):
    # A TLS close_notify in each direction is part of the application protocol.
    # An ordinary socket close, including any rejection, MUST fail unwrap().
    tls.settimeout(_left(deadline))
    tls.unwrap().close()
    _left(deadline)


@contextmanager
def _pipe(data):
    # These fixed frames are smaller than POSIX's minimum PIPE_BUF.
    reader, writer = os.pipe()
    try:
        try:
            require(os.write(writer, data) == len(data), 'short private pipe write')
        finally:
            os.close(writer)
        yield reader
    finally:
        os.close(reader)


def send(raw, identity, peer_der, host, plan, attempt, ticket_fd, frame_fd, *, approval, timeout=5):
    """Consume the socket. Caller owns the private pipe descriptors."""
    with _channel(raw, identity, peer_der, approval, timeout, server=False, host=host) as (tls, deadline):
        binding = _binding(plan, attempt, approval)
        _expect(tls, binding, deadline)
        # No private input is read until both peers and the review agree.
        ticket = read_pipe(ticket_fd, TICKET_SIZE, deadline)
        try:
            frame = read_pipe(frame_fd, FRAME_SIZE, deadline)
            try:
                require(_binding(plan, attempt, approval) == binding, 'changed enrollment attempt')
                # The sender has no MAC key, but it can detect a misrouted
                # attempt before sending any credential to this receiver.
                require(frame.startswith(_header(attempt)), 'wrong enrollment header')
                _write(tls, ticket, deadline)
                _write(tls, frame, deadline)
                _write(tls, COMMIT, deadline)
            finally:
                frame[:] = bytes(len(frame))
        finally:
            ticket[:] = bytes(len(ticket))
        _expect(tls, READY, deadline)
        _finish(tls, deadline)


def receive(raw, identity, peer_der, plan, attempt, directory, journal, key_fd, *, approval, timeout=5):
    """Stage then retire the pending inode before acknowledging. Never redeem."""
    with _channel(raw, identity, peer_der, approval, timeout, server=True) as (tls, deadline):
        binding = _binding(plan, attempt, approval)
        _write(tls, binding, deadline)
        ticket = _read(tls, TICKET_SIZE, deadline)
        try:
            frame = _read(tls, FRAME_SIZE, deadline)
            try:
                _expect(tls, COMMIT, deadline)
                _write(tls, READY, deadline)
                tls.settimeout(_left(deadline))
                require(tls.recv(1) == b'', 'extra enrollment bytes')
                require(_binding(plan, attempt, approval) == binding, 'changed enrollment attempt')
                key = read_pipe(key_fd, 32, deadline)
                try:
                    scoped = approval.derive(key)
                finally:
                    key[:] = bytes(len(key))
                try:
                    with _pipe(ticket) as ticket_fd, _pipe(frame) as frame_fd, _pipe(scoped) as local:
                        with stage_pending(directory, journal, attempt, ticket_fd, frame_fd, local,
                                           timeout=_left(deadline)):
                            _left(deadline)
                finally:
                    scoped[:] = bytes(len(scoped))
            finally:
                frame[:] = bytes(len(frame))
        finally:
            ticket[:] = bytes(len(ticket))
        require(_binding(plan, attempt, approval) == binding, 'changed enrollment attempt')
        _finish(tls, deadline)
