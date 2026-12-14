"""Offline enrollment rehearsal only. No CLI, ticket issuance, publication or apply.

Use the synthetic format 4 review, an empty private scratch directory and a
fresh os.pipe() in one test process. Never supply an issued enrollment token.
"""
import base64
from dataclasses import dataclass
import os
import re
import select
import stat
import sys
import time

import release_n_lab02_install_v4 as installer
from release_n_stage import private_directory, require


# Exercise the issuer's unpadded 32-byte encoding with one public test vector.
# This is the ONLY accepted payload. There is no live mode.
VECTOR = base64.urlsafe_b64encode(bytes(range(32))).rstrip(b'=')


@dataclass(frozen=True)
class Attempt:
    review_sha256: str
    reserved_node_id: str
    ticket_id: str
    issued_at: int
    expires_at: int
    state: str


def check_attempt(plan, attempt, now):
    # The caller retains the approved review digest separately. It covers the
    # approval pin (including the same-boot target) and the installer layout.
    body = dict(plan)
    pin = body.pop('review_sha256', None)
    require(pin == attempt.review_sha256 == installer.digest(installer.build.record_text(body).encode())
            and body.get('scope') == 'offline-fresh-install-review' and body.get('applicable') is False,
            'review mismatch')
    node = body.get('node')
    require(isinstance(node, dict) and node.get('ticket_file') == installer.INPUT + '/ticket'
            and node.get('ticket_credential') == '/run/credentials/shapebox-node.service/ticket'
            and node.get('expected_node_id') == attempt.reserved_node_id,
            'installer enrollment mismatch')
    for value in (attempt.reserved_node_id, attempt.ticket_id):
        require(isinstance(value, str) and re.fullmatch('[0-9a-f]{32}', value), 'invalid reservation')
    require(attempt.state == 'pending'
            and type(attempt.issued_at) is int and type(attempt.expires_at) is int
            and 60 <= attempt.expires_at - attempt.issued_at <= 3600
            and attempt.issued_at <= now < attempt.expires_at, 'inactive attempt')


def check_pipe(fd, timeout):
    info = os.fstat(fd)
    # Linux pipefs can report a link count of one for an anonymous pipe.
    anonymous = ((sys.platform == 'darwin' and info.st_nlink == 0) or
                 (sys.platform == 'linux' and os.readlink(f'/proc/self/fd/{fd}') == f'pipe:[{info.st_ino}]'))
    require(anonymous and stat.S_ISFIFO(info.st_mode) and info.st_uid == os.geteuid()
            and not os.get_inheritable(fd), 'expected a private fixture pipe')
    require(type(timeout) is int and 1 <= timeout <= 30, 'invalid fixture deadline')
    deadline = time.monotonic() + timeout
    payload = bytearray()
    while len(payload) <= len(VECTOR):
        left = deadline - time.monotonic()
        require(left > 0 and select.select([fd], [], [], left)[0], 'fixture pipe timed out')
        block = os.read(fd, len(VECTOR) + 1 - len(payload))
        if not block:
            break
        payload.extend(block)
    require(time.monotonic() < deadline and payload == VECTOR, 'invalid fixture frame')


def empty(directory):
    with os.scandir(directory) as entries:
        return next(entries, None) is None


def rehearse(plan, attempt, directory, fd, *, timeout=5):
    """Validate one frame without writing it. Caller owns the sole reader."""
    uid = os.geteuid()
    with private_directory(directory, uid) as original:
        require(empty(original), 'fixture directory occupied')
        check_attempt(plan, attempt, time.time())
        check_pipe(fd, timeout)
        with private_directory(directory, uid) as current:
            require(os.path.samestat(os.fstat(original), os.fstat(current))
                    and empty(current), 'fixture directory changed')
        check_attempt(plan, attempt, time.time())
    return {'scope': 'offline-enrollment-rehearsal', 'applicable': False}
