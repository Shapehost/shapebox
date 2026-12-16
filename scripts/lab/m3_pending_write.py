"""Host-side ordering only for a future disposable gateway drill.

No signal, process lookup, guest access or restart. The caller retains its
Popen child and supplies a deadline-aware, independently trusted guest probe.
"""
import hashlib
import json
import os
import re
import secrets
import select
import signal
import stat
import subprocess
import threading
import time


def require(condition):
    if not condition:
        raise ValueError('incomplete pending-write observation')


def validate_reply(result, challenge):
    require(type(result) is dict and result.keys() == {
        'challenge', 'guest_boot_id', 'request_sha256', 'write_id', 'state'})
    require(all(type(v) is str for v in result.values()))
    require(result['challenge'] == challenge and result['state'] == 'pty_write_pending')
    require(re.fullmatch('[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}', result['guest_boot_id']))
    require(re.fullmatch('[0-9a-f]{64}', result['request_sha256']))
    require(re.fullmatch('[0-9a-f]{32}', result['write_id']))


def record_line(value):
    """One canonical JSON line for the private observer and Go probe."""
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii') + b'\n'


def review_pair(raw, transcript, *, report_sha256, transcript_sha256, old_pid, guest_boot_id,
                request_sha256, deadline_ns):
    """Compare separately retained host and probe records. Never authorize a drill."""
    require(0 < len(raw) <= 2048 and hashlib.sha256(raw).hexdigest() == report_sha256)
    require(0 < len(transcript) <= 1024 and hashlib.sha256(transcript).hexdigest() == transcript_sha256)
    require(type(old_pid) is int and old_pid > 1 and type(deadline_ns) is int)
    try:
        report = json.loads(raw.decode('ascii'))
        require(type(report) is dict)
        times = [report[key] for key in ('started_ns', 'live_ns', 'exited_ns', 'finished_ns')]
        require(all(type(t) is int for t in times))
        started, live, exited, finished = times
        cutoff = min(deadline_ns, started + 1_000_000_000)
        require(0 <= started <= live <= exited <= finished < cutoff)
        first, second = transcript.splitlines(keepends=True)
        challenges = set()
        for line in (first, second):
            require(len(line) <= 512)
            row = json.loads(line.decode('ascii'))
            require(type(row) is dict and type(row.get('challenge')) is str)
            challenge = row['challenge']
            require(re.fullmatch('[0-9a-f]{64}', challenge) and challenge not in challenges)
            challenges.add(challenge)
            validate_reply(row, challenge)
            require(record_line(row) == line)
            require(row['guest_boot_id'] == guest_boot_id and row['request_sha256'] == request_sha256
                    and row['write_id'] == report['write_id'])
        expected = dict(scope='owned_child_exit_order_only', old_pid=old_pid, old_exit_code=-int(signal.SIGKILL),
                        guest_boot_id=guest_boot_id, request_sha256=request_sha256, write_id=report['write_id'],
                        started_ns=started, live_ns=live, exited_ns=exited, finished_ns=finished,
                        cutoff_ns=cutoff, probe_pair_sha256=transcript_sha256,
                        pending_at_exit_verified=False, installed_crash_verified=False, brw25_complete=False)
        require(raw == record_line(expected))
    except (ValueError, KeyError, TypeError, RecursionError):
        raise ValueError('incomplete pending-write observation') from None
    return dict(scope='observer_probe_consistency_only', pending_at_exit_verified=False,
                installed_crash_verified=False, brw25_complete=False)


def before_exit(child, probe, *, guest_boot_id, request_sha256, deadline_ns):
    """Sample before the exit. Return a single-use callback for after wait().

    The caller must not trigger the planned exit if this function fails.
    A probe must sample *after* receiving its challenge. An echo alone
    cannot establish that the sampling implementation is trustworthy.
    """
    require(isinstance(child, subprocess.Popen) and child.pid > 1 and child.poll() is None)
    require(re.fullmatch('[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}', guest_boot_id))
    require(re.fullmatch('[0-9a-f]{64}', request_sha256))
    require(type(deadline_ns) is int)
    pid = child.pid
    started = time.monotonic_ns()
    cutoff = min(deadline_ns, started + 1_000_000_000)

    pair = hashlib.sha256()

    def sample(challenge):
        require(time.monotonic_ns() < cutoff)
        result = probe(challenge, cutoff)
        validate_reply(result, challenge)
        require(result['guest_boot_id'] == guest_boot_id and result['request_sha256'] == request_sha256)
        pair.update(record_line(result))
        return result['write_id']

    first = secrets.token_hex(32)
    write = sample(first)
    # This poll must follow the first reply. A cached return code or an
    # already exited child cannot establish the live side of the bracket.
    require(child.pid == pid and child.poll() is None)
    live = time.monotonic_ns()
    require(started <= live < cutoff)
    spent = threading.Lock()

    def after_exit():
        # One observation even on failure. Never wait for another process
        # or look up a possibly reused PID. The fixture still owns cleanup.
        require(spent.acquire(blocking=False))
        require(child.pid == pid and child.poll() == -signal.SIGKILL)
        exited = time.monotonic_ns()
        require(live <= exited < cutoff)
        second = secrets.token_hex(32)
        require(second != first and sample(second) == write)
        finished = time.monotonic_ns()
        require(exited <= finished < cutoff)
        return dict(scope='owned_child_exit_order_only', old_pid=pid, old_exit_code=child.returncode,
                    guest_boot_id=guest_boot_id, request_sha256=request_sha256, write_id=write,
                    started_ns=started, live_ns=live, exited_ns=exited, finished_ns=finished,
                    cutoff_ns=cutoff, probe_pair_sha256=pair.hexdigest(),
                    pending_at_exit_verified=False, installed_crash_verified=False, brw25_complete=False)

    return after_exit


class PipeProbe:
    """One pair of samples over dedicated caller-owned nonblocking pipe ends.

    The caller must establish the peer's identity separately. This adapter
    opens no connection and never closes, replaces or shares a descriptor.
    """
    def __init__(self, send_fd, receive_fd):
        require(send_fd != receive_fd)
        for fd in (send_fd, receive_fd):
            require(type(fd) is int and stat.S_ISFIFO(os.fstat(fd).st_mode) and not os.get_blocking(fd))
        self.send = send_fd
        self.receive = receive_fd
        self.lock = threading.Lock()
        self.first = None
        self.spent = False

    def __call__(self, challenge, deadline_ns):
        require(self.lock.acquire(blocking=False))
        try:
            require(not self.spent)
            # Even a partial exchange consumes the attempt. A later write
            # must never receive a response buffered by a failed probe.
            self.spent = True
            require(type(challenge) is str and re.fullmatch('[0-9a-f]{64}', challenge))
            require(challenge != self.first and type(deadline_ns) is int)
            cutoff = min(deadline_ns, time.monotonic_ns() + 1_000_000_000)
            request = challenge.encode('ascii') + b'\n'
            try:
                poll = select.poll()
                poll.register(self.receive, select.POLLIN)
                require(not poll.poll(0) and time.monotonic_ns() < cutoff)
                # A single write smaller than PIPE_BUF. Refuse backpressure.
                require(os.write(self.send, request) == len(request))
                raw = bytearray()
                while b'\n' not in raw:
                    remaining = cutoff - time.monotonic_ns()
                    require(remaining > 0 and len(raw) < 512)
                    require(poll.poll((remaining + 999_999) // 1_000_000))
                    chunk = os.read(self.receive, 512 - len(raw))
                    require(chunk)
                    raw.extend(chunk)
                reply = json.loads(raw.decode('ascii'))
                # Match json.Marshal(map[string]string) from the Go probe.
                # This also refuses duplicate keys, extra frames and whitespace.
                validate_reply(reply, challenge)
                require(record_line(reply) == raw)
            except (OSError, ValueError, RecursionError):
                raise ValueError('incomplete pending-write observation') from None
            require(time.monotonic_ns() < cutoff)
            if self.first is None:
                self.first = challenge
                self.spent = False
            return reply
        finally:
            self.lock.release()
