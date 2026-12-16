"""Host-side ordering only for a future disposable gateway drill.

No signal, process lookup, guest access or restart. The caller retains its
Popen child and supplies a deadline-aware, independently trusted guest probe.
"""
import re
import secrets
import signal
import subprocess
import threading
import time


def require(condition):
    if not condition:
        raise ValueError('incomplete pending-write observation')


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

    def sample(challenge):
        require(time.monotonic_ns() < cutoff)
        result = probe(challenge, cutoff)
        require(type(result) is dict and result.keys() == {
            'challenge', 'guest_boot_id', 'request_sha256', 'write_id', 'state'})
        require(result['challenge'] == challenge and result['guest_boot_id'] == guest_boot_id
                and result['request_sha256'] == request_sha256 and result['state'] == 'pty_write_pending')
        write_id = result['write_id']
        require(type(write_id) is str and re.fullmatch('[0-9a-f]{32}', write_id))
        return write_id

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
                    pending_at_exit_verified=False, installed_crash_verified=False, brw25_complete=False)

    return after_exit
