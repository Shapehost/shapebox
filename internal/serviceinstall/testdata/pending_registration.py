"""Private-pipe interoperability fixture only. No listener or installed paths."""
from contextlib import ExitStack
import os
from pathlib import Path
import sys
import time
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'scripts/lab'))
import release_n_ticket_pending as pending


with ExitStack() as stack:
    root = Path(sys.argv[1]).resolve()
    target, journal = root / 'pending', root / 'stage-log'
    for path in (target, journal):
        path.mkdir(mode=0o700)
    if sys.platform == 'darwin':
        stack.enter_context(patch.object(pending, '_platform_uid', return_value=os.geteuid()))

    def pipe(data):
        reader, writer = os.pipe()
        stack.callback(os.close, reader)
        with os.fdopen(writer, 'wb') as output:
            output.write(data)
        return reader

    review, node, ticket_id, issued, expires = sys.argv[2:]
    attempt = pending.Attempt(review, node, ticket_id, int(issued), int(expires), 'pending')
    for fd in (3, 4, 5, 6):
        os.set_inheritable(fd, False)
    key = pending.read_pipe(3, 32, time.monotonic()+5)
    stack.callback(pending._clear, key)
    ticket = pending.read_pipe(6, 43, time.monotonic()+5)
    stack.callback(pending._clear, ticket)
    frame = pending.seal(attempt, ticket, key)
    with pending.stage_pending(str(target), str(journal), attempt, pipe(ticket), pipe(frame), pipe(key)):
        # No shell argument, environment entry or standard stream carries a secret.
        with os.fdopen(4, 'wb') as out:
            fd = os.open(target / 'ticket.pending', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, 'rb', buffering=0) as source:
                staged = source.read(44)
                if staged != ticket:
                    raise RuntimeError('staged frame changed')
                out.write(staged)
            out.write(frame)
        if os.read(5, 1) != b'1':
            raise RuntimeError('interrupted handoff')
