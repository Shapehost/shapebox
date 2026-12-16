"""Read the pinned U1 driver's original JSON on stdin. Never certify a crash."""
from datetime import datetime
import hashlib
import json
import re
import sys

DRIVER = 'a6c86ae1308197374a62070a592a5b88132169c61a6b5993cc26cc651b58fdeb'
LIMIT = 16384


def require(condition):
    if not condition:
        raise ValueError('inconsistent U1 receipt')


def review(raw, pin, run, project, machine, boot, client, vmctl):
    require(0 < len(raw) <= LIMIT and hashlib.sha256(raw).hexdigest() == pin)
    require(re.fullmatch('[a-z0-9][a-z0-9-]{7,62}', run))
    require(re.fullmatch('[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}', boot))
    require(all(re.fullmatch('[0-9a-f]{64}', value) for value in (client, vmctl)))
    data = json.loads(raw.decode('utf-8'))
    created, answer, attached, _, closed = data['stages']
    terminal = created['terminal_id']
    require(all(re.fullmatch('[0-9a-f]{32}', value) for value in (project, machine, terminal)))
    start, end = data['started_at'], data['finished_at']
    fmt = '%Y-%m-%dT%H:%M:%S.%fZ'
    first, last = datetime.strptime(start, fmt), datetime.strptime(end, fmt)
    require(first < last and first.isoformat(timespec='microseconds') + 'Z' == start
            and last.isoformat(timespec='microseconds') + 'Z' == end)
    count = answer['frames_accepted']
    require(type(count) is int and 1 <= count < 64)
    for row in (attached, closed):
        require(type(row['busy_retries']) is int and row['busy_retries'] in (0, 1))

    # A fresh terminal starts at one. Setup consumes one sequence before
    # the accepted fill frames. UNKNOWN consumes the next one.
    same = dict(same_session=True, same_epoch=True)
    unknown = dict(**same, status='unknown', error_code='outcome_unknown',
                   close=dict(close_code=4422, close_reason='session_unavailable', http_status=0))
    stages = [
        dict(stage='terminal_created', terminal_id=terminal),
        dict(stage='unknown_answered', terminal_id=terminal, frames_accepted=count, sequence=count+2, **unknown),
        dict(stage='reattached', status='running', next_sequence=count+3, sequence_consumed=True,
             busy_retries=attached['busy_retries'], **same),
        dict(stage='retry_answered', **unknown),
        dict(stage='u1_closed', terminal_status='closed', busy_retries=closed['busy_retries'],
             close=dict(close_code=4000, close_reason='session_ended', http_status=0), **same),
    ]
    jobs = [dict(request=f'lw2-u1-{run}-boot-{phase}', exit_code=0, status='completed',
                 guest_exit=0, timed_out=False, truncated=False) for phase in ('before', 'after')]
    expected = dict(version=1, case='U1', run=run, project=project, machine=machine, driver_sha256=DRIVER,
                    client_sha256=client, vmctl_sha256=vmctl, started_at=start, finished_at=end,
                    guest_boot_before=boot, guest_boot_after=boot, exec=jobs, client_exit=0, stages=stages,
                    injected=True, verdict='pass', reasons=[])
    # Match write_receipt exactly, rejecting duplicates and bool/int substitutions.
    require(raw == (json.dumps(expected, sort_keys=True, indent=1) + '\n').encode())
    return dict(scope='u1_timeout_receipt_only', receipt_sha256=pin, installed_crash_verified=False,
                pending_at_exit_verified=False, brw25_complete=False)


def main(args):
    if len(args) != 7:
        sys.exit('usage: m3_u1_review.py SHA256 RUN PROJECT MACHINE GUEST_BOOT_ID CLIENT_SHA256 VMCTL_SHA256 < receipt')
    try:
        result = review(sys.stdin.buffer.read(LIMIT+1), *args)
    except (ValueError, KeyError, TypeError, RecursionError, OSError):
        sys.exit('U1 receipt refused')
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main(sys.argv[1:])
