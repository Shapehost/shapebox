"""Source-only timing adapter for the existing R4 step 5. No command entry point."""

import hashlib
import json
import os
import time


def observe_revoked(live, session):
    """Call the approved step once and bracket its two original inventory reads.

    live is the reviewed m1f_live module. session is its configured Session.
    An interrupted attempt reserves its filename without allowing a retry.
    """
    session.require_dir()
    session.require_new('revoked')
    revoke = session.read('revoke')
    live.require(revoke and revoke.get('run') == session.c['RUN'] and revoke.get('node') == session.c['NODE']
                 and revoke.get('outcome') in ('pass', 'uncertain'), 'missing matching revoke record')
    intervals = []
    observed = []

    class TimedSession:
        def __getattr__(self, attr):
            return getattr(session, attr)

        def node(self):
            live.require(len(intervals) < 2, 'unexpected extra inventory read')
            start = time.monotonic_ns()
            value = session.node()
            end = time.monotonic_ns()
            intervals.append({'start_ns': start, 'end_ns': end})
            observed.append(live.node_view(value))
            return value

    # Reserve the attempt before any inventory call. Keep timing private
    # and preserve the original step's output and exclusive-write guards.
    fd = os.open(session.record_path('revoked-timing'), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w', encoding='ascii') as out:
        status = live.step_revoked(TimedSession(), 120)
        if status != 0:
            return status
        revoked = session.read('revoked')
        live.require(len(intervals) == 2 and revoked and revoke == session.read('revoke')
                     and observed == [revoked.get('first'), revoked.get('second')]
                     and (revoked.get('run'), revoked.get('node')) == (revoke['run'], revoke['node']),
                     'incomplete timing records')
        records = json.dumps([revoke, revoked], sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii')
        json.dump({'clock': 'monotonic_ns', 'records_sha256': hashlib.sha256(records).hexdigest(),
                   'first': intervals[0], 'second': intervals[1]}, out)
        out.write('\n')
    return 0
