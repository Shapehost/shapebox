"""Offline R4 rehearsal with a real 120-second wait and two fake inventory responses."""

import contextlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
NODE = 'a' * 32
RUN = 'm1f-20261216-offline'


def load(filename):
    spec = importlib.util.spec_from_file_location('fixture', HERE / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def check(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def replay(raw, want, timed=True):
    args = [sys.executable, '-I', '-B', str(HERE / 'm1_revocation_receipts.py')]
    if timed:
        args.append('--timed')
    result = subprocess.run(args + [RUN, NODE], input=raw, capture_output=True, timeout=10)
    scope = 'r4_timed_controller_records' if timed else 'r4_controller_records'
    check(result.returncode == (0 if want else 1) and not result.stderr and
          json.loads(result.stdout) == {'scope': scope, 'passed': want}, 'unexpected offline verdict')


def rehearse():
    live = load('m1_followon/m1f_live.py')
    observer = load('m1_revocation_observer.py')
    heartbeat = live.utc_now()
    row = {'id': NODE, 'state': 'Revoked', 'last_heartbeat': heartbeat, 'sequence': 7}
    calls = []

    class LocalSession(live.Session):
        def vm(self, *args):
            calls.append(args)
            check(args == ('admin', 'nodes') and len(calls) <= 2, 'unexpected request')
            return {'nodes': [row.copy()]}

    with tempfile.TemporaryDirectory() as root, contextlib.redirect_stdout(io.StringIO()):
        session = LocalSession({'RUN': RUN, 'NODE': NODE, 'LOG_DIR': root})
        directory = Path(session.dir)
        directory.mkdir(mode=0o700)
        # Supply synthetic prior records directly. Never call step_revoke.
        (directory / 'revoke.sent').write_text(heartbeat + '\n', encoding='ascii')
        session.write('revoke', {
            'outcome': 'pass', 'requested_at': heartbeat,
            'response': {'node_id': NODE, 'revoked': True, 'reason': 'decommission'},
            'node_before': live.node_view(dict(row, state='Ready')),
            'plan_before': live.plan_view({'runtime_drained': True, 'retained_disks': 0}),
        })
        check(observer.observe_revoked(live, session) == 0 and len(calls) == 2, 'observation failed')
        files = [directory / name for name in ('revoke.sent', 'revoke.json', 'revoked.json', 'revoked-timing.json')]
        parts = [p.read_bytes() for p in files]
        timing = json.loads(parts[-1])
        first, second = timing['first'], timing['second']
        check(files[-1].stat().st_mode & 0o777 == 0o600, 'unexpected timing permissions')
        replay(b''.join(parts), True)
        replay(b''.join(parts[:-1]), False)
        # Alter a field that leaves all ordinary checks valid. Only the
        # digest binding to the original records should reject this copy.
        changed = json.loads(parts[2])
        for name in ('first', 'second'):
            changed[name]['sequence'] += 1
        tampered = b''.join(parts[:2]) + json.dumps(changed).encode('ascii') + b'\n'
        replay(tampered, True, timed=False)
        replay(tampered + parts[-1], False)
        second['start_ns'] = first['end_ns'] + 119_999_999_999
        replay(b''.join(parts[:-1]) + json.dumps(timing).encode('ascii'), False)
        try:
            observer.observe_revoked(live, session)
        except live.Refused as err:
            check('revoked is already recorded' in str(err), 'unexpected refusal')
        else:
            raise RuntimeError('second attempt accepted')
        check(len(calls) == 2 and parts == [p.read_bytes() for p in files], 'second attempt read or changed evidence')
        return dict(json.loads(parts[-1]), acknowledged=json.loads(parts[1])['recorded_at'],
                    checked=json.loads(parts[2])['recorded_at'], calls=len(calls))


if __name__ == '__main__':
    print(json.dumps(rehearse(), sort_keys=True))
