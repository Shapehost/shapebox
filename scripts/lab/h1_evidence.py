"""Offline rehearsal of one BRW-19 H1 evidence shape. No installed verdict.

Read one synthetic JSON object (up to 32 KiB) from stdin. See
test_h1_evidence.py for a complete example. Events are in observation
order, with the original target repeated on each row. The target uses
synthetic aliases for the run, install, node, helper and VMM. Use distinct
process aliases for different process lifetimes. The install alias covers
the reviewed release and install receipt.

This subset models explicit retirement via runtime-recover. The typed
helper_owner_lost receipt must be bracketed by applied running and stopped
observations (docs/ins-04-oom-capacity.md). A journaled VMM exit class is
separate diagnostic evidence. Neither a 409 nor ErrRecoveryRequired proves
either. A later cold start is optional.

Exit 0 means the supplied observations are internally consistent. Exit 1
refuses the input. This cannot establish authenticity, completeness, actual
machine failure, recovery safety or approval to run a drill.
"""
import json
import re
import sys


LIMIT = 32768
SURFACES = ('terminal', 'desktop')
# internal/hostruntime/vmm_exit.go
EXIT_CLASSES = ('oom_killed_own_limit', 'oom_killed_ancestor', 'requested_stop',
                'signaled', 'exited', 'unknown')


def require(condition):
    if not condition:
        raise ValueError('inconsistent synthetic H1 evidence')


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


def fields(obj, *names):
    require(type(obj) is dict and obj.keys() == set(names))


def identifier(value, size=32):
    require(type(value) is str and re.fullmatch('[0-9a-f]{%d}' % size, value))


def check_target(target):
    fields(target, 'run', 'install', 'node', 'helper', 'vmm', 'project_id',
           'machine_id', 'operation_id', 'command_sha256', 'generation')
    for key in ('run', 'install', 'node', 'helper', 'vmm'):
        alias = target[key]
        require(type(alias) is str and re.fullmatch(r'[A-Za-z0-9_.-]{1,128}', alias))
    require(target['helper'] != target['vmm'])
    for key in ('project_id', 'machine_id', 'operation_id'):
        identifier(target[key])
    identifier(target['command_sha256'], 64)
    require(type(target['generation']) is int and 1 <= target['generation'] <= 1024)


def check_close(event, sessions, code, reason):
    surface = event['surface']
    require(surface in SURFACES and event['session_id'] == sessions.get(surface))
    require(type(event['code']) is int and event['code'] == code and event['reason'] == reason)
    require(event['automatic_retry'] is False)


def review(stream):
    raw = stream.read(LIMIT + 1)
    require(len(raw) <= LIMIT)
    doc = json.loads(raw.decode('utf-8'), object_pairs_hook=unique)
    fields(doc, 'scope', 'target', 'events')
    require(doc['scope'] == 'synthetic_h1')
    target = doc['target']
    check_target(target)
    events = doc['events']
    require(type(events) is list)
    sessions, closed, reopened = {}, set(), set()
    running = lost = exited = recovered = stopped = False
    recovery_id = start_id = None
    started = False
    for event in events:
        require(type(event) is dict and 'target' in event and 'event' in event)
        check_target(event['target'])
        require(event['target'] == target)
        kind = event['event']
        common = ('event', 'target')
        if kind == 'observation':
            fields(event, *common, 'reported_state', 'observed_state', 'applied')
            require(event['applied'] is True and event['reported_state'] == event['observed_state'])
            if event['observed_state'] == 'running':
                require(not running and not lost)
                running = True
            else:
                require(recovered and not stopped and event['observed_state'] == 'stopped')
                stopped = True
        elif kind == 'stream_open':
            fields(event, *common, 'surface', 'session_id', 'upgraded')
            surface = event['surface']
            require(running and not lost and surface in SURFACES and surface not in sessions)
            identifier(event['session_id'])
            require(event['upgraded'] is True)
            sessions[surface] = event['session_id']
        elif kind == 'helper_lost':
            fields(event, *common)
            require(not lost and len(sessions) == 2)
            lost = True
        elif kind == 'stream_close':
            fields(event, *common, 'surface', 'session_id', 'code', 'reason', 'automatic_retry')
            require(lost and not started)
            check_close(event, sessions, 4503, 'node_unavailable')
            require(event['surface'] not in closed)
            closed.add(event['surface'])
        elif kind == 'persistent_vmm_exit':
            fields(event, *common, 'class')
            require(lost and not exited and event['class'] in EXIT_CLASSES)
            exited = True
        elif kind == 'runtime-recover':
            fields(event, *common, 'recovery_id')
            require(exited and recovery_id is None)
            recovery_id = event['recovery_id']
            identifier(recovery_id)
        elif kind == 'recovery_receipt':
            fields(event, *common, 'recovery_id', 'cause', 'state', 'cleanup_verified', 'disks_preserved')
            require(not recovered and recovery_id is not None and event['recovery_id'] == recovery_id)
            require(event['cause'] == 'helper_owner_lost' and event['state'] == 'stopped')
            require(event['cleanup_verified'] is True and event['disks_preserved'] is True)
            recovered = True
        elif kind == 'machine.start':
            fields(event, *common, 'start_id', 'stop_id', 'desired_state', 'stop_completed',
                   'compute_released', 'reservation_held')
            identifier(event['stop_id'])
            require(event['desired_state'] == 'stopped' and event['stop_completed'] is True)
            require(event['compute_released'] is True and event['reservation_held'] is True)
            require(stopped and start_id is None and target['generation'] < 1024)
            start_id = event['start_id']
            identifier(start_id)
            require(len({target['operation_id'], event['stop_id'], start_id}) == 3)
        elif kind == 'cold_started':
            fields(event, *common, 'start_id', 'generation')
            require(not started and start_id is not None and event['start_id'] == start_id)
            require(type(event['generation']) is int and event['generation'] == target['generation'] + 1)
            started = True
        elif kind == 'reopen_close':
            fields(event, *common, 'surface', 'session_id', 'upgraded', 'code', 'reason', 'automatic_retry')
            require(started and event['upgraded'] is True)
            check_close(event, sessions, 4412, 'generation_mismatch')
            require(event['surface'] in closed and event['surface'] not in reopened)
            reopened.add(event['surface'])
        else:
            raise ValueError('unsupported event')
    require(len(closed) == 2 and stopped and (start_id is None or started))
    return dict(scope='synthetic_h1', consistent=True, closed_streams=len(closed),
                cold_started=started, reopened_streams=len(reopened),
                h1_qualified=False, execution_authorized=False)


def main(argv, stream):
    try:
        require(not argv)
        report = review(stream)
    except (ValueError, RecursionError, OSError):
        print('Refused synthetic H1 evidence.', file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:], sys.stdin.buffer))
