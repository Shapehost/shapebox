"""Review LW7 B/C control-plane observations offline. No host or database access."""

import argparse
import datetime
import json
import re
import sys

CLASSES = {'leaf': 'oom_killed_own_limit', 'persistent': 'oom_killed_ancestor'}


def require(ok):
    if not ok:
        raise ValueError('inconsistent LW7 observations')


def unique(items):
    result = dict(items)
    require(len(items) == len(result))
    return result


def stamp(value):
    require(value.endswith(('Z', '+00:00')))
    fmt = '%Y-%m-%dT%H:%M:%S' + ('.%f' if '.' in value else '') + '%z'
    return datetime.datetime.strptime(value, fmt)


def read(path):
    with open(path, 'rb') as stream:
        raw = stream.read(65537)
    require(len(raw) <= 65536)
    return json.loads(raw.decode('utf-8'), object_pairs_hook=unique)


def check(doc, fixtures, node, database):
    require(doc['payload'] == 'lw7-cp-vmm-exit' and type(doc['version']) is int
            and doc['version'] == 1 and doc['observation'] == 'complete'
            and doc['problems'] == [] and doc['database'] == database)
    require(isinstance(doc['requested'], list) and sorted(doc['requested']) == sorted(fixtures))
    rows = doc['machines']
    require(isinstance(rows, list) and len(rows) == 2)
    require({row['id'] for row in rows} == set(fixtures))
    now = stamp(doc['now'])
    held, exits, stale = {}, {}, set()
    operations = set()
    for row in rows:
        machine = row['id']
        require(row['node_id'] == node and row['current_operation_id'] == fixtures[machine]
                and row['desired_state'] == row['observed_state'] == 'running'
                and re.fullmatch('[a-f0-9]{32}', row['operation_id']))
        reservation = row['reservation']
        require(reservation['released_at'] is None)
        amounts = tuple(reservation[key] for key in ('vcpus', 'memory_mib', 'disk_mib'))
        require(all(type(n) is int and n > 0 for n in amounts))
        held[machine] = (row['operation_id'], amounts)
        history = row['vmm_exits']
        # A truncated tail cannot prove the absence of an earlier exit.
        require(isinstance(history, list) and type(row['vmm_exits_count']) is int
                and row['vmm_exits_count'] == len(history) <= 16)
        for event in history:
            operation = event['operation_id']
            require(re.fullmatch('[a-f0-9]{32}', operation) and operation not in operations)
            operations.add(operation)
            first = stamp(event['first_recorded_at'])
            last = stamp(event['recorded_at'])
            require(first <= last <= now)
            require(event['class'] in ('oom_killed_own_limit', 'oom_killed_ancestor', 'requested_stop',
                                       'signaled', 'exited', 'unknown'))
            if operation in fixtures.values():
                require(operation == fixtures[machine])
                exits[machine] = (event['class'], first)
            else:
                stale.add((machine, operation, event['class'], first, last))
    return now, held, exits, stale


def review(before, after, case, database, node, victim, victim_op, peer, peer_op):
    require(re.fullmatch('ac_rn_[a-f0-9]{12}', database))
    require(all(re.fullmatch('[a-f0-9]{32}', v) for v in (node, victim, victim_op, peer, peer_op)))
    require(victim != peer and victim_op != peer_op)
    fixtures = {victim: victim_op, peer: peer_op}
    start, held, prior, history = check(before, fixtures, node, database)
    end, current, exits, retained = check(after, fixtures, node, database)
    # RecordVMMExit can prune earlier incarnations but only records the current one.
    require(retained <= history)
    require(start < end and current == held and not prior and set(exits) == {victim})
    category, first = exits[victim]
    require(category == CLASSES[case] and first > start)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('case', choices=CLASSES)
    for name in ('before', 'after', 'database', 'node', 'victim', 'victim-op', 'peer', 'peer-op'):
        parser.add_argument('--' + name, required=True)
    args = vars(parser.parse_args())
    try:
        review(read(args.pop('before')), read(args.pop('after')), **args)
    except (ValueError, KeyError, TypeError, AttributeError, OSError, RecursionError):
        print('LW7 control-plane comparison refused', file=sys.stderr)
        return 1
    print('LW7 control-plane observations match the expected exit and held reservations')
    return 0


if __name__ == '__main__':
    sys.exit(main())
