#!/usr/bin/env python3
"""Read four private R2 workstation records. No host access or restart authority."""
import argparse
import datetime
import json
import os
import re
import stat
import sys

SECOND = 10**9
MAX_BYTES = 65536


def require(ok):
    if not ok:
        raise ValueError('inconsistent R2 inventory')


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs))
    return obj


def reject(_):
    raise ValueError('invalid JSON number')


def stamp(value, whole=False):
    # Keep all nine digits of Go timestamps. The restart payload truncates to seconds.
    pattern = r'([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.([0-9]{1,9}))?(Z|\+00:00)'
    parsed = re.fullmatch(pattern, value)
    require(parsed and (not whole or (not parsed[2] and parsed[3] == 'Z')))
    instant = datetime.datetime.fromisoformat(parsed[1]) - datetime.datetime(1970, 1, 1)
    return (instant.days * 86400 + instant.seconds) * SECOND + int((parsed[2] or '').ljust(9, '0'))


def private(info):
    require(info.st_uid == os.getuid() and not info.st_mode & 0o077)


def read(directory, step, args):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(step + '.json', flags, dir_fd=directory), 'rb') as stream:
        info = os.fstat(stream.fileno())
        private(info)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= MAX_BYTES)
        raw = stream.read(MAX_BYTES + 1)
        require(len(raw) == info.st_size)
    row = json.loads(raw.decode('utf-8'), object_pairs_hook=unique, parse_float=reject, parse_constant=reject)
    require(row['step'] == step and row['outcome'] == 'pass' and row['run'] == args.run and row['node'] == args.node)
    stamp(row['recorded_at'], whole=True)
    return row


def positive(n):
    require(type(n) is int and 0 < n < 1 << 63)
    return n


def check_ready_node(node):
    # All restart paths must agree with the node_inventory Ready projection.
    require(node['state'] == 'Ready' and node['linux_smoke_current'] is True
            and node['artifact_policy_approved'] is True and node['readiness_scope'] == 'linux_microvm')


def check_machine(m, args):
    require(m['id'] == args.machine and m['project_id'] == args.project and m['template_id'] == args.template
            and m['node_id'] == args.node and m['current_operation_id'] == args.operation
            and m['desired_state'] == m['observed_state'] == 'running' and m['runtime_current'] is True)
    require(re.fullmatch('[0-9a-f]{32}', m['assignment_id'])
            and re.fullmatch('[0-9a-f]{64}', m['node_generation_sha256']))
    # R2 follows the initial machine.create assignment through service
    # restarts. A later incarnation cannot belong to that same create.
    require(positive(m['generation']) == 1 and positive(m['assignment_epoch']) == 1)
    positive(m['observed_revision'])
    require(stamp(m['runtime_started_at']) <= stamp(m['observed_at']))


def review(directory, args):
    private(os.fstat(directory))
    require(re.fullmatch('m1f-20[0-9]{6}-[a-z0-9]{1,12}', args.run))
    for value in (args.machine, args.project, args.template, args.node, args.operation):
        require(re.fullmatch('[0-9a-f]{32}', value))
    create = read(directory, 'create', args)
    require(create['machine_id'] == args.machine and create['operation_id'] == args.operation
            and create['request'] == args.run + '-create')
    # Session.write stores the configured ID in running.node. The heartbeat
    # sequence is available only in the two nested rediscovery observations.
    baseline = read(directory, 'running', args)['machine']
    check_machine(baseline, args)
    previous = stamp(baseline['observed_at'])
    revision, sequence = baseline['observed_revision'], 0
    for side, expected in (('cp', args.cp_restart), ('node', args.node_restart)):
        restart = stamp(expected, whole=True)
        row = read(directory, 'rediscovered-' + side, args)
        require(row['side'] == side and row['restarted_at'] == expected and restart > previous)
        check_machine(row['before'], args)
        require(row['before'] == baseline)
        after = row['after']
        require(after['mismatch'] == [] and positive(after['live_machines']) == 1)
        machine, node = after['machine'], after['node']
        check_machine(machine, args)
        for key in ('assignment_id', 'assignment_epoch', 'generation', 'node_generation_sha256', 'runtime_started_at'):
            require(machine[key] == baseline[key])
        check_ready_node(node)
        observed, heartbeat = stamp(machine['observed_at']), stamp(node['last_heartbeat'])
        require(min(observed, heartbeat) >= restart + SECOND and heartbeat < stamp(node['certificate_expires_at']))
        require(machine['observed_revision'] > revision and positive(node['sequence']) > sequence)
        previous, revision, sequence = max(observed, heartbeat), machine['observed_revision'], node['sequence']


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ('directory', 'run', 'machine', 'project', 'template', 'node', 'operation', 'cp-restart', 'node-restart'):
        parser.add_argument('--' + name, action='append', required=True)
    args = parser.parse_args(argv)
    try:
        for key, values in vars(args).items():
            require(len(values) == 1)
            setattr(args, key, values[0])
        directory = os.open(args.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            review(directory, args)
        finally:
            os.close(directory)
    except (OSError, ValueError, TypeError, KeyError, RecursionError, OverflowError):
        print('R2 inventory review refused', file=sys.stderr)
        return 2
    print('{"scope":"R2-workstation-inventory-only","consistent":true}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
