#!/usr/bin/env python3
"""Compare closed, single-writer R2 workstation records. Never contact a host.

This checks consistency only. The writer omits the plan machine list,
the lifecycle operation ID and the ID attached to the settled status.
Keep independent operation, plan, restart and process evidence.
"""
import argparse
import os
from pathlib import Path
import re
import stat
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import m1_restart_inventory_review as inventory
from m1_restart_inventory_review import positive, private, read, require, stamp


STEPS = ('precheck', 'create', 'running', 'rediscovered-cp', 'rediscovered-node', 'delete', 'settled')


def drained(plan):
    require(plan['runtime_drained'] is True and type(plan['retained_disks']) is int and plan['retained_disks'] == 0)


def ready_plan_heartbeat(plan):
    require(plan['inventory_state'] == 'Ready' and plan['heartbeat_current'] is True)
    return stamp(plan['last_heartbeat'])


def empty(detail):
    require(type(detail['live_machines']) is int and detail['live_machines'] == 0)
    drained(detail['plan'])


def check_helper(row, settled, prior_node, args):
    require(row['side'] == 'helper' and row['restarted_at'] == args.helper_restart)
    restart = stamp(args.helper_restart, whole=True)
    require(restart > stamp(settled['recorded_at']))
    after = row['after']
    empty(after)
    node = after['node']
    require(after['mismatch'] == [])
    inventory.check_ready_node(node)
    # The writer reads the node before the maintenance plan. A heartbeat
    # may advance between the reads but must not regress.
    require(ready_plan_heartbeat(after['plan']) >= stamp(node['last_heartbeat']))
    require(restart > stamp(prior_node['last_heartbeat']))
    require(positive(node['sequence']) > positive(prior_node['sequence']))
    require(restart + inventory.SECOND <= stamp(node['last_heartbeat']) < stamp(node['certificate_expires_at']))
    before = settled['last']['plan']['reported_generation_sha256']
    current = after['plan']['reported_generation_sha256']
    for value in (before, current):
        require(re.fullmatch('[0-9a-f]{64}', value))
    require(row['generation_before'] == before and row['generation_after'] == current
            and row['generation_changed'] is (before != current))


def review(directory, args):
    inventory.review(directory, args)
    require(re.fullmatch('[0-9a-f]{32}', args.delete_operation) and args.delete_operation != args.operation)
    require(re.fullmatch('[0-9a-f]{64}', args.cli_sha256))
    try:
        os.stat('rediscovered-helper.json', dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        require(args.helper_restart is None)
    else:
        require(args.helper_restart is not None)
    steps = list(STEPS)
    if args.helper_restart is not None:
        steps.append('rediscovered-helper')
    rows = {step: read(directory, step, args) for step in steps + ['r2-result']}
    # Compare workstation times only with one another. Multiple records
    # can share a second and the guest clock has its own origin.
    times = [stamp(row['recorded_at']) for row in rows.values()]
    require(times == sorted(times))
    pre = rows['precheck']
    require(pre['shapebox_sha256'] == args.cli_sha256 and type(pre['project_machines']) is int
            and pre['project_machines'] >= 0)
    drained(pre['plan'])
    ready_plan_heartbeat(pre['plan'])
    deletion = rows['delete']
    require(deletion['request'] == args.run + '-delete' and deletion['machine_id'] == args.machine
            and deletion['operation_id'] == args.delete_operation)
    settled = rows['settled']
    last = settled['last']
    empty(last)
    require(last['operation'] == 'succeeded')
    machine = last['machine']
    prior = rows['rediscovered-node']['after']['machine']
    # Ordinary deletion leaves the original create in current_operation_id.
    # Migration 0014 considers a terminal deleted observation current.
    for field in ('id', 'project_id', 'template_id', 'node_id', 'assignment_id', 'node_generation_sha256',
                  'current_operation_id', 'runtime_started_at'):
        require(machine[field] == prior[field])
    require(positive(machine['generation']) == 1 and positive(machine['assignment_epoch']) == 1)
    require(machine['desired_state'] == machine['observed_state'] == 'deleted' and machine['runtime_current'] is True)
    require(positive(machine['observed_revision']) > prior['observed_revision']
            and stamp(machine['observed_at']) >= stamp(prior['observed_at']))
    if args.helper_restart is not None:
        check_helper(rows['rediscovered-helper'], settled, rows['rediscovered-node']['after']['node'], args)
    result = rows['r2-result']
    require(result['required'] == steps and result['failed_or_missing'] == [])
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open('r2.result', flags, dir_fd=directory), 'rb') as stream:
        info = os.fstat(stream.fileno())
        private(info)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size == 5 and stream.read(6) == b'pass\n')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ('directory', 'run', 'machine', 'project', 'template', 'node', 'operation', 'cp-restart',
                 'node-restart', 'delete-operation', 'cli-sha256', 'helper-restart'):
        parser.add_argument('--' + name, action='append', required=name != 'helper-restart')
    args = parser.parse_args(argv)
    try:
        for key, values in vars(args).items():
            if values is not None:
                require(len(values) == 1)
                setattr(args, key, values[0])
        directory = os.open(args.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            review(directory, args)
        finally:
            os.close(directory)
    except (OSError, ValueError, TypeError, KeyError, RecursionError, OverflowError):
        print('R2 cleanup review refused', file=sys.stderr)
        return 2
    print('{"scope":"R2-workstation-cleanup-only","consistent":true}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
