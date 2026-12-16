"""Review the controller's existing R4 records offline. No guest input or actions."""

import datetime
import hashlib
import json
import re
import sys


def unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError
    return result


def utc(value):
    # Compare all nine fractional digits without converting to floating point.
    match = re.fullmatch(r'([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.([0-9]{1,9}))?(?:Z|\+00:00)', value)
    if not match:
        raise ValueError
    return datetime.datetime.fromisoformat(match[1]), (match[2] or '').ljust(9, '0')


def valid_timing(timing, revoke, revoked):
    if set(timing) != {'clock', 'records_sha256', 'first', 'second'} or timing['clock'] != 'monotonic_ns':
        return False
    records = json.dumps([revoke, revoked], sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii')
    if timing['records_sha256'] != hashlib.sha256(records).hexdigest():
        return False
    for interval in (timing['first'], timing['second']):
        if set(interval) != {'start_ns', 'end_ns'} or any(type(v) is not int for v in interval.values()):
            return False
        if not 0 < interval['start_ns'] < interval['end_ns'] < 2**63:
            return False
    # Slow inventory calls cannot contribute to the required wait.
    return timing['second']['start_ns'] - timing['first']['end_ns'] >= 120_000_000_000


def review(raw, run, node, *, timed=False):
    """Read the three legacy files, plus revoked-timing.json only in timed mode."""
    if len(raw) > 65536 or not re.fullmatch(r'm1f-20[0-9]{6}-[a-z0-9]{1,12}', run) or not re.fullmatch(r'[0-9a-f]{32}', node):
        return False
    try:
        sent, body = raw.decode('ascii').split('\n', 1)
        decoder = json.JSONDecoder(object_pairs_hook=unique_object, parse_constant=reject_constant)
        revoke, end = decoder.raw_decode(body)
        rest = body[end:].lstrip(' \r\n\t')
        revoked, end = decoder.raw_decode(rest)
        if timed:
            rest = rest[end:].lstrip(' \r\n\t')
            timing, end = decoder.raw_decode(rest)
            if not valid_timing(timing, revoke, revoked):
                return False
        if rest[end:].strip(' \r\n\t'):
            return False
        for record, step in ((revoke, 'revoke'), (revoked, 'revoked')):
            if (record['run'], record['node'], record['step'], record['outcome']) != (run, node, step, 'pass'):
                return False
        common = {'run', 'step', 'node', 'outcome', 'recorded_at'}
        if (set(revoke) != common | {'requested_at', 'response', 'node_before', 'plan_before'} or
                set(revoked) != common | {'checks', 'wait_s', 'first', 'second'}):
            return False
        for stamp in (sent, revoke['recorded_at'], revoked['recorded_at']):
            if len(stamp) != 20 or not stamp.endswith('Z'):
                return False
        requested, acknowledged, checked = (utc(s)[0] for s in (sent, revoke['recorded_at'], revoked['recorded_at']))
        if (revoke['requested_at'] != sent or requested > acknowledged or
                checked - acknowledged < datetime.timedelta(seconds=120)):
            return False
        # These projections are the fields retained by node_view and
        # plan_view. Refuse aliases or mixed receipt versions.
        node_fields = {'state', 'sequence', 'last_heartbeat', 'linux_smoke_current', 'artifact_policy_approved',
                       'readiness_scope', 'certificate_expires_at'}
        if any(set(record) != node_fields for record in (revoke['node_before'], revoked['first'], revoked['second'])):
            return False
        response = revoke['response']
        plan = revoke['plan_before']
        if set(plan) != {'inventory_state', 'maintenance_mode', 'runtime_drained', 'retained_disks',
                         'heartbeat_current', 'last_heartbeat', 'reported_generation_sha256'}:
            return False
        if (set(response) != {'node_id', 'reason', 'revoked'} or
                response['node_id'] != node or response['revoked'] is not True or response['reason'] != 'decommission' or
                revoke['node_before']['state'] != 'Ready' or plan['runtime_drained'] is not True or
                type(plan['retained_disks']) is not int or plan['retained_disks'] != 0):
            return False
        if type(revoked['wait_s']) is not int or revoked['wait_s'] != 120:
            return False
        checks = revoked['checks']
        if set(checks) != {'state_revoked', 'heartbeat_valid', 'heartbeat_frozen'} or any(v is not True for v in checks.values()):
            return False
        first, second = revoked['first'], revoked['second']
        for read in (first, second):
            if read['state'] != 'Revoked' or type(read['sequence']) is not int or not 0 < read['sequence'] < 2**63:
                return False
        return (first['sequence'] == second['sequence'] and
                utc(first['last_heartbeat']) == utc(second['last_heartbeat']))
    except (ValueError, KeyError, TypeError, RecursionError, AttributeError):
        return False


def reject_constant(_):
    raise ValueError


if __name__ == '__main__':
    timed = sys.argv[1:2] == ['--timed']
    args = sys.argv[2:] if timed else sys.argv[1:]
    passed = len(args) == 2 and review(sys.stdin.buffer.read(65537), *args, timed=timed)
    scope = 'r4_timed_controller_records' if timed else 'r4_controller_records'
    print(json.dumps({'scope': scope, 'passed': passed}, separators=(',', ':')))
    sys.exit(0 if passed else 1)
