#!/usr/bin/env python3
"""Persistent M1 step C: revoke M1_NODE. IRREVERSIBLE; there is no un-revoke.

usage: /usr/bin/python3 -I node_revoke.py <config> revoke --node N --confirm N --acknowledge-irreversible
       /usr/bin/python3 -I node_revoke.py <config> verify [--observe S]

The product command is `vmctl user node-revoke --node N --confirm N`, which wraps
`POST /v1/nodes/{id}/revoke` (administrator, exact Origin and CSRF), the same call
as the dashboard's Revoke control. The node becomes `Revoked`; its later
heartbeats and redemptions fail; the control plane refuses its relays. A revoked
host can only be re-enrolled with a new ticket and a NEW identity, which the M3
rules forbid as a way to hide a failed check.

`revoke` refuses (exit 2) and calls nothing unless, in this order:
  - N, --confirm and M1_NODE are the same ID and --acknowledge-irreversible is given;
  - follow-on B passed: LOG_DIR/m1/b.result is `pass` and settled.json passed;
  - revocation was not attempted before for this rerun (LOG_DIR/m1/revoke.json and
    revoke.started absent);
  - live reads still show M1_PROJECT with only deleted machines, and M1_NODE ready
    with an empty, drained maintenance plan and no retained disk.
It then claims LOG_DIR/m1/revoke.started (O_EXCL), runs vmctl node-revoke with the
admin profile and the pinned connection, and records LOG_DIR/m1/revoke.json.

`verify` (read-only) records LOG_DIR/m1/revoke-verify.json: the node reads
`Revoked`, and over --observe seconds (default 120, four heartbeat intervals) its
last accepted heartbeat (present and a valid UTC time in both reads) does not advance. The host-side evidence (node agent
refused, relays closed) comes from the read-only QGA payload observe-revoked.sh.

Exit 0 = pass, 1 = failed (recorded), 2 = refused before acting.
"""
import argparse
import calendar
import json
import os
import re
import stat
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.realpath(__file__))
PY = '/usr/bin/python3'
HEX = re.compile(r'[0-9a-f]{32}')


class Refused(Exception):
    pass


class VmError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise Refused(message)


def utc_now():
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())


def load_config(path):
    result = subprocess.run([PY, '-I', HERE + '/operator_config.py', '--helper', 'revoke', path],
                            capture_output=True, text=True, timeout=60)
    if result.returncode != 0:
        raise Refused((result.stderr.strip() or 'operator config refused').replace('refused: ', '', 1))
    return dict(line.split('=', 1) for line in result.stdout.splitlines() if '=' in line)


def vm(config_path, role, action, *flags):
    try:
        result = subprocess.run([HERE + '/vm.sh', config_path, role, action] + list(flags),
                                capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired:
        raise VmError('%s %s timed out after 300 s' % (role, action))
    if result.returncode != 0:
        raise VmError('%s %s exited %d: %s' % (role, action, result.returncode, result.stderr.strip()[-400:]))
    try:
        value = json.loads(result.stdout)
    except ValueError:
        raise VmError('%s %s returned no JSON' % (role, action))
    if not isinstance(value, dict):
        raise VmError('%s %s returned JSON that is not an object' % (role, action))
    return value


def utc_time(text):
    """True for an RFC 3339 UTC time ("Z" or "+00:00", optional fraction)."""
    match = re.fullmatch(r'(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(\.\d{1,9})?(Z|\+00:00)', text) \
        if isinstance(text, str) else None
    if match is None:
        return False
    try:
        calendar.timegm(tuple(int(g) for g in match.groups()[:6]) + (0, 0, 0))
    except (ValueError, OverflowError):
        return False
    return True


def private_file(path):
    """Contents of an operator-owned 0600-style regular file, or None when absent."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_mode & 0o077 == 0,
            '%s is not a private regular file' % path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as stream:
        return stream.read(1048576)


def record(path, value):
    value = dict(value, recorded_at=utc_now())
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as stream:
        json.dump(value, stream, indent=2, sort_keys=True)
        stream.write('\n')
    print(json.dumps(value, sort_keys=True))
    return 0 if value.get('outcome') == 'pass' else 1


def node_view(config_path, node_id):
    rows = vm(config_path, 'admin', 'nodes').get('nodes')
    found = [n for n in rows if isinstance(n, dict) and n.get('id') == node_id] if isinstance(rows, list) else []
    if len(found) != 1:
        raise VmError('node is not exactly once in the node inventory')
    return found[0]


def revoke(config_path, c, node, confirm, acknowledged):
    m1 = c['LOG_DIR'] + '/m1'
    require(HEX.fullmatch(node or '') is not None and node == confirm == c['M1_NODE'],
            '--node and --confirm must both be M1_NODE')
    require(acknowledged, '--acknowledge-irreversible is required: revocation cannot be undone')
    require(private_file(m1 + '/b.result') == b'pass\n', 'follow-on B has not passed (LOG_DIR/m1/b.result is not pass)')
    settled = private_file(m1 + '/settled.json')
    require(settled is not None and json.loads(settled).get('outcome') == 'pass', 'the M1 machine is not recorded as settled')
    for name in ('revoke.started', 'revoke.json'):
        require(not os.path.lexists(m1 + '/' + name), 'revocation was already attempted for this rerun (%s exists)' % name)
    try:
        rows = vm(config_path, c['M1_ROLE'], 'machines', '--project', c['M1_PROJECT']).get('machines')
        view = node_view(config_path, node)
        plan = vm(config_path, 'admin', 'node-maintenance-plan', '--node', node)
    except VmError as exc:
        raise Refused('precondition read failed: %s' % exc)
    require(isinstance(rows, list) and all(isinstance(m, dict) and m.get('desired_state') == 'deleted'
                                           and m.get('observed_state') == 'deleted' for m in rows),
            'M1_PROJECT has a machine that is not deleted')
    require(str(view.get('state', '')).lower() == 'ready', 'M1_NODE is not ready (state %r)' % view.get('state'))
    require(isinstance(plan, dict) and plan.get('machines') == [] and plan.get('runtime_drained') is True
            and plan.get('retained_disks') == 0, 'M1_NODE maintenance plan is not empty, drained and without retained disks')
    fd = os.open(m1 + '/revoke.started', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as stream:
        stream.write(utc_now() + '\n')
    argv = [c['VMCTL'], 'user', 'node-revoke', '--origin', c['ORIGIN'], '--ca-file', c['INSTALL_DIR'] + '/server-ca.pem',
            '--state-dir', c['INSTALL_DIR'] + '/state-admin', '--node', node, '--confirm', node]
    requested = utc_now()
    try:
        result = subprocess.run(argv, capture_output=True, text=True, timeout=60)
        rc, stdout, stderr = result.returncode, result.stdout, result.stderr
    except subprocess.TimeoutExpired:
        rc, stdout, stderr = None, '', 'vmctl node-revoke timed out after 60 s'
    try:
        output = json.loads(stdout)
    except ValueError:
        output = None
    ok = rc == 0 and output == {'node_id': node, 'revoked': True}
    return record(m1 + '/revoke.json', {
        'outcome': 'pass' if ok else 'fail', 'node_id': node, 'requested_at': requested, 'vmctl_rc': rc,
        'output': output, 'stderr': stderr.strip()[-400:],
        'node_before': {k: view.get(k) for k in ('state', 'sequence', 'last_heartbeat', 'certificate_expires_at')}})


def verify(config_path, c, observe):
    m1 = c['LOG_DIR'] + '/m1'
    done = private_file(m1 + '/revoke.json')
    require(done is not None and json.loads(done).get('outcome') == 'pass', 'revocation is not recorded as passed')
    require(not os.path.lexists(m1 + '/revoke-verify.json'), 'revoke-verify.json already exists')
    node = c['M1_NODE']
    try:
        first = node_view(config_path, node)
        time.sleep(observe)
        second = node_view(config_path, node)
    except VmError as exc:
        return record(m1 + '/revoke-verify.json', {'outcome': 'fail', 'reason': str(exc)[:400]})
    keys = ('state', 'sequence', 'last_heartbeat', 'certificate_expires_at')
    revoked = all(str(v.get('state', '')).lower() == 'revoked' for v in (first, second))
    # An absent heartbeat in both reads is not evidence that heartbeats stopped.
    quiet = utc_time(first.get('last_heartbeat')) and first.get('last_heartbeat') == second.get('last_heartbeat')
    out = {'outcome': 'pass' if revoked and quiet else 'fail', 'observe_s': observe,
           'first': {k: first.get(k) for k in keys}, 'second': {k: second.get(k) for k in keys}}
    if not revoked:
        out['reason'] = 'node does not read Revoked'
    elif not quiet:
        out['reason'] = 'a heartbeat was accepted after revocation' if utc_time(first.get('last_heartbeat')) \
            and utc_time(second.get('last_heartbeat')) else 'last_heartbeat missing or invalid'
    return record(m1 + '/revoke-verify.json', out)


def observe_seconds(text):
    if not re.fullmatch(r'[1-9][0-9]{0,2}', text) or int(text) > 900:
        raise argparse.ArgumentTypeError('observe must be 1..900 seconds')
    return int(text)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('config')
    sub = parser.add_subparsers(dest='step', required=True)
    rev = sub.add_parser('revoke')
    rev.add_argument('--node', required=True)
    rev.add_argument('--confirm', required=True)
    rev.add_argument('--acknowledge-irreversible', action='store_true')
    sub.add_parser('verify').add_argument('--observe', type=observe_seconds, default=120)
    args = parser.parse_args(argv)
    if not sys.flags.isolated:
        print('node_revoke.py: refused: run with /usr/bin/python3 -I (isolated mode)', file=sys.stderr)
        return 2
    try:
        require(os.path.isabs(args.config), 'config path must be absolute')
        c = load_config(args.config)
        if args.step == 'revoke':
            return revoke(args.config, c, args.node, args.confirm, args.acknowledge_irreversible)
        return verify(args.config, c, args.observe)
    except Refused as exc:
        print('node_revoke.py: refused: %s' % exc, file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
