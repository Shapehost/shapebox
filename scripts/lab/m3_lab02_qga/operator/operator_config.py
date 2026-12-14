#!/usr/bin/env python3
"""Validate one M3 lab02 operator config for one helper; print the checked values.

One config file per rerun names every run-specific path. It is parsed, never
sourced: only `KEY=VALUE` lines, `#` comments and blank lines, no quoting, every
key exactly once. Paths must be absolute, canonical and use only
`[A-Za-z0-9._+/-]`, so the values are safe to use unquoted in a shell word.

On success the values are printed as `KEY=VALUE` lines in a fixed order; on any
refusal the reason goes to stderr and the exit status is 2. Every check is
read-only: nothing is created, changed or removed.

`--helper start` adds the two start conditions that `run.sh` enforces before it
claims LOG_DIR: a fresh memory-headroom gate pass (`LOG_DIR/gate.passed`, written
by gate-watch.sh for this exact config) and the post-rotation start slot (from
rotation-watch.sh's `LOG_DIR/rotation.current` and `LOG_DIR/rotation.last`).
`--helper gate --reading-stdin` evaluates one VM memory reading and prints `ok ...`
(exit 0) or `fail ...` (exit 1). The reading is the line `docker <Name> <MemTotal>`
from the Docker engine's `docker info`, then the Colima VM's hostname,
`/proc/meminfo` and `/proc/pressure/memory`. The engine and the VM must be the
same machine (hostname and MemTotal agree), so a reading of another Colima
profile or another Docker context never passes.
"""
import argparse
import calendar
import hashlib
import json
import os
import re
import stat
import sys
import time

KEYS = (
    'ORIGIN', 'INSTALL_DIR', 'VMCTL', 'VMCTL_SHA256', 'RUNNER_CHECKOUT', 'RUNNER_SHA256',
    'RUNNER_CONFIG', 'STAGE_DIR', 'LOG_DIR', 'WORK_DIR', 'GATE_ALLOW_CONTAINERS',
    'GATE_MODE', 'GATE_MEM_FLOOR_MIB', 'GATE_READINGS', 'GATE_INTERVAL_S', 'GATE_PSI_SOME_AVG60_MAX',
    'START_SLOT_S', 'EXPECTED_RUN_S', 'ROTATION_MARGIN_S',
    'M1_ROLE', 'M1_PROJECT', 'M1_TEMPLATE', 'M1_NODE', 'M1_REQUEST',
)
PATH_KEYS = ('INSTALL_DIR', 'VMCTL', 'RUNNER_CHECKOUT', 'RUNNER_CONFIG', 'STAGE_DIR', 'LOG_DIR', 'WORK_DIR')
PATH_RE = re.compile(r'/[A-Za-z0-9._+/-]{1,1023}')
SHA_RE = re.compile(r'[0-9a-f]{64}')
ORIGIN_RE = re.compile(r'https://127\.0\.0\.1:([1-9][0-9]{0,4})')
NAME_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}')
ROLE_RE = re.compile(r'[a-z][a-z0-9-]{0,31}')
LINE_RE = re.compile(r'([A-Z][A-Z0-9_]*)=([^\s]*)')
RUNNER = 'scripts/lab/persistent_user_workflow.py'
# Files run.sh writes into LOG_DIR. Any of them present means the directory is spent.
RUN_FILES = ('run.started', 'run.ended', 'run.rc', 'run.stdout', 'run.stderr', 'run.pins',
             'docker-events.txt', 'sampler.log', 'sampler.err')
HELPERS = ('vm', 'rotation', 'gate', 'sampler', 'run', 'start', 'm1', 'revoke')
HEX32_RE = re.compile(r'[0-9a-f]{32}')
REQUEST_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,63}')
DECIMAL_RE = re.compile(r'([0-9]{1,2})\.([0-9]{2})')
INT_RE = re.compile(r'[1-9][0-9]{0,5}')
# Integer settings: (minimum, maximum). The memory floor's minimum is the measured
# executor need plus margin: initial admission needed 959 MiB (768 - current + 256),
# the probe's non-reclaimable peak was 470 MiB, and other projects can grow while
# the run lasts, so a floor below 2 GiB is refused. The VM has ~3.8 GiB usable.
INT_RANGES = {
    'GATE_MEM_FLOOR_MIB': (2048, 3584),
    'GATE_READINGS': (2, 30),
    'GATE_INTERVAL_S': (30, 600),
    'START_SLOT_S': (120, 1500),
    'EXPECTED_RUN_S': (300, 2400),
    'ROTATION_MARGIN_S': (300, 1800),
}
GATE_MODES = ('headroom', 'strict')
PSI_MAX_CEILING = 1000  # hundredths: GATE_PSI_SOME_AVG60_MAX is at most 10.00 (%)
# Node certificates last one hour and the agent renews them 15 minutes before
# expiry (docs/operator/nodes.md), so rotations are ~45 minutes apart: a
# certificate expiring at E was issued at E - 3600 and is replaced at about E - 900.
CERT_LIFETIME_S = 3600
RENEW_LEAD_S = 900
ROTATION_INTERVAL_S = CERT_LIFETIME_S - RENEW_LEAD_S
ROTATION_SETTLE_S = 60      # never start inside the first minute after a rotation
ROTATION_SEEN_SKEW_S = 120  # watcher-seen time vs expiry - lifetime (15 s polls + clock skew)
ROTATION_POLL_MAX_AGE_S = 60
GATE_PASS_MAX_AGE_S = 300
MAX_CONFIG = 16384
MAX_JSON = 1048576


class Refused(Exception):
    pass


def require(condition, message):
    if not condition:
        raise Refused(message)


def lstat(path, what):
    try:
        return os.lstat(path)
    except OSError as exc:
        raise Refused('%s: %s missing or unreadable (%s)' % (what, path, type(exc).__name__))


def owned(path, what, kind, private):
    info = lstat(path, what)
    if kind == 'dir':
        require(stat.S_ISDIR(info.st_mode), '%s: %s is not a directory (symlinks refused)' % (what, path))
    else:
        require(stat.S_ISREG(info.st_mode), '%s: %s is not a regular file (symlinks refused)' % (what, path))
    require(info.st_uid == os.getuid(), '%s: %s is not owned by the operator' % (what, path))
    mask = 0o077 if private else 0o022
    require(info.st_mode & mask == 0, '%s: %s mode %o is too open' % (what, path, stat.S_IMODE(info.st_mode)))
    return info


def read_owned(path, what, private, limit=None):
    """Read a regular owned file through the inode that was checked, never a swapped-in one."""
    info = owned(path, what, 'file', private)
    require(limit is None or info.st_size <= limit, '%s: %s is too large' % (what, path))
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise Refused('%s: %s cannot be opened (%s)' % (what, path, type(exc).__name__))
    with os.fdopen(fd, 'rb') as stream:
        opened = os.fstat(stream.fileno())
        require((opened.st_dev, opened.st_ino) == (info.st_dev, info.st_ino) and stat.S_ISREG(opened.st_mode),
                '%s: %s changed while it was checked' % (what, path))
        return stream.read() if limit is None else stream.read(limit + 1)


def sha256(path, what):
    return hashlib.sha256(read_owned(path, what, False)).hexdigest()


def not_writable_by_others(path, what):
    """The directory holding an executed file: operator-owned, so nobody else can swap the file."""
    owned(os.path.dirname(path), what + ' directory', 'dir', False)


def inside(path, root):
    return path == root or path.startswith(root + '/')


def parse(config_path):
    raw = read_owned(config_path, 'config', True, MAX_CONFIG)
    require(len(raw) <= MAX_CONFIG, 'config: file too large')
    try:
        text = raw.decode('ascii')
    except UnicodeDecodeError:
        raise Refused('config: non-ASCII content')
    values = {}
    for number, line in enumerate(text.split('\n'), 1):
        if line == '' or line.startswith('#'):
            continue
        match = LINE_RE.fullmatch(line)
        require(match is not None, 'config line %d: expected KEY=VALUE without spaces or quotes' % number)
        key, value = match.groups()
        require(key in KEYS or key == 'COLIMA_PROFILE', 'config line %d: unknown key %s' % (number, key))
        require(key not in values, 'config line %d: duplicate key %s' % (number, key))
        values[key] = value
    missing = [key for key in KEYS if key not in values]
    require(not missing, 'config: missing keys ' + ','.join(missing))
    if 'COLIMA_PROFILE' in values:
        profile = values['COLIMA_PROFILE']
        require(profile != 'default' and re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,54}[a-z0-9])?', profile),
                'COLIMA_PROFILE must name a dedicated profile with a DNS-safe hostname')
    return values


def check_syntax(c):
    require(ORIGIN_RE.fullmatch(c['ORIGIN']) and int(ORIGIN_RE.fullmatch(c['ORIGIN']).group(1)) <= 65535,
            'ORIGIN must be https://127.0.0.1:<port> (the loopback origin)')
    for key in PATH_KEYS:
        value = c[key]
        require(PATH_RE.fullmatch(value) is not None, '%s must be an absolute path of [A-Za-z0-9._+/-]' % key)
        parts = value.split('/')[1:]
        require(all(part not in ('', '.', '..') for part in parts), '%s must not contain empty, . or .. components' % key)
        require(os.path.realpath(value) == value, '%s must be canonical (no symlinked components)' % key)
    for key in ('VMCTL_SHA256', 'RUNNER_SHA256'):
        require(SHA_RE.fullmatch(c[key]) is not None, '%s must be 64 lowercase hex digits' % key)
    names = c['GATE_ALLOW_CONTAINERS'].split(',') if c['GATE_ALLOW_CONTAINERS'] else []
    require(all(NAME_RE.fullmatch(name) for name in names), 'GATE_ALLOW_CONTAINERS must be comma-separated container names')
    require(len(set(names)) == len(names), 'GATE_ALLOW_CONTAINERS has duplicates')
    # The run's outputs must not land in the install, the executor stage or the checkout.
    for key in ('WORK_DIR', 'LOG_DIR'):
        for root in ('INSTALL_DIR', 'STAGE_DIR', 'RUNNER_CHECKOUT'):
            require(not inside(c[key], c[root]), '%s must not be inside %s' % (key, root))
    require(c['WORK_DIR'] != c['LOG_DIR'], 'WORK_DIR must differ from LOG_DIR')
    require(not inside(c['RUNNER_CONFIG'], c['WORK_DIR']), 'RUNNER_CONFIG must not be inside WORK_DIR')
    require(c['GATE_MODE'] in GATE_MODES, 'GATE_MODE must be headroom or strict')
    for key, (low, high) in INT_RANGES.items():
        require(INT_RE.fullmatch(c[key]) is not None and low <= int(c[key]) <= high,
                '%s must be an integer in %d..%d' % (key, low, high))
    require(psi_hundredths(c['GATE_PSI_SOME_AVG60_MAX']) is not None,
            'GATE_PSI_SOME_AVG60_MAX must be a percentage 0.00..10.00 with two decimals')
    require(int(c['START_SLOT_S']) > ROTATION_SETTLE_S, 'START_SLOT_S must exceed %d' % ROTATION_SETTLE_S)
    total = int(c['START_SLOT_S']) + int(c['EXPECTED_RUN_S']) + int(c['ROTATION_MARGIN_S'])
    require(total <= ROTATION_INTERVAL_S,
            'START_SLOT_S + EXPECTED_RUN_S + ROTATION_MARGIN_S is %d s; it must fit in the %d s rotation interval'
            % (total, ROTATION_INTERVAL_S))
    require(ROLE_RE.fullmatch(c['M1_ROLE']) is not None and c['M1_ROLE'] != 'admin',
            'M1_ROLE must be an ordinary role name (not admin)')
    for key in ('M1_PROJECT', 'M1_TEMPLATE', 'M1_NODE'):
        require(HEX32_RE.fullmatch(c[key]) is not None, '%s must be a 32-hex-digit ID' % key)
    require(REQUEST_RE.fullmatch(c['M1_REQUEST']) is not None, 'M1_REQUEST must match [A-Za-z0-9][A-Za-z0-9_-]{0,63}')


def psi_hundredths(text):
    match = DECIMAL_RE.fullmatch(text)
    if match is None:
        return None
    value = int(match.group(1)) * 100 + int(match.group(2))
    return value if value <= PSI_MAX_CEILING else None


def check_vmctl(c, role):
    owned(c['INSTALL_DIR'], 'INSTALL_DIR', 'dir', True)
    owned(c['INSTALL_DIR'] + '/server-ca.pem', 'INSTALL_DIR', 'file', False)
    if role is not None:
        require(ROLE_RE.fullmatch(role) is not None, 'role must match [a-z][a-z0-9-]{0,31}')
        owned(c['INSTALL_DIR'] + '/state-' + role, 'role state', 'dir', True)
    info = owned(c['VMCTL'], 'VMCTL', 'file', False)
    require(info.st_mode & stat.S_IXUSR, 'VMCTL is not executable')
    not_writable_by_others(c['VMCTL'], 'VMCTL')
    require(sha256(c['VMCTL'], 'VMCTL') == c['VMCTL_SHA256'], 'VMCTL digest differs from VMCTL_SHA256')


def check_log_dir(c):
    owned(c['LOG_DIR'], 'LOG_DIR', 'dir', True)


def check_log_dir_fresh(c):
    check_log_dir(c)
    spent = [name for name in RUN_FILES if os.path.lexists(c['LOG_DIR'] + '/' + name)]
    require(not spent, 'LOG_DIR is spent (already holds %s); use a new directory' % ','.join(spent))


def check_work_dir_fresh(c):
    work = c['WORK_DIR']
    require(not os.path.lexists(work), 'WORK_DIR %s already exists; a spent or reused work directory is refused' % work)
    owned(os.path.dirname(work), 'WORK_DIR parent', 'dir', True)


def check_runner(c):
    owned(c['RUNNER_CHECKOUT'], 'RUNNER_CHECKOUT', 'dir', False)
    for sub in ('/scripts', '/scripts/lab'):
        owned(c['RUNNER_CHECKOUT'] + sub, 'RUNNER_CHECKOUT', 'dir', False)
    require(sha256(c['RUNNER_CHECKOUT'] + '/' + RUNNER, 'runner') == c['RUNNER_SHA256'],
            'runner digest differs from RUNNER_SHA256')
    owned(c['STAGE_DIR'], 'STAGE_DIR', 'dir', True)
    raw = read_owned(c['STAGE_DIR'] + '/staging-manifest.json', 'STAGE_DIR', True, MAX_JSON)
    try:
        manifest = json.loads(raw)
        pinned = manifest['files']['executor.py']
    except (OSError, ValueError, KeyError, TypeError):
        raise Refused('STAGE_DIR: staging-manifest.json does not pin executor.py')
    executor = c['STAGE_DIR'] + '/executor.py'
    require(sha256(executor, 'staged executor') == pinned, 'staged executor.py differs from staging-manifest.json')
    raw = read_owned(c['RUNNER_CONFIG'], 'RUNNER_CONFIG', True, MAX_JSON)
    try:
        workflow = json.loads(raw)
        bound = {k: workflow[k] for k in ('origin', 'vmctl', 'vmctl_sha256', 'browser_executor', 'browser_executor_sha256')}
    except (OSError, ValueError, KeyError, TypeError):
        raise Refused('RUNNER_CONFIG is not a workflow config')
    expected = {'origin': c['ORIGIN'], 'vmctl': c['VMCTL'], 'vmctl_sha256': c['VMCTL_SHA256'],
                'browser_executor': executor, 'browser_executor_sha256': pinned}
    for key, value in expected.items():
        require(bound[key] == value, 'RUNNER_CONFIG %s does not match the operator config / executor stage' % key)


def parse_utc(text):
    """Epoch seconds of an RFC 3339 UTC time ("...Z" or "+00:00", optional fraction), else None."""
    match = re.fullmatch(r'(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(\.\d{1,9})?(Z|\+00:00)', text or '')
    if match is None:
        return None
    try:
        parts = tuple(int(g) for g in match.groups()[:6])
        return calendar.timegm(time.struct_time(parts + (0, 0, 0))) if 1 <= parts[1] <= 12 and parts[2] <= 31 \
            and parts[3] < 24 and parts[4] < 60 and parts[5] < 60 else None
    except (ValueError, OverflowError):
        return None


def utc(epoch):
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(epoch))


def fields(raw, what):
    """`key=value` words of a one-line status file."""
    try:
        text = raw.decode('ascii')
    except UnicodeDecodeError:
        raise Refused('%s: non-ASCII content' % what)
    require(text.endswith('\n') and text.count('\n') == 1, '%s: expected exactly one line' % what)
    out = {}
    for word in text.split():
        key, sep, value = word.partition('=')
        require(sep == '=' and key and key not in out, '%s: malformed field %r' % (what, word[:40]))
        out[key] = value
    return out


def epoch_field(values, key, what):
    require(re.fullmatch(r'[1-9][0-9]{8,10}', values.get(key, '')) is not None, '%s: %s missing or invalid' % (what, key))
    return int(values[key])


def config_sha256(config_path):
    return hashlib.sha256(read_owned(config_path, 'config', True, MAX_CONFIG)).hexdigest()


def check_gate_pass(c, config_path, now):
    """gate-watch.sh's last pass: for this exact config and at most GATE_PASS_MAX_AGE_S old."""
    path = c['LOG_DIR'] + '/gate.passed'
    values = fields(read_owned(path, 'gate pass (run gate-watch.sh first)', True, 4096), 'gate.passed')
    passed = epoch_field(values, 'epoch', 'gate.passed')
    require(values.get('config_sha256') == config_sha256(config_path), 'gate.passed was written for another config')
    require(values.get('mode') == c['GATE_MODE'] and values.get('floor_mib') == c['GATE_MEM_FLOOR_MIB']
            and values.get('readings') == c['GATE_READINGS'], 'gate.passed does not match the configured gate')
    docker = DOCKER_LINE_RE.fullmatch('docker %s %s' % (values.get('docker_name', ''), values.get('docker_mem_total', '')))
    require(docker is not None, 'gate.passed does not name the measured Docker engine')
    if 'COLIMA_PROFILE' in c:
        require(docker.group(1) == 'colima-' + c['COLIMA_PROFILE'], 'gate.passed names another profile')
    age = now - passed
    require(0 <= age <= GATE_PASS_MAX_AGE_S,
            'gate pass is %d s old; it must be 0..%d s old (rerun gate-watch.sh)' % (age, GATE_PASS_MAX_AGE_S))
    return {'START_GATE_PASS_AGE_S': str(age), 'START_DOCKER_ENGINE': docker.group(1) + '/' + docker.group(2)}


def slot_decision(now, seen, expiry, slot_s, run_s, margin_s):
    """Return (issued, next_rotation, expected_end) or raise Refused. Pure, for tests."""
    issued = expiry - CERT_LIFETIME_S
    next_rotation = expiry - RENEW_LEAD_S
    require(abs(seen - issued) <= ROTATION_SEEN_SKEW_S,
            'rotation seen at %s but the certificate expiring %s was issued at %s; the 1 h lifetime does not hold'
            % (utc(seen), utc(expiry), utc(issued)))
    elapsed = now - issued
    require(elapsed >= ROTATION_SETTLE_S, 'only %d s since the rotation at %s; wait until %d s'
            % (elapsed, utc(issued), ROTATION_SETTLE_S))
    require(elapsed <= slot_s, 'outside the start slot: %d s since the rotation at %s (START_SLOT_S %d); wait for the next rotation'
            % (elapsed, utc(issued), slot_s))
    expected_end = now + run_s
    require(expected_end + margin_s <= next_rotation,
            'expected end %s is within %d s of the next predicted rotation %s'
            % (utc(expected_end), margin_s, utc(next_rotation)))
    return issued, next_rotation, expected_end


def check_slot(c, now):
    """Start slot from rotation-watch.sh's live poll and its last observed rotation."""
    current = fields(read_owned(c['LOG_DIR'] + '/rotation.current', 'rotation poll (run rotation-watch.sh)', True, 4096),
                     'rotation.current')
    polled = epoch_field(current, 'polled', 'rotation.current')
    require('error' not in current, 'rotation-watch.sh last poll failed (%s)' % current.get('error', '')[:40])
    require(-5 <= now - polled <= ROTATION_POLL_MAX_AGE_S,
            'rotation-watch.sh last polled %d s ago; it must be running (max %d s)' % (now - polled, ROTATION_POLL_MAX_AGE_S))
    require(current.get('state', '').lower() == 'ready', 'node state is %r, not ready' % current.get('state', '')[:40])
    expiry = parse_utc(current.get('expiry', ''))
    require(expiry is not None, 'rotation.current: invalid certificate expiry')
    last = fields(read_owned(c['LOG_DIR'] + '/rotation.last', 'observed rotation (none seen since rotation-watch.sh started)',
                             True, 4096), 'rotation.last')
    seen = epoch_field(last, 'seen', 'rotation.last')
    require(last.get('expiry') == current.get('expiry'),
            'the current certificate was not observed being installed by this rotation-watch.sh')
    issued, next_rotation, expected_end = slot_decision(
        now, seen, expiry, int(c['START_SLOT_S']), int(c['EXPECTED_RUN_S']), int(c['ROTATION_MARGIN_S']))
    return {'START_ROTATION_AT': utc(issued), 'START_SINCE_ROTATION_S': str(now - issued),
            'START_NEXT_ROTATION_AT': utc(next_rotation), 'START_EXPECTED_END_AT': utc(expected_end)}


DOCKER_LINE_RE = re.compile(r'docker ([A-Za-z0-9][A-Za-z0-9.-]{0,63}) ([1-9][0-9]{0,15})')
HOSTNAME_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9.-]{0,63}')


def evaluate_reading(text, floor_mib, psi_max_hundredths, profile=None):
    """One VM reading: `docker <Name> <MemTotal>`, the VM hostname, /proc/meminfo,
    /proc/pressure/memory. Returns (ok, detail)."""
    lines = text.split('\n', 2)
    docker = DOCKER_LINE_RE.fullmatch(lines[0]) if len(lines) == 3 else None
    if docker is None or HOSTNAME_RE.fullmatch(lines[1]) is None:
        return False, 'reason=unreadable docker_line=%d vm_hostname=%d' % (
            docker is not None, len(lines) == 3 and HOSTNAME_RE.fullmatch(lines[1]) is not None)
    hostname, text = lines[1], lines[2]
    total = re.findall(r'^MemTotal:\s+([0-9]{1,12}) kB$', text, re.M)
    if len(total) != 1:
        return False, 'reason=unreadable memtotal=%d' % len(total)
    vm = 'docker=%s docker_mem_total=%s vm=%s vm_mem_total=%d' % (
        docker.group(1), docker.group(2), hostname, int(total[0]) * 1024)
    # docker info reports the engine host's MemTotal in bytes (kB from /proc/meminfo x 1024).
    if docker.group(1) != hostname or int(docker.group(2)) != int(total[0]) * 1024:
        return False, vm + ' reason=docker_engine_is_not_this_vm'
    if profile and hostname != 'colima-' + profile:
        return False, vm + ' reason=wrong_colima_profile'
    avail = re.findall(r'^MemAvailable:\s+([0-9]{1,12}) kB$', text, re.M)
    some = re.findall(r'^some avg10=([0-9]+\.[0-9]{2}) avg60=([0-9]+\.[0-9]{2}) avg300=[0-9]+\.[0-9]{2} total=[0-9]+$', text, re.M)
    full = re.findall(r'^full avg10=([0-9]+\.[0-9]{2}) avg60=[0-9]+\.[0-9]{2} avg300=[0-9]+\.[0-9]{2} total=[0-9]+$', text, re.M)
    if len(avail) != 1 or len(some) != 1 or len(full) != 1:
        return False, 'reason=unreadable meminfo=%d psi_some=%d psi_full=%d' % (len(avail), len(some), len(full))
    kib = int(avail[0])
    some60 = some[0][1]
    full10 = full[0]
    detail = 'mem_avail_kib=%d full_avg10=%s some_avg60=%s %s' % (kib, full10, some60, vm)
    if kib < floor_mib * 1024:
        return False, detail + ' reason=below_floor_%d_mib' % floor_mib
    if full10 != '0.00':
        return False, detail + ' reason=psi_full_avg10_nonzero'
    whole, frac = some60.split('.')
    if int(whole) * 100 + int(frac) >= psi_max_hundredths:
        return False, detail + ' reason=psi_some_avg60_at_or_above_%d.%02d' % divmod(psi_max_hundredths, 100)
    return True, detail


def validate(config_path, helper, role=None):
    c = parse(config_path)
    check_syntax(c)
    if helper == 'vm':
        check_vmctl(c, role)
    elif helper == 'rotation':
        check_vmctl(c, 'admin')
        check_log_dir(c)
    elif helper == 'gate':
        check_log_dir(c)
        check_work_dir_fresh(c)
    elif helper == 'sampler':
        check_log_dir(c)
    elif helper in ('run', 'start'):
        check_vmctl(c, None)
        check_runner(c)
        check_work_dir_fresh(c)
        check_log_dir_fresh(c)
    elif helper == 'm1':
        check_vmctl(c, c['M1_ROLE'])
        check_vmctl(c, 'admin')
        check_log_dir(c)
    elif helper == 'revoke':
        check_vmctl(c, 'admin')
        check_vmctl(c, c['M1_ROLE'])
        check_log_dir(c)
    return c


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--helper', required=True, choices=HELPERS)
    parser.add_argument('--role')
    parser.add_argument('--reading-stdin', action='store_true')
    parser.add_argument('config')
    args = parser.parse_args(argv)
    if not sys.flags.isolated:
        print('refused: run with /usr/bin/python3 -I (isolated mode)', file=sys.stderr)
        return 2
    if (args.role is not None) != (args.helper == 'vm'):
        print('refused: --role applies to, and is required by, --helper vm', file=sys.stderr)
        return 2
    if args.reading_stdin and args.helper not in ('gate', 'sampler'):
        print('refused: --reading-stdin applies only to --helper gate or sampler', file=sys.stderr)
        return 2
    if not os.path.isabs(args.config):
        print('refused: config path must be absolute', file=sys.stderr)
        return 2
    extra = {}
    try:
        c = validate(args.config, args.helper, args.role)
        if args.helper == 'start':
            now = int(time.time())
            extra.update(check_gate_pass(c, args.config, now))
            extra.update(check_slot(c, now))
    except Refused as exc:
        print('refused: %s' % exc, file=sys.stderr)
        return 2
    if args.reading_stdin:
        ok, detail = evaluate_reading(sys.stdin.read(65536), int(c['GATE_MEM_FLOOR_MIB']),
                                      psi_hundredths(c['GATE_PSI_SOME_AVG60_MAX']), c.get('COLIMA_PROFILE'))
        print(('ok ' if ok else 'fail ') + detail)
        return 0 if ok else 1
    if args.helper in ('gate', 'sampler', 'start'):
        print('COLIMA_PROFILE=' + c.get('COLIMA_PROFILE', ''))
    for key in KEYS:
        print('%s=%s' % (key, c[key]))
    for key in sorted(extra):
        print('%s=%s' % (key, extra[key]))
    return 0


if __name__ == '__main__':
    sys.exit(main())
