#!/usr/bin/env python3
"""Validate one M3 lab02 operator config for one helper; print the checked values.

One config file per rerun names every run-specific path. It is parsed, never
sourced: only `KEY=VALUE` lines, `#` comments and blank lines, no quoting, every
key exactly once. Paths must be absolute, canonical and use only
`[A-Za-z0-9._+/-]`, so the values are safe to use unquoted in a shell word.

On success the values are printed as `KEY=VALUE` lines in a fixed order; on any
refusal the reason goes to stderr and the exit status is 2. Every check is
read-only: nothing is created, changed or removed.
"""
import argparse
import hashlib
import json
import os
import re
import stat
import sys

KEYS = (
    'ORIGIN', 'INSTALL_DIR', 'VMCTL', 'VMCTL_SHA256', 'RUNNER_CHECKOUT', 'RUNNER_SHA256',
    'RUNNER_CONFIG', 'STAGE_DIR', 'LOG_DIR', 'WORK_DIR', 'GATE_ALLOW_CONTAINERS',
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
HELPERS = ('vm', 'rotation', 'gate', 'sampler', 'run')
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
        require(key in KEYS, 'config line %d: unknown key %s' % (number, key))
        require(key not in values, 'config line %d: duplicate key %s' % (number, key))
        values[key] = value
    missing = [key for key in KEYS if key not in values]
    require(not missing, 'config: missing keys ' + ','.join(missing))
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
    elif helper == 'run':
        check_vmctl(c, None)
        check_runner(c)
        check_work_dir_fresh(c)
        check_log_dir_fresh(c)
    return c


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--helper', required=True, choices=HELPERS)
    parser.add_argument('--role')
    parser.add_argument('config')
    args = parser.parse_args(argv)
    if (args.role is not None) != (args.helper == 'vm'):
        print('refused: --role applies to, and is required by, --helper vm', file=sys.stderr)
        return 2
    if not os.path.isabs(args.config):
        print('refused: config path must be absolute', file=sys.stderr)
        return 2
    try:
        c = validate(args.config, args.helper, args.role)
    except Refused as exc:
        print('refused: %s' % exc, file=sys.stderr)
        return 2
    for key in KEYS:
        print('%s=%s' % (key, c[key]))
    return 0


if __name__ == '__main__':
    sys.exit(main())
