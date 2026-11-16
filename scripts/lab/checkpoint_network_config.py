"""Bounded private inputs and exact five-binary pins for network acceptance."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
from urllib.parse import urlsplit

NAMES = ('control-plane', 'vmctl', 'node-agent', 'guest-agent', 'lab-network-io')
PROFILE = dict(version=1, capability='network-rebind-v1', interface='eth0', dns='1.1.1.1',
               ipv6_disabled=True, initial_rebind_sequence=0)


def check(ok, message):
    if not ok: raise RuntimeError(message)


def read_private(path, bound):
    check(Path(path).is_absolute(), 'Network configuration path must be absolute')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        check(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and
              stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1 and 0 < info.st_size <= bound,
              'Unsafe network acceptance configuration file')
        data = os.read(fd, bound + 1)
        check(len(data) <= bound, 'Network acceptance configuration exceeds bound')
        return data
    finally: os.close(fd)


def load(path, binary_directory):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            check(key not in result, 'Duplicate network configuration field')
            result[key] = value
        return result
    config = json.loads(read_private(path, 16384), object_pairs_hook=unique)
    required={'version','endpoint','run_id','credential_file','source_commit','binary_sha256'}
    check(type(config) is dict and required<=set(config)<=required|{'closed_gate','qualification_observer'} and type(config['version']) is int and config['version']==1,'Invalid network acceptance configuration')
    check(isinstance(config['run_id'], str) and re.fullmatch('[0-9a-f]{32}', config['run_id']) and
          isinstance(config['source_commit'], str) and re.fullmatch('[0-9a-f]{40}', config['source_commit']),
          'Invalid network run or source pin')
    endpoint = urlsplit(config['endpoint'])
    check(endpoint.scheme in ('http', 'https') and endpoint.hostname and endpoint.path in ('', '/') and
          not endpoint.username and not endpoint.password and not endpoint.query and not endpoint.fragment and
          endpoint.port in (None, 80 if endpoint.scheme == 'http' else 443), 'Invalid network witness origin')
    # Validate private file metadata without retaining/printing its contents.
    secret = read_private(config['credential_file'], 65)
    check(re.fullmatch(b'[0-9a-f]{64}\n?', secret), 'Invalid witness credential encoding')
    pins = config['binary_sha256']
    check(type(pins) is dict and set(pins) == set(NAMES), 'Exact five-binary pins required')
    for name in NAMES:
        check(isinstance(pins[name], str) and re.fullmatch('[0-9a-f]{64}', pins[name]), 'Invalid binary digest')
        fd = os.open(Path(binary_directory) / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            check(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and info.st_mode & 0o022 == 0 and
                  info.st_mode & 0o111 and 0 < info.st_size <= 128 << 20, 'Unsafe network acceptance binary')
            digest = hashlib.sha256()
            with os.fdopen(fd, 'rb', closefd=False) as stream:
                total = 0
                for block in iter(lambda: stream.read(1 << 20), b''):
                    total += len(block)
                    check(total <= 128 << 20, 'Network acceptance binary grew beyond bound')
                    digest.update(block)
                check(total == info.st_size, 'Network acceptance binary changed size')
            check(digest.hexdigest() == pins[name], 'Network acceptance binary pin mismatch')
        finally: os.close(fd)
    if 'qualification_observer' in config:
        observer=config['qualification_observer']
        check(type(observer) is dict and set(observer)=={'path','binary_sha256'},'Invalid qualification observer pin')
        verify_root_executable(observer['path'],observer['binary_sha256'])
    if 'closed_gate' in config:
        gate = config['closed_gate']
        check(type(gate) is dict and set(gate) == {'symbol_resolver', 'binary_sha256'}, 'Invalid closed-gate observer configuration')
        verify_root_executable(gate['symbol_resolver'], gate['binary_sha256'], 64 << 20)
    return config


def public_provenance(config):
    out = {key: config[key] for key in ('version', 'endpoint', 'run_id', 'source_commit', 'binary_sha256')}
    if 'closed_gate' in config:
        out['closed_gate'] = dict(config['closed_gate'])
    if 'qualification_observer' in config:out['qualification_observer']=dict(config['qualification_observer'])
    return out


def verify_root_executable(path, expected_sha256, maximum=128 << 20, *, proc_exe=False):
    check(isinstance(path, (str, Path)) and Path(path).is_absolute() and
          isinstance(expected_sha256, str) and re.fullmatch('[0-9a-f]{64}', expected_sha256),
          'Invalid closed-gate executable pin')
    # Only the fixed /proc/<owned-pid>/exe link may be followed. Its destination
    # is checked independently by helper_identity before and after hashing.
    check(not proc_exe or re.fullmatch(r'/proc/[1-9][0-9]*/exe', str(path)), 'Invalid helper proc executable path')
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | (0 if proc_exe else os.O_NOFOLLOW))
    try:
        info = os.fstat(fd)
        check(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_mode & 0o022 == 0 and
              info.st_mode & 0o111 and 0 < info.st_size <= maximum, 'Unsafe closed-gate executable')
        digest, size = hashlib.sha256(), 0
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            for block in iter(lambda: stream.read(1 << 20), b''):
                size += len(block)
                check(size <= maximum, 'Closed-gate executable grew beyond bound')
                digest.update(block)
        after = os.fstat(fd)
        check(size == info.st_size == after.st_size and info.st_ino == after.st_ino and info.st_dev == after.st_dev and
              digest.hexdigest() == expected_sha256, 'Closed-gate executable pin mismatch')
    finally: os.close(fd)


def helper_identity(expected_sha256):
    check(isinstance(expected_sha256, str) and re.fullmatch('[0-9a-f]{64}', expected_sha256), 'Invalid helper digest')
    def main_pid():
        raw = subprocess.check_output(['systemctl', 'show', 'agents-cloud-helper.service', '--property=MainPID', '--value'], text=True, timeout=5)
        check(len(raw) <= 32 and raw.strip().isdigit() and 1 < int(raw) < 2**31, 'Closed-gate helper MainPID unavailable')
        return int(raw)
    pid = main_pid()
    proc = Path('/proc') / str(pid)
    expected = Path('/opt/agents-cloud-services/releases') / expected_sha256 / 'node-agent'
    def ticks():
        raw = (proc / 'stat').read_text()
        check(len(raw) <= 8192, 'Helper stat exceeds bound')
        value = int(raw.rsplit(')', 1)[1].split()[19])
        check(value > 0, 'Invalid helper start ticks')
        return value
    before = ticks()
    status = (proc / 'status').read_text()
    check(len(status) <= 65536, 'Helper status exceeds bound')
    fields = dict(line.split(':', 1) for line in status.splitlines() if ':' in line)
    check(set(fields.get('Uid', '').split()) == {'0'}, 'Closed-gate helper is not root')
    check(os.readlink(proc / 'exe') == str(expected), 'Closed-gate helper release identity differs')
    verify_root_executable(expected, expected_sha256)
    verify_root_executable(proc / 'exe', expected_sha256, proc_exe=True)
    check(main_pid() == pid and ticks() == before and os.readlink(proc / 'exe') == str(expected), 'Closed-gate helper changed during identity verification')
    return dict(helper_pid=pid, helper_binary=expected, helper_sha256=expected_sha256, helper_start_ticks=before)


def construct_gate_observer(config, *, work, pool_root, progress):
    gate = config.get('closed_gate')
    if gate is None:
        return None
    # Recheck the optional diagnostic executable immediately before construction;
    # initial config admission happened before the ordinary service installation.
    verify_root_executable(gate['symbol_resolver'], gate['binary_sha256'], 64 << 20)
    identity = helper_identity(config['binary_sha256']['node-agent'])
    from checkpoint_gate_observer import ClosedGateObserver
    progress.update(completed=False, external_witness_required=True, external_witness_verified=False,
                    helper_start_ticks=identity['helper_start_ticks'])
    return ClosedGateObserver(work=work, pool_root=pool_root,
        helper_pid=identity['helper_pid'], helper_binary=identity['helper_binary'], helper_sha256=identity['helper_sha256'],
        symbol_resolver=gate['symbol_resolver'], symbol_resolver_sha256=gate['binary_sha256'], progress=progress)
