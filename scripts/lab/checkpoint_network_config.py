"""Bounded private inputs and exact five-binary pins for network acceptance."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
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
    check(type(config) is dict and set(config) == {'version', 'endpoint', 'run_id', 'credential_file',
          'source_commit', 'binary_sha256'} and type(config['version']) is int and config['version'] == 1, 'Invalid network acceptance configuration')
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
    return config


def public_provenance(config):
    return {key: config[key] for key in ('version', 'endpoint', 'run_id', 'source_commit', 'binary_sha256')}
