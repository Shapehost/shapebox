"""Compare custody and fresh authority for the local fenced recovery fixture."""
import base64
import json
import re
import sys


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError()
    return result


def read(path):
    with open(path, 'rb') as stream:
        raw = stream.read(2**20 + 1)
    if len(raw) > 2**20:
        raise ValueError()
    return json.loads(raw, object_pairs_hook=unique)


def verify(seed, results):
    pin = seed['backup_manifest_sha256']
    bundle = results['key_bundle_in_custody']
    receipt = results['restore_receipt']
    if (not re.fullmatch('[a-f0-9]{64}', pin) or results['seed'] != seed
            or bundle['key_bundle'] != 'verified' or bundle['backup_manifest_sha256'] != pin
            or receipt['backup_manifest_sha256'] != pin or receipt['completed'] is not True
            or receipt['mode'] != 'fenced' or receipt['source_execution_key'] != 'retained'):
        raise ValueError()
    source, target = seed['source_keys'], receipt['keys']
    if not source == bundle['keys'] == receipt['source_keys']:
        raise ValueError()
    for identity in (source, target):
        for field in ('node_ca_cert_sha256', 'node_ca_spki_sha256'):
            if not re.fullmatch('[a-f0-9]{64}', identity[field]):
                raise ValueError()
        key = identity['execution_signing_public_key']
        if not re.fullmatch('[a-zA-Z0-9_-]{43}', key):
            raise ValueError()
        if base64.urlsafe_b64encode(base64.urlsafe_b64decode(key + '=')).decode() != key + '=':
            raise ValueError()
    for field in ('node_ca_cert_sha256', 'node_ca_spki_sha256', 'execution_signing_public_key'):
        if source[field] == target[field]:
            raise ValueError()


if __name__ == '__main__':
    try:
        if len(sys.argv) == 3 and sys.argv[1] == '--pin':
            pin = read(sys.argv[2])['backup_manifest_sha256']
            if not re.fullmatch('[a-f0-9]{64}', pin):
                raise ValueError()
            print(pin)
        else:
            verify(read(sys.argv[1]), read(sys.argv[2]))
    except (IndexError, KeyError, OSError, TypeError, ValueError, RecursionError):
        sys.exit('drill custody or fenced key evidence missing or inconsistent')
