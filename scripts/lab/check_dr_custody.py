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


def verify(seed, results, role):
    if role not in ('default', 'managed') or results['managed_restore_role_verified'] is not (role == 'managed'):
        raise ValueError()
    if role == 'managed':
        scratch = results['scratch_verification']
        if (set(scratch) != {'scratch_database', 'tables', 'rows', 'duration_ms', 'scratch_database_dropped'}
                or not re.fullmatch('ac_backup_verify_[a-f0-9]{32}', scratch['scratch_database'])
                or scratch['scratch_database_dropped'] is not True
                or type(scratch['duration_ms']) is not int or scratch['duration_ms'] < 0):
            raise ValueError()
        for field in ('tables', 'rows'):
            expected = seed['inventory'][field]
            if type(expected) is not int or expected < 1 or type(scratch[field]) is not int or scratch[field] != expected:
                raise ValueError()
    elif results.get('scratch_verification') is not None:
        raise ValueError()
    refusals = {
        name: 'refused: restored installation ' + reason
        for reason, probes in (
            ('keys', ('wrong_execution_key', 'source_keys')),
            ('receipt', ('impersonating_origin', 'tampered_receipt', 'missing_receipt', 'changed_receipt')),
        )
        for name in probes
    }
    if results['restored_https'] != {'healthz': 'serving', 'readyz': 'ready'}:
        raise ValueError()
    if results['startup_refusals'] != refusals:
        raise ValueError()
    pin = seed['backup_manifest_sha256']
    bundle = results['key_bundle_in_custody']
    receipt = results['restore_receipt']
    if (not re.fullmatch('[a-f0-9]{64}', pin) or results['seed'] != seed
            or bundle['key_bundle'] != 'verified' or bundle['backup_manifest_sha256'] != pin
            or receipt['backup_manifest_sha256'] != pin or receipt['completed'] is not True
            or receipt['mode'] != 'fenced' or receipt['source_execution_key'] != 'retained'):
        raise ValueError()
    if (not re.fullmatch('[a-z_][a-z0-9_]*', seed['schema']) or receipt['schema'] != seed['schema']
            or not isinstance(seed['snapshot_at'], str) or not seed['snapshot_at']
            or receipt['source_snapshot_at'] != seed['snapshot_at']):
        raise ValueError()
    # Receipt counts are rows changed. Rows already fenced at backup time
    # may also appear in the final totals, so those totals are upper bounds.
    for field in ('revoked_nodes', 'retired_node_certificates', 'revoked_auth_sessions', 'expired_bootstrap_tokens'):
        changed = receipt['fencing'][field]
        observed = results['observed_fencing'][field]
        if type(changed) is not int or type(observed) is not int or not 1 <= changed <= observed:
            raise ValueError()
        if field == 'expired_bootstrap_tokens' and observed != 1:
            raise ValueError()
    for count in (receipt['artifacts']['references'], receipt['artifacts']['verified'],
                  results['restored_state']['restorable_publications'], results['pre_backup_project_rows']):
        if type(count) is not int or count != 1:
            raise ValueError()
    for field in ('post_backup_marker_rows', 'active_node_identities', 'unrevoked_sessions'):
        count = results['restored_state'][field]
        if type(count) is not int or count != 0:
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
            verify(read(sys.argv[1]), read(sys.argv[2]), sys.argv[3])
    except (IndexError, KeyError, OSError, TypeError, ValueError, RecursionError):
        sys.exit('drill custody or fenced key evidence missing or inconsistent')
