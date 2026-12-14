"""Offline L08D archive scope review. No host reads, file moves or apply mode.

Usage: python3 -I -B scripts/lab/release_n_retained_manifest.py BASELINE_SHA256
Supply one fresh sanitized JSON observation on stdin. The pin is SHA-256 of
the independently reviewed baseline in canonical form (canonical below).
Validate the baseline with review() before retaining that pin independently.
No paths are opened. Never supply credential bytes, credential hashes or raw
journals. metadata_sha256 binds an independently reviewed metadata-only tree
inventory (relative names, kinds, identities, modes, links, sizes and change
times). The collector must exclude file contents. Supply unit hashes separately.

The comparison requires the same stopped, drained, post-network-recovery
state on the same boot. It cannot establish authenticity or future stability,
authorize account removal, override T3, select a destination or verify a move.
"""
import hashlib
import json
import re
import sys
import uuid


LIMIT = 128 << 10
RUN = 'service-split-369368dfb1a4'
DATA = '/var/lib/agents-cloud'
UNIT_ROOT = '/etc/systemd/system/'
UNITS = {UNIT_ROOT + 'shapebox-' + name + '.service': state for name, state in
         (('node', 'disabled'), ('helper', 'disabled'), ('network', 'static'))}
# Only these top-level installation objects are within the review. The work
# directory, reports, schema, runtime workspace and account are never entries.
DIRECTORIES = {
    '/etc/shapebox-services': (0, 0o700),
    '/opt/shapebox-services': (0, 0o755),
    '/var/lib/shapebox-node': (0, 0o700),
    DATA + '/service-agent': (61002, 0o700),
    DATA + '/service-network': (0, 0o700),
    DATA + '/service-install': (0, 0o700),
}
# Release manifest in docs/reports/release-n-lw8-disk-2026-12-13.md.
AGENT = '07ecbf3ea5f500686a3b9f39382249d23ff1149b4a2b252257ec586fcd8d6137'
ACCOUNT = dict(name='shapebox', group='shapebox', uid=61002, gid=61002,
               home='/nonexistent', shell='/usr/sbin/nologin', password_locked=True,
               home_absent=True, numeric_records_match=True, supplementary_groups=[],
               group_members=[], active_processes=0)
CLEANUP = dict(machines=2, deleted=2, checkpoints=20, retired=20, machine_holds=0,
               checkpoint_holds=0, resume_copy_holds=0, cold_source_holds=0,
               pending_operations=0, typed_cleanup_verified=True, workspace_drained=True,
               runtime_processes=0, runtime_namespaces=0, helper_socket_absent=True,
               control_plane_stopped=True, forwarding_restored=True, unit_links_absent=True,
               no_nested_mounts=True, trusted_ancestors=True, complete_inventory=True)


def require(ok):
    if not ok:
        raise ValueError('retained manifest refused')


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii')


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs))
    return result


def fields(obj, names):
    require(type(obj) is dict and obj.keys() == names)


def digest(value):
    require(type(value) is str and re.fullmatch('[a-f0-9]{64}', value) and value != '0' * 64)


def anchor(path):
    parent, _, name = path.rpartition('/')
    require(parent in ('/etc', '/opt', '/var/lib', DATA))
    prefixes = ('.agents-cloud-recovery-', '.agents-cloud-teardown-', '.shapebox-node-teardown-')
    if parent == DATA:
        prefixes += ('.recovery-',)
    require(any(name.startswith(prefix) and re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}',
                                                        name[len(prefix):]) for prefix in prefixes))


def identity(row, owner, mode, seen):
    require(type(row['uid']) is int and type(row['gid']) is int and row['uid'] == row['gid'] == owner
            and type(row['mode']) is int and row['mode'] == mode)
    pair = (row['device'], row['inode'])
    require(all(type(n) is int and 0 < n < 2**64 for n in pair) and pair not in seen)
    seen.add(pair)


def review(raw):
    require(type(raw) is bytes and 0 < len(raw) <= LIMIT)
    obj = json.loads(raw.decode('utf-8'), object_pairs_hook=unique)
    fields(obj, {'version', 'run_id', 'failed', 'host_sha256', 'boot_id', 'node_id', 'schema',
                 'plan_sha256', 'intent_plan_sha256', 'complete_plan_sha256', 'result_sha256',
                 'cleanup_receipt_sha256', 'agent_sha256', 'network', 'account', 'cleanup',
                 'installation', 'preserve_anchors'})
    require(type(obj['version']) is int and obj['version'] == 1 and obj['run_id'] == RUN
            and obj['failed'] is True and obj['agent_sha256'] == AGENT)
    for name in ('host_sha256', 'plan_sha256', 'result_sha256', 'cleanup_receipt_sha256'):
        digest(obj[name])
    require(obj['intent_plan_sha256'] == obj['complete_plan_sha256'] == obj['plan_sha256'])
    require(type(obj['boot_id']) is str)
    boot = uuid.UUID(obj['boot_id'])
    require(boot.int and str(boot) == obj['boot_id'])
    require(type(obj['node_id']) is str and re.fullmatch('[0-9a-f]{32}', obj['node_id'])
            and type(obj['schema']) is str and re.fullmatch('node_smoke_[0-9a-f]{12}', obj['schema']))
    # JSON equality distinguishes false from zero and integer from float.
    require(canonical(obj['account']) == canonical(ACCOUNT) and canonical(obj['cleanup']) == canonical(CLEANUP))
    network = obj['network']
    fields(network, {'boot_id', 'journal_files', 'original_sha256', 'current_sha256'})
    digest(network['original_sha256'])
    require(network['boot_id'] == obj['boot_id'] and network['current_sha256'] == network['original_sha256']
            and network['journal_files'] == ['complete.json', 'intent.json', 'rollback.json', 'rolled-back.json'])

    seen = set()
    base = {'device', 'inode', 'uid', 'gid', 'mode', 'kind'}
    installation = obj['installation']
    fields(installation, DIRECTORIES.keys() | UNITS.keys())
    for path, state in UNITS.items():
        row = installation[path]
        fields(row, base | {'sha256', 'plan_unit_sha256', 'links', 'unit_file_state', 'active_state',
                            'main_pid', 'drop_ins', 'pending_jobs', 'cgroup_empty'})
        identity(row, 0, 0o644, seen)
        digest(row['sha256'])
        require(row['kind'] == 'file' and row['sha256'] == row['plan_unit_sha256']
                and type(row['links']) is int and row['links'] == 1
                and row['unit_file_state'] == state and row['active_state'] == 'inactive'
                and type(row['main_pid']) is int and row['main_pid'] == 0
                and row['drop_ins'] == [] and row['pending_jobs'] == [] and row['cgroup_empty'] is True)
    anchors = obj['preserve_anchors']
    require(type(anchors) is dict and len(anchors) == 32)
    for path in anchors:
        anchor(path)
    for path, row in (*installation.items(), *anchors.items()):
        if path in UNITS:
            continue
        fields(row, base | {'metadata_sha256'})
        owner, mode = DIRECTORIES.get(path, (0, 0o700))
        identity(row, owner, mode, seen)
        require(row['kind'] == 'directory')
        digest(row['metadata_sha256'])
    return obj


def validate(raw, baseline_sha256):
    digest(baseline_sha256)
    obj = review(raw)
    require(hashlib.sha256(canonical(obj)).hexdigest() == baseline_sha256)
    return dict(scope='offline-retained-archive-review', run_id=RUN, applicable=False,
                installation_objects=len(obj['installation']), preserved_anchors=len(obj['preserve_anchors']))


def main():
    try:
        require(len(sys.argv) == 2)
        result = validate(sys.stdin.buffer.read(LIMIT + 1), sys.argv[1])
    except (ValueError, RecursionError, OSError):
        print('retained manifest refused', file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
