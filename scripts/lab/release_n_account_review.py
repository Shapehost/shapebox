"""Offline account review for one failed L08D fixture, after archival.

Read sanitized JSON on stdin and compare with the SHA-256 of an independently
reviewed canonical observation. No host probes, path access or apply mode.
The caller must separately authenticate the host, boot, retained manifest and
archive receipt and prove prior absence and creation by this exact run.
Never supply passwd/shadow lines, credential hashes or file contents.

The caller supplies all UID or GID 61002 entries across accessible storage,
including group-only matches and old archives. Inspect numeric ownership by
lstat, including hidden entries. A partial scan, unreadable subtree, unexamined
mount alias or unresolved ACL is incomplete. Check other references separately
(including named/default ACLs and open files). Anchors must be independently
verified private archive directories. The two retained trees stay in place.
Their metadata_sha256 must cover a stable, complete metadata inventory.
Record the empty root-private network directory and two empty helper locks
separately. A group match confers no permissions on these three entries.
Supply every matching descendant in owned, using archive to identify the
protecting root. The helper directory itself matches by group. It is counted
once via retained_trees and excluded from owned and owned_count. A successful comparison
cannot prove completeness, continuing isolation or authorize identity reuse.

Version 2 records six existing read ACLs on per-user system journals and
one empty /run/netns self-bind. The identity is reserved to the same Shapebox
service principal only. Keep the machine ID and journal paths private. Never
supply journal contents. The collector must check trusted ancestors, the
systemd-journal NSS group in both directions, every matching ACL (no default
ACL match) and the complete mount inventory. Include every mount of 0:25
in mountinfo order. The independent canonical pin covers all file paths,
device/inode pairs, modes, links, ACL records and mount details.
"""
import hashlib
import json
import re
import sys
import uuid


LIMIT = 8 << 20
MAX_ENTRIES = 32768
RUN = 'service-split-369368dfb1a4'
DATA = '/var/lib/agents-cloud'
ANCHOR = '/.shapebox-l08d-369368dfb1a4'
NEW_ROOTS = {parent + ANCHOR for parent in ('/etc', '/opt', '/var/lib', DATA)}
AGENT = DATA + ANCHOR + '/service-agent'
ID = 61002
RUNTIME = {'/run/netns': 'directory', '/run/shapebox-helper-network.lock': 'file',
           '/run/shapebox-fleet-identity.lock': 'file'}
WORKSPACE = DATA + '/runs/managed-' + RUN
HELPER = '/var/lib/shapebox-helper'
# (directory GID, UID/GID matches including the directory itself)
RETAINED = {WORKSPACE: (0, 1016), HELPER: (ID, 18)}
ACCOUNT = dict(name='shapebox', group='shapebox', uid=ID, gid=ID,
               home='/nonexistent', shell='/usr/sbin/nologin', password_locked=True,
               home_absent=True, numeric_records_match=True, supplementary_groups=[],
               group_members=[], active_processes=0)
CHECKS = dict(prior_name_and_ids_absent=True, created_by_fixture=True,
              unique_local_user_and_group=True, nss_complete=True, legacy_identity_absent=True,
              other_primary_users=0, sessions=0, subordinate_ids=0, mail_absent=True,
              scheduled_jobs=0, units_unloaded=True, protected_ancestors=True,
              archive_receipt_verified=True, complete_inventory=True, scan_errors=0,
              mount_aliases=0, nested_mounts=0, acl_references=0, open_references=0)


def require(ok):
    if not ok:
        raise ValueError('account review refused')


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


def identity(row, seen):
    pair = row['device'], row['inode']
    require(all(type(n) is int and 0 < n < 2**64 for n in pair) and pair not in seen)
    seen.add(pair)
    require(all(type(row[k]) is int and 0 <= row[k] < 2**32-1 for k in ('uid', 'gid')))
    require(type(row['mode']) is int and 0 <= row['mode'] <= 0o777)


def archive_root(path):
    if path in NEW_ROOTS:
        return
    parent, _, name = path.rpartition('/')
    require(parent in ('/etc', '/opt', '/var/lib', DATA))
    prefixes = ('.agents-cloud-recovery-', '.agents-cloud-teardown-', '.shapebox-node-teardown-')
    if parent == DATA:
        prefixes += ('.recovery-',)
    require(any(name.startswith(prefix) and re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}',
                                                        name[len(prefix):]) for prefix in prefixes))


# Linux POSIX ACL xattr v2 entries (tag, permissions, numeric ID).
# The mask limits both groups and the named service user to read access.
UNDEFINED = 2**32 - 1
JOURNAL_ACL = [[1, 6, UNDEFINED], [2, 4, ID], [4, 5, UNDEFINED],
               [8, 5, 4], [16, 4, UNDEFINED], [32, 0, UNDEFINED]]
MOUNT_FLAGS = ('rw,nosuid,nodev,noexec,relatime shared:5 - tmpfs tmpfs '
               'rw,size=1637704k,mode=755,inode64')
RUN_MOUNTS = ['28 29 0:25 / /run ' + MOUNT_FLAGS, '55 28 0:25 /netns /run/netns ' + MOUNT_FLAGS]


def same_principal_evidence(obj, seen):
    evidence = obj['exceptions']
    fields(evidence, {'principal', 'journal_group', 'machine_id', 'journals', 'run_mounts'})
    require(canonical(evidence['principal']) == canonical(ACCOUNT)
            and evidence['journal_group'] == 'systemd-journal')
    machine = evidence['machine_id']
    require(type(machine) is str and re.fullmatch('[a-f0-9]{32}', machine)
            and hashlib.sha256(machine.encode('ascii')).hexdigest() == obj['host_sha256'])
    require(evidence['run_mounts'] == RUN_MOUNTS and
            all(row['device'] == 25 for row in obj['runtime'].values()))
    journals = evidence['journals']
    require(type(journals) is dict and len(journals) == 6)
    directory = '/var/log/journal/' + machine
    for path, row in journals.items():
        parent, _, name = path.rpartition('/')
        require(parent == directory and re.fullmatch(
            r'user-61002(?:@[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{16})?\.journal', name))
        fields(row, {'device', 'inode', 'kind', 'mode', 'uid', 'gid', 'links', 'acl'})
        identity(row, seen)
        require(row['kind'] == 'file' and row['uid'] == 0 and row['gid'] == 999
                and row['mode'] == 0o640 and type(row['links']) is int and row['links'] == 1
                and canonical(row['acl']) == canonical(JOURNAL_ACL))


def ownership(obj):
    anchors, entries = obj['archives'], obj['owned']
    # The retained review binds 32 pre-existing anchors. The four additional
    # roots are exclusive to this run. Compare old identities to the pin.
    require(type(anchors) is dict and len(anchors) == 32 + len(NEW_ROOTS) and NEW_ROOTS <= anchors.keys())
    require(type(entries) is dict and 1 <= len(entries) <= MAX_ENTRIES
            and type(obj['owned_count']) is int and obj['owned_count'] == len(entries))
    seen = set()
    base = {'device', 'inode', 'uid', 'gid', 'mode', 'kind'}
    for path, row in anchors.items():
        archive_root(path)
        fields(row, base | {'metadata_sha256'})
        identity(row, seen)
        digest(row['metadata_sha256'])
        require(row['kind'] == 'directory' and row['uid'] == row['gid'] == 0 and row['mode'] == 0o700)

    trees = obj['retained_trees']
    fields(trees, RETAINED.keys())
    counts = {}
    for path, (gid, _) in RETAINED.items():
        row = trees[path]
        fields(row, base | {'metadata_sha256'})
        identity(row, seen)
        digest(row['metadata_sha256'])
        require(row['kind'] == 'directory' and row['uid'] == 0 and row['gid'] == gid and row['mode'] == 0o700)
        counts[path] = int(gid == ID)
    runtime = obj['runtime']
    fields(runtime, RUNTIME.keys())
    for path, kind in RUNTIME.items():
        row = runtime[path]
        fields(row, base | {'links', 'empty', 'in_use'})
        identity(row, seen)
        directory = kind == 'directory'
        require(row['kind'] == kind and row['uid'] == 0 and row['gid'] == ID
                and row['mode'] == (0o700 if directory else 0o600)
                and type(row['links']) is int and row['links'] == (2 if directory else 1)
                and row['empty'] is True and row['in_use'] is False)
    if obj['version'] == 2:
        same_principal_evidence(obj, seen)
    protected = anchors | trees
    agent = obj['archived_service_agent']
    require(agent == AGENT and agent in entries)
    for path, row in entries.items():
        fields(row, base | {'archive', 'links'})
        root = row['archive']
        require(type(root) is str and root in protected and path.startswith(root + '/'))
        parts = path[len(root)+1:].split('/')
        require(len(path) <= 4096 and len(parts) <= 128 and
                all(re.fullmatch('[a-zA-Z0-9_.-]{1,255}', part) and part not in ('.', '..') for part in parts))
        identity(row, seen)
        require(ID in (row['uid'], row['gid']) and row['device'] == protected[root]['device'])
        # A regular file with another link could remain reachable outside the archive.
        require(type(row['links']) is int and
                ((row['kind'] == 'file' and row['links'] == 1) or
                 (row['kind'] == 'directory' and 1 <= row['links'] < 2**32)))
        if root in counts:
            counts[root] += 1
        if root in NEW_ROOTS:
            require(path == AGENT or path.startswith(AGENT + '/'))
        if path == agent:
            require(row['kind'] == 'directory' and row['uid'] == row['gid'] == ID
                    and row['mode'] == 0o700)
    require(all(counts[path] == expected for path, (_, expected) in RETAINED.items()))


def review(raw):
    require(type(raw) is bytes and 0 < len(raw) <= LIMIT)
    obj = json.loads(raw.decode('utf-8'), object_pairs_hook=unique)
    require(type(obj) is dict and type(obj.get('version')) is int and obj['version'] in (1, 2))
    extra = {'exceptions'} if obj['version'] == 2 else set()
    fields(obj, extra | {'version', 'run_id', 'host_sha256', 'boot_id', 'retained_manifest_sha256',
                 'archive_receipt_sha256', 'account', 'checks', 'archives', 'archived_service_agent',
                 'owned_count', 'owned', 'retained_trees', 'runtime'})
    require(obj['run_id'] == RUN)
    for name in ('host_sha256', 'retained_manifest_sha256', 'archive_receipt_sha256'):
        digest(obj[name])
    require(type(obj['boot_id']) is str and len(obj['boot_id']) == 36)
    boot = uuid.UUID(obj['boot_id'])
    require(boot.int and str(boot) == obj['boot_id'])
    checks = dict(CHECKS, acl_references=6, mount_aliases=1) if extra else CHECKS
    require(canonical(obj['account']) == canonical(ACCOUNT) and canonical(obj['checks']) == canonical(checks))
    ownership(obj)
    return obj


def validate(raw, baseline_sha256, *, retained_raw=None):
    """Optionally bind the pre-archive observation from release_n_retained_manifest."""

    digest(baseline_sha256)
    obj = review(raw)
    require(hashlib.sha256(canonical(obj)).hexdigest() == baseline_sha256)
    if retained_raw is not None:
        from release_n_retained_manifest import review as retained_review
        prior = retained_review(retained_raw)
        require(hashlib.sha256(canonical(prior)).hexdigest() == obj['retained_manifest_sha256'])
        require(all(prior[k] == obj[k] for k in ('host_sha256', 'boot_id', 'run_id', 'account')))
        old = {path: row for path, row in obj['archives'].items() if path not in NEW_ROOTS}
        require(old == prior['preserve_anchors'])
        source = prior['installation'][DATA + '/service-agent']
        target = obj['owned'][AGENT]
        require(all(source[k] == target[k] for k in ('device', 'inode', 'kind', 'mode', 'uid', 'gid')))
    result = dict(scope='offline-retained-account-review', run_id=RUN, applicable=False,
                  archives=len(obj['archives']), protected_entries=obj['owned_count'] + 1 + len(RUNTIME))
    if obj['version'] == 2:
        result.update(principal_scope='shapebox_only', preserved_journal_acls=6, netns_self_bind=True)
    return result


def main():
    try:
        require(len(sys.argv) == 2)
        result = validate(sys.stdin.buffer.read(LIMIT + 1), sys.argv[1])
    except (ValueError, RecursionError, OSError):
        print('account review refused', file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
