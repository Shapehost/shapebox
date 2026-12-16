"""Offline, count-only comparison of retained and restored access inventories."""
import hashlib
import json
import os
import re
import stat
import sys


SCHEMA = 'shapebox-recovery-accounts/v1'
LIMIT = 16 << 20
MAX_ROWS = 65536
ROLES = ('owner', 'admin', 'operator', 'viewer')


def require(ok):
    if not ok:
        raise ValueError('invalid inventory')


def unique(pairs):
    result = dict(pairs)
    require(len(pairs) == len(result))
    return result


def read(path, pin):
    require(re.fullmatch('[0-9a-f]{64}', pin))
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as stream:
        first = os.fstat(fd)
        require(stat.S_ISREG(first.st_mode) and first.st_uid == os.geteuid()
                and first.st_nlink == 1 and not first.st_mode & 0o077 and 0 < first.st_size <= LIMIT)
        raw = stream.read(LIMIT + 1)
        last = os.stat(path, follow_symlinks=False)
        require(os.path.samestat(first, last) and first.st_ctime_ns == last.st_ctime_ns
                and first.st_size == len(raw) == last.st_size and hashlib.sha256(raw).hexdigest() == pin)
    return json.loads(raw.decode('utf-8'), object_pairs_hook=unique)


def valid_id(value):
    return type(value) is str and re.fullmatch('[0-9a-f]{32}', value)


def inventory(doc, kind):
    require(type(doc) is dict and doc.keys() == {'schema', 'kind', 'source_id', 'accounts', 'projects', 'memberships'})
    require(doc['schema'] == SCHEMA and doc['kind'] == kind and type(doc['source_id']) is str
            and re.fullmatch('[0-9a-f]{64}', doc['source_id']))
    for key in ('accounts', 'projects', 'memberships'):
        require(type(doc[key]) is list and len(doc[key]) <= MAX_ROWS)
    accounts = {}
    for row in doc['accounts']:
        require(type(row) is dict and row.keys() == {'id', 'disabled', 'platform_admin'})
        require(valid_id(row['id']) and row['id'] not in accounts
                and type(row['disabled']) is bool and type(row['platform_admin']) is bool)
        accounts[row['id']] = row
    require(accounts and all(valid_id(value) for value in doc['projects']))
    projects = set(doc['projects'])
    require(len(projects) == len(doc['projects']))
    memberships = {}
    for row in doc['memberships']:
        require(type(row) is dict and row.keys() == {'user_id', 'project_id', 'role'})
        require(valid_id(row['user_id']) and row['user_id'] in accounts and valid_id(row['project_id'])
                and row['project_id'] in projects and row['role'] in ROLES)
        pair = row['user_id'], row['project_id']
        require(pair not in memberships)
        memberships[pair] = row['role']
    return accounts, projects, memberships


def compare(retained, restored):
    users, projects, roles = inventory(retained, 'retained')
    other, targets, grants = inventory(restored, 'restored')
    require(retained['source_id'] == restored['source_id'])
    counts = {}
    for name, left, right in [('accounts', users.keys(), other.keys()), ('projects', projects, targets),
                              ('memberships', roles.keys(), grants.keys())]:
        counts[name + '_only_retained'] = len(left - right)
        counts[name + '_only_restored'] = len(right - left)
    shared = users.keys() & other.keys()
    for flag in ('disabled', 'platform_admin'):
        counts[flag + '_only_retained'] = sum(users[k][flag] and not other[k][flag] for k in shared)
        counts[flag + '_only_restored'] = sum(other[k][flag] and not users[k][flag] for k in shared)
    counts['changed_project_roles'] = sum(roles[k] != grants[k] for k in roles.keys() & grants.keys())
    return counts


def main(args):
    if len(args) != 4:
        print('Expected RETAINED RETAINED_SHA256 RESTORED RESTORED_SHA256.', file=sys.stderr)
        return 2
    try:
        counts = compare(read(*args[:2]), read(*args[2:]))
    except (OSError, ValueError, RecursionError):
        print('Unreadable, unpinned or inconsistent account inventory.', file=sys.stderr)
        return 2
    print(json.dumps(dict(counts=counts, access_authorized=False, deletion_authorized=False,
                          hold_status='unknown'), sort_keys=True))
    return int(any(counts.values()))


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
