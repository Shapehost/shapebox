"""Read-only fresh account observation for an approved Ubuntu 24.04 host.

Print only the account object expected by release_n_reinstall_preflight.py.
See docs/runbooks/release-n-baseline-account.md for the files-only restriction.
"""
import grp
import json
import os
import pwd
import re
import stat
import sys


NAMES = ('shapebox', 'agents-cloud')
NUMBER = 61002
LIMIT = 1 << 20


def require(ok):
    if not ok:
        raise ValueError('account baseline refused')


def protected(st):
    require(st.st_uid == st.st_gid == 0 and not st.st_mode & 0o022)


def identity(st):
    protected(st)
    require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and 0 < st.st_size <= LIMIT)
    return st.st_dev, st.st_ino, st.st_size, st.st_ctime_ns, st.st_mtime_ns


def read(path):
    before = identity(os.lstat(path))
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        require(identity(os.fstat(fd)) == before)
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            raw = stream.read(LIMIT + 1)
        require(len(raw) == before[2] and identity(os.fstat(fd)) == before)
    finally:
        os.close(fd)
    require(identity(os.lstat(path)) == before)
    require(raw.endswith(b'\n') and not re.search(rb'[^\t\n -~]', raw))
    return before, raw.decode('ascii')


def absent(path):
    try:
        os.lstat(path)
    except FileNotFoundError:
        return
    raise ValueError('unexpected entry')


def snapshot():
    for path in ('/', '/etc', '/usr', '/usr/lib', '/var', '/run'):
        st = os.lstat(path)
        protected(st)
        require(stat.S_ISDIR(st.st_mode))
    # Refuse even a stale socket directory. Cached misses are not evidence.
    # glibc can reach nscd through /var/run. Require Ubuntu's standard alias.
    alias = os.lstat('/var/run')
    require(stat.S_ISLNK(alias.st_mode) and alias.st_uid == alias.st_gid == 0
            and os.readlink('/var/run') in ('/run', '../run'))
    absent('/run/nscd')
    absent('/nonexistent')
    return {path: read(path) for path in ('/usr/lib/os-release', '/etc/nsswitch.conf',
                                         '/etc/passwd', '/etc/group')}


def local_sources(release, nss):
    fields = {}
    for line in release.splitlines():
        if line and not line.startswith('#'):
            key, sep, value = line.partition('=')
            require(sep and re.fullmatch('[A-Z_][A-Z_0-9]*', key) and key not in fields)
            fields[key] = value
    require(fields.get('ID') in ('ubuntu', '"ubuntu"') and
            fields.get('VERSION_ID') in ('24.04', '"24.04"'))
    sources = {}
    for line in nss.splitlines():
        item = line.partition('#')[0].strip()
        if item:
            key, sep, value = item.partition(':')
            require(sep and re.fullmatch('[a-z0-9_-]+', key) and key not in sources
                    and value.strip() and '\\' not in line)
            sources[key] = value.split()
    for key in ('passwd', 'group', 'initgroups'):
        if key != 'initgroups' or key in sources:
            require(sources.get(key) == ['files'])


def number(text):
    require(re.fullmatch(r'0|[1-9][0-9]{0,9}', text))
    value = int(text)
    require(value < 2**32 - 1 and value != NUMBER)
    return value


def name(text):
    require(re.fullmatch(r'[a-zA-Z_][a-zA-Z0-9_.-]*\$?', text) and text not in NAMES)


def records(text, users):
    # A missing NSS answer alone cannot distinguish absence from an error.
    # Inspect the complete authoritative source, including other primary GIDs
    # and supplemental memberships which the six keyed queries would miss.
    seen = {}
    ids = set()
    for line in text.splitlines():
        row = line.split(':')
        require(len(row) == (7 if users else 4))
        key, value = row[0], number(row[2])
        name(key)
        require(key not in seen and value not in ids)
        seen[key] = value
        ids.add(value)
        if users:
            gid = number(row[3])
            require(key != 'root' or gid == 0)
        elif row[3]:
            for member in row[3].split(','):
                name(member)
    require(seen.get('root') == 0)


def corroborate():
    for by_name, by_number, expected in (
            (pwd.getpwnam, pwd.getpwuid, ('root', 'x', 0, 0)),
            (grp.getgrnam, grp.getgrgid, ('root', 'x', 0))):
        for lookup, key in ((by_name, 'root'), (by_number, 0)):
            require(lookup(key)[:len(expected)] == expected)
        for lookup, key in ((by_name, NAMES[0]), (by_name, NAMES[1]), (by_number, NUMBER)):
            try:
                lookup(key)
            except KeyError:
                continue
            raise ValueError('identity already present')


def observe():
    require(sys.platform == 'linux' and os.uname().machine == 'x86_64' and os.geteuid() == 0)
    before = snapshot()
    local_sources(before['/usr/lib/os-release'][1], before['/etc/nsswitch.conf'][1])
    records(before['/etc/passwd'][1], True)
    records(before['/etc/group'][1], False)
    corroborate()
    require(snapshot() == before)
    return dict(shapebox_user=None, shapebox_group=None, legacy_user=None, legacy_group=None,
                uid_61002=None, gid_61002=None, initgroups=None, home_absent=True,
                numeric_records_match=None)


def main():
    try:
        require(len(sys.argv) == 1)
        print(json.dumps(observe(), sort_keys=True))
        return 0
    except (ValueError, KeyError, OSError, OverflowError):
        print('account baseline refused', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
