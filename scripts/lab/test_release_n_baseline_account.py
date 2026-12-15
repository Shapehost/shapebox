"""Synthetic account observations only. Do not query host accounts or files."""
import contextlib
import io
import json
from pathlib import Path
import stat
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_n_baseline_account as check  # noqa: E402
import release_n_reinstall_preflight as review  # noqa: E402


RELEASE = 'ID=ubuntu\nVERSION_ID="24.04"\n'
NSS = '# test\npasswd: files\ngroup: files # local\nhosts: files dns\n'
PASSWD = 'root:x:0:0:private:/root:/bin/bash\n_apt:x:42:65534::/nonexistent:/usr/sbin/nologin\n'
GROUP = 'root:x:0:\nnogroup:x:65534:_apt\n'


def metadata(**changes):
    return SimpleNamespace(**dict(dict(st_uid=0, st_gid=0, st_mode=stat.S_IFREG | 0o644,
                                       st_dev=42, st_ino=5, st_nlink=1, st_size=2,
                                       st_ctime_ns=123, st_mtime_ns=123), **changes))


class AccountTests(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.files = {'/usr/lib/os-release': RELEASE, '/etc/nsswitch.conf': NSS,
                      '/etc/passwd': PASSWD, '/etc/group': GROUP}

        def read(path):
            return 1, self.files[path]

        def lstat(path):
            if path == '/var/run':
                return metadata(st_mode=stat.S_IFLNK | 0o777)
            if path in ('/run/nscd', '/nonexistent'):
                raise FileNotFoundError
            return metadata(st_mode=stat.S_IFDIR | 0o755)

        def lookup(key):
            if key in ('root', 0):
                return ('root', 'x', 0, 0)
            raise KeyError(key)

        self.os = stack.enter_context(patch.object(check, 'os'))
        self.os.geteuid.return_value = 0
        self.os.uname.return_value.machine = 'x86_64'
        self.os.lstat.side_effect = lstat
        self.os.readlink.return_value = '/run'
        stack.enter_context(patch.object(check.sys, 'platform', 'linux'))
        stack.enter_context(patch.object(check.sys, 'argv', ['observer']))
        self.read = stack.enter_context(patch.object(check, 'read', side_effect=read))
        self.queries = [stack.enter_context(patch.object(module, attr, side_effect=lookup))
                        for module, attr in ((check.pwd, 'getpwnam'), (check.pwd, 'getpwuid'),
                                             (check.grp, 'getgrnam'), (check.grp, 'getgrgid'))]

    def run_observation(self, expected=2):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(check.main(), expected)
        if expected:
            self.assertEqual(out.getvalue(), '')
            self.assertEqual(err.getvalue(), 'account baseline refused\n')
        else:
            self.assertEqual(err.getvalue(), '')
            return json.loads(out.getvalue())

    def test_nscd_alias(self):
        for target in ('../run', '/run'):
            self.os.readlink.return_value = target
            self.run_observation(0)
        for target in ('/tmp/run', 'run', '../other'):
            self.os.readlink.return_value = target
            self.run_observation()

    def test_exact_absence_schema_and_queries(self):
        for suffix in ('', 'initgroups: files\n'):
            self.files['/etc/nsswitch.conf'] = NSS + suffix
            self.assertEqual(review.account(self.run_observation(0)), 'absent')
        self.assertEqual(self.read.call_count, 16)
        for i, query in enumerate(self.queries):
            expected = [0, 61002] if i % 2 else ['root', 'shapebox', 'agents-cloud']
            self.assertEqual([call.args[0] for call in query.call_args_list], expected * 2)

    def test_unavailable_or_nonlocal_sources_never_trigger_lookups(self):
        for bad in ('', 'passwd: files\n', 'group: files\n', NSS + 'passwd: files\n',
                    NSS + 'initgroups: sss\n', NSS + 'GROUP: ldap\n', NSS + 'bad line\n',
                    NSS.replace('files', 'files systemd'), NSS.replace('files', 'compat'),
                    NSS.replace('files', 'files [NOTFOUND=return] ldap'),
                    NSS.replace('files', 'files\\\n sss')):
            self.files['/etc/nsswitch.conf'] = bad
            self.run_observation()
        self.read.side_effect = PermissionError('private')
        self.run_observation()
        for query in self.queries:
            query.assert_not_called()

    def test_authoritative_files_override_missing_answers(self):
        for row in ('shapebox:x:555:1::/:/bin/sh', 'agents-cloud:x:555:1::/:/bin/sh',
                    'other:x:61002:1::/:/bin/sh', 'other:x:555:61002::/:/bin/sh',
                    'other:x:061002:2::/:/bin/sh', 'other:x:0:1::/:/bin/sh',
                    'root:x:123:123::/:/bin/sh', 'other:x:123:123', '+::::::'):
            self.files['/etc/passwd'] = PASSWD + row + '\n'
            self.run_observation()
        self.files['/etc/passwd'] = PASSWD
        for row in ('shapebox:x:555:', 'agents-cloud:x:555:', 'other:x:61002:',
                    'other:x:555:shapebox', 'other:x:555:_apt,agents-cloud', 'other:x:x:'):
            self.files['/etc/group'] = GROUP + row + '\n'
            self.run_observation()
        self.files['/etc/group'] = 'other:x:555:\n'
        self.run_observation()

    def test_nss_mismatch_and_error(self):
        for i, query in enumerate(self.queries):
            original = query.side_effect
            for key in ([61002] if i % 2 else ['shapebox', 'agents-cloud']):
                query.side_effect = lambda k: ('private',) if k == key else original(k)
                self.run_observation()
            for error in (KeyError, OSError):
                query.side_effect = error('private')
                self.run_observation()
            query.side_effect = original

    def test_cache_home_unsafe_parent_and_observation_drift(self):
        first = self.os.lstat.side_effect
        for path in ('/nonexistent', '/run/nscd', '/etc', '/usr/lib'):
            self.os.lstat.side_effect = lambda p: metadata(st_mode=stat.S_IFLNK) if p == path else first(p)
            self.run_observation()
        self.os.lstat.side_effect = PermissionError
        self.run_observation()
        self.os.lstat.side_effect = first
        self.read.side_effect = [(i, s) for i in (0, 1) for s in self.files.values()]
        self.run_observation()

    def test_restrict_invocation(self):
        self.files['/usr/lib/os-release'] = 'ID=ubuntu\nVERSION_ID="22.04"\n'
        self.run_observation()
        self.files['/usr/lib/os-release'] = RELEASE
        self.os.geteuid.return_value = 1
        self.run_observation()
        self.os.geteuid.return_value = 0
        self.os.uname.return_value.machine = 'aarch64'
        self.run_observation()
        self.os.uname.return_value.machine = 'x86_64'
        with patch.object(check.sys, 'argv', ['observer', 'unexpected']):
            self.run_observation()


class ReaderTests(unittest.TestCase):
    def test_file_shape(self):
        for change in (dict(st_nlink=2), dict(st_mode=stat.S_IFIFO), dict(st_mode=stat.S_IFLNK),
                       dict(st_mode=stat.S_IFREG | 0o664), dict(st_uid=1), dict(st_gid=1),
                       dict(st_size=0), dict(st_size=check.LIMIT + 1)):
            with self.assertRaises(ValueError):
                check.identity(metadata(**change))

    def test_complete_read_and_file_identity(self):
        with patch.object(check, 'os') as fake:
            fake.lstat.return_value = fake.fstat.return_value = metadata()
            for data in (b'x', b'xx', b'\x00\n', b'x\nextra'):
                fake.fdopen.return_value = io.BytesIO(data)
                with self.assertRaises(ValueError):
                    check.read('synthetic')
            fake.fdopen.return_value = io.BytesIO(b'x\n')
            self.assertEqual(check.read('synthetic')[1], 'x\n')
            fake.fdopen.return_value = io.BytesIO(b'x\n')
            fake.fstat.side_effect = [metadata(), metadata(st_ino=2)]
            with self.assertRaises(ValueError):
                check.read('synthetic')
            self.assertEqual(fake.close.call_count, 6)


if __name__ == '__main__':
    unittest.main()
