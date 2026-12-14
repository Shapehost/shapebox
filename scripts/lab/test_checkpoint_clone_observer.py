"""Offline clone observation tests using private regular images only."""
import errno
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import checkpoint_clone_observer as observer
from checkpoint_io_reliability_fixture import WRITER_SCRIPT, record


SIZE = 32 << 20
PREFIX = record(1) + record(2)
DIGEST = hashlib.sha256(PREFIX).hexdigest()
TOOLS = ('/usr/sbin/debugfs', '/usr/sbin/e2fsck', '/usr/sbin/mke2fs')


def tool(*command):
    return subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, timeout=30,
                          env={'LC_ALL': 'C', 'PATH': '/usr/sbin:/usr/bin:/sbin:/bin'}, check=True)


@unittest.skipUnless(sys.platform == 'linux' and os.uname().machine in ('aarch64', 'x86_64')
                     and all(os.access(path, os.X_OK) for path in TOOLS), 'Linux ext4 tools required')
class CloneObserverTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.image = root / 'image'
        self.scratch = root / 'scratch'
        self.scratch.mkdir(mode=0o700)
        self.scratch_fd = os.open(self.scratch, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, self.scratch_fd)
        # Match the actual writer target, relative to the data filesystem.
        self.log = re.search(r'^data_log=\$\{AC_IO_DATA_LOG:-/data/([^/}]+)\}$',
                             WRITER_SCRIPT, re.M)[1]

    def prepare(self, payload=PREFIX, fault=None):
        tree = self.image.parent / 'files'
        tree.mkdir()
        if payload is not None:
            (tree / self.log).write_bytes(payload)
        with self.image.open('xb') as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.truncate(SIZE)
        tool('/usr/sbin/mke2fs', '-q', '-t', 'ext4', '-d', tree, self.image)
        if fault:
            tool('/usr/sbin/debugfs', '-w', '-R', fault, self.image)
            # Directly reading the damaged filesystem would still find the prefix.
            self.assertEqual(tool('/usr/sbin/debugfs', '-R', 'cat /' + self.log, self.image).stdout, PREFIX)
        self.source = os.open(self.image, os.O_RDONLY)
        self.addCleanup(os.close, self.source)
        info = os.fstat(self.source)
        self.claim = dict(device=info.st_dev, inode=info.st_ino, size=info.st_size, ack=2, expected_sha256=DIGEST)

    def copy_for_test(self, source, target):
        # Replace only the kernel operation, never the production failure path.
        self.assertEqual(source, self.source)
        info = os.fstat(target)
        self.assertNotEqual(info.st_ino, self.claim['inode'])
        self.assertEqual(info.st_nlink, 0)
        self.assertEqual(stat.S_IMODE(info.st_mode), 0o600)
        for offset in range(0, SIZE, 1 << 20):
            part = os.pread(source, 1 << 20, offset)
            self.assertEqual(os.pwrite(target, part, offset), 1 << 20)

    def observe(self, **changes):
        return observer.observe(self.source, self.scratch_fd, **dict(self.claim, **changes))

    def tearDown(self):
        self.assertEqual(list(self.scratch.iterdir()), [])

    def test_partial_tail_and_unmodified_original(self):
        self.prepare(PREFIX + b''.join(record(i) for i in range(3, 70)) + record(70)[:37])
        before = hashlib.sha256(self.image.read_bytes()).digest()
        with patch.object(observer, '_reflink', side_effect=self.copy_for_test) as clone:
            result = self.observe()
        clone.assert_called_once()
        self.assertEqual(result, dict(ack=2, acknowledged_bytes=len(PREFIX), sha256=DIGEST))
        self.assertEqual(hashlib.sha256(self.image.read_bytes()).digest(), before)
        self.assertEqual(os.lseek(self.source, 0, os.SEEK_CUR), 0)

    def test_wrong_digest_or_incomplete_acknowledged_record(self):
        self.prepare(PREFIX + record(3)[:10])
        with patch.object(observer, '_reflink', side_effect=self.copy_for_test):
            with self.assertRaises(ValueError):
                self.observe(expected_sha256='0' * 64)
            with self.assertRaises(ValueError):
                self.observe(ack=3, expected_sha256=hashlib.sha256(PREFIX + record(3)).hexdigest())

    def test_wrong_prefix_even_with_matching_claimed_digest(self):
        damaged = record(2) + record(1)
        self.prepare(damaged)
        with patch.object(observer, '_reflink', side_effect=self.copy_for_test), self.assertRaises(ValueError):
            self.observe(expected_sha256=hashlib.sha256(damaged).hexdigest())

    def test_missing_log(self):
        self.prepare(None)
        with patch.object(observer, '_reflink', side_effect=self.copy_for_test), self.assertRaises(ValueError):
            self.observe()

    def test_inconsistent_link_count(self):
        self.prepare(fault='set_inode_field /' + self.log + ' links_count 2')
        with patch.object(observer, '_reflink', side_effect=self.copy_for_test), self.assertRaises(ValueError):
            self.observe()

    def test_pending_journal_replay_is_not_clean(self):
        self.prepare(fault='feature needs_recovery')
        header = tool('/usr/sbin/debugfs', '-R', 'stats', self.image).stdout
        self.assertIn(b'needs_recovery', header)
        with patch.object(observer, '_reflink', side_effect=self.copy_for_test), self.assertRaises(ValueError):
            self.observe()

    def test_bad_free_space_even_if_checker_exits_zero(self):
        # e2fsck 1.47.0 reports the discrepancy but exits 0 with -fn.
        self.prepare(fault='set_super_value free_blocks_count 1')
        with patch.object(observer, '_reflink', side_effect=self.copy_for_test), self.assertRaises(ValueError):
            self.observe()

    def test_claim_and_descriptor_refusals_precede_cloning(self):
        self.prepare()
        with patch.object(observer, '_reflink') as clone:
            for field in ('device', 'inode', 'size'):
                with self.subTest(field=field), self.assertRaises(ValueError):
                    self.observe(**{field: self.claim[field] + 1})
            for ack in (True, 0, -1, SIZE):
                with self.subTest(ack=ack), self.assertRaises(ValueError):
                    self.observe(ack=ack)
            with self.image.open('r+b') as writable, self.assertRaises(ValueError):
                observer.observe(writable.fileno(), self.scratch_fd, **self.claim)
            self.scratch.chmod(0o755)
            with self.assertRaises(ValueError):
                self.observe()
            self.scratch.chmod(0o700)
            os.link(self.image, self.image.parent / 'alias')
            with self.assertRaises(ValueError):
                self.observe()
        clone.assert_not_called()

    def test_unsupported_reflink_never_falls_back(self):
        self.prepare()
        with patch.object(observer.fcntl, 'ioctl', side_effect=OSError(errno.EOPNOTSUPP, 'unsupported')) as ioctl, \
                patch.object(observer, '_inspect') as inspect:
            with self.assertRaises(OSError) as exc:
                self.observe()
            self.assertEqual(exc.exception.errno, errno.EOPNOTSUPP)
            ioctl.assert_called_once()
            self.assertEqual(ioctl.call_args.args[1:], (0x40049409, self.source))
            inspect.assert_not_called()

    def test_kernel_clone_or_explicit_refusal(self):
        self.prepare()
        original = observer._reflink
        refusal = []

        def kernel_clone(source, target):
            try:
                original(source, target)
            except OSError as exc:
                refusal.append(exc.errno)
                raise

        with patch.object(observer, '_reflink', side_effect=kernel_clone) as clone:
            try:
                result = self.observe()
            except OSError as exc:
                self.assertEqual(refusal, [exc.errno])
                self.assertIn(exc.errno, (errno.EOPNOTSUPP, errno.ENOTTY))
            else:
                self.assertFalse(refusal)
                self.assertEqual(result['sha256'], DIGEST)
            clone.assert_called_once()

    def test_inspection_is_bound_to_scratch_and_source_changes_refuse(self):
        self.prepare()
        inspect = observer._inspect

        def verify_scratch(fd, ack, expected):
            self.assertEqual(os.fstat(fd).st_nlink, 0)
            self.assertNotEqual(os.fstat(fd).st_ino, self.claim['inode'])
            result = inspect(fd, ack, expected)
            os.utime(self.image, (1, 1))
            return result

        with patch.object(observer, '_reflink', side_effect=self.copy_for_test), \
                patch.object(observer, '_inspect', side_effect=verify_scratch) as check, \
                self.assertRaisesRegex(ValueError, 'source image changed'):
            self.observe()
        check.assert_called_once()

    def test_incomplete_clone_refused_before_inspection(self):
        self.prepare()
        with patch.object(observer, '_reflink'), patch.object(observer, '_inspect') as inspect:
            with self.assertRaises(ValueError):
                self.observe()
            inspect.assert_not_called()


if __name__ == '__main__':
    unittest.main()
