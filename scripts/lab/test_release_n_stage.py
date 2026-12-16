#!/usr/bin/env python3
"""Offline receiver tests. Run python3.12 -I -B scripts/lab/test_release_n_stage.py."""
import hashlib
import io
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

LAB = Path(__file__).resolve().parent
sys.path.insert(0, str(LAB))
import release_n_stage as tool  # noqa: E402
import test_release_n_lab02_install_v4 as installer  # noqa: E402


def sha(data):
    return hashlib.sha256(data).hexdigest()


DATA = b'archive-bytes'


class StageTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.directory = self.base / 'stage'
        self.directory.mkdir(mode=0o700)
        self.dest = self.directory / 'kernel'

    def stage(self, **overrides):
        args = dict(source=io.BytesIO(DATA), path=str(self.directory), name=self.dest.name,
                    size=len(DATA), pin=sha(DATA), fixture=True)
        tool.stage(**(args | overrides))

    def command(self, data, name='kernel'):
        return [sys.executable, '-I', '-B', str(LAB / 'release_n_stage.py'),
                *([] if os.geteuid() == 0 else ['--fixture']), '--directory', str(self.directory),
                '--name', name, '--bytes', str(len(data)), '--sha256', sha(data)]

    def assert_empty(self):
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_preflight_snapshot_is_an_exclusive_input(self):
        name = 'preflight-snapshot.json'
        self.stage(name=name)
        self.assertEqual((self.directory / name).read_bytes(), DATA)
        with self.assertRaises((tool.Refused, FileExistsError)):
            self.stage(name=name)

    def test_android_metadata_exact_names_and_bounds(self):
        source = io.BytesIO(b'x' * 4097)
        for name in ('sha256sums', 'SHA256SUMS.txt', 'Android-profile.json', 'android-profile.json.bak'):
            with self.subTest(name=name), self.assertRaisesRegex(tool.Refused, 'unknown input name'):
                self.stage(name=name, source=source)
        for name in ('SHA256SUMS', 'android-profile.json'):
            with self.subTest(name=name), self.assertRaisesRegex(tool.Refused, 'invalid byte count'):
                self.stage(name=name, source=source, size=4097, pin=sha(source.getvalue()))
        self.assertEqual(source.tell(), 0)
        self.assert_empty()

    def test_android_metadata_digest_and_no_replace(self):
        for name in ('SHA256SUMS', 'android-profile.json'):
            with self.subTest(name=name):
                path = self.directory / name
                raw = b'x' * 4095 + b'\n'
                with self.assertRaisesRegex(tool.Refused, 'input digest mismatch'):
                    self.stage(name=name, source=io.BytesIO(raw), size=len(raw), pin=sha(raw[:-1]))
                self.assertFalse(path.exists())
                self.stage(name=name, source=io.BytesIO(raw), size=len(raw), pin=sha(raw))
                before = path.lstat()
                with self.assertRaisesRegex(tool.Refused, 'destination exists'):
                    self.stage(name=name)
                self.assertTrue(os.path.samestat(before, path.lstat()))
                self.assertEqual(path.read_bytes(), raw)

    def test_lab18_private_modes_and_no_replace_across_umasks(self):
        names = set(tool.INPUTS)
        names.update('shapebox-v0.0.0-lab+m5.0123abcd-linux-amd64.' + suffix
                     for suffix in ('tar.gz', 'manifest.json', 'manifest.sig', 'shapebox'))
        replacement = b'different fixture'
        for mask in (0o000, 0o022, 0o077):
            directory = self.base / f'stage-{mask:03o}'
            directory.mkdir(mode=0o700)
            previous = os.umask(mask)
            try:
                for name in sorted(names):
                    with self.subTest(mask=oct(mask), name=name):
                        dest = directory / name
                        self.stage(path=str(directory), name=name)
                        before = dest.lstat()
                        self.assertTrue(stat.S_ISREG(before.st_mode))
                        self.assertEqual((before.st_uid, before.st_nlink, stat.S_IMODE(before.st_mode)),
                                         (os.geteuid(), 1, 0o600))
                        with dest.open('rb') as original:
                            with self.assertRaisesRegex(tool.Refused, 'destination exists'):
                                self.stage(path=str(directory), name=name, source=io.BytesIO(replacement),
                                           size=len(replacement), pin=sha(replacement))
                            self.assertTrue(os.path.samestat(os.fstat(original.fileno()), dest.lstat()))
                            self.assertEqual(original.read(), DATA)
            finally:
                os.umask(previous)
            self.assertEqual(stat.S_IMODE(directory.lstat().st_mode), 0o700)
            self.assertEqual({entry.name for entry in directory.iterdir()}, names)

    def test_large_cli_stream_and_exclusive_publication(self):
        data = bytes(range(256)) * 32769
        name = 'shapebox-v0.0.0-lab+m5.0123abcd-linux-amd64.tar.gz'
        cmd = self.command(data, name)
        self.assertLess(sum(map(len, cmd)), 4096)
        result = subprocess.run(cmd, input=data, capture_output=True, timeout=30)
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, b'', b''))
        file = self.directory / name
        self.assertEqual(list(self.directory.iterdir()), [file])
        info = file.lstat()
        self.assertEqual((info.st_uid, info.st_nlink, stat.S_IMODE(info.st_mode)), (os.geteuid(), 1, 0o600))
        self.assertEqual(file.read_bytes(), data)
        result = subprocess.run(self.command(DATA, name), input=DATA, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(file.read_bytes(), data)
        self.assertTrue(os.path.samestat(info, file.lstat()))

    def test_termination_during_pipe_read(self):
        data = b'x' * (4 << 20)
        with subprocess.Popen(self.command(data), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as process:
            try:
                # Exceed the pipe capacity, but leave the stream incomplete.
                process.stdin.write(data[:-1])
                process.stdin.flush()
                process.terminate()
                self.assertEqual(process.wait(timeout=10), 2)
                self.assertIn(b'interrupted', process.stderr.read())
                self.assertEqual(process.stdout.read(), b'')
            finally:
                if process.poll() is None:
                    process.kill()
        self.assert_empty()

    def test_invalid_claims_and_paths_refused_before_read(self):
        source = io.BytesIO(DATA)
        for key, values in {
            'size': [0, -1, True, tool.MAX_BYTES + 1],
            'name': ['..', '../kernel', '/kernel', 'ticket', 'key.pem', 'data_disk/../kernel', 'kernel\n'],
            'pin': ['0' * 63, 'F' * 64, '0' * 64 + '\n'],
            'path': ['stage', '/', str(self.base) + '/./stage', str(self.directory) + '/../stage'],
        }.items():
            for value in values:
                with self.subTest(key=key, value=value), self.assertRaises(tool.Refused):
                    self.stage(source=source, **{key: value})
        self.assertEqual(source.tell(), 0)
        self.assert_empty()

    def test_root_required_and_wrong_owner_refused(self):
        with patch.object(os, 'geteuid', return_value=os.geteuid() + 1):
            with self.assertRaisesRegex(tool.Refused, 'root required'):
                self.stage(fixture=False)
            with self.assertRaises(tool.Refused):
                self.stage()
        self.assert_empty()

    def test_unsafe_stage_or_parent(self):
        for path, mode in [(self.directory, 0o750), (self.directory, 0o1700), (self.base, 0o777)]:
            with self.subTest(path=path, mode=mode):
                path.chmod(mode)
                with self.assertRaises(tool.Refused):
                    self.stage()
                path.chmod(0o700)
        self.assert_empty()

    def test_no_symlinks_in_stage_path_or_destination(self):
        link = self.base / 'alias'
        link.symlink_to(self.base)
        direct = self.base / 'direct'
        direct.symlink_to(self.directory)
        for path in (link / 'stage', direct):
            with self.subTest(path=path), self.assertRaises(OSError):
                self.stage(path=str(path))
        self.assert_empty()
        target = self.base / 'victim'
        self.dest.symlink_to(target)
        for exists in (False, True):
            if exists:
                target.write_bytes(b'old')
            with self.assertRaisesRegex(tool.Refused, 'destination exists'):
                self.stage()
            self.assertTrue(self.dest.is_symlink())
            self.assertEqual(target.exists(), exists)
        self.assertEqual(target.read_bytes(), b'old')

    def test_short_extra_bad_digest_and_unbounded_source(self):
        for data in (b'', DATA[:-1], DATA + b'x' * tool.CHUNK, b'X' * len(DATA)):
            with self.subTest(size=len(data)):
                source = io.BytesIO(data)
                with self.assertRaises(tool.Refused):
                    self.stage(source=source)
                self.assertLessEqual(source.tell(), len(DATA) + 1)
                self.assert_empty()

    def test_bounded_reads_and_partial_writes(self):
        data = b'a' * (3 * tool.CHUNK + 1)
        source = io.BytesIO(data)
        read, write = source.read, os.write

        def bounded(size):
            self.assertGreater(size, 0)
            self.assertLessEqual(size, tool.CHUNK)
            return read(min(1337, size))

        def short(fd, view):
            self.assertFalse(self.dest.exists())
            self.assertEqual(stat.S_IMODE(os.fstat(fd).st_mode), 0o600)
            return write(fd, view[:500])

        with patch.object(source, 'read', bounded), patch.object(os, 'write', short):
            self.stage(source=source, size=len(data), pin=sha(data))
        self.assertEqual(self.dest.read_bytes(), data)

    def test_io_failures_clean_up(self):
        for call in ('write', 'read', 'fsync', 'link'):
            with self.subTest(call=call), patch.object(os, call, side_effect=OSError('injected')):
                with self.assertRaisesRegex(OSError, 'injected'):
                    self.stage()
                self.assert_empty()
        with patch.object(os, 'write', return_value=0), self.assertRaisesRegex(tool.Refused, 'write'):
            self.stage()
        self.assert_empty()

    def test_staged_bytes_must_match_stream(self):
        write = os.write
        with patch.object(os, 'write', lambda fd, data: write(fd, b'X' * len(data))):
            with self.assertRaisesRegex(tool.Refused, 'file digest'):
                self.stage()
        self.assert_empty()

    def test_concurrent_destination_is_never_replaced(self):
        link = os.link

        def race(*args, **kwargs):
            self.dest.write_bytes(b'original')
            return link(*args, **kwargs)

        with patch.object(os, 'link', race), self.assertRaises(FileExistsError):
            self.stage()
        self.assertEqual(self.dest.read_bytes(), b'original')
        self.assertEqual(list(self.directory.iterdir()), [self.dest])

    def test_directory_replaced_or_permissions_changed(self):
        original = self.base / 'original'
        transfer = tool.transfer

        def exchange(*args):
            transfer(*args)
            self.directory.rename(original)
            self.directory.mkdir(mode=0o700)

        with patch.object(tool, 'transfer', exchange), self.assertRaisesRegex(tool.Refused, 'stage replaced'):
            self.stage()
        self.assert_empty()
        self.assertEqual(list(original.iterdir()), [])

        def weaken(*args):
            transfer(*args)
            self.directory.chmod(0o755)

        with patch.object(tool, 'transfer', weaken), self.assertRaisesRegex(tool.Refused, 'stage owner or mode'):
            self.stage()
        self.assert_empty()

    def test_owner_change_after_stream_refused(self):
        fstat = os.fstat

        def changed_owner(fd):
            info = fstat(fd)
            if stat.S_ISREG(info.st_mode) and info.st_size:
                fields = list(info)
                fields[stat.ST_UID] += 1
                return os.stat_result(fields)
            return info

        with patch.object(os, 'fstat', changed_owner), self.assertRaisesRegex(tool.Refused, 'metadata'):
            self.stage()
        self.assert_empty()

    def test_refuse_changes_during_publication_sync(self):
        sync = os.fsync
        original = self.base / 'original'
        extra = self.base / 'other'

        def change(fd):
            sync(fd)
            if not stat.S_ISDIR(os.fstat(fd).st_mode):
                return
            if case == 'directory':
                self.directory.rename(original)
                self.directory.mkdir(mode=0o700)
            elif case == 'destination':
                self.dest.rename(extra)
                self.dest.write_bytes(DATA)
                self.dest.chmod(0o600)
            elif case == 'mode':
                self.dest.chmod(0o644)
            elif case == 'link':
                extra.hardlink_to(self.dest)
            elif case == 'rewrite':
                self.dest.write_bytes(b'X' * len(DATA))
                os.utime(self.dest, (1, 1))
            else:
                raise OSError('directory sync failed')

        for case in ('directory', 'destination', 'mode', 'link', 'rewrite', 'sync failure'):
            with self.subTest(case=case), patch.object(os, 'fsync', change):
                with self.assertRaises((tool.Refused, OSError)):
                    self.stage()
            # A late refusal cannot retract publication or delete a replacement.
            if case == 'directory':
                self.assert_empty()
                self.directory.rmdir()
                original.rename(self.directory)
            if case in ('destination', 'link'):
                self.assertEqual(extra.read_bytes(), DATA)
                self.assertEqual(os.path.samefile(extra, self.dest), case == 'link')
                extra.unlink()
            self.assertEqual(self.dest.read_bytes(), b'X' * len(DATA) if case == 'rewrite' else DATA)
            self.dest.unlink()
            self.assert_empty()
        self.stage()
        self.assertEqual(self.dest.read_bytes(), DATA)

    def test_named_file_substitution_kept_out_of_destination_and_cleanup(self):
        transfer = tool.transfer

        def replace(*args):
            transfer(*args)
            name, = self.directory.iterdir()
            name.unlink()
            name.write_bytes(b'another inode')

        # Exercise the macOS named-file path even on a Linux test runner.
        with patch.object(sys, 'platform', 'darwin'), patch.object(tool, 'transfer', replace):
            with self.assertRaisesRegex(tool.Refused, 'inode changed'):
                self.stage()
        self.assertFalse(self.dest.exists())
        replacement, = self.directory.iterdir()
        self.assertEqual(replacement.read_bytes(), b'another inode')

    def test_named_file_hard_link_refused(self):
        transfer = tool.transfer
        extra = self.base / 'other'

        def link_added(*args):
            transfer(*args)
            name, = self.directory.iterdir()
            extra.hardlink_to(name)

        with patch.object(sys, 'platform', 'darwin'), patch.object(tool, 'transfer', link_added):
            with self.assertRaisesRegex(tool.Refused, 'metadata'):
                self.stage()
        self.assert_empty()
        self.assertEqual(extra.read_bytes(), DATA)

    def test_installer_review_consumes_only_complete_fixture(self):
        # Reuse S05's fake builder, synthetic VMM pins and offline verifier.
        case = installer.ReviewTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        expected = case.review()
        source = case.directory
        case.directory = self.directory
        for path in source.iterdir():
            data = path.read_bytes()
            self.stage(name=path.name, source=io.BytesIO(data), size=len(data), pin=sha(data))
        self.assertEqual(case.review('--replay-sha256', expected['review_sha256']), expected)
        self.assertFalse(expected['applicable'])
        self.assertNotIn('staged_binaries_sha256', expected)

        # The receiver also accepts release binaries outside the archive.
        # Bind the actual copies to the independent release review on replay.
        companion = case.cfg.release / 'build-a' / (case.cfg.base + '.shapebox')
        binaries = {'node-agent': b'bin/node-agent', 'shapebox': companion.read_bytes(),
                    'guest-bootstrap': (case.cfg.release / 'guest-bootstrap').read_bytes()}
        for name, data in binaries.items():
            self.stage(name=name, source=io.BytesIO(data), size=len(data), pin=sha(data))
        case.review('--replay-sha256', expected['review_sha256'], refused='changed on replay')
        staged = case.review()
        self.assertEqual(staged['staged_binaries_sha256'], {n: sha(b) for n, b in binaries.items()})
        self.assertFalse(staged['applicable'])
        replay = ('--replay-sha256', staged['review_sha256'])
        self.assertEqual(case.review(*replay), staged)
        for name, data in binaries.items():
            with self.subTest(name=name):
                path = self.directory / name
                path.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
                case.review(*replay, refused='staged binary')
                path.unlink()
                case.review(*replay, refused='changed on replay')
                self.stage(name=name, source=io.BytesIO(data), size=len(data), pin=sha(data))
        self.assertEqual(case.review(*replay), staged)


if __name__ == '__main__':
    unittest.main()
