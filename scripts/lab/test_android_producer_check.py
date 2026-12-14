"""Offline tests. Run python3 -IB scripts/lab/test_android_producer_check.py."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import android_producer_check as check  # noqa: E402


class Producers(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def invoke(self, *args):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = check.main(list(map(str, args)))
        self.assertNotIn(str(self.root), out.getvalue())
        return code, json.loads(out.getvalue())

    def test_repository_agreement(self):
        self.assertEqual(self.invoke('--pins-only'), (0, {'checked_outputs': {}, 'repository_pins': 'consistent'}))
        for pin in ('KERNEL_SHA', 'ARCHIVE_SHA'):
            with patch.object(check.release, pin, 'f' * 64):
                self.assertEqual(self.invoke('--pins-only')[0], 1)

    def copy_producers(self):
        for name in ('build-android-kernel.sh', 'acquire-redroid.sh', 'build-android-rootfs.sh'):
            (self.root / name).write_bytes((check.LAB / name).read_bytes())

    def test_kernel_build_steps_match_the_recorded_recipe(self):
        self.copy_producers()
        builder = self.root / 'build-android-kernel.sh'
        source = builder.read_bytes()
        with patch.object(check, 'LAB', self.root):
            self.assertEqual(self.invoke('--pins-only')[0], 0)
            for before, after in ((b'KBUILD_BUILD_VERSION=1', b'KBUILD_BUILD_VERSION=2'),
                                  (b'--enable ANDROID_BINDERFS', b'--disable ANDROID_BINDERFS'),
                                  (b'-j2 vmlinux', b'-j1 vmlinux'),
                                  (b'for tool in git', b'for tool in make')):
                with self.subTest(step=before):
                    self.assertIn(before, source)
                    builder.write_bytes(source.replace(before, after))
                    self.assertEqual(self.invoke('--pins-only')[0], 1)

    def test_redroid_acquisition_steps_match_the_recorded_recipe(self):
        self.copy_producers()
        producer = self.root / 'acquire-redroid.sh'
        source = producer.read_bytes()
        with patch.object(check, 'LAB', self.root):
            self.assertEqual(self.invoke('--pins-only')[0], 0)
            for before, after in ((b'!= --worker', b'!= --other'),
                                  (b'873334931', b'873334932'),
                                  (b'--override-arch amd64', b'--override-arch arm64'),
                                  (b'redroid-m0:14-pinned', b'redroid-m0:14-other'),
                                  (b"['diff_ids'])==1", b"['diff_ids'])==2")):
                with self.subTest(step=before):
                    self.assertIn(before, source)
                    producer.write_bytes(source.replace(before, after))
                    self.assertEqual(self.invoke('--pins-only')[0], 1)

    def test_rootfs_profile_must_use_the_acquired_image(self):
        self.copy_producers()
        builder = self.root / 'build-android-rootfs.sh'
        source = builder.read_text()
        expected = check.release.read_json(check.RECEIPT)['image_acquisition']['expected_loaded_image_id']
        with patch.object(check, 'LAB', self.root):
            self.assertEqual(self.invoke('--pins-only')[0], 0)
            # A matching ID elsewhere in the script cannot vouch for the installed profile.
            builder.write_text(source.replace(expected, 'sha256:' + '0' * 64) + '# ' + expected + '\n')
            self.assertEqual(self.invoke('--pins-only')[0], 1)
            builder.write_text(source + source)
            self.assertEqual(self.invoke('--pins-only')[0], 1)

    def test_incomplete_or_inconsistent_reference(self):
        receipt = self.root / 'receipt.json'
        for change in ('missing', 'duplicate', 'config', 'compiler'):
            record = check.release.read_json(check.RECEIPT)
            if change == 'missing':
                record['kernel_sha256sums'] = ''
            elif change == 'duplicate':
                record['acquisition_sha256sums'] *= 2
            elif change == 'config':
                record['image_acquisition']['expected_loaded_image_id'] = 'sha256:' + 'b' * 64
            else:
                record['kernel_compiler'] = None
            receipt.write_text(json.dumps(record))
            with patch.object(check, 'RECEIPT', receipt):
                self.assertEqual(self.invoke('--pins-only')[0], 1)

    def test_exact_bytes_and_no_trust_in_local_checksum_file(self):
        pins = check.pins()
        for files in pins.values():
            for name in files:
                path = self.root / name
                path.parent.mkdir(exist_ok=True)
                path.write_bytes(name.encode())
                files[name] = hashlib.sha256(name.encode()).hexdigest()
        args = ('--kernel-dir', self.root, '--redroid-dir', self.root)
        with patch.object(check, 'pins', return_value=pins):
            self.assertEqual(self.invoke(*args)[0], 0)
            for name, script in (('build-script.sh', 'build-android-kernel.sh'),
                                 ('acquire-script.sh', 'acquire-redroid.sh')):
                (self.root / name).write_bytes((check.LAB / script).read_bytes())
            code, result = self.invoke(*args)
            self.assertEqual(code, 0)
            self.assertEqual(result['checked_outputs']['kernel']['build-script.sh'], 'current')
            for group, files in pins.items():
                for name in files:
                    with self.subTest(group=group, name=name):
                        path = self.root / name
                        original = path.read_bytes()
                        path.write_bytes(b'changed')
                        (self.root / 'SHA256SUMS').write_text(check.sha_file(path) + '  ' + name + '\n')
                        code, result = self.invoke(*args)
                        self.assertEqual(code, 1)
                        self.assertEqual(result['checked_outputs'][group][name], 'hash_mismatch')
                        path.write_bytes(original)

    def test_missing_and_linked_artifacts(self):
        (self.root / 'output').symlink_to(self.root)
        (self.root / 'vmlinux').write_bytes(b'kernel')
        (self.root / 'redroid14.tar').symlink_to(self.root / 'vmlinux')
        code, result = self.invoke('--kernel-dir', self.root, '--redroid-dir', self.root)
        self.assertEqual(code, 1)
        for group in result['checked_outputs'].values():
            self.assertEqual(set(group.values()), {'missing_or_not_regular'})
        self.assertEqual(self.invoke('--redroid-dir', self.root / 'missing')[0], 1)

    def test_explicit_scope_required(self):
        for args in ([], ['--pins-only', '--redroid-dir', str(self.root)]):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exc:
                check.main(args)
            self.assertEqual(exc.exception.code, 2)


if __name__ == '__main__':
    unittest.main()
