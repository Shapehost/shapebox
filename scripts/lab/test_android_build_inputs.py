"""Run with python3 -IB scripts/lab/test_android_build_inputs.py."""
import contextlib
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import android_build_inputs as inputs  # noqa: E402


class BuildInputs(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.binary = self.root / 'agent'
        self.binary.write_bytes(b'agent')
        self.pin = inputs.sha_file(self.binary)
        self.archive = self.root / 'build-a/release.tar.gz'
        self.archive.parent.mkdir()
        self.record = self.root / 'release-n-build.json'

    def package(self, members=('bin/guest-agent',), pin=None):
        with tarfile.open(self.archive, 'w:gz') as package:
            for name in members:
                package.add(self.binary, arcname=name)
        self.record.write_text(json.dumps({
            'version': 'v0.0.0-lab+m5.abcdef12',
            'manifest_files': {'bin/guest-agent': pin or self.pin, 'bin/node-agent': self.pin},
            'archive_name': self.archive.name, 'hashes': {'archive': inputs.sha_file(self.archive)},
        }))

    def invoke(self, *args):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = inputs.main(list(map(str, args)))
        self.assertNotIn(str(self.root), out.getvalue())
        return code, json.loads(out.getvalue())

    def test_partial_inventory_checks_real_builder_and_receipt(self):
        code, result = self.invoke('--probe', self.binary)
        self.assertEqual(code, 1)
        self.assertFalse(result['all_matched'])
        self.assertEqual(result['inputs']['builder'], 'matched')
        self.assertEqual(result['inputs']['probe'], 'hash_mismatch')
        self.assertEqual(result['inputs']['archive'], 'not_provided')
        self.assertEqual(result['inputs']['guest_agent'], 'missing_release_record')

    def test_complete_then_changed(self):
        self.package()
        receipt = self.root / 'receipt.json'
        receipt.write_text(json.dumps({'files': {'acceptance-inputs/android-api-probe.apk': self.pin}}))
        args = ['--release-dir', self.root]
        for flag in ('kernel', 'archive', 'text-ime', 'busybox', 'probe'):
            args.extend(['--' + flag, self.binary])
        with patch.object(inputs, 'RECEIPT', receipt), patch.multiple(
                inputs.android, KERNEL_SHA=self.pin, ARCHIVE_SHA=self.pin,
                TEXT_IME_SHA=self.pin, BUSYBOX_SHA=self.pin):
            code, result = self.invoke(*args)
            self.assertEqual(code, 0)
            self.assertTrue(result['all_matched'])
            pins = json.loads(inputs.SAMPLE_SET.read_text())
            for name in inputs.SAMPLES:
                (self.root / (name + '.apk')).write_bytes(self.binary.read_bytes())
                pins['apks'][name]['apk_sha256'] = self.pin
            index = self.root / 'reviewed.json'
            index.write_text(json.dumps(pins))
            with patch.object(inputs, 'SAMPLE_SET', index):
                complete = args + ['--sample-dir', self.root]
                code, result = self.invoke(*complete)
                self.assertEqual(code, 0)
                self.assertTrue(result['all_matched'])
                (self.root / 'jni-durable.apk').write_bytes(b'resigned')
                code, result = self.invoke(*complete)
                self.assertEqual(code, 1)
                self.assertFalse(result['all_matched'])
                self.assertEqual(result['inputs']['sample_jni-durable'], 'hash_mismatch')
            self.binary.write_bytes(b'changed')
            code, result = self.invoke(*args)
            self.assertEqual(code, 1)
            self.assertEqual(result['inputs']['kernel'], 'hash_mismatch')
            self.assertEqual(result['inputs']['guest_agent'], 'matched')

    def test_optional_sample_set_uses_reviewed_signed_apks(self):
        pins = json.loads(inputs.SAMPLE_SET.read_text())
        for name in inputs.SAMPLES:
            apk = self.root / (name + '.apk')
            apk.write_bytes(name.encode())
            pins['apks'][name]['apk_sha256'] = inputs.sha_file(apk)
        index = self.root / 'reviewed.json'
        index.write_text(json.dumps(pins))
        with patch.object(inputs, 'SAMPLE_SET', index):
            self.assertEqual(inputs.sample_apks(self.root),
                             {'sample_' + name: 'matched' for name in inputs.SAMPLES})
            (self.root / 'jni-durable.apk').write_bytes(b'resigned')
            (self.root / 'arm-only.apk').unlink()
            pins['apks']['jni-durable']['apk_sha256'] = inputs.sha_file(self.root / 'jni-durable.apk')
            (self.root / 'sample-set.json').write_text(json.dumps(pins))
            code, result = self.invoke('--sample-dir', self.root)
            self.assertEqual(code, 1)
            self.assertEqual(result['inputs']['sample_jni-durable'], 'hash_mismatch')
            self.assertEqual(result['inputs']['sample_arm-only'], 'missing_or_not_regular')
            self.assertEqual(result['inputs']['sample_kotlin-durable'], 'matched')
            for version in (True, 1.0, '1'):
                index.write_text(json.dumps(dict(pins, version=version)))
                self.assertEqual(inputs.sample_apks(self.root), {'sample_set': 'invalid_pin'})
            del pins['apks']['arm-only']
            index.write_text(json.dumps(pins))
            self.assertEqual(inputs.sample_apks(self.root), {'sample_set': 'invalid_pin'})

    def test_directory_and_symlink_refused(self):
        link = self.root / 'link'
        link.symlink_to(self.binary)
        for path in (self.root, link, self.root / 'missing'):
            self.assertEqual(inputs.check(path, self.pin), 'missing_or_not_regular')

    def test_release_record_and_standalone_binary(self):
        self.record.write_text('{}')
        self.assertEqual(inputs.guest_agent(self.root, self.binary), 'invalid_release_record')
        self.package()
        self.assertEqual(inputs.guest_agent(self.root, self.binary), 'matched')
        self.binary.write_bytes(b'wrong')
        self.assertEqual(inputs.guest_agent(self.root, self.binary), 'hash_mismatch')

    def test_archive_and_member_are_independently_checked(self):
        self.package(pin='0' * 64)
        self.assertEqual(inputs.guest_agent(self.root, None), 'hash_mismatch')
        self.archive.write_bytes(b'wrong')
        self.assertEqual(inputs.guest_agent(self.root, None), 'archive_hash_mismatch')
        self.package(members=('other',))
        self.assertEqual(inputs.guest_agent(self.root, None), 'missing_guest_member')
        self.package(members=('bin/guest-agent',) * 2)
        self.assertEqual(inputs.guest_agent(self.root, None), 'invalid_guest_member')

    def test_malformed_archive_matching_receipt(self):
        self.package()
        record = json.loads(self.record.read_text())
        for data in (b'\x1f\x8b\x08', b'\x1f\x8b\x08\x04' + bytes(6)):
            with self.subTest(data=data):
                self.archive.write_bytes(data)
                record['hashes']['archive'] = inputs.sha_file(self.archive)
                self.record.write_text(json.dumps(record))
                code, result = self.invoke('--release-dir', self.root)
                self.assertEqual(code, 1)
                self.assertEqual(result['inputs']['guest_agent'], 'invalid_archive')
        with patch.object(tarfile, 'open', side_effect=ValueError('bad archive')):
            self.assertEqual(inputs.guest_agent(self.root, None), 'invalid_archive')

    def test_excessively_nested_release_and_probe_records(self):
        self.record.write_text('[' * 5000 + ']' * 5000)
        with patch.object(inputs, 'RECEIPT', self.record):
            code, result = self.invoke('--release-dir', self.root, '--probe', self.binary)
        self.assertEqual(code, 1)
        self.assertEqual(result['inputs']['guest_agent'], 'invalid_release_record')
        self.assertEqual(result['inputs']['probe'], 'invalid_pin')
        self.assertLess(len(json.dumps(result)), 512)

    def test_incomplete_release_identity(self):
        self.package()
        valid = json.loads(self.record.read_text())
        for record in [dict(valid, version=''), dict(valid, manifest_files={
                'bin/guest-agent': self.pin, 'bin/node-agent': self.pin + '\n'})]:
            self.record.write_text(json.dumps(record))
            self.assertEqual(inputs.guest_agent(self.root, self.binary), 'invalid_release_record')

    def test_archive_name_must_be_one_filename(self):
        self.package()
        record = json.loads(self.record.read_text())
        record['archive_name'] = str(self.archive)
        self.record.write_text(json.dumps(record))
        self.assertEqual(inputs.guest_agent(self.root, None), 'invalid_release_record')


if __name__ == '__main__':
    unittest.main()
