"""Offline checks for the public release comparison. No network or live release."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch, call

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_source_check as source
from release_source_packaging import PACKAGING
import test_release_source_go as fixture


class SourceTest(unittest.TestCase):
    def setUp(self):
        self.rev = 'a' * 40
        self.tip = 'b' * 40
        self.ref = dict(ref=source.REF, object=dict(type='commit', sha=self.tip))
        self.entries, self.files = fixture.program_documents()
        self.files.update({name: name.encode() for name in ('LICENSE', 'NOTICE', 'THIRD_PARTY_NOTICES')})
        self.public = {path: path.encode() for path in source.PUBLIC_PATHS}
        self.modules = {'go.mod': b'go.mod', 'go.sum': b'go.sum'}
        self.objects = {hashlib.sha256(data).hexdigest()[:40]: data
                        for data in (self.public | self.modules).values()}
        self.units = {'packaging/' + suffix: suffix.encode() for suffix in PACKAGING}
        self.packaging = self.mock('check_packaging', return_value={
            k: hashlib.sha256(v).hexdigest() for k, v in self.units.items()})
        self.manifest = self.mock('check_manifest', return_value=(self.rev, self.files))
        self.go_check = self.mock('check_go_notices', return_value={'binaries': 5})
        self.notices = self.mock('check_notices', return_value={'checked': True})
        self.vendor = self.mock('check_vendor', return_value=63)
        self.fetch = self.mock('fetch', side_effect=self.download)
        self.git = self.mock('git', side_effect=self.blob)
        reader = patch('release_source_manifest.git', side_effect=self.blob)
        self.addCleanup(reader.stop)
        self.reader = reader.start()

    def mock(self, name, **kwargs):
        p = patch.object(source, name, **kwargs)
        self.addCleanup(p.stop)
        return p.start()

    def download(self, host, path):
        if host == 'api.github.com':
            self.assertEqual(path, '/repos/Shapehost/shapebox/git/ref/heads/main')
            return json.dumps(self.ref).encode()
        self.assertEqual(host, 'raw.githubusercontent.com')
        prefix = '/Shapehost/shapebox/' + self.rev + '/'
        self.assertTrue(path.startswith(prefix))
        return (self.units | self.public | self.modules)[path[len(prefix):]]

    def blob(self, *args):
        if args[0] == 'merge-base':
            self.assertEqual(args, ('merge-base', '--is-ancestor', self.rev, self.tip))
            return b''
        if args[0] == 'ls-tree':
            self.assertEqual(args[:-1], ('ls-tree', '--full-tree', '-l', '-z', self.rev, '--'))
            name = args[-1]
            oid = hashlib.sha256(name.encode()).hexdigest()[:40]
            return f'100644 blob {oid} {len(name):7}\t{name}\0'.encode()
        self.assertEqual(args[:2], ('cat-file', 'blob'))
        return self.objects[args[2]]

    def compare(self, version='v1.0.0'):
        manifest = json.dumps(dict(version=version, files=self.entries)).encode()
        return source.compare(manifest, 'c' * 64, Path('release'))

    def test_exact_commit_and_review_scope(self):
        result = self.compare()
        self.assertEqual(result['public_tip'], self.tip)
        self.assertTrue(result['review_required'])
        expected = self.units | self.public | self.modules
        self.assertEqual(result['public_sha256'], {name: hashlib.sha256(data).hexdigest()
                                                    for name, data in expected.items()})
        self.go_check.assert_called_once_with(self.rev, self.files, b'go.sum')
        self.assertEqual(result['go_checks'], {'binaries': 5})
        self.assertEqual(self.fetch.call_count, 17)
        self.notices.assert_called_once_with(self.rev, self.public, b'THIRD_PARTY_NOTICES',
                                              self.files['sbom/control-plane.spdx.json'])
        self.vendor.assert_called_once_with(self.rev, self.public, self.files['sbom/control-plane.spdx.json'])
        self.assertEqual(result['vendor_payloads'], 63)

    def test_go_sources_must_match_pinned_blobs(self):
        for name in self.modules:
            with self.subTest(name=name), patch.dict(self.modules, {name: b'changed'}):
                with self.assertRaisesRegex(ValueError, 'public source differs'):
                    self.compare()
        self.notices.assert_not_called()
        self.vendor.assert_not_called()

    def test_invalid_module_sources_stop_before_download(self):
        for name in self.modules:
            for mode, size in [('120000', 6), ('100644', 0), ('100644', source.LIMIT + 1)]:
                def bad_row(*args):
                    if args[0] == 'ls-tree' and args[-1] == name:
                        return f'{mode} blob {self.rev} {size}\t{name}\0'.encode()
                    return self.blob(*args)
                self.reader.side_effect = bad_row
                with self.subTest(name=name, mode=mode, size=size), self.assertRaises(ValueError):
                    self.compare()
        self.fetch.assert_not_called()

    def test_duplicate_public_tip_rejected_before_ancestry(self):
        self.fetch.side_effect = None
        self.fetch.return_value = json.dumps(self.ref).replace('"sha":', '"sha":"other","sha":').encode()
        with self.assertRaisesRegex(ValueError, 'duplicate JSON key'):
            self.compare()
        self.git.assert_not_called()
        self.fetch.assert_called_once()

    def test_packaging_mismatch(self):
        for path in self.units:
            with patch.dict(self.units, {path: b'changed'}), self.assertRaisesRegex(ValueError, 'public packaging'):
                self.compare()
        self.fetch.reset_mock()
        self.packaging.side_effect = ValueError('invalid packaging source')
        with self.assertRaisesRegex(ValueError, 'invalid packaging source'):
            self.compare()
        self.fetch.assert_not_called()

    def test_notice_and_git_payload_failures_stop_comparison(self):
        self.notices.side_effect = ValueError('notice mismatch')
        with self.assertRaisesRegex(ValueError, 'notice mismatch'):
            self.compare()
        self.vendor.assert_not_called()
        self.notices.side_effect = None
        self.vendor.side_effect = ValueError('vendor mismatch')
        with self.assertRaisesRegex(ValueError, 'vendor mismatch'):
            self.compare()

    def test_program_mismatch_precedes_git_and_public_download(self):
        with self.assertRaisesRegex(ValueError, 'program identity'):
            self.compare(version='v1.0.1')
        for entry in self.entries:
            for field, value in [('size', 0), ('mode', 0o644), ('size', 100), ('sha256', 'd' * 64)]:
                with self.subTest(program=entry['path'], field=field, value=value), \
                        patch.dict(entry, {field: value}), self.assertRaises(ValueError):
                    self.compare()
        self.go_check.assert_not_called()
        self.git.assert_not_called()
        self.reader.assert_not_called()
        self.fetch.assert_not_called()

    def test_go_mismatch_precedes_public_download(self):
        self.go_check.side_effect = ValueError('Go evidence mismatch')
        with self.assertRaises(ValueError):
            self.compare()
        self.fetch.assert_not_called()

    def test_ref_or_ancestry_failure_precedes_download(self):
        original = self.ref
        for bad in [None, {}, dict(original, ref='refs/heads/other'),
                    dict(original, object=dict(type='tag', sha=self.tip)),
                    dict(original, object=dict(type='commit', sha='bad'))]:
            self.ref = bad
            with self.assertRaises(ValueError):
                self.compare()
        self.ref = original
        def unknown_ancestor(*args):
            if args[0] == 'merge-base':
                raise subprocess.CalledProcessError(1, 'git')
            return self.blob(*args)
        self.git.side_effect = unknown_ancestor
        with self.assertRaises(subprocess.CalledProcessError):
            self.compare()
        self.assertEqual(self.fetch.call_count, 6)
        self.notices.assert_not_called()

    def test_public_drift_and_signed_drift(self):
        for path in self.public:
            with patch.dict(self.public, {path: b'changed'}), self.assertRaises(ValueError):
                self.compare()
        for path in ['LICENSE', 'NOTICE']:
            with patch.dict(self.files, {path: b'changed'}), self.assertRaises(ValueError):
                self.compare()
        self.notices.assert_not_called()

    def test_unavailable_file_stops_before_notices(self):
        def offline(host, path):
            if path.endswith('/NOTICE'):
                raise TimeoutError('download unavailable')
            return self.download(host, path)
        self.fetch.side_effect = offline
        with self.assertRaises(TimeoutError):
            self.compare()
        self.notices.assert_not_called()

    def test_bad_manifest_stops_before_network_and_redacts(self):
        self.manifest.side_effect = ValueError('private-test-marker')
        with tempfile.TemporaryDirectory() as d:
            f = Path(d, 'manifest')
            f.write_bytes(b'bad')
            with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(source.main(['--manifest', str(f), '--manifest-sha256', 'bad',
                                              '--extracted', d]), 1)
            self.assertEqual(out.getvalue(), '')
            self.assertNotIn('private-test-marker', err.getvalue())
            self.assertNotIn(d, err.getvalue())
        self.fetch.assert_not_called()


class DownloadTest(unittest.TestCase):
    def test_direct_200_and_size_required(self):
        with patch.object(source.http.client, 'HTTPSConnection') as https:
            conn = https.return_value
            response = conn.getresponse.return_value.__enter__.return_value
            for status, body in [(302, b'redirect'), (404, b'absent'), (200, b''), (200, b'x' * (source.LIMIT + 1))]:
                response.status, response.read.return_value = status, body
                with self.assertRaises(ValueError):
                    source.fetch('example.org', '/path')
            response.read.return_value = b'ok'
            self.assertEqual(source.fetch('example.org', '/path'), b'ok')
            self.assertEqual(conn.close.call_count, 5)
            self.assertEqual(conn.request.call_args_list, [call('GET', '/path', headers={
                'User-Agent': 'shapebox-source-check'})] * 5)


if __name__ == '__main__':
    unittest.main()
