"""Offline build-info comparison, using synthetic module and executable data."""
import contextlib
from copy import deepcopy
import hashlib
import io
import json
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_source_buildinfo as review
import test_release_source_go as fixture


def info(binary):
    settings = {'GOOS': 'linux', 'GOARCH': 'amd64', 'CGO_ENABLED': '0', '-trimpath': 'true'}
    deps = []
    if binary in ('node-agent', 'shapebox'):
        deps.append(dict(Path='example.org/dep', Version='v1.2.3', Sum=fixture.H1))
    return dict(GoVersion='go1.27.3', Path=review.MODULE + '/cmd/' + binary,
                Main=dict(Path=review.MODULE), Deps=deps,
                Settings=[dict(Key=k, Value=v) for k, v in settings.items()])


class BuildInfo(unittest.TestCase):
    def setUp(self):
        self.embedded = {b: review.modules(b, info(b)) for b in fixture.BINS}
        self.files = {'THIRD_PARTY_NOTICES': fixture.NOTICE}
        for binary in fixture.BINS:
            self.files['sbom/' + binary + '.spdx.json'] = json.dumps(fixture.inventory(binary)).encode()

    def check(self, embedded):
        return review.check_go_notices(fixture.REV, self.files, fixture.SUMS, embedded=embedded)

    def test_dependency_omitted_from_both_generated_inventories(self):
        self.assertEqual(self.check(self.embedded)['go_modules'], 1)
        for binary in ('node-agent', 'shapebox'):
            doc = fixture.inventory(binary)
            doc['packages'].pop()
            doc['relationships'].pop()
            self.files['sbom/' + binary + '.spdx.json'] = json.dumps(doc).encode()
        self.files['THIRD_PARTY_NOTICES'] = b''.join(
            row for row in fixture.NOTICE.splitlines(keepends=True) if b'example.org/dep' not in row)
        # A sum alone could belong to an unused test dependency.
        self.assertEqual(self.check(None)['go_modules'], 0)
        with self.assertRaisesRegex(ValueError, 'embedded Go modules differ'):
            self.check(self.embedded)

    def test_exact_membership_per_program_and_sum(self):
        for changed in ({}, {('example.org/dep', 'v1.2.3'): 'h1:other'},
                        {('example.org/dep', 'v1.2.4'): fixture.H1}):
            with self.assertRaises(ValueError):
                self.check(dict(self.embedded, shapebox=changed))
        with self.assertRaises(ValueError):
            self.check(dict(self.embedded, **{'guest-agent': self.embedded['shapebox']}))

    def test_identity_settings_and_effective_replacement(self):
        data = info('shapebox')
        dep, = data['Deps']
        replacement = dict(Path='old.example/dep', Version='v1.0.0', Replace=dep)
        self.assertEqual(review.modules('shapebox', dict(data, Deps=[replacement])), self.embedded['shapebox'])
        for changes in (dict(Path='wrong'), dict(GoVersion='go1.27.2'), dict(Main={}),
                        dict(Deps=[dep, dep]), dict(Deps=[dict(replacement, Replace={'Path': 'local'})]),
                        dict(Settings=data['Settings'] * 2), dict(Settings=data['Settings'][1:])):
            with self.assertRaises(ValueError):
                review.modules('shapebox', dict(data, **changes))

    def test_rejects_build_stamps_like_the_producer(self):
        for key in ('vcs', 'vcs.modified', 'vcs.revision'):
            data = info('shapebox')
            data['Settings'].append(dict(Key=key, Value='example'))
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'version control stamp'):
                review.modules('shapebox', data)

    def test_report_distinguishes_streamed_and_extracted_programs(self):
        entries, documents = fixture.program_documents()
        self.files.update(documents)
        entries.append(dict(path='other', size=1, mode=0o644, sha256='e' * 64))
        record = dict(version='v1.0.0', files=entries,
                      archive=dict(name='release.tar.gz', size=123, sha256='a' * 64))
        manifest = json.dumps(record).encode()
        archive = Path('/private/release.tar.gz')
        with patch.object(review, 'check_manifest', return_value=(fixture.REV, self.files)), \
                patch.object(review, 'git', return_value=fixture.SUMS), \
                patch.object(review, 'inspect_binaries', return_value=self.embedded) as extracted, \
                patch.object(review, '_go_inspector') as go, \
                patch.object(review, 'inspect_archive', return_value=self.embedded) as stream:
            go.return_value.__enter__.return_value = (None, 'inspect')
            direct = review.compare(manifest, 'pin', None, None)
            self.assertEqual(direct['binary_input'], {'mode': 'extracted'})
            stream.assert_not_called()
            replay = review.compare(manifest, 'pin', None, None, archive=archive)
            self.assertEqual(replay['binary_input'], dict(mode='archive', sha256='a' * 64,
                                                         size=123, entries=6))
            stream.assert_called_once_with(archive, record, 'inspect')
            extracted.assert_called_once()
            self.assertEqual(direct['go_checks'], replay['go_checks'])
            self.assertNotIn(str(archive), json.dumps(replay))
            stream.side_effect = ValueError('incomplete archive')
            with self.assertRaisesRegex(ValueError, 'incomplete archive'):
                review.compare(manifest, 'pin', None, None, archive=archive)

    def test_browser_comparison_uses_verified_files_in_both_modes(self):
        entries, documents = fixture.program_documents()
        self.files.update(documents)
        manifest = json.dumps(dict(version='v1.0.0', files=entries,
                                   archive=dict(size=123, sha256='a' * 64))).encode()
        checks = {'browser_licences': 4, 'vendor_payloads': 63}
        with patch.object(review, 'check_manifest', return_value=(fixture.REV, self.files)), \
                patch.object(review, 'git', return_value=fixture.SUMS), \
                patch.object(review, 'inspect_binaries', return_value=self.embedded), \
                patch.object(review, '_go_inspector') as go, \
                patch.object(review, 'inspect_archive', return_value=self.embedded):
            go.return_value.__enter__.return_value = (None, 'inspect')
            for archive in (None, Path('/private/release.tar.gz')):
                with self.subTest(archive=archive), \
                        patch.object(review, 'check_local_browser', return_value=checks) as browser:
                    default = review.compare(manifest, 'pin', None, None, archive=archive)
                    self.assertNotIn('browser_checks', default)
                    browser.assert_not_called()
                    self.assertNotIn('packaging_sha256', default)
                    with patch.object(review, 'check_packaging', return_value={'unit': 'digest'}) as units:
                        result = review.compare(manifest, 'pin', None, None, archive=archive, packaging=True)
                        units.assert_called_once_with(fixture.REV, {e['path']: e for e in entries})
                        self.assertEqual(result, dict(default, packaging_sha256={'unit': 'digest'}))
                    result = review.compare(manifest, 'pin', None, None, archive=archive, browser=True)
                    browser.assert_called_once_with(fixture.REV, self.files)
                    self.assertEqual(result, dict(default, browser_checks=checks))
                    browser.side_effect = ValueError('vendor digest mismatch')
                    with self.assertRaisesRegex(ValueError, 'vendor digest mismatch'):
                        review.compare(manifest, 'pin', None, None, archive=archive, browser=True)

    def test_browser_cli_failure_emits_no_report(self):
        args = ['--manifest', 'manifest', '--manifest-sha256', 'pin', '--extracted', 'tree',
                '--go', '/trusted/go', '--browser', '--packaging']
        out, err = io.StringIO(), io.StringIO()
        with patch.object(review, 'read_manifest', return_value=b'manifest'), \
                patch.object(review, 'compare', side_effect=ValueError('vendor digest mismatch')) as compare, \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(review.main(args), 1)
        self.assertIs(compare.call_args.kwargs['browser'], True)
        self.assertIs(compare.call_args.kwargs['packaging'], True)
        self.assertEqual(out.getvalue(), '')
        self.assertTrue(err.getvalue())

    def test_programs_match_manifest_before_binary_inspection(self):
        entries, documents = fixture.program_documents()
        self.files.update(documents)

        def compare(version='v1.0.0', files=entries):
            manifest = json.dumps(dict(version=version, files=files)).encode()
            return review.compare(manifest, 'pin', None, None)

        with patch.object(review, 'check_manifest', return_value=(fixture.REV, self.files)), \
                patch.object(review, 'inspect_binaries', return_value=self.embedded) as inspect, \
                patch.object(review, 'git', return_value=fixture.SUMS):
            self.assertEqual(compare()['go_checks']['binaries'], 5)
            inspect.reset_mock()
            with self.assertRaisesRegex(ValueError, 'program identity'):
                compare(version='v1.0.1')
            for index, binary in enumerate(fixture.BINS):
                for field, value in [('size', 0), ('mode', 0o644)]:
                    changed = deepcopy(entries)
                    changed[index][field] = value
                    with self.subTest(binary=binary, field=field), self.assertRaisesRegex(ValueError, 'manifest entry'):
                        compare(files=changed)
                for field, value in [('size', 100), ('sha256', 'd' * 64)]:
                    changed = deepcopy(entries)
                    changed[index][field] = value
                    with self.subTest(binary=binary, field=field), self.assertRaisesRegex(ValueError, 'program identity'):
                        compare(files=changed)
                name = 'sbom/' + binary + '.spdx.json'
                for field, value in (
                        ('licenseDeclared', 'MIT'), ('licenseConcluded', 'MIT'),
                        ('downloadLocation', 'https://other.invalid/program'),
                        ('copyrightText', 'other'), ('filesAnalyzed', True), ('filesAnalyzed', 0),
                        ('externalRefs', None), ('externalRefs', []),
                        ('externalRefs', [fixture.purl('pkg:golang/stdlib@go1.27.3')])):
                    changed = json.loads(self.files[name])
                    changed['packages'][0][field] = value
                    with self.subTest(binary=binary, field=field, value=value), \
                            patch.dict(self.files, {name: json.dumps(changed).encode()}), \
                            self.assertRaisesRegex(ValueError, 'program identity'):
                        compare()
                for field in ('downloadLocation', 'copyrightText', 'filesAnalyzed'):
                    changed = json.loads(self.files[name])
                    del changed['packages'][0][field]
                    with self.subTest(binary=binary, field=field), \
                            patch.dict(self.files, {name: json.dumps(changed).encode()}), \
                            self.assertRaisesRegex(ValueError, 'program identity'):
                        compare()
            inspect.assert_not_called()

    def test_reader_checks_bytes_before_go_and_never_executes_release(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            (root / 'bin').mkdir()
            entries = {}
            for name in fixture.BINS:
                data = name.encode()
                path = root / 'bin' / name
                path.write_bytes(data)
                path.chmod(0o755)
                entries['bin/' + name] = dict(mode=0o755, size=len(data), sha256=hashlib.sha256(data).hexdigest())
            go = Path('/trusted/bin/go')
            copies = []

            def read(args, **opts):
                self.assertEqual(args[:2], [str(go), 'version'])
                self.assertEqual(opts['env']['GOTOOLCHAIN'], 'local')
                self.assertEqual(opts['env']['GOPROXY'], 'off')
                if len(args) == 2:
                    return subprocess.CompletedProcess(args, 0, stdout=b'go version go1.27.3 linux/amd64\n')
                self.assertEqual(args[2:4], ['-m', '-json'])
                copy = Path(args[4])
                self.assertEqual(stat.S_IMODE(copy.stat().st_mode), 0o600)
                copies.append(copy)
                return subprocess.CompletedProcess(args, 0, stdout=json.dumps(info(copy.read_text())).encode())

            with patch.object(review.subprocess, 'run', side_effect=read):
                self.assertEqual(review.inspect_binaries(root, entries, go), self.embedded)
                self.assertEqual(len(copies), 5)
                self.assertFalse(any(c.exists() for c in copies))
                for field, value in [('mode', 0o644), ('size', 1), ('sha256', 'a' * 64)]:
                    bad = deepcopy(entries)
                    bad['bin/control-plane'][field] = value
                    with self.assertRaises(ValueError):
                        review.inspect_binaries(root, bad, go)
                with self.assertRaises(ValueError):
                    review.inspect_binaries(root, entries, root / 'bin' / 'go')
                self.assertEqual(len(copies), 5)


if __name__ == '__main__':
    unittest.main()
