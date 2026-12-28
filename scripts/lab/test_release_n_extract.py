"""Synthetic release extraction tests. No real builds, keys or subprocesses."""
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import Mock, patch

LAB = Path(__file__).resolve().parent
sys.path.insert(0, str(LAB))
import release_n_extract as tool  # noqa: E402
import test_release_n_build as fixtures  # noqa: E402


class Extraction(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        # The synthetic builder writes path bytes for all packaged files.
        stack.enter_context(patch.object(tool.build, 'FORMAT4_UNIT_PINS', {
            name: fixtures.sha(name.encode()) for name in tool.build.FORMAT4_UNIT_PINS}))
        self.cfg, self.host = stack.enter_context(fixtures.setup())
        self.record = tool.build.build(self.cfg, self.host)
        self.pin = fixtures.sha(tool.build.record_text(self.record).encode())
        self.host.argvs.clear()
        self.calls = []
        self.fault = ''

    def fake(self, *args, **kwargs):
        if args[1:3] != ('release', 'extract'):
            return self.host(*args, **kwargs)
        self.calls.append(args)
        cfg = self.cfg
        self.assertEqual(args[0], cfg.verifier)

        def value(key):
            return args[args.index('--' + key) + 1]

        for field in ('manifest', 'signature', 'archive'):
            self.assertEqual(value(field), cfg.release / 'build-a' / (cfg.base + tool.build.SUFFIXES[field]))
        self.assertEqual(value('trusted-key'), cfg.release / 'release-signing-test.pub.pem')
        self.assertEqual((value('os'), value('arch')), ('linux', 'amd64'))
        dest = value('destination')
        self.assertEqual(dest.parent.parent, cfg.tools)
        self.assertFalse(dest.exists())
        if value('version') != cfg.version:
            self.assertEqual(value('version'), tool.build.WRONG_VERSION)
            if self.fault == 'refusal residue':
                (dest.parent / '.scratch').touch()
            if self.fault == 'wrong refusal':
                return subprocess.CompletedProcess(args, 1, '', 'read failed')
            return subprocess.CompletedProcess(args, 0 if self.fault == 'accepted wrong version' else 1, '',
                                               'release extract failed: invalid release artifact')
        manifest = json.loads(value('manifest').read_bytes())
        for entry in manifest['files']:
            path = dest / entry['path']
            path.parent.mkdir(parents=True, exist_ok=True)
            data = entry['path'].encode()
            if entry['path'] == 'bin/shapebox':
                data = value('manifest').with_name(cfg.base + '.shapebox').read_bytes()
            path.write_bytes(data)
            path.chmod(entry['mode'])
        for directory in [dest, *(p for p in dest.rglob('*') if p.is_dir())]:
            directory.chmod(0o755)
        sample = dest / 'NOTICE'
        if self.fault == 'digest':
            sample.write_bytes(b'notice')
        elif self.fault == 'size':
            sample.write_bytes(b'x')
        elif self.fault == 'mode':
            sample.chmod(0o600)
        elif self.fault == 'directory mode':
            (dest / 'share').chmod(0o700)
        elif self.fault == 'extra':
            (dest / 'sbom' / 'extra').touch()
        elif self.fault == 'missing':
            sample.unlink()
        elif self.fault == 'file link':
            sample.unlink()
            sample.symlink_to(dest / 'LICENSE')
        elif self.fault == 'directory link':
            (dest / 'bin').rename(dest.parent.parent / 'other-bin')
            (dest / 'bin').symlink_to(dest.parent.parent / 'other-bin')
        elif self.fault == 'hard link':
            os.link(sample, dest.parent.parent / 'other-notice')
        elif self.fault == 'legacy notice':
            sample.write_bytes(b'Agents_cloud')
            entry = next(item for item in manifest['files'] if item['path'] == 'NOTICE')
            entry.update(size=sample.stat().st_size, sha256=tool.build.sha_file(sample))
            with self.assertRaisesRegex(tool.Refused, 'legacy name in NOTICE'):
                tool.check_tree(dest, manifest)
        elif self.fault == 'receipt':
            manifest['source_commit'] = 'a' * 40
        receipt = json.dumps(dict(operation='extract', manifest=manifest))
        if self.fault == 'duplicate operation':
            receipt = '{"operation":"verify",' + receipt[1:]
        elif self.fault == 'duplicate mode':
            receipt = receipt.replace('"mode":', '"mode":0,"mode":', 1)
        return subprocess.CompletedProcess(args, 0, receipt, '')

    def invoke(self, ok=False, extra=()):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = tool.main(['--rev', self.cfg.rev, '--day', self.cfg.day, '--tools', str(self.cfg.tools),
                              '--record-sha256', self.pin, *extra], runner=Mock(side_effect=self.fake, dry_run=False))
        self.assertEqual(list(self.cfg.tools.glob('release-extract-*')), [])
        if ok:
            self.assertEqual((code, err.getvalue()), (0, ''))
            return json.loads(out.getvalue())
        self.assertEqual((code, out.getvalue()), (2, ''))
        self.assertIn('refused', json.loads(err.getvalue()))

    def test_extract_and_clean_preserving_original_record(self):
        record = self.cfg.release / 'release-n-build.json'
        before = record.read_bytes()
        result = self.invoke(ok=True)
        self.assertEqual(len(self.calls), 2)
        self.assertEqual(self.calls[0][0].name, 'shapebox-darwin')
        self.assertEqual(result['verified_files'], len(tool.build.RELEASE_FILES))
        self.assertEqual(result['record_sha256'], self.pin)
        self.assertEqual(result['archive_sha256'], self.record['hashes']['archive'])
        self.assertTrue(result['scratch_removed'] and result['wrong_version_refused'])
        self.assertFalse(result['linux_companion_executed'])
        self.assertEqual(before, record.read_bytes())
        self.assertEqual(result, self.invoke(ok=True))

    def test_linux_extraction_requires_explicit_pinned_verifier(self):
        tools = self.cfg.tools / 'linux'
        tools.mkdir()
        self.cfg = tool.build.Config(self.cfg.checkout, self.cfg.rev, self.cfg.day, tools,
                                     tool.build.KEY_MODE, linux_go=fixtures.LINUX_GO)
        self.host = fixtures.FakeHost(self.cfg)
        record = tool.build.build(self.cfg, self.host)
        self.host.argvs.clear()
        self.pin = fixtures.sha(tool.build.record_text(record).encode())
        self.invoke()  # No automatic selection from the record.
        self.invoke(extra=['--linux-go', 'relative/go'])
        self.assertEqual((self.host.argvs, self.calls), ([], []))
        flags = ['--linux-go', fixtures.LINUX_GO]
        result = self.invoke(ok=True, extra=flags)
        self.assertFalse(result['linux_companion_executed'])
        self.assertEqual(result['record_sha256'], self.pin)
        self.assertEqual([call[0].name for call in self.calls], ['shapebox-linux-amd64'] * 2)
        bootstrap, = self.host.ran('--openssl')
        self.assertEqual(bootstrap[bootstrap.index('--openssl') + 1], '/usr/bin/openssl')
        self.host.argvs.clear()
        self.calls.clear()
        self.cfg.verifier.write_bytes(b'changed')
        self.invoke(extra=flags)
        self.assertEqual((self.host.argvs, self.calls), ([], []))

    def test_untrusted_record_and_cli_stop_before_extraction(self):
        original = self.pin
        self.pin = '0' * 64
        self.invoke()
        self.pin = original
        (self.cfg.release / 'tools' / 'shapebox-darwin').write_bytes(b'changed')
        self.invoke()
        self.assertEqual(self.calls, [])
        self.assertEqual(self.host.argvs, [])

    def test_refusals_and_partial_output_are_cleaned(self):
        for fault in ('refusal residue', 'wrong refusal', 'accepted wrong version', 'digest', 'size', 'mode',
                      'directory mode', 'extra', 'missing', 'file link', 'directory link', 'hard link', 'legacy notice',
                      'receipt', 'duplicate operation', 'duplicate mode'):
            with self.subTest(fault=fault):
                self.fault = fault
                self.invoke()


if __name__ == '__main__':
    unittest.main()
