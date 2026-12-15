import contextlib
import hashlib
import io
import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

import r8_snapshot_check as check


class SnapshotCheck(unittest.TestCase):
    def test_pins_match_historical_builder(self):
        builder = (Path(__file__).resolve().parents[2] / 'docs/reports/evidence'
                   / 'r8-fresh-install-drill-2026-12-10/guest-image-build.sh').read_text()
        self.assertIn('snapshot_url=https://snapshot.ubuntu.com/ubuntu/' + check.SNAPSHOT + '\n', builder)
        self.assertIn('Suites: noble noble-updates noble-security\n', builder)
        self.assertEqual(set(check.SUITES), {'noble', 'noble-security', 'noble-updates'})
        self.assertEqual(sum(check.snapshot_pins()[s + '.InRelease']['bytes'] for s in check.SUITES), 508102)

    @patch.object(check.subprocess, 'run')
    def test_http_and_content(self, run):
        pin = {'bytes': 3, 'sha256': hashlib.sha256(b'abc').hexdigest()}
        for raw, expected in [(b'abc200', 'matched'), (b'abc503', 'http_503'),
                              (b'abc302', 'http_302'), (b'ab200', 'content_mismatch'),
                              (b'xyz200', 'content_mismatch'), (b'', 'invalid_status')]:
            with self.subTest(raw=raw):
                run.return_value = subprocess.CompletedProcess([], 0, stdout=raw)
                self.assertEqual(check.probe('noble', pin), expected)
        args = run.call_args.args[0]
        self.assertEqual(args[:2], ['curl', '-q'])
        self.assertEqual(args[-1], 'https://snapshot.ubuntu.com/ubuntu/20261111T000000Z/dists/noble/InRelease')
        self.assertEqual(args[args.index('--max-filesize') + 1], '3')
        self.assertNotIn('--location', args)
        self.assertEqual(run.call_args.kwargs['timeout'], 20)

    @patch.object(check.subprocess, 'run')
    def test_streaming_bound(self, run):
        for version, supported in [('8.3.9', False), ('8.4.0', True), ('8.10.1', True),
                                   ('9.0.0', True), ('unknown', False)]:
            run.return_value = subprocess.CompletedProcess([], 0, stdout=f'curl {version} platform'.encode())
            self.assertEqual(check.supported_curl(), supported)
        run.side_effect = OSError()
        with patch.object(check, 'probe') as probe, contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(check.main(), 2)
            probe.assert_not_called()

    @patch.object(check, 'supported_curl', return_value=True)
    @patch.object(check.subprocess, 'run')
    def test_failure_does_not_disclose_body_or_retry(self, run, _supported):
        run.side_effect = [subprocess.TimeoutExpired('curl', 20), OSError(),
                           subprocess.CompletedProcess([], 63, stdout=b'private200')]
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(check.main(), 1)
        self.assertEqual(run.call_count, 3)
        self.assertNotIn('private', output.getvalue())
        self.assertCountEqual(json.loads(output.getvalue())['inrelease_content_only'].values(),
                              ['transport_error', 'transport_error', 'transfer_failed'])

    @patch.object(check, 'supported_curl', return_value=True)
    @patch.object(check, 'probe')
    def test_all_three_required(self, probe, _supported):
        with contextlib.redirect_stdout(io.StringIO()):
            with patch.object(check, 'snapshot_pins', side_effect=ValueError()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(check.main(), 2)
                probe.assert_not_called()
            probe.side_effect = ['matched', 'http_503', 'matched'] + ['matched'] * 3
            self.assertEqual(check.main(), 1)
            self.assertEqual(check.main(), 0)


if __name__ == '__main__':
    unittest.main()
