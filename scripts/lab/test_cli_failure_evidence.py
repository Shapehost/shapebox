import base64
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest

from cli_failure_evidence import MAX_CAPTURE_BYTES, record


class FailureEvidenceTests(unittest.TestCase):
    def test_private_output_and_exact_public_reason(self):
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.CompletedProcess([], 1, b'private-output',
                                                  b'request history limit reached\n')
            summary = record(directory, 869, result)
            self.assertEqual(summary['reason'], 'retained_request_budget_exhausted')
            self.assertNotIn('private-output', json.dumps(summary))
            path = Path(directory) / summary['private_evidence_file']
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            saved = json.loads(path.read_text())
            self.assertEqual(base64.b64decode(saved['output_base64']['stdout']), b'private-output')
            with self.assertRaises(FileExistsError):
                record(directory, 869, result)

    def test_untrusted_text_is_not_exported_and_capture_is_bounded(self):
        with tempfile.TemporaryDirectory() as directory:
            raw = b'secret' * MAX_CAPTURE_BYTES
            summary = record(directory, 1, subprocess.CompletedProcess([], 1, raw,
                             b'request history limit reached secret-token'))
            self.assertEqual(summary['reason'], 'unclassified')
            self.assertNotIn('secret', json.dumps(summary))
            self.assertTrue(summary['streams']['stdout']['capture_truncated'])
            saved = json.loads((Path(directory) / summary['private_evidence_file']).read_text())
            self.assertEqual(len(base64.b64decode(saved['output_base64']['stdout'])), MAX_CAPTURE_BYTES)

    def test_refuses_public_directory_and_symlink_and_existing_target(self):
        with tempfile.TemporaryDirectory() as parent:
            directory = Path(parent) / 'private'
            directory.mkdir(mode=0o700)
            result = subprocess.CompletedProcess([], 1, b'', b'')
            directory.chmod(0o755)
            with self.assertRaises(ValueError):
                record(directory, 1, result)
            directory.chmod(0o700)
            link = Path(parent) / 'link'
            link.symlink_to(directory, target_is_directory=True)
            with self.assertRaises(OSError):
                record(link, 1, result)
            target = directory / 'cli-failure-000001.json'
            target.symlink_to(Path(parent) / 'must-not-create')
            with self.assertRaises(FileExistsError):
                record(directory, 1, result)
            self.assertFalse((Path(parent) / 'must-not-create').exists())


if __name__ == '__main__':
    unittest.main()
