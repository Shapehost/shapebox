"""Local Git selection for the unsigned smoke test, before inspecting any binaries."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_source_smoke as smoke


class LocalSource(unittest.TestCase):
    def test_require_exact_checkout_before_inspection(self):
        head = 'a' * 40
        with patch.object(smoke, 'git', return_value=(head + '\n').encode()) as git:
            for requested in ('b' * 40, head[:8], 'HEAD'):
                with self.subTest(requested=requested), self.assertRaisesRegex(ValueError, 'source changed'):
                    smoke.compare(requested, None, None)
                git.assert_called_once_with('rev-parse', 'HEAD')
                git.reset_mock()

    def test_source_inputs_come_from_the_selected_git_revision(self):
        head = 'a' * 40
        calls = []

        def run(args, **opts):
            self.assertEqual(args[:2], ['git', '--no-replace-objects'])
            self.assertEqual(opts['env']['GIT_NO_LAZY_FETCH'], '1')
            if args[2:] == ['rev-parse', 'HEAD']:
                return subprocess.CompletedProcess(args, 0, stdout=(head + '\n').encode())
            self.assertEqual(args[2:4], ['cat-file', 'blob'])
            calls.append(args[4])
            return subprocess.CompletedProcess(args, 0, stdout=args[4].encode())

        with tempfile.TemporaryDirectory() as work, patch.object(subprocess, 'run', side_effect=run):
            stage = Path(work)
            (stage / 'LICENSE').write_bytes((head + ':LICENSE').encode())
            (stage / 'NOTICE').write_bytes(b'another checkout')
            with self.assertRaisesRegex(ValueError, 'project file differs'):
                smoke.compare(head, stage, None)
            self.assertCountEqual(calls, [head + ':' + name for name in smoke.PUBLIC_PATHS])


if __name__ == '__main__':
    unittest.main()
