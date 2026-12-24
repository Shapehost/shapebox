"""Local Git and staged program checks for the unsigned smoke test."""
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_source_smoke as smoke


class LocalSource(unittest.TestCase):
    def test_vendor_payloads_use_staged_control_plane_and_selected_git_source(self):
        head = 'a' * 40
        source = {path: path.encode() for path in smoke.PUBLIC_PATHS}

        def git(*args):
            if args == ('rev-parse', 'HEAD'):
                return head.encode()
            return args[2].removeprefix(head + ':').encode()

        with tempfile.TemporaryDirectory() as work, ExitStack() as stack:
            stage = Path(work)
            (stage / 'sbom').mkdir()
            for name in ('LICENSE', 'NOTICE', 'THIRD_PARTY_NOTICES', *smoke.BINARIES):
                (stage / name).write_bytes(name.encode())
            for name in smoke.BINARIES:
                (stage / 'sbom' / (name + '.spdx.json')).write_bytes((name + '-spdx').encode())
            stack.enter_context(patch.object(smoke, 'git', side_effect=git))
            stack.enter_context(patch.object(subprocess, 'run')).return_value.stdout = b'{"GOMODCACHE":"m","GOROOT":"g"}'
            for name in ('check_program', 'modules', 'check_go_notices', 'check_texts'):
                stack.enter_context(patch.object(smoke, name))
            notices = stack.enter_context(patch.object(smoke, 'check_notices', return_value={'browser_licences': 4}))
            vendor = stack.enter_context(patch.object(smoke, 'check_vendor', return_value=63))
            notices.side_effect = ValueError('notice mismatch')
            with self.assertRaisesRegex(ValueError, 'notice mismatch'):
                smoke.compare(head, stage, stage)
            vendor.assert_not_called()
            notices.side_effect = None
            result = smoke.compare(head, stage, stage)
            vendor.assert_called_once_with(head, source, b'control-plane-spdx')
            self.assertEqual(result['vendor_payloads'], 63)
            vendor.side_effect = ValueError('vendor mismatch')
            with self.assertRaisesRegex(ValueError, 'vendor mismatch'):
                smoke.compare(head, stage, stage)

    def test_require_exact_checkout_before_inspection(self):
        head = 'a' * 40
        with patch.object(smoke, 'git', return_value=(head + '\n').encode()) as git:
            for requested in ('b' * 40, head[:8], 'HEAD'):
                with self.subTest(requested=requested), self.assertRaisesRegex(ValueError, 'source changed'):
                    smoke.compare(requested, None, None)
                git.assert_called_once_with('rev-parse', 'HEAD')
                git.reset_mock()

    def test_program_comment_matches_staged_bytes_and_declared_licence(self):
        head = 'a' * 40
        binary = smoke.BINARIES[0]
        data = b'unit'
        root = dict(name='bin/' + binary, versionInfo='v0.0.0-offline', licenseDeclared='Apache-2.0',
                    licenseConcluded='NOASSERTION',
                    downloadLocation='NOASSERTION', copyrightText='NOASSERTION', filesAnalyzed=False,
                    checksums=[dict(algorithm='SHA256', checksumValue=hashlib.sha256(data).hexdigest())])
        comment = ("Shipped binary, 4 bytes. The project's own source is licensed Apache-2.0 "
                   "(LICENSE and NOTICE at the archive root); the components below keep their own licences.")
        with tempfile.TemporaryDirectory() as work, patch.object(smoke, 'git', return_value=head.encode()), \
                patch.object(subprocess, 'run') as go:
            stage = Path(work)
            for name in ('LICENSE', 'NOTICE', 'THIRD_PARTY_NOTICES'):
                (stage / name).write_bytes(head.encode())
            (stage / 'sbom').mkdir()
            (stage / binary).write_bytes(data)
            for text in (None, comment.replace('4 bytes', '5 bytes'), comment.replace('Apache-2.0', 'MIT'),
                         comment + ' Shipped binary, 5 bytes.'):
                package = root if text is None else dict(root, comment=text)
                path = stage / 'sbom' / (binary + '.spdx.json')
                path.write_bytes(json.dumps(dict(packages=[package])).encode())
                with self.subTest(comment=text), self.assertRaisesRegex(ValueError, 'size or licence'):
                    smoke.compare(head, stage, stage)
            go.assert_not_called()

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
