"""Offline checks for the CI extraction helper. No release keys or builds."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_release_extract as tool  # noqa: E402


class CIExtraction(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.tree = self.root / 'tree'
        self.args = ['--version', 'v0.0.0-ci', '--commit', 'a' * 40]
        for name in ('manifest', 'verify', 'extract', 'tree', 'go', 'module-cache', 'archive'):
            self.args.extend(['--' + name, str(self.root / name)])
        self.report = {'source_commit': 'a' * 40, 'go_checks': {'embedded_dependencies': 24}}
        patch = mock.patch.object(tool.release_source_buildinfo, 'compare', return_value=self.report)
        self.compare = patch.start()
        self.addCleanup(patch.stop)
        files = []
        for name in sorted(tool.build.RELEASE_FILES):
            path = self.tree / name
            path.parent.mkdir(parents=True, exist_ok=True)
            data = name.encode()
            mode = 0o755 if name.startswith('bin/') else 0o644
            path.write_bytes(data)
            path.chmod(mode)
            files.append(dict(path=name, size=len(data), sha256=hashlib.sha256(data).hexdigest(), mode=mode))
        for directory in [self.tree, *(p for p in self.tree.rglob('*') if p.is_dir())]:
            directory.chmod(0o755)
        self.manifest = dict(format=4, product='shapebox', version='v0.0.0-ci', source_commit='a' * 40,
                             os='linux', arch='amd64', files=files)
        self.write_inputs()

    def write_inputs(self):
        for name in ('manifest', 'verify', 'extract'):
            obj = self.manifest if name == 'manifest' else dict(operation=name, manifest=self.manifest)
            (self.root / name).write_text(json.dumps(obj, separators=(',', ':')) + '\n')

    def invoke(self, success=False, comparison_error=False):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = tool.main(self.args)
        if success:
            self.assertEqual((status, err.getvalue()), (0, ''))
            self.assertEqual(json.loads(out.getvalue()), dict(verified_files=17, verified_receipts=['verify', 'extract'],
                                                              source_comparison=self.report))
        else:
            self.assertEqual((status, out.getvalue()), (2, ''))
            self.assertIn('failed', err.getvalue())
        if success or comparison_error:
            raw = (self.root / 'manifest').read_bytes()
            self.compare.assert_called_once_with(raw, hashlib.sha256(raw).hexdigest(), self.tree, self.root / 'go',
                                                 module_cache=self.root / 'module-cache', archive=self.root / 'archive')
        else:
            self.compare.assert_not_called()

    def test_roundtrip(self):
        self.invoke(success=True)

    def test_comparison_inputs_required(self):
        for flag in ('--go', '--module-cache', '--archive'):
            index = self.args.index(flag)
            with self.subTest(flag=flag), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as exc:
                    tool.main(self.args[:index] + self.args[index + 2:])
                self.assertEqual(exc.exception.code, 2)
                self.compare.assert_not_called()

    def test_comparison_failure_emits_no_success(self):
        for error in (ValueError('module mismatch'), FileNotFoundError('missing module zip'),
                      subprocess.CalledProcessError(1, 'go'), subprocess.TimeoutExpired('go', 10)):
            with self.subTest(error=error):
                self.compare.reset_mock()
                self.compare.side_effect = error
                self.invoke(comparison_error=True)

    def test_each_receipt_binds_operation_and_manifest(self):
        for operation in ('verify', 'extract'):
            path = self.root / operation
            raw = path.read_bytes()
            for altered in (raw.replace(operation.encode(), b'other'), raw.replace(b'a' * 40, b'b' * 40),
                            raw[:-2] + b',"extra":true}\n', raw + raw):
                path.write_bytes(altered)
                self.invoke()
            path.write_bytes(raw)

    def test_wrong_identity_with_matching_receipts(self):
        for key, wrong in [('source_commit', 'b' * 40), ('version', 'v1.0.0'), ('format', 3), ('arch', 'arm64')]:
            original = self.manifest[key]
            self.manifest[key] = wrong
            self.write_inputs()
            self.invoke()
            self.manifest[key] = original

    def test_wrong_inventory_with_matching_receipts(self):
        files = self.manifest['files']
        files.pop()
        self.write_inputs()
        self.invoke()
        files.append(files[0])
        self.write_inputs()
        self.invoke()

    def test_wrong_mode_even_when_tree_matches_manifest(self):
        item = next(row for row in self.manifest['files'] if row['path'] == 'bin/shapebox')
        item['mode'] = 0o644
        (self.tree / item['path']).chmod(item['mode'])
        self.write_inputs()
        self.invoke()

    def test_malformed_manifest(self):
        path = self.root / 'manifest'
        data = path.read_bytes()
        for bad in (b'{', b'{"format":4,' + data[1:], b'[]\n', data[:-1]):
            path.write_bytes(bad)
            self.invoke()

    def test_tree_drift(self):
        path = self.tree / 'bin/node-agent'
        path.chmod(0o644)
        self.invoke()
        path.chmod(0o755)
        path.write_bytes(b'X' * path.stat().st_size)
        self.invoke()

    def test_extra_file_and_link(self):
        path = self.tree / 'extra'
        path.touch()
        self.invoke()
        path.unlink()
        (self.tree / 'sbom').rename(self.root / 'outside')
        (self.tree / 'sbom').symlink_to(self.root / 'outside')
        self.invoke()


if __name__ == '__main__':
    unittest.main()
