"""Offline checks of a synthetic received release. No signed build needed."""
import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

LAB = Path(__file__).resolve().parent
sys.path.insert(0, str(LAB))
import release_n_received as tool  # noqa: E402
import test_release_n_build as fixtures  # noqa: E402


class Received(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.source = self.base / 'source'
        self.tree = self.base / 'received'
        self.path = self.base / 'manifest.json'
        cfg = tool.build.Config(LAB.parents[1], fixtures.REV, fixtures.DAY, self.base, tool.build.KEY_MODE)
        pins = {name: fixtures.sha(name.encode()) for name in tool.build.FORMAT4_UNIT_PINS}
        files = fixtures.release_files(cfg, pins=pins)
        self.raw = files[cfg.base + '.manifest.json']
        self.pin = fixtures.sha(self.raw)
        self.path.write_bytes(self.raw)
        for entry in json.loads(self.raw)['files']:
            path = self.source / entry['path']
            path.parent.mkdir(parents=True, exist_ok=True)
            data = files[cfg.base + '.shapebox'] if entry['path'] == 'bin/shapebox' else entry['path'].encode()
            path.write_bytes(data)
            path.chmod(entry['mode'])
        for directory in [self.source, *(p for p in self.source.rglob('*') if p.is_dir())]:
            directory.chmod(0o755)
        shutil.copytree(self.source, self.tree)

    def invoke(self, ok=False, **changes):
        args = {'tree': self.tree, 'manifest': self.path, 'manifest_sha256': self.pin, 'rev': fixtures.REV}
        args.update(changes)
        argv = [arg for key, value in args.items() for arg in ('--' + key.replace('_', '-'), str(value))]
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = tool.main(argv)
        if ok:
            self.assertEqual((code, err.getvalue()), (0, ''))
            return json.loads(out.getvalue())
        self.assertEqual((code, out.getvalue()), (2, ''))
        self.assertIn('refused', json.loads(err.getvalue()))

    def test_receipt_and_replay(self):
        manifest = json.loads(self.raw)
        result = self.invoke(ok=True)
        self.assertEqual(result, dict(scope='offline-format4-received-tree', rev=fixtures.REV,
                                      version=manifest['version'], manifest_sha256=self.pin,
                                      archive_sha256=manifest['archive']['sha256'],
                                      verified_files=17, linux_companion_executed=False))
        self.assertEqual(result, self.invoke(ok=True))

    def test_pin_before_parse_and_full_commit_before_tree(self):
        with patch.object(tool.json, 'loads') as loads, self.assertRaises(tool.Refused):
            tool.compare(self.tree, self.path, '0' * 64, fixtures.REV)
        loads.assert_not_called()
        with patch.object(tool, 'check_tree') as check:
            self.invoke(manifest_sha256=self.pin.upper())
            self.invoke(rev=fixtures.REV[:8])
            self.invoke(rev=fixtures.REV[:8] + 'a' * 32)
            self.path.write_bytes(self.raw + b'\n')
            self.invoke()
            check.assert_not_called()

    def test_manifest_and_tree_paths(self):
        self.invoke(tree='received')
        self.invoke(manifest='manifest.json')
        for path, key in ((self.tree, 'tree'), (self.path, 'manifest')):
            link = self.base / key
            link.symlink_to(path)
            self.invoke(**{key: link})
        os.link(self.path, self.base / 'alias')
        self.invoke()

    def test_reject_invalid_pinned_manifests(self):
        original = json.loads(self.raw)
        for changes in ({'format': 3}, {'product': 'other'}, {'arch': 'arm64'}, {'os': 'darwin'},
                        {'archive': dict(original['archive'], sha256='bad')},
                        {'files': original['files'] * 2}, {'files': original['files'][1:]}):
            with self.subTest(changes=list(changes)):
                raw = json.dumps(dict(original, **changes)).encode()
                self.path.write_bytes(raw)
                self.invoke(manifest_sha256=fixtures.sha(raw))
        for raw in (b'{"format":4,' + self.raw[1:], b'{' + b' ' * 65536 + self.raw[1:]):
            self.path.write_bytes(raw)
            self.invoke(manifest_sha256=fixtures.sha(raw))

    def test_changed_copy(self):
        path = self.tree / 'bin/guest-agent'
        path.write_bytes(b'x' * path.stat().st_size)
        self.invoke()
        shutil.copyfile(self.source / 'bin/guest-agent', path)
        path.chmod(0o644)
        self.invoke()
        path.chmod(0o755)
        extra = self.tree / '._NOTICE'
        extra.touch()
        self.invoke()
        extra.unlink()
        self.invoke(ok=True)
        path.unlink()
        self.invoke()
        path.symlink_to(self.source / 'bin/guest-agent')
        self.invoke()


if __name__ == '__main__':
    unittest.main()
