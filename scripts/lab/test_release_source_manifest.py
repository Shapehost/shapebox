"""Run python3 -IB scripts/lab/test_release_source_manifest.py."""
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from release_source_manifest import check_manifest  # noqa: E402


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encode(record):
    return json.dumps(record, separators=(',', ':')).encode() + b'\n'


class SourceManifest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / 'sbom').mkdir()
        bins = ['control-plane', 'control-plane-recovery', 'guest-agent', 'node-agent', 'shapebox']
        self.files = {'LICENSE': b'license', 'NOTICE': b'notice', 'THIRD_PARTY_NOTICES': b'notices',
                      **{'sbom/' + name + '.spdx.json': name.encode() for name in bins}}
        for name, data in self.files.items():
            path = self.root / name
            path.write_bytes(data)
            path.chmod(0o644)
        # Verification of the binary and SPDX content precedes this comparison.
        entries = {**self.files, **{'bin/' + name: b'not read' for name in bins}}
        self.record = {
            'format': 4, 'product': 'shapebox', 'version': 'v1.2.3-beta.1+test', 'source_commit': 'a' * 40,
            'go_version': 'go1.27.3', 'os': 'linux', 'arch': 'amd64', 'key_id': 'b' * 64,
            'archive': {'name': 'shapebox-v1.2.3-beta.1+test-linux-amd64.tar.gz', 'size': 100, 'sha256': 'c' * 64},
            'files': [{'path': name, 'size': len(data), 'sha256': digest(data),
                       'mode': 0o755 if name.startswith('bin/') else 0o644}
                      for name, data in sorted(entries.items())],
        }
        self.raw = encode(self.record)

    def check(self, data):
        return check_manifest(data, digest(data), self.root)

    def test_eight_files_and_full_commit(self):
        self.assertEqual(self.check(self.raw), ('a' * 40, self.files))

    def test_digest_and_bounds_precede_parsing(self):
        huge = self.raw + b' ' * (64 << 10)
        with patch('json.loads', side_effect=AssertionError):
            for data, pin in [(self.raw, '0' * 64), (huge, digest(huge)), (self.raw, digest(self.raw) + '\n')]:
                with self.assertRaises(ValueError):
                    check_manifest(data, pin, self.root)

    def test_strict_json(self):
        for raw in [self.raw.rstrip(), self.raw + b'\n', self.raw.replace(b'"mode":', b'"mode":420,"mode":', 1),
                    self.raw.replace(b'"format":4', b'"format":4.0'), b'[' * 5000 + b']' * 5000,
                    b'\xff', b'null\n', encode(dict(self.record, unknown=True))]:
            with self.assertRaises(ValueError):
                self.check(raw)

    def test_identity(self):
        for key, value in [('format', 3), ('product', 'agents-cloud'), ('source_commit', 'a' * 39),
                           ('source_commit', 'a' * 40 + '\n'), ('source_commit', None), ('go_version', 'go1'),
                           ('os', 'darwin'), ('arch', 'arm64'), ('archive', {}), ('key_id', '')]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.check(encode(dict(self.record, **{key: value})))

    def test_version_and_archive(self):
        for version in ('v01.2.3', 'v1.2.3-01', 'v1.a', 'v1.2.3+'):
            archive = dict(self.record['archive'], name=f'shapebox-{version}-linux-amd64.tar.gz')
            with self.assertRaises(ValueError):
                self.check(encode(dict(self.record, version=version, archive=archive)))

    def test_entries(self):
        files = self.record['files']
        for entries in [files[::-1], files * 2, [], None, [None]] + [files[:i] + files[i+1:] for i in range(len(files))]:
            with self.assertRaises(ValueError):
                self.check(encode(dict(self.record, files=entries)))
        for key, value in [('mode', 0o755), ('mode', 420.0), ('size', True), ('size', 7.0), ('size', 0),
                           ('size', 65537), ('sha256', 'z' * 64), ('path', '../LICENSE'), ('path', 'NOTICE')]:
            record = deepcopy(self.record)
            record['files'][0][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError), patch('os.open', side_effect=AssertionError):
                self.check(encode(record))

    def test_changed_files(self):
        for name, data in self.files.items():
            path = self.root / name
            for other in (data + b'!', data[:-1], b'X' * len(data)):
                path.write_bytes(other)
                with self.subTest(name=name), self.assertRaises(ValueError):
                    self.check(self.raw)
            path.write_bytes(data)

    def test_file_type_and_mode(self):
        path = self.root / 'NOTICE'
        path.chmod(0o755)
        with self.assertRaises(ValueError):
            self.check(self.raw)
        path.chmod(0o644)
        original = path.rename(self.root / 'original')
        with self.assertRaises(ValueError):
            self.check(self.raw)
        for link in (lambda: path.symlink_to(original), lambda: os.link(original, path), lambda: os.mkfifo(path)):
            link()
            with self.assertRaises(ValueError):
                self.check(self.raw)
            path.unlink()

    def test_linked_directory(self):
        sbom = self.root / 'sbom'
        sbom.symlink_to(sbom.rename(self.root / 'other'), target_is_directory=True)
        with self.assertRaises(ValueError):
            self.check(self.raw)


if __name__ == '__main__':
    unittest.main()
