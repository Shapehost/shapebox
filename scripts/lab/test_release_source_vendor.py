"""Replay a synthetic Git listing of the reviewed browser files without a repository."""
import hashlib
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

LAB = Path(__file__).resolve().parent
ROOT = LAB.parents[1]
sys.path.insert(0, str(LAB))
import release_source_vendor as vendor  # noqa: E402

COMMIT = 'abcdef1234' * 4
AUTHORS = vendor.VENDOR + 'novnc/AUTHORS'


class VendorReplay(unittest.TestCase):
    def setUp(self):
        self.public = {path: (ROOT / path).read_bytes() for path in vendor.PUBLIC_PATHS}
        self.entries = {}
        self.blobs = {}
        self.files = {}
        names = {vendor.PROVENANCE, vendor.XTERM_MANIFEST}
        names.update(vendor.VENDOR + name for name in json.loads(self.public[vendor.XTERM_MANIFEST]))
        names.update(vendor.VENDOR + 'novnc/' + name for name in json.loads(self.public[vendor.PROVENANCE])['files'])
        for name in sorted(names):
            data = (ROOT / name).read_bytes()
            oid = f'{len(self.entries) + 1:040x}'
            self.entries[name] = f'100644 blob {oid} {len(data):7d}\t{name}\0'.encode()
            self.blobs[oid] = data
            if name not in (vendor.PROVENANCE, vendor.XTERM_MANIFEST):
                self.files[name] = dict(fileName='./' + name, checksums=[
                    dict(algorithm='SHA256', checksumValue=hashlib.sha256(data).hexdigest())])

    def check(self, commit=COMMIT, suffix=b'', truncate=False):
        def fake_git(*args):
            if args[0] == 'ls-tree':
                self.assertEqual(args, ('ls-tree', '-r', '-z', '--full-tree', '-l', COMMIT, '--', vendor.VENDOR))
                raw = b''.join(self.entries.values()) + suffix
                return raw[:-1] if truncate else raw
            self.assertEqual(args[:2], ('cat-file', 'blob'))
            return self.blobs[args[2]]

        with patch.object(vendor, 'git', side_effect=fake_git):
            return vendor.check_vendor(commit, self.public, json.dumps(dict(files=list(self.files.values()))).encode())

    def test_complete_replay(self):
        self.assertEqual(self.check(), 63)
        self.entries[AUTHORS] = self.entries[AUTHORS].replace(b'100644', b'100755')
        self.assertEqual(self.check(), 63)

    def test_only_full_commit(self):
        for ref in ('HEAD', COMMIT[:7], COMMIT.upper(), COMMIT + '\n', None):
            with self.subTest(ref=ref), self.assertRaises(ValueError):
                self.check(commit=ref)

    def test_blob_drift_including_files_outside_public_downloads(self):
        for name in (vendor.XTERM_MANIFEST, vendor.PROVENANCE, vendor.RFB, AUTHORS,
                     vendor.VENDOR + 'xterm.js', vendor.VENDOR + 'novnc/vendor/pako/lib/zlib/trees.js'):
            oid = self.entries[name].split()[2].decode()
            data = self.blobs[oid]
            for change in (data[:-1], data + b' ', bytes([data[0] ^ 1]) + data[1:]):
                with self.subTest(name=name), patch.dict(self.blobs, {oid: change}), self.assertRaises(ValueError):
                    self.check()

    def test_git_and_spdx_must_also_match_provenance(self):
        oid = self.entries[AUTHORS].split()[2].decode()
        data = b'x' * len(self.blobs[oid])
        self.blobs[oid] = data
        self.files[AUTHORS]['checksums'][0]['checksumValue'] = hashlib.sha256(data).hexdigest()
        with self.assertRaises(ValueError):
            self.check()

    def test_tree_scope_and_modes(self):
        row = self.entries[AUTHORS]
        for suffix in (row, row.replace(b'AUTHORS', b'extra.js')):
            with self.assertRaises(ValueError):
                self.check(suffix=suffix)
        with self.assertRaises(ValueError):
            self.check(truncate=True)
        for name in (vendor.PROVENANCE, vendor.XTERM_MANIFEST, AUTHORS):
            with patch.dict(self.entries), self.assertRaises(ValueError):
                del self.entries[name]
                self.check()
        for bad in (row.replace(b'100644', b'120000'), row.replace(b'100644 blob', b'160000 commit'),
                    row.replace(b'AUTHORS', b'../AUTHORS'), row.replace(b'AUTHORS', b'./AUTHORS'),
                    row.replace(b'AUTHORS', b'/AUTHORS'), row.replace(b'blob', b'tree'),
                    row.replace(row.split()[2], b'HEAD'), row.replace(row.split()[3] + b'\t', b'67108865\t')):
            with self.subTest(row=bad), patch.dict(self.entries, {AUTHORS: bad}), self.assertRaises(ValueError):
                self.check()

    def test_spdx_exact_paths_and_single_digest(self):
        file = self.files[AUTHORS]
        for change in (dict(fileName=AUTHORS), dict(fileName='./' + vendor.PROVENANCE),
                       dict(checksums=file['checksums'] * 2),
                       dict(checksums=[dict(algorithm='SHA256', checksumValue='a' * 64)])):
            with patch.dict(file, change), self.assertRaises(ValueError):
                self.check()
        with patch.dict(self.files, {'extra': file}), self.assertRaises(ValueError):
            self.check()
        del self.files[AUTHORS]
        with self.assertRaises(ValueError):
            self.check()


if __name__ == '__main__':
    unittest.main()
