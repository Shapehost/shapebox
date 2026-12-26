"""Offline checks for authenticated unit and sysusers source comparisons."""
import hashlib
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_source_packaging as units


class PackagingTest(unittest.TestCase):
    def setUp(self):
        self.rev = 'a' * 40
        self.entries = {}
        self.rows = {}
        self.blobs = {}
        for i, suffix in enumerate(units.PACKAGING):
            source = 'packaging/' + suffix
            oid = str(i) * 40
            data = suffix.encode()
            self.entries['share/' + suffix] = dict(mode=0o644, size=len(data),
                                                   sha256=hashlib.sha256(data).hexdigest())
            self.rows[source] = f'100644 blob {oid} {len(data):7}\t{source}\0'.encode()
            self.blobs[oid] = data
        git = patch('release_source_manifest.git', side_effect=self.read)
        self.addCleanup(git.stop)
        self.git = git.start()

    def read(self, *args):
        if args[0] == 'ls-tree':
            self.assertEqual(args[:-1], ('ls-tree', '--full-tree', '-l', '-z', self.rev, '--'))
            return self.rows[args[-1]]
        self.assertEqual(args[:2], ('cat-file', 'blob'))
        return self.blobs[args[2]]

    def test_exact_packaging(self):
        result = units.check_packaging(self.rev, self.entries)
        self.assertEqual(len(result), 4)
        self.assertEqual(result, {'packaging/' + s: self.entries['share/' + s]['sha256']
                                  for s in units.PACKAGING})

    def test_missing_or_changed_entry(self):
        for path, entry in self.entries.items():
            missing = self.entries.copy()
            del missing[path]
            with self.assertRaises(ValueError):
                units.check_packaging(self.rev, missing)
            for change in (dict(size=0), dict(size=65537), dict(mode=0o755),
                           dict(size=1), dict(sha256='c' * 64)):
                with patch.dict(entry, change), self.assertRaises(ValueError):
                    units.check_packaging(self.rev, self.entries)

    def test_missing_linked_or_unexpected_blob(self):
        path = next(iter(self.rows))
        row = self.rows[path]
        for bad in (b'', row * 2, row.replace(b'100644', b'120000'), row[:-1],
                    row.replace(b'blob', b'tree'), row.replace(b'packaging', b'other')):
            with patch.dict(self.rows, {path: bad}), self.assertRaises(ValueError):
                units.check_packaging(self.rev, self.entries)
        self.assertTrue(all(c.args[0] == 'ls-tree' for c in self.git.call_args_list))

    def test_blob_drift_and_invalid_commit(self):
        with self.assertRaises(ValueError):
            units.check_packaging('HEAD', self.entries)
        self.git.assert_not_called()
        for oid, data in self.blobs.items():
            for bad in (data[:-1], b'x' * len(data)):
                with patch.dict(self.blobs, {oid: bad}), self.assertRaises(ValueError):
                    units.check_packaging(self.rev, self.entries)


if __name__ == '__main__':
    unittest.main()
