"""Exercise the LW13 capture on disposable trees with supplied boot identities."""
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

if sys.platform == 'linux':
    if sys.flags.isolated:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
    import reboot_inventory_capture as collector
    import reboot_inventory_compare as journal


FIRST = dict(revision='1' * 40, machine_id_hash='2' * 64, fleet_sha256='3' * 64,
             boot_id='12345678-0000-4000-8000-000000000001')
LAST = dict(FIRST, boot_id='12345678-0000-4000-8000-000000000002')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


@unittest.skipUnless(sys.platform == 'linux', 'Linux descriptor-based inventory')
class CaptureTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.parent = Path(temp.name)
        self.fd = os.open(self.parent, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, self.fd)
        self.root = self.parent / 'fleet'
        self.root.mkdir()
        self.file = self.root / 'private-record'
        self.payload = b'fixture-body\x00\xff'
        self.file.write_bytes(self.payload)
        self.file.chmod(0o640)

    def capture(self, identity=FIRST, **kwargs):
        return collector.capture(self.fd, self.root.name, dict(identity), **kwargs)

    def test_round_trip(self):
        nested = self.root / 'nested'
        nested.mkdir()
        os.link(self.file, nested / 'alias')
        (nested / 'empty').touch(mode=0o600)
        (nested / 'empty').chmod(0o600)
        before = self.capture()
        self.assertIsInstance(before, bytes)
        self.assertNotIn(b'fixture-body', before)
        pin = sha(before)
        meta, rows = journal.inventory(before, pin, 'before')
        self.assertEqual({key: meta[key] for key in FIRST}, FIRST)
        file_row = dict(size=len(self.payload), mode=0o640, nlink=2, sha256=sha(self.payload))
        self.assertEqual(rows, {
            'private-record': dict(file_row, path='private-record'),
            'nested/alias': dict(file_row, path='nested/alias'),
            'nested/empty': dict(path='nested/empty', size=0, mode=0o600, nlink=1, sha256=sha(b'')),
        })
        after = self.capture(LAST, before=before, before_sha256=pin)
        result = journal.compare(before, after, pin, sha(after))
        self.assertTrue(result['identical_files'])
        self.assertEqual(result['counts']['unchanged'], 3)
        self.file.write_bytes(b'changed')
        changed = self.capture(LAST, before=before, before_sha256=pin)
        self.assertEqual(journal.compare(before, changed, pin, sha(changed))['counts']['shorter'], 2)

    def test_after_refuses_size_change_with_equal_digest(self):
        doc = json.loads(self.capture())
        doc['files'][0]['size'] += 1
        raw = json.dumps(doc).encode()
        with self.assertRaises(ValueError):
            self.capture(LAST, before=raw, before_sha256=sha(raw))

    def test_after_requires_bound_before(self):
        raw = self.capture()
        pin = sha(raw)
        for args in (dict(before=raw), dict(before_sha256=pin),
                     dict(before=raw + b' ', before_sha256=pin),
                     dict(before=b'{}', before_sha256=sha(b'{}'))):
            with self.assertRaises(ValueError):
                self.capture(LAST, **args)
        for identity in (FIRST, dict(LAST, revision='4' * 40), dict(LAST, machine_id_hash='5' * 64),
                         dict(LAST, fleet_sha256='6' * 64)):
            with self.assertRaises(ValueError):
                self.capture(identity, before=raw, before_sha256=pin)

    def test_directory_must_be_one_child(self):
        (self.parent / 'link').symlink_to(self.root)
        for name in ('', '.', '..', 'link', './fleet', 'fleet/', str(self.root)):
            with self.subTest(name=name), self.assertRaises(ValueError):
                collector.capture(self.fd, name, dict(FIRST))

    def test_unsupported_entries(self):
        entry = self.root / 'private-special'
        for kind in ('file_link', 'directory_link', 'fifo'):
            if kind == 'fifo':
                os.mkfifo(entry)
            else:
                entry.symlink_to(self.file if kind == 'file_link' else self.parent)
            with self.subTest(kind=kind), self.assertRaises(ValueError) as caught:
                self.capture()
            self.assertNotIn(entry.name, str(caught.exception))
            entry.unlink()

    def test_no_partial_results_at_limits(self):
        nested = self.root / 'nested'
        nested.mkdir()
        (nested / 'second').write_bytes(self.payload)
        for field, cap in (('MAX_FILES', 1), ('MAX_ENTRIES', 2),
                           ('MAX_BYTES', 2 * len(self.payload) - 1), ('LIMIT', 80)):
            with self.subTest(field=field), patch.object(collector, field, cap), self.assertRaises(ValueError):
                self.capture()

    def check_race(self, change):
        original = collector._hash
        changed = False

        def intervene(fd, size):
            nonlocal changed
            result = original(fd, size)
            if not changed:
                changed = True
                change()
            return result

        with patch.object(collector, '_hash', intervene), self.assertRaises(ValueError) as caught:
            self.capture()
        self.assertTrue(changed)
        self.assertNotIn(self.file.name, str(caught.exception))

    def test_file_changes_during_capture(self):
        self.check_race(lambda: self.file.write_bytes(b'changed'))

    def test_file_replaced_with_identical_bytes(self):
        other = self.parent / 'other'
        other.write_bytes(self.payload)
        other.chmod(0o640)
        self.check_race(lambda: other.replace(self.file))

    def test_root_replaced_during_capture(self):
        def replace_root():
            self.root.rename(self.parent / 'moved')
            self.root.mkdir()
            self.file.write_bytes(self.payload)
            self.file.chmod(0o640)

        self.check_race(replace_root)


if __name__ == '__main__':
    unittest.main()
