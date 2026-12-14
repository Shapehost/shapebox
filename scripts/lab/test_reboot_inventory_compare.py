import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

if sys.flags.isolated:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import reboot_inventory_compare as journal


def sha(value):
    return hashlib.sha256(value).hexdigest()


def row(path, data=b'1', **changes):
    return dict(dict(path=path, size=len(data), mode=0o600, nlink=1, sha256=sha(data)), **changes)


FIRST = dict(schema=journal.SCHEMA, phase='before', boot_id='12345678-0000-4000-8000-000000000001',
             revision='1' * 40, machine_id_hash='2' * 64, fleet_sha256='3' * 64,
             files=[row('private/one'), row('two', b'')])
LAST = dict(FIRST, phase='after', boot_id='12345678-0000-4000-8000-000000000002')


def encode(value):
    return json.dumps(value).encode()


def pair(before=FIRST, after=LAST):
    left = encode(before)
    right = encode(dict(after, before_sha256=sha(left)))
    return left, right, sha(left), sha(right)


class InventoryTests(unittest.TestCase):
    def test_equal_in_either_file_order(self):
        for entries in (FIRST['files'], list(reversed(FIRST['files']))):
            inputs = pair(after=dict(LAST, files=entries))
            result = journal.compare(*inputs)
            self.assertTrue(result['identical_files'])
            self.assertEqual(result['counts']['unchanged'], 2)
            self.assertEqual((result['before_sha256'], result['after_sha256']), inputs[2:])
            for value in ('private', FIRST['boot_id'], FIRST['machine_id_hash'], sha(b'1')):
                self.assertNotIn(value, json.dumps(result))

    def test_differences_including_smaller_need_review(self):
        before = [row(str(i)) for i in range(7)]
        after = [row('1', b''), row('2', b'12'), row('3', b'0'), row('4', mode=0o640),
                 row('5', nlink=2), row('6'), row('7')]
        result = journal.compare(*pair(dict(FIRST, files=before), dict(LAST, files=after)))
        self.assertFalse(result['identical_files'])
        self.assertEqual(result['counts'], dict(added=1, missing=1, shorter=1, longer=1, replaced_same_size=1,
                                                metadata_only=2, unchanged=1))
        empty = journal.compare(*pair(after=dict(LAST, files=[])))
        self.assertFalse(empty['identical_files'])
        self.assertEqual(empty['counts']['missing'], 2)

    def test_roles_host_and_exact_bytes(self):
        a, b, x, y = pair()
        for bad in ((a, b, y, x), (b, a, y, x), (a, b, x, x), (a, b + b' ', x, y),
                    (a + b' ', b, sha(a + b' '), y), pair(before=dict(FIRST, files=[]))):
            with self.assertRaises(ValueError):
                journal.compare(*bad)
        for changes in (dict(phase='before'), dict(boot_id=FIRST['boot_id']), dict(boot_id='x'),
                        dict(machine_id_hash='4' * 64), dict(fleet_sha256='5' * 64),
                        dict(revision='6' * 40), dict(schema='old'), dict(allow_missing=True)):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                journal.compare(*pair(after=dict(LAST, **changes)))

    def test_invalid_regular_files_and_hierarchy(self):
        cases = [[row(path)] for path in ('', '.', '..', '/x', 'x/', 'x//y', 'x/../y', 'a\\b', 'x\ny', 'a' * 256)]
        cases += [[row('x', **bad)] for bad in (dict(size=-1), dict(size=0), dict(size=True), dict(size=2**63),
                                                  dict(mode=0o100600), dict(mode=True), dict(nlink=0),
                                                  dict(nlink=True), dict(sha256='x' * 64), dict(content='private'),
                                                  dict(mid_write=True))]
        cases += [[row('a'), row('a')], [row('a/b'), row('a')], [row('a'), row('a/b')],
                  [row('private/one', size=2)]]
        for files in cases:
            with self.subTest(files=files), self.assertRaises(ValueError):
                journal.compare(*pair(after=dict(LAST, files=files)))

    def test_malformed_and_oversized(self):
        a, b, x, _ = pair()
        for raw in (b'{', b'\xff', b.replace(b'"mode":', b'"mode":384,"mode":', 1),
                    b.replace(b'{', b'{"files":[],', 1)):
            with self.assertRaises(ValueError):
                journal.compare(a, raw, x, sha(raw))
        for field in ('LIMIT', 'MAX_FILES'):
            with patch.object(journal, field, 1), self.assertRaises(ValueError):
                journal.compare(*pair())

    def test_cli_status_and_redaction(self):
        with tempfile.TemporaryDirectory() as root:
            a, b = Path(root) / 'before', Path(root) / 'private'
            for action, status in (('normal', 0), ('added', 1), ('bad', 2), ('link', 2), ('fifo', 2)):
                left, right, x, y = pair(after=dict(LAST, files=LAST['files'] + ([row('new')] if action == 'added' else [])))
                a.write_bytes(left)
                b.unlink(missing_ok=True)
                if action == 'link':
                    b.symlink_to(a)
                elif action == 'fifo':
                    os.mkfifo(b)
                else:
                    b.write_bytes(right if action != 'bad' else b'private')
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    code = journal.main([str(a), str(b), '--before-sha256', x, '--after-sha256', y])
                self.assertEqual(code, status)
                self.assertEqual(bool(out.getvalue()), status != 2)
                self.assertNotIn('private', out.getvalue() + err.getvalue())


if __name__ == '__main__':
    unittest.main()
