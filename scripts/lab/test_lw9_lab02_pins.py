#!/usr/bin/env python3
"""The LW9 A6-A8 driver pin rows equal the committed bytes.

docs/runbooks/object-store-provider-acceptance.md "Pins of the LW9 drivers":
each row equals the SHA-256 of the file in this checkout, each listed file has
exactly one row, and scripts/lab/lw9_lab02 holds exactly the pinned drivers
(plus README.md).

The test is its own file so that pinning changes no pinned file.
Python 3.9, standard library only; run with `python3 -I`.
"""
import hashlib
import re
import shutil
import tempfile
import unittest
from pathlib import Path

LAB = Path(__file__).resolve().parent
ROOT = LAB.parents[1]
DOC = 'docs/runbooks/object-store-provider-acceptance.md'
HEADING = '## Pins of the LW9 drivers'
EXPECTED = ('scripts/lab/lw9_lab02/lw9-store.sh', 'scripts/lab/lw9_lab02/lw9-upload-kill.sh',
            'scripts/lab/lw9_lab02/lw9_restore_race.py', 'scripts/lab/test_lw9_lab02.py',
            'scripts/lab/lw9_lab02/lw9-store-partition.sh', 'scripts/lab/test_lw9_lab02_store_partition.py')
ROW = re.compile(r'^\| `(scripts/lab/[^`]+)`[^|]*\| `([^`]+)` \|$')


def section(text):
    if text.count('\n' + HEADING + '\n') != 1:
        raise AssertionError('expected exactly one %r' % HEADING)
    start = text.index('\n' + HEADING + '\n') + 1
    end = text.find('\n## ', start)
    return text[start:end if end >= 0 else len(text)]


def rows(text):
    out = {}
    for line in section(text).splitlines():
        if not line.startswith('| `scripts/'):
            continue
        m = ROW.match(line)
        if not m or m.group(1) in out:
            raise AssertionError('malformed or duplicate pin row: %s' % line)
        out[m.group(1)] = m.group(2)
    if sorted(out) != sorted(EXPECTED):
        raise AssertionError('expected rows %s, found %s' % (sorted(EXPECTED), sorted(out)))
    return out


def check(text, root):
    for path, pin in rows(text).items():
        if not re.fullmatch(r'[0-9a-f]{64}', pin):
            raise AssertionError('%s: pin is not a full SHA-256: %r' % (path, pin))
        actual = hashlib.sha256((root / path).read_bytes()).hexdigest()
        if pin != actual:
            raise AssertionError('%s: pin %s != file %s' % (path, pin, actual))


class Pins(unittest.TestCase):
    def test_rows_equal_file_bytes(self):
        check((ROOT / DOC).read_text(encoding='utf-8'), ROOT)

    def test_the_directory_holds_exactly_the_pinned_drivers(self):
        found = {'scripts/lab/lw9_lab02/' + p.name for p in (ROOT / 'scripts/lab/lw9_lab02').iterdir()} - {'scripts/lab/lw9_lab02/README.md'}
        self.assertEqual(found, {p for p in EXPECTED if p.startswith('scripts/lab/lw9_lab02/')})

    def test_a_changed_byte_a_placeholder_or_a_bad_row_fails(self):
        text = (ROOT / DOC).read_text(encoding='utf-8')
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            for p in EXPECTED:
                (tmp / p).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(str(ROOT / p), str(tmp / p))
            check(text, tmp)
            for p in EXPECTED:
                b = (ROOT / p).read_bytes()
                (tmp / p).write_bytes(b[:-1] + bytes([b[-1] ^ 1]))
                with self.assertRaises(AssertionError, msg=p):
                    check(text, tmp)
                (tmp / p).write_bytes(b)
        first = next(l for l in section(text).splitlines() if l.startswith('| `scripts/'))
        pin = ROW.match(first).group(2)
        for bad in (first.replace(pin, '<pinned at merge>'), first.replace(pin, pin[:-1] + ('0' if pin[-1] != '0' else '1')),
                    first.replace(pin, pin.upper())):
            with self.assertRaises(AssertionError, msg=bad):
                check(text.replace(first, bad), ROOT)
        with self.assertRaises(AssertionError):
            rows(text.replace(first + '\n', ''))
        with self.assertRaises(AssertionError):
            rows(text.replace(first + '\n', first + '\n' + first + '\n'))
        with self.assertRaises(AssertionError):
            rows(text.replace(first + '\n', first + '\n| `scripts/lab/lw9_lab02/extra.sh` (x) | `%s` |\n' % pin))
        with self.assertRaises(AssertionError):
            section(text + '\n' + HEADING + '\n')


if __name__ == '__main__':
    unittest.main()
