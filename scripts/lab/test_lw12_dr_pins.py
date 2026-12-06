#!/usr/bin/env python3
"""The LW12a payload pin rows equal the committed bytes.

docs/runbooks/control-plane-dr-drill.md "Pins of the LW12a payloads": each row
equals the SHA-256 of the file in this checkout, each listed file has exactly
one row, and scripts/lab/lw12_dr holds exactly the pinned files (plus
README.md).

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
DOC = 'docs/runbooks/control-plane-dr-drill.md'
HEADING = '### Pins of the LW12a payloads'
FILES = ('scripts/lab/lw12_dr/lw12-dr-observe.sh', 'scripts/lab/lw12_dr/lw12-dr-scratch-pg.sh',
         'scripts/lab/lw12_dr/lw12-dr-restore.sh', 'scripts/lab/lw12_dr/lw12-dr-cleanup.sh',
         'scripts/lab/lw12_dr/lw12_dr_record.py', 'scripts/lab/test_lw12_dr_payloads.py')
ROW = re.compile(r'^\| `(scripts/lab/[^`]+)`[^|]*\| `([^`]+)` \|$')


def section(text, heading):
    if text.count('\n' + heading + '\n') != 1:
        raise AssertionError('expected exactly one %r' % heading)
    start = text.index('\n' + heading + '\n') + 1
    end = min([i for i in (text.find('\n## ', start), text.find('\n### ', start)) if i >= 0] or [len(text)])
    return text[start:end]


def rows(text):
    out = {}
    for line in section(text, HEADING).splitlines():
        if not line.startswith('| `scripts/'):
            continue
        m = ROW.match(line)
        if not m or m.group(1) in out:
            raise AssertionError('malformed or duplicate pin row: %s' % line)
        out[m.group(1)] = m.group(2)
    if sorted(out) != sorted(FILES):
        raise AssertionError('expected rows %s, found %s' % (sorted(FILES), sorted(out)))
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

    def test_the_directory_holds_exactly_the_pinned_files(self):
        found = {'scripts/lab/lw12_dr/' + p.name for p in (ROOT / 'scripts/lab/lw12_dr').iterdir()
                 if p.name not in ('README.md', '__pycache__')}
        self.assertEqual(found, {p for p in FILES if p.startswith('scripts/lab/lw12_dr/')})

    def test_a_changed_byte_a_placeholder_or_a_bad_row_fails(self):
        text = (ROOT / DOC).read_text(encoding='utf-8')
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            for p in FILES:
                (tmp / p).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(str(ROOT / p), str(tmp / p))
            check(text, tmp)
            for p in FILES:
                b = (ROOT / p).read_bytes()
                (tmp / p).write_bytes(b[:-1] + bytes([b[-1] ^ 1]))
                with self.assertRaises(AssertionError, msg=p):
                    check(text, tmp)
                (tmp / p).write_bytes(b)
        sec = section(text, HEADING)
        first = next(l for l in sec.splitlines() if l.startswith('| `scripts/'))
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
            rows(text.replace(first + '\n', first + '\n| `scripts/lab/lw12_dr/extra.sh` (x) | `%s` |\n' % pin))
        with self.assertRaises(AssertionError):
            section(text + '\n' + HEADING + '\n', HEADING)


if __name__ == '__main__':
    unittest.main()
