#!/usr/bin/env python3
"""The LW5 tool pin rows equal the committed bytes.

docs/runbooks/checkpoint-fault-gates.md "Pins of the LW5 tools" (a runbook
section, as for LW6 and LW7): each row equals the SHA-256 of the file in this
checkout, each listed file has exactly one row, and scripts/lab/lw5_lab02
holds exactly the pinned tools (plus README.md).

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
DOC = 'docs/runbooks/checkpoint-fault-gates.md'
HEADING = '## Pins of the LW5 tools'
FILES = ('scripts/lab/lw5_lab02/lw5_io_writer.py', 'scripts/lab/lw5_lab02/lw5-helper-kill.sh',
         'scripts/lab/lw5_lab02/lw5-stale-grant.sh', 'scripts/lab/lw5_lab02/lw5_helper_busy.py',
         'scripts/lab/lw5_lab02/lw5-dm-fsync.sh', 'scripts/lab/test_lw5_lab02_payloads.py',
         'scripts/lab/test_lw5_dm_fsync_kernel.py')
ROW = re.compile(r'^\| `(scripts/lab/[^`]+)`[^|]*\| `([^`]+)` \|$')


def section(text, heading):
    if text.count('\n' + heading + '\n') != 1:
        raise AssertionError('expected exactly one %r' % heading)
    start = text.index('\n' + heading + '\n') + 1
    end = text.find('\n## ', start)
    return text[start:end if end >= 0 else len(text)]


def rows(text, heading, expected):
    out = {}
    for line in section(text, heading).splitlines():
        if not line.startswith('| `scripts/'):
            continue
        m = ROW.match(line)
        if not m or m.group(1) in out:
            raise AssertionError('malformed or duplicate pin row: %s' % line)
        out[m.group(1)] = m.group(2)
    if sorted(out) != sorted(expected):
        raise AssertionError('expected rows %s, found %s' % (sorted(expected), sorted(out)))
    return out


def check(text, heading, expected, root):
    for path, pin in rows(text, heading, expected).items():
        if not re.fullmatch(r'[0-9a-f]{64}', pin):
            raise AssertionError('%s: pin is not a full SHA-256: %r' % (path, pin))
        actual = hashlib.sha256((root / path).read_bytes()).hexdigest()
        if pin != actual:
            raise AssertionError('%s: pin %s != file %s' % (path, pin, actual))


class Pins(unittest.TestCase):
    def test_rows_equal_file_bytes(self):
        check((ROOT / DOC).read_text(encoding='utf-8'), HEADING, FILES, ROOT)

    def test_the_directory_holds_exactly_the_pinned_tools(self):
        pinned = {p for p in FILES if p.startswith('scripts/lab/lw5_lab02/')}
        found = {'scripts/lab/lw5_lab02/' + p.name for p in (ROOT / 'scripts/lab/lw5_lab02').iterdir()} - {'scripts/lab/lw5_lab02/README.md'}
        self.assertEqual(found, pinned)

    def test_a_changed_byte_a_placeholder_or_a_bad_row_fails(self):
        text = (ROOT / DOC).read_text(encoding='utf-8')
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            for p in FILES:
                (tmp / p).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(str(ROOT / p), str(tmp / p))
            check(text, HEADING, FILES, tmp)
            for p in FILES:
                b = (ROOT / p).read_bytes()
                (tmp / p).write_bytes(b[:-1] + bytes([b[-1] ^ 1]))
                with self.assertRaises(AssertionError, msg=p):
                    check(text, HEADING, FILES, tmp)
                (tmp / p).write_bytes(b)
        first = next(l for l in section(text, HEADING).splitlines() if l.startswith('| `scripts/'))
        pin = ROW.match(first).group(2)
        for bad in (first.replace(pin, '<pinned at merge>'), first.replace(pin, pin[:-1] + ('0' if pin[-1] != '0' else '1')),
                    first.replace(pin, pin.upper())):
            with self.assertRaises(AssertionError, msg=bad):
                check(text.replace(first, bad), HEADING, FILES, ROOT)
        with self.assertRaises(AssertionError):
            rows(text.replace(first + '\n', ''), HEADING, FILES)
        with self.assertRaises(AssertionError):
            rows(text.replace(first + '\n', first + '\n' + first + '\n'), HEADING, FILES)
        with self.assertRaises(AssertionError):
            rows(text.replace(first + '\n', first + '\n| `scripts/lab/lw5_lab02/extra.sh` (x) | `%s` |\n' % pin), HEADING, FILES)
        with self.assertRaises(AssertionError):
            section(text + '\n' + HEADING + '\n', HEADING)


if __name__ == '__main__':
    unittest.main()
