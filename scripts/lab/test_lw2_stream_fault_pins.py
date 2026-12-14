#!/usr/bin/env python3
"""Pin rows of the B1, L3, U1 and J2 drivers in the installed fault matrix.

docs/runbooks/m3-installed-fault-matrix.md, "Pins of the B1, L3, U1 and J2
drivers": one row per file in FILES, nothing else. While AWAITING is true
(the drivers are under review and not merged), every row reads
`<pinned at merge>` and no window runs them. The pins PR after the merge
fills each row with the SHA-256 of the merged file, sets AWAITING to false and
names the merge below; from then on each row must equal the file's bytes.

The client binary is built from the pinned sources at LW1 and its SHA-256 is
the run's CLIENT_SHA256 (scripts/lab/lw2-stream-fault-client/README.md); it has
no row here.

The test is its own file so that pinning does not change any pinned file.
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
RUNBOOK = 'docs/runbooks/m3-installed-fault-matrix.md'
HEADING = '## Pins of the B1, L3, U1 and J2 drivers'
AWAITING = False
MERGE = 'fec02d80751941f5ba0ff022734545b9dc7211bc'
PLACEHOLDER = '<pinned at merge>'
CLIENT = 'scripts/lab/lw2-stream-fault-client/'
FILES = (
    'scripts/lab/lw2_stream_faults.py',
    CLIENT + 'README.md',
    CLIENT + 'api.go',
    CLIENT + 'desktop.go',
    CLIENT + 'files.go',
    CLIENT + 'main.go',
    CLIENT + 'terminal.go',
    CLIENT + 'main_test.go',
    'scripts/lab/test_lw2_stream_faults.py',
)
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
    if sorted(out) != sorted(FILES):
        raise AssertionError('expected rows %s, found %s' % (sorted(FILES), sorted(out)))
    return out


def check(text, root, awaiting):
    for path, pin in rows(text).items():
        if awaiting:
            if pin != PLACEHOLDER:
                raise AssertionError('%s: awaiting its pins PR, the row must read %s' % (path, PLACEHOLDER))
            continue
        if not re.fullmatch(r'[0-9a-f]{64}', pin):
            raise AssertionError('%s: pin is not a full SHA-256: %r' % (path, pin))
        actual = hashlib.sha256((root / path).read_bytes()).hexdigest()
        if pin != actual:
            raise AssertionError('%s: pin %s != file %s' % (path, pin, actual))


class Pins(unittest.TestCase):
    def test_rows(self):
        text = (ROOT / RUNBOOK).read_text(encoding='utf-8')
        check(text, ROOT, AWAITING)
        if not AWAITING:
            self.assertRegex(MERGE, r'^[0-9a-f]{40}$')
            self.assertIn('Source merge: `%s`' % MERGE, section(text))
        self.assertEqual(MERGE is None, AWAITING)

    def test_the_client_directory_holds_exactly_the_pinned_files(self):
        found = {CLIENT + p.name for p in (ROOT / CLIENT).iterdir()}
        self.assertEqual(found, {p for p in FILES if p.startswith(CLIENT)})

    def test_a_filled_row_must_equal_the_bytes(self):
        text = (ROOT / RUNBOOK).read_text(encoding='utf-8')
        filled = text
        for p in FILES:
            line = next(l for l in section(filled).splitlines() if l.startswith('| `%s`' % p))
            digest = hashlib.sha256((ROOT / p).read_bytes()).hexdigest()
            filled = filled.replace(line, line[:line.rindex('| `')] + '| `%s` |' % digest, 1)
        check(filled, ROOT, False)
        with self.assertRaises(AssertionError):
            check(filled, ROOT, True)
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            for p in FILES:
                (tmp / p).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(str(ROOT / p), str(tmp / p))
            check(filled, tmp, False)
            for p in FILES:
                b = (ROOT / p).read_bytes()
                (tmp / p).write_bytes(b[:-1] + bytes([b[-1] ^ 1]))
                with self.assertRaises(AssertionError, msg=p):
                    check(filled, tmp, False)
                (tmp / p).write_bytes(b)
        first = next(l for l in section(filled).splitlines() if l.startswith('| `scripts/'))
        pin = ROW.match(first).group(2)
        for bad in (first.replace(pin, PLACEHOLDER), first.replace(pin, pin.upper()), first.replace(pin, pin[:-1])):
            with self.assertRaises(AssertionError, msg=bad):
                check(filled.replace(first, bad), ROOT, False)
        with self.assertRaises(AssertionError):
            rows(filled.replace(first + '\n', ''))
        with self.assertRaises(AssertionError):
            rows(filled.replace(first + '\n', first + '\n' + first + '\n'))
        with self.assertRaises(AssertionError):
            rows(filled.replace(first + '\n', first + '\n| `scripts/lab/extra.py` | `%s` |\n' % pin))
        with self.assertRaises(AssertionError):
            section(text + '\n' + HEADING + '\n')


if __name__ == '__main__':
    unittest.main()
