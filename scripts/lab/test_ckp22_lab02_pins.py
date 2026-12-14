#!/usr/bin/env python3
"""The CKP-22 drill payload pin rows equal the committed bytes.

docs/runbooks/ckp22-host-stack-drill.md, "Pins of the CKP-22 payloads": each
row equals the SHA-256 of the file in this checkout, each pinned file has
exactly one row, and scripts/lab/ckp22_lab02 holds exactly the pinned payloads
(plus README.md).

While AWAITING is true (the payload's PR, or a later change, before its pins
PR) every row must be `<pinned at merge>`, so nothing is sent until the pins
PR fills them and sets AWAITING to false.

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
RUNBOOK = ROOT / 'docs/runbooks/ckp22-host-stack-drill.md'
HEADING = '## Pins of the CKP-22 payloads'
AWAITING = False
PLACEHOLDER = '<pinned at merge>'
PINNED = ('scripts/lab/ckp22_lab02/ckp22-observe.sh', 'scripts/lab/test_ckp22_lab02_observe.py')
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
    if sorted(out) != sorted(PINNED):
        raise AssertionError('expected rows %s, found %s' % (sorted(PINNED), sorted(out)))
    return out


def check(text, root, awaiting=AWAITING):
    r = rows(text)
    if awaiting:
        if set(r.values()) != {PLACEHOLDER}:
            raise AssertionError('AWAITING: every CKP-22 row must be the placeholder until the pins PR')
        return
    for path in PINNED:
        if not re.fullmatch(r'[0-9a-f]{64}', r[path]):
            raise AssertionError('%s: pin is not a full SHA-256: %r' % (path, r[path]))
        actual = hashlib.sha256((root / path).read_bytes()).hexdigest()
        if r[path] != actual:
            raise AssertionError('%s: pin %s != file %s' % (path, r[path], actual))


def filled(text, root):
    """The text as the pins PR writes it: every row's value is the file's SHA-256 under root."""
    for path in PINNED:
        line = next(l for l in section(text).splitlines() if l.startswith('| `%s`' % path))
        value = ROW.match(line).group(2)
        pin = hashlib.sha256((root / path).read_bytes()).hexdigest()
        text = text.replace(line, line[:line.rindex('`%s`' % value)] + '`%s` |' % pin)
    return text


class CKP22Pins(unittest.TestCase):
    def setUp(self):
        self.text = RUNBOOK.read_text(encoding='utf-8')

    def test_rows_match_the_awaiting_state(self):
        check(self.text, ROOT)

    def test_the_directory_holds_exactly_the_pinned_payloads(self):
        found = {'scripts/lab/ckp22_lab02/' + p.name for p in (ROOT / 'scripts/lab/ckp22_lab02').iterdir()}
        self.assertEqual(found - {'scripts/lab/ckp22_lab02/README.md'},
                         {p for p in PINNED if p.startswith('scripts/lab/ckp22_lab02/')})

    def test_a_filled_row_while_awaiting_or_a_changed_byte_fails(self):
        # Exercise placeholder mode independently of the current runbook state.
        placeholders = self.text
        for path, value in rows(self.text).items():
            line = next(l for l in section(self.text).splitlines() if l.startswith('| `%s`' % path))
            placeholders = placeholders.replace(line, line.replace(value, PLACEHOLDER))
        check(placeholders, ROOT, awaiting=True)
        for path in PINNED:
            line = next(l for l in section(placeholders).splitlines() if l.startswith('| `%s`' % path))
            bad = placeholders.replace(line, line.replace(PLACEHOLDER, 'a' * 64))
            with self.assertRaises(AssertionError, msg=path):
                check(bad, ROOT, awaiting=True)
        # The pinned form: rows filled from the files pass with AWAITING false,
        # and a changed byte, a placeholder or a malformed pin then fails.
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            for p in PINNED:
                (tmp / p).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(str(ROOT / p), str(tmp / p))
            pinned = filled(self.text, tmp)
            check(pinned, tmp, awaiting=False)
            with self.assertRaises(AssertionError):
                check(pinned, tmp, awaiting=True)
            with self.assertRaises(AssertionError):
                check(placeholders, tmp, awaiting=False)
            for p in PINNED:
                b = (tmp / p).read_bytes()
                (tmp / p).write_bytes(b + b'\n')
                with self.assertRaises(AssertionError, msg=p):
                    check(pinned, tmp, awaiting=False)
                (tmp / p).write_bytes(b)
            first = next(l for l in section(pinned).splitlines() if l.startswith('| `scripts/'))
            pin = ROW.match(first).group(2)
            for bad in (first.replace(pin, pin.upper()), first.replace(pin, pin[:-1])):
                with self.assertRaises(AssertionError, msg=bad):
                    check(pinned.replace(first, bad), tmp, awaiting=False)

    def test_a_missing_extra_or_duplicate_row_fails(self):
        first = next(l for l in section(self.text).splitlines() if l.startswith('| `scripts/'))
        with self.assertRaises(AssertionError):
            rows(self.text.replace(first + '\n', ''))
        with self.assertRaises(AssertionError):
            rows(self.text.replace(first + '\n', first + '\n' + first + '\n'))
        with self.assertRaises(AssertionError):
            rows(self.text.replace(first + '\n', first + '\n| `scripts/lab/ckp22_lab02/extra.sh` (x) | `%s` |\n' % PLACEHOLDER))
        with self.assertRaises(AssertionError):
            section(self.text + '\n' + HEADING + '\n')


if __name__ == '__main__':
    unittest.main()
