#!/usr/bin/env python3
"""The M3 fault-matrix driver pins equal the committed bytes.

docs/runbooks/m3-installed-fault-matrix.md pins the G1, T1 and T2 drivers in
their case rows as "`<path>` (… SHA-256 `<value>`" (the stream close client as
"`scripts/lab/stream-close-client` (… `main.go` SHA-256 `<value>`"). Every
pinned path appears with one value wherever it is cited, and the set of pinned
paths is exactly DRIVERS.

While AWAITING is true (the drivers' own PR, before its pins PR), every value
must be `<pinned at merge>`: the runbook's conventions require each payload to
be committed and pinned before a window uses it, so no window runs these
drivers until the pins PR fills the values from the merged bytes and sets
AWAITING to false. After that each value must equal the file's SHA-256.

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
RUNBOOK = 'docs/runbooks/m3-installed-fault-matrix.md'
AWAITING = False
MERGE = '45bd688fe7af8ee404868366d3763dd8a0e189e5'
PLACEHOLDER = '<pinned at merge>'
DRIVERS = ('scripts/lab/m3_fm_g1_kill.py', 'scripts/lab/guest_agent_crash_fixture.py',
           'scripts/lab/stream-close-client/main.go', 'scripts/lab/m3_fm_t2_browser.mjs')
PIN = re.compile(r'`(scripts/lab/[^`]+)` \(((?:[^()`]|`[^`]*`)*?)SHA-256 `([^`]+)`')


def pins(text):
    out = {}
    for m in PIN.finditer(text):
        path, between, value = m.groups()
        if between.endswith('`main.go` '):
            path += '/main.go'
        elif between:
            raise AssertionError('malformed pin for %s' % path)
        if out.setdefault(path, value) != value:
            raise AssertionError('%s is pinned to two values' % path)
    if sorted(out) != sorted(DRIVERS):
        raise AssertionError('expected pins %s, found %s' % (sorted(DRIVERS), sorted(out)))
    return out


def fill(text, value):
    """Rewrite every pin of text to value(path)."""
    def one(m):
        path = m.group(1) + ('/main.go' if m.group(2).endswith('`main.go` ') else '')
        return m.group(0)[:m.start(3) - m.start(0)] + value(path) + '`'
    return PIN.sub(one, text)


def check(text, root, awaiting=None):
    awaiting = AWAITING if awaiting is None else awaiting
    for path, value in sorted(pins(text).items()):
        if awaiting:
            if value != PLACEHOLDER:
                raise AssertionError('%s: filled while AWAITING; the pins PR sets AWAITING false' % path)
            continue
        if not re.fullmatch(r'[0-9a-f]{64}', value):
            raise AssertionError('%s: pin is not a full SHA-256: %r' % (path, value))
        actual = hashlib.sha256((root / path).read_bytes()).hexdigest()
        if value != actual:
            raise AssertionError('%s: pin %s != file %s' % (path, value, actual))


class Pins(unittest.TestCase):
    def setUp(self):
        self.text = (ROOT / RUNBOOK).read_text(encoding='utf-8')

    def test_rows_match_the_committed_bytes(self):
        check(self.text, ROOT)
        if not AWAITING:
            self.assertRegex(MERGE, r'^[0-9a-f]{40}$')
            self.assertIn('G1, T1 and T2 source merge: `%s`' % MERGE, self.text)

    def test_every_case_row_pins_its_driver(self):
        rows = {line.split(' | ')[0]: line for line in self.text.splitlines() if line.split(' | ')[0] in ('| **G1**', '| **T1**', '| **T2**')}
        self.assertEqual(sorted(rows), ['| **G1**', '| **T1**', '| **T2**'])
        self.assertIn('`scripts/lab/m3_fm_g1_kill.py` (SHA-256 `', rows['| **G1**'])
        self.assertIn('`scripts/lab/guest_agent_crash_fixture.py` (SHA-256 `', rows['| **G1**'])
        for case in ('| **G1**', '| **T1**'):
            self.assertRegex(rows[case], r'`scripts/lab/stream-close-client` \((?:[^()`]|`[^`]*`)*?`main\.go` SHA-256 `')
        self.assertIn('`scripts/lab/m3_fm_t2_browser.mjs` (SHA-256 `', rows['| **T2**'])
        for case in ('| **T1**', '| **T2**'):
            self.assertNotIn('MISSING', rows[case])

    def test_a_filled_pin_while_awaiting_or_a_placeholder_after_fails(self):
        placeholders = fill(self.text, lambda path: PLACEHOLDER)
        check(placeholders, ROOT, awaiting=True)
        with self.assertRaisesRegex(AssertionError, 'filled while AWAITING'):
            check(fill(placeholders, lambda path: '0' * 64 if path.endswith('.mjs') else PLACEHOLDER), ROOT, awaiting=True)
        with self.assertRaisesRegex(AssertionError, 'not a full SHA-256'):
            check(placeholders, ROOT, awaiting=False)

    def test_a_changed_byte_a_missing_doubled_or_extra_pin_fails(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            for p in DRIVERS:
                (tmp / p).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(str(ROOT / p), str(tmp / p))
            text = fill(self.text, lambda path: hashlib.sha256((tmp / path).read_bytes()).hexdigest())
            check(text, tmp, awaiting=False)
            for p in DRIVERS:
                with open(str(tmp / p), 'ab') as f:
                    f.write(b'\n')
                with self.assertRaisesRegex(AssertionError, 'pin .* != file'):
                    check(text, tmp, awaiting=False)
                shutil.copyfile(str(ROOT / p), str(tmp / p))
        dropped = self.text.replace('`scripts/lab/m3_fm_t2_browser.mjs` (SHA-256 `', '`scripts/lab/m3_fm_t2_browser.mjs` (`', 1)
        with self.assertRaisesRegex(AssertionError, 'expected pins'):
            pins(dropped)
        first = [True]

        def once(path):
            if path.endswith('main.go') and first[0]:
                first[0] = False
                return '1' * 64
            return PLACEHOLDER
        with self.assertRaisesRegex(AssertionError, 'two values'):
            pins(fill(self.text, once))
        with self.assertRaisesRegex(AssertionError, 'expected pins'):
            pins(self.text + '\n`scripts/lab/qga.py` (SHA-256 `%s`)\n' % PLACEHOLDER)
        with self.assertRaisesRegex(AssertionError, 'malformed pin'):
            pins(self.text + '\n`scripts/lab/m3_fm_g1_kill.py` (other SHA-256 `%s`)\n' % PLACEHOLDER)


if __name__ == '__main__':
    unittest.main()
