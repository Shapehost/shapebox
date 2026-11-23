#!/usr/bin/env python3
"""The node unit restart payload's pin rows of the M5 runbook equal the committed bytes.

The route-2 payload scripts/lab/m5_lab02/node-unit-restart.sh is sent to lab02
against these rows (docs/runbooks/m5-lab02-installed-transition.md, "Pins of
the node unit restart payload"): each row equals the SHA-256 of the file in
this checkout.

While AWAITING is true (the payload's PR, or a later change, before its pins PR)
both rows must be `<pinned at merge>`, so the payload is not sent until its pins
PR fills them and sets AWAITING to false.

The test is its own file so that pinning changes neither pinned file.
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
RUNBOOK = ROOT / 'docs/runbooks/m5-lab02-installed-transition.md'

AWAITING = False
PLACEHOLDER = '<pinned at merge>'
SECTION = '## Node unit reset-failed and start (M-B attempt-2 route 2, 23 November)'
PINS = '### Pins of the node unit restart payload'
PINNED = ('scripts/lab/m5_lab02/node-unit-restart.sh', 'scripts/lab/test_m5_lab02_node_unit_restart.py')


def pin_section(text):
    if text.count('\n' + SECTION + '\n') != 1 or text.count('\n' + PINS + '\n') != 1:
        raise AssertionError('expected one node unit restart section and one pin subsection')
    start = text.index('\n' + PINS + '\n')
    if start < text.index('\n' + SECTION + '\n'):
        raise AssertionError('the pin subsection is outside the node unit restart section')
    end = text.find('\n## ', start + 1)
    return text[start:end if end >= 0 else len(text)]


def rows(text):
    out = {}
    for line in pin_section(text).splitlines():
        if not line.startswith('| `scripts/'):
            continue
        found = re.findall(r'^\| `(scripts/lab/[^`]+)`[^|]*\| `([^`]+)` \|$', line)
        if len(found) != 1 or found[0][0] in out:
            raise AssertionError('malformed or duplicate node unit restart pin row: %s' % line)
        out[found[0][0]] = found[0][1]
    if sorted(out) != sorted(PINNED):
        raise AssertionError('expected rows %s, found %s' % (sorted(PINNED), sorted(out)))
    return out


def check(text, root, awaiting=AWAITING):
    r = rows(text)
    if awaiting:
        if set(r.values()) != {PLACEHOLDER}:
            raise AssertionError('AWAITING: both node unit restart rows must be the placeholder until the pins PR')
        return
    for path in PINNED:
        if not re.fullmatch(r'[0-9a-f]{64}', r[path]):
            raise AssertionError('%s: pin is not a full SHA-256: %r' % (path, r[path]))
        actual = hashlib.sha256((root / path).read_bytes()).hexdigest()
        if r[path] != actual:
            raise AssertionError('%s: pin %s != file %s' % (path, r[path], actual))


class NodeUnitRestartPins(unittest.TestCase):
    def setUp(self):
        self.text = RUNBOOK.read_text(encoding='utf-8')

    def test_rows_equal_file_bytes(self):
        check(self.text, ROOT)

    def test_a_filled_row_while_awaiting_or_a_changed_byte_fails(self):
        if AWAITING:
            for path in PINNED:
                row = '| `%s`' % path
                start = self.text.index(row, self.text.index('\n' + PINS + '\n'))
                end = self.text.index('\n', start)
                line = self.text[start:end]
                bad = self.text[:start] + line.replace('`%s`' % PLACEHOLDER, '`%s`' % ('a' * 64)) + self.text[end:]
                self.assertNotEqual(bad, self.text)
                with self.assertRaises(AssertionError, msg=path):
                    check(bad, ROOT)
            return
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            for p in PINNED:
                (tmp / p).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(str(ROOT / p), str(tmp / p))
            check(self.text, tmp)
            for p in PINNED:
                b = (ROOT / p).read_bytes()
                (tmp / p).write_bytes(b + b'\n')
                with self.assertRaises(AssertionError, msg=p):
                    check(self.text, tmp)
                (tmp / p).write_bytes(b)
            with self.assertRaises(AssertionError):
                check(self.text, tmp, awaiting=True)

    def test_a_missing_or_extra_row_fails(self):
        start = self.text.index('| `scripts/lab/test_m5_lab02_node_unit_restart.py`', self.text.index('\n' + PINS + '\n'))
        end = self.text.index('\n', start) + 1
        with self.assertRaises(AssertionError):
            rows(self.text[:start] + self.text[end:])
        with self.assertRaises(AssertionError):
            rows(self.text[:end] + '| `scripts/lab/m5_lab02/node-journal.sh` (x) | `%s` |\n' % PLACEHOLDER + self.text[end:])
        with self.assertRaises(AssertionError):
            rows(self.text[:end] + self.text[start:end] + self.text[end:])

    def test_the_rows_are_outside_the_g11b_table(self):
        # test_m5_g11b_pins scans only "Pins of the committed M5 files": these rows are not in it.
        g11b = self.text[self.text.index('## Pins of the committed M5 files'):]
        g11b = g11b[:g11b.index('\n## ', 5)]
        for path in PINNED + ('scripts/lab/test_m5_node_unit_restart_pins.py',):
            self.assertNotIn(path, g11b)

    def test_the_node_journal_rows_do_not_see_these(self):
        # The node journal pin section ends where this section starts.
        journal = self.text[self.text.index('\n### Pins of the node journal observer\n'):]
        journal = journal[:journal.index('\n## ')]
        for path in PINNED:
            self.assertNotIn(path, journal)
        self.assertLess(self.text.index('\n### Pins of the node journal observer\n'), self.text.index('\n' + SECTION + '\n'))


if __name__ == '__main__':
    unittest.main()
