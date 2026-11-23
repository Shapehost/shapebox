#!/usr/bin/env python3
"""The M5-H9 purge pin rows of the M5 runbook equal the committed bytes.

Part L stages the purge binary and sends the purge payloads to lab02 against
these pins (docs/runbooks/m5-lab02-installed-transition.md, "Pins of the
M5-H9 purge files"):

- the binary row is lab-m5-purge built twice from this tool's merge (L.2) and
  equals the one `PURGE_SHA` both purge-stage.sh and purge-run.sh embed;
- the five file rows equal the SHA-256 of the files in this checkout.

While AWAITING is true (the tool's PR, or a later change, before its pins PR)
all six rows and both payloads' `PURGE_SHA` must be `<pinned at merge>`, so
no window stages the purge until its pins PR fills them and sets AWAITING to
false.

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
RUNBOOK = ROOT / 'docs/runbooks/m5-lab02-installed-transition.md'

AWAITING = False
PLACEHOLDER = '<pinned at merge>'
BINARY_ROW = 'purge binary `lab-m5-purge`'
FILES = ('scripts/lab/m5_lab02_purge/purge-stage.sh', 'scripts/lab/m5_lab02_purge/purge-run.sh',
         'scripts/lab/m5_lab02_purge/purge-observe.sh', 'scripts/lab/m5_lab02_purge/mac-secret-purge.py',
         'scripts/lab/test_m5_lab02_purge.py')
PAYLOADS = FILES[:2]


def pin_section(text):
    start = text.index('### Pins of the M5-H9 purge files')
    end = text.find('\n## ', start)
    return text[start:end if end >= 0 else len(text)]


def rows(text):
    out = {}
    for line in pin_section(text).splitlines():
        for name in (BINARY_ROW,) + tuple('`%s`' % p for p in FILES):
            if line.startswith('| %s (M5-H9' % name):
                found = re.findall(r'^\| [^|]* \| `([^`]+)` \|$', line)
                if len(found) != 1 or name in out:
                    raise AssertionError('malformed or duplicate M5-H9 row: %s' % line)
                out[name] = found[0]
    if len(out) != 1 + len(FILES):
        raise AssertionError('expected %d M5-H9 rows, found %s' % (1 + len(FILES), sorted(out)))
    return out


def embedded(root, path):
    found = re.findall(r"^PURGE_SHA='([^'\n]*)'$", (root / path).read_text(), re.M)
    if len(found) != 1:
        raise AssertionError('%s: expected one PURGE_SHA, found %s' % (path, found))
    return found[0]


def check(text, root, awaiting=AWAITING):
    r = rows(text)
    pins = {embedded(root, p) for p in PAYLOADS}
    if awaiting:
        if set(r.values()) != {PLACEHOLDER} or pins != {PLACEHOLDER}:
            raise AssertionError('AWAITING: every M5-H9 row and PURGE_SHA must be the placeholder until the pins PR')
        return
    if len(pins) != 1 or not re.fullmatch(r'[0-9a-f]{64}', next(iter(pins))):
        raise AssertionError('PURGE_SHA differs between the payloads or is not filled')
    if r[BINARY_ROW] != next(iter(pins)):
        raise AssertionError('binary row %s != PURGE_SHA %s' % (r[BINARY_ROW], next(iter(pins))))
    for p in FILES:
        actual = hashlib.sha256((root / p).read_bytes()).hexdigest()
        if r['`%s`' % p] != actual:
            raise AssertionError('%s: pin %s != file %s' % (p, r['`%s`' % p], actual))


class M5PurgePins(unittest.TestCase):
    def setUp(self):
        self.text = RUNBOOK.read_text(encoding='utf-8')

    def test_rows_equal_file_bytes(self):
        check(self.text, ROOT)

    def test_a_filled_row_while_awaiting_or_a_changed_byte_fails(self):
        if AWAITING:
            bad = self.text.replace('| purge binary `lab-m5-purge` (M5-H9; built twice from the merge, L.2) | `%s` |' % PLACEHOLDER,
                                    '| purge binary `lab-m5-purge` (M5-H9; built twice from the merge, L.2) | `%s` |' % ('a' * 64))
            self.assertNotEqual(bad, self.text)
            with self.assertRaises(AssertionError):
                check(bad, ROOT)
            return
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            for p in FILES:
                (tmp / p).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(str(ROOT / p), str(tmp / p))
            check(self.text, tmp)
            for p in FILES:
                b = (ROOT / p).read_bytes()
                (tmp / p).write_bytes(b + b'\n')
                with self.assertRaises(AssertionError, msg=p):
                    check(self.text, tmp)
                (tmp / p).write_bytes(b)

    def test_the_rows_are_outside_the_g11b_table(self):
        # test_m5_g11b_pins scans only "Pins of the committed M5 files": these rows are not in it.
        g11b = self.text[self.text.index('## Pins of the committed M5 files'):]
        g11b = g11b[:g11b.index('\n## ', 5)]
        self.assertNotIn('m5_lab02_purge', g11b)


if __name__ == '__main__':
    unittest.main()
