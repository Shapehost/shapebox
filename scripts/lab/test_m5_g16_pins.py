#!/usr/bin/env python3
"""The G16 rows of the M5 runbook's pins table equal the committed file bytes.

The G16 minimal-candidate payloads are sent to lab02 in W1 against these pins,
so every G16 row must be filled (no `<pinned at merge>`) and equal the SHA-256
of the file in this checkout, and the G16 gap row must name the merge the pins
were taken from (as the G19 gap row does). The test is its own file so that
pinning G16 does not change the pinned G16 test file.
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

G16_FILES = frozenset({
    'scripts/lab/m5_lab02/minimal-stage.sh',
    'scripts/lab/m5_lab02/minimal-admission.sh',
    'scripts/lab/m5_lab02/minimal-build.sh',
    'scripts/lab/m5_lab02/minimal-verify.sh',
    'scripts/lab/test_m5_lab02_minimal.py',
})
G16_MERGE = 'dc9a8800'  # merge of #496, the last merge that changed any G16 file

ROW = re.compile(r'^\| `(scripts/lab/[^`]+)` \(G16[^|]*\) \| `([^`]+)` \|$', re.M)
GAP_ROW = re.compile(r'^\| \*\*G16\*\* \|[^\n]*$', re.M)


def pin_section(text):
    section = text[text.index('## Pins of the committed M5 files'):]
    return section[:section.index('\n## ', 5)]


def g16_rows(text):
    """{path: (description cell, pin)} for every pins-table row tagged G16 that names one file."""
    rows = {}
    for match in ROW.finditer(pin_section(text)):
        path = match.group(1)
        if path in rows:
            raise AssertionError('duplicate G16 pin row: %s' % path)
        rows[path] = match.group(2)
    return rows


def gap_row(text):
    rows = GAP_ROW.findall(text)
    if len(rows) != 1:
        raise AssertionError('expected one G16 gap row, found %d' % len(rows))
    return rows[0]


def check(text, root):
    """Raise AssertionError unless the G16 rows of `text` pin exactly the files under `root`."""
    rows = g16_rows(text)
    if set(rows) != G16_FILES:
        raise AssertionError('G16 pin rows %s != %s' % (sorted(rows), sorted(G16_FILES)))
    if '(merged `%s`), pins in the [pins table]' % G16_MERGE not in gap_row(text):
        raise AssertionError('G16 gap row does not name merge %s' % G16_MERGE)
    for path, value in sorted(rows.items()):
        if not re.fullmatch(r'[0-9a-f]{64}', value):
            raise AssertionError('%s: pin is not a full SHA-256: %r' % (path, value))
        actual = hashlib.sha256((root / path).read_bytes()).hexdigest()
        if value != actual:
            raise AssertionError('%s: pin %s != file %s' % (path, value, actual))


class G16Pins(unittest.TestCase):
    def setUp(self):
        self.text = RUNBOOK.read_text(encoding='utf-8')

    def test_rows_equal_file_bytes(self):
        check(self.text, ROOT)

    def row_span(self, path):
        """(start, end) of the G16 pins-table row of `path`, end after its newline."""
        start = self.text.index('| `%s` (G16' % path, self.text.index('## Pins of the committed M5 files'))
        return start, self.text.index('\n', start) + 1

    def test_one_hex_digit_changed_in_any_pin_fails(self):
        rows = g16_rows(self.text)
        self.assertEqual(set(rows), G16_FILES)
        for path, value in rows.items():
            start, end = self.row_span(path)
            row = self.text[start:end]
            for i in range(64):
                for digit in ('0', 'f'):
                    if value[i] == digit:
                        continue
                    mutated = value[:i] + digit + value[i + 1:]
                    text = self.text[:start] + row.replace(value, mutated) + self.text[end:]
                    with self.assertRaisesRegex(AssertionError, 'pin .* != file', msg=(path, i)):
                        check(text, ROOT)

    def test_placeholder_missing_row_or_merge_fails(self):
        path = 'scripts/lab/m5_lab02/minimal-build.sh'
        value = g16_rows(self.text)[path]
        with self.assertRaisesRegex(AssertionError, 'not a full SHA-256'):
            check(self.text.replace('`%s`' % value, '`<pinned at merge>`'), ROOT)
        start, end = self.row_span(path)
        with self.assertRaisesRegex(AssertionError, 'G16 pin rows'):
            check(self.text[:start] + self.text[end:], ROOT)
        gap = gap_row(self.text)
        for wrong in (gap.replace('`%s`' % G16_MERGE, '`5be8fa8e`'), gap.replace('`%s`' % G16_MERGE, '`deadbeef`')):
            with self.assertRaisesRegex(AssertionError, 'does not name merge'):
                check(self.text.replace(gap, wrong), ROOT)
        with self.assertRaisesRegex(AssertionError, 'one G16 gap row'):
            check(self.text.replace(gap, ''), ROOT)

    def test_a_changed_file_byte_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for path in G16_FILES:
                (root / path).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / path, root / path)
            check(self.text, root)
            for path in sorted(G16_FILES):
                target = root / path
                original = target.read_bytes()
                for offset in (0, len(original) // 2, len(original) - 1):
                    data = bytearray(original)
                    data[offset] ^= 0x01
                    target.write_bytes(bytes(data))
                    with self.assertRaisesRegex(AssertionError, '%s: pin' % re.escape(path), msg=(path, offset)):
                        check(self.text, root)
                target.write_bytes(original)
                check(self.text, root)


if __name__ == '__main__':
    unittest.main()
