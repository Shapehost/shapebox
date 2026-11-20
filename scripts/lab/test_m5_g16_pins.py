#!/usr/bin/env python3
"""The G16 rows of the M5 runbook's pins table equal the committed file bytes.

The G16 minimal-candidate payloads are sent to lab02 in W1 against these pins,
so every G16 row must be filled (no `<pinned at merge>`), name the merge whose
bytes it pins, and equal the SHA-256 of the file in this checkout. The test is
its own file so that pinning G16 does not change the pinned G16 test file.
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
        rows[path] = (match.group(0).split(' | ')[0], match.group(2))
    return rows


def check(text, root):
    """Raise AssertionError unless the G16 rows of `text` pin exactly the files under `root`."""
    rows = g16_rows(text)
    if set(rows) != G16_FILES:
        raise AssertionError('G16 pin rows %s != %s' % (sorted(rows), sorted(G16_FILES)))
    for path, (description, value) in sorted(rows.items()):
        if not re.fullmatch(r'[0-9a-f]{64}', value):
            raise AssertionError('%s: pin is not a full SHA-256: %r' % (path, value))
        if '`%s`' % G16_MERGE not in description:
            raise AssertionError('%s: row does not name merge %s' % (path, G16_MERGE))
        actual = hashlib.sha256((root / path).read_bytes()).hexdigest()
        if value != actual:
            raise AssertionError('%s: pin %s != file %s' % (path, value, actual))


class G16Pins(unittest.TestCase):
    def setUp(self):
        self.text = RUNBOOK.read_text(encoding='utf-8')

    def test_rows_equal_file_bytes(self):
        check(self.text, ROOT)

    def test_one_hex_digit_changed_in_any_pin_fails(self):
        for path, (_, value) in g16_rows(self.text).items():
            for i in (0, 31, 63):
                digit = '0' if value[i] != '0' else '1'
                mutated = value[:i] + digit + value[i + 1:]
                row_old = '| `%s`' % path
                start = self.text.index(row_old)
                end = self.text.index('\n', start)
                row = self.text[start:end]
                text = self.text[:start] + row.replace(value, mutated) + self.text[end:]
                with self.assertRaisesRegex(AssertionError, 'pin .* != file', msg=(path, i)):
                    check(text, ROOT)

    def test_placeholder_missing_row_or_merge_fails(self):
        path = 'scripts/lab/m5_lab02/minimal-build.sh'
        _, value = g16_rows(self.text)[path]
        with self.assertRaisesRegex(AssertionError, 'not a full SHA-256'):
            check(self.text.replace('`%s`' % value, '`<pinned at merge>`'), ROOT)
        start = self.text.index('| `%s`' % path)
        end = self.text.index('\n', start) + 1
        with self.assertRaisesRegex(AssertionError, 'G16 pin rows'):
            check(self.text[:start] + self.text[end:], ROOT)
        row = self.text[start:end]
        with self.assertRaisesRegex(AssertionError, 'does not name merge'):
            check(self.text[:start] + row.replace(G16_MERGE, 'deadbeef') + self.text[end:], ROOT)

    def test_a_changed_file_byte_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for path in G16_FILES:
                (root / path).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / path, root / path)
            check(self.text, root)
            target = root / 'scripts/lab/m5_lab02/minimal-verify.sh'
            data = bytearray(target.read_bytes())
            data[-2] ^= 0x01
            target.write_bytes(bytes(data))
            with self.assertRaisesRegex(AssertionError, 'minimal-verify.sh: pin'):
                check(self.text, root)


if __name__ == '__main__':
    unittest.main()
