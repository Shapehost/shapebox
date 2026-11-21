#!/usr/bin/env python3
"""The G11a rows of the M5 runbook's pins table equal the committed file bytes.

The W1 rerun sends scripts/lab/m5_lab02/release-verify.sh to lab02 (B.2's C.2)
and runs scripts/lab/m5_manifest_compare.py on the Mac against these pins. So:

- every G11a row is filled (no `<pinned at merge>`) and equals the SHA-256 of
  the file in this checkout;
- the G11a gap row names the merge the pins were taken from, as the G16 and
  G19 gap rows do;
- the compare script's pin is the listing W1 ran (ae2a82ed...), which the audit
  document's item 3 names.

The test is its own file so that pinning G11a does not change the pinned G11a
test files. Python 3.9, standard library only; run with `python3 -I`.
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
AUDIT = ROOT / 'docs/runbooks/m5-helper-pair-audit.md'

G11A_FILES = frozenset({
    'scripts/lab/m5_manifest_compare.py',
    'scripts/lab/test_m5_manifest_compare.py',
    'scripts/lab/m5_lab02/release-verify.sh',
    'scripts/lab/test_m5_lab02_release_verify.py',
})
G11A_MERGE = '170dcd47'  # merge of #523, the merge that added every G11a file
COMPARE = 'scripts/lab/m5_manifest_compare.py'
W1_LISTING_SHA = 'ae2a82ed9deda17d38ba6435fb033620a7b20a662c12d0eabebe6d03cc9fb65a'

ROW = re.compile(r'^\| `(scripts/lab/[^`]+)` \(G11a[^|]*\) \| `([^`]+)` \|$', re.M)
GAP_ROW = re.compile(r'^\| \*\*G11a\*\* \|[^\n]*$', re.M)


def pin_section(text):
    section = text[text.index('## Pins of the committed M5 files'):]
    return section[:section.index('\n## ', 5)]


def g11a_rows(text):
    """{path: pin} for every pins-table row tagged G11a that names one file."""
    rows = {}
    for match in ROW.finditer(pin_section(text)):
        path = match.group(1)
        if path in rows:
            raise AssertionError('duplicate G11a pin row: %s' % path)
        rows[path] = match.group(2)
    return rows


def gap_row(text):
    rows = GAP_ROW.findall(text)
    if len(rows) != 1:
        raise AssertionError('expected one G11a gap row, found %d' % len(rows))
    return rows[0]


def check(text, root):
    """Raise AssertionError unless the G11a rows of `text` pin exactly the files under `root`."""
    rows = g11a_rows(text)
    if set(rows) != G11A_FILES:
        raise AssertionError('G11a pin rows %s != %s' % (sorted(rows), sorted(G11A_FILES)))
    if '(merged `%s`), pins in the [pins table]' % G11A_MERGE not in gap_row(text):
        raise AssertionError('G11a gap row does not name merge %s' % G11A_MERGE)
    for path, value in sorted(rows.items()):
        if not re.fullmatch(r'[0-9a-f]{64}', value):
            raise AssertionError('%s: pin is not a full SHA-256: %r' % (path, value))
        actual = hashlib.sha256((root / path).read_bytes()).hexdigest()
        if value != actual:
            raise AssertionError('%s: pin %s != file %s' % (path, value, actual))
    if rows[COMPARE] != W1_LISTING_SHA:
        raise AssertionError('%s: pin %s is not the listing W1 ran' % (COMPARE, rows[COMPARE]))


class G11aPins(unittest.TestCase):
    def setUp(self):
        self.text = RUNBOOK.read_text(encoding='utf-8')

    def test_rows_equal_file_bytes(self):
        check(self.text, ROOT)

    def test_compare_pin_is_the_listing_the_audit_names(self):
        self.assertEqual(g11a_rows(self.text)[COMPARE], W1_LISTING_SHA)
        self.assertIn('`%s`' % W1_LISTING_SHA, AUDIT.read_text(encoding='utf-8'))

    def row_span(self, path):
        """(start, end) of the G11a pins-table row of `path`, end after its newline."""
        start = self.text.index('| `%s` (G11a' % path, self.text.index('## Pins of the committed M5 files'))
        return start, self.text.index('\n', start) + 1

    def test_one_hex_digit_changed_in_any_pin_fails(self):
        rows = g11a_rows(self.text)
        self.assertEqual(set(rows), G11A_FILES)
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
        path = 'scripts/lab/m5_lab02/release-verify.sh'
        value = g11a_rows(self.text)[path]
        with self.assertRaisesRegex(AssertionError, 'not a full SHA-256'):
            check(self.text.replace('`%s`' % value, '`<pinned at merge>`'), ROOT)
        start, end = self.row_span(path)
        with self.assertRaisesRegex(AssertionError, 'G11a pin rows'):
            check(self.text[:start] + self.text[end:], ROOT)
        gap = gap_row(self.text)
        for wrong in (gap.replace('`%s`' % G11A_MERGE, '`886ea48c`'), gap.replace('`%s`' % G11A_MERGE, '`deadbeef`')):
            with self.assertRaisesRegex(AssertionError, 'does not name merge'):
                check(self.text.replace(gap, wrong), ROOT)
        with self.assertRaisesRegex(AssertionError, 'one G11a gap row'):
            check(self.text.replace(gap, ''), ROOT)

    def test_a_changed_file_byte_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for path in G11A_FILES:
                (root / path).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(str(ROOT / path), str(root / path))
            check(self.text, root)
            for path in sorted(G11A_FILES):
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

    def test_a_compare_pin_other_than_the_w1_listing_fails(self):
        # A recomputed pin for a changed compare script passes the byte check but not the W1 binding.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for path in G11A_FILES:
                (root / path).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(str(ROOT / path), str(root / path))
            changed = (root / COMPARE).read_bytes() + b'\n'
            (root / COMPARE).write_bytes(changed)
            text = self.text.replace('`%s`' % W1_LISTING_SHA, '`%s`' % hashlib.sha256(changed).hexdigest())
            with self.assertRaisesRegex(AssertionError, 'not the listing W1 ran'):
                check(text, root)


if __name__ == '__main__':
    unittest.main()
