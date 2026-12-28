#!/usr/bin/env python3
"""The G11b rows of the M5 runbook's pins table equal the committed file bytes.

W2 and later windows send these payloads and tools to lab02, or run them on the
Mac, against their pins (the runbook's D.1 `TOOL_SHA`, `DT`, `HT` and every
`shasum` step). So:

- every G11b row is filled (no `<pinned at merge>`) and equals the SHA-256 of
  the file in this checkout; the G3 and G14 directory rows are one row per file;
- each group's gap row names G11b's merge and every merge that last changed
  its files (the reviewed bytes), as the G11a, G16 and G19 gap rows do;
- the only placeholders left in the table are the AWAITING_PINS rows of a
  merged fix whose pins PR has not merged yet (no window starts until it has).
  The six G10 rows belong to test_m5_g10_pins.py: they may be placeholders
  only while its AWAITING is true (read from that file, which -I cannot
  import).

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

G11B_MERGE = 'f908f4c5'  # merge of the G3 pin PR: the tip every G11b pin was taken at
PLACEHOLDER = '<pinned at merge>'

# path -> (gap row, the merge that last changed the file; its PR's final, reviewed head).
G11B_FILES = {
    'scripts/lab/m5_lab02/observe-qualification.sh': ('G5', '86812892'),      # #611 (REV_S3 step 1b)
    'scripts/lab/m5_lab02/observe-ownership.sh': ('G5', '09428a5a'),         # #487
    'scripts/lab/m5_lab02/observe-runtime.sh': ('G5', '86812892'),
    'scripts/lab/m5_lab02/observe-holds.sh': ('G5', '6e963051'),              # #516
    'scripts/lab/m5_lab02/README.md': ('G5', '7ae4f376'),                    # #787 (W3″ E.4 suspend observer)
    'scripts/lab/test_m5_lab02_observe.py': ('G5', '45827108'),              # #1700 (clock)
    'scripts/lab/m5_lab02/observe-suspend.sh': ('G5', '7ae4f376'),
    'scripts/lab/test_m5_lab02_observe_suspend.py': ('G5', '7ae4f376'),
    'scripts/lab/m5_lab02/observe-transition.sh': ('G5', '81e50b69'),         # #875 (M-D)
    'scripts/lab/test_m5_lab02_observe_transition.py': ('G5', '81e50b69'),
    'scripts/lab/m5_lab02/fault-quota-set.sh': ('G4', 'dc9a8800'),            # #496
    'scripts/lab/m5_lab02/fault-quota-clear.sh': ('G4', 'dc9a8800'),
    'scripts/lab/m5_continuity.py': ('G8', '6d8bfac9'),                       # #485
    'scripts/lab/m5_transition_chain.py': ('G14', '86812892'),      # #611 (REV_S3 step 1b)
    'scripts/lab/test_m5_transition_chain.py': ('G14', '86812892'),
    'scripts/lab/testdata/m5_chain_fakes/fake_lab.py': ('G14', '86812892'),
    'scripts/lab/testdata/m5_chain_fakes/fake_qga.py': ('G14', 'bc421e94'),   # #497
    'scripts/lab/testdata/m5_chain_fakes/fake_upload.py': ('G14', 'bc421e94'),
    'scripts/lab/testdata/m5_chain_fakes/fake_vmctl': ('G14', 'bc421e94'),
    'scripts/lab/testdata/m5_chain_fakes/make_dry_run.py': ('G14', '86812892'),
    'scripts/lab/m5_lab02_install.py': ('G3', '160d0404'),                    # #909 (REV_S5 step 6b, release A5)
    'scripts/lab/test_m5_lab02_install.py': ('G3', '160d0404'),
    'scripts/lab/m5_lab02_install/install-seal.sh': ('G3', '343c0bc5'),       # #489
    'scripts/lab/m5_lab02_install/install-stage.sh': ('G3', '343c0bc5'),
    'scripts/lab/m5_lab02_install/install-tool.sh': ('G3', '343c0bc5'),
    'scripts/lab/m5_lab02_install/node-apply.sh': ('G3', '343c0bc5'),
    'scripts/lab/m5_lab02_install/node-plan.sh': ('G3', '343c0bc5'),
    'scripts/lab/m5_lab02/delivery-stage.sh': ('G7', '57c0f8f1'),             # #492
    'scripts/lab/m5_lab02/deliver.sh': ('G7', '57c0f8f1'),
    'scripts/lab/m5_lab02/handoff-stage.sh': ('G7', '21ef7ca9'),              # #501
    'scripts/lab/m5_lab02/handoff-run.sh': ('G7', '57c0f8f1'),
    'scripts/lab/checkpoint_transition_delivery.py': ('G7', '57c0f8f1'),
    'scripts/lab/checkpoint_transition_handoff.py': ('G7', '57c0f8f1'),
}
# The directories the G3 and G14 rows covered: every committed file in them has a row.
DIRECTORIES = {'scripts/lab/m5_lab02_install': '*.sh', 'scripts/lab/testdata/m5_chain_fakes': '*'}
# Filled by the M-A pins PR (test_m5_g10_pins.py checks them); a placeholder in
# any of them fails here too.
# The staged step-03 vmctl row is the sixth (the W6 resume after the M.3
# drain refusal).
G10_ROWS = ('teardown r4 binary `lab-m5-teardown`', 'staged step-03 vmctl `vmctl`', '`scripts/lab/m5_lab02/teardown-stage.sh`',
            '`scripts/lab/m5_lab02/teardown-run.sh`', '`scripts/lab/m5_lab02/teardown-observe.sh`',
            '`scripts/lab/test_m5_lab02_teardown.py`')

# Rows of a merged fix whose pins PR has not merged yet: placeholders allowed. The W3 E.4
# stop fixes' six rows (#533) were filled at its merge 8945e4ac and the F.3 clear-gate
# revision's three rows (#537) at its merge b43d2180, and the H-K preflight fix's three rows
# (#543: the driver, its tests and the fake) at its merge f917bcd4, so the set is empty; a
# future fix adds its rows here and its pins PR empties it again.
# The resume-event summary's three rows (#564) were filled at its merge 7b4d34b1 by REV_S2
# step 7 (#567), which re-pinned the G3 tool and its test for release A2; its pins PR filled
# those two rows at #567's merge d88f2923 (the new TOOL_SHA), so the set is empty again.
# The W4 delivery revision (#576, daemon workers versus the wrapper, 22 November) changed the G14
# driver (W3' "not pending" outputs count as measured) and its tests; its pins PR filled the two rows
# at #576's merge 91c85830, so the set is empty again.
# REV_S3 step 1b (the preflight digest print, the retention line, the 320-line cap, and the fold-ins: the
# per-event enums and '\n'-only journal entries of observe-runtime.sh, the driver's W3 F.4/F.5 binding)
# changes these eight files; its pins PR filled them at #611's merge 86812892, so the set is empty again.
# REV_S3 step 6b (#623) re-pinned the G3 tool and its test for release A3 (and binds the R6 workspace
# check and the rebind refusal in either spelling); its pins PR filled those two rows at #623's merge
# e18e4755 (the new TOOL_SHA), so the set is empty again.
# The W3″ E.4 suspend observer (observe-suspend.sh, 27 November) added two files and changed the G5
# README and tests (the new payload's row and the common G5 tests); its pins PR filled the four rows at
# #787's merge 7ae4f376 and named that merge in the G5 gap row and here, so the set is empty again.
# REV_S3 step 9 fixes the G5 observe test's source drift after the freeze (the tenant network prune
# of #635, CKP-12's enum tables and typed cause of f8275ee3; runbook step 6b, "Source drift after the
# freeze"): it binds both spellings (set back after #787's pins). Its pins PR (the M-C pins PR, which
# also filled the G10 rows) filled the row at #783's merge e7abe3ec and named that merge in the G5 gap
# row and here, so the set is empty again.
# REV_S4 step 6b (#799) re-pinned the G3 tool and its test for release A4 (values in the release block
# and the test's pins section only); its pins PR filled those two rows at #799's merge 254175f3 (the new
# TOOL_SHA), so the set is empty again.
# M-D (#875, 30 November) adds the M-D.1 transition-launch observer (observe-transition.sh) and its
# tests, two new G5 files, and adds it to the common G5 tests (test_m5_lab02_observe.py); the combined pins PR after M-D's merge filled the three rows
# at #875's merge 81e50b69, named that merge here and in the G5 gap row, so the set is empty again.
# REV_S5 step 6b (#909) re-pinned the G3 tool and its test for release A5 (values in the release block
# and the test's pins section only); its pins PR filled those two rows at #909's merge 160d0404 (the new
# TOOL_SHA), so the set is empty again.
# CKP-01 updates only the G5 source parity test for the deny table labels.
# The G5 observation test uses the recorded time interval. No payload changed.
# CKP-10 updates only the G5 accounting parity test. The payload remains frozen.
AWAITING_PINS = frozenset({'scripts/lab/test_m5_lab02_observe.py'})
# test_m5_g10_pins.AWAITING, read from its text.
G10_AWAITING = re.search(r'^AWAITING = (True|False)$', (LAB / 'test_m5_g10_pins.py').read_text(), re.M).group(1) == 'True'

ROW = re.compile(r'^\| `(scripts/lab/[^`]+)`(?: \(([^|]*)\))? \| `([^`]+)` \|$', re.M)


def pin_section(text):
    section = text[text.index('## Pins of the committed M5 files'):]
    return section[:section.index('\n## ', 5)]


def pin_rows(text):
    """{path: pin} for every single-file row of the pins table."""
    rows = {}
    for match in ROW.finditer(pin_section(text)):
        path = match.group(1)
        if path in rows:
            raise AssertionError('duplicate pin row: %s' % path)
        rows[path] = match.group(3)
    return rows


def gap_row(text, gap):
    rows = re.findall(r'^\| \*\*%s\*\* \|[^\n]*$' % re.escape(gap), text, re.M)
    if len(rows) != 1:
        raise AssertionError('expected one %s gap row, found %d' % (gap, len(rows)))
    return rows[0]


def check(text, root):
    """Raise AssertionError unless the G11b rows of `text` pin exactly the files under `root`."""
    rows = pin_rows(text)
    missing = sorted(set(G11B_FILES) - set(rows))
    if missing:
        raise AssertionError('G11b pin rows missing: %s' % missing)
    for path in sorted(G11B_FILES):
        value = rows[path]
        if path in AWAITING_PINS:
            if value != PLACEHOLDER:
                raise AssertionError('%s: filled; remove it from AWAITING_PINS in the pins PR' % path)
            continue
        if not re.fullmatch(r'[0-9a-f]{64}', value):
            raise AssertionError('%s: pin is not a full SHA-256: %r' % (path, value))
        actual = hashlib.sha256((root / path).read_bytes()).hexdigest()
        if value != actual:
            raise AssertionError('%s: pin %s != file %s' % (path, value, actual))
    for path, (gap, merge) in sorted(G11B_FILES.items()):
        if path in AWAITING_PINS:
            continue
        row = gap_row(text, gap)
        if 'at `%s` (G11b)' % G11B_MERGE not in row:
            raise AssertionError('%s gap row does not name the G11b merge %s' % (gap, G11B_MERGE))
        if '(merged `%s`' % merge not in row:
            raise AssertionError('%s gap row does not name merge %s for %s' % (gap, merge, path))
    if 'pins at `%s`' % G11B_MERGE not in gap_row(text, 'G11b'):
        raise AssertionError('G11b gap row does not name merge %s' % G11B_MERGE)
    left = [line for line in pin_section(text).splitlines() if PLACEHOLDER in line and line.startswith('| ')
            and not (G10_AWAITING and any(line.startswith('| %s (G10' % name) for name in G10_ROWS))]
    others = [line for line in left if not any(line.startswith('| `%s` ' % path) for path in AWAITING_PINS)]
    if others or len(left) != len(AWAITING_PINS):
        raise AssertionError('placeholders outside AWAITING_PINS: %s' % (others or left))


def committed_files(directory, pattern):
    return sorted(str(p.relative_to(ROOT)) for p in (ROOT / directory).glob(pattern) if p.is_file())


class G11bPins(unittest.TestCase):
    def setUp(self):
        self.text = RUNBOOK.read_text(encoding='utf-8')

    def test_rows_equal_file_bytes(self):
        check(self.text, ROOT)

    def test_directory_rows_cover_every_file(self):
        for directory, pattern in DIRECTORIES.items():
            files = committed_files(directory, pattern)
            self.assertTrue(files, directory)
            self.assertEqual(files, sorted(p for p in G11B_FILES if p.startswith(directory + '/')), directory)
        table = pin_section(self.text)
        self.assertNotIn('`scripts/lab/m5_lab02_install/*.sh`', table)
        self.assertNotIn('`scripts/lab/testdata/m5_chain_fakes/*`', table)

    def row_span(self, path):
        start = re.search(r'^\| `%s`[ ]' % re.escape(path), self.text[self.text.index('## Pins of the committed M5 files'):], re.M).start() \
            + self.text.index('## Pins of the committed M5 files')
        return start, self.text.index('\n', start) + 1

    def test_one_hex_digit_changed_in_any_pin_fails(self):
        rows = pin_rows(self.text)
        for path in sorted(set(G11B_FILES) - AWAITING_PINS):
            value = rows[path]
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

    def test_placeholder_or_missing_row_fails(self):
        rows = pin_rows(self.text)
        for path in sorted(set(G11B_FILES) - AWAITING_PINS):
            start, end = self.row_span(path)
            row = self.text[start:end]
            text = self.text[:start] + row.replace('`%s`' % rows[path], '`%s`' % PLACEHOLDER) + self.text[end:]
            with self.assertRaisesRegex(AssertionError, 'not a full SHA-256', msg=path):
                check(text, ROOT)
            with self.assertRaisesRegex(AssertionError, 'G11b pin rows missing', msg=path):
                check(self.text[:start] + self.text[end:], ROOT)
        # A placeholder anywhere else in the table (here an earlier pin) is refused too.
        survey = rows['scripts/lab/m5_lab02/disk-survey.sh']
        with self.assertRaisesRegex(AssertionError, 'placeholders outside AWAITING_PINS'):
            check(self.text.replace('`%s`' % survey, '`%s`' % PLACEHOLDER), ROOT)
        # And so is any G10 row set back to the placeholder (all six are filled).
        for name in G10_ROWS if not G10_AWAITING else ():
            start = self.text.index('| %s (G10' % name)
            end = self.text.index('\n', start)
            line = self.text[start:end]
            value = re.findall(r'`([0-9a-f]{64})` \|$', line)
            self.assertEqual(len(value), 1, line)
            back = self.text[:start] + line.replace(value[0], PLACEHOLDER) + self.text[end:]
            with self.assertRaisesRegex(AssertionError, 'placeholders outside AWAITING_PINS', msg=name):
                check(back, ROOT)

    def test_wrong_merge_fails(self):
        for gap in sorted({gap for p, (gap, _) in G11B_FILES.items() if p not in AWAITING_PINS}):
            row = gap_row(self.text, gap)
            wrong = row.replace('at `%s` (G11b)' % G11B_MERGE, 'at `deadbeef` (G11b)')
            with self.assertRaisesRegex(AssertionError, '%s gap row does not name the G11b merge' % gap):
                check(self.text.replace(row, wrong), ROOT)
            for merge in sorted({m for p, (g, m) in G11B_FILES.items() if g == gap and m != G11B_MERGE and p not in AWAITING_PINS}):
                wrong = row.replace('(merged `%s`' % merge, '(merged `0123abcd`')
                with self.assertRaisesRegex(AssertionError, 'does not name merge %s' % merge, msg=(gap, merge)):
                    check(self.text.replace(row, wrong), ROOT)
            with self.assertRaisesRegex(AssertionError, 'one %s gap row' % gap):
                check(self.text.replace(row, ''), ROOT)
        row = gap_row(self.text, 'G11b')
        with self.assertRaisesRegex(AssertionError, 'G11b gap row does not name merge'):
            check(self.text.replace(row, row.replace('pins at `%s`' % G11B_MERGE, 'pins at `7dd263e9`')), ROOT)

    def test_awaiting_rows_are_exactly_the_placeholders(self):
        # A filled AWAITING_PINS row (the pins PR forgot this set) and an unlisted placeholder both fail.
        rows = pin_rows(self.text)
        for path in sorted(AWAITING_PINS):
            self.assertEqual(rows[path], PLACEHOLDER, path)
            start, end = self.row_span(path)
            filled = self.text[:start] + self.text[start:end].replace(PLACEHOLDER, '0' * 64) + self.text[end:]
            with self.assertRaisesRegex(AssertionError, 'remove it from AWAITING_PINS', msg=path):
                check(filled, ROOT)

    def test_driver_embedded_pins_equal_the_payload_rows(self):
        # The G14 driver hashes these payloads at preflight against its own constants:
        # once filled they must be exactly the table's rows; while a payload row awaits its
        # pin (AWAITING_PINS), exactly the committed payload's bytes, which its pins PR copies.
        driver = (ROOT / 'scripts/lab/m5_transition_chain.py').read_text()
        rows = pin_rows(self.text)
        for const, path in (('OBSERVE_QUALIFICATION_SHA256', 'scripts/lab/m5_lab02/observe-qualification.sh'),
                            ('DELIVER_SHA256', 'scripts/lab/m5_lab02/deliver.sh')):
            found = re.findall(r"^%s = '([0-9a-f]{64})'$" % const, driver, re.M)
            if path in AWAITING_PINS:
                self.assertEqual(rows[path], PLACEHOLDER, path)
                self.assertEqual(found, [hashlib.sha256((ROOT / path).read_bytes()).hexdigest()], const)
            else:
                self.assertEqual(found, [rows[path]], const)

    def test_a_changed_file_byte_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for path in G11B_FILES:
                (root / path).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(str(ROOT / path), str(root / path))
            check(self.text, root)
            for path in sorted(set(G11B_FILES) - AWAITING_PINS):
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
