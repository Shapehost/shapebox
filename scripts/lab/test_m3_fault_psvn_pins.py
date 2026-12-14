#!/usr/bin/env python3
"""The pin rows of the M3 fault-matrix P1/S1/V1/N1 drivers and the M3-05 readback driver.

docs/runbooks/m3-fault-drivers-p1-s1-v1-n1.md "Pins" and
docs/runbooks/m3-05-offline-snapshot-readback.md "Pins":

- For each runbook in AWAITING, every row in that runbook is
  `<pinned at merge>`: nothing may be sent to a lab host. The pins PR after the
  merge fills each row with the merged file's SHA-256 and removes that
  runbook from AWAITING; from then on every row must equal the file in this checkout.
- Each listed file has exactly one row, and scripts/lab/m3_fault_psvn holds
  exactly the pinned payloads.

The test is its own file so that pinning changes no pinned file.
Python 3.9, standard library only; run with `python3 -I`.
"""
import hashlib
import re
import unittest
from pathlib import Path

LAB = Path(__file__).resolve().parent
ROOT = LAB.parents[1]
AWAITING = {'docs/runbooks/m3-05-offline-snapshot-readback.md'}
PLACEHOLDER = '<pinned at merge>'
SECTIONS = {
    'docs/runbooks/m3-fault-drivers-p1-s1-v1-n1.md': ('## Pins', (
        'scripts/lab/m3_fault_psvn/p1-guest-parser.sh', 'scripts/lab/m3_fault_psvn/n1-node-partition.sh',
        'scripts/lab/faultclient/faultclient.go', 'scripts/lab/terminal-stress-client/main.go',
        'scripts/lab/previewhostile/previewhostile.go', 'scripts/lab/preview-hostile-fixture/main.go',
        'scripts/lab/preview-hostile-client/main.go', 'scripts/lab/test_m3_fault_psvn_payloads.py')),
    'docs/runbooks/m3-05-offline-snapshot-readback.md': ('## Pins', (
        'scripts/lab/m3_05_snapshot_readback.py', 'scripts/lab/test_m3_05_snapshot_readback.py')),
}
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


def check(text, heading, expected, root, awaiting):
    for path, pin in rows(text, heading, expected).items():
        if awaiting:
            if pin != PLACEHOLDER:
                raise AssertionError('%s: AWAITING, but the row is %r' % (path, pin))
            if not (root / path).is_file():
                raise AssertionError('%s: missing' % path)
            continue
        if not re.fullmatch(r'[0-9a-f]{64}', pin):
            raise AssertionError('%s: pin is not a full SHA-256: %r' % (path, pin))
        actual = hashlib.sha256((root / path).read_bytes()).hexdigest()
        if pin != actual:
            raise AssertionError('%s: pin %s != file %s' % (path, pin, actual))


class Pins(unittest.TestCase):
    def test_rows(self):
        self.assertLessEqual(AWAITING, SECTIONS.keys())
        for doc, (heading, expected) in SECTIONS.items():
            check((ROOT / doc).read_text(encoding='utf-8'), heading, expected, ROOT, doc in AWAITING)

    def test_the_payload_directory_holds_exactly_the_pinned_payloads(self):
        pinned = {p for _, files in SECTIONS.values() for p in files if p.startswith('scripts/lab/m3_fault_psvn/')}
        found = {'scripts/lab/m3_fault_psvn/' + p.name for p in (ROOT / 'scripts/lab/m3_fault_psvn').iterdir()}
        self.assertEqual(found, pinned)

    def test_the_checks_refuse_what_they_must(self):
        for doc, (heading, expected) in SECTIONS.items():
            text = (ROOT / doc).read_text(encoding='utf-8')
            sec = section(text, heading)
            first = next(l for l in sec.splitlines() if l.startswith('| `scripts/'))
            path = ROW.match(first).group(1)
            real = hashlib.sha256((ROOT / path).read_bytes()).hexdigest()
            filled = text
            for p in expected:
                line = next(l for l in sec.splitlines() if l.startswith('| `%s`' % p))
                filled = filled.replace(line, line.replace(PLACEHOLDER, hashlib.sha256((ROOT / p).read_bytes()).hexdigest()))
            # Filled rows pass only when not awaiting; placeholders pass only while awaiting.
            check(filled, heading, expected, ROOT, False)
            with self.assertRaises(AssertionError):
                check(filled, heading, expected, ROOT, True)
            with self.assertRaises(AssertionError):
                check(text.replace(first, first.replace(PLACEHOLDER, real)), heading, expected, ROOT, True)
            if PLACEHOLDER in text:
                with self.assertRaises(AssertionError):
                    check(text, heading, expected, ROOT, False)
            wrong = real[:-1] + ('0' if real[-1] != '0' else '1')
            for bad in (real.upper(), wrong):
                line = next(l for l in filled.splitlines() if l.startswith('| `%s`' % path))
                with self.assertRaises(AssertionError):
                    check(filled.replace(line, line.replace(real, bad)), heading, expected, ROOT, False)
            with self.assertRaises(AssertionError):
                rows(text.replace(first + '\n', ''), heading, expected)
            with self.assertRaises(AssertionError):
                rows(text.replace(first + '\n', first + '\n' + first + '\n'), heading, expected)
            with self.assertRaises(AssertionError):
                rows(text.replace(first + '\n', first + '\n| `scripts/lab/extra.sh` (x) | `%s` |\n' % PLACEHOLDER), heading, expected)


if __name__ == '__main__':
    unittest.main()
