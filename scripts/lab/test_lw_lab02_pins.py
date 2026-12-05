#!/usr/bin/env python3
"""The LW4, LW6 and LW7 payload pin rows equal the committed bytes.

docs/runbooks/lw4-create-family-kills.md "Pins of the LW4 payloads",
docs/runbooks/lw6-hostile-guest-network.md "Pins of the LW6 payloads" and
docs/runbooks/lw7-oom-drill.md "Pins of the LW7 payloads": each row equals
the SHA-256 of the file in this checkout, each listed file has exactly one row,
and scripts/lab/lw_lab02 holds exactly the pinned payloads (plus README.md).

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
TESTS = 'scripts/lab/test_lw_lab02_payloads.py'
SECTIONS = {
    'docs/runbooks/lw6-hostile-guest-network.md': ('## Pins of the LW6 payloads',
                                                   ('scripts/lab/lw_lab02/lw6-net-observe.sh', TESTS)),
    'docs/runbooks/lw7-oom-drill.md': ('## Pins of the LW7 payloads',
                                       ('scripts/lab/lw_lab02/lw7-observe.sh', 'scripts/lab/lw_lab02/lw7-memory-max.sh',
                                        'scripts/lab/lw_lab02/lw7-cp-vmm-exit.sh', 'scripts/lab/lw_lab02/lw7_guest_fill.py', TESTS)),
    'docs/runbooks/lw4-create-family-kills.md': ('## Pins of the LW4 payloads',
                                                 ('scripts/lab/lw_lab02/lw4-mem-balloon.sh', 'scripts/lab/lw_lab02/lw4-ops10-observe.sh',
                                                  'scripts/lab/test_lw_lab02_lw4.py')),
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


def check(text, heading, expected, root):
    for path, pin in rows(text, heading, expected).items():
        if not re.fullmatch(r'[0-9a-f]{64}', pin):
            raise AssertionError('%s: pin is not a full SHA-256: %r' % (path, pin))
        actual = hashlib.sha256((root / path).read_bytes()).hexdigest()
        if pin != actual:
            raise AssertionError('%s: pin %s != file %s' % (path, pin, actual))


class Pins(unittest.TestCase):
    def test_rows_equal_file_bytes(self):
        for doc, (heading, expected) in SECTIONS.items():
            check((ROOT / doc).read_text(encoding='utf-8'), heading, expected, ROOT)

    def test_the_directory_holds_exactly_the_pinned_payloads(self):
        pinned = {p for _, files in SECTIONS.values() for p in files if p.startswith('scripts/lab/lw_lab02/')}
        found = {'scripts/lab/lw_lab02/' + p.name for p in (ROOT / 'scripts/lab/lw_lab02').iterdir()} - {'scripts/lab/lw_lab02/README.md'}
        self.assertEqual(found, pinned)

    def test_a_changed_byte_a_placeholder_or_a_bad_row_fails(self):
        for doc, (heading, expected) in SECTIONS.items():
            text = (ROOT / doc).read_text(encoding='utf-8')
            with tempfile.TemporaryDirectory() as d:
                tmp = Path(d)
                for p in expected:
                    (tmp / p).parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(str(ROOT / p), str(tmp / p))
                check(text, heading, expected, tmp)
                for p in expected:
                    b = (ROOT / p).read_bytes()
                    (tmp / p).write_bytes(b[:-1] + bytes([b[-1] ^ 1]))
                    with self.assertRaises(AssertionError, msg=p):
                        check(text, heading, expected, tmp)
                    (tmp / p).write_bytes(b)
            sec = section(text, heading)
            first = next(l for l in sec.splitlines() if l.startswith('| `scripts/'))
            pin = ROW.match(first).group(2)
            for bad in (first.replace(pin, '<pinned at merge>'), first.replace(pin, pin[:-1] + ('0' if pin[-1] != '0' else '1')),
                        first.replace(pin, pin.upper())):
                with self.assertRaises(AssertionError, msg=bad):
                    check(text.replace(first, bad), heading, expected, ROOT)
            with self.assertRaises(AssertionError):
                rows(text.replace(first + '\n', ''), heading, expected)
            with self.assertRaises(AssertionError):
                rows(text.replace(first + '\n', first + '\n' + first + '\n'), heading, expected)
            with self.assertRaises(AssertionError):
                rows(text.replace(first + '\n', first + '\n| `scripts/lab/lw_lab02/extra.sh` (x) | `%s` |\n' % pin), heading, expected)
            with self.assertRaises(AssertionError):
                section(text + '\n' + heading + '\n', heading)


if __name__ == '__main__':
    unittest.main()
