#!/usr/bin/env python3
"""The M1 follow-on pin rows equal the committed bytes.

docs/runbooks/m1-follow-on-release-n.md, "Pins of the M1 follow-on files": each
listed file has exactly one row. While AWAITING is true (this PR, or a later
change before its pins PR) every row must be `<pinned at merge>`, so nothing is
sent before the pins PR fills them with the SHA-256 of each file and sets
AWAITING to false. scripts/lab/m1_followon holds exactly the pinned files.

The test is its own file so that pinning changes no pinned file.
Python 3.9, standard library only; run with `python3 -I`.
"""
import hashlib
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

LAB = Path(__file__).resolve().parent
ROOT = LAB.parents[1]
RUNBOOK = ROOT / 'docs/runbooks/m1-follow-on-release-n.md'
AWAITING = False
PLACEHOLDER = '<pinned at merge>'
HEADING = '## Pins of the M1 follow-on files'
PINNED = ('scripts/lab/m1_followon/m1f-restart.sh', 'scripts/lab/m1_followon/m1f-installer-negative.sh',
          'scripts/lab/m1_followon/m1f-revoked.sh', 'scripts/lab/m1_followon/m1f_live.py', 'scripts/lab/test_m1_followon.py')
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
    directory = root / 'scripts/lab/m1_followon'
    found = sorted(p.name for p in directory.iterdir() if p.name != '__pycache__')
    if found != sorted(Path(p).name for p in PINNED if p.startswith('scripts/lab/m1_followon/')):
        raise AssertionError('M1 follow-on directory differs from the publication table')
    if awaiting:
        if set(r.values()) != {PLACEHOLDER}:
            raise AssertionError('AWAITING: every M1 follow-on row must be the placeholder until the pins PR')
        return
    for path in PINNED:
        if not re.fullmatch(r'[0-9a-f]{64}', r[path]):
            raise AssertionError('%s: pin is not a full SHA-256: %r' % (path, r[path]))
        actual = hashlib.sha256((root / path).read_bytes()).hexdigest()
        if r[path] != actual:
            raise AssertionError('%s: pin %s != file %s' % (path, r[path], actual))


def require_published(text, root, awaiting=AWAITING):
    """Check P-PINS bytes. The coordinator verifies merge ancestry separately."""
    if awaiting is not False:
        raise AssertionError('M1 follow-on pins still awaiting publication')
    check(text, root, awaiting=False)


class M1FollowOnPins(unittest.TestCase):
    def setUp(self):
        self.text = RUNBOOK.read_text(encoding='utf-8')

    def test_rows_equal_file_bytes(self):
        if AWAITING:
            check(self.text, ROOT)
        else:
            require_published(self.text, ROOT)

    def test_require_published_refuses_pending_pins(self):
        with self.assertRaisesRegex(AssertionError, 'awaiting publication'):
            require_published(self.text, ROOT, awaiting=True)
        table = section(self.text)
        placeholders = re.sub(r'`[0-9a-f]{64}`', '`%s`' % PLACEHOLDER, table)
        pending = self.text.replace(table, placeholders)
        check(pending, ROOT, awaiting=True)
        with self.assertRaisesRegex(AssertionError, 'not a full SHA-256'):
            require_published(pending, ROOT, awaiting=False)

    def test_a_filled_row_while_awaiting_or_a_changed_byte_fails(self):
        if AWAITING:
            for path in PINNED:
                start = self.text.index('| `%s`' % path, self.text.index('\n' + HEADING + '\n'))
                end = self.text.index('\n', start)
                bad = self.text[:start] + self.text[start:end].replace('`%s`' % PLACEHOLDER, '`%s`' % ('a' * 64)) + self.text[end:]
                self.assertNotEqual(bad, self.text)
                with self.assertRaises(AssertionError, msg=path):
                    check(bad, ROOT)
            filled = self.text
            for path in PINNED:
                digest = hashlib.sha256((ROOT / path).read_bytes()).hexdigest()
                start = filled.index('| `%s`' % path, filled.index('\n' + HEADING + '\n'))
                end = filled.index('\n', start)
                filled = filled[:start] + filled[start:end].replace('`%s`' % PLACEHOLDER, '`%s`' % digest) + filled[end:]
            require_published(filled, ROOT, awaiting=False)
            return
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            for p in PINNED:
                (tmp / p).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(str(ROOT / p), str(tmp / p))
            require_published(self.text, tmp)
            extra = tmp / 'scripts/lab/m1_followon/extra.sh'
            extra.touch()
            with self.assertRaisesRegex(AssertionError, 'directory differs'):
                require_published(self.text, tmp)
            extra.unlink()
            for p in PINNED:
                b = (ROOT / p).read_bytes()
                (tmp / p).write_bytes(b + b'\n')
                with self.assertRaises(AssertionError, msg=p):
                    require_published(self.text, tmp)
                (tmp / p).write_bytes(b)

    def test_a_missing_or_extra_row_fails(self):
        start = self.text.index('| `scripts/lab/test_m1_followon.py`', self.text.index('\n' + HEADING + '\n'))
        end = self.text.index('\n', start) + 1
        with self.assertRaises(AssertionError):
            rows(self.text[:start] + self.text[end:])
        with self.assertRaises(AssertionError):
            rows(self.text[:end] + '| `scripts/lab/m1_followon/extra.sh` (x) | `%s` |\n' % PLACEHOLDER + self.text[end:])
        with self.assertRaises(AssertionError):
            rows(self.text[:end] + self.text[start:end] + self.text[end:])


if __name__ == '__main__':
    if sys.argv[1:] == ['--require-published']:
        try:
            require_published(RUNBOOK.read_text(encoding='utf-8'), ROOT)
        except (AssertionError, OSError) as exc:
            sys.exit(str(exc))
        print('M1 follow-on publication bytes match. Verify merge ancestry separately.')
    else:
        unittest.main()
