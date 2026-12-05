#!/usr/bin/env python3
"""The six G10 rows of the M5 runbook's pins table equal the committed bytes.

The next r4 window (W6: the W2⁗ install's teardown, REV_S5 step 9's
InstallM520261204, whose payloads the r4 pin PR after W5⁗ moved to its
stage) stages the r4 binary and sends the two teardown payloads to lab02
against these pins:

- the binary row is the r4 binary built twice from #939's merge (M.1) and equals
  the one `TEARDOWN_SHA` both payloads embed;
- the staged vmctl row (since the W6 resume after the M.3 drain refusal) is
  `vmctl` built twice from the same merge as r4 and equals the one `VMCTL_SHA`
  both payloads embed; r4's step 03 runs it instead of lab02's installed
  release A5 vmctl;
- the four file rows equal the SHA-256 of the files in this checkout:
  `teardown-stage.sh` and `teardown-run.sh` as this pins PR leaves them, with
  `TEARDOWN_SHA` filled; `teardown-observe.sh` and the payload tests as merged;
- the G10 gap row and the fill lines (the W6 resume subsection) name the merge
  and both binaries;
- `teardown-stage.sh`'s `SUPERSEDED_SHA` (what `WHAT=replace` may remove) names
  exactly the binaries earlier pins staged, and never the current pin, and
  `SUPERSEDED_VMCTL_SHA` likewise for the staged vmctl.

While AWAITING is true (a merged r4 change whose pins PR has not merged yet,
such as the abandon special-file revision after the 22 November M-A refusal),
all six rows and both payloads' `TEARDOWN_SHA` and `VMCTL_SHA` must be `<pinned at merge>`:
no window stages r4 until its pins PR fills them, sets AWAITING to false and
names the new merge and binary below.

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

# The r4 revision after the M-A refusal (stopped Firecracker jail special
# files, verified-in-place guest images, the collected node unit, WHAT=replace)
# was pinned by its pins PR at #550's merge. The M-B revision (the W5 abandon
# shape w5-i2 of the W2′ install, and the payloads moved to its
# m5-teardown-20261122 stage and anchors) set it true again until its own pins
# PR, which built the binary twice from #585's merge and filled the five rows.
# The M-B attempt-3 revision (#607, the w5-i2 dead node form) set it true
# again until its own pins PR, which built the binary twice from #607's merge
# and filled the five rows. REV_S3 step 9 (CurrentM5 = InstallM520261127, the
# W2″ install) changed the r4 binary, so it set this true again, and the M-C
# revision (#788, the w3pp-e4 abandon shape) kept it true; their one pins PR
# built the binary twice from #788's merge (which carries #783) and filled the
# five rows. The M-C r4 revision after the M-C r2 refusal (the live VMM's
# held-network forwarding exemption) sets it true again until its own pins PR
# builds the binary twice from its merge; it was never pinned. The M-C
# post-reset route (#810, the w3pp-e4-cold abandon shape) kept it true; its
# pins PR built the binary twice from #810's merge and filled the five rows.
# The accepted-boot revision of the post-reset route (the w3pp-e4-cold boot
# taken as the coordinator's recorded acceptance, after the lab host's second
# power loss ended a185ab02…) sets it true again until its own pins PR builds
# the binary twice from its merge; that pins PR built it twice from #814's
# merge and filled the five rows. The accept-loss revision of the post-reset
# route (MC-R r2's plan refused the lab XFS log on 29 November; the user's
# reviewed decision of 30 November accepts losing the lab image, so r4
# removes it unattached, and the loop release checks wait for the kernel's
# detach) sets it true again until its own pins PR builds the binary twice
# from its merge; that pins PR built it twice from #816's merge and filled the
# five rows. The post-reboot revision of the accept-loss route (MC-R r3's plan
# refused at sshd -t on 30 November: /run/sshd is tmpfs and ssh.service never
# ran on the accepted boot, so r4 re-creates it as route-account did and
# leaves a stopped ssh.service unreloaded) sets it true again until its own
# pins PR builds the binary twice from its merge; that pins PR built it twice
# from #820's merge and filled the five rows. REV_S4 step 9 (CurrentM5 =
# InstallM520261130, the W2‴ install's success-path binding, with r4's
# found-/run/sshd route-account shape) changes the r4 binary, so it sets this
# true again until its own pins PR builds the binary twice from its merge. M-D
# (#875, the w5ppp-i5 abandon shape) kept it true; their one combined pins PR
# built the binary twice from #875's merge (which carries #840) and filled the
# five rows. M-D (1 December) revoked the node and then stopped at M-D.4:
# that binary (dd5c5150…) refused its own w5ppp-i5 plan at argument parsing
# ('plan requires --accepted-boot-id'). The r4 argument fix (the accepted-boot
# pair required only for a post-reset abandon shape) sets this true again
# until its own pins PR builds the binary twice from its merge, adds
# dd5c5150… to SUPERSEDED (the M-D stage holds it; WHAT=replace removes it)
# and fills the five rows. That pins PR built it twice from #885's merge,
# added dd5c5150… to SUPERSEDED and filled the five rows. REV_S5 step 9
# (CurrentM5 = InstallM520261204, the W2⁗ install's success-path binding, and
# the N1 console tail archived and removed) changes the r4 binary, so it sets
# this true again until its own pins PR builds the binary twice from its
# merge; SUPERSEDED stays as it is. That pins PR built it twice from #921's
# merge and filled the five rows, with SUPERSEDED unchanged. The W6 r4 pin PR
# (REV_S5 step 13: the W3⁗-W5⁗ values filled, nothing pending, c1613882…
# retired, and the payloads moved to the W2⁗ stage m5-teardown-20261204, its
# anchors and boot 629495c4…, with no abandon shape) changes the r4 binary and
# both payloads, so it sets this true again until its own pins PR builds the
# binary twice from its merge; SUPERSEDED stays as it is (98b519cc… was never
# staged, and the new stage never held a binary). That pins PR built it twice
# from #927's merge and filled the five rows, with SUPERSEDED unchanged. W6
# stopped at M.3 (#935: the transition-cleaned drain verifier refused the
# published typed pin, #937); the W6 resume revision (r4 runs step 03 with a
# vmctl built from the same merge and staged beside it: VMCTL_SHA and the
# sixth row) changes the r4 binary and both payloads, so it sets this true
# again until its own pins PR builds both binaries twice from its merge, fills
# the six rows and both pins, and adds 5146d79a… to SUPERSEDED (W6's M.2
# staged it on the W2⁗ stage; MUST_SUPERSEDE). That pins PR built both
# binaries twice from #939's merge, filled the six rows and both pins, and
# added 5146d79a… to SUPERSEDED. A later r4 change sets this true again until
# its own pins PR.
AWAITING = False
PLACEHOLDER = '<pinned at merge>'
G10_MERGE = 'bb364532'  # #939's merge: r4 and the staged vmctl are built from it (M.1)
TEARDOWN_SHA = 'ba8a55d6c37aeb4087bcd712646df9ad6780d42171be5030d4f9cc21a2ee9b63'
# The staged step-03 vmctl, built twice from the same merge.
VMCTL_SHA = '512132de0e84293a2f883108604619e0666d46202c25e8c20fed8467af43065c'
# The r4 binaries a pins PR must list in SUPERSEDED because a window staged
# them on the current stage: W6's M.2 staged 5146d79a… on 4 December, and
# the resumed M.2's WHAT=replace removes it.
MUST_SUPERSEDE = ('5146d79a9a9515096822c92d07ae1304c3b3f8e9ed3d4798f6b8f0084957ff5f',)
# The step-03 vmctl binaries WHAT=replace may remove: none was ever staged.
SUPERSEDED_VMCTL = ()
# The r4 binaries earlier pins staged, or pinned for staging, that
# WHAT=replace may remove from the current stage: #788's merge 522e1e30's,
# left staged by the refused 28 November M-C r2 attempt, and #810's merge
# 6af00a44's (pinned by #812 for the first post-reset route, whose window never
# sent), and #814's merge c2bafee3's (pinned by #815 for the accepted-boot
# route; MC-R r2's MC-R.3 staged it), and #816's merge 5f53623f's (pinned by
# #818 for the accept-loss route; MC-R r3's MC-R.3 staged it, and the stage
# holds it). M-A's 1dc47bd4… was on another stage. #820's merge d3f761a2's
# 49f6cfa3… (the M-C binary MC-R r4 applied) stays out, as #840 kept it: M-D's
# stage m5-teardown-20261130 never held it. #875's merge 81e50b69's
# dd5c5150… (pinned by #878 for M-D; M-D.3 staged it on 1 December and its
# plan refused at argument parsing at M-D.4, and the stage holds it):
# M-D.3′'s WHAT=replace removes it. #885's merge 48b5191f's 58a3b7f3… (M-D
# applied it from that stage) stays out, as REV_S5 step 9 keeps it: a used
# stage is never restaged. #921's merge cb9dcfa7's 98b519cc… (pinned by #926)
# stays out, as REV_S5 step 13 keeps it: it was never staged. #927's merge
# 56c0699c's 5146d79a… (pinned by #933; W6's M.2 staged it on the W2⁗ stage
# m5-teardown-20261204 on 4 December and its plan refused at M.3): the
# resumed M.2's WHAT=replace removes it.
SUPERSEDED = ('3b1c5a40354f98a36adcb3a9792b025bc582c5b9a481c88e210407ee8cf7a34d',
              '853f12d1bf03726d5749544470a50339f97a5c2652e739645f6676caeaeadc40',
              'bc5c119c3d3404d4f966fd8e6ce4245bc8557794a67a480e800dd807167d4114',
              '2d7f3050ff0e51a17be7fe423609536069b391e35f10b9a74ea873f2403c423f',
              'dd5c5150bdc27c2e4c75a1fd621037d8a83f5389288b91ac7a02f5c2539bd3bd',
              '5146d79a9a9515096822c92d07ae1304c3b3f8e9ed3d4798f6b8f0084957ff5f')
BINARY_ROW = 'teardown r4 binary `lab-m5-teardown`'
VMCTL_ROW = 'staged step-03 vmctl `vmctl`'
BINARY_ROWS = (BINARY_ROW, VMCTL_ROW)
FILES = ('scripts/lab/m5_lab02/teardown-stage.sh', 'scripts/lab/m5_lab02/teardown-run.sh',
         'scripts/lab/m5_lab02/teardown-observe.sh', 'scripts/lab/test_m5_lab02_teardown.py')
PAYLOADS = FILES[:2]


def pin_section(text):
    section = text[text.index('## Pins of the committed M5 files'):]
    return section[:section.index('\n## ', 5)]


def g10_rows(text):
    """{name: value} of the six G10 rows (the binaries' rows keyed by BINARY_ROW and VMCTL_ROW)."""
    rows = {}
    for line in pin_section(text).splitlines():
        for name in BINARY_ROWS + tuple('`%s`' % p for p in FILES):
            if line.startswith('| %s (G10' % name):
                found = re.findall(r'^\| [^|]* \| `([^`]+)` \|$', line)
                if len(found) != 1 or name in rows:
                    raise AssertionError('malformed or duplicate G10 row: %s' % line)
                rows[name] = found[0]
    if len(rows) != 6:
        raise AssertionError('expected six G10 rows, found %s' % sorted(rows))
    return rows


def embedded(root, path, var='TEARDOWN_SHA'):
    found = re.findall(r"^%s='([^'\n]*)'$" % var, (root / path).read_text(), re.M)
    if len(found) != 1:
        raise AssertionError('%s: expected one %s, found %s' % (path, var, found))
    return found[0]


def superseded(root, var='SUPERSEDED_SHA'):
    found = re.findall(r"^%s='([^'\n]*)'$" % var, (root / PAYLOADS[0]).read_text(), re.M)
    if len(found) != 1:
        raise AssertionError('%s: expected one %s, found %s' % (PAYLOADS[0], var, found))
    return tuple(found[0].split(' ')) if found[0] else ()


def check_awaiting(text, root):
    """Raise AssertionError unless every G10 row and both payload pins are the placeholder."""
    rows = g10_rows(text)
    for name, value in sorted(rows.items()):
        if value != PLACEHOLDER:
            raise AssertionError('%s: filled while AWAITING; the pins PR sets AWAITING false' % name)
    for path in PAYLOADS:
        for var in ('TEARDOWN_SHA', 'VMCTL_SHA'):
            if embedded(root, path, var) != PLACEHOLDER:
                raise AssertionError('%s: %s filled while AWAITING' % (path, var))


def check(text, root):
    """Raise AssertionError unless the G10 rows of `text` pin exactly the files under `root`."""
    if AWAITING:
        return check_awaiting(text, root)
    rows = g10_rows(text)
    for name, value in sorted(rows.items()):
        if not re.fullmatch(r'[0-9a-f]{64}', value):
            raise AssertionError('%s: pin is not a full SHA-256: %r' % (name, value))
    if rows[BINARY_ROW] != TEARDOWN_SHA:
        raise AssertionError('binary row %s is not the reviewed build %s' % (rows[BINARY_ROW], TEARDOWN_SHA))
    if rows[VMCTL_ROW] != VMCTL_SHA or VMCTL_SHA == TEARDOWN_SHA:
        raise AssertionError('vmctl row %s is not the reviewed build %s' % (rows[VMCTL_ROW], VMCTL_SHA))
    for path in PAYLOADS:
        if embedded(root, path) != rows[BINARY_ROW]:
            raise AssertionError('%s: TEARDOWN_SHA differs from the binary row' % path)
        if embedded(root, path, 'VMCTL_SHA') != rows[VMCTL_ROW]:
            raise AssertionError('%s: VMCTL_SHA differs from the vmctl row' % path)
    for path in FILES:
        actual = hashlib.sha256((root / path).read_bytes()).hexdigest()
        if rows['`%s`' % path] != actual:
            raise AssertionError('%s: pin %s != file %s' % (path, rows['`%s`' % path], actual))
    if superseded(root) != SUPERSEDED:
        raise AssertionError('SUPERSEDED_SHA %s is not exactly the earlier staged pins %s' % (superseded(root), SUPERSEDED))
    if rows[BINARY_ROW] in SUPERSEDED or TEARDOWN_SHA in SUPERSEDED:
        raise AssertionError('SUPERSEDED_SHA names the current pin: WHAT=replace could remove it')
    for sha in MUST_SUPERSEDE:
        if sha not in SUPERSEDED:
            raise AssertionError('SUPERSEDED_SHA lacks %s…, which a window staged on this stage' % sha[:8])
    if superseded(root, 'SUPERSEDED_VMCTL_SHA') != SUPERSEDED_VMCTL:
        raise AssertionError('SUPERSEDED_VMCTL_SHA %s is not exactly the earlier staged vmctl pins %s' % (superseded(root, 'SUPERSEDED_VMCTL_SHA'), SUPERSEDED_VMCTL))
    if rows[VMCTL_ROW] in SUPERSEDED_VMCTL:
        raise AssertionError('SUPERSEDED_VMCTL_SHA names the current pin: WHAT=replace could remove it')
    gap = re.findall(r'^\| \*\*G10\*\* \|[^\n]*$', text, re.M)
    if len(gap) != 1 or 'filled at `%s`' % G10_MERGE not in gap[0] or '`%s…`' % TEARDOWN_SHA[:8] not in gap[0]:
        raise AssertionError('the G10 gap row does not name the merge %s and the binary' % G10_MERGE)
    if 'merge `%s`:** `TEARDOWN_SHA`\n   `%s`' % (G10_MERGE, TEARDOWN_SHA) not in text:
        raise AssertionError('the runbook does not record the fill from %s' % G10_MERGE)
    if '`VMCTL_SHA`\n   `%s`' % VMCTL_SHA not in text:
        raise AssertionError('the runbook does not record the vmctl fill from %s' % G10_MERGE)


class G10Pins(unittest.TestCase):
    def setUp(self):
        self.text = RUNBOOK.read_text()
        if AWAITING and self._testMethodName not in ('test_rows_equal_the_committed_bytes', 'test_awaiting_refuses_a_filled_pin'):
            self.skipTest('G10 pins awaiting their pins PR')

    def test_awaiting_refuses_a_filled_pin(self):
        if not AWAITING:
            self.skipTest('pinned')
        for name in g10_rows(self.text):
            start = self.text.index('| %s (G10' % name)
            end = self.text.index('\n', start)
            filled = self.text[:start] + self.text[start:end].replace(PLACEHOLDER, '0' * 64) + self.text[end:]
            with self.assertRaisesRegex(AssertionError, 'filled while AWAITING', msg=name):
                check(filled, ROOT)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for path in FILES:
                (root / path).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(str(ROOT / path), str(root / path))
            check(self.text, root)
            for path in PAYLOADS:
                target = root / path
                original = target.read_bytes()
                for var in ('TEARDOWN_SHA', 'VMCTL_SHA'):
                    line = "%s='%s'" % (var, PLACEHOLDER)
                    target.write_bytes(original.replace(line.encode(), ("%s='%s'" % (var, '0' * 64)).encode()))
                    with self.assertRaisesRegex(AssertionError, '%s filled while AWAITING' % var, msg=(path, var)):
                        check(self.text, root)
                target.write_bytes(original)

    def test_rows_equal_the_committed_bytes(self):
        check(self.text, ROOT)

    def test_one_digit_fails(self):
        rows = g10_rows(self.text)
        for name, value in sorted(rows.items()):
            for i in (0, 31, 63):
                wrong = value[:i] + ('0' if value[i] != '0' else '1') + value[i + 1:]
                with self.assertRaises(AssertionError, msg=(name, i)):
                    check(self.text.replace('`%s` |' % value, '`%s` |' % wrong), ROOT)

    def test_placeholder_or_missing_row_fails(self):
        rows = g10_rows(self.text)
        for name, value in sorted(rows.items()):
            with self.assertRaisesRegex(AssertionError, 'not a full SHA-256', msg=name):
                check(self.text.replace('`%s` |' % value, '`<pinned at merge>` |'), ROOT)
            start = self.text.index('| %s (G10' % name)
            end = self.text.index('\n', start) + 1
            with self.assertRaisesRegex(AssertionError, 'expected six G10 rows', msg=name):
                check(self.text[:start] + self.text[end:], ROOT)

    def test_wrong_merge_fails(self):
        gap = re.findall(r'^\| \*\*G10\*\* \|[^\n]*$', self.text, re.M)[0]
        with self.assertRaisesRegex(AssertionError, 'G10 gap row'):
            check(self.text.replace(gap, gap.replace('filled at `%s`' % G10_MERGE, 'filled at `21ef7ca9`')), ROOT)
        with self.assertRaisesRegex(AssertionError, 'does not record the fill'):
            check(self.text.replace('merge `%s`:** `TEARDOWN_SHA`' % G10_MERGE, 'merge `0123abcd`:** `TEARDOWN_SHA`'), ROOT)

    def test_a_changed_byte_or_embedded_pin_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for path in FILES:
                (root / path).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(str(ROOT / path), str(root / path))
            check(self.text, root)
            for path in FILES:
                target = root / path
                original = target.read_bytes()
                for offset in (0, len(original) // 2, len(original) - 1):
                    data = bytearray(original)
                    data[offset] ^= 0x01
                    target.write_bytes(bytes(data))
                    with self.assertRaises(AssertionError, msg=(path, offset)):
                        check(self.text, root)
                target.write_bytes(original)
            # SUPERSEDED_SHA widened, changed, or naming the current pin fails,
            # even with the stage row re-pinned to the edited bytes.
            target = root / PAYLOADS[0]
            original = target.read_bytes()
            line = ("SUPERSEDED_SHA='%s'" % ' '.join(SUPERSEDED)).encode()
            for wrong in (' '.join(SUPERSEDED + ('f' * 64,)), 'f' * 64, ' '.join(SUPERSEDED + (TEARDOWN_SHA,)), TEARDOWN_SHA):
                target.write_bytes(original.replace(line, ("SUPERSEDED_SHA='%s'" % wrong).encode()))
                text = self.text.replace(hashlib.sha256(original).hexdigest(), hashlib.sha256(target.read_bytes()).hexdigest())
                with self.assertRaisesRegex(AssertionError, 'SUPERSEDED_SHA', msg=wrong):
                    check(text, root)
            target.write_bytes(original)
            # One payload's TEARDOWN_SHA re-pinned (its own row updated to match) still fails.
            for path in PAYLOADS:
                target = root / path
                original = target.read_bytes()
                target.write_bytes(original.replace(TEARDOWN_SHA.encode(), ('0' * 64).encode()))
                text = self.text.replace(hashlib.sha256(original).hexdigest(), hashlib.sha256(target.read_bytes()).hexdigest())
                with self.assertRaisesRegex(AssertionError, 'TEARDOWN_SHA differs', msg=path):
                    check(text, root)
                target.write_bytes(original)
            # The same for one payload's VMCTL_SHA (the staged step-03 vmctl).
            for path in PAYLOADS:
                target = root / path
                original = target.read_bytes()
                target.write_bytes(original.replace(("VMCTL_SHA='%s'" % VMCTL_SHA).encode(), ("VMCTL_SHA='%s'" % ('0' * 64)).encode()))
                text = self.text.replace(hashlib.sha256(original).hexdigest(), hashlib.sha256(target.read_bytes()).hexdigest())
                with self.assertRaisesRegex(AssertionError, 'VMCTL_SHA differs', msg=path):
                    check(text, root)
                target.write_bytes(original)
            check(self.text, root)


if __name__ == '__main__':
    unittest.main()
