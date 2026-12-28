#!/usr/bin/env python3
"""The release-N install pin rows (docs/runbooks/release-n-lab02-install-tooling.md,
"Pins of the release-N install files") and their consistency with the existing pins.

- While AWAITING is true (this PR and any later change before the pins PR), every
  row is `<pinned at merge>` and the tool's release-N pins are unfilled, so the tool
  refuses every mutating step. The pins PR fills the rows from the merge and sets
  AWAITING to false; then every row must equal the file's SHA-256 and no release pin
  may be a placeholder.
- The payload directory holds exactly the listed payloads.
- Existing pins are not changed: G3 and its payloads equal their M5 rows; the unit
  and sysusers pins agree across G3, the new tool and the B.1 helper; the new
  tool's forbidden lists cover every M5 release the M5 runbook names (A and B of
  each pair) and G3's candidates.

The test is its own file so that pinning does not change a pinned file.
Python 3.9, standard library only; run with `python3 -I`.
"""
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

LAB = Path(__file__).resolve().parent
ROOT = LAB.parents[1]
sys.path.insert(0, str(LAB))
import release_n_build  # noqa: E402

DOC = ROOT / 'docs/runbooks/release-n-lab02-install-tooling.md'
M5_RUNBOOK = ROOT / 'docs/runbooks/m5-lab02-installed-transition.md'
TOOL = 'scripts/lab/release_n_lab02_install.py'
G3 = 'scripts/lab/m5_lab02_install.py'
PAYLOAD_DIR = 'scripts/lab/release_n_lab02_install'
PAYLOADS = ('install-stage.sh', 'install-seal.sh', 'install-tool.sh', 'node-plan.sh', 'node-apply.sh')
FILES = (TOOL,) + tuple('%s/%s' % (PAYLOAD_DIR, p) for p in PAYLOADS) + ('scripts/lab/test_release_n_lab02_install.py',)
AWAITING = True
PLACEHOLDER = '<pinned at merge>'
# The tool constants the C pin PR fills from B.1-B.3.
RELEASE_CONSTANTS = ('RELEASE_VERSION', 'RELEASE_ARCHIVE_SHA', 'RELEASE_MANIFEST_SHA', 'RELEASE_COMPANION_SHA', 'RELEASE_KEY_ID',
                     'RELEASE_DIR_NAME', 'GUEST_AGENT_SHA', 'MIGRATION_COUNT', 'MIGRATION_LIST_SHA256', 'CANDIDATE_NAME')
RELEASE_FILE_PINS = ('bin/control-plane', 'bin/control-plane-recovery', 'bin/vmctl', 'bin/node-agent')
CANDIDATE_FILE_PINS = ('root.ext4', 'data.ext4', 'build-manifest.json', 'SHA256SUMS')
# M6-S5: the opt-in Android steps. Their own rows and AWAITING, filled by the Android
# pin PR after B.3a (the Android tool refuses while either pin set is unfilled).
ANDROID_TOOL = 'scripts/lab/release_n_android.py'
ANDROID_FILES = (ANDROID_TOOL, 'scripts/lab/test_release_n_android.py')
ANDROID_AWAITING = False
ANDROID_CONSTANTS = ('ANDROID_RECORD_SHA', 'ANDROID_CANDIDATE_NAME', 'ANDROID_INITRD_SHA')
ANDROID_FILE_PINS = ('root.ext4', 'data.ext4', 'SHA256SUMS', 'android-profile.json')


# G3's own test (scripts/lab/test_m5_lab02_install.py, frozen at its M5 pin) reads Go
# source text from the tree it runs in. If a later merge changes a spelling it reads
# without changing behaviour, the test file stays at its pin (changing it would move
# a frozen M5 row) and the failing test goes into this allow-list. Each entry is
# checked both ways: the frozen spelling is gone and every behaviour-preserving
# spelling is present.
#
# The pin is the M5 runbook's row: G3 re-pinned for release A5 by REV_S5 step 6b
# (#909, merged 160d0404). The A2 pin 43dc5494 failed two source-drift tests (#587's
# observer argument, R6 in docs/runbooks/m5-rev-s-review.md E8; #657's NetworkRebind
# guard). Since REV_S3 step 6b (#623, 9869f64f) G3's test binds both spellings, so at
# this pin it ran 75 tests and failed none. The on-host rename (rename slice R8,
# docs/design/rename-shapebox.md §4.4) renamed the service release root G3 installed
# into; G3's installs are torn down and the rename release is a fresh reinstall (Q3),
# so the one test that reads that spelling is allow-listed.
G3_TEST = 'scripts/lab/test_m5_lab02_install.py'
G3_TEST_PIN = 'c93e8daf29af6dbb8c65fb9f9b37f1fb2a1d89dc8667b363aacc638c6b59c184'
G3_TEST_COUNT = 75
G3_SOURCE_DRIFT = {
    # R8: /opt/agents-cloud-services became /opt/shapebox-services.
    'ConfigTests.test_services_config_fields_exist_in_strict_go_config': (
        'internal/serviceinstall/plan.go',
        'const releaseRoot = "/opt/agents-cloud-services"',
        ('const releaseRoot = "/opt/shapebox-services"',)),
}

# The control-plane unit and sysusers file G3 pinned (UNIT_PINS) are the packaging
# files of the M5 releases. The on-host rename (docs/design/rename-shapebox.md, slice
# R8) renamed them in the tree to shapebox-*, so the cross-check reads them at G3's
# pin commit (REV_S5 step 6b, #909's merge 160d0404), where they are byte-equal to
# REV_S5 209328d6's. Release N is built after the rename; its own pins come with its
# pins PR.
G3_PIN_COMMIT = '160d04041520d3d1a047d3e9280a5926d2859aca'
G3_UNIT_SOURCES = {'share/systemd/agents-cloud-control-plane.service': 'packaging/systemd/agents-cloud-control-plane.service',
                   'share/sysusers.d/agents-cloud-control-plane.conf': 'packaging/sysusers.d/agents-cloud-control-plane.conf'}


def at_g3_pin(path):
    """The bytes of path at G3_PIN_COMMIT (needs the repository's history)."""
    return subprocess.run(['git', '-C', str(ROOT), 'show', '%s:%s' % (G3_PIN_COMMIT, path)],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True, timeout=60).stdout


def pin_section(text):
    start = text.index('### Pins of the release-N install files')
    end = text.find('\n## ', start)
    return text[start:end if end >= 0 else len(text)]


def rows(text):
    out = {}
    for line in pin_section(text).splitlines():
        match = re.fullmatch(r'\| `([^`]+)` \(G-N1\) \| `([^`]+)` \|', line)
        if match:
            if match.group(1) in out:
                raise AssertionError('duplicate row: ' + line)
            out[match.group(1)] = match.group(2)
    if set(out) != set(FILES):
        raise AssertionError('rows %s != files %s' % (sorted(out), sorted(FILES)))
    return out


def constant(text, name):
    found = re.findall(r'^%s = (.+?)(?:\s+#.*)?$' % re.escape(name), text, re.M)
    if len(found) != 1:
        raise AssertionError('%s: expected one assignment, found %s' % (name, found))
    return found[0].strip()


def pins_dict(text, name):
    body = re.search(r'^%s = \{\n(.*?)^\}' % re.escape(name), text, re.M | re.S)
    if not body:
        raise AssertionError(name + ' not found')
    return {k: v for k, v in re.findall(r"^\s+'([^']+)': ('[0-9a-f]{64}'|PLACEHOLDER)", body.group(1), re.M)}


def tool_unfilled(text):
    """Names of release-N pins still PLACEHOLDER in the tool's source."""
    names = [n for n in RELEASE_CONSTANTS if constant(text, n) == 'PLACEHOLDER']
    release, candidate = pins_dict(text, 'RELEASE_PINS'), pins_dict(text, 'CANDIDATE_PINS')
    names += ['RELEASE_PINS[%s]' % k for k in RELEASE_FILE_PINS if release.get(k, 'PLACEHOLDER') == 'PLACEHOLDER']
    names += ['CANDIDATE_PINS[%s]' % k for k in CANDIDATE_FILE_PINS if candidate.get(k, 'PLACEHOLDER') == 'PLACEHOLDER']
    return names


def check(text, root, awaiting=AWAITING):
    r = rows(text)
    unfilled = tool_unfilled((root / TOOL).read_text())
    if awaiting:
        if set(r.values()) != {PLACEHOLDER}:
            raise AssertionError('AWAITING: every release-N row must be the placeholder until the pins PR')
        if not unfilled:
            raise AssertionError('AWAITING but the tool carries filled release-N pins: set AWAITING false in the pins PR')
        return
    if unfilled:
        raise AssertionError('release-N pins still unfilled: ' + ','.join(unfilled))
    for path in FILES:
        actual = hashlib.sha256((root / path).read_bytes()).hexdigest()
        if r[path] != actual:
            raise AssertionError('%s: pin %s != file %s' % (path, r[path], actual))


def android_rows(text):
    start = text.index('### Pins of the release-N Android files (M6-S5)')
    end = text.find('\n## ', start)
    out = {}
    for line in text[start:end if end >= 0 else len(text)].splitlines():
        match = re.fullmatch(r'\| `([^`]+)` \(M6-S5\) \| `([^`]+)` \|', line)
        if match:
            if match.group(1) in out:
                raise AssertionError('duplicate row: ' + line)
            out[match.group(1)] = match.group(2)
    if set(out) != set(ANDROID_FILES):
        raise AssertionError('rows %s != files %s' % (sorted(out), sorted(ANDROID_FILES)))
    return out


def android_unfilled(text):
    names = [n for n in ANDROID_CONSTANTS if constant(text, n) == 'PLACEHOLDER']
    pins = pins_dict(text, 'ANDROID_CANDIDATE_PINS')
    return names + ['ANDROID_CANDIDATE_PINS[%s]' % k for k in ANDROID_FILE_PINS if pins.get(k, 'PLACEHOLDER') == 'PLACEHOLDER']


def check_android(text, root, awaiting=ANDROID_AWAITING):
    r = android_rows(text)
    unfilled = android_unfilled((root / ANDROID_TOOL).read_text())
    if awaiting:
        if set(r.values()) != {PLACEHOLDER}:
            raise AssertionError('ANDROID_AWAITING: every Android row must be the placeholder until the Android pin PR')
        if not unfilled:
            raise AssertionError('ANDROID_AWAITING but the Android tool carries filled pins: set ANDROID_AWAITING false')
        return
    if unfilled:
        raise AssertionError('Android pins still unfilled: ' + ','.join(unfilled))
    for path in ANDROID_FILES:
        actual = hashlib.sha256((root / path).read_bytes()).hexdigest()
        if r[path] != actual:
            raise AssertionError('%s: pin %s != file %s' % (path, r[path], actual))


def g3_rows(text):
    return dict(re.findall(r'^\| `(scripts/lab/m5_lab02_install(?:\.py|/[a-z-]+\.sh))` \(G3\) \| `([0-9a-f]{64})` \|$', text, re.M))


class ReleaseNInstallPins(unittest.TestCase):
    def setUp(self):
        self.text = DOC.read_text(encoding='utf-8')
        self.tool = (ROOT / TOOL).read_text(encoding='utf-8')
        self.g3 = (ROOT / G3).read_text(encoding='utf-8')

    def test_rows_and_tool_pins_agree_with_awaiting(self):
        check(self.text, ROOT)

    def test_awaiting_state_is_enforced_both_ways(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            for path in FILES:
                (tmp / path).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(str(ROOT / path), str(tmp / path))
            if AWAITING:
                filled_row = self.text.replace('| `%s` (G-N1) | `%s` |' % (TOOL, PLACEHOLDER), '| `%s` (G-N1) | `%s` |' % (TOOL, 'a' * 64))
                self.assertNotEqual(filled_row, self.text)
                with self.assertRaises(AssertionError):
                    check(filled_row, tmp)
                # A tool with every release pin filled must not pass while AWAITING.
                filled = re.sub(r'^(%s) = PLACEHOLDER' % '|'.join(RELEASE_CONSTANTS), lambda m: "%s = 'x'" % m.group(1), self.tool, flags=re.M)
                filled = re.sub(r"^(\s+'(?:bin/[a-z-]+|root\.ext4|data\.ext4|build-manifest\.json|SHA256SUMS)'): PLACEHOLDER",
                                lambda m: "%s: '%s'" % (m.group(1), 'f' * 64), filled, flags=re.M)
                (tmp / TOOL).write_text(filled)
                with self.assertRaisesRegex(AssertionError, 'set AWAITING false'):
                    check(self.text, tmp)
                with self.assertRaisesRegex(AssertionError, 'pin .* != file'):
                    check(self.text.replace(PLACEHOLDER, 'b' * 64), tmp, awaiting=False)
            else:
                for path in FILES:
                    b = (tmp / path).read_bytes()
                    (tmp / path).write_bytes(b + b'\n')
                    with self.assertRaises(AssertionError, msg=path):
                        check(self.text, tmp)
                    (tmp / path).write_bytes(b)

    def test_tool_awaits_every_release_n_pin(self):
        if AWAITING:
            self.assertEqual(len(tool_unfilled(self.tool)), len(RELEASE_CONSTANTS) + len(RELEASE_FILE_PINS) + len(CANDIDATE_FILE_PINS))

    def test_payload_directory_holds_exactly_the_listed_payloads(self):
        self.assertEqual(sorted(p.name for p in (ROOT / PAYLOAD_DIR).iterdir()), sorted(PAYLOADS))

    def test_existing_g3_pins_are_unchanged(self):
        runbook = M5_RUNBOOK.read_text(encoding='utf-8')
        found = g3_rows(runbook)
        self.assertEqual(len(found), 6)
        for path, pin in found.items():
            self.assertEqual(hashlib.sha256((ROOT / path).read_bytes()).hexdigest(), pin, path)
        # The release-N rows are not in the M5 runbook's tables.
        self.assertNotIn('release_n_lab02_install', runbook)

    def test_g3_test_stays_at_its_pin_and_its_source_drift_is_exactly_the_allow_list(self):
        self.assertEqual(hashlib.sha256((ROOT / G3_TEST).read_bytes()).hexdigest(), G3_TEST_PIN)
        self.assertIn('| `%s` (G3) | `%s` |' % (G3_TEST, G3_TEST_PIN), M5_RUNBOOK.read_text(encoding='utf-8'))
        g3_test = (ROOT / G3_TEST).read_text(encoding='utf-8')
        for name, (path, frozen, current) in G3_SOURCE_DRIFT.items():
            source = (ROOT / path).read_text(encoding='utf-8')
            self.assertIn(repr(frozen), g3_test, name)
            self.assertNotIn(frozen, source, '%s: the frozen spelling is back; drop it from G3_SOURCE_DRIFT' % name)
            for spelling in current:
                self.assertEqual(source.count(spelling), 1, '%s: %r moved again; review it before allowing it' % (name, spelling))

    @unittest.skipIf(sys.version_info < (3, 11), "G3's test needs Python 3.11 (hashlib.file_digest)")
    def test_g3_test_fails_only_on_the_allow_listed_source_drift(self):
        env = {k: v for k, v in os.environ.items() if not k.startswith('PYTHON')}
        result = subprocess.run([sys.executable, '-B', str(ROOT / G3_TEST)], cwd=str(LAB), env=env,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=600)
        out = result.stdout.decode(errors='replace')
        failed = set(re.findall(r'^(?:FAIL|ERROR): (\w+) \(__main__\.(\w+)', out, re.M))
        self.assertEqual({'%s.%s' % (cls, test) for test, cls in failed}, set(G3_SOURCE_DRIFT), out[-2000:])
        self.assertRegex(out, r'\nRan %d tests in ' % G3_TEST_COUNT)

    def test_unit_pins_agree_across_g3_the_new_tool_and_the_build_helper(self):
        g3, new = pins_dict(self.g3, 'RELEASE_PINS'), pins_dict(self.tool, 'RELEASE_PINS')
        for name, pin in release_n_build.UNIT_PINS.items():
            self.assertEqual(g3[name], "'%s'" % pin, name)
            self.assertEqual(new[name], "'%s'" % pin, name)
            source = G3_UNIT_SOURCES[name]
            self.assertEqual(hashlib.sha256(at_g3_pin(source)).hexdigest(), pin, source)
            # The live tree no longer ships the pre-rename file.
            self.assertFalse((ROOT / source).exists(), source)
        self.assertEqual(set(new), set(g3) | {'bin/control-plane-recovery'})

    def test_android_rows_agree_with_android_awaiting(self):
        check_android(self.text, ROOT)
        android = (ROOT / ANDROID_TOOL).read_text(encoding='utf-8')
        if ANDROID_AWAITING:
            self.assertEqual(len(android_unfilled(android)), len(ANDROID_CONSTANTS) + len(ANDROID_FILE_PINS))
            filled_row = self.text.replace('| `%s` (M6-S5) | `%s` |' % (ANDROID_TOOL, PLACEHOLDER),
                                           '| `%s` (M6-S5) | `%s` |' % (ANDROID_TOOL, 'a' * 64))
            self.assertNotEqual(filled_row, self.text)
            with self.assertRaises(AssertionError):
                check_android(filled_row, ROOT)
            with tempfile.TemporaryDirectory() as d:
                tmp = Path(d)
                for path in ANDROID_FILES:
                    (tmp / path).parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(str(ROOT / path), str(tmp / path))
                filled = re.sub(r'^(%s) = PLACEHOLDER' % '|'.join(ANDROID_CONSTANTS), lambda m: "%s = 'x'" % m.group(1), android, flags=re.M)
                filled = re.sub(r"^(\s+'(?:root\.ext4|data\.ext4|SHA256SUMS|android-profile\.json)'): PLACEHOLDER",
                                lambda m: "%s: '%s'" % (m.group(1), 'f' * 64), filled, flags=re.M)
                (tmp / ANDROID_TOOL).write_text(filled)
                with self.assertRaisesRegex(AssertionError, 'set ANDROID_AWAITING false'):
                    check_android(self.text, tmp)
                with self.assertRaisesRegex(AssertionError, 'pin .* != file'):
                    check_android(self.text.replace(PLACEHOLDER, 'b' * 64), tmp, awaiting=False)
        # The Android rows never name a G-N1 or M5 file.
        self.assertFalse(set(ANDROID_FILES) & set(FILES))

    def test_android_rows_are_exact_and_unfilled_pins_fail_when_not_awaiting(self):
        # The row as it stands (the placeholder now, the file's SHA-256 after the Android pin PR).
        row = '| `%s` (M6-S5) | `%s` |' % (ANDROID_FILES[1], android_rows(self.text)[ANDROID_FILES[1]])
        self.assertEqual(self.text.count(row), 1)
        with self.assertRaisesRegex(AssertionError, 'rows .* != files'):
            android_rows(self.text.replace(row + '\n', ''))
        with self.assertRaisesRegex(AssertionError, 'duplicate row'):
            android_rows(self.text.replace(row, row + '\n' + row))
        if ANDROID_AWAITING:
            with self.assertRaisesRegex(AssertionError, 'Android pins still unfilled'):
                check_android(self.text.replace(PLACEHOLDER, 'b' * 64), ROOT, awaiting=False)

    def test_forbidden_lists_cover_g3(self):
        version = constant(self.g3, 'RELEASE_VERSION').strip("'")
        candidate = constant(self.g3, 'CANDIDATE_NAME').strip("'")
        forbidden_versions = re.search(r'^FORBIDDEN_RELEASE_VERSIONS = \(([^)]*)\)', self.tool, re.M).group(1)
        forbidden = re.search(r'^FORBIDDEN_CANDIDATES = \(([^)]*)\)', self.tool, re.M | re.S).group(1)
        g3_forbidden = re.search(r'^FORBIDDEN_CANDIDATES = \(([^)]*)\)', self.g3, re.M | re.S).group(1)
        self.assertIn("'%s'" % version, forbidden_versions)
        # Every M5 release (A and B of each REV_S/REV_T pair) is named in the M5 runbook
        # by its lab02 dir release-m3-<rev8>-<day>. A new pair (REV_S5: A5, B5) fails here
        # until it is forbidden too. The lower bound keeps a silent regex miss visible.
        m5_versions = {'v0.0.0-lab+m5.' + rev for rev in
                       re.findall(r'\brelease-m3-([0-9a-f]{8})-20[0-9]{6}\b', M5_RUNBOOK.read_text(encoding='utf-8'))}
        self.assertGreaterEqual(len(m5_versions), 8, sorted(m5_versions))
        listed = set(re.findall(r"'([^']+)'", forbidden_versions))
        self.assertEqual(m5_versions - listed, set())
        for name in re.findall(r"'(candidate-[A-Za-z0-9]+)'", g3_forbidden) + [candidate]:
            self.assertIn("'%s'" % name, forbidden, name)


if __name__ == '__main__':
    unittest.main()
