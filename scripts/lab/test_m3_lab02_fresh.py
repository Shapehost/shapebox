"""Tests for the lab02 fresh-cycle payloads in scripts/lab/m3_lab02_fresh/.

Run from the repository root or scripts/lab under the interpreters the payloads
use on the Mac side (/bin/bash 3.2, /usr/bin/python3 3.9):
  /usr/bin/python3 -B -m unittest discover -s scripts/lab -p test_m3_lab02_fresh.py

The lab02 payloads cannot run here (they need root on lab02). These tests prove
that each one refuses, before any action, every missing or malformed prepended
value, that well-formed values reach only the root/host identity check, that
the fixed pins inside them equal the reviewed repository files, and that the
Mac-side helpers refuse unsafe inputs without opening a connection.
"""
import hashlib
import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

LAB = Path(__file__).resolve().parent
ROOT = LAB.parents[1]
FRESH = LAB / 'm3_lab02_fresh'
BASH = '/bin/bash'

H8 = '0123abcd'
H64 = 'a' * 64
NODE = 'b' * 32
VALID = {
    'release-stage.sh': {'REL': H8, 'DAY': '20261120'},
    'release-verify.sh': {'REL': H8, 'DAY': '20261120', 'ARCHIVE_SHA': H64, 'MANIFEST_SHA': H64, 'SIG_SHA': H64,
                          'COMPANION_SHA': H64, 'KEY_SHA': H64},
    'desktop-stage.sh': {'REL': H8, 'DAY': '20261120'},
    'desktop-admission.sh': {'REL': H8, 'DAY': '20261120', 'AGENT_SHA': H64},
    'desktop-build.sh': {'REL': H8, 'DAY': '20261120', 'AGENT_SHA': H64},
    'candidate-verify.sh': {'CANDIDATE': 'candidate-AbC123xy', 'AGENT_SHA': H64},
    'install-stage.sh': {'TOOL8': H8, 'DAY': '20261120', 'WHAT': 'dir'},
    'install-seal.sh': {'TOOL8': H8, 'DAY': '20261120', 'TOOL_SHA': H8 + 'c' * 56},
    'install-tool.sh': {'TOOL8': H8, 'DAY': '20261120', 'TOOL_SHA': H8 + 'c' * 56, 'STEP': 'cp-prepare'},
    'node-plan.sh': {'VMCTL_SHA': H64},
    'node-apply.sh': {'VMCTL_SHA': H64, 'PLAN_SHA': H64, 'ATTEMPT': 'apply'},
    'fetch.sh': {'WHAT': 'server-ca'},
    'teardown-observe.sh': {'DB': 'keep'},
    'teardown-stage.sh': {'WHAT': 'dirs'},
    'teardown-run.sh': {'ACTION': 'plan', 'REVOCATION': 'not-reached', 'DATABASE': 'keep'},
    'teardown-fc2-observe.sh': {'DB': 'keep', 'CP_ID': '987'},
    'teardown-fc2-stage.sh': {'WHAT': 'dirs'},
    'teardown-fc2-run.sh': {'ACTION': 'plan', 'DATABASE': 'keep'},
    'purge-stage.sh': {'WHAT': 'dirs'},
    'purge-run.sh': {'ACTION': 'plan', 'MANIFEST_SHA': H64, 'ANCHORS': 'ANCHORS19'},
    'purge-observe.sh': {'WHEN': 'before'},
}
# The step-4 tool's process guard (internal/m3teardown/teardown.go ownedText) refuses any
# process whose command line contains one of these; the QGA bash's command line is the payload.
GUARDED_TEXT = ('/opt/agents-cloud/', '/etc/agents-cloud/', '/etc/agents-cloud-services', '/etc/agents-cloud-input',
                '/opt/agents-cloud-input', '/opt/agents-cloud-services', '/var/lib/agents-cloud-m3',
                '/var/lib/agents-cloud/service-', '/var/lib/agents-cloud/m3-desktop-runtime', '/var/lib/agents-cloud-node',
                'm3-install-6754ca3c-20261118', 'm3-install-f18bcf15-20261119', 'ac-m3-forward')
# The fresh-cycle 2 teardown (revision r3) of the 19 November installation.
FC2_STAGE = '/opt/agents-cloud-lab/m3-teardown-20261119'
FC2_PAYLOADS = ('teardown-fc2-stage.sh', 'teardown-fc2-run.sh')
# The purge (H3') of the 19 November installation's archived secrets.
PURGE_STAGE = '/opt/agents-cloud-lab/m3-purge-20261119'
ANCHORS19 = ('/etc/.agents-cloud-recovery-m3-20261119', '/opt/.agents-cloud-recovery-m3-20261119',
             '/var/lib/.agents-cloud-recovery-m3-20261119', '/var/lib/agents-cloud/.recovery-m3-20261119')
ANCHORS18 = tuple(a.replace('20261119', '20261118') for a in ANCHORS19)
VALID['purge-run.sh']['ANCHORS'] = ','.join(ANCHORS19)
MANIFEST19 = '0950696edfb0a3621300f9af7210de97b642ed2d86a63c41fd8351e697af266c'
BAD = ['', 'X', H8 + '0', H64[:63], 'A' * 64, "0123abcd x", '../0123ab', '2026112', '20261120;id', 'candidate-short',
       'other', 'keep;id']


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def send(name, values):
    """Run a payload the way the QGA runner does (bash -lc), with assignment lines prepended."""
    header = ''.join("%s='%s'\n" % (k, v) for k, v in values.items())
    payload = header + (FRESH / name).read_text()
    env = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': tempfile.gettempdir(), 'LC_ALL': 'C'}
    return subprocess.run([BASH, '-c', payload], capture_output=True, text=True, timeout=30, env=env)


class PayloadValidation(unittest.TestCase):
    def test_every_payload_is_listed_and_parses(self):
        shells = sorted(p.name for p in FRESH.glob('*.sh'))
        self.assertEqual(sorted(VALID) + ['tunnel-supervisor.sh'], sorted(shells))
        for name in shells:
            result = subprocess.run([BASH, '-n', str(FRESH / name)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, name + result.stderr)

    def test_missing_values_refuse_before_anything(self):
        for name in VALID:
            result = send(name, {})
            self.assertEqual(result.returncode, 2, name)
            self.assertEqual(result.stdout.count('\n'), 1, name + result.stdout)
            self.assertTrue(result.stdout.startswith('refused: '), name + result.stdout)

    def test_each_malformed_value_is_refused_by_name(self):
        for name, valid in VALID.items():
            for key in valid:
                for bad in BAD:
                    if bad == valid[key]:
                        continue
                    values = dict(valid, **{key: bad})
                    result = send(name, values)
                    self.assertEqual(result.returncode, 2, (name, key, bad, result.stdout))
                    self.assertEqual(result.stdout.count('\n'), 1, (name, key, bad, result.stdout))
                    self.assertRegex(result.stdout, r'^refused: .*\b%s\b' % key, (name, key, bad))

    def test_well_formed_values_reach_only_the_identity_check(self):
        for name, valid in VALID.items():
            result = send(name, valid)
            self.assertEqual(result.returncode, 2, name)
            self.assertIn(result.stdout.strip(), ('refused: run as root', 'refused: not lab02 (hostname)'), name)

    def test_install_tool_steps_and_node_binding(self):
        base = VALID['install-tool.sh']
        cases = [dict(base, STEP='service-apply'), dict(base, STEP='cp-prepare --force'),
                 dict(base, NODE=NODE), dict(base, STEP='node-prepare'), dict(base, STEP='node-prepare', NODE='B' * 32),
                 dict(base, TOOL_SHA='d' * 64)]
        for values in cases:
            result = send('install-tool.sh', values)
            self.assertEqual(result.returncode, 2, values)
            self.assertTrue(result.stdout.startswith('refused: ') and 'root' not in result.stdout, (values, result.stdout))
        for step in ('preflight', 'route-account', 'cp-prepare', 'cp-start'):
            self.assertIn(send('install-tool.sh', dict(base, STEP=step)).stdout.strip(), ('refused: run as root', 'refused: not lab02 (hostname)'))
        self.assertIn(send('install-tool.sh', dict(base, STEP='node-prepare', NODE=NODE)).stdout.strip(),
                      ('refused: run as root', 'refused: not lab02 (hostname)'))

    def test_teardown_run_binds_action_arguments(self):
        for values in ({'ACTION': 'apply', 'MANIFEST_SHA': H64, 'DATABASE': 'drop'},
                       {'ACTION': 'apply', 'MANIFEST_SHA': H64, 'REVOCATION': 'revoked'},
                       {'ACTION': 'plan', 'REVOCATION': 'revoked', 'DATABASE': 'keep', 'MANIFEST_SHA': H64},
                       {'ACTION': 'apply'}, {'ACTION': 'plan', 'REVOCATION': 'revoked'}):
            result = send('teardown-run.sh', values)
            self.assertEqual(result.returncode, 2, values)
            self.assertNotIn('root', result.stdout, values)
        self.assertIn(send('teardown-run.sh', {'ACTION': 'apply', 'MANIFEST_SHA': H64}).stdout.strip(),
                      ('refused: run as root', 'refused: not lab02 (hostname)'))

    def test_teardown_payloads_never_name_guarded_paths(self):
        guard = (ROOT / 'internal/m3teardown/teardown.go').read_text()
        self.assertIn('\treturn []string{CPOpt + "/", CPEtc + "/", ConfigRoot, InputEtc, InputOpt, ReleaseRoot, '
                      '"/var/lib/agents-cloud-m3", NodeState, ServiceJournal, NetworkJournal, RuntimeRoot, MountTarget, ToolDir, ForwardUser}', guard)
        self.assertIn('func ownedText() []string {', guard)
        for name in ('teardown-stage.sh', 'teardown-run.sh') + FC2_PAYLOADS:
            text = (FRESH / name).read_text()
            for guarded in GUARDED_TEXT:
                self.assertNotIn(guarded, text, (name, guarded))
        for name in ('teardown-run.sh', 'teardown-fc2-run.sh'):
            run = (FRESH / name).read_text()
            self.assertEqual(len(re.findall(r'^\s*exec "\$T" ', run, re.M)), 2, name)
            self.assertEqual(run.count('"$T" '), 2, name)

    def test_fc2_run_binds_action_arguments_and_fixes_revocation(self):
        for values in ({'ACTION': 'apply', 'MANIFEST_SHA': H64, 'DATABASE': 'drop'},
                       {'ACTION': 'apply', 'MANIFEST_SHA': H64, 'REVOCATION': 'revoked'},
                       {'ACTION': 'plan', 'DATABASE': 'keep', 'REVOCATION': 'revoked'},
                       {'ACTION': 'plan', 'DATABASE': 'keep', 'REVOCATION': 'not-reached'},
                       {'ACTION': 'plan', 'DATABASE': 'keep', 'MANIFEST_SHA': H64},
                       {'ACTION': 'apply'}, {'ACTION': 'plan'}):
            result = send('teardown-fc2-run.sh', values)
            self.assertEqual(result.returncode, 2, values)
            self.assertNotIn('root', result.stdout, values)
        self.assertIn(send('teardown-fc2-run.sh', {'ACTION': 'apply', 'MANIFEST_SHA': H64}).stdout.strip(),
                      ('refused: run as root', 'refused: not lab02 (hostname)'))
        stage = (FRESH / 'teardown-fc2-stage.sh').read_text()
        for name in ('decision', 'bindir'):
            self.assertNotIn('%s)' % name, stage)

    def test_install_seal_binds_tool_prefix(self):
        result = send('install-seal.sh', dict(VALID['install-seal.sh'], TOOL_SHA='d' * 64))
        self.assertEqual(result.stdout.strip(), 'refused: TOOL_SHA must start with TOOL8')

    def test_every_lab_payload_checks_root_hostname_and_uuid(self):
        for name in VALID:
            text = (FRESH / name).read_text()
            self.assertIn("[ \"$(id -u)\" = 0 ] || refuse 'run as root'", text, name)
            self.assertIn('= agents-cloud-m0-02 ]', text, name)
            self.assertIn('= cb9d447f-5fc1-4e42-9358-4db0d7925d83 ]', text, name)
            # Values are validated before the host check, and nothing runs before either.
            first_action = min(text.index("[ \"$(id -u)\""), text.index('date -u') if 'date -u' in text else len(text))
            self.assertLess(text.index('refuse()'), first_action, name)


class FixedPins(unittest.TestCase):
    def pin(self, name, key):
        match = re.search(r'^%s=([0-9a-f]{64})$' % key, (FRESH / name).read_text(), re.M)
        self.assertIsNotNone(match, (name, key))
        return match.group(1)

    def test_teardown_pins_equal_the_reviewed_teardown(self):
        runbook = (ROOT / 'docs/runbooks/m3-lab02-teardown.md').read_text()
        fresh = (ROOT / 'docs/runbooks/m3-lab02-fresh-cycle.md').read_text()
        spec = (ROOT / 'internal/m3teardown/spec.go').read_text()
        for name in ('teardown-stage.sh', 'teardown-run.sh'):
            text = (FRESH / name).read_text()
            # Both payloads carry the same binary pin: the placeholder until the pins PR, then 64 hex.
            self.assertEqual(teardown_pin(name), TEARDOWN_PIN, name)
            self.assertIn('/opt/agents-cloud-lab/m3-teardown-20261118', text)
            self.assertIn('/teardown-r2/lab-m3-teardown', text)
            # The refused 2043a18d binary (421c981e…) is never run again.
            self.assertNotIn('421c981e146bc20f44899630dcd2ee2e45afcb9c69dc29dc30175ad8309e40d4', text)
        for doc in (runbook, fresh):
            self.assertIn('`%s`' % TEARDOWN_PIN, doc)
            self.assertIn('teardown-r2/lab-m3-teardown', doc)
        self.assertIn('"d7a1d856-0f6c-4926-9782-064907e41b68"', spec)
        self.assertIn('BOOT=d7a1d856-0f6c-4926-9782-064907e41b68', (FRESH / 'teardown-run.sh').read_text())
        self.assertIn('/opt/agents-cloud-lab/m3-teardown-20261118/revocation-decision.json', runbook)

    def test_fc2_teardown_pins_equal_the_reviewed_teardown(self):
        fresh = (ROOT / 'docs/runbooks/m3-lab02-fresh-cycle.md').read_text()
        spec = (ROOT / 'internal/m3teardown/spec.go').read_text()
        main = (ROOT / 'cmd/lab-m3-teardown/main.go').read_text()
        pin = teardown_pin('teardown-fc2-run.sh')
        self.assertEqual(teardown_pin('teardown-fc2-stage.sh'), pin)
        # r3 is a new binary: never the r2 pin, never the refused 2043a18d binary.
        self.assertNotIn(pin, ('2c67f6f2620601bc81f312345c3ea03935f9f32510dcfe9b4c8cc6f42a5d098e',
                               '421c981e146bc20f44899630dcd2ee2e45afcb9c69dc29dc30175ad8309e40d4'))
        for name in FC2_PAYLOADS:
            text = (FRESH / name).read_text()
            self.assertIn(FC2_STAGE, text)
            self.assertIn('/teardown-r3/lab-m3-teardown', text)
            self.assertNotIn('m3-teardown-20261118', text)
            self.assertNotIn('teardown-r2', text)
        self.assertIn('\tStage:               LabRoot + "/m3-teardown-20261119",\n', spec)
        self.assertIn('var Current = Install20261119\n', spec)
        self.assertIn('m3teardown.Use(m3teardown.Current)', main)
        run = (FRESH / 'teardown-fc2-run.sh').read_text()
        self.assertIn('BOOT=d7a1d856-0f6c-4926-9782-064907e41b68', run)
        self.assertIn('exec "$T" plan --boot-id "$BOOT" --revocation revoked --database "$DATABASE"', run)
        self.assertIn('`%s`' % pin, fresh)
        self.assertIn('teardown-r3/lab-m3-teardown', fresh)

    def test_fc2_observation_is_the_first_observation_for_the_fresh_installation(self):
        old = (FRESH / 'teardown-observe.sh').read_text()
        new = (FRESH / 'teardown-fc2-observe.sh').read_text()
        block = lambda text: set(re.findall(r'(/[A-Za-z0-9._/-]+)', text.split('for p in', 1)[1].split('; do', 1)[0]))
        swapped = {p.replace('m3-install-6754ca3c-20261118', 'm3-install-f18bcf15-20261119') for p in block(old)}
        self.assertEqual(block(new), swapped | {'/run/credentials/agents-cloud-node.service'})
        for anchor in ('/etc/.agents-cloud-recovery-m3-20261119', '/opt/.agents-cloud-recovery-m3-20261119',
                       '/var/lib/.agents-cloud-recovery-m3-20261119', '/var/lib/agents-cloud/.recovery-m3-20261119',
                       FC2_STAGE + '/state/database.dump', '/opt/agents-cloud-lab/release-m3-85718976-20261119/extracted',
                       '/var/lib/agents-cloud/desktop-images/candidate-tdhzf2wX'):
            self.assertIn(anchor, new)
        self.assertNotIn('20261118', new)
        # The control-plane ID is an input (from the plan's receipt-bound account), never assumed.
        for line in new.splitlines():
            if line.startswith('getent '):
                self.assertNotIn('987', line)
                self.assertIn('"$CP_ID"', line)
        # The tool directory and release/candidate inputs are the tool's own.
        spec = (ROOT / 'internal/m3teardown/spec.go').read_text()
        self.assertIn('\tToolDir:             LabRoot + "/m3-install-f18bcf15-20261119",\n', spec)
        self.assertIn('Inputs:              []string{LabRoot + "/release-m3-85718976-20261119", DesktopImages + "/candidate-tdhzf2wX"},', spec)

    def test_verify_bootstrap_pin_equals_repository_file(self):
        self.assertEqual(self.pin('release-verify.sh', 'VERIFY_SHA'), sha(ROOT / 'scripts/release/verify-bootstrap.py'))

    def test_builder_pins_equal_repository_files(self):
        for name in ('desktop-admission.sh', 'desktop-build.sh'):
            self.assertEqual(self.pin(name, 'BUILDER_SHA'), sha(LAB / 'build-desktop-rootfs.sh'), name)
            self.assertEqual(self.pin(name, 'NORMALIZER_SHA'), sha(LAB / 'normalize-linux-ext4.py'), name)

    def test_host_pins_equal_the_builders_own(self):
        builder = (LAB / 'build-desktop-rootfs.sh').read_text()
        for key, var in (('BUSYBOX_SHA', 'busybox_sha'), ('MKE2FS_CONF_SHA', 'mke2fs_conf_sha'), ('MKE2FS_SHA', 'mke2fs_sha')):
            self.assertIn('%s=%s\n' % (var, self.pin('desktop-admission.sh', key)), builder, key)

    def test_admission_requires_the_teardown_receipt_and_absent_paths(self):
        admission = (FRESH / 'desktop-admission.sh').read_text()
        observe = (FRESH / 'teardown-observe.sh').read_text()
        self.assertIn('/opt/agents-cloud-lab/m3-teardown-20261118/state/complete.json', admission)
        spec = (ROOT / 'internal/m3teardown/spec.go').read_text()
        self.assertIn('\tStage:               LabRoot + "/m3-teardown-20261118",\n', spec)
        self.assertIn('\tLabRoot         = "/opt/agents-cloud-lab"\n', spec)
        paths = set(re.findall(r'(/(?:etc|opt|var)/[A-Za-z0-9._/-]+)', admission.split('for p in', 1)[1].split('; do', 1)[0]))
        self.assertGreaterEqual(len(paths), 15)
        for p in paths:
            self.assertIn(p, observe, p)

    def test_teardown_observation_covers_the_runbook_absence_list(self):
        runbook = (ROOT / 'docs/runbooks/m3-lab02-teardown.md').read_text()
        block = runbook.split('ls -ld /etc/agents-cloud ', 1)[1].split('# all absent', 1)[0]
        paths = set(re.findall(r'(/[A-Za-z0-9._/-]+)', block)) | {'/etc/agents-cloud'}
        observe = (FRESH / 'teardown-observe.sh').read_text()
        self.assertGreaterEqual(len(paths), 17)
        for p in paths:
            self.assertIn(p, observe, p)


# ---------- payloads past the host check, on a relocated root ----------
#
# The lab02 payloads need root, lab02's identity files and GNU tools. To exercise
# every refusal after the host check, these tests rewrite each absolute /etc,
# /opt, /var, /sys, /proc and /run path in the payload text to the same path
# under a temporary root that holds lab02's hostname, SMBIOS UUID and boot ID,
# and put small fakes for the GNU-only or root-only tools (stat -c, sha256sum,
# chown, install, systemctl, ...) first on PATH. Files owned by the test user
# read as root through the fake stat. Nothing else in the payload changes, except
# a fixed pin that a test replaces with the hash of its fake binary.

FAKE_STAT = r"""#!/usr/bin/python3
import os, stat, sys
a = sys.argv[1:]
if a[:3] == ['-f', '-c', '%T'] and len(a) == 4:
    print('ext2/ext3')
    sys.exit(0)
if a[:1] != ['-c'] or len(a) < 3:
    sys.exit('fake stat: only -c FORMAT FILE... and -f -c %T FILE are supported')
root_uid, rc = int(os.environ['FAKE_ROOT_UID']), 0
for p in a[2:]:
    try:
        s = os.lstat(p)
    except OSError:
        sys.stderr.write("stat: cannot stat '%s'\n" % p)
        rc = 1
        continue
    uid = 0 if s.st_uid == root_uid else s.st_uid
    gid = 0 if s.st_uid == root_uid else s.st_gid
    out = a[1]
    for k, v in (('%U', 'root' if uid == 0 else str(uid)), ('%G', 'root' if gid == 0 else str(gid)),
                 ('%u', str(uid)), ('%g', str(gid)), ('%a', '%o' % stat.S_IMODE(s.st_mode)), ('%h', str(s.st_nlink)),
                 ('%s', str(s.st_size)), ('%i', str(s.st_ino)), ('%n', p)):
        out = out.replace(k, v)
    print(out)
sys.exit(rc)
"""

FAKE_SHA256SUM = r"""#!/usr/bin/python3
import hashlib, sys
a = sys.argv[1:]
files = [x for x in a if x == '-' or not x.startswith('-')]
def digest(p):
    data = sys.stdin.buffer.read() if p == '-' else open(p, 'rb').read()
    return hashlib.sha256(data).hexdigest()
if '-c' in a:
    src = files[0] if files else '-'
    lines = (sys.stdin.read() if src == '-' else open(src).read()).splitlines()
    bad = 0
    for line in lines:
        want, path = line.split('  ', 1)
        try:
            ok = digest(path) == want
        except OSError:
            ok = False
        print('%s: %s' % (path, 'OK' if ok else 'FAILED'))
        bad += not ok
    sys.exit(1 if bad or not lines else 0)
rc = 0
for p in files or ['-']:
    try:
        print('%s  %s' % (digest(p), p))
    except OSError:
        sys.stderr.write('sha256sum: %s: No such file or directory\n' % p)
        rc = 1
sys.exit(rc)
"""

FAKE_INSTALL = r"""#!/usr/bin/python3
import os, shutil, sys
a, mode, rest, i = sys.argv[1:], None, [], 0
while i < len(a):
    if a[i] == '-m':
        mode, i = int(a[i + 1], 8), i + 2
    elif a[i] in ('-o', '-g'):
        i += 2
    else:
        rest, i = rest + [a[i]], i + 1
src, dst = rest
shutil.copyfile(src, dst)
if mode is not None:
    os.chmod(dst, mode)
"""

RELOCATED_FAKES = {
    'stat': FAKE_STAT,
    'sha256sum': FAKE_SHA256SUM,
    'install': FAKE_INSTALL,
    'id': '#!/bin/sh\n[ "$1" = -u ] && { echo 0; exit 0; }\nexec /usr/bin/id "$@"\n',
    'chown': '#!/bin/sh\necho "chown $*" >> "$FAKE_LOG"\n',
    'systemctl': '#!/bin/sh\necho "systemctl $*" >> "$FAKE_LOG"\ncase "$*" in\n'
                 '  *list-units*) printf "%s" "${FAKE_UNITS-}" ;;\n'
                 '  *"-p LoadState --value"*) echo "${FAKE_LOADSTATE-not-found}" ;;\n'
                 '  *) echo Id=fake ;;\nesac\n',
    'dpkg': '#!/bin/sh\necho "dpkg $*"\n',
    'find': '#!/bin/sh\necho "find $*"\n',
    'readelf': '#!/bin/sh\necho "readelf $*"\n',
    'findmnt': '#!/bin/sh\nexit 1\n',
    'uname': '#!/bin/sh\n[ "$1" = -m ] && { echo x86_64; exit 0; }\nexec /usr/bin/uname "$@"\n',
}
PATH_RE = re.compile(r'(?<![\w.$/-])/(?:etc|opt|var|sys|proc|run)(?=/)')
LAB02_UUID = 'cb9d447f-5fc1-4e42-9358-4db0d7925d83'
LAB02_BOOT = 'd7a1d856-0f6c-4926-9782-064907e41b68'
PIN_PLACEHOLDER = '<pinned at merge>'


def teardown_pin(name):
    """The TEARDOWN_SHA value a teardown payload carries: 64 hex, or the placeholder before the pins PR."""
    found = re.findall(r"^TEARDOWN_SHA='([^'\n]*)'$", (FRESH / name).read_text(), re.M)
    assert len(found) == 1 and (found[0] == PIN_PLACEHOLDER or re.match(r'^[0-9a-f]{64}$', found[0])), (name, found)
    return found[0]


TEARDOWN_PIN = teardown_pin('teardown-run.sh')


class Relocated(unittest.TestCase):
    """Base: a temporary lab02 root and the fakes."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(os.path.realpath(self.tmp.name))
        self.root, self.bin, self.log = base / 'root', base / 'bin', base / 'calls'
        for d in ('etc', 'sys/class/dmi/id', 'proc/sys/kernel/random', 'opt/agents-cloud-lab', 'var/lib/agents-cloud',
                  'var/run'):
            (self.root / d).mkdir(parents=True)
        (self.root / 'etc/hostname').write_text('agents-cloud-m0-02\n')
        (self.root / 'sys/class/dmi/id/product_uuid').write_text(LAB02_UUID.upper() + '\n')
        (self.root / 'proc/sys/kernel/random/boot_id').write_text(LAB02_BOOT + '\n')
        self.bin.mkdir()
        for name, text in RELOCATED_FAKES.items():
            self.write(self.bin / name, text, 0o755)

    def tearDown(self):
        self.tmp.cleanup()

    @staticmethod
    def write(path, text, mode=0o600):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text) if isinstance(text, str) else path.write_bytes(text)
        os.chmod(path, mode)
        return path

    def at(self, lab_path):
        """The relocated path of an absolute lab02 path."""
        return self.root / lab_path.lstrip('/')

    def send(self, name, values, pins=(), **env):
        text = (FRESH / name).read_text() if '/' not in name else (ROOT / name).read_text()
        for old, new in pins:
            self.assertIn(old, text)
            text = text.replace(old, new)
        text = PATH_RE.sub(lambda m: str(self.root) + m.group(0), text)
        header = ''.join("%s='%s'\n" % (k, v) for k, v in values.items())
        full = {'PATH': '%s:/usr/bin:/bin:/usr/sbin:/sbin' % self.bin, 'HOME': str(self.root), 'LC_ALL': 'C',
                'FAKE_ROOT_UID': str(os.getuid()), 'FAKE_LOG': str(self.log)}
        full.update(env)
        return subprocess.run([BASH, '-c', header + text], capture_output=True, text=True, timeout=60, env=full)

    def assert_refused(self, result, text):
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn('refused: ', result.stdout)
        self.assertIn(text, result.stdout)

    def mode(self, path):
        return stat.S_IMODE(os.lstat(str(path)).st_mode)


class RelocatedTeardown(Relocated):
    STAGE = '/opt/agents-cloud-lab/m3-teardown-20261118'

    def stage(self):
        s = self.at(self.STAGE)
        (s / 'teardown-r2').mkdir(parents=True, mode=0o700)
        os.chmod(s, 0o700)
        return s

    def fake_tool(self, mode=0o500):
        """A stand-in teardown binary: records its argv and its parent's command line."""
        tool = self.stage() / 'teardown-r2' / 'lab-m3-teardown'
        self.write(tool, '#!/bin/sh\nprintf "%%s\\n" "$@" > "%s.argv"\nps -o args= -p $PPID > "%s.parent"\necho tool_ran\n'
                   % (self.log, self.log), mode)
        return tool, sha(tool)

    def test_stage_dirs_once(self):
        result = self.send('teardown-stage.sh', {'WHAT': 'dirs'})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.mode(self.at(self.STAGE + '/teardown-r2')), 0o700)
        self.assert_refused(self.send('teardown-stage.sh', {'WHAT': 'dirs'}), 'already exists')

    def test_stage_binary_refuses_links_and_checks_the_pin(self):
        tool, digest = self.fake_tool(0o644)
        link = tool.parent / 'other'
        os.link(str(tool), str(link))
        self.assert_refused(self.send('teardown-stage.sh', {'WHAT': 'binary'}, pins=[(TEARDOWN_PIN, 'f' * 64)]),
                            'not a single-link regular file')
        self.assertEqual(self.mode(tool), 0o644)
        link.unlink()
        result = self.send('teardown-stage.sh', {'WHAT': 'binary'}, pins=[(TEARDOWN_PIN, 'f' * 64)])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('FAILED', result.stdout)
        self.assertNotIn('teardown_stage_binary_done', result.stdout)
        result = self.send('teardown-stage.sh', {'WHAT': 'binary'}, pins=[(TEARDOWN_PIN, digest)])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.mode(tool), 0o500)
        tool.unlink()
        os.symlink('/bin/sh', str(tool))
        self.assert_refused(self.send('teardown-stage.sh', {'WHAT': 'binary'}, pins=[(TEARDOWN_PIN, digest)]),
                            'not a single-link regular file')

    def test_stage_decision_matches_the_tool_rules(self):
        record = self.stage() / 'revocation-decision.json'
        good = '{"version":1,"node_id":"a29b9f4691c8a799a6e3359ac8bf3351","decision":"teardown_without_revocation",' \
               '"reason":"r","decided_by":"d","reference":"x"}'
        self.write(record, good, 0o644)
        result = self.send('teardown-stage.sh', {'WHAT': 'decision'})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('decision_record_ok', result.stdout)
        self.assertEqual(self.mode(record), 0o600)
        bad = [good.replace('"version":1', '"version":true'), good.replace('"version":1', '"version":1.0'),
               good.replace('"reason":"r"', '"reason":" "'), good.replace('"reason":"r"', '"reason":"%s"' % ('r' * 1025)),
               good.replace('"reference":"x"', '"reference":"x","extra":"y"'),
               good.replace('"reason":"r"', '"reason":"r","reason":"s"'),
               good.replace('a29b9f4691c8a799a6e3359ac8bf3351', 'b' * 32), good.replace('teardown_without', 'teardown_with')]
        for text in bad:
            self.write(record, text, 0o644)
            self.assert_refused(self.send('teardown-stage.sh', {'WHAT': 'decision'}), 'decision record')
            self.assertEqual(self.mode(record), 0o644, text)

    def test_run_checks_boot_pin_and_mode_before_exec(self):
        tool, digest = self.fake_tool()
        plan = {'ACTION': 'plan', 'REVOCATION': 'not-reached', 'DATABASE': 'keep'}
        self.assert_refused(self.send('teardown-run.sh', plan, pins=[(TEARDOWN_PIN, 'f' * 64)]), 'differs from its pin')
        os.chmod(tool, 0o700)
        self.assert_refused(self.send('teardown-run.sh', plan, pins=[(TEARDOWN_PIN, digest)]), 'not root 0500 single-link')
        os.chmod(tool, 0o500)
        (self.root / 'proc/sys/kernel/random/boot_id').write_text('0' * 8 + LAB02_BOOT[8:] + '\n')
        self.assert_refused(self.send('teardown-run.sh', plan, pins=[(TEARDOWN_PIN, digest)]), 'not on the installation boot')
        self.assertFalse(Path(str(self.log) + '.argv').exists())

    def test_run_execs_the_pinned_tool_with_exactly_the_decisions(self):
        tool, digest = self.fake_tool()
        for values, argv in (
                ({'ACTION': 'plan', 'REVOCATION': 'not-reached', 'DATABASE': 'drop'},
                 ['plan', '--boot-id', LAB02_BOOT, '--revocation', 'not-reached', '--database', 'drop']),
                ({'ACTION': 'plan', 'REVOCATION': 'revoked', 'DATABASE': 'keep'},
                 ['plan', '--boot-id', LAB02_BOOT, '--revocation', 'revoked', '--database', 'keep']),
                ({'ACTION': 'apply', 'MANIFEST_SHA': H64}, ['apply', '--manifest-sha256', H64])):
            result = self.send('teardown-run.sh', values, pins=[(TEARDOWN_PIN, digest)])
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn('tool_ran', result.stdout)
            self.assertEqual(Path(str(self.log) + '.argv').read_text().splitlines(), argv)
            # exec: the tool replaced the QGA shell, so no process holding the payload
            # text (which names the stage) is its parent while its process guard runs.
            self.assertNotIn('refuse()', Path(str(self.log) + '.parent').read_text())


    def test_unfilled_pin_refuses_before_touching_the_binary(self):
        tool, _ = self.fake_tool(0o644)
        for name, values in (('teardown-stage.sh', {'WHAT': 'binary'}),
                             ('teardown-run.sh', {'ACTION': 'plan', 'REVOCATION': 'revoked', 'DATABASE': 'keep'})):
            result = self.send(name, values, pins=[(TEARDOWN_PIN, PIN_PLACEHOLDER)])
            self.assert_refused(result, 'teardown binary pin is not filled in')
        self.assertEqual(self.mode(tool), 0o644)
        self.assertFalse(Path(str(self.log) + '.argv').exists())

    def refused_plan_leftovers(self):
        """The stage as the refused 19 November plan left it on lab02."""
        s = self.at(self.STAGE)
        (s / 'teardown-2043a18de000').mkdir(parents=True, mode=0o700)
        self.write(s / 'teardown-2043a18de000' / 'lab-m3-teardown', 'old binary', 0o500)
        self.write(s / 'revocation-decision.json', '{}', 0o600)
        (s / 'state').mkdir(mode=0o700)
        self.write(s / 'state' / 'lock', '', 0o600)
        os.chmod(s, 0o700)
        return s

    def test_bindir_adds_only_the_new_binary_directory_to_the_refused_plan_stage(self):
        s = self.refused_plan_leftovers()
        self.assert_refused(self.send('teardown-stage.sh', {'WHAT': 'dirs'}), 'already exists (re-staging uses WHAT=bindir)')
        result = self.send('teardown-stage.sh', {'WHAT': 'bindir'})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('teardown_stage_bindir_done', result.stdout)
        self.assertEqual(sorted(os.listdir(str(s))), ['revocation-decision.json', 'state', 'teardown-2043a18de000', 'teardown-r2'])
        self.assertEqual(self.mode(s / 'teardown-r2'), 0o700)
        self.assertEqual(os.listdir(str(s / 'teardown-r2')), [])
        self.assertEqual((s / 'teardown-2043a18de000' / 'lab-m3-teardown').read_text(), 'old binary')
        self.assertEqual(os.listdir(str(s / 'state')), ['lock'])
        self.assert_refused(self.send('teardown-stage.sh', {'WHAT': 'bindir'}), 'teardown-r2 already exists')

    def test_bindir_accepts_a_stage_without_decision_or_state(self):
        s = self.at(self.STAGE)
        (s / 'teardown-2043a18de000').mkdir(parents=True, mode=0o700)
        self.write(s / 'teardown-2043a18de000' / 'lab-m3-teardown', 'old binary', 0o500)
        os.chmod(s, 0o700)
        result = self.send('teardown-stage.sh', {'WHAT': 'bindir'})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_bindir_refuses_anything_beyond_the_refused_plan(self):
        cases = {
            'no stage': (lambda s: shutil.rmtree(str(s)), 'is not the existing root 0700 stage'),
            'stage mode': (lambda s: os.chmod(s, 0o755), 'is not the existing root 0700 stage'),
            'extra entry': (lambda s: self.write(s / 'notes.txt', 'x'), 'unexpected stage entry notes.txt'),
            'manifest written': (lambda s: self.write(s / 'state' / 'manifest.json', '{}'),
                                 'state holds manifest.json: a plan wrote more than its lock'),
            'steps written': (lambda s: (s / 'state' / 'steps').mkdir(), 'state holds steps'),
            'lock not empty': (lambda s: self.write(s / 'state' / 'lock', 'x'), 'state/lock is not an empty root 0600'),
            'lock mode': (lambda s: os.chmod(s / 'state' / 'lock', 0o644), 'state/lock is not an empty root 0600'),
            'lock link': (lambda s: (os.unlink(str(s / 'state' / 'lock')), os.symlink('/etc/hostname', str(s / 'state' / 'lock'))),
                          'state/lock is not an empty root 0600'),
            'state mode': (lambda s: os.chmod(s / 'state', 0o755), 'state is not a root 0700 directory'),
            'state file': (lambda s: (shutil.rmtree(str(s / 'state')), self.write(s / 'state', 'x')),
                           'state is not a root 0700 directory'),
            'new dir exists': (lambda s: (s / 'teardown-r2').mkdir(), 'teardown-r2 already exists'),
            # Names are compared whole: word-split `ls` output would read these as allowed names.
            'name with a space': (lambda s: (s / 'state state').mkdir(), 'unexpected stage entry state state'),
            'name with a newline': (lambda s: self.write(s / 'state\nlock', 'x'), 'unexpected stage entry state'),
            'state entry with a space': (lambda s: self.write(s / 'state' / 'lock lock', ''),
                                         'state holds lock lock: a plan wrote more than its lock'),
            'state dot entry': (lambda s: self.write(s / 'state' / '.manifest.json.tmp', '{}'),
                                'state holds .manifest.json.tmp'),
            'stage dot entry': (lambda s: self.write(s / '.hidden', 'x'), 'unexpected stage entry .hidden'),
            'glob entry': (lambda s: self.write(s / '*', 'x'), 'unexpected stage entry *'),
            # The old binary directory holds only the refused binary as WHAT=binary left it.
            'old dir extra file': (lambda s: self.write(s / 'teardown-2043a18de000' / 'lab-m3-teardown.new', 'x', 0o500),
                                   'teardown-2043a18de000 holds lab-m3-teardown.new'),
            'old dir empty': (lambda s: os.unlink(str(s / 'teardown-2043a18de000' / 'lab-m3-teardown')),
                              'teardown-2043a18de000/lab-m3-teardown is not the root 0500 single-link binary'),
            'old binary mode': (lambda s: os.chmod(s / 'teardown-2043a18de000' / 'lab-m3-teardown', 0o755),
                                'teardown-2043a18de000/lab-m3-teardown is not the root 0500 single-link binary'),
            'old binary link': (lambda s: (os.unlink(str(s / 'teardown-2043a18de000' / 'lab-m3-teardown')),
                                           os.symlink('/bin/sh', str(s / 'teardown-2043a18de000' / 'lab-m3-teardown'))),
                                'teardown-2043a18de000/lab-m3-teardown is not the root 0500 single-link binary'),
            'old binary hard link': (lambda s: os.link(str(s / 'teardown-2043a18de000' / 'lab-m3-teardown'), str(s.parent / 'linked')),
                                     'teardown-2043a18de000/lab-m3-teardown is not the root 0500 single-link binary'),
            'old dir mode': (lambda s: os.chmod(s / 'teardown-2043a18de000', 0o755),
                             'teardown-2043a18de000 is not a root 0700 directory'),
            'old dir file': (lambda s: (shutil.rmtree(str(s / 'teardown-2043a18de000')), self.write(s / 'teardown-2043a18de000', 'x')),
                             'teardown-2043a18de000 is not a root 0700 directory'),
            'decision dir': (lambda s: (os.unlink(str(s / 'revocation-decision.json')), (s / 'revocation-decision.json').mkdir()),
                             'revocation-decision.json is not a root 0600 single-link file'),
            'decision link': (lambda s: (os.unlink(str(s / 'revocation-decision.json')),
                                         os.symlink('/etc/hostname', str(s / 'revocation-decision.json'))),
                              'revocation-decision.json is not a root 0600 single-link file'),
            'decision mode': (lambda s: os.chmod(s / 'revocation-decision.json', 0o644),
                              'revocation-decision.json is not a root 0600 single-link file'),
        }
        for name, (mutate, text) in cases.items():
            with self.subTest(name):
                self.tearDown()
                self.setUp()
                s = self.refused_plan_leftovers()
                mutate(s)
                self.assert_refused(self.send('teardown-stage.sh', {'WHAT': 'bindir'}), text)
                if name != 'new dir exists' and s.exists():
                    self.assertFalse((s / 'teardown-r2').exists(), name)


class RelocatedTeardownFC2(Relocated):
    """The fresh-cycle 2 payloads (revision r3) on a relocated lab02 root."""
    PIN = teardown_pin('teardown-fc2-run.sh')

    def stage(self):
        s = self.at(FC2_STAGE)
        (s / 'teardown-r3').mkdir(parents=True, mode=0o700)
        os.chmod(s, 0o700)
        return s

    def fake_tool(self, mode=0o500):
        tool = self.stage() / 'teardown-r3' / 'lab-m3-teardown'
        self.write(tool, '#!/bin/sh\nprintf "%%s\\n" "$@" > "%s.argv"\nps -o args= -p $PPID > "%s.parent"\necho tool_ran\n'
                   % (self.log, self.log), mode)
        return tool, sha(tool)

    def test_stage_dirs_once(self):
        result = self.send('teardown-fc2-stage.sh', {'WHAT': 'dirs'})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('teardown_fc2_stage_dirs_done', result.stdout)
        self.assertEqual(self.mode(self.at(FC2_STAGE)), 0o700)
        self.assertEqual(self.mode(self.at(FC2_STAGE + '/teardown-r3')), 0o700)
        self.assertEqual(os.listdir(str(self.at(FC2_STAGE))), ['teardown-r3'])
        self.assert_refused(self.send('teardown-fc2-stage.sh', {'WHAT': 'dirs'}), 'already exists')
        # The 18 November stage is a different directory and stays untouched.
        self.assertFalse(self.at('/opt/agents-cloud-lab/m3-teardown-20261118').exists())

    def test_stage_binary_refuses_links_extras_and_checks_the_pin(self):
        self.assert_refused(self.send('teardown-fc2-stage.sh', {'WHAT': 'binary'}, pins=[(self.PIN, 'f' * 64)]),
                            'teardown-r3 is not the root 0700 binary directory')
        tool, digest = self.fake_tool(0o644)
        link = tool.parent / 'other'
        os.link(str(tool), str(link))
        self.assert_refused(self.send('teardown-fc2-stage.sh', {'WHAT': 'binary'}, pins=[(self.PIN, digest)]),
                            'not a single-link regular file')
        os.unlink(str(link))
        self.write(tool.parent / '.hidden', 'x')
        self.assert_refused(self.send('teardown-fc2-stage.sh', {'WHAT': 'binary'}, pins=[(self.PIN, digest)]),
                            'teardown-r3 holds .hidden')
        os.unlink(str(tool.parent / '.hidden'))
        self.assertEqual(self.mode(tool), 0o644)
        result = self.send('teardown-fc2-stage.sh', {'WHAT': 'binary'}, pins=[(self.PIN, 'f' * 64)])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('FAILED', result.stdout)
        self.assertNotIn('teardown_fc2_stage_binary_done', result.stdout)
        result = self.send('teardown-fc2-stage.sh', {'WHAT': 'binary'}, pins=[(self.PIN, digest)])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.mode(tool), 0o500)
        tool.unlink()
        os.symlink('/bin/sh', str(tool))
        self.assert_refused(self.send('teardown-fc2-stage.sh', {'WHAT': 'binary'}, pins=[(self.PIN, digest)]),
                            'not a single-link regular file')

    def test_run_checks_boot_pin_and_mode_before_exec(self):
        tool, digest = self.fake_tool()
        plan = {'ACTION': 'plan', 'DATABASE': 'keep'}
        self.assert_refused(self.send('teardown-fc2-run.sh', plan, pins=[(self.PIN, 'f' * 64)]), 'differs from its pin')
        os.chmod(tool, 0o700)
        self.assert_refused(self.send('teardown-fc2-run.sh', plan, pins=[(self.PIN, digest)]), 'not root 0500 single-link')
        os.chmod(tool, 0o500)
        (self.root / 'proc/sys/kernel/random/boot_id').write_text('0' * 8 + LAB02_BOOT[8:] + '\n')
        self.assert_refused(self.send('teardown-fc2-run.sh', plan, pins=[(self.PIN, digest)]), 'not on the installation boot')
        self.assertFalse(Path(str(self.log) + '.argv').exists())

    def test_run_execs_the_pinned_tool_with_the_revoked_path(self):
        tool, digest = self.fake_tool()
        for values, argv in (
                ({'ACTION': 'plan', 'DATABASE': 'drop'},
                 ['plan', '--boot-id', LAB02_BOOT, '--revocation', 'revoked', '--database', 'drop']),
                ({'ACTION': 'plan', 'DATABASE': 'keep'},
                 ['plan', '--boot-id', LAB02_BOOT, '--revocation', 'revoked', '--database', 'keep']),
                ({'ACTION': 'apply', 'MANIFEST_SHA': H64}, ['apply', '--manifest-sha256', H64])):
            result = self.send('teardown-fc2-run.sh', values, pins=[(self.PIN, digest)])
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn('tool_ran', result.stdout)
            self.assertEqual(Path(str(self.log) + '.argv').read_text().splitlines(), argv)
            self.assertNotIn('refuse()', Path(str(self.log) + '.parent').read_text())

    def test_unfilled_pin_refuses_before_touching_the_binary(self):
        tool, _ = self.fake_tool(0o644)
        for name, values in (('teardown-fc2-stage.sh', {'WHAT': 'binary'}),
                             ('teardown-fc2-run.sh', {'ACTION': 'plan', 'DATABASE': 'keep'})):
            result = self.send(name, values, pins=[(self.PIN, PIN_PLACEHOLDER)])
            self.assert_refused(result, 'teardown binary pin is not filled in')
        self.assertEqual(self.mode(tool), 0o644)
        self.assertFalse(Path(str(self.log) + '.argv').exists())


def purge_pin(name):
    """The PURGE_SHA value a purge payload carries: 64 hex, or the placeholder before the pins PR."""
    found = re.findall(r"^PURGE_SHA='([^'\n]*)'$", (FRESH / name).read_text(), re.M)
    assert len(found) == 1 and (found[0] == PIN_PLACEHOLDER or re.match(r'^[0-9a-f]{64}$', found[0])), (name, found)
    return found[0]


class PurgePayloads(unittest.TestCase):
    """The H3' purge payloads: bound to the 19 November archive only."""

    def test_pins_match_and_name_only_the_19_november_purge(self):
        pin = purge_pin('purge-run.sh')
        self.assertEqual(purge_pin('purge-stage.sh'), pin)
        self.assertNotEqual(pin, 'ba5e392c4d9123acbf12f56251b8cdb7ba56a257a13b9e24a92ecf8a77e24059')
        for name in ('purge-stage.sh', 'purge-run.sh'):
            text = (FRESH / name).read_text()
            self.assertIn(PURGE_STAGE + '/purge-r1/lab-m3-purge' if name == 'purge-run.sh' else PURGE_STAGE, text)
            self.assertNotIn('20261118', text)
        fresh = (ROOT / 'docs/runbooks/m3-lab02-fresh-cycle.md').read_text()
        self.assertIn('`%s`' % pin, fresh)
        spec = (ROOT / 'internal/m3purge/spec.go').read_text()
        self.assertIn('Stage   = m3teardown.LabRoot + "/m3-purge-20261119"', spec)
        env = (ROOT / 'internal/m3purge/env.go').read_text()
        self.assertIn('ManifestSHA256: "%s"' % MANIFEST19, env)
        report = (ROOT / 'docs/reports/m3-lab02-fresh-cycle2-teardown-2026-11-19.md').read_text()
        self.assertIn(MANIFEST19, report)
        for a in ANCHORS19:
            self.assertIn('`%s`' % a, report)

    def test_run_binds_action_arguments(self):
        good = VALID['purge-run.sh']
        for values in (dict(good, PLAN_SHA=H64), dict(good, ANCHORS=','.join(ANCHORS18)),
                       dict(good, ANCHORS=','.join(ANCHORS19[:3])), dict(good, ANCHORS=','.join(ANCHORS19) + ',/etc/x-m3-20261119'),
                       {'ACTION': 'apply', 'PLAN_SHA': H64, 'MANIFEST_SHA': H64},
                       {'ACTION': 'apply', 'PLAN_SHA': H64, 'ANCHORS': ','.join(ANCHORS19)}, {'ACTION': 'apply'}):
            result = send('purge-run.sh', values)
            self.assertEqual(result.returncode, 2, values)
            self.assertTrue(result.stdout.startswith('refused: ') and 'root' not in result.stdout, (values, result.stdout))
        self.assertIn(send('purge-run.sh', {'ACTION': 'apply', 'PLAN_SHA': H64}).stdout.strip(),
                      ('refused: run as root', 'refused: not lab02 (hostname)'))

    def test_observe_never_prints_file_contents(self):
        text = (FRESH / 'purge-observe.sh').read_text()
        for forbidden in ('cat "$p"', 'cat "$a', 'head ', 'tail ', 'od ', 'xxd', 'strings ', 'base64'):
            self.assertNotIn(forbidden, text)
        # The class table equals the tool's allowlist.
        go = (ROOT / 'internal/m3purge/spec.go').read_text()
        classes = set(re.findall(r'Class: "([a-z-]+)"', go))
        self.assertEqual(classes, set(re.findall(r'echo ([a-z-]+) ;;', text)) | {'node-identity', 'node-certificate-recovery'})


class RelocatedPurge(Relocated):
    PIN = purge_pin('purge-run.sh')

    def setUp(self):
        super().setUp()
        (self.bin / 'find').unlink()  # the observation needs the real find

    def stage(self):
        s = self.at(PURGE_STAGE)
        (s / 'purge-r1').mkdir(parents=True, mode=0o700)
        os.chmod(s, 0o700)
        return s

    def fake_tool(self, mode=0o500):
        tool = self.stage() / 'purge-r1' / 'lab-m3-purge'
        self.write(tool, '#!/bin/sh\nprintf "%%s\\n" "$@" > "%s.argv"\necho tool_ran\n' % self.log, mode)
        return tool, sha(tool)

    def test_stage_dirs_once_after_the_teardown(self):
        self.assert_refused(self.send('purge-stage.sh', {'WHAT': 'dirs'}), 'teardown receipt is missing')
        self.write(self.at('/opt/agents-cloud-lab/m3-teardown-20261119/state/complete.json'), '{}')
        result = self.send('purge-stage.sh', {'WHAT': 'dirs'})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('purge_stage_dirs_done', result.stdout)
        self.assertEqual(self.mode(self.at(PURGE_STAGE)), 0o700)
        self.assertEqual(os.listdir(str(self.at(PURGE_STAGE))), ['purge-r1'])
        self.assert_refused(self.send('purge-stage.sh', {'WHAT': 'dirs'}), 'already exists')

    def test_stage_binary_refuses_links_extras_and_checks_the_pin(self):
        tool, digest = self.fake_tool(0o644)
        link = tool.parent / 'other'
        os.link(str(tool), str(link))
        self.assert_refused(self.send('purge-stage.sh', {'WHAT': 'binary'}, pins=[(self.PIN, digest)]), 'not a single-link regular file')
        os.unlink(str(link))
        self.write(tool.parent / '.hidden', 'x')
        self.assert_refused(self.send('purge-stage.sh', {'WHAT': 'binary'}, pins=[(self.PIN, digest)]), 'purge-r1 holds .hidden')
        os.unlink(str(tool.parent / '.hidden'))
        result = self.send('purge-stage.sh', {'WHAT': 'binary'}, pins=[(self.PIN, 'f' * 64)])
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn('purge_stage_binary_done', result.stdout)
        result = self.send('purge-stage.sh', {'WHAT': 'binary'}, pins=[(self.PIN, digest)])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.mode(tool), 0o500)

    def test_run_checks_pin_and_mode_then_execs_with_exactly_the_inputs(self):
        tool, digest = self.fake_tool()
        plan = VALID['purge-run.sh']
        self.assert_refused(self.send('purge-run.sh', plan, pins=[(self.PIN, 'f' * 64)]), 'differs from its pin')
        os.chmod(tool, 0o700)
        self.assert_refused(self.send('purge-run.sh', plan, pins=[(self.PIN, digest)]), 'not root 0500 single-link')
        os.chmod(tool, 0o500)
        self.assertFalse(Path(str(self.log) + '.argv').exists())
        for values, argv in ((plan, ['plan', '--manifest-sha256', H64, '--anchors', ','.join(ANCHORS19)]),
                             ({'ACTION': 'apply', 'PLAN_SHA': H64}, ['apply', '--plan-sha256', H64])):
            result = self.send('purge-run.sh', values, pins=[(self.PIN, digest)])
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(Path(str(self.log) + '.argv').read_text().splitlines(), argv)

    def test_unfilled_pin_refuses_before_touching_the_binary(self):
        tool, _ = self.fake_tool(0o644)
        for name, values in (('purge-stage.sh', {'WHAT': 'binary'}), ('purge-run.sh', VALID['purge-run.sh'])):
            self.assert_refused(self.send(name, values, pins=[(self.PIN, PIN_PLACEHOLDER)]), 'purge binary pin is not filled in')
        self.assertEqual(self.mode(tool), 0o644)

    def archive(self, anchors, secret_text):
        etc, _, varlib, data = anchors
        self.write(self.at(etc + '/owner.json'), '{"archive_id":"x"}\n')
        self.write(self.at(etc + '/control-plane-configuration/private/server-key.pem'), secret_text + ' leaf key')
        self.write(self.at(etc + '/control-plane-configuration/private/server.pem'), 'leaf cert')
        self.write(self.at(etc + '/input-configuration/ticket'), secret_text + ' ticket')
        self.write(self.at(varlib + '/server-ca/ca-key.pem'), secret_text + ' ca key')
        self.write(self.at(data + '/service-agent/identity.json'), secret_text + ' identity')
        self.write(self.at(data + '/service-agent/certificate-recovery-' + 'a' * 64 + '.json'), secret_text + ' recovery')
        self.write(self.at(data + '/service-agent/certificate-recovery-' + 'g' * 64 + '.json'), 'not a match')
        self.write(self.at(data + '/service-agent/.identity-12x'), 'not a match')
        self.write(self.at(data + '/service-agent/.certificate-recovery-4711'), secret_text + ' tmp recovery')
        self.write(self.at(data + '/service-agent/.certificate-recovery-47x'), 'not a match')
        os.makedirs(str(self.at(anchors[1] + '/install-tool')))

    def test_observe_lists_identities_tags_secrets_and_withholds_ticket_hashes(self):
        self.archive(ANCHORS19, 'SECRET-19')
        self.archive(ANCHORS18, 'SECRET-18')
        self.write(self.at('/opt/agents-cloud-lab/m3-teardown-20261119/state/manifest.json'), '{}')
        os.makedirs(str(self.at('/opt/agents-cloud-lab/m3-teardown-20261119/state/steps')))
        result = self.send('purge-observe.sh', {'WHEN': 'before'})
        out = result.stdout
        self.assertEqual(result.returncode, 0, out + result.stderr)
        self.assertNotIn('SECRET-', out)
        self.assertIn(' withheld input-configuration/ticket class=enrollment-ticket', out)
        ticket = hashlib.sha256(b'SECRET-19 ticket').hexdigest()
        self.assertNotIn(ticket, out)
        key = hashlib.sha256(b'SECRET-19 leaf key').hexdigest()
        self.assertIn(' %s control-plane-configuration/private/server-key.pem class=server-tls-key' % key, out)
        self.assertRegex(out, r' [0-9a-f]{64} control-plane-configuration/private/server.pem\n')
        self.assertIn('certificate-recovery-' + 'a' * 64 + '.json class=node-certificate-recovery', out)
        self.assertIn('certificate-recovery-' + 'g' * 64 + '.json\n', out)
        self.assertIn('service-agent/.identity-12x\n', out)
        self.assertIn('service-agent/.certificate-recovery-4711 class=node-certificate-recovery', out)
        self.assertIn('service-agent/.certificate-recovery-47x\n', out)
        self.assertIn('secret_matches=6\n', out)
        self.assertEqual(out.count('retained='), 4)
        self.assertIn('MISSING complete.json', out)
        self.assertTrue(out.endswith('secret_matches=6\n'), out[-200:])
        # After a purge the tags are gone.
        for rel in ('control-plane-configuration/private/server-key.pem', 'input-configuration/ticket'):
            os.unlink(str(self.at(ANCHORS19[0] + '/' + rel)))
        os.unlink(str(self.at(ANCHORS19[2] + '/server-ca/ca-key.pem')))
        for rel in ('identity.json', 'certificate-recovery-' + 'a' * 64 + '.json', '.certificate-recovery-4711'):
            os.unlink(str(self.at(ANCHORS19[3] + '/service-agent/' + rel)))
        self.assertTrue(self.send('purge-observe.sh', {'WHEN': 'after'}).stdout.endswith('secret_matches=0\n'))


MAC_PURGE = FRESH / 'mac-secret-purge.py'


def load_mac_purge():
    spec = importlib.util.spec_from_file_location('mac_secret_purge', str(MAC_PURGE))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class MacSecretPurge(unittest.TestCase):
    """The Mac half of the H3' purge, on a temporary home directory."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(os.path.realpath(self.tmp.name))
        self.dir = self.home / '.local/share/agents-cloud-tools/m3-lab02-install-20261119-retired'
        self.dir.mkdir(parents=True)
        os.chmod(str(self.dir), 0o700)
        self.state = self.home / 'purge-state'
        files = {'admin.password': 'pw-admin', 'operator.password': 'pw-op', 'foreign-owner.password': 'pw-fo',
                 'bootstrap.token': 'tok', 'node.ticket': 'ticket', 'm3-forward-key': 'PRIVATE KEY',
                 'm3-forward-key.pub': 'ssh-ed25519 AAAA', 'm3-guest-known-hosts': 'hosts', 'task-guest-ssh.conf': 'conf',
                 'server-ca.pem': 'ca', 'fetch-token.sh': '#!/bin/sh\n', 'state-admin/session.json': 'cookie',
                 'state-admin/.lock': '', 'state-admin/request-operator-m3-20261119-quota.json': '{"key":"k"}',
                 'state-admin/nested/cache.json': 'c2', 'state-viewer/session.json': 'cookie2'}
        for rel, text in files.items():
            p = self.dir / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text)
            os.chmod(str(p), 0o600)
        self.env = mock.patch.dict(os.environ, {'HOME': str(self.home)})
        self.env.start()
        self.mod = load_mac_purge()

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    REMOVED = ['admin.password', 'bootstrap.token', 'foreign-owner.password', 'm3-forward-key', 'node.ticket',
               'operator.password', 'state-admin/session.json', 'state-viewer/session.json']

    def listing(self):
        out = set()
        for base, dirs, files in os.walk(str(self.dir)):
            for n in dirs + files:
                out.add(os.path.relpath(os.path.join(base, n), str(self.dir)))
        return out

    def test_plan_apply_removes_exactly_the_allowlisted_files(self):
        before = self.listing()
        sha, p = self.mod.plan(str(self.dir), str(self.state))
        self.assertEqual([r['rel'] for r in p['removals']], self.REMOVED)
        self.assertEqual(self.listing(), before)
        self.assertEqual(stat.S_IMODE(os.stat(str(self.state / 'plan.json')).st_mode), 0o600)
        rsha, rc = self.mod.apply(str(self.dir), str(self.state), sha)
        self.assertEqual(self.listing(), before - set(self.REMOVED))
        self.assertIn('m3-forward-key.pub', rc['kept'])
        self.assertIn('state-admin/nested', rc['kept'])
        # Only the session is a CLI credential: request records, the lock and other state stay.
        for kept in ('state-admin/.lock', 'state-admin/request-operator-m3-20261119-quota.json', 'state-admin/nested/cache.json'):
            self.assertIn(kept, rc['kept'])
        # Idempotent.
        self.assertEqual(self.mod.apply(str(self.dir), str(self.state), sha)[0], rsha)
        with self.assertRaises(self.mod.Refused):
            self.mod.plan(str(self.dir), str(self.state))

    def test_refuses_other_directories(self):
        other = self.home / '.local/share/agents-cloud-tools/m3-lab02-install-20261118-retired'
        other.mkdir()
        os.chmod(str(other), 0o700)
        for d in (other, self.dir.parent, self.home):
            with self.assertRaises(self.mod.Refused):
                self.mod.plan(str(d), str(self.state))
        link = self.home / 'link'
        os.symlink(str(self.dir), str(link))
        with self.assertRaises(self.mod.Refused):
            self.mod.plan(str(link), str(self.state))
        os.chmod(str(self.dir), 0o755)
        with self.assertRaises(self.mod.Refused):
            self.mod.plan(str(self.dir), str(self.state))
        os.chmod(str(self.dir), 0o700)
        with self.assertRaises(self.mod.Refused):
            self.mod.plan(str(self.dir), str(self.dir / 'state'))

    def tamper_cases(self):
        def rewrite(d):
            (d / 'admin.password').write_text('pw-admiN')

        def replace(d):
            (d / 'node.ticket.new').write_text('ticket')
            os.chmod(str(d / 'node.ticket.new'), 0o600)
            os.rename(str(d / 'node.ticket.new'), str(d / 'node.ticket'))

        def hardlink(d):
            os.link(str(d / 'm3-forward-key'), str(d / 'state-viewer/copy'))

        def symlink(d):
            os.symlink('/etc/hosts', str(d / 'extra'))

        def extra(d):
            (d / 'notes.txt').write_text('x')

        def kept_changed(d):
            (d / 'm3-forward-key.pub').write_text('ssh-ed25519 BBBB')

        def widened(d):
            os.chmod(str(d / 'bootstrap.token'), 0o644)
        return (rewrite, replace, hardlink, symlink, extra, kept_changed, widened)

    def test_tampering_between_plan_and_apply_refuses_before_any_removal(self):
        for tamper in self.tamper_cases():
            with self.subTest(tamper.__name__):
                self.tearDown()
                self.setUp()
                sha, _ = self.mod.plan(str(self.dir), str(self.state))
                tamper(self.dir)
                before = self.listing()
                with self.assertRaises(self.mod.Refused):
                    self.mod.apply(str(self.dir), str(self.state), sha)
                self.assertEqual(self.listing(), before)

    def test_widened_or_linked_secret_refuses_plan(self):
        os.chmod(str(self.dir / 'node.ticket'), 0o644)
        with self.assertRaises(self.mod.Refused):
            self.mod.plan(str(self.dir), str(self.state))
        os.chmod(str(self.dir / 'node.ticket'), 0o600)
        # A second name outside the directory: only the link count shows it.
        os.link(str(self.dir / 'bootstrap.token'), str(self.home / 'copy'))
        with self.assertRaises(self.mod.Refused):
            self.mod.plan(str(self.dir), str(self.state))
        os.unlink(str(self.home / 'copy'))
        os.symlink('/etc/hosts', str(self.dir / 'state-viewer/link'))
        with self.assertRaises(self.mod.Refused):
            self.mod.plan(str(self.dir), str(self.state))
        self.assertFalse((self.state / 'plan.json').exists())

    def test_plan_is_one_run(self):
        self.mod.plan(str(self.dir), str(self.state))
        with self.assertRaises(self.mod.Refused):
            self.mod.plan(str(self.dir), str(self.state))

    def test_changes_while_apply_runs_refuse(self):
        for name, change in (('later secret rewritten', lambda: (self.dir / 'operator.password').write_text('pw-oq')),
                             ('kept file changed', lambda: (self.dir / 'server-ca.pem').write_text('cb'))):
            with self.subTest(name):
                self.tearDown()
                self.setUp()
                sha, _ = self.mod.plan(str(self.dir), str(self.state))
                real_unlink = os.unlink
                fired = {}

                def unlink(p, *a, **k):
                    real_unlink(p, *a, **k)
                    if not fired:
                        fired['x'] = True
                        change()
                with mock.patch.object(self.mod.os, 'unlink', unlink):
                    with self.assertRaises(self.mod.Refused):
                        self.mod.apply(str(self.dir), str(self.state), sha)
                self.assertFalse((self.state / 'receipt.json').exists())
                if name == 'later secret rewritten':
                    self.assertTrue((self.dir / 'operator.password').exists())

    def test_crash_resume(self):
        for crash_at in range(3):
            for phase in ('after-intent', 'after-unlink'):
                with self.subTest(crash_at=crash_at, phase=phase):
                    self.tearDown()
                    self.setUp()
                    sha, _ = self.mod.plan(str(self.dir), str(self.state))
                    before = self.listing()
                    calls = {'n': 0}
                    real_unlink, real_write = os.unlink, self.mod.write_new

                    def unlink(p, *a, **k):
                        if calls['n'] == crash_at:
                            if phase == 'after-unlink':
                                real_unlink(p, *a, **k)
                            raise OSError('simulated crash')
                        calls['n'] += 1
                        return real_unlink(p, *a, **k)
                    with mock.patch.object(self.mod.os, 'unlink', unlink):
                        with self.assertRaises(OSError):
                            self.mod.apply(str(self.dir), str(self.state), sha)
                    self.mod.write_new = real_write
                    _, rc = self.mod.apply(str(self.dir), str(self.state), sha)
                    self.assertEqual(self.listing(), before - set(self.REMOVED))
                    absent = [r['rel'] for r in rc['removed'] if r['absent_at_resume']]
                    self.assertEqual(absent, [self.REMOVED[crash_at]] if phase == 'after-unlink' else [])

    def test_plan_sha_and_journal_are_bound(self):
        sha, _ = self.mod.plan(str(self.dir), str(self.state))
        with self.assertRaises(self.mod.Refused):
            self.mod.apply(str(self.dir), str(self.state), 'b' * 64)
        os.mkdir(str(self.state / 'steps'), 0o700)
        (self.state / 'steps/999.done.json').write_text('{}\n')
        with self.assertRaises(self.mod.Refused):
            self.mod.apply(str(self.dir), str(self.state), sha)
        self.assertTrue((self.dir / 'admin.password').exists())

    def test_cli_requires_isolated_mode_and_never_prints_secret_hashes_of_tickets(self):
        env = {'HOME': str(self.home), 'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'}
        result = subprocess.run(['/usr/bin/python3', str(MAC_PURGE), 'observe', '--dir', str(self.dir)], capture_output=True, text=True, env=env)
        self.assertEqual((result.returncode, result.stdout.strip()), (2, 'refused: run with python3 -I'))
        result = subprocess.run(['/usr/bin/python3', '-I', str(MAC_PURGE), 'observe', '--dir', str(self.dir)], capture_output=True, text=True, env=env)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(' withheld node.ticket class=enrollment-ticket', result.stdout)
        self.assertNotIn(hashlib.sha256(b'ticket').hexdigest(), result.stdout)
        self.assertTrue(result.stdout.endswith('i1_private_matches=0\nsecret_matches=8\n'), result.stdout)
        for secret in ('pw-admin', 'PRIVATE KEY', 'cookie'):
            self.assertNotIn(secret, result.stdout)
        result = subprocess.run(['/usr/bin/python3', '-I', str(MAC_PURGE), 'plan', '--dir', str(self.dir), '--state', str(self.state)],
                                capture_output=True, text=True, env=env)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('remove enrollment-ticket node.ticket ', result.stdout)
        self.assertNotIn(hashlib.sha256(b'ticket').hexdigest(), result.stdout)
        self.assertIn('keep file m3-forward-key.pub', result.stdout)
        self.assertIn('kept_secret_like fetch-token.sh', result.stdout)
        sha_line = result.stdout.strip().splitlines()[-1]
        self.assertRegex(sha_line, r'^plan_sha256=[0-9a-f]{64} removals=8$')


    def i1_private(self, files):
        private = self.home / '.local/share/agents-cloud-tools/m3-lab02-install-20261119/private'
        for rel, text in files.items():
            p = private / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text)
            os.chmod(str(p), 0o600)
        return private

    def test_refuses_while_allowlisted_files_are_still_in_i1_private(self):
        # Non-secret installation files there are fine (the 19 November layout).
        private = self.i1_private({'server-ca.pem': 'ca', 'role-owner.json': '{}', '.lock': '', 'fetch-token.sh': '#!/bin/sh\n',
                                   'state-admin/.lock': '', 'state-admin/request-operator-x.json': '{}'})
        sha, _ = self.mod.plan(str(self.dir), str(self.state))
        for rel in ('admin.password', 'bootstrap.token', 'node.ticket', 'state-owner/session.json'):
            with self.subTest(rel):
                self.i1_private({rel: 'secret'})
                before = self.listing()
                with self.assertRaises(self.mod.Refused) as cm:
                    self.mod.apply(str(self.dir), str(self.state), sha)
                self.assertIn(rel, str(cm.exception))
                self.assertNotIn('secret', str(cm.exception).replace('secret_', ''))
                self.assertEqual(self.listing(), before)
                self.assertFalse((self.state / 'steps').exists())
                self.assertTrue((private / rel).exists())
                os.unlink(str(private / rel))
        self.i1_private({'viewer.password': 'pw'})
        with self.assertRaises(self.mod.Refused):
            self.mod.plan(str(self.dir), str(self.home / 'other-state'))
        self.assertFalse((self.home / 'other-state').exists())
        lines = self.mod.observe_leftovers()
        self.assertEqual(lines, ['still_in_i1_private account-password viewer.password', 'i1_private_matches=1'])
        # A symlinked $I1/private is refused, not followed.
        os.unlink(str(private / 'viewer.password'))
        os.rename(str(private), str(private) + '.real')
        os.symlink(str(private) + '.real', str(private))
        with self.assertRaises(self.mod.Refused):
            self.mod.observe_leftovers()
        os.unlink(str(private))
        os.rename(str(private) + '.real', str(private))
        self.mod.apply(str(self.dir), str(self.state), sha)

    def test_directory_swapped_around_a_secret_during_apply_refuses(self):
        # The same inode, moved into a replacement directory after the whole-directory check:
        # only the per-directory identity check (descriptors from D down) sees it.
        sha, _ = self.mod.plan(str(self.dir), str(self.state))
        real_unlink = os.unlink
        fired = {}

        def unlink(p, *a, **k):
            real_unlink(p, *a, **k)
            if not fired:
                fired['x'] = True
                v = self.dir / 'state-viewer'
                os.mkdir(str(self.dir / 'state-viewer.new'), 0o700)
                os.rename(str(v / 'session.json'), str(self.dir / 'state-viewer.new/session.json'))
                os.rename(str(v), str(self.dir / 'state-viewer.old'))
                os.rename(str(self.dir / 'state-viewer.new'), str(v))
        with mock.patch.object(self.mod.os, 'unlink', unlink):
            with self.assertRaises(self.mod.Refused) as cm:
                self.mod.apply(str(self.dir), str(self.state), sha)
        self.assertIn('state-viewer', str(cm.exception))
        self.assertTrue((self.dir / 'state-viewer/session.json').exists())
        self.assertFalse((self.state / 'receipt.json').exists())

    def test_unlink_acts_on_the_verified_directory_not_the_path(self):
        # The directory is swapped after its descriptor was opened and checked: the verified
        # inode (now under state-viewer.old) is the one removed; the replacement at the old
        # path is untouched, and the final check refuses.
        sha, _ = self.mod.plan(str(self.dir), str(self.state))
        real_lstat = os.lstat
        looks = {'n': 0}

        def lstat(p, *a, **k):
            st = real_lstat(p, *a, **k)
            if k.get('dir_fd') is not None and p == 'session.json':
                looks['n'] += 1
                if looks['n'] == 4:  # 1-3: state-admin's three looks; 4: state-viewer's first
                    v = self.dir / 'state-viewer'
                    os.rename(str(v), str(self.dir / 'state-viewer.old'))
                    os.mkdir(str(v), 0o700)
                    (v / 'session.json').write_text('other')
            return st
        with mock.patch.object(self.mod.os, 'lstat', lstat):
            with self.assertRaises(self.mod.Refused):
                self.mod.apply(str(self.dir), str(self.state), sha)
        self.assertEqual((self.dir / 'state-viewer/session.json').read_text(), 'other')
        self.assertFalse((self.dir / 'state-viewer.old/session.json').exists())
        self.assertFalse((self.state / 'receipt.json').exists())

    def test_change_after_verify_refuses(self):
        # A chmod to the same mode after the hash: inode, size and links are unchanged,
        # only ctime shows it.
        sha, _ = self.mod.plan(str(self.dir), str(self.state))
        real_write = self.mod.write_new

        def write_new(path, v):
            out = real_write(path, v)
            if path.endswith('000.intent.json'):
                time.sleep(0.01)
                os.chmod(str(self.dir / 'admin.password'), 0o600)
            return out
        with mock.patch.object(self.mod, 'write_new', write_new):
            with self.assertRaises(self.mod.Refused) as cm:
                self.mod.apply(str(self.dir), str(self.state), sha)
        self.assertIn('changed after it was verified', str(cm.exception))
        self.assertTrue((self.dir / 'admin.password').exists())


class RelocatedRelease(Relocated):
    REL, DAY = H8, '20261120'
    T = '/opt/agents-cloud-lab/release-m3-0123abcd-20261120'
    B = 'agents-cloud-v0.0.0-lab+m3.0123abcd-linux-amd64'
    VERIFY = r"""import json, sys
a = dict(zip(sys.argv[1::2], sys.argv[2::2]))
mode = __import__('os').environ.get('FAKE_VERIFY', 'ok')
if mode == 'fail' or (a['--version'] != 'v0.0.0-lab+m3.0123abcd' and mode != 'acceptall'):
    sys.exit('Release bootstrap verification failed; no artifact executed.')
import hashlib
digest = hashlib.sha256(open(a['--companion'], 'rb').read()).hexdigest()
print(json.dumps({'verified': mode != 'lie', 'executed': False, 'sha256': digest, 'version': a['--version']}))
"""
    COMPANION = """#!/bin/sh
echo "$1 $2" >> "%s.companion"
if [ "$2" = verify ]; then echo '{"operation":"verify","manifest":{"source_commit":"c","archive":{"sha256":"a"}}}'; exit 0; fi
while [ $# -gt 1 ]; do [ "$1" = --destination ] && d=$2; shift; done
mkdir -p "$d/bin" "$d/share/systemd" && echo x > "$d/bin/x" && echo u > "$d/share/systemd/u" && echo '{"operation":"extract"}'
"""

    def setUp(self):
        super().setUp()
        t = self.at(self.T)
        for d in ('dist', 'trust', 'tools'):
            (t / d).mkdir(parents=True)
        os.chmod(t, 0o700)
        self.files = {}
        for suffix in ('tar.gz', 'manifest.json', 'manifest.sig'):
            self.files[suffix] = self.write(t / 'dist' / ('%s.%s' % (self.B, suffix)), suffix)
        self.files['vmctl'] = self.write(t / 'dist' / (self.B + '.vmctl'), self.COMPANION % self.log, 0o644)
        self.files['key'] = self.write(t / 'trust/release-signing-test.pub.pem', 'public key')
        self.verify = self.write(t / 'tools/verify-bootstrap.py', self.VERIFY)
        self.values = {'REL': self.REL, 'DAY': self.DAY, 'ARCHIVE_SHA': sha(self.files['tar.gz']),
                       'MANIFEST_SHA': sha(self.files['manifest.json']), 'SIG_SHA': sha(self.files['manifest.sig']),
                       'COMPANION_SHA': sha(self.files['vmctl']), 'KEY_SHA': sha(self.files['key'])}
        self.pins = [('34f2592d2625502c0e3983ebd02b2277a0edf529a6e604a331d4088531d749b6', sha(self.verify))]

    def companion_ran(self):
        return Path(str(self.log) + '.companion').exists()

    def test_stage_refuses_an_existing_directory(self):
        self.assert_refused(self.send('release-stage.sh', {'REL': self.REL, 'DAY': self.DAY}), 'already exists')
        result = self.send('release-stage.sh', {'REL': self.REL, 'DAY': '20261121'})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.mode(self.at('/opt/agents-cloud-lab/release-m3-0123abcd-20261121/dist')), 0o700)

    def test_verified_release_is_extracted(self):
        result = self.send('release-verify.sh', self.values, pins=self.pins)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for line in ('bootstrap_verified_companion', 'refused_as_expected', 'release_verified_and_extracted'):
            self.assertIn(line, result.stdout)
        self.assertEqual(Path(str(self.log) + '.companion').read_text().split(), ['release', 'verify', 'release', 'extract'])
        self.assertEqual(self.mode(self.files['tar.gz']), 0o400)

    def test_refuses_before_any_change(self):
        t = self.at(self.T)
        extra = self.write(t / 'dist/other.bin', 'x')
        self.assert_refused(self.send('release-verify.sh', self.values, pins=self.pins), 'unexpected file dist/other.bin')
        extra.unlink()
        hidden = self.write(t / 'tools/.hidden', 'x')
        self.assert_refused(self.send('release-verify.sh', self.values, pins=self.pins), 'unexpected file tools/.hidden')
        hidden.unlink()
        self.files['key'].unlink()
        os.symlink(str(self.files['tar.gz']), str(self.files['key']))
        self.assert_refused(self.send('release-verify.sh', self.values, pins=self.pins), 'not a single-link regular file')
        self.files['key'].unlink()
        self.assert_refused(self.send('release-verify.sh', self.values, pins=self.pins), 'missing')
        self.write(self.files['key'], 'public key')
        (t / 'extracted').mkdir()
        self.assert_refused(self.send('release-verify.sh', self.values, pins=self.pins), 'already exists')
        (t / 'extracted').rmdir()
        os.chmod(t, 0o755)
        self.assert_refused(self.send('release-verify.sh', self.values, pins=self.pins), 'not the root 0700 release stage')
        self.assertEqual(self.mode(self.files['tar.gz']), 0o600)
        self.assertFalse(self.companion_ran())

    def test_companion_never_runs_unless_the_bootstrap_verified_it(self):
        cases = [(dict(self.values, ARCHIVE_SHA='f' * 64), {}, 'FAILED'),
                 (self.values, {'FAKE_VERIFY': 'fail'}, 'Release bootstrap verification failed'),
                 (self.values, {'FAKE_VERIFY': 'lie'}, 'AssertionError'),
                 (dict(self.values, COMPANION_SHA=self.values['KEY_SHA']), {}, 'FAILED'),
                 (self.values, {'FAKE_VERIFY': 'acceptall'}, 'UNEXPECTED_ACCEPT')]
        for values, env, text in cases:
            result = self.send('release-verify.sh', values, pins=self.pins, **env)
            self.assertNotEqual(result.returncode, 0, (env, result.stdout))
            self.assertIn(text, result.stdout + result.stderr, env)
            self.assertNotIn('release_verified_and_extracted', result.stdout)
            self.assertFalse(self.companion_ran(), (env, result.stdout))
            self.assertFalse(self.at(self.T + '/extracted').exists())


class RelocatedDesktop(Relocated):
    S = '/opt/agents-cloud-lab/desktop-build-0123abcd-20261120'
    R = '/opt/agents-cloud-lab/release-m3-0123abcd-20261120/extracted'
    VALUES = {'REL': H8, 'DAY': '20261120'}

    def setUp(self):
        super().setUp()
        self.s = self.at(self.S)
        self.s.mkdir(parents=True, mode=0o700)
        os.chmod(self.s, 0o700)
        self.agent = self.write(self.at(self.R + '/bin/guest-agent'), 'agent', 0o500)
        self.values = dict(self.VALUES, AGENT_SHA=sha(self.agent))

    def builder(self):
        builder = self.write(self.s / 'build-desktop-rootfs.sh',
                             '#!/bin/sh\necho "$1" >> "%s.builder"\necho "Build directory: /x/candidate-AbC123xy"\n' % self.log, 0o500)
        normalizer = self.write(self.s / 'normalize-linux-ext4.py', 'n', 0o500)
        self.write(self.s / 'guest-agent', 'agent', 0o500)
        return [('ddb49fc234aeac7197e0e65f45eaef7ff04a8b4cd9760a71b56af5c7ec6b9b78', sha(builder)),
                ('a4ac25cbcf1b2fe79d8fad833b1a7214b1e86507608777556fb459bbd06b3bf1', sha(normalizer))]

    def builds(self):
        p = Path(str(self.log) + '.builder')
        return p.read_text().splitlines() if p.exists() else []

    def test_stage_refuses_an_existing_directory(self):
        self.assert_refused(self.send('desktop-stage.sh', self.VALUES), 'already exists')

    def test_admission_refuses_before_copying_the_agent(self):
        self.assert_refused(self.send('desktop-admission.sh', self.values), 'teardown receipt missing')
        self.write(self.at('/opt/agents-cloud-lab/m3-teardown-20261118/state/complete.json'), '{}')
        for path in ('/etc/agents-cloud-services', '/var/lib/agents-cloud/service-agent', '/var/lib/agents-cloud-node'):
            self.at(path).mkdir(parents=True)
            self.assert_refused(self.send('desktop-admission.sh', self.values), 'installation path still present: ')
            self.at(path).rmdir()
        self.assert_refused(self.send('desktop-admission.sh', self.values, FAKE_LOADSTATE='loaded'), 'unit still loaded')
        self.assert_refused(self.send('desktop-admission.sh', self.values, FAKE_UNITS='agents-cloud-desktop-image-x.service'),
                            'builder unit already exists')
        self.assertFalse((self.s / 'guest-agent').exists())
        result = self.send('desktop-admission.sh', self.values)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn('check_FAILED input_pins', result.stdout)
        self.assertTrue(result.stdout.rstrip().endswith('ADMISSION_FAILED'))

    def test_build_runs_the_pinned_builder_once(self):
        pins = self.builder()
        self.assert_refused(self.send('desktop-build.sh', self.values), 'build input pins differ')
        self.assert_refused(self.send('desktop-build.sh', dict(self.values, AGENT_SHA='e' * 64), pins=pins), 'pins differ')
        self.assert_refused(self.send('desktop-build.sh', self.values, pins=pins, FAKE_UNITS='agents-cloud-desktop-image-x'),
                            'builder unit already exists')
        self.assertEqual(self.builds(), [])
        self.assertFalse((self.s / 'build.started').exists())
        result = self.send('desktop-build.sh', self.values, pins=pins)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('builder_exit=0', result.stdout)
        self.assertEqual(self.builds(), [str(self.s / 'guest-agent')])
        self.assert_refused(self.send('desktop-build.sh', self.values, pins=pins), 'already started')
        self.assertEqual(len(self.builds()), 1)


class RelocatedInstall(Relocated):
    S = '/opt/agents-cloud-lab/m3-install-0123abcd-20261120'
    TOOL = 'import json,sys\nprint(json.dumps(sys.argv[1:]))\nsys.exit(int(__import__("os").environ.get("FAKE_TOOL_RC","0")))\n'

    def setUp(self):
        super().setUp()
        self.s = self.at(self.S)

    def tool_dir(self, mode=0o400):
        """The tool directory, named (as on lab02) by the tool hash's first 8 hex digits."""
        digest = hashlib.sha256(self.TOOL.encode()).hexdigest()
        self.s = self.at('/opt/agents-cloud-lab/m3-install-%s-20261120' % digest[:8])
        self.s.mkdir(parents=True, mode=0o700)
        os.chmod(self.s, 0o700)
        tool = self.write(self.s / 'm3_lab02_install.py', self.TOOL, mode)
        self.write(self.s / 'm3-forward.pub', 'ssh-ed25519 AAAA m3-forward', mode)
        return tool, digest

    def values(self, digest, **extra):
        return dict({'TOOL8': digest[:8], 'DAY': '20261120', 'TOOL_SHA': digest}, **extra)

    def test_stage_dir_and_ticket_once(self):
        v = {'TOOL8': H8, 'DAY': '20261120'}
        self.assert_refused(self.send('install-stage.sh', dict(v, WHAT='ticket')), 'not the root 0700 tool directory')
        self.assertEqual(self.send('install-stage.sh', dict(v, WHAT='dir')).returncode, 0)
        self.assertEqual(self.mode(self.s), 0o700)
        self.assert_refused(self.send('install-stage.sh', dict(v, WHAT='dir')), 'already exists')
        self.assertEqual(self.send('install-stage.sh', dict(v, WHAT='ticket')).returncode, 0)
        ticket = self.s / 'node.ticket'
        self.assertEqual((self.mode(ticket), ticket.stat().st_size), (0o600, 0))
        self.assert_refused(self.send('install-stage.sh', dict(v, WHAT='ticket')), 'already exists')

    def test_seal_refuses_anything_but_the_uploaded_files(self):
        tool, digest = self.tool_dir(0o600)
        for name in ('other.py', '.hidden', '..hidden'):
            extra = self.write(self.s / name, 'x')
            self.assert_refused(self.send('install-seal.sh', self.values(digest)), 'unexpected file ' + name)
            extra.unlink()
        os.link(str(tool), str(self.s / 'test_m3_lab02_install.py'))
        self.assert_refused(self.send('install-seal.sh', self.values(digest)), 'not a single-link regular file')
        (self.s / 'test_m3_lab02_install.py').unlink()
        self.assertEqual(self.mode(tool), 0o600)
        result = self.send('install-seal.sh', self.values(digest[:8] + 'f' * 56))
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn('install_tool_sealed', result.stdout)
        result = self.send('install-seal.sh', self.values(digest))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((self.mode(tool), self.mode(self.s / 'm3-forward.pub')), (0o400, 0o400))

    def test_tool_runs_only_sealed_and_pinned_with_fixed_arguments(self):
        tool, digest = self.tool_dir(0o600)
        self.assert_refused(self.send('install-tool.sh', self.values(digest, STEP='preflight')), 'not sealed')
        os.chmod(tool, 0o400)
        self.assert_refused(self.send('install-tool.sh', self.values(digest[:8] + 'f' * 56, STEP='preflight')),
                            'hash differs')
        s = str(self.s)
        for step, extra, argv in (
                ('preflight', {}, ['preflight']), ('cp-prepare', {}, ['cp-prepare']),
                ('route-account', {}, ['route-account', '--public-key-file', s + '/m3-forward.pub']),
                ('cp-start', {}, ['cp-start', '--ttl', '15m']),
                ('node-prepare', {'NODE': NODE}, ['node-prepare', '--reserved-node-id', NODE, '--ticket-file', s + '/node.ticket'])):
            result = self.send('install-tool.sh', self.values(digest, STEP=step, **extra))
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn(json.dumps(argv) + '\n', result.stdout)
            self.assertIn('tool_exit=0', result.stdout)
        result = self.send('install-tool.sh', self.values(digest, STEP='cp-prepare'), FAKE_TOOL_RC='3')
        self.assertEqual(result.returncode, 3)
        self.assertIn('tool_exit=3', result.stdout)


class RelocatedNode(Relocated):
    VMCTL = """#!/bin/sh
echo "$*" >> "%s.vmctl"
case "$*" in
  "node install --preflight "*) echo '{"state":"PreflightPassed"}'; exit "${FAKE_PREFLIGHT_RC-0}" ;;
  "node service-plan "*) printf '%%s\\n' '{"plan_sha256":"p","config":{"installer":{}},"agent":{"sha256":"a"},"forwarding":{},"proposed_actions":["x"]}' > "$6" ;;
  "node service-apply "*) echo '{"state":"SplitServicesRunning"}' ;;
esac
"""

    def setUp(self):
        super().setUp()
        self.vmctl = self.write(self.at('/opt/agents-cloud/bin/vmctl'), self.VMCTL % self.log, 0o500)
        self.at('/etc/agents-cloud-input').mkdir(parents=True)
        self.plan = self.at('/etc/agents-cloud-input/service-plan.json')

    def calls(self):
        p = Path(str(self.log) + '.vmctl')
        return [l.split(' --')[0] for l in p.read_text().splitlines()] if p.exists() else []

    def test_plan_refuses_and_stops_on_a_failed_preflight(self):
        self.assert_refused(self.send('node-plan.sh', {'VMCTL_SHA': H64}), 'installed vmctl differs')
        v = {'VMCTL_SHA': sha(self.vmctl)}
        self.write(self.plan, '{}')
        self.assert_refused(self.send('node-plan.sh', v), 'already exists')
        self.plan.unlink()
        self.assertEqual(self.calls(), [])
        result = self.send('node-plan.sh', v, FAKE_PREFLIGHT_RC='1')
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn('preflight_exit=1', result.stdout)
        self.assertEqual(self.calls(), ['node install'])
        self.assertFalse(self.plan.exists())
        self.write(self.at('/var/run/reboot-required'), '')
        result = self.send('node-plan.sh', v)
        self.assertIn('reboot_required: stop', result.stdout)
        self.assertFalse(self.plan.exists())

    def test_plan_prints_the_review_fields_with_omitted_booleans_as_false(self):
        result = self.send('node-plan.sh', {'VMCTL_SHA': sha(self.vmctl)})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        fields = json.loads(result.stdout[result.stdout.index('{\n'):])
        self.assertIs(fields['enable_service'], False)
        self.assertIs(fields['automatic_qualification'], False)
        self.assertEqual(self.calls(), ['node install', 'node service-plan'])

    def test_apply_needs_the_reviewed_plan_and_vmctl(self):
        self.write(self.plan, '{"plan":1}')
        good = {'VMCTL_SHA': sha(self.vmctl), 'PLAN_SHA': sha(self.plan), 'ATTEMPT': 'apply'}
        for bad in (dict(good, PLAN_SHA=H64), dict(good, VMCTL_SHA=H64)):
            self.assert_refused(self.send('node-apply.sh', bad), 'differs from the reviewed hash')
        self.assertEqual(self.calls(), [])
        result = self.send('node-apply.sh', good)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(Path(str(self.log) + '.vmctl').read_text(), 'node service-apply --plan %s\n' % self.plan)


class RelocatedFetch(Relocated):
    def test_prints_only_a_regular_file(self):
        ca = self.at('/etc/agents-cloud/server-ca.pem')
        self.assert_refused(self.send('fetch.sh', {'WHAT': 'server-ca'}), 'missing')
        ca.parent.mkdir(parents=True)
        os.symlink(str(self.at('/etc/hostname')), str(ca))
        self.assert_refused(self.send('fetch.sh', {'WHAT': 'server-ca'}), 'missing')
        ca.unlink()
        self.write(ca, 'CERT\n')
        self.assertEqual(self.send('fetch.sh', {'WHAT': 'server-ca'}).stdout, 'CERT\n')


class RunbookPins(unittest.TestCase):
    PLACEHOLDER = '<pinned at merge>'

    def test_every_fresh_file_has_one_pin_row_and_filled_rows_match(self):
        text = (ROOT / 'docs/runbooks/m3-lab02-fresh-cycle.md').read_text()
        section = text[text.index('## Pins of the committed fresh-cycle files'):]
        section = section[:section.index('\n## ', 5)]
        rows = {}
        for name, value in re.findall(r'^\| `([^`]+)`[^|]*\| `([^`]+)` \|$', section, re.M):
            self.assertNotIn(name, rows)
            rows[name] = value
        expected = {p.name for p in FRESH.iterdir() if p.is_file() and p.name != 'README.md' and not p.name.startswith('.')}
        expected.add('scripts/lab/test_m3_lab02_fresh.py')
        self.assertEqual(set(rows), expected, 'every fresh-cycle payload and helper needs exactly one pin row')
        for name, value in rows.items():
            if value != self.PLACEHOLDER:
                path = ROOT / name if name.startswith('scripts/') else FRESH / name
                self.assertEqual(value, sha(path), name)


class TunnelSupervisor(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(os.path.realpath(self.tmp.name)) / 'install'
        (self.root / 'private').mkdir(parents=True)
        os.chmod(self.root, 0o700)
        os.chmod(self.root / 'private', 0o700)
        self.conf = self.root / 'private' / 'task-guest-ssh.conf'
        self.conf.write_text('Host m3-lab02-forward\n HostName 192.0.2.1\n')
        os.chmod(self.conf, 0o600)
        self.fake = Path(self.tmp.name) / 'bin'
        self.fake.mkdir()
        marker = Path(self.tmp.name) / 'ssh-ran'
        (self.fake / 'ssh').write_text('#!/bin/sh\ntouch %s\nexit 0\n' % marker)
        os.chmod(self.fake / 'ssh', 0o755)
        self.marker = marker

    def tearDown(self):
        self.tmp.cleanup()

    def run_supervisor(self, *args):
        env = {'PATH': '%s:/usr/bin:/bin' % self.fake, 'LC_ALL': 'C'}
        return subprocess.run([BASH, str(FRESH / 'tunnel-supervisor.sh')] + list(args), capture_output=True, text=True,
                              timeout=30, env=env)

    def assert_refused(self, result, text):
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn(text, result.stderr)
        self.assertFalse(self.marker.exists())

    def test_refuses_unsafe_inputs_without_starting_ssh(self):
        self.assert_refused(self.run_supervisor(), 'usage')
        self.assert_refused(self.run_supervisor('relative/dir', 'r1'), 'absolute path')
        self.assert_refused(self.run_supervisor(str(self.root), 'Bad Name'), 'name must match')
        os.chmod(self.root, 0o755)
        self.assert_refused(self.run_supervisor(str(self.root), 'r1'), 'must be mode 0700')
        os.chmod(self.root, 0o700)
        os.chmod(self.conf, 0o644)
        self.assert_refused(self.run_supervisor(str(self.root), 'r1'), 'must be mode 0600')
        os.chmod(self.conf, 0o600)
        self.conf.write_text('Host other\n')
        self.assert_refused(self.run_supervisor(str(self.root), 'r1'), 'Host m3-lab02-forward')

    def test_killing_the_supervisor_stops_ssh_and_records_it(self):
        pid_file = Path(self.tmp.name) / 'ssh-pid'
        (self.fake / 'ssh').write_text('#!/bin/sh\necho $$ > %s\nexec sleep 300\n' % pid_file)
        env = {'PATH': '%s:/usr/bin:/bin' % self.fake, 'LC_ALL': 'C'}
        sup = subprocess.Popen([BASH, str(FRESH / 'tunnel-supervisor.sh'), str(self.root), 'r2'], env=env,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            for _ in range(100):
                if pid_file.exists() and pid_file.read_text().strip():
                    break
                time.sleep(0.05)
            ssh_pid = int(pid_file.read_text())
            log = self.root / 'tunnel-r2.jsonl'
            start = json.loads(log.read_text().splitlines()[0])
            self.assertEqual((start['supervisor_pid'], start['ssh_pid']), (sup.pid, ssh_pid))
            os.kill(sup.pid, 15)
            sup.wait(timeout=10)
            for _ in range(100):
                try:
                    os.kill(ssh_pid, 0)
                except OSError:
                    break
                time.sleep(0.05)
            else:
                os.kill(ssh_pid, 9)
                self.fail('ssh outlived its supervisor')
            self.assertEqual([json.loads(l)['event'] for l in log.read_text().splitlines()], ['start', 'supervisor-exit'])
        finally:
            if sup.poll() is None:
                sup.kill()
            sup.communicate()

    def test_records_start_and_exit_and_refuses_a_reused_name(self):
        result = self.run_supervisor(str(self.root), 'r1')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.marker.exists())
        log = (self.root / 'tunnel-r1.jsonl').read_text().splitlines()
        self.assertEqual([re.search(r'"event":"([a-z-]+)"', line).group(1) for line in log], ['start', 'ssh-exit', 'supervisor-exit'])
        self.assertIn('-N -T -L 127.0.0.1:18443:127.0.0.1:18443 m3-lab02-forward', log[0])
        self.marker.unlink()
        self.assert_refused(self.run_supervisor(str(self.root), 'r1'), 'use a new name')


class BootstrapRedeem(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location('bootstrap_redeem', FRESH / 'bootstrap_redeem.py')
        self.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.mod)
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.token, self.password, self.ca = base / 'token', base / 'password', base / 'ca.pem'
        self.token.write_text('t' * 40 + '\n')
        self.password.write_text('p' * 32 + '\n')
        self.ca.write_text('not a certificate\n')
        for f in (self.token, self.password):
            os.chmod(f, 0o600)

    def tearDown(self):
        self.tmp.cleanup()

    def main(self, *args, isolated=True):
        with mock.patch.object(self.mod, 'opener', side_effect=AssertionError('no request may be sent')), \
                mock.patch.object(self.mod.urllib.request, 'urlopen', side_effect=AssertionError('no request may be sent')), \
                mock.patch.object(self.mod, 'isolated', return_value=isolated), \
                mock.patch.object(self.mod.ssl, 'HAS_TLSv1_3', True):
            return self.mod.main([str(a) for a in args])

    def test_refuses_without_sending(self):
        good = (self.token, self.password, self.ca, 'm3-admin@lab02.agents-cloud.test', 'm3-target')
        self.assertEqual(self.main(*good, isolated=False), 2)
        self.assertEqual(self.main(), 2)
        self.token.rename(self.token.with_name('real-token'))
        os.symlink(str(self.token.with_name('real-token')), str(self.token))
        self.assertEqual(self.main(*good), 2)
        self.token.unlink()
        self.token.with_name('real-token').rename(self.token)
        os.chmod(self.token, 0o644)
        self.assertEqual(self.main(self.token, self.password, self.ca, 'm3-admin@lab02.agents-cloud.test', 'm3-target'), 2)
        os.chmod(self.token, 0o600)
        self.assertEqual(self.main(self.token, self.password, self.ca, 'not an email', 'm3-target'), 2)
        self.password.write_text('short\n')
        self.assertEqual(self.main(self.token, self.password, self.ca, 'm3-admin@lab02.agents-cloud.test', 'm3-target'), 2)

    def test_reached_only_after_every_check(self):
        """The positive control for the refusals: valid inputs reach the (mocked) request."""
        sent = []

        class Answer:
            status = 200

            def read(self):
                return json.dumps({'user': {'id': 'u1'}, 'csrf': 'secret-csrf', 'expires_at': 'e',
                                   'terminal_relay_enabled': True}).encode()

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        class Opener:
            def open(self, req, timeout):
                sent.append((req.full_url, json.loads(req.data)['token'], timeout))
                return Answer()

        with mock.patch.object(self.mod, 'opener', return_value=Opener()), \
                mock.patch.object(self.mod, 'isolated', return_value=True), \
                mock.patch.object(self.mod.ssl, 'HAS_TLSv1_3', True), \
                mock.patch.object(self.mod.ssl, 'create_default_context', return_value='ctx'), \
                mock.patch('sys.stdout', new_callable=__import__('io').StringIO) as out:
            rc = self.mod.main([str(self.token), str(self.password), str(self.ca), 'm3-admin@lab02.agents-cloud.test', 'm3-target'])
        self.assertEqual(rc, 0)
        self.assertEqual(sent, [('https://127.0.0.1:18443/v1/bootstrap', 't' * 40, 60)])
        self.assertNotIn('secret-csrf', out.getvalue())
        self.assertNotIn('t' * 40, out.getvalue())

    def test_opener_ignores_environment_and_system_proxies(self):
        env = {'HTTPS_PROXY': 'http://192.0.2.9:3128', 'https_proxy': 'http://192.0.2.9:3128', 'ALL_PROXY': 'http://192.0.2.9:1'}
        proxy = self.mod.urllib.request.ProxyHandler
        with mock.patch.dict(os.environ, env):
            handlers = self.mod.opener(self.mod.ssl.create_default_context()).handlers
            default = self.mod.urllib.request.build_opener().handlers
        # Control: the default opener (what urlopen uses) would send through the proxy.
        self.assertTrue([h for h in default if isinstance(h, proxy) and 'https' in h.proxies])
        self.assertEqual([h for h in handlers if isinstance(h, proxy)], [])
        self.assertFalse([h for h in handlers if type(h).__name__ == 'HTTPSHandler' and h._context is None])

    def test_refuses_unless_run_isolated(self):
        args = [str(self.token), str(self.password), str(self.ca), 'm3-admin@lab02.agents-cloud.test', 'm3-target']
        script = str(FRESH / 'bootstrap_redeem.py')
        plain = subprocess.run(['/usr/bin/python3', script] + args, capture_output=True, text=True, timeout=30)
        self.assertEqual(plain.returncode, 2)
        self.assertIn('isolated', plain.stdout)
        isolated = subprocess.run(['/usr/bin/python3', '-I', script] + args, capture_output=True, text=True, timeout=30)
        self.assertEqual(isolated.returncode, 2)
        self.assertNotIn('isolated', isolated.stdout)

    def test_password_rule_matches_the_product(self):
        auth = (ROOT / 'internal/auth/auth.go').read_text()
        self.assertIn('len(s) >= 12', auth)
        self.assertIn('len(password) < 12', (FRESH / 'bootstrap_redeem.py').read_text())

    def test_request_is_the_setup_form_call(self):
        if not self.mod.ssl.HAS_TLSv1_3:
            with self.assertRaises(self.mod.Refused):
                self.mod.request(str(self.token), str(self.password), str(self.ca), 'm3-admin@lab02.agents-cloud.test', 'm3-target')
            return
        with mock.patch.object(self.mod.ssl, 'create_default_context', return_value='ctx') as context:
            req, ctx = self.mod.request(str(self.token), str(self.password), str(self.ca), 'm3-admin@lab02.agents-cloud.test', 'm3-target')
        context.assert_called_once_with(cafile=str(self.ca))
        self.assertEqual((req.full_url, req.get_method(), req.get_header('Origin')),
                         ('https://127.0.0.1:18443/v1/bootstrap', 'POST', 'https://127.0.0.1:18443'))


if __name__ == '__main__':
    unittest.main()
