"""Tests of the r4 teardown payloads (scripts/lab/m5_lab02/teardown-*.sh, gap G10).

Run from scripts/lab with /usr/bin/python3 (3.9+) and /bin/bash (3.2+):
    python3 -m unittest test_m5_lab02_teardown
The relocated-root harness is the fresh-cycle one (test_m3_lab02_fresh.Relocated).
"""
import os
import re
import subprocess
import unittest
from pathlib import Path

from test_m3_lab02_fresh import BASH, H64, LAB02_BOOT, PIN_PLACEHOLDER, ROOT, Relocated, sha

M5 = ROOT / 'scripts' / 'lab' / 'm5_lab02'
PAYLOADS = ('teardown-stage.sh', 'teardown-run.sh', 'teardown-observe.sh')
STAGE = '/opt/agents-cloud-lab/m5-teardown-20261204'
# The boot of the installation the payloads name (InstallM520261204, W2⁗:
# the success path, REV_S5 step 13). LAB02_BOOT is the earlier
# installations' boot.
M5_BOOT = '629495c4-9033-4325-9a62-40d07e9e9bba'
# lab02's ended boots: M-A and M-B's, the W2″ install's, the first post-reset
# route's, MC-R's, the W2‴ install's and M-D's (ended 1 December), and
# dd46e37c… (no install; ended 3 December). r4's retiredBoots is the same list.
RETIRED = ('d7a1d856-0f6c-4926-9782-064907e41b68', '462f4777-1321-45d4-9d3e-eb7388c580bf', 'a185ab02-cb3d-4dd0-a176-66f6d902332f',
           'c1613882-bc6d-4db9-8b52-352ee9565fe3', 'dd46e37c-42bb-46a5-be6a-3131fac96448')
# M-C's post-reset route took an accepted boot and a loss decision; the
# success path runs on its pinned boot, so both are refused (a record).
COLD_BOOT = '5f0e3c1a-7b2d-4e8f-9a6b-1c2d3e4f5a6b'
ACCEPTANCE = '4c1d2f9e8b7a6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a3b2c1d'
LOSS = '7e2a9c4b1d0f8e3a6c5b4d2e1f0a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a'
ACCEPT = {'ACCEPTED_BOOT': COLD_BOOT, 'ACCEPTANCE_SHA': ACCEPTANCE, 'LOSS_DECISION_SHA': LOSS}
SPEC = (ROOT / 'internal' / 'm3teardown' / 'm5.go').read_text()
# What the tool's process guard treats as the installation's (ownedText for M5):
# a payload whose own command line names one would be refused by the guard.
GUARDED = ('/var/lib/agents-cloud/m5-desktop-runtime', 'lab-m5-workspace-fs', 'ac-m5-forward', '/dev/loop',
           'm5-handoff-', 'm5-delivery-', 'm5-g4-fault', '/etc/agents-cloud', '/opt/agents-cloud/', '/opt/agents-cloud-input',
           '/opt/agents-cloud-services', '/var/lib/agents-cloud-m5', 'm5-install-')


def superseded():
    found = re.findall(r"^SUPERSEDED_SHA='([^'\n]*)'$", (M5 / 'teardown-stage.sh').read_text(), re.M)
    assert len(found) == 1 and re.match(r'^[0-9a-f]{64}( [0-9a-f]{64})*$', found[0]), found
    return found[0]


def pin(name, var='TEARDOWN_SHA'):
    found = re.findall(r"^%s='([^'\n]*)'$" % var, (M5 / name).read_text(), re.M)
    assert len(found) == 1, (name, var, found)
    return found[0]


def vpin(name):
    """The staged step-03 vmctl's pin (VMCTL_SHA; runbook "W6 resume after the M.3 drain refusal")."""
    return pin(name, 'VMCTL_SHA')


def superseded_vmctl():
    found = re.findall(r"^SUPERSEDED_VMCTL_SHA='([^'\n]*)'$", (M5 / 'teardown-stage.sh').read_text(), re.M)
    assert len(found) == 1 and re.match(r'^([0-9a-f]{64}( [0-9a-f]{64})*)?$', found[0]), found
    return found[0]


class Static(unittest.TestCase):
    def test_payloads_parse_under_bash(self):
        for name in PAYLOADS:
            r = subprocess.run([BASH, '-n', str(M5 / name)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, name + r.stderr)

    def test_pins_are_one_value_and_placeholder_until_the_pins_pr(self):
        self.assertEqual(pin('teardown-stage.sh'), pin('teardown-run.sh'))
        self.assertTrue(pin('teardown-run.sh') == PIN_PLACEHOLDER or re.match(r'^[0-9a-f]{64}$', pin('teardown-run.sh')))
        # The staged vmctl's pin: one value in both payloads, filled by the
        # same pins PR as TEARDOWN_SHA, and never the r4 binary's.
        self.assertEqual(vpin('teardown-stage.sh'), vpin('teardown-run.sh'))
        self.assertEqual(vpin('teardown-run.sh') == PIN_PLACEHOLDER, pin('teardown-run.sh') == PIN_PLACEHOLDER)
        if vpin('teardown-run.sh') != PIN_PLACEHOLDER:
            self.assertRegex(vpin('teardown-run.sh'), r'^[0-9a-f]{64}$')
            self.assertNotEqual(vpin('teardown-run.sh'), pin('teardown-run.sh'))
            self.assertNotIn(vpin('teardown-run.sh'), superseded_vmctl().split())
        # No vmctl was ever staged, so nothing is superseded yet.
        self.assertEqual(superseded_vmctl(), '')

    def test_step03_vmctl_is_the_staged_one(self):
        # Both payloads name the staged vmctl beside the binary, run checks
        # it before either action, and plan passes its pin to the tool.
        stage = (M5 / 'teardown-stage.sh').read_text()
        run = (M5 / 'teardown-run.sh').read_text()
        self.assertIn('\nV=$S/teardown-r4/vmctl\n', stage)
        self.assertIn('\nV=' + STAGE + '/teardown-r4/vmctl\n', run)
        self.assertEqual(run.count('--vmctl-sha256'), 1)
        self.assertIn('exec "$T" plan --boot-id "$BOOT" --revocation "$REVOCATION" --database "$DATABASE" --vmctl-sha256 "$VMCTL_SHA"\n', run)
        self.assertIn('exec "$T" apply --manifest-sha256 "$MANIFEST_SHA"\n', run)
        self.assertLess(run.index('echo "$VMCTL_SHA  $V" | sha256sum -c --strict -'), run.index('date -u'))
        self.assertIn('= 0:0:500:1 ] || refuse', run)

    def test_stage_and_boot_equal_the_bound_installation(self):
        self.assertIn('Stage:          LabRoot + "/m5-teardown-20261204"', SPEC)
        self.assertIn('BootID:         "%s"' % M5_BOOT, SPEC)
        for name in ('teardown-stage.sh', 'teardown-run.sh'):
            self.assertIn('S=' + STAGE if name == 'teardown-stage.sh' else 'T=' + STAGE + '/teardown-r4/lab-m5-teardown', (M5 / name).read_text())
        self.assertIn('BOOT=' + M5_BOOT, (M5 / 'teardown-run.sh').read_text())
        # No earlier boot is named, and no input boot is taken: the success
        # path runs on the installation boot. No abandon shape is composed:
        # M-D is applied and its boot retired.
        run = (M5 / 'teardown-run.sh').read_text()
        for b in RETIRED + (LAB02_BOOT,):
            self.assertNotIn(b, run)
        self.assertEqual(run.count('\nBOOT='), 1)
        self.assertNotIn('BOOT=$ACCEPTED_BOOT', run)
        self.assertIn('[ -z "${ABANDON+set}" ] || refuse', run)
        for gone in ('ABANDON_ARGS', '--abandon', 'w5ppp-i5 ]'):
            self.assertNotIn(gone, run)

    def test_payloads_name_no_earlier_installation(self):
        # The stage, anchors, dump path and boot are the bound installation's
        # only: no payload names M-A's, M-B's, M-C's or M-D's names or boots.
        for name in PAYLOADS:
            text = (M5 / name).read_text()
            for old in ('m5-20261120', 'm5-20261122', 'm5-20261127', 'm5-20261130') + RETIRED + (LAB02_BOOT,):
                self.assertNotIn(old, text, '%s names %s' % (name, old))
        observe = (M5 / 'teardown-observe.sh').read_text()
        self.assertEqual(observe.count('recovery-m5-20261204'), 6)  # four anchors, lab-fs stat and ls
        self.assertEqual(observe.count(STAGE + '/state/database.dump'), 1)

    def test_mutating_payloads_never_name_guarded_paths(self):
        for name in ('teardown-stage.sh', 'teardown-run.sh'):
            text = (M5 / name).read_text()
            for g in GUARDED:
                self.assertNotIn(g, text, '%s names %s' % (name, g))

    def test_observation_covers_the_lab_filesystem_and_the_absence_list(self):
        text = (M5 / 'teardown-observe.sh').read_text()
        for want in ('IMG=/var/lib/agents-cloud/lab-m5-workspace-fs/workspace.xfs', 'MNT=/var/lib/agents-cloud/m5-desktop-runtime',
                     'losetup -j', '/sys/block/loop*/loop/backing_file', '/etc/fstab', 'data_free_bytes=', '/var/lib/agents-cloud-m5-install',
                     '/var/lib/agents-cloud-m5-ca', '/var/lib/agents-cloud-m5-forward', '/opt/agents-cloud-lab/m5-g4-fault',
                     '/opt/agents-cloud-lab/m5-delivery-*', '/opt/agents-cloud-lab/m5-handoff-*', '/opt/agents-cloud-lab/m5-install-*',
                     '.recovery-m5-20261204/lab-fs', "like 'ac_m5_%'", 'getent passwd ac-m5-forward', 'absent_failures=$n',
                     '/run/systemd/system', 'agents-cloud-local-object-store.service'):
            self.assertIn(want, text)
        # The data XFS (one rw xfs mount of /dev/vdb) and a readable dump count
        # as failures, not only as printed lines.
        for want in ("= '/dev/vdb xfs' ]", 'echo "DATA_XFS [$data] rw=$data_rw"; n=$((n+1))',
                     'if listing=$(pg_restore --list "$D" 2>&1); then', 'echo "DUMP_UNREADABLE $D"; n=$((n+1))'):
            self.assertIn(want, text)
        # Read-only: no mutating command.
        for verb in ('umount ', 'losetup -d', 'rm ', 'rmdir', 'mv ', 'systemctl stop', 'userdel', 'DROP '):
            self.assertNotIn(verb, text)


class RelocatedTeardownR4(Relocated):
    PIN = pin('teardown-run.sh')
    VPIN = vpin('teardown-run.sh')

    def pins(self, t=None, v=None):
        """Line-exact pin replacements (both pins share the placeholder text)."""
        out = []
        if t is not None:
            out.append(("TEARDOWN_SHA='%s'" % self.PIN, "TEARDOWN_SHA='%s'" % t))
        if v is not None:
            out.append(("VMCTL_SHA='%s'" % self.VPIN, "VMCTL_SHA='%s'" % v))
        return out

    def setUp(self):
        super().setUp()
        (self.root / 'proc/sys/kernel/random/boot_id').write_text(M5_BOOT + '\n')

    def run_payload(self, name, values, pins=(), **env):
        return self.send('scripts/lab/m5_lab02/' + name, values, pins, **env)

    def fake_tool(self, mode=0o500):
        s = self.at(STAGE)
        (s / 'teardown-r4').mkdir(parents=True, mode=0o700, exist_ok=True)
        os.chmod(s, 0o700)
        tool = s / 'teardown-r4' / 'lab-m5-teardown'
        self.write(tool, '#!/bin/sh\nprintf "%%s\\n" "$@" > "%s.argv"\necho tool_ran\n' % self.log, mode)
        return tool, sha(tool)

    def fake_vmctl(self, mode=0o500, text='vmctl built from the fix merge\n'):
        s = self.at(STAGE)
        (s / 'teardown-r4').mkdir(parents=True, mode=0o700, exist_ok=True)
        os.chmod(s, 0o700)
        v = s / 'teardown-r4' / 'vmctl'
        self.write(v, text, mode)
        return v, sha(v)

    def test_stage_values(self):
        self.assert_refused(self.run_payload('teardown-stage.sh', {'WHAT': 'rebuild'}), 'dirs, replace, binary, vmctl or decision')
        self.fake_tool()
        self.assertIn('WHAT=replace', self.run_payload('teardown-stage.sh', {'WHAT': 'dirs'}).stdout)

    def test_values_refuse_before_anything(self):
        for values, text in (({}, 'ACTION must be prepended'),
                             ({'ACTION': 'plan', 'DATABASE': 'keep'}, 'REVOCATION must be prepended'),
                             ({'ACTION': 'plan', 'REVOCATION': 'revoked'}, 'DATABASE must be prepended'),
                             ({'ACTION': 'plan', 'REVOCATION': 'maybe', 'DATABASE': 'keep'}, 'REVOCATION must be prepended'),
                             ({'ACTION': 'plan', 'REVOCATION': 'revoked', 'DATABASE': 'keep', 'MANIFEST_SHA': H64}, 'MANIFEST_SHA applies only'),
                             ({'ACTION': 'apply', 'MANIFEST_SHA': 'x'}, 'MANIFEST_SHA must be prepended'),
                             ({'ACTION': 'apply', 'MANIFEST_SHA': H64, 'DATABASE': 'drop'}, 'bound by the manifest'),
                             # No abandon shape is taken: M-A's, M-B's, M-C's and
                             # M-D's are done (M-D's boot c1613882… is retired).
                             ({'ACTION': 'plan', 'REVOCATION': 'revoked', 'DATABASE': 'drop', 'ABANDON': 'w5ppp-i5'}, 'ABANDON is not taken'),
                             ({'ACTION': 'apply', 'MANIFEST_SHA': H64, 'ABANDON': 'w5ppp-i5'}, 'ABANDON is not taken'),
                             ({'ACTION': 'plan', 'REVOCATION': 'revoked', 'DATABASE': 'drop', 'ABANDON': ''}, 'ABANDON is not taken'),
                             ({'ACTION': 'apply', 'MANIFEST_SHA': H64, 'ABANDON': ''}, 'ABANDON is not taken'),
                             ({'ACTION': 'plan', 'REVOCATION': 'not-reached', 'DATABASE': 'keep', 'ABANDON': 'w5ppp-i5'}, 'ABANDON is not taken'),
                             ({'ACTION': 'plan', 'REVOCATION': 'revoked', 'DATABASE': 'drop', 'ABANDON': 'w3c-f4'}, 'ABANDON is not taken'),
                             ({'ACTION': 'plan', 'REVOCATION': 'revoked', 'DATABASE': 'drop', 'ABANDON': 'w5-i2'}, 'ABANDON is not taken'),
                             ({'ACTION': 'apply', 'MANIFEST_SHA': H64, 'ABANDON': 'w3pp-e4'}, 'ABANDON is not taken'),
                             (dict({'ACTION': 'plan', 'REVOCATION': 'revoked', 'DATABASE': 'drop', 'ABANDON': 'w3pp-e4-cold'}, **ACCEPT), 'ABANDON is not taken'),
                             # M-C's post-reset inputs are refused for every form.
                             (dict({'ACTION': 'plan', 'REVOCATION': 'revoked', 'DATABASE': 'drop'}, **ACCEPT), "post-reset route's inputs"),
                             (dict({'ACTION': 'apply', 'MANIFEST_SHA': H64}, **ACCEPT), "post-reset route's inputs"),
                             ({'ACTION': 'apply', 'MANIFEST_SHA': H64, 'ACCEPTED_BOOT': ''}, "post-reset route's inputs"),
                             ({'ACTION': 'plan', 'REVOCATION': 'revoked', 'DATABASE': 'drop', 'ACCEPTANCE_SHA': ACCEPTANCE}, "post-reset route's inputs"),
                             ({'ACTION': 'apply', 'MANIFEST_SHA': H64, 'LOSS_DECISION_SHA': ''}, "post-reset route's inputs")):
            self.assert_refused(self.run_payload('teardown-run.sh', values), text)
        self.assertFalse(Path(str(self.log) + '.argv').exists())

    def test_unfilled_pin_refuses_before_the_binary(self):
        if self.PIN != PIN_PLACEHOLDER:
            self.skipTest('pinned')
        tool, digest = self.fake_tool(0o644)
        v, vdigest = self.fake_vmctl(0o644)
        self.assert_refused(self.run_payload('teardown-stage.sh', {'WHAT': 'binary'}), 'pin is not filled in')
        self.assert_refused(self.run_payload('teardown-stage.sh', {'WHAT': 'vmctl'}), 'staged vmctl pin is not filled in')
        self.assert_refused(self.run_payload('teardown-run.sh', {'ACTION': 'plan', 'REVOCATION': 'revoked', 'DATABASE': 'keep'}), 'pin is not filled in')
        # Either pin alone filled still refuses.
        self.assert_refused(self.run_payload('teardown-run.sh', {'ACTION': 'plan', 'REVOCATION': 'revoked', 'DATABASE': 'keep'}, pins=self.pins(t=digest)),
                            'staged vmctl pin is not filled in')
        self.assert_refused(self.run_payload('teardown-run.sh', {'ACTION': 'apply', 'MANIFEST_SHA': H64}, pins=self.pins(v=vdigest)),
                            'teardown binary pin is not filled in')
        self.assert_refused(self.run_payload('teardown-stage.sh', {'WHAT': 'vmctl'}, pins=self.pins(t=digest)), 'staged vmctl pin is not filled in')
        self.assertEqual(self.mode(tool), 0o644)
        self.assertEqual(self.mode(v), 0o644)
        self.assertFalse(Path(str(self.log) + '.argv').exists())

    def test_stage_dirs_once_and_binary_checks(self):
        r = self.run_payload('teardown-stage.sh', {'WHAT': 'dirs'})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.mode(self.at(STAGE)), 0o700)
        self.assert_refused(self.run_payload('teardown-stage.sh', {'WHAT': 'dirs'}), 'already exists')
        tool, digest = self.fake_tool(0o644)
        self.write(tool.parent / 'extra', 'x')
        self.assert_refused(self.run_payload('teardown-stage.sh', {'WHAT': 'binary'}, pins=self.pins(t=digest)), 'teardown-r4 holds extra')
        os.unlink(str(tool.parent / 'extra'))
        r = self.run_payload('teardown-stage.sh', {'WHAT': 'binary'}, pins=self.pins(t='f' * 64))
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn('teardown_r4_stage_binary_done', r.stdout)
        # The staged vmctl beside it is allowed, and left as it is.
        v, _ = self.fake_vmctl(0o644)
        r = self.run_payload('teardown-stage.sh', {'WHAT': 'binary'}, pins=self.pins(t=digest))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.mode(tool), 0o500)
        self.assertEqual(self.mode(v), 0o644)

    def test_stage_vmctl_checks(self):
        self.assert_refused(self.run_payload('teardown-stage.sh', {'WHAT': 'vmctl'}, pins=self.pins(v='a' * 64)), 'teardown-r4 is not the root 0700 binary directory')
        r = self.run_payload('teardown-stage.sh', {'WHAT': 'dirs'})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assert_refused(self.run_payload('teardown-stage.sh', {'WHAT': 'vmctl'}, pins=self.pins(v='a' * 64)), 'staged vmctl is not a single-link regular file')
        v, digest = self.fake_vmctl(0o644)
        tool, _ = self.fake_tool(0o644)
        self.write(v.parent / 'vmctl.old', 'x')
        self.assert_refused(self.run_payload('teardown-stage.sh', {'WHAT': 'vmctl'}, pins=self.pins(v=digest)), 'teardown-r4 holds vmctl.old')
        os.unlink(str(v.parent / 'vmctl.old'))
        os.link(str(v), str(self.at(STAGE) / 'vmctl-link'))
        self.assert_refused(self.run_payload('teardown-stage.sh', {'WHAT': 'vmctl'}, pins=self.pins(v=digest)), 'staged vmctl is not a single-link regular file')
        os.unlink(str(self.at(STAGE) / 'vmctl-link'))
        os.chmod(v.parent, 0o755)
        self.assert_refused(self.run_payload('teardown-stage.sh', {'WHAT': 'vmctl'}, pins=self.pins(v=digest)), 'teardown-r4 is not the root 0700 binary directory')
        os.chmod(v.parent, 0o700)
        # Another pin: the check fails in the same call, and no done line.
        r = self.run_payload('teardown-stage.sh', {'WHAT': 'vmctl'}, pins=self.pins(v='f' * 64))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('FAILED', r.stdout)
        self.assertNotIn('teardown_r4_stage_vmctl_done', r.stdout)
        r = self.run_payload('teardown-stage.sh', {'WHAT': 'vmctl'}, pins=self.pins(v=digest))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn(': OK', r.stdout)
        self.assertIn('teardown_r4_stage_vmctl_done', r.stdout)
        self.assertEqual(self.mode(v), 0o500)
        self.assertEqual(self.mode(tool), 0o644)  # WHAT=vmctl touches only the vmctl
        os.unlink(str(v))
        os.symlink('lab-m5-teardown', str(v))
        self.assert_refused(self.run_payload('teardown-stage.sh', {'WHAT': 'vmctl'}, pins=self.pins(v=digest)), 'staged vmctl is not a single-link regular file')

    def unused_stage(self):
        """A stage as a refused plan leaves it (the 22 November M-A attempt's form):
        the superseded binary root 0500, state/ root 0700 with the plan's empty
        lock."""
        tool, digest = self.fake_tool()
        state = tool.parent.parent / 'state'
        state.mkdir(mode=0o700)
        os.chmod(state, 0o700)
        lock = self.write(state / 'lock', '', 0o600)
        return tool, digest, lock

    def replace(self, staged_digest, new_pin='a' * 64, vmctl_pin='b' * 64, superseded_vmctl_pins=None):
        pins = self.pins(t=new_pin, v=vmctl_pin) + [(superseded(), staged_digest)]
        if superseded_vmctl_pins is not None:
            pins.append(("SUPERSEDED_VMCTL_SHA='%s'" % superseded_vmctl(), "SUPERSEDED_VMCTL_SHA='%s'" % superseded_vmctl_pins))
        return self.run_payload('teardown-stage.sh', {'WHAT': 'replace'}, pins=pins)

    def test_replace_restages_only_an_unused_stage(self):
        tool, digest, lock = self.unused_stage()
        r = self.replace(digest)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('removed superseded ' + digest, r.stdout)
        self.assertIn('teardown_r4_stage_replace_done', r.stdout)
        self.assertFalse(tool.exists())
        self.assertTrue(lock.exists())
        self.assertEqual(self.mode(tool.parent), 0o700)
        # Idempotent once the old binary is gone; then the new one stages as usual.
        r = self.replace(digest)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn('removed', r.stdout)
        new, new_digest = self.fake_tool(0o644)
        r = self.run_payload('teardown-stage.sh', {'WHAT': 'binary'}, pins=self.pins(t=new_digest))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.mode(new), 0o500)
        # The new pin's own binary is never removed.
        self.assert_refused(self.replace(digest, new_pin=new_digest), 'already holds the pinned binary')
        self.assertTrue(new.exists())

    def test_replace_handles_the_staged_vmctl(self):
        # The W6 resume's M.2: the stage holds the superseded r4 binary and
        # no vmctl; replace removes the binary, then binary and vmctl stage.
        tool, digest, lock = self.unused_stage()
        r = self.replace(digest)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('removed superseded ' + digest, r.stdout)
        self.assertNotIn('vmctl', r.stdout)
        # A staged vmctl equal to the current pin is kept.
        v, vdigest = self.fake_vmctl()
        r = self.replace(digest, vmctl_pin=vdigest)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('kept pinned vmctl ' + vdigest, r.stdout)
        self.assertTrue(v.exists())
        # Another vmctl refuses, and nothing is removed: not the superseded r4
        # binary either (every check runs before any removal).
        tool, digest = self.fake_tool()
        r = self.replace(digest)
        self.assert_refused(r, 'the staged vmctl %s is not a superseded vmctl pin' % vdigest)
        self.assertTrue(tool.exists() and v.exists())
        # A superseded vmctl pin is removed with the superseded binary.
        r = self.replace(digest, superseded_vmctl_pins=vdigest)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('removed superseded ' + digest, r.stdout)
        self.assertIn('removed superseded vmctl ' + vdigest, r.stdout)
        self.assertFalse(tool.exists() or v.exists())
        self.assertTrue(lock.exists())
        # A vmctl that is a symlink or hardlinked refuses, removing nothing.
        tool, digest = self.fake_tool()
        os.symlink('lab-m5-teardown', str(v))
        self.assert_refused(self.replace(digest, superseded_vmctl_pins=digest), 'staged vmctl is not a single-link regular file')
        os.unlink(str(v))
        v, vdigest = self.fake_vmctl()
        os.link(str(v), str(self.root / 'var' / 'vmctl-link'))
        self.assert_refused(self.replace(digest, vmctl_pin=vdigest), 'staged vmctl is not a single-link regular file')
        self.assertTrue(tool.exists() and v.exists())

    def test_replace_needs_the_vmctl_pin(self):
        if self.VPIN != PIN_PLACEHOLDER:
            self.skipTest('pinned')
        tool, digest, _ = self.unused_stage()
        r = self.run_payload('teardown-stage.sh', {'WHAT': 'replace'}, pins=self.pins(t='a' * 64) + [(superseded(), digest)])
        self.assert_refused(r, 'staged vmctl pin is not filled in')
        self.assertTrue(tool.exists())

    def test_replace_refuses_a_used_or_unexpected_stage(self):
        def refused(edit, text, digest_of=None):
            with self.subTest(text):
                tool, digest, lock = self.unused_stage()
                undo = edit(tool, lock)
                self.assert_refused(self.replace(digest_of or digest), text)
                self.assertTrue(tool.exists() or digest_of == 'absent', 'binary removed on a refusal')
                if undo:
                    undo()
                for p in sorted(self.at(STAGE).rglob('*'), reverse=True):
                    p.unlink() if not p.is_dir() else p.rmdir()
                self.at(STAGE).rmdir()
        stage = self.at(STAGE)
        for name in ('manifest.json', 'steps', 'database.dump', 'complete.json'):
            refused(lambda t, l, n=name: self.write(l.parent / n, '{}') and None, 'a used stage is never restaged')
        refused(lambda t, l: self.write(stage / 'revocation-decision.json', '{}') and None, 'not an unused stage')
        refused(lambda t, l: self.write(l, 'x', 0o600) and None, 'not the empty root 0600 lock')
        refused(lambda t, l: os.chmod(l.parent, 0o755), 'not the root 0700 state directory')
        refused(lambda t, l: self.write(t.parent / 'extra', 'x') and None, 'teardown-r4 holds extra')
        refused(lambda t, l: os.link(str(t), str(stage / 'hardlink')) and None, 'not an unused stage')
        refused(lambda t, l: None, 'not a superseded r4 pin', digest_of='f' * 64)
        refused(lambda t, l: os.chmod(stage, 0o755), 'is not the root 0700 stage')

    def test_replace_needs_the_new_pin(self):
        if self.PIN != PIN_PLACEHOLDER:
            self.skipTest('pinned')
        tool, digest, _ = self.unused_stage()
        r = self.run_payload('teardown-stage.sh', {'WHAT': 'replace'}, pins=[(superseded(), digest)])
        self.assert_refused(r, 'pin is not filled in')
        self.assertTrue(tool.exists())

    def test_stage_decision_record(self):
        self.fake_tool()
        self.assert_refused(self.run_payload('teardown-stage.sh', {'WHAT': 'decision'}), 'revocation-decision.json is not')
        d = self.write(self.at(STAGE + '/revocation-decision.json'), '{}', 0o644)
        r = self.run_payload('teardown-stage.sh', {'WHAT': 'decision'})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.mode(d), 0o600)

    def test_run_checks_boot_pin_and_mode_before_exec(self):
        tool, digest = self.fake_tool()
        v, vdigest = self.fake_vmctl()
        both = self.pins(t=digest, v=vdigest)
        plan = {'ACTION': 'plan', 'REVOCATION': 'revoked', 'DATABASE': 'keep'}
        self.assert_refused(self.run_payload('teardown-run.sh', plan, pins=self.pins(t='f' * 64, v=vdigest)), 'teardown binary differs from its pin')
        os.chmod(tool, 0o700)
        self.assert_refused(self.run_payload('teardown-run.sh', plan, pins=both), 'not root 0500 single-link')
        os.chmod(tool, 0o500)
        (self.root / 'proc/sys/kernel/random/boot_id').write_text('0' * 8 + M5_BOOT[8:] + '\n')
        self.assert_refused(self.run_payload('teardown-run.sh', plan, pins=both), 'not on boot ' + M5_BOOT)
        # M-A's and M-B's boot (before lab02's reboot) refuses too.
        (self.root / 'proc/sys/kernel/random/boot_id').write_text(LAB02_BOOT + '\n')
        self.assert_refused(self.run_payload('teardown-run.sh', plan, pins=both), 'not on boot ' + M5_BOOT)
        # The success path runs on the installation boot only: every other
        # boot refuses it, M-D's retired c1613882… included.
        for boot in RETIRED + (LAB02_BOOT, COLD_BOOT, '0' * 8 + M5_BOOT[8:]):
            (self.root / 'proc/sys/kernel/random/boot_id').write_text(boot + '\n')
            self.assert_refused(self.run_payload('teardown-run.sh', {'ACTION': 'plan', 'REVOCATION': 'revoked', 'DATABASE': 'drop'}, pins=both),
                                'not on boot ' + M5_BOOT)
            self.assert_refused(self.run_payload('teardown-run.sh', {'ACTION': 'apply', 'MANIFEST_SHA': H64}, pins=both),
                                'not on boot ' + M5_BOOT)
        self.assertFalse(Path(str(self.log) + '.argv').exists())

    def test_run_checks_the_staged_vmctl_before_exec(self):
        # Absent, another pin, another mode, a symlink, a hardlink: both
        # actions refuse before the tool runs.
        tool, digest = self.fake_tool()
        (self.root / 'proc/sys/kernel/random/boot_id').write_text(M5_BOOT + '\n')
        actions = ({'ACTION': 'plan', 'REVOCATION': 'revoked', 'DATABASE': 'drop'}, {'ACTION': 'apply', 'MANIFEST_SHA': H64})
        v = self.at(STAGE + '/teardown-r4/vmctl')
        for values in actions:
            self.assert_refused(self.run_payload('teardown-run.sh', values, pins=self.pins(t=digest, v='c' * 64)), 'staged vmctl is not a regular file')
        v, vdigest = self.fake_vmctl()
        for values in actions:
            self.assert_refused(self.run_payload('teardown-run.sh', values, pins=self.pins(t=digest, v='c' * 64)), 'staged vmctl differs from its pin')
            for mode in (0o555, 0o700, 0o400, 0o510):
                os.chmod(v, mode)
                self.assert_refused(self.run_payload('teardown-run.sh', values, pins=self.pins(t=digest, v=vdigest)), 'staged vmctl is not root:root 0500 single-link')
            os.chmod(v, 0o500)
            os.link(str(v), str(self.at(STAGE) / 'vmctl-link'))
            self.assert_refused(self.run_payload('teardown-run.sh', values, pins=self.pins(t=digest, v=vdigest)), 'staged vmctl is not root:root 0500 single-link')
            os.unlink(str(self.at(STAGE) / 'vmctl-link'))
        os.rename(str(v), str(v) + '.real')
        os.symlink('vmctl.real', str(v))
        for values in actions:
            self.assert_refused(self.run_payload('teardown-run.sh', values, pins=self.pins(t=digest, v=vdigest)), 'staged vmctl is not a regular file')
        self.assertFalse(Path(str(self.log) + '.argv').exists())

    def test_run_execs_the_pinned_tool(self):
        tool, digest = self.fake_tool()
        v, vdigest = self.fake_vmctl()
        vm = ['--vmctl-sha256', vdigest]
        for values, argv in (
                ({'ACTION': 'plan', 'REVOCATION': 'revoked', 'DATABASE': 'drop'},
                 ['plan', '--boot-id', M5_BOOT, '--revocation', 'revoked', '--database', 'drop'] + vm),
                ({'ACTION': 'plan', 'REVOCATION': 'not-reached', 'DATABASE': 'keep'},
                 ['plan', '--boot-id', M5_BOOT, '--revocation', 'not-reached', '--database', 'keep'] + vm),
                ({'ACTION': 'plan', 'REVOCATION': 'revoked', 'DATABASE': 'keep'},
                 ['plan', '--boot-id', M5_BOOT, '--revocation', 'revoked', '--database', 'keep'] + vm),
                ({'ACTION': 'plan', 'REVOCATION': 'not-reached', 'DATABASE': 'drop'},
                 ['plan', '--boot-id', M5_BOOT, '--revocation', 'not-reached', '--database', 'drop'] + vm),
                ({'ACTION': 'apply', 'MANIFEST_SHA': H64}, ['apply', '--manifest-sha256', H64])):
            boot = M5_BOOT
            (self.root / 'proc/sys/kernel/random/boot_id').write_text(boot + '\n')
            r = self.run_payload('teardown-run.sh', values, pins=self.pins(t=digest, v=vdigest))
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn('tool_ran', r.stdout)
            self.assertEqual(Path(str(self.log) + '.argv').read_text().splitlines(), argv)

    def test_run_argv_parses_in_the_built_tool(self):
        """The payload's exact argv, exec'd into the real r4 binary.

        M-D's r4 dd5c5150… refused this payload's w5ppp-i5 plan at argument
        parsing ('plan requires --accepted-boot-id'); test_run_execs_the_pinned_tool
        only saw the argv. Here the staged tool is a wrapper that records the
        argv and execs LAB_M5_TEARDOWN_BIN (lab-m5-teardown built from this
        checkout: `go build -o "$LAB_M5_TEARDOWN_BIN" ./cmd/lab-m5-teardown`).
        The tool must refuse only after parsing: at the host adapter when not
        root, or, as root, at the absent stage /opt/agents-cloud-lab: nothing
        is pending since the r4 pin PR after W5⁗ (so as root this refuses to
        run where that exists).
        Skipped without LAB_M5_TEARDOWN_BIN (the Mac has no Go toolchain).
        """
        tool_bin = os.environ.get('LAB_M5_TEARDOWN_BIN', '')
        if not tool_bin:
            self.skipTest('LAB_M5_TEARDOWN_BIN not set (lab-host runner only)')
        root = os.geteuid() == 0
        if root and os.path.lexists('/opt/agents-cloud-lab'):
            self.skipTest('root on a host with /opt/agents-cloud-lab: the real tool would plan against it')
        s = self.at(STAGE)
        (s / 'teardown-r4').mkdir(parents=True, mode=0o700, exist_ok=True)
        os.chmod(s, 0o700)
        tool = s / 'teardown-r4' / 'lab-m5-teardown'
        self.write(tool, '#!/bin/sh\nprintf "%%s\\n" "$@" > "%s.argv"\nexec "$LAB_M5_TEARDOWN_BIN" "$@"\n' % self.log, 0o500)
        digest = sha(tool)
        v, vdigest = self.fake_vmctl()
        parse_refusals = ('usage:', 'invalid arguments', 'unknown mode', ' requires --', ' does not accept --', 'go together',
                          '--abandon must name', 'an accepted boot is an input', 'a loss decision is an input',
                          '--database must be keep or drop', 'a staged vmctl is an input', 'plan requires the staged vmctl',
                          "is the installed release's vmctl")
        for values in ({'ACTION': 'plan', 'REVOCATION': 'revoked', 'DATABASE': 'drop'},
                       {'ACTION': 'plan', 'REVOCATION': 'revoked', 'DATABASE': 'keep'},
                       {'ACTION': 'plan', 'REVOCATION': 'not-reached', 'DATABASE': 'drop'},
                       {'ACTION': 'plan', 'REVOCATION': 'not-reached', 'DATABASE': 'keep'},
                       {'ACTION': 'apply', 'MANIFEST_SHA': H64}):
            with self.subTest(values=values):
                r = self.run_payload('teardown-run.sh', values, pins=self.pins(t=digest, v=vdigest), LAB_M5_TEARDOWN_BIN=tool_bin)
                argv = Path(str(self.log) + '.argv').read_text().splitlines()
                self.assertEqual(argv[0], values['ACTION'])
                self.assertEqual(argv[-2:] == ['--vmctl-sha256', vdigest], values['ACTION'] == 'plan')
                self.assertNotIn('--abandon', argv)
                self.assertNotIn('--accepted-boot-id', argv)
                self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
                err = r.stderr.strip()
                self.assertTrue(err.startswith('lab-m5-teardown: ') and '\n' not in err, err)
                for p in parse_refusals:
                    self.assertNotIn(p, err, 'refused at argument parsing')
                self.assertNotIn('still pending', err)  # nothing is pending since the r4 pin PR after W5⁗
                if not root:
                    self.assertIn(err, ('lab-m5-teardown: root required', 'lab-m5-teardown: Linux lab host required'))
                else:
                    self.assertIn('/opt/agents-cloud-lab', err)
                    if values['ACTION'] == 'plan':
                        self.assertIn('installation: m5-20261204', r.stdout)
                        self.assertNotIn('ABANDON', r.stdout)

    def test_observe_requires_its_values(self):
        for values, text in (({}, 'DB must be prepended'), ({'DB': 'keep'}, 'CP_ID must be prepended'),
                             ({'DB': 'keep', 'CP_ID': '987'}, 'FREE_BEFORE must be prepended'),
                             ({'DB': 'keep', 'CP_ID': '987', 'FREE_BEFORE': 'x'}, 'FREE_BEFORE must be prepended')):
            self.assert_refused(self.run_payload('teardown-observe.sh', values), text)


if __name__ == '__main__':
    unittest.main()
