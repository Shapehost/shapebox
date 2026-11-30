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
STAGE = '/opt/agents-cloud-lab/m5-teardown-20261127'
# The boot of the installation the payloads name (InstallM520261127, W2″;
# lab02 rebooted after M-B). LAB02_BOOT is the earlier installations' boot.
M5_BOOT = '462f4777-1321-45d4-9d3e-eb7388c580bf'
# The post-reset abandon shape w3pp-e4-cold (runbook M-C post-reset route) runs
# on the boot the coordinator accepted in writing (ACCEPTED_BOOT, with the
# SHA-256 of the written acceptance, ACCEPTANCE_SHA). COLD_BOOT stands for one;
# NEXT_BOOT is lab02's boot since 29 November 08:16Z (recorded, not accepted).
COLD_BOOT = '5f0e3c1a-7b2d-4e8f-9a6b-1c2d3e4f5a6b'
NEXT_BOOT = 'c1613882-bc6d-4db9-8b52-352ee9565fe3'
ACCEPTANCE = '4c1d2f9e8b7a6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a3b2c1d'
# lab02's ended boots: M-A and M-B's, the W2″ install's, the first post-reset route's.
RETIRED = ('d7a1d856-0f6c-4926-9782-064907e41b68', M5_BOOT, 'a185ab02-cb3d-4dd0-a176-66f6d902332f')
# The shape's accept-loss route also takes the SHA-256 of the recorded loss
# decision (LOSS_DECISION_SHA) on both actions.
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


def pin(name):
    found = re.findall(r"^TEARDOWN_SHA='([^'\n]*)'$", (M5 / name).read_text(), re.M)
    assert len(found) == 1, (name, found)
    return found[0]


class Static(unittest.TestCase):
    def test_payloads_parse_under_bash(self):
        for name in PAYLOADS:
            r = subprocess.run([BASH, '-n', str(M5 / name)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, name + r.stderr)

    def test_pins_are_one_value_and_placeholder_until_the_pins_pr(self):
        self.assertEqual(pin('teardown-stage.sh'), pin('teardown-run.sh'))
        self.assertTrue(pin('teardown-run.sh') == PIN_PLACEHOLDER or re.match(r'^[0-9a-f]{64}$', pin('teardown-run.sh')))

    def test_stage_and_boot_equal_the_bound_installation(self):
        self.assertIn('Stage:          LabRoot + "/m5-teardown-20261127"', SPEC)
        self.assertIn('BootID:         "%s"' % M5_BOOT, SPEC)
        for name in ('teardown-stage.sh', 'teardown-run.sh'):
            self.assertIn('S=' + STAGE if name == 'teardown-stage.sh' else 'T=' + STAGE + '/teardown-r4/lab-m5-teardown', (M5 / name).read_text())
        self.assertIn('BOOT=' + M5_BOOT, (M5 / 'teardown-run.sh').read_text())
        # M-A's and M-B's boot is named only as retired.
        self.assertNotIn(LAB02_BOOT, re.sub(r"(?m)^RETIRED_BOOTS='[^'\n]*'$", '', (M5 / 'teardown-run.sh').read_text()))
        # The post-reset shape pins no boot: it takes the accepted one, and
        # refuses the retired ones (m5_cold.go retiredBoots).
        run = (M5 / 'teardown-run.sh').read_text()
        self.assertIn("\nRETIRED_BOOTS='%s'\n" % ' '.join(RETIRED), run)
        self.assertIn('  BOOT=$ACCEPTED_BOOT\n', run)
        self.assertEqual(run.count('\nBOOT='), 1)
        self.assertNotIn('BOOT=' + RETIRED[2], run)
        self.assertNotIn('BootID: "%s"' % RETIRED[2], (ROOT / 'internal' / 'm3teardown' / 'm5_abandon.go').read_text())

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
                     '.recovery-m5-20261127/lab-fs', "like 'ac_m5_%'", 'getent passwd ac-m5-forward', 'absent_failures=$n',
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

    def test_stage_values(self):
        self.assert_refused(self.run_payload('teardown-stage.sh', {'WHAT': 'rebuild'}), 'dirs, replace, binary or decision')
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
                             ({'ACTION': 'plan', 'REVOCATION': 'revoked', 'DATABASE': 'drop', 'ABANDON': 'w3pp'}, 'must be w3pp-e4-cold'),
                             ({'ACTION': 'plan', 'REVOCATION': 'revoked', 'DATABASE': 'drop', 'ABANDON': ''}, 'must be w3pp-e4-cold'),
                             # M-A's and M-B's shapes are done, and M-C's pre-reset
                             # w3pp-e4 ended with its boot: never bound again.
                             ({'ACTION': 'plan', 'REVOCATION': 'revoked', 'DATABASE': 'drop', 'ABANDON': 'w3c-f4'}, 'must be w3pp-e4-cold'),
                             ({'ACTION': 'apply', 'MANIFEST_SHA': H64, 'ABANDON': 'w3c-f4'}, 'must be w3pp-e4-cold'),
                             ({'ACTION': 'plan', 'REVOCATION': 'revoked', 'DATABASE': 'drop', 'ABANDON': 'w5-i2'}, 'must be w3pp-e4-cold'),
                             ({'ACTION': 'apply', 'MANIFEST_SHA': H64, 'ABANDON': 'w5-i2'}, 'must be w3pp-e4-cold'),
                             ({'ACTION': 'plan', 'REVOCATION': 'revoked', 'DATABASE': 'drop', 'ABANDON': 'w3pp-e4'}, 'must be w3pp-e4-cold'),
                             ({'ACTION': 'apply', 'MANIFEST_SHA': H64, 'ABANDON': 'w3pp-e4'}, 'must be w3pp-e4-cold'),
                             ({'ACTION': 'plan', 'REVOCATION': 'revoked', 'DATABASE': 'keep', 'ABANDON': 'w3pp-e4-cold'}, 'only REVOCATION=revoked DATABASE=drop'),
                             ({'ACTION': 'plan', 'REVOCATION': 'not-reached', 'DATABASE': 'drop', 'ABANDON': 'w3pp-e4-cold'}, 'only REVOCATION=revoked DATABASE=drop'),
                             ({'ACTION': 'apply', 'MANIFEST_SHA': H64, 'ABANDON': 'x'}, 'must be w3pp-e4-cold'),
                             # The success path and the records refuse an input boot.
                             (dict({'ACTION': 'plan', 'REVOCATION': 'revoked', 'DATABASE': 'drop'}, **ACCEPT), 'apply only to ABANDON=w3pp-e4-cold'),
                             (dict({'ACTION': 'apply', 'MANIFEST_SHA': H64}, **ACCEPT), 'apply only to ABANDON=w3pp-e4-cold'),
                             ({'ACTION': 'plan', 'REVOCATION': 'revoked', 'DATABASE': 'drop', 'ACCEPTED_BOOT': ''}, 'apply only to ABANDON=w3pp-e4-cold'),
                             ({'ACTION': 'apply', 'MANIFEST_SHA': H64, 'ACCEPTANCE_SHA': ACCEPTANCE}, 'apply only to ABANDON=w3pp-e4-cold'),
                             ({'ACTION': 'plan', 'REVOCATION': 'revoked', 'DATABASE': 'drop', 'LOSS_DECISION_SHA': LOSS}, 'apply only to ABANDON=w3pp-e4-cold'),
                             ({'ACTION': 'apply', 'MANIFEST_SHA': H64, 'LOSS_DECISION_SHA': ''}, 'apply only to ABANDON=w3pp-e4-cold'),
                             (dict({'ACTION': 'plan', 'REVOCATION': 'revoked', 'DATABASE': 'drop', 'ABANDON': 'w3pp-e4'}, **ACCEPT), 'must be w3pp-e4-cold'),
                             (dict({'ACTION': 'apply', 'MANIFEST_SHA': H64, 'ABANDON': 'w5-i2'}, **ACCEPT), 'must be w3pp-e4-cold')):
            self.assert_refused(self.run_payload('teardown-run.sh', values), text)
        # The cold shape needs the accepted boot and the acceptance digest on
        # both actions: a canonical boot UUID that is not retired, 64 hex.
        for action in ({'ACTION': 'plan', 'REVOCATION': 'revoked', 'DATABASE': 'drop', 'ABANDON': 'w3pp-e4-cold'},
                       {'ACTION': 'apply', 'MANIFEST_SHA': H64, 'ABANDON': 'w3pp-e4-cold'}):
            for extra, text in (({}, 'needs ACCEPTED_BOOT'),
                                ({'ACCEPTANCE_SHA': ACCEPTANCE}, 'needs ACCEPTED_BOOT'),
                                ({'ACCEPTED_BOOT': ''}, 'needs ACCEPTED_BOOT'),
                                ({'ACCEPTED_BOOT': COLD_BOOT.upper(), 'ACCEPTANCE_SHA': ACCEPTANCE}, 'needs ACCEPTED_BOOT'),
                                ({'ACCEPTED_BOOT': COLD_BOOT.replace('-', ''), 'ACCEPTANCE_SHA': ACCEPTANCE}, 'needs ACCEPTED_BOOT'),
                                ({'ACCEPTED_BOOT': COLD_BOOT + 'x', 'ACCEPTANCE_SHA': ACCEPTANCE}, 'needs ACCEPTED_BOOT'),
                                ({'ACCEPTED_BOOT': ' ' + COLD_BOOT, 'ACCEPTANCE_SHA': ACCEPTANCE}, 'needs ACCEPTED_BOOT'),
                                ({'ACCEPTED_BOOT': '5f0e3c1a-7b2d-1e8f-9a6b-1c2d3e4f5a6b', 'ACCEPTANCE_SHA': ACCEPTANCE}, 'needs ACCEPTED_BOOT'),
                                ({'ACCEPTED_BOOT': '5f0e3c1a-7b2d-4e8f-ca6b-1c2d3e4f5a6b', 'ACCEPTANCE_SHA': ACCEPTANCE}, 'needs ACCEPTED_BOOT'),
                                ({'ACCEPTED_BOOT': '00000000-0000-0000-0000-000000000000', 'ACCEPTANCE_SHA': ACCEPTANCE}, 'needs ACCEPTED_BOOT'),
                                ({'ACCEPTED_BOOT': COLD_BOOT}, 'needs ACCEPTANCE_SHA'),
                                ({'ACCEPTED_BOOT': COLD_BOOT, 'ACCEPTANCE_SHA': ''}, 'needs ACCEPTANCE_SHA'),
                                ({'ACCEPTED_BOOT': COLD_BOOT, 'ACCEPTANCE_SHA': ACCEPTANCE[:63]}, 'needs ACCEPTANCE_SHA'),
                                # Both anchors: 65 hex digits, and a prefix.
                                ({'ACCEPTED_BOOT': COLD_BOOT, 'ACCEPTANCE_SHA': ACCEPTANCE + '0'}, 'needs ACCEPTANCE_SHA'),
                                ({'ACCEPTED_BOOT': COLD_BOOT, 'ACCEPTANCE_SHA': 'x' + ACCEPTANCE}, 'needs ACCEPTANCE_SHA'),
                                ({'ACCEPTED_BOOT': COLD_BOOT, 'ACCEPTANCE_SHA': ACCEPTANCE.upper()}, 'needs ACCEPTANCE_SHA')) + tuple(
                    ({'ACCEPTED_BOOT': b, 'ACCEPTANCE_SHA': ACCEPTANCE}, 'ACCEPTED_BOOT %s is a retired lab02 boot' % b) for b in RETIRED) + (
                    # The accept-loss route's decision digest: 64 lowercase hex, anchored.
                    ({'ACCEPTED_BOOT': COLD_BOOT, 'ACCEPTANCE_SHA': ACCEPTANCE}, 'needs LOSS_DECISION_SHA'),
                    ({'ACCEPTED_BOOT': COLD_BOOT, 'ACCEPTANCE_SHA': ACCEPTANCE, 'LOSS_DECISION_SHA': ''}, 'needs LOSS_DECISION_SHA'),
                    ({'ACCEPTED_BOOT': COLD_BOOT, 'ACCEPTANCE_SHA': ACCEPTANCE, 'LOSS_DECISION_SHA': LOSS[:63]}, 'needs LOSS_DECISION_SHA'),
                    ({'ACCEPTED_BOOT': COLD_BOOT, 'ACCEPTANCE_SHA': ACCEPTANCE, 'LOSS_DECISION_SHA': LOSS + '0'}, 'needs LOSS_DECISION_SHA'),
                    ({'ACCEPTED_BOOT': COLD_BOOT, 'ACCEPTANCE_SHA': ACCEPTANCE, 'LOSS_DECISION_SHA': 'x' + LOSS}, 'needs LOSS_DECISION_SHA'),
                    ({'ACCEPTED_BOOT': COLD_BOOT, 'ACCEPTANCE_SHA': ACCEPTANCE, 'LOSS_DECISION_SHA': LOSS.upper()}, 'needs LOSS_DECISION_SHA')):
                self.assert_refused(self.run_payload('teardown-run.sh', dict(action, **extra)), text)
        self.assertFalse(Path(str(self.log) + '.argv').exists())

    def test_unfilled_pin_refuses_before_the_binary(self):
        if self.PIN != PIN_PLACEHOLDER:
            self.skipTest('pinned')
        self.fake_tool(0o644)
        self.assert_refused(self.run_payload('teardown-stage.sh', {'WHAT': 'binary'}), 'pin is not filled in')
        self.assert_refused(self.run_payload('teardown-run.sh', {'ACTION': 'plan', 'REVOCATION': 'revoked', 'DATABASE': 'keep'}), 'pin is not filled in')
        self.assertEqual(self.mode(self.at(STAGE + '/teardown-r4/lab-m5-teardown')), 0o644)

    def test_stage_dirs_once_and_binary_checks(self):
        r = self.run_payload('teardown-stage.sh', {'WHAT': 'dirs'})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.mode(self.at(STAGE)), 0o700)
        self.assert_refused(self.run_payload('teardown-stage.sh', {'WHAT': 'dirs'}), 'already exists')
        tool, digest = self.fake_tool(0o644)
        self.write(tool.parent / 'extra', 'x')
        self.assert_refused(self.run_payload('teardown-stage.sh', {'WHAT': 'binary'}, pins=[(self.PIN, digest)]), 'teardown-r4 holds extra')
        os.unlink(str(tool.parent / 'extra'))
        r = self.run_payload('teardown-stage.sh', {'WHAT': 'binary'}, pins=[(self.PIN, 'f' * 64)])
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn('teardown_r4_stage_binary_done', r.stdout)
        r = self.run_payload('teardown-stage.sh', {'WHAT': 'binary'}, pins=[(self.PIN, digest)])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.mode(tool), 0o500)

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

    def replace(self, staged_digest, new_pin='a' * 64):
        return self.run_payload('teardown-stage.sh', {'WHAT': 'replace'}, pins=[(self.PIN, new_pin), (superseded(), staged_digest)])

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
        r = self.run_payload('teardown-stage.sh', {'WHAT': 'binary'}, pins=[(self.PIN, new_digest)])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.mode(new), 0o500)
        # The new pin's own binary is never removed.
        self.assert_refused(self.replace(digest, new_pin=new_digest), 'already holds the pinned binary')
        self.assertTrue(new.exists())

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
        plan = {'ACTION': 'plan', 'REVOCATION': 'revoked', 'DATABASE': 'keep'}
        self.assert_refused(self.run_payload('teardown-run.sh', plan, pins=[(self.PIN, 'f' * 64)]), 'differs from its pin')
        os.chmod(tool, 0o700)
        self.assert_refused(self.run_payload('teardown-run.sh', plan, pins=[(self.PIN, digest)]), 'not root 0500 single-link')
        os.chmod(tool, 0o500)
        (self.root / 'proc/sys/kernel/random/boot_id').write_text('0' * 8 + M5_BOOT[8:] + '\n')
        self.assert_refused(self.run_payload('teardown-run.sh', plan, pins=[(self.PIN, digest)]), 'not on boot ' + M5_BOOT)
        # M-A's and M-B's boot (before lab02's reboot) refuses too.
        (self.root / 'proc/sys/kernel/random/boot_id').write_text(LAB02_BOOT + '\n')
        self.assert_refused(self.run_payload('teardown-run.sh', plan, pins=[(self.PIN, digest)]), 'not on boot ' + M5_BOOT)
        # The post-reset boot is accepted for the post-reset shape only: the
        # success path refuses it, and the cold shape refuses every other boot.
        cold = dict({'ACTION': 'plan', 'REVOCATION': 'revoked', 'DATABASE': 'drop', 'ABANDON': 'w3pp-e4-cold'}, **ACCEPT)
        (self.root / 'proc/sys/kernel/random/boot_id').write_text(COLD_BOOT + '\n')
        self.assert_refused(self.run_payload('teardown-run.sh', plan, pins=[(self.PIN, digest)]), 'not on boot ' + M5_BOOT)
        self.assert_refused(self.run_payload('teardown-run.sh', {'ACTION': 'apply', 'MANIFEST_SHA': H64}, pins=[(self.PIN, digest)]), 'not on boot ' + M5_BOOT)
        # Every boot but the accepted one refuses the cold shape: the retired
        # ones, a near miss, and lab02's next boot while another is accepted.
        for boot in RETIRED + (LAB02_BOOT, '0' * 8 + COLD_BOOT[8:], NEXT_BOOT):
            (self.root / 'proc/sys/kernel/random/boot_id').write_text(boot + '\n')
            self.assert_refused(self.run_payload('teardown-run.sh', cold, pins=[(self.PIN, digest)]), 'not on boot ' + COLD_BOOT)
            self.assert_refused(self.run_payload('teardown-run.sh', dict({'ACTION': 'apply', 'MANIFEST_SHA': H64, 'ABANDON': 'w3pp-e4-cold'}, **ACCEPT), pins=[(self.PIN, digest)]),
                                'not on boot ' + COLD_BOOT)
        self.assertFalse(Path(str(self.log) + '.argv').exists())

    def test_run_execs_the_pinned_tool(self):
        tool, digest = self.fake_tool()
        for values, argv in (
                ({'ACTION': 'plan', 'REVOCATION': 'revoked', 'DATABASE': 'drop'},
                 ['plan', '--boot-id', M5_BOOT, '--revocation', 'revoked', '--database', 'drop']),
                ({'ACTION': 'plan', 'REVOCATION': 'not-reached', 'DATABASE': 'keep'},
                 ['plan', '--boot-id', M5_BOOT, '--revocation', 'not-reached', '--database', 'keep']),
                ({'ACTION': 'apply', 'MANIFEST_SHA': H64}, ['apply', '--manifest-sha256', H64]),
                (dict({'ACTION': 'plan', 'REVOCATION': 'revoked', 'DATABASE': 'drop', 'ABANDON': 'w3pp-e4-cold'}, **ACCEPT),
                 ['plan', '--boot-id', COLD_BOOT, '--revocation', 'revoked', '--database', 'drop', '--abandon', 'w3pp-e4-cold',
                  '--accepted-boot-id', COLD_BOOT, '--boot-acceptance-sha256', ACCEPTANCE, '--loss-decision-sha256', LOSS]),
                (dict({'ACTION': 'apply', 'MANIFEST_SHA': H64, 'ABANDON': 'w3pp-e4-cold'}, **ACCEPT),
                 ['apply', '--manifest-sha256', H64, '--abandon', 'w3pp-e4-cold', '--accepted-boot-id', COLD_BOOT, '--boot-acceptance-sha256', ACCEPTANCE,
                  '--loss-decision-sha256', LOSS]),
                # lab02's next boot, once accepted, runs with no revision.
                ({'ACTION': 'plan', 'REVOCATION': 'revoked', 'DATABASE': 'drop', 'ABANDON': 'w3pp-e4-cold', 'ACCEPTED_BOOT': NEXT_BOOT, 'ACCEPTANCE_SHA': ACCEPTANCE,
                  'LOSS_DECISION_SHA': LOSS},
                 ['plan', '--boot-id', NEXT_BOOT, '--revocation', 'revoked', '--database', 'drop', '--abandon', 'w3pp-e4-cold',
                  '--accepted-boot-id', NEXT_BOOT, '--boot-acceptance-sha256', ACCEPTANCE, '--loss-decision-sha256', LOSS])):
            boot = values.get('ACCEPTED_BOOT', M5_BOOT)
            (self.root / 'proc/sys/kernel/random/boot_id').write_text(boot + '\n')
            r = self.run_payload('teardown-run.sh', values, pins=[(self.PIN, digest)])
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn('tool_ran', r.stdout)
            self.assertEqual(Path(str(self.log) + '.argv').read_text().splitlines(), argv)

    def test_observe_requires_its_values(self):
        for values, text in (({}, 'DB must be prepended'), ({'DB': 'keep'}, 'CP_ID must be prepended'),
                             ({'DB': 'keep', 'CP_ID': '987'}, 'FREE_BEFORE must be prepended'),
                             ({'DB': 'keep', 'CP_ID': '987', 'FREE_BEFORE': 'x'}, 'FREE_BEFORE must be prepended')):
            self.assert_refused(self.run_payload('teardown-observe.sh', values), text)


if __name__ == '__main__':
    unittest.main()
