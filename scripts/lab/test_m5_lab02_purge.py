"""Tests for the M5-H9 purge payloads and the Mac helper in scripts/lab/m5_lab02_purge/.

Run under the interpreters the payloads use on the Mac side (/bin/bash 3.2,
/usr/bin/python3 3.9), from the repository root:
  /usr/bin/python3 -I -B -m unittest discover -s scripts/lab -p test_m5_lab02_purge.py

The lab02 payloads cannot run here (they need root on lab02). As for the M3
purge (test_m3_lab02_fresh.py, whose relocated-root harness this file loads
by path), the payloads run on a temporary root with their absolute lab02 paths
rewritten into it and fakes for the GNU-only tools first on PATH. The tests
prove that each payload refuses every malformed value before it acts, that
the run payload execs exactly the bound tool command, that the observation's
class table equals the Go table (internal/m5purge Secrets) on the same
vectors, and that the Mac helper removes exactly its allowlist.
"""
import hashlib
import importlib.util
import os
import re
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

LAB = Path(__file__).resolve().parent
ROOT = LAB.parents[1]
PURGE = LAB / 'm5_lab02_purge'
REL = 'scripts/lab/m5_lab02_purge/'
BASH = '/bin/bash'
H64 = 'a' * 64
PIN_PLACEHOLDER = '<pinned at merge>'
ARCHIVE = 'm5-20261120'
STAGE = '/opt/agents-cloud-lab/m5-purge-' + ARCHIVE
TSTATE = '/opt/agents-cloud-lab/m5-teardown-20261120/state'
ANCHORS = ('/etc/.agents-cloud-recovery-' + ARCHIVE, '/opt/.agents-cloud-recovery-' + ARCHIVE,
           '/var/lib/.agents-cloud-recovery-' + ARCHIVE, '/var/lib/agents-cloud/.recovery-' + ARCHIVE)
MANIFEST = '5f12c26f93f05c932301bbd7f96e4459fee637c4df14c338ac2ae592fef4e6ec'
# The M-B binding (internal/m5purge MB): the W2′ install's anchors and teardown state.
MB_ARCHIVE = 'm5-20261122'
MB_STAGE = '/opt/agents-cloud-lab/m5-purge-' + MB_ARCHIVE
MB_TSTATE = '/opt/agents-cloud-lab/m5-teardown-20261122/state'
MB_ANCHORS = tuple(a.replace(ARCHIVE, MB_ARCHIVE) for a in ANCHORS)
MB_MANIFEST = '1c0565c64fce208c82e91f62d5e694fc80f370e4accff72c40083bd604302509'
# The M-C binding (internal/m5purge MC): the W2″ install's anchors and teardown state.
MC_ARCHIVE = 'm5-20261127'
MC_STAGE = '/opt/agents-cloud-lab/m5-purge-' + MC_ARCHIVE
MC_TSTATE = '/opt/agents-cloud-lab/m5-teardown-20261127/state'
MC_ANCHORS = tuple(a.replace(ARCHIVE, MC_ARCHIVE) for a in ANCHORS)
MC_MANIFEST = '6eb82ab6d99d91d82632176b05bdfc157e59f17ede0fbaf621ca5a3c0ca3e169'
# The M-D binding (internal/m5purge MD): the W2‴ install's anchors and teardown state.
MD_ARCHIVE = 'm5-20261130'
MD_STAGE = '/opt/agents-cloud-lab/m5-purge-' + MD_ARCHIVE
MD_TSTATE = '/opt/agents-cloud-lab/m5-teardown-20261130/state'
MD_ANCHORS = tuple(a.replace(ARCHIVE, MD_ARCHIVE) for a in ANCHORS)
MD_MANIFEST = 'b82495821af3a8c45ede5445c7121a2cd87119f1dbe8b1580ab386bd0bf7c8cc'
# The W6 binding (internal/m5purge W6): the W2⁗ install's anchors and teardown state.
W6_ARCHIVE = 'm5-20261204'
W6_STAGE = '/opt/agents-cloud-lab/m5-purge-' + W6_ARCHIVE
W6_TSTATE = '/opt/agents-cloud-lab/m5-teardown-20261204/state'
W6_ANCHORS = tuple(a.replace(ARCHIVE, W6_ARCHIVE) for a in ANCHORS)
W6_MANIFEST = 'c21545895c9e4cee1ba0fa082d8db2b7e75dc0dac5133657c528b916e24cff68'


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# The M3 relocated-root harness (fakes for stat -c, sha256sum, id, chown; the path rewrite).
M3 = load('m3_fresh_harness', LAB / 'test_m3_lab02_fresh.py')


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def purge_pin(name):
    """The PURGE_SHA value a purge payload carries: 64 hex, or the placeholder before the pins PR."""
    found = re.findall(r"^PURGE_SHA='([^'\n]*)'$", (PURGE / name).read_text(), re.M)
    assert len(found) == 1 and (found[0] == PIN_PLACEHOLDER or re.match(r'^[0-9a-f]{64}$', found[0])), (name, found)
    return found[0]


VALID = {
    'purge-stage.sh': {'TEARDOWN': 'm-a', 'WHAT': 'dirs'},
    'purge-run.sh': {'TEARDOWN': 'm-a', 'ACTION': 'plan', 'MANIFEST_SHA': MANIFEST, 'ANCHORS': ','.join(ANCHORS)},
    'purge-observe.sh': {'TEARDOWN': 'm-a', 'WHEN': 'before'},
}
BAD = ['', 'X', H64[:63], 'A' * 64, H64 + ' x', '../x', 'm-a;id', 'M-A', 'w6x']


def send(name, values):
    """Run a payload as the QGA runner does, with assignment lines prepended (no relocation)."""
    header = ''.join("%s='%s'\n" % (k, v) for k, v in values.items())
    env = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': tempfile.gettempdir(), 'LC_ALL': 'C'}
    return subprocess.run([BASH, '-c', header + (PURGE / name).read_text()], capture_output=True, text=True, timeout=30, env=env)


class PayloadValidation(unittest.TestCase):
    """Every malformed or missing value refuses, by name, before the host check."""

    def assert_refused(self, result, text):
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertTrue(result.stdout.startswith('refused: '), result.stdout)
        self.assertIn(text, result.stdout)

    def test_each_value_is_checked_before_anything_runs(self):
        for name, good in VALID.items():
            for key in good:
                for bad in BAD + [None]:
                    values = dict(good)
                    if bad is None:
                        del values[key]
                    else:
                        values[key] = bad
                    with self.subTest(name=name, key=key, bad=bad):
                        result = send(name, values)
                        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                        self.assertIn(key, result.stdout)
            # Well-formed values reach only the host check (root/hostname) here.
            result = send(name, good)
            self.assertEqual(result.returncode, 2)
            self.assertRegex(result.stdout, r"refused: (run as root|not lab02)")

    def test_w6_values_reach_only_the_host_check_with_its_own_anchors(self):
        good = {'purge-stage.sh': {'TEARDOWN': 'w6', 'WHAT': 'binary'},
                'purge-run.sh': {'TEARDOWN': 'w6', 'ACTION': 'plan', 'MANIFEST_SHA': W6_MANIFEST, 'ANCHORS': ','.join(W6_ANCHORS)},
                'purge-observe.sh': {'TEARDOWN': 'w6', 'WHEN': 'after'}}
        for name, values in good.items():
            result = send(name, values)
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertRegex(result.stdout, r"refused: (run as root|not lab02)")
            self.assertNotIn('pending', result.stdout)
        # The other teardowns' anchors are not W6's, and the reverse.
        for other in (ANCHORS, MB_ANCHORS, MC_ANCHORS, MD_ANCHORS):
            self.assert_refused(send('purge-run.sh', dict(good['purge-run.sh'], ANCHORS=','.join(other))), 'ANCHORS must be prepended')
        md_run = {'TEARDOWN': 'm-d', 'ACTION': 'plan', 'MANIFEST_SHA': MD_MANIFEST, 'ANCHORS': ','.join(W6_ANCHORS)}
        self.assert_refused(send('purge-run.sh', md_run), 'ANCHORS must be prepended')
        for bad in ('w6;id', 'w6 ', 'W6', 'w-6', 'w7'):
            self.assert_refused(send('purge-run.sh', dict(good['purge-run.sh'], TEARDOWN=bad)), 'TEARDOWN must be prepended as m-a, m-b, m-c, m-d or w6')
        for name in good:
            self.assertNotIn('pending', (PURGE / name).read_text())

    def test_m_b_values_reach_only_the_host_check_with_its_own_anchors(self):
        good = {'purge-stage.sh': {'TEARDOWN': 'm-b', 'WHAT': 'binary'},
                'purge-run.sh': {'TEARDOWN': 'm-b', 'ACTION': 'plan', 'MANIFEST_SHA': MB_MANIFEST, 'ANCHORS': ','.join(MB_ANCHORS)},
                'purge-observe.sh': {'TEARDOWN': 'm-b', 'WHEN': 'after'}}
        for name, values in good.items():
            result = send(name, values)
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertRegex(result.stdout, r"refused: (run as root|not lab02)")
        # M-A's anchors are not M-B's, and the reverse.
        self.assert_refused(send('purge-run.sh', dict(good['purge-run.sh'], ANCHORS=','.join(ANCHORS))), 'ANCHORS must be prepended')
        self.assert_refused(send('purge-run.sh', dict(VALID['purge-run.sh'], ANCHORS=','.join(MB_ANCHORS))), 'ANCHORS must be prepended')
        for bad in ('M-B', 'm-b;id', 'mb', 'm-b ', 'm-e', 'M-C', 'mc', 'M-D', 'md'):
            self.assert_refused(send('purge-observe.sh', {'TEARDOWN': bad, 'WHEN': 'after'}), 'TEARDOWN must be prepended as m-a, m-b, m-c, m-d or w6')

    def test_m_c_values_reach_only_the_host_check_with_its_own_anchors(self):
        good = {'purge-stage.sh': {'TEARDOWN': 'm-c', 'WHAT': 'binary'},
                'purge-run.sh': {'TEARDOWN': 'm-c', 'ACTION': 'plan', 'MANIFEST_SHA': MC_MANIFEST, 'ANCHORS': ','.join(MC_ANCHORS)},
                'purge-observe.sh': {'TEARDOWN': 'm-c', 'WHEN': 'after'}}
        for name, values in good.items():
            result = send(name, values)
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertRegex(result.stdout, r"refused: (run as root|not lab02)")
        # M-A's and M-B's anchors are not M-C's, and the reverse.
        for other in (ANCHORS, MB_ANCHORS):
            self.assert_refused(send('purge-run.sh', dict(good['purge-run.sh'], ANCHORS=','.join(other))), 'ANCHORS must be prepended')
        self.assert_refused(send('purge-run.sh', dict(VALID['purge-run.sh'], ANCHORS=','.join(MC_ANCHORS))), 'ANCHORS must be prepended')
        mb_run = {'TEARDOWN': 'm-b', 'ACTION': 'plan', 'MANIFEST_SHA': MB_MANIFEST, 'ANCHORS': ','.join(MC_ANCHORS)}
        self.assert_refused(send('purge-run.sh', mb_run), 'ANCHORS must be prepended')
        for bad in ('m-c;id', 'm-c ', 'm_c'):
            self.assert_refused(send('purge-stage.sh', {'TEARDOWN': bad, 'WHAT': 'binary'}), 'TEARDOWN must be prepended as m-a, m-b, m-c, m-d or w6')

    def test_m_d_values_reach_only_the_host_check_with_its_own_anchors(self):
        good = {'purge-stage.sh': {'TEARDOWN': 'm-d', 'WHAT': 'binary'},
                'purge-run.sh': {'TEARDOWN': 'm-d', 'ACTION': 'plan', 'MANIFEST_SHA': MD_MANIFEST, 'ANCHORS': ','.join(MD_ANCHORS)},
                'purge-observe.sh': {'TEARDOWN': 'm-d', 'WHEN': 'after'}}
        for name, values in good.items():
            result = send(name, values)
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertRegex(result.stdout, r"refused: (run as root|not lab02)")
        # The other teardowns' anchors are not M-D's, and the reverse.
        for other in (ANCHORS, MB_ANCHORS, MC_ANCHORS):
            self.assert_refused(send('purge-run.sh', dict(good['purge-run.sh'], ANCHORS=','.join(other))), 'ANCHORS must be prepended')
        mc_run = {'TEARDOWN': 'm-c', 'ACTION': 'plan', 'MANIFEST_SHA': MC_MANIFEST, 'ANCHORS': ','.join(MD_ANCHORS)}
        self.assert_refused(send('purge-run.sh', mc_run), 'ANCHORS must be prepended')
        for bad in ('m-d;id', 'm-d ', 'm_d', 'M-D'):
            self.assert_refused(send('purge-run.sh', dict(good['purge-run.sh'], TEARDOWN=bad)), 'TEARDOWN must be prepended as m-a, m-b, m-c, m-d or w6')

    def test_run_refuses_other_anchor_sets_and_wrong_action_inputs(self):
        good = VALID['purge-run.sh']
        m3 = ','.join(a.replace(ARCHIVE, 'm3-20261119') for a in ANCHORS)
        for anchors in (m3, ','.join(ANCHORS[:3]), ','.join(ANCHORS + ANCHORS[:1]), ','.join(reversed(ANCHORS)),
                        ','.join(ANCHORS).replace(ARCHIVE, 'm5-20261121')):
            self.assert_refused(send('purge-run.sh', dict(good, ANCHORS=anchors)), 'ANCHORS must be prepended')
        self.assert_refused(send('purge-run.sh', dict(good, PLAN_SHA=H64)), 'PLAN_SHA applies only to apply')
        self.assert_refused(send('purge-run.sh', {'TEARDOWN': 'm-a', 'ACTION': 'apply', 'PLAN_SHA': H64, 'MANIFEST_SHA': MANIFEST}),
                            'do not pass them to apply')
        self.assert_refused(send('purge-run.sh', {'TEARDOWN': 'm-a', 'ACTION': 'apply', 'PLAN_SHA': H64, 'ANCHORS': ','.join(ANCHORS)}),
                            'do not pass them to apply')


class Pins(unittest.TestCase):
    def test_payload_pins_are_equal_and_name_only_the_bound_purge(self):
        pin = purge_pin('purge-run.sh')
        self.assertEqual(purge_pin('purge-stage.sh'), pin)
        self.assertIn(STAGE + '/purge-r1/lab-m5-purge', (PURGE / 'purge-stage.sh').read_text().replace('$S', STAGE).replace('$ARCHIVE', ARCHIVE))
        run = (PURGE / 'purge-run.sh').read_text()
        self.assertIn('T=/opt/agents-cloud-lab/m5-purge-$ARCHIVE/purge-r1/lab-m5-purge', run)
        # The Go binding agrees: the stage, the archive and the teardown state.
        spec = (ROOT / 'internal/m5purge/spec.go').read_text()
        self.assertIn('return m3teardown.LabRoot + "/m5-purge-" + name', spec)
        self.assertIn('Install:        m3teardown.InstallM5W3cAbandon', spec)
        self.assertIn('ManifestSHA256: "%s"' % MANIFEST, spec)
        r4 = (ROOT / 'internal/m3teardown/m5.go').read_text()
        self.assertIn('Name: "%s"' % ARCHIVE, r4)
        self.assertIn('Stage:          LabRoot + "/m5-teardown-20261120"', r4)
        for name in VALID:
            text = (PURGE / name).read_text()
            self.assertEqual(text.count('m-a) ARCHIVE=%s' % ARCHIVE), 1, name)
            self.assertEqual(text.count('m-b) ARCHIVE=%s' % MB_ARCHIVE), 1, name)
            self.assertEqual(text.count('m-c) ARCHIVE=%s' % MC_ARCHIVE), 1, name)
            self.assertEqual(text.count('m-d) ARCHIVE=%s' % MD_ARCHIVE), 1, name)
            if name != 'purge-run.sh':
                self.assertIn('TSTATE=%s' % TSTATE, text)
                self.assertEqual(text.count('m-b) ARCHIVE=%s; TSTATE=%s ;;' % (MB_ARCHIVE, MB_TSTATE)), 1, name)
                self.assertEqual(text.count('m-c) ARCHIVE=%s; TSTATE=%s ;;' % (MC_ARCHIVE, MC_TSTATE)), 1, name)
                self.assertEqual(text.count('m-d) ARCHIVE=%s; TSTATE=%s ;;' % (MD_ARCHIVE, MD_TSTATE)), 1, name)
                self.assertEqual(text.count('w6) ARCHIVE=%s; TSTATE=%s ;;' % (W6_ARCHIVE, W6_TSTATE)), 1, name)
            else:
                self.assertEqual(text.count('w6) ARCHIVE=%s ;;' % W6_ARCHIVE), 1, name)

    def test_m_b_binding_agrees_with_go(self):
        spec = (ROOT / 'internal/m5purge/spec.go').read_text()
        mb = spec[spec.index('var MB = &Teardown{'):spec.index('// MC is the M-C abandon teardown')]
        self.assertRegex(mb, r'\n\tInstall: +m3teardown\.InstallM5W5Abandon,\n')
        self.assertRegex(mb, r'\n\tAbandon: +"w5-i2",\n')
        self.assertRegex(mb, r'\n\tManifestSHA256: +"%s",\n' % MB_MANIFEST)
        self.assertIn('var Teardowns = []*Teardown{MA, MB, MC, MD, W6}', spec)
        r4 = (ROOT / 'internal/m3teardown/m5.go').read_text()
        self.assertIn('Name: "%s"' % MB_ARCHIVE, r4)
        self.assertIn('Stage:          LabRoot + "/m5-teardown-20261122"', r4)
        for a in MB_ANCHORS:
            self.assertIn('"%s/' % a, mb)

    def test_m_c_binding_agrees_with_go(self):
        spec = (ROOT / 'internal/m5purge/spec.go').read_text()
        mc = spec[spec.index('var MC = &Teardown{'):spec.index('// MD is the M-D abandon teardown')]
        self.assertRegex(mc, r'\n\tInstall: +m3teardown\.InstallM5W3ppColdAbandon,\n')
        self.assertRegex(mc, r'\n\tAbandon: +"w3pp-e4-cold",\n')
        self.assertRegex(mc, r'\n\tManifestSHA256: +"%s",\n' % MC_MANIFEST)
        self.assertIn('Loss: &Loss{', mc)
        self.assertNotIn('LabArchive:', mc)
        r4 = (ROOT / 'internal/m3teardown/m5.go').read_text()
        self.assertIn('Name: "%s"' % MC_ARCHIVE, r4)
        self.assertIn('Stage:          LabRoot + "/m5-teardown-20261127"', r4)
        for a in MC_ANCHORS[:3]:
            self.assertIn('"%s/' % a, mc)
        # Nothing in the data anchor: the accept-loss route archived no lab-fs.
        self.assertNotIn('"%s/' % MC_ANCHORS[3], mc)

    def test_m_d_binding_agrees_with_go(self):
        spec = (ROOT / 'internal/m5purge/spec.go').read_text()
        md = spec[spec.index('var MD = &Teardown{'):spec.index('// W6 is the success-path teardown')]
        self.assertRegex(md, r'\n\tInstall: +m3teardown\.InstallM5W5pppAbandon,\n')
        self.assertRegex(md, r'\n\tAbandon: +"w5ppp-i5",\n')
        self.assertRegex(md, r'\n\tManifestSHA256: +"%s",\n' % MD_MANIFEST)
        self.assertIn('RequiredLabFiles: []string{', md)
        self.assertNotIn('Loss:', md)
        r4 = (ROOT / 'internal/m3teardown/m5.go').read_text()
        self.assertIn('Name: "%s"' % MD_ARCHIVE, r4)
        self.assertIn('Stage:          LabRoot + "/m5-teardown-20261130"', r4)
        for a in MD_ANCHORS:
            self.assertIn('"%s/' % a, md)

    def test_w6_binding_agrees_with_go(self):
        spec = (ROOT / 'internal/m5purge/spec.go').read_text()
        w6 = spec[spec.index('var W6 = &Teardown{'):spec.index('// Teardowns are the teardowns this binary knows')]
        self.assertRegex(w6, r'\n\tInstall: +m3teardown\.InstallM520261204,\n')
        self.assertRegex(w6, r'\n\tManifestSHA256: +"%s",\n' % W6_MANIFEST)
        # The success path: no abandon shape, no accept-loss record, nothing pending.
        for absent in ('Abandon:', 'Loss:', 'Pending:', 'SpecialFiles:', 'RequiredLabFiles:'):
            self.assertNotIn(absent, w6)
        # The archived console tail is a target, never a removal (kept, coordinator decision).
        self.assertEqual(w6.count('"%s/helper-console"' % W6_ANCHORS[2]), 1)
        self.assertNotIn('helper-console/', w6)
        r4 = (ROOT / 'internal/m3teardown/m5.go').read_text()
        self.assertIn('Name: "%s"' % W6_ARCHIVE, r4)
        self.assertIn('Stage:          LabRoot + "/m5-teardown-20261204"', r4)
        for a in W6_ANCHORS:
            self.assertIn('"%s/' % a, w6)


class Relocated(M3.Relocated):
    PIN = purge_pin('purge-run.sh')

    def setUp(self):
        super().setUp()
        (self.bin / 'find').unlink()  # the observation needs the real find

    def send(self, name, values, pins=(), **env):
        return super().send(REL + name, values, pins, **env)

    def stage(self):
        s = self.at(STAGE)
        (s / 'purge-r1').mkdir(parents=True, mode=0o700)
        os.chmod(str(s), 0o700)
        return s

    def fake_tool(self, mode=0o500):
        tool = self.stage() / 'purge-r1' / 'lab-m5-purge'
        self.write(tool, '#!/bin/sh\nprintf "%%s\\n" "$@" > "%s.argv"\necho tool_ran\n' % self.log, mode)
        return tool, sha(tool)

    def test_stage_needs_the_teardown_receipt_and_runs_once(self):
        self.assert_refused(self.send('purge-stage.sh', VALID['purge-stage.sh']), 'teardown receipt')
        self.write(self.at(TSTATE + '/complete.json'), '{}')
        result = self.send('purge-stage.sh', VALID['purge-stage.sh'])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('purge_stage_dirs_done', result.stdout)
        self.assertEqual(self.mode(self.at(STAGE)), 0o700)
        self.assertEqual(os.listdir(str(self.at(STAGE))), ['purge-r1'])
        self.assert_refused(self.send('purge-stage.sh', VALID['purge-stage.sh']), 'already exists')

    def test_stage_binary_refuses_links_and_extra_files_and_checks_the_pin(self):
        tool, digest = self.fake_tool(0o644)
        binary = {'TEARDOWN': 'm-a', 'WHAT': 'binary'}
        os.link(str(tool), str(tool.parent / 'other'))
        self.assert_refused(self.send('purge-stage.sh', binary, pins=[(self.PIN, digest)]), 'not a single-link regular file')
        os.unlink(str(tool.parent / 'other'))
        self.write(tool.parent / '.hidden', 'x')
        self.assert_refused(self.send('purge-stage.sh', binary, pins=[(self.PIN, digest)]), 'purge-r1 holds .hidden')
        os.unlink(str(tool.parent / '.hidden'))
        result = self.send('purge-stage.sh', binary, pins=[(self.PIN, 'f' * 64)])
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn('purge_stage_binary_done', result.stdout)
        result = self.send('purge-stage.sh', binary, pins=[(self.PIN, digest)])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('purge_stage_binary_done', result.stdout)
        self.assertEqual(self.mode(tool), 0o500)

    def test_run_checks_the_pin_and_execs_exactly_the_bound_command(self):
        tool, digest = self.fake_tool(0o644)
        anchors = ','.join(str(self.at(a)) for a in ANCHORS)
        plan = dict(VALID['purge-run.sh'], ANCHORS=anchors)  # the relocated anchors (the payload's own are rewritten too)
        self.assert_refused(self.send('purge-run.sh', plan, pins=[(self.PIN, 'f' * 64)]), 'differs from its pin')
        self.assert_refused(self.send('purge-run.sh', plan, pins=[(self.PIN, digest)]), 'not root 0500 single-link')
        os.chmod(str(tool), 0o500)
        for values, argv in ((plan, ['plan', '--teardown', 'm-a', '--manifest-sha256', MANIFEST, '--anchors', anchors]),
                             ({'TEARDOWN': 'm-a', 'ACTION': 'apply', 'PLAN_SHA': H64}, ['apply', '--teardown', 'm-a', '--plan-sha256', H64])):
            result = self.send('purge-run.sh', values, pins=[(self.PIN, digest)])
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn('tool_ran', result.stdout)
            self.assertEqual(Path(str(self.log) + '.argv').read_text().splitlines(), argv)

    def test_run_m_b_execs_its_own_bound_command(self):
        s = self.at(MB_STAGE)
        (s / 'purge-r1').mkdir(parents=True, mode=0o700)
        os.chmod(str(s), 0o700)
        tool = s / 'purge-r1' / 'lab-m5-purge'
        self.write(tool, '#!/bin/sh\nprintf "%%s\\n" "$@" > "%s.argv"\necho tool_ran\n' % self.log, 0o500)
        digest = sha(tool)
        anchors = ','.join(str(self.at(a)) for a in MB_ANCHORS)
        plan = {'TEARDOWN': 'm-b', 'ACTION': 'plan', 'MANIFEST_SHA': MB_MANIFEST, 'ANCHORS': anchors}
        for values, argv in ((plan, ['plan', '--teardown', 'm-b', '--manifest-sha256', MB_MANIFEST, '--anchors', anchors]),
                             ({'TEARDOWN': 'm-b', 'ACTION': 'apply', 'PLAN_SHA': H64}, ['apply', '--teardown', 'm-b', '--plan-sha256', H64])):
            result = self.send('purge-run.sh', values, pins=[(self.PIN, digest)])
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(Path(str(self.log) + '.argv').read_text().splitlines(), argv)
        # M-A's staged binary is not M-B's.
        self.assert_refused(self.send('purge-stage.sh', {'TEARDOWN': 'm-b', 'WHAT': 'dirs'}), 'teardown receipt')

    def test_run_m_c_execs_its_own_bound_command(self):
        s = self.at(MC_STAGE)
        (s / 'purge-r1').mkdir(parents=True, mode=0o700)
        os.chmod(str(s), 0o700)
        tool = s / 'purge-r1' / 'lab-m5-purge'
        self.write(tool, '#!/bin/sh\nprintf "%%s\\n" "$@" > "%s.argv"\necho tool_ran\n' % self.log, 0o500)
        digest = sha(tool)
        anchors = ','.join(str(self.at(a)) for a in MC_ANCHORS)
        plan = {'TEARDOWN': 'm-c', 'ACTION': 'plan', 'MANIFEST_SHA': MC_MANIFEST, 'ANCHORS': anchors}
        for values, argv in ((plan, ['plan', '--teardown', 'm-c', '--manifest-sha256', MC_MANIFEST, '--anchors', anchors]),
                             ({'TEARDOWN': 'm-c', 'ACTION': 'apply', 'PLAN_SHA': H64}, ['apply', '--teardown', 'm-c', '--plan-sha256', H64])):
            result = self.send('purge-run.sh', values, pins=[(self.PIN, digest)])
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(Path(str(self.log) + '.argv').read_text().splitlines(), argv)
        # No M-C teardown receipt in this root: the stage refuses.
        self.assert_refused(self.send('purge-stage.sh', {'TEARDOWN': 'm-c', 'WHAT': 'dirs'}), 'teardown receipt')

    def test_run_m_d_execs_its_own_bound_command(self):
        s = self.at(MD_STAGE)
        (s / 'purge-r1').mkdir(parents=True, mode=0o700)
        os.chmod(str(s), 0o700)
        tool = s / 'purge-r1' / 'lab-m5-purge'
        self.write(tool, '#!/bin/sh\nprintf "%%s\\n" "$@" > "%s.argv"\necho tool_ran\n' % self.log, 0o500)
        digest = sha(tool)
        anchors = ','.join(str(self.at(a)) for a in MD_ANCHORS)
        plan = {'TEARDOWN': 'm-d', 'ACTION': 'plan', 'MANIFEST_SHA': MD_MANIFEST, 'ANCHORS': anchors}
        for values, argv in ((plan, ['plan', '--teardown', 'm-d', '--manifest-sha256', MD_MANIFEST, '--anchors', anchors]),
                             ({'TEARDOWN': 'm-d', 'ACTION': 'apply', 'PLAN_SHA': H64}, ['apply', '--teardown', 'm-d', '--plan-sha256', H64])):
            result = self.send('purge-run.sh', values, pins=[(self.PIN, digest)])
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(Path(str(self.log) + '.argv').read_text().splitlines(), argv)
        # No M-D teardown receipt in this root: the stage refuses.
        self.assert_refused(self.send('purge-stage.sh', {'TEARDOWN': 'm-d', 'WHAT': 'dirs'}), 'teardown receipt')

    def test_run_w6_execs_its_own_bound_command(self):
        s = self.at(W6_STAGE)
        (s / 'purge-r1').mkdir(parents=True, mode=0o700)
        os.chmod(str(s), 0o700)
        tool = s / 'purge-r1' / 'lab-m5-purge'
        self.write(tool, '#!/bin/sh\nprintf "%%s\\n" "$@" > "%s.argv"\necho tool_ran\n' % self.log, 0o500)
        digest = sha(tool)
        anchors = ','.join(str(self.at(a)) for a in W6_ANCHORS)
        plan = {'TEARDOWN': 'w6', 'ACTION': 'plan', 'MANIFEST_SHA': W6_MANIFEST, 'ANCHORS': anchors}
        for values, argv in ((plan, ['plan', '--teardown', 'w6', '--manifest-sha256', W6_MANIFEST, '--anchors', anchors]),
                             ({'TEARDOWN': 'w6', 'ACTION': 'apply', 'PLAN_SHA': H64}, ['apply', '--teardown', 'w6', '--plan-sha256', H64])):
            result = self.send('purge-run.sh', values, pins=[(self.PIN, digest)])
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(Path(str(self.log) + '.argv').read_text().splitlines(), argv)
        # No W6 teardown receipt in this root: the stage refuses.
        self.assert_refused(self.send('purge-stage.sh', {'TEARDOWN': 'w6', 'WHAT': 'dirs'}), 'teardown receipt')

    def test_observe_w6_lists_its_anchors_lab_fs_and_the_kept_console_tail(self):
        etc, opt, varlib, data = W6_ANCHORS
        tail = 'helper-console/console/0123456789abcdef0123456789abcdef/fedcba9876543210fedcba9876543210.log'
        self.write(self.at(etc + '/control-plane-configuration/private/database-url'), 'SECRET url')
        self.write(self.at(varlib + '/server-ca/ca-key.pem'), 'SECRET ca key')
        self.write(self.at(varlib + '/' + tail), 'guest console bytes')
        self.write(self.at(data + '/lab-fs/service-agent/identity.json'), 'SECRET identity')
        self.write(self.at(data + '/lab-fs/service-agent/guest-execs/e.json'), '{}')
        self.write(self.at(MD_ANCHORS[3] + '/lab-fs/service-agent/identity.json'), 'SECRET M-D identity')  # M-D's anchor: retained, stat-only
        self.write(self.at(W6_TSTATE + '/complete.json'), '{}')
        out = self.send('purge-observe.sh', {'TEARDOWN': 'w6', 'WHEN': 'before'}).stdout
        self.assertNotIn('SECRET', out)
        self.assertIn('teardown=w6 archive=%s when=before' % W6_ARCHIVE, out)
        self.assertIn(' control-plane-configuration/private/database-url class=database-url\n', out)
        self.assertIn(' server-ca/ca-key.pem class=server-ca-key\n', out)
        self.assertIn(' lab-fs/service-agent/identity.json class=node-identity\n', out)
        self.assertIn(' lab-fs/service-agent/guest-execs/e.json keep=guest-data\n', out)
        # The archived console tail is listed and kept: no class, no keep tag.
        self.assertRegex(out, r' [0-9a-f]{64} %s\n' % re.escape(tail))
        self.assertIn('retained=%s paths=' % self.at(MD_ANCHORS[3]), out)
        self.assertNotIn('MISSING complete.json', out)
        self.assertTrue(out.endswith('secret_matches=3\n'), out[-200:])

    def test_observe_m_d_lists_its_anchors_and_lab_fs(self):
        etc, opt, varlib, data = MD_ANCHORS
        q = 'lab-fs/abandoned-w5ppp-i5/fleet/4e17ad4dd623897b8245f42335ccc7c9'
        self.write(self.at(etc + '/control-plane-configuration/private/database-url'), 'SECRET url')
        self.write(self.at(opt + '/delivery-stage/runs/launch-r1/receipt.json'), '{}')
        self.write(self.at(data + '/lab-fs/service-agent/identity.json'), 'SECRET identity')
        self.write(self.at(data + '/' + q + '/persistent-ownership/8f6031a36244d5309715b25455eb6fdf.prepared.json'), '{}')
        self.write(self.at(data + '/lab-fs/workspace/persistent-network/8f6031a36244d5309715b25455eb6fdf.released.json'), '{}')
        self.write(self.at(data + '/' + q + '/checkpoint-captures/c/state.bin'), 'vmstate')
        self.write(self.at(MC_ANCHORS[0] + '/server-ca/ca-key.pem'), 'SECRET M-C key')  # M-C's anchor: retained, stat-only
        self.write(self.at(MD_TSTATE + '/complete.json'), '{}')
        out = self.send('purge-observe.sh', {'TEARDOWN': 'm-d', 'WHEN': 'before'}).stdout
        self.assertNotIn('SECRET', out)
        self.assertIn('teardown=m-d archive=%s when=before' % MD_ARCHIVE, out)
        self.assertIn(' control-plane-configuration/private/database-url class=database-url\n', out)
        self.assertIn(' lab-fs/service-agent/identity.json class=node-identity\n', out)
        self.assertIn(' %s/checkpoint-captures/c/state.bin keep=guest-data\n' % q, out)
        # The two required lab files are listed (kept, untagged).
        self.assertRegex(out, r' [0-9a-f]{64} %s/persistent-ownership/8f6031a36244d5309715b25455eb6fdf\.prepared\.json\n' % q)
        self.assertRegex(out, r' [0-9a-f]{64} lab-fs/workspace/persistent-network/8f6031a36244d5309715b25455eb6fdf\.released\.json\n')
        self.assertIn('retained=%s paths=' % self.at(MC_ANCHORS[0]), out)
        self.assertNotIn('ca-key.pem class=', out)
        self.assertTrue(out.endswith('secret_matches=2\n'), out[-200:])

    def test_observe_m_c_lists_its_anchors_without_lab_fs(self):
        etc, opt, varlib, data = MC_ANCHORS
        self.write(self.at(etc + '/control-plane-configuration/private/database-url'), 'SECRET url')
        self.write(self.at(etc + '/services-configuration/ticket'), 'SECRET ticket')
        self.write(self.at(varlib + '/server-ca/ca-key.pem'), 'SECRET ca key')
        self.write(self.at(opt + '/install-tool/m5-forward.pub'), 'ssh-ed25519 AAAA')
        self.write(self.at(data + '/owner.json'), '{"archive_id":"m5-20261127"}\n')
        self.write(self.at(MB_ANCHORS[3] + '/lab-fs/service-agent/identity.json'), 'SECRET M-B identity')  # M-B's anchor: retained, stat-only
        self.write(self.at(MC_TSTATE + '/complete.json'), '{}')
        out = self.send('purge-observe.sh', {'TEARDOWN': 'm-c', 'WHEN': 'before'}).stdout
        self.assertNotIn('SECRET', out)
        self.assertIn('teardown=m-c archive=%s when=before' % MC_ARCHIVE, out)
        self.assertIn(' control-plane-configuration/private/database-url class=database-url\n', out)
        self.assertIn(' services-configuration/ticket class=enrollment-ticket\n', out)
        self.assertIn(' server-ca/ca-key.pem class=server-ca-key\n', out)
        self.assertNotIn('lab-fs/', out.replace('retained=', ''))
        self.assertNotIn('identity.json class=', out)
        self.assertIn('retained=%s paths=' % self.at(MB_ANCHORS[3]), out)
        self.assertTrue(out.endswith('secret_matches=3\n'), out[-200:])

    def test_observe_m_b_lists_its_own_anchors_and_state(self):
        etc, opt, varlib, data = MB_ANCHORS
        self.write(self.at(etc + '/control-plane-configuration/private/database-url'), 'SECRET url')
        self.write(self.at(opt + '/handoff-stage/runs/handoff/handoff.json'), '{}')
        self.write(self.at(data + '/lab-fs/service-agent/identity.json'), 'SECRET identity')
        self.write(self.at(data + '/lab-fs/abandoned-w5-i2/fleet/o/checkpoint-captures/c/state.bin'), 'vmstate')
        self.write(self.at(ANCHORS[0] + '/server-ca/ca-key.pem'), 'SECRET M-A key')  # M-A's anchor: retained, stat-only
        self.write(self.at(MB_TSTATE + '/complete.json'), '{}')
        out = self.send('purge-observe.sh', {'TEARDOWN': 'm-b', 'WHEN': 'before'}).stdout
        self.assertNotIn('SECRET', out)
        self.assertIn('teardown=m-b archive=%s when=before' % MB_ARCHIVE, out)
        self.assertIn(' control-plane-configuration/private/database-url class=database-url\n', out)
        self.assertIn(' lab-fs/service-agent/identity.json class=node-identity\n', out)
        self.assertIn(' lab-fs/abandoned-w5-i2/fleet/o/checkpoint-captures/c/state.bin keep=guest-data\n', out)
        self.assertRegex(out, r' [0-9a-f]{64} handoff-stage/runs/handoff/handoff.json\n')
        self.assertIn('retained=%s paths=' % self.at(ANCHORS[0]), out)
        self.assertNotIn('ca-key.pem class=', out)
        self.assertIn('MISSING manifest.json', out)
        self.assertNotIn('MISSING complete.json', out)
        self.assertTrue(out.endswith('secret_matches=2\n'), out[-200:])

    def test_placeholder_pin_refuses(self):
        for name, values in (('purge-stage.sh', {'TEARDOWN': 'm-a', 'WHAT': 'binary'}), ('purge-run.sh', VALID['purge-run.sh'])):
            values = dict(values)
            if 'ANCHORS' in values:
                values['ANCHORS'] = ','.join(str(self.at(a)) for a in ANCHORS)
            self.assert_refused(self.send(name, values, pins=[(self.PIN, PIN_PLACEHOLDER)]), 'purge binary pin is not filled in')

    def archive(self):
        etc, opt, varlib, data = ANCHORS
        lab = data + '/lab-fs'
        files = {
            etc + '/owner.json': '{"archive_id":"m5-20261120"}\n',
            etc + '/control-plane-configuration/private/server-key.pem': 'SECRET leaf key',
            etc + '/control-plane-configuration/private/server.pem': 'leaf cert',
            etc + '/input-configuration/ticket': 'SECRET ticket',
            etc + '/services-configuration/ticket': 'SECRET ticket 2',
            varlib + '/server-ca/ca-key.pem': 'SECRET ca key',
            opt + '/install-tool/m5-forward.pub': 'ssh-ed25519 AAAA',
            lab + '/service-agent/identity.json': 'SECRET identity',
            lab + '/service-agent/identity.json.bak': 'not a match',
            lab + '/service-agent/.identity-12x': 'not a match',
            lab + '/service-agent/.certificate-recovery-4711': 'SECRET tmp recovery',
            lab + '/service-agent/certificate-recovery-' + 'g' * 64 + '.json': 'not a match',
            lab + '/service-agent/guest-execs/e1.json': 'exec data',
            lab + '/workspace/fleet/o/checkpoint-captures/c/memory.bin': 'SECRET ram',
            lab + '/workspace/fleet/o/checkpoint-captures/c/state.bin': 'vmstate',
            lab + '/workspace/fleet/o/checkpoint-captures/c/memory.bin.sha256': 'not a match',
            lab + '/abandoned-w3c-f4/fleet/o/persistent-disks/o/jails/firecracker/o/root/root.ext4': 'SECRET disk',
            lab + '/linux-images/candidate-aXSTmFd4/root.ext4': 'not a match: outside the workspace',
        }
        for p, text in files.items():
            self.write(self.at(p), text)
        os.makedirs(str(self.at(lab + '/service-agent/identity-dir.json')), exist_ok=True)  # a directory is never tagged
        return files

    def test_observe_lists_identities_tags_secrets_and_withholds_ticket_hashes(self):
        self.archive()
        retained = '/etc/.agents-cloud-recovery-m3-20261118'
        self.write(self.at(retained + '/control-plane-configuration/private/execution.key'), 'SECRET-OLD key')
        self.write(self.at('/var/lib/agents-cloud/.recovery-m3-20261119/x'), 'SECRET-OLD x')
        self.write(self.at(TSTATE + '/manifest.json'), '{}')
        os.makedirs(str(self.at(TSTATE + '/steps')))
        result = self.send('purge-observe.sh', VALID['purge-observe.sh'])
        out = result.stdout
        self.assertEqual(result.returncode, 0, out + result.stderr)
        self.assertNotIn('SECRET', out)
        self.assertIn(' withheld input-configuration/ticket class=enrollment-ticket', out)
        self.assertNotIn(hashlib.sha256(b'SECRET ticket').hexdigest(), out)
        key = hashlib.sha256(b'SECRET leaf key').hexdigest()
        self.assertIn(' %s control-plane-configuration/private/server-key.pem class=server-tls-key' % key, out)
        self.assertRegex(out, r' [0-9a-f]{64} control-plane-configuration/private/server.pem\n')
        for rel, tag in (('lab-fs/service-agent/identity.json', 'class=node-identity'),
                         ('lab-fs/service-agent/.certificate-recovery-4711', 'class=node-certificate-recovery'),
                         ('lab-fs/workspace/fleet/o/checkpoint-captures/c/memory.bin', 'class=guest-memory-image'),
                         ('lab-fs/abandoned-w3c-f4/fleet/o/persistent-disks/o/jails/firecracker/o/root/root.ext4', 'class=guest-disk-image'),
                         ('lab-fs/service-agent/guest-execs/e1.json', 'keep=guest-data'),
                         ('lab-fs/workspace/fleet/o/checkpoint-captures/c/state.bin', 'keep=guest-data')):
            self.assertIn(' %s %s\n' % (rel, tag), out)
        for rel in ('lab-fs/service-agent/identity.json.bak', 'lab-fs/service-agent/.identity-12x',
                    'lab-fs/service-agent/certificate-recovery-' + 'g' * 64 + '.json', 'lab-fs/workspace/fleet/o/checkpoint-captures/c/memory.bin.sha256',
                    'lab-fs/linux-images/candidate-aXSTmFd4/root.ext4', 'install-tool/m5-forward.pub'):
            self.assertIn(' %s\n' % rel, out)
        self.assertRegex(out, r'\ndir 0:0 \d+ \d+ - \d+ - lab-fs/service-agent/identity-dir.json\n')
        self.assertIn('secret_matches=8\n', out)
        self.assertEqual(out.count('retained='), 2)
        self.assertIn('retained=%s paths=4 ' % self.at(retained), out)
        self.assertIn('MISSING complete.json', out)
        self.assertTrue(out.endswith('secret_matches=8\n'), out[-300:])
        # Directories print no size (an XFS short-form directory shrinks when emptied).
        self.assertNotRegex(out, r'\ndir \S+ \S+ \S+ \d+ ')
        # After a purge the tags are gone; the retained summary is unchanged.
        before = [l for l in out.splitlines() if l.startswith('retained=')]
        for p, text in self.archive().items():
            if text.startswith('SECRET'):
                os.unlink(str(self.at(p)))
        after = self.send('purge-observe.sh', {'TEARDOWN': 'm-a', 'WHEN': 'after'}).stdout
        self.assertTrue(after.endswith('secret_matches=0\n'), after[-200:])
        self.assertEqual([l for l in after.splitlines() if l.startswith('retained=')], before)


class ObserveMatchesTheGoTable(unittest.TestCase):
    """The observation's classes are the Go table's on the vectors internal/m5purge/spec_test.go pins."""

    C = 'a' * 32
    H = '0' * 64
    VECTORS = {
        'lab-fs/service-agent/identity.json': 'node-identity',
        'lab-fs/service-agent/.identity-1': 'node-identity',
        'lab-fs/service-agent/.identity-': '',
        'lab-fs/service-agent/.identity-1x': '',
        'lab-fs/service-agent/sub/.identity-1': '',
        'lab-fs/service-agent/identity.json.bak': '',
        'lab-fs/service-agent/certificate-recovery.json': 'node-certificate-recovery',
        'lab-fs/service-agent/.certificate-recovery-123': 'node-certificate-recovery',
        'lab-fs/service-agent/.certificate-recovery-1.json': '',
        'lab-fs/service-agent/certificate-recovery-' + H + '.json': 'node-certificate-recovery',
        'lab-fs/service-agent/certificate-recovery-' + 'A' * 64 + '.json': '',
        'lab-fs/service-agent/certificate-recovery-' + H[:63] + '.json': '',
        'lab-fs/workspace/fleet/' + C + '/checkpoint-captures/' + C + '/memory.bin': 'guest-memory-image',
        'lab-fs/workspace/fleet/' + C + '/checkpoint-artifacts/.checkpoint-stage-' + C + '/memory.bin': 'guest-memory-image',
        'lab-fs/workspace/fleet/' + C + '/jails/root/checkpoint-' + C + '-memory.bin': 'guest-memory-image',
        'lab-fs/workspace/x/checkpoint-memory.bin': 'guest-memory-image',
        'lab-fs/abandoned-w3c-f4/fleet/x/memory.bin': 'guest-memory-image',
        'lab-fs/workspace/memory.bin': 'guest-memory-image',
        'lab-fs/memory.bin': '',
        'lab-fs/service-agent/memory.bin': '',
        'lab-fs/workspace/x/memory.bin.sha256': '',
        'lab-fs/workspace/x/checkpoint-ABC-memory.bin': '',
        'lab-fs/workspace/fleet/' + C + '/root.ext4': 'guest-disk-image',
        'lab-fs/abandoned-w3c-f4/fleet/x/data.ext4': 'guest-disk-image',
        'lab-fs/linux-images/candidate-aXSTmFd4/root.ext4': '',
        'lab-fs/workspace/x/root.ext4.partial': '',
        'lab-fs/Abandoned-x/root.ext4': '',
        'control-plane-configuration/private/database-url': 'database-url',
        'control-plane-configuration/private/server-key.pem': 'server-tls-key',
        'control-plane-configuration/private/node-ca/ca-key.pem': 'node-issuer-key',
        'control-plane-configuration/private/execution.key': 'execution-signing-key',
        'control-plane-configuration/private/bootstrap.token': 'bootstrap-token',
        'server-ca/ca-key.pem': 'server-ca-key',
        'input-configuration/ticket': 'enrollment-ticket',
        'services-configuration/ticket': 'enrollment-ticket',
        'services-configuration/publication-credentials.json': 'publication-credentials',
        'services-configuration/old-ticket': '',
    }

    def class_of(self, rel):
        text = (PURGE / 'purge-observe.sh').read_text()
        fn = text[text.index('class_of() {'):text.index('\n}\n', text.index('class_of() {')) + 3]
        r = subprocess.run([BASH, '-c', 'export LC_ALL=C\n' + fn + 'class_of "$1"', 'x', rel], capture_output=True, text=True)
        return r.stdout.strip()

    def test_vectors(self):
        for rel, want in self.VECTORS.items():
            with self.subTest(rel):
                self.assertEqual(self.class_of(rel), want)

    def test_the_same_classes_as_go(self):
        go = (ROOT / 'internal/m5purge/spec.go').read_text()
        go_classes = set(re.findall(r'\{Class: "([a-z-]+)"', go))
        sh = (PURGE / 'purge-observe.sh').read_text()
        sh = sh[sh.index('class_of() {'):sh.index('\n}\n', sh.index('class_of() {'))]
        sh_classes = {c for pair in re.findall(r'echo ([a-z-]+) ;;|then echo ([a-z-]+)', sh) for c in pair if c}
        self.assertEqual(go_classes, sh_classes)
        # The Go spec test pins these same vectors (lab-relative).
        spec = (ROOT / 'internal/m5purge/spec_test.go').read_text()
        for rel in ('service-agent/.identity-1x', 'workspace/x/memory.bin.sha256', 'Abandoned-x/root.ext4'):
            self.assertIn('"%s"' % rel, spec)


MAC_PURGE = PURGE / 'mac-secret-purge.py'


class MacSecretPurge(unittest.TestCase):
    """The Mac half of the M5-H9 purge, on a temporary home directory."""

    EVIDENCE = 'm5-lab02-install-20261121'

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(os.path.realpath(self.tmp.name))
        self.ev = self.home / '.local/share/agents-cloud-tools' / self.EVIDENCE
        self.dir = self.ev / 'private'
        self.dir.mkdir(parents=True)
        os.chmod(str(self.ev), 0o700)
        os.chmod(str(self.dir), 0o700)
        self.state = self.home / 'purge-state'
        files = {'admin.password': 'pw-admin', 'operator.password': 'pw-op', 'bootstrap.token': 'tok', 'node.ticket': 'ticket',
                 'm5-forward-key': 'PRIVATE KEY', 'm5-forward-key.pub': 'ssh-ed25519 AAAA', 'm3-guest-known-hosts': 'hosts',
                 'task-guest-ssh.conf': 'conf', 'server-ca.pem': 'ca', 'fetch-token.sh': '#!/bin/sh\n', 'nonce': 'n1', 'nonce-w3c': 'n2',
                 'retire.json': '{}', '.lock': '', 'state-admin/session.json': 'cookie', 'state-admin/.lock': '',
                 'state-admin/request-operator-m5-20261121-enroll.json': '{"key":"k"}', 'state-operator/session.json': 'cookie2',
                 'state-operator/request-exec-m5c-probe-x.json': '{"key":"k"}', 'state-operator/nested/cache.json': 'c2'}
        for rel, text in files.items():
            p = self.dir / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text)
            os.chmod(str(p), 0o600)
        # Evidence beside private/ (composed payloads, outputs): never touched.
        for rel in ('enrollment-ticket.json', 'stage-ticket.sh', 'stage-ticket/output.txt', 'observe-0/output.txt'):
            p = self.ev / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text('evidence')
        self.env = mock.patch.dict(os.environ, {'HOME': str(self.home)})
        self.env.start()
        self.mod = load('m5_mac_secret_purge', MAC_PURGE)

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    REMOVED = ['admin.password', 'bootstrap.token', 'm5-forward-key', 'node.ticket', 'operator.password',
               'state-admin/session.json', 'state-operator/session.json']

    def listing(self, base=None):
        base = str(base or self.dir)
        out = set()
        for b, dirs, files in os.walk(base):
            for n in dirs + files:
                out.add(os.path.relpath(os.path.join(b, n), base))
        return out

    def test_plan_apply_removes_exactly_the_allowlisted_files(self):
        before, evidence = self.listing(), self.listing(self.ev)
        sha, p = self.mod.plan(str(self.dir), str(self.state))
        self.assertEqual([r['rel'] for r in p['removals']], self.REMOVED)
        self.assertEqual(p['kept_secret_like'], ['fetch-token.sh'])
        self.assertEqual(self.listing(), before)
        self.assertEqual(stat.S_IMODE(os.stat(str(self.state / 'plan.json')).st_mode), 0o600)
        rsha, rc = self.mod.apply(str(self.dir), str(self.state), sha)
        self.assertEqual(self.listing(), before - set(self.REMOVED))
        self.assertEqual(self.listing(self.ev), evidence - {'private/' + r for r in self.REMOVED})
        for kept in ('m5-forward-key.pub', 'nonce', 'nonce-w3c', 'retire.json', 'state-admin/.lock',
                     'state-admin/request-operator-m5-20261121-enroll.json', 'state-operator/nested/cache.json'):
            self.assertIn(kept, rc['kept'])
        self.assertEqual(self.mod.apply(str(self.dir), str(self.state), sha)[0], rsha)
        with self.assertRaises(self.mod.Refused):
            self.mod.plan(str(self.dir), str(self.state))

    def test_look_alike_names_are_kept(self):
        # The rules match whole relative paths: a session, password, token, ticket or key
        # name anywhere else in $P is kept and listed, never removed.
        look = ['session.json', 'state-operator/nested/session.json', 'state-admin/session.json.old',
                'old/admin.password', 'admin.password.bak', 'node.ticket.old', 'bootstrap.token~', 'm5-forward-key.old']
        for rel in look:
            p = self.dir / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text('look-alike')
            os.chmod(str(p), 0o600)
        sha, p = self.mod.plan(str(self.dir), str(self.state))
        self.assertEqual([r['rel'] for r in p['removals']], self.REMOVED)
        self.assertEqual(p['kept_secret_like'], sorted(['fetch-token.sh'] + look))
        self.mod.apply(str(self.dir), str(self.state), sha)
        for rel in look:
            self.assertTrue((self.dir / rel).exists(), rel)

    def test_refuses_other_directories(self):
        tools = self.home / '.local/share/agents-cloud-tools'
        bad = [self.ev, tools, self.home, tools / 'm3-lab02-install-20261119/private', tools / 'm5-lab02-x/private/state-admin',
               tools / 'M5-lab02-x/private', tools / 'm5-lab02-/private', tools / 'm5-lab02-x/Private', tools / 'm5-lab02-x_Y/private']
        for d in bad[3:]:
            d.mkdir(parents=True, exist_ok=True)
            os.chmod(str(d.parent), 0o700)
            os.chmod(str(d), 0o700)
        for d in bad:
            with self.subTest(str(d)):
                with self.assertRaises(self.mod.Refused):
                    self.mod.plan(str(d), str(self.state))
        link = tools / 'm5-lab02-link'
        os.symlink(str(self.ev), str(link))
        with self.assertRaises(self.mod.Refused):
            self.mod.plan(str(link / 'private'), str(self.state))
        for p in (self.ev, self.dir):
            os.chmod(str(p), 0o755)
            with self.assertRaises(self.mod.Refused):
                self.mod.plan(str(self.dir), str(self.state))
            os.chmod(str(p), 0o700)
        with self.assertRaises(self.mod.Refused):
            self.mod.plan(str(self.dir), str(self.dir / 'state'))
        self.assertFalse(self.state.exists())
        # A symlink above the tools directory (inside home) is refused too.
        os.rename(str(self.home / '.local'), str(self.home / '.local-real'))
        os.symlink(str(self.home / '.local-real'), str(self.home / '.local'))
        with self.assertRaises(self.mod.Refused) as cm:
            self.mod.plan(str(self.dir), str(self.state))
        self.assertIn('no symlink on its path', str(cm.exception))
        os.unlink(str(self.home / '.local'))
        os.rename(str(self.home / '.local-real'), str(self.home / '.local'))
        # Another M5 evidence directory's private/ is accepted (the W6 reinstall's).
        other = tools / 'm5-lab02-install-20261124/private'
        other.mkdir(parents=True)
        os.chmod(str(other.parent), 0o700)
        os.chmod(str(other), 0o700)
        (other / 'node.ticket').write_text('t')
        os.chmod(str(other / 'node.ticket'), 0o600)
        self.assertEqual(len(self.mod.plan(str(other), str(self.home / 'state-2'))[1]['removals']), 1)

    def tamper_cases(self):
        def rewrite(d):
            (d / 'admin.password').write_text('pw-admiN')

        def replace(d):
            (d / 'node.ticket.new').write_text('ticket')
            os.chmod(str(d / 'node.ticket.new'), 0o600)
            os.rename(str(d / 'node.ticket.new'), str(d / 'node.ticket'))

        def hardlink(d):
            os.link(str(d / 'm5-forward-key'), str(d / 'state-operator/copy'))

        def symlink(d):
            os.symlink('/etc/hosts', str(d / 'extra'))

        def extra(d):
            (d / 'notes.txt').write_text('x')

        def kept_changed(d):
            (d / 'm5-forward-key.pub').write_text('ssh-ed25519 BBBB')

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
        os.link(str(self.dir / 'bootstrap.token'), str(self.home / 'copy'))
        with self.assertRaises(self.mod.Refused):
            self.mod.plan(str(self.dir), str(self.state))
        os.unlink(str(self.home / 'copy'))
        os.symlink('/etc/hosts', str(self.dir / 'state-admin/link'))
        with self.assertRaises(self.mod.Refused):
            self.mod.plan(str(self.dir), str(self.state))
        self.assertFalse((self.state / 'plan.json').exists())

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
        for crash_at in (0, 3, 6):
            for phase in ('after-intent', 'after-unlink'):
                with self.subTest(crash_at=crash_at, phase=phase):
                    self.tearDown()
                    self.setUp()
                    sha, _ = self.mod.plan(str(self.dir), str(self.state))
                    before = self.listing()
                    calls = {'n': 0}
                    real_unlink = os.unlink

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
                    _, rc = self.mod.apply(str(self.dir), str(self.state), sha)
                    self.assertEqual(self.listing(), before - set(self.REMOVED))
                    absent = [r['rel'] for r in rc['removed'] if r['absent_at_resume']]
                    self.assertEqual(absent, [self.REMOVED[crash_at]] if phase == 'after-unlink' else [])

    def test_change_between_the_check_and_the_unlink_refuses(self):
        # A chmod to the same mode right after the per-file check moves only ctime.
        sha, _ = self.mod.plan(str(self.dir), str(self.state))
        real = self.mod.record

        def record(path, rel, dir_fd=None, times=None):
            r = real(path, rel, dir_fd=dir_fd, times=times)
            if dir_fd is not None and rel == 'bootstrap.token':
                os.chmod(str(self.dir / rel), 0o600)
            return r
        with mock.patch.object(self.mod, 'record', record):
            with self.assertRaises(self.mod.Refused) as cm:
                self.mod.apply(str(self.dir), str(self.state), sha)
        self.assertIn('changed after it was verified', str(cm.exception))
        self.assertTrue((self.dir / 'bootstrap.token').exists())

    def test_completion_without_intent_refuses(self):
        sha, p = self.mod.plan(str(self.dir), str(self.state))
        r = p['removals'][0]
        os.mkdir(str(self.state / 'steps'), 0o700)
        self.mod.write_new(str(self.state / 'steps/000.done.json'), {'plan_sha256': sha, 'index': 0, 'rel': r['rel'], 'record': r['record'], 'removed': True})
        with self.assertRaises(self.mod.Refused) as cm:
            self.mod.apply(str(self.dir), str(self.state), sha)
        self.assertIn('completion without intent', str(cm.exception))
        self.assertTrue((self.dir / r['rel']).exists())

    def test_plan_sha_and_journal_are_bound(self):
        sha, _ = self.mod.plan(str(self.dir), str(self.state))
        with self.assertRaises(self.mod.Refused):
            self.mod.apply(str(self.dir), str(self.state), 'b' * 64)
        os.mkdir(str(self.state / 'steps'), 0o700)
        (self.state / 'steps/999.done.json').write_text('{}\n')
        with self.assertRaises(self.mod.Refused):
            self.mod.apply(str(self.dir), str(self.state), sha)
        self.assertTrue((self.dir / 'admin.password').exists())

    def test_directory_swapped_around_a_secret_during_apply_refuses(self):
        sha, _ = self.mod.plan(str(self.dir), str(self.state))
        real_unlink = os.unlink
        fired = {}

        def unlink(p, *a, **k):
            real_unlink(p, *a, **k)
            if not fired:
                fired['x'] = True
                v = self.dir / 'state-operator'
                os.mkdir(str(self.dir / 'state-operator.new'), 0o700)
                os.rename(str(v / 'session.json'), str(self.dir / 'state-operator.new/session.json'))
                os.rename(str(v), str(self.dir / 'state-operator.old'))
                os.rename(str(self.dir / 'state-operator.new'), str(v))
        with mock.patch.object(self.mod.os, 'unlink', unlink):
            with self.assertRaises(self.mod.Refused) as cm:
                self.mod.apply(str(self.dir), str(self.state), sha)
        self.assertIn('state-operator', str(cm.exception))
        self.assertTrue((self.dir / 'state-operator/session.json').exists())
        self.assertFalse((self.state / 'receipt.json').exists())

    def test_cli_requires_isolated_mode_and_never_prints_ticket_hashes(self):
        env = {'HOME': str(self.home), 'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'}
        result = subprocess.run(['/usr/bin/python3', str(MAC_PURGE), 'observe', '--dir', str(self.dir)], capture_output=True, text=True, env=env)
        self.assertEqual((result.returncode, result.stdout.strip()), (2, 'refused: run with python3 -I'))
        result = subprocess.run(['/usr/bin/python3', '-I', str(MAC_PURGE), 'observe', '--dir', str(self.dir)], capture_output=True, text=True, env=env)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(' withheld node.ticket class=enrollment-ticket', result.stdout)
        self.assertNotIn(hashlib.sha256(b'ticket').hexdigest(), result.stdout)
        for name in ('enrollment-ticket.json', 'stage-ticket.sh', 'stage-ticket'):
            self.assertIn('outside_private_secret_like %s\n' % name, result.stdout)
        self.assertTrue(result.stdout.endswith('outside_private_secret_like_count=3\nsecret_matches=7\n'), result.stdout[-300:])
        for secret in ('pw-admin', 'PRIVATE KEY', 'cookie', 'evidence'):
            self.assertNotIn(secret, result.stdout)
        result = subprocess.run(['/usr/bin/python3', '-I', str(MAC_PURGE), 'plan', '--dir', str(self.dir), '--state', str(self.state)],
                                capture_output=True, text=True, env=env)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('remove enrollment-ticket node.ticket ', result.stdout)
        self.assertIn('remove forward-ssh-private-key m5-forward-key ', result.stdout)
        self.assertNotIn(hashlib.sha256(b'ticket').hexdigest(), result.stdout)
        self.assertIn('keep file m5-forward-key.pub', result.stdout)
        self.assertIn('kept_secret_like fetch-token.sh', result.stdout)
        self.assertRegex(result.stdout.strip().splitlines()[-1], r'^plan_sha256=[0-9a-f]{64} removals=7$')


if __name__ == '__main__':
    unittest.main()
