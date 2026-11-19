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
}
# The step-4 tool's process guard (internal/m3teardown/teardown.go ownedText) refuses any
# process whose command line contains one of these; the QGA bash's command line is the payload.
GUARDED_TEXT = ('/opt/agents-cloud/', '/etc/agents-cloud/', '/etc/agents-cloud-services', '/etc/agents-cloud-input',
                '/opt/agents-cloud-input', '/opt/agents-cloud-services', '/var/lib/agents-cloud-m3',
                '/var/lib/agents-cloud/service-', '/var/lib/agents-cloud/m3-desktop-runtime', '/var/lib/agents-cloud-node',
                'm3-install-6754ca3c-20261118', 'ac-m3-forward')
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
        self.assertIn('var ownedText = []string{CPOpt + "/", CPEtc + "/", ConfigRoot, InputEtc, InputOpt, ReleaseRoot, '
                      '"/var/lib/agents-cloud-m3", NodeState, ServiceJournal, NetworkJournal, RuntimeRoot, MountTarget, ToolDir, ForwardUser}', guard)
        for name in ('teardown-stage.sh', 'teardown-run.sh'):
            text = (FRESH / name).read_text()
            for guarded in GUARDED_TEXT:
                self.assertNotIn(guarded, text, (name, guarded))
        run = (FRESH / 'teardown-run.sh').read_text()
        self.assertEqual(len(re.findall(r'^\s*exec "\$T" ', run, re.M)), 2)
        self.assertEqual(run.count('"$T" '), 2)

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
        spec = (ROOT / 'internal/m3teardown/spec.go').read_text()
        for name in ('teardown-stage.sh', 'teardown-run.sh'):
            text = (FRESH / name).read_text()
            self.assertIn('421c981e146bc20f44899630dcd2ee2e45afcb9c69dc29dc30175ad8309e40d4', text)
            self.assertIn('/opt/agents-cloud-lab/m3-teardown-20261118', text)
            self.assertIn('/teardown-2043a18de000/lab-m3-teardown', text)
        self.assertIn('`421c981e146bc20f44899630dcd2ee2e45afcb9c69dc29dc30175ad8309e40d4`', runbook)
        self.assertIn('git archive 2043a18de000cd2f617fad6e3c7cbe4b1c98c4d7', runbook)
        self.assertIn('"d7a1d856-0f6c-4926-9782-064907e41b68"', spec)
        self.assertIn('BOOT=d7a1d856-0f6c-4926-9782-064907e41b68', (FRESH / 'teardown-run.sh').read_text())
        self.assertIn('/opt/agents-cloud-lab/m3-teardown-20261118/revocation-decision.json', runbook)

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
        self.assertIn('Stage    = "/opt/agents-cloud-lab/m3-teardown-20261118"', spec)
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

    def main(self, *args):
        with mock.patch.object(self.mod.urllib.request, 'urlopen', side_effect=AssertionError('no request may be sent')):
            return self.mod.main([str(a) for a in args])

    def test_refuses_without_sending(self):
        self.assertEqual(self.main(), 2)
        os.chmod(self.token, 0o644)
        self.assertEqual(self.main(self.token, self.password, self.ca, 'm3-admin@lab02.agents-cloud.test', 'm3-target'), 2)
        os.chmod(self.token, 0o600)
        self.assertEqual(self.main(self.token, self.password, self.ca, 'not an email', 'm3-target'), 2)
        self.password.write_text('short\n')
        self.assertEqual(self.main(self.token, self.password, self.ca, 'm3-admin@lab02.agents-cloud.test', 'm3-target'), 2)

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
