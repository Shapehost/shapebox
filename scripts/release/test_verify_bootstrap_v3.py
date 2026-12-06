"""Tests for verify-bootstrap-v3.py, the bootstrap helper for manifest formats 1-3.

Run with python3.11 or /usr/bin/python3 (3.9), from any directory:
    python3 -I -B scripts/release/test_verify_bootstrap_v3.py

The unit tests mock OpenSSL. The interoperability tests sign with a real OpenSSL
that supports Ed25519 (AGENTS_CLOUD_TEST_OPENSSL, else Homebrew openssl@3, else
/usr/bin/openssl) and skip when there is none; macOS /usr/bin/openssl is LibreSSL
and cannot. The real-release tests check the M5 REV_S5 releases (A5 209328d6, B5
5047af9b) and every other lab release left in ~/.local/share/agents-cloud-tools
with both helpers, and skip the releases that are absent.
"""
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
V3 = HERE / 'verify-bootstrap-v3.py'
V1 = HERE / 'verify-bootstrap.py'
# The historical M5 runbook pins verify-bootstrap.py (VERIFY_SHA); it must stay byte-identical.
V1_PIN = '34f2592d2625502c0e3983ebd02b2277a0edf529a6e604a331d4088531d749b6'
DER_PREFIX = bytes.fromhex('302a300506032b6570032100')
TOOLS = Path.home() / '.local/share/agents-cloud-tools'
REV_S5 = ('209328d6', '5047af9b')


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, str(path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


m = load(V3, 'bootstrap_v3')
old = load(V1, 'bootstrap_v1')

DER = DER_PREFIX + b'k' * 32
KEY_ID = hashlib.sha256(DER).hexdigest()
PAYLOAD = b'nonexecuted verifier bytes'


def manifest(fmt=3, **overrides):
    value = {'key_id': KEY_ID, 'format': fmt, 'product': 'agents-cloud', 'version': 'v1.2.3', 'os': 'linux', 'arch': 'amd64',
             'files': [{'path': 'bin/vmctl', 'size': len(PAYLOAD), 'sha256': hashlib.sha256(PAYLOAD).hexdigest(), 'mode': 493}]}
    value.update(overrides)
    return value


def entry(**overrides):
    e = {'path': 'bin/vmctl', 'size': len(PAYLOAD), 'sha256': hashlib.sha256(PAYLOAD).hexdigest(), 'mode': 493}
    e.update(overrides)
    return e


ARGS = SimpleNamespace(trusted_key='key', manifest='manifest', signature='signature', companion='companion', version='v1.2.3',
                       openssl='/trusted/openssl')


class MockedOpenSSL(unittest.TestCase):
    def run_verify(self, raw, module=m, signature=b'x' * 64, companion=PAYLOAD, verified=True, der=DER):
        inputs = {'key': b'key', 'manifest': raw, 'signature': signature, 'companion': companion}
        calls = []

        def openssl(argv, **kwargs):
            calls.append(argv)
            self.assertEqual(argv[0], '/trusted/openssl')
            self.assertIs(kwargs.get('stdin'), subprocess.DEVNULL)
            if argv[1] == 'pkey':
                return SimpleNamespace(returncode=0, stdout=der)
            self.assertEqual(Path(argv[argv.index('-in') + 1]).read_bytes(), module.DOMAIN + raw)
            self.assertIn('-rawin', argv)
            return SimpleNamespace(returncode=0 if verified else 1)

        with patch.object(module, 'read_input', side_effect=lambda p, n: inputs[p]), \
                patch.object(module.subprocess, 'run', side_effect=openssl):
            return module.verify(ARGS), calls

    def encode(self, value):
        return json.dumps(value).encode() + b'\n'

    def test_accepts_formats_one_to_three_and_reports_the_format(self):
        for fmt in (1, 2, 3):
            with self.subTest(format=fmt):
                result, calls = self.run_verify(self.encode(manifest(fmt)))
                self.assertEqual(result, {'verified': True, 'companion': 'companion', 'format': fmt, 'sha256': hashlib.sha256(PAYLOAD).hexdigest(),
                                          'size': len(PAYLOAD), 'version': 'v1.2.3', 'executed': False})
                self.assertEqual([c[1] for c in calls], ['pkey', 'pkeyutl'])

    def test_refuses_other_formats(self):
        for fmt in (0, 4, -1, 99, '3', 3.0, True, None, [3]):
            with self.subTest(format=fmt):
                with self.assertRaisesRegex(ValueError, 'format'):
                    self.run_verify(self.encode(manifest(fmt)))
        value = manifest()
        del value['format']
        with self.assertRaisesRegex(ValueError, 'format'):
            self.run_verify(self.encode(value))

    def test_historical_helper_still_accepts_only_format_one(self):
        self.assertEqual(hashlib.sha256(V1.read_bytes()).hexdigest(), V1_PIN)
        self.run_verify(self.encode(manifest(1)), module=old)
        for fmt in (2, 3):
            with self.assertRaisesRegex(ValueError, 'release identity'):
                self.run_verify(self.encode(manifest(fmt)), module=old)

    def test_same_domain_and_path_rules_as_the_historical_helper(self):
        self.assertEqual(m.DOMAIN, old.DOMAIN)
        self.assertEqual(m.DOMAIN, b'agents-cloud/release-manifest/v1\x00')
        self.assertEqual(m.read_input.__code__.co_code, old.read_input.__code__.co_code)
        self.assertEqual(m.unique.__code__.co_code, old.unique.__code__.co_code)

    def test_signature_precedes_parsing(self):
        with patch.object(m.json, 'loads') as parse:
            with self.assertRaisesRegex(ValueError, 'signature refused'):
                self.run_verify(b'not JSON', verified=False)
            parse.assert_not_called()
        with self.assertRaisesRegex(ValueError, 'signature size'):
            self.run_verify(self.encode(manifest()), signature=b'x' * 63)

    def test_refuses_a_non_ed25519_key(self):
        for der in (b'', DER[:-1], DER + b'x', bytes.fromhex('302a300506032b6571032100') + b'k' * 32):
            with self.assertRaisesRegex(ValueError, 'Ed25519'):
                self.run_verify(self.encode(manifest()), der=der)

    def test_refuses_identity_and_key_mismatches(self):
        cases = {'key_id': 'a' * 64, 'product': 'other', 'version': 'v1.2.4', 'os': 'darwin', 'arch': 'arm64'}
        for field, value in cases.items():
            with self.subTest(field=field):
                with self.assertRaises(ValueError):
                    self.run_verify(self.encode(manifest(**{field: value})))
        with self.assertRaises(ValueError):
            self.run_verify(self.encode([manifest()]))

    def test_refuses_bad_entries_and_companion(self):
        many = [entry(path='share/f%d' % i) for i in range(64)] + [entry()]
        cases = {
            'no files': {'files': []}, 'files not a list': {'files': {}}, 'too many': {'files': many},
            'no vmctl': {'files': [entry(path='bin/node-agent')]}, 'two vmctl': {'files': [entry(), entry()]},
            'mode': {'files': [entry(mode=420)]}, 'size zero': {'files': [entry(size=0)]},
            'size too big': {'files': [entry(size=(128 << 20) + 1)]}, 'size text': {'files': [entry(size='26')]},
            'size bool': {'files': [entry(size=True)]}, 'digest': {'files': [entry(sha256='0' * 64)]},
            'size mismatch': {'files': [entry(size=len(PAYLOAD) + 1)]},
        }
        for name, overrides in cases.items():
            with self.subTest(case=name):
                with self.assertRaises(ValueError):
                    self.run_verify(self.encode(manifest(**overrides)))
        with self.assertRaisesRegex(ValueError, 'mismatch'):
            self.run_verify(self.encode(manifest()), companion=b'changed')
        # The bounds are inclusive: 64 entries and 128 MiB.
        bound = [entry(path='share/f%d' % i) for i in range(63)] + [entry()]
        self.run_verify(self.encode(manifest(files=bound)))

    def test_duplicate_authenticated_fields_rejected(self):
        raw = self.encode(manifest())[:-2] + b',"format":3}\n'
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            self.run_verify(raw)

    def test_unsafe_inputs_rejected(self):
        with tempfile.TemporaryDirectory(dir=str(Path.home())) as d:
            d = os.path.realpath(d)
            os.chmod(d, 0o700)
            p = Path(d) / 'input'
            p.write_bytes(b'x')
            p.chmod(0o600)
            self.assertEqual(m.read_input(str(p), 10), b'x')
            for bad in ('relative', d + '//input', d + '/./input', d + '/../' + os.path.basename(d) + '/input'):
                with self.assertRaises(ValueError):
                    m.read_input(bad, 10)
            with self.assertRaises(ValueError):
                m.read_input(str(p), 0)
            link = Path(d) / 'link'
            link.symlink_to(p)
            with self.assertRaises(OSError):
                m.read_input(str(link), 10)
            hard = Path(d) / 'hard'
            os.link(str(p), str(hard))
            with self.assertRaises(ValueError):
                m.read_input(str(p), 10)
            hard.unlink()
            p.chmod(0o620)
            with self.assertRaises(ValueError):
                m.read_input(str(p), 10)
            p.chmod(0o600)
            os.chmod(d, 0o720)
            with self.assertRaises(ValueError):
                m.read_input(str(p), 10)
            os.chmod(d, 0o700)
        with tempfile.TemporaryDirectory(dir='/tmp') as d:  # under the world-writable /tmp
            p = Path(d) / 'input'
            p.write_bytes(b'x')
            p.chmod(0o600)
            with self.assertRaises(ValueError):
                m.read_input(os.path.realpath(str(p)), 10)


def find_openssl():
    candidates = [os.environ.get('AGENTS_CLOUD_TEST_OPENSSL', ''), '/opt/homebrew/opt/openssl@3/bin/openssl',
                  '/usr/local/opt/openssl@3/bin/openssl', '/usr/bin/openssl']
    for c in candidates:
        if not c or not os.path.isabs(c) or not os.access(c, os.X_OK):
            continue
        with tempfile.TemporaryDirectory() as d:
            r = subprocess.run([c, 'genpkey', '-algorithm', 'ed25519', '-out', d + '/k'], stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if r.returncode == 0:
                return c
    return None


OPENSSL = find_openssl()


def run_helper(helper, openssl, key, manifest_path, signature, companion, version):
    return subprocess.run([sys.executable, '-I', str(helper), '--openssl', openssl, '--trusted-key', str(key), '--manifest', str(manifest_path),
                           '--signature', str(signature), '--companion', str(companion), '--version', version],
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)


@unittest.skipIf(OPENSSL is None, 'no OpenSSL with Ed25519 (set AGENTS_CLOUD_TEST_OPENSSL)')
class RealOpenSSL(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=str(Path.home()), prefix='.bootstrap-v3-test-')
        self.dir = Path(os.path.realpath(self.tmp.name))
        os.chmod(str(self.dir), 0o700)
        self.key = self.dir / 'signing.pem'
        self.pub = self.dir / 'publisher.pem'
        subprocess.run([OPENSSL, 'genpkey', '-algorithm', 'ed25519', '-out', str(self.key)], check=True, stdin=subprocess.DEVNULL)
        subprocess.run([OPENSSL, 'pkey', '-in', str(self.key), '-pubout', '-out', str(self.pub)], check=True, stdin=subprocess.DEVNULL)
        der = subprocess.run([OPENSSL, 'pkey', '-pubin', '-in', str(self.pub), '-outform', 'DER'], check=True, stdout=subprocess.PIPE,
                             stdin=subprocess.DEVNULL).stdout
        self.key_id = hashlib.sha256(der).hexdigest()
        self.companion = self.dir / 'vmctl'
        self.companion.write_bytes(b'#!/bin/sh\necho executed > "$0.ran"\n')
        os.chmod(str(self.companion), 0o700)
        for p in (self.key, self.pub):
            os.chmod(str(p), 0o600)

    def tearDown(self):
        self.tmp.cleanup()

    def sign(self, name, value, raw=None):
        raw = raw if raw is not None else json.dumps(value, separators=(',', ':')).encode() + b'\n'
        mp, sp, msg = self.dir / (name + '.json'), self.dir / (name + '.sig'), self.dir / (name + '.msg')
        mp.write_bytes(raw)
        msg.write_bytes(m.DOMAIN + raw)
        subprocess.run([OPENSSL, 'pkeyutl', '-sign', '-inkey', str(self.key), '-rawin', '-in', str(msg), '-out', str(sp)], check=True,
                       stdin=subprocess.DEVNULL)
        msg.unlink()
        for p in (mp, sp):
            os.chmod(str(p), 0o600)
        return mp, sp

    def release(self, fmt):
        data = self.companion.read_bytes()
        files = [{'path': 'LICENSE', 'size': 1, 'sha256': 'a' * 64, 'mode': 420},
                 {'path': 'bin/vmctl', 'size': len(data), 'sha256': hashlib.sha256(data).hexdigest(), 'mode': 493}]
        return {'format': fmt, 'product': 'agents-cloud', 'version': 'v1.2.3', 'source_commit': 'a' * 40, 'go_version': 'go1.27.3',
                'os': 'linux', 'arch': 'amd64', 'key_id': self.key_id, 'files': files}

    def test_v3_accepts_formats_one_to_three_and_the_old_helper_only_one(self):
        for fmt in (1, 2, 3):
            with self.subTest(format=fmt):
                mp, sp = self.sign('f%d' % fmt, self.release(fmt))
                r = run_helper(V3, OPENSSL, self.pub, mp, sp, self.companion, 'v1.2.3')
                self.assertEqual(r.returncode, 0, r.stderr)
                out = json.loads(r.stdout)
                self.assertEqual((out['verified'], out['executed'], out['format']), (True, False, fmt))
                r = run_helper(V1, OPENSSL, self.pub, mp, sp, self.companion, 'v1.2.3')
                self.assertEqual(r.returncode, 0 if fmt == 1 else 1, r.stderr)
        self.assertFalse((self.dir / 'vmctl.ran').exists(), 'a helper executed the companion')

    def test_v3_refuses_tampering_and_wrong_inputs(self):
        mp, sp = self.sign('good', self.release(3))
        raw = mp.read_bytes()
        bad = self.dir / 'bad.json'
        for tampered in (raw.replace(b'"format":3', b'"format":2'), raw.replace(b'"format":3', b'"format":4'), raw + b' '):
            bad.write_bytes(tampered)
            os.chmod(str(bad), 0o600)
            r = run_helper(V3, OPENSSL, self.pub, bad, sp, self.companion, 'v1.2.3')
            self.assertEqual(r.returncode, 1, tampered)
            self.assertEqual(r.stdout, b'')
            self.assertIn(b'no artifact executed', r.stderr)
        self.assertEqual(run_helper(V3, OPENSSL, self.pub, mp, sp, self.companion, 'v1.2.4').returncode, 1)
        # A validly signed format 4 is refused after authentication.
        mp4, sp4 = self.sign('f4', self.release(4))
        self.assertEqual(run_helper(V3, OPENSSL, self.pub, mp4, sp4, self.companion, 'v1.2.3').returncode, 1)
        # A relative --openssl is refused before anything is read.
        r = subprocess.run([sys.executable, '-I', str(V3), '--openssl', 'openssl', '--trusted-key', str(self.pub), '--manifest', str(mp),
                            '--signature', str(sp), '--companion', str(self.companion), '--version', 'v1.2.3'],
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        self.assertEqual(r.returncode, 2)
        self.assertFalse((self.dir / 'vmctl.ran').exists(), 'a helper executed the companion')


def lab_releases():
    found = []
    if TOOLS.is_dir():
        for d in sorted(TOOLS.glob('m3-release-*-*')):
            for mp in sorted((d / 'build-a').glob('agents-cloud-*-linux-amd64.manifest.json')):
                base = str(mp)[:-len('.manifest.json')]
                version = Path(base).name[len('agents-cloud-'):-len('-linux-amd64')]
                found.append((d.name.split('-')[2], version, d / 'release-signing-test.pub.pem', mp, Path(base + '.manifest.sig'), Path(base + '.vmctl')))
    return found


@unittest.skipIf(OPENSSL is None, 'no OpenSSL with Ed25519 (set AGENTS_CLOUD_TEST_OPENSSL)')
class RealLabReleases(unittest.TestCase):
    def check(self, rev, version, key, mp, sp, companion):
        receipts = []
        for helper in (V1, V3):
            r = run_helper(helper, OPENSSL, key, mp, sp, companion, version)
            self.assertEqual(r.returncode, 0, (helper.name, rev, r.stderr))
            receipts.append(json.loads(r.stdout))
            r = run_helper(helper, OPENSSL, key, mp, sp, companion, version + '.wrong')
            self.assertEqual(r.returncode, 1, (helper.name, rev))
        legacy, v3 = receipts
        self.assertEqual(v3.pop('format'), 1)
        self.assertEqual(legacy, v3)
        self.assertEqual(v3['sha256'], hashlib.sha256(companion.read_bytes()).hexdigest())

    def test_rev_s5_releases_verify_with_both_helpers(self):
        releases = {r[0]: r for r in lab_releases()}
        missing = [rev for rev in REV_S5 if rev not in releases]
        if missing:
            self.skipTest('REV_S5 releases not on this machine: %s' % missing)
        for rev in REV_S5:
            with self.subTest(rev=rev):
                self.check(*releases[rev])

    def test_every_other_lab_release_verifies_with_both_helpers(self):
        others = [r for r in lab_releases() if r[0] not in REV_S5]
        if not others:
            self.skipTest('no other lab releases on this machine')
        for r in others:
            with self.subTest(rev=r[0]):
                self.check(*r)


if __name__ == '__main__':
    unittest.main()
