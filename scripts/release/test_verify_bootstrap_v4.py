"""Tests for verify-bootstrap-v4.py, the bootstrap helper for manifest format 4.

Run with python3.11 or /usr/bin/python3 (3.9), from any directory:
    python3 -I -B scripts/release/test_verify_bootstrap_v4.py

The unit tests mock OpenSSL. The interoperability tests sign with a real OpenSSL that
supports Ed25519 (SHAPEBOX_TEST_OPENSSL, else Homebrew openssl@3, else /usr/bin/openssl)
and skip when there is none; macOS /usr/bin/openssl is LibreSSL and cannot. They also
show that the pre-rename helpers, verify-bootstrap.py and verify-bootstrap-v3.py, stay
byte-identical and keep their meaning: format 1-3 manifests under the old domain verify
with them and are refused here, and format 4 is refused by them.

SHAPEBOX_TEST_RELEASE_DIR names a release-build output directory (format 4) with its
public key at publisher.pem beside or inside it; the real-build test verifies it with
this helper and checks the old helpers refuse it. It skips when unset.
To also execute a trusted test build on Linux amd64, set SHAPEBOX_TEST_EXECUTE_COMPANION=1
and SHAPEBOX_TEST_RELEASE_KEY to its independently trusted public PEM path.
The README test uses a fresh protected copy under HOME for both cases.
"""
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
V4 = HERE / 'verify-bootstrap-v4.py'
V3 = HERE / 'verify-bootstrap-v3.py'
V1 = HERE / 'verify-bootstrap.py'
# The pre-rename helpers stay byte-identical: the historical M5 runbook pins
# verify-bootstrap.py, and verify-bootstrap-v3.py verifies every format 1-3 release.
V1_PIN = '34f2592d2625502c0e3983ebd02b2277a0edf529a6e604a331d4088531d749b6'
V3_PIN = 'b33f2c6d74cc413a8dbcd4873b2d488daa83afbf6d626090d5e2b682334261e6'
DER_PREFIX = bytes.fromhex('302a300506032b6570032100')
OLD_DOMAIN = b'agents-cloud/release-manifest/v1\x00'
NEW_DOMAIN = b'shapebox/release-manifest/v1\x00'
TOOLS = Path.home() / '.local/share/agents-cloud-tools'


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, str(path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


m = load(V4, 'bootstrap_v4')
v3 = load(V3, 'bootstrap_v3')
v1 = load(V1, 'bootstrap_v1')

DER = DER_PREFIX + b'k' * 32
PEM = b'-----BEGIN PUBLIC KEY-----\n' + base64.b64encode(DER) + b'\n-----END PUBLIC KEY-----\n'
KEY_ID = hashlib.sha256(DER).hexdigest()
PAYLOAD = b'nonexecuted verifier bytes'


def entry(**overrides):
    e = {'path': 'bin/shapebox', 'size': len(PAYLOAD), 'sha256': hashlib.sha256(PAYLOAD).hexdigest(), 'mode': 493}
    e.update(overrides)
    return e


def manifest(fmt=4, **overrides):
    value = {'key_id': KEY_ID, 'format': fmt, 'product': 'shapebox', 'version': 'v1.2.3', 'os': 'linux', 'arch': 'amd64',
             'files': [entry()]}
    value.update(overrides)
    return value


ARGS = SimpleNamespace(trusted_key='key', manifest='manifest', signature='signature', companion='companion', version='v1.2.3',
                       openssl='/trusted/openssl')


class MockedOpenSSL(unittest.TestCase):
    def run_verify(self, raw, module=m, signature=b'x' * 64, companion=PAYLOAD, verified=True, der=DER, key=PEM):
        inputs = {'key': key, 'manifest': raw, 'signature': signature, 'companion': companion}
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

    def test_accepts_format_four_and_reports_it(self):
        result, calls = self.run_verify(self.encode(manifest()))
        self.assertEqual(result, {'verified': True, 'companion': 'companion', 'format': 4, 'sha256': hashlib.sha256(PAYLOAD).hexdigest(),
                                  'size': len(PAYLOAD), 'version': 'v1.2.3', 'executed': False})
        self.assertEqual([c[1] for c in calls], ['pkey', 'pkeyutl'])

    def test_refuses_other_formats(self):
        for fmt in (1, 2, 3, 0, 5, -1, 99, '4', 4.0, True, None, [4]):
            with self.subTest(format=fmt):
                with self.assertRaisesRegex(ValueError, 'format'):
                    self.run_verify(self.encode(manifest(fmt)))
        value = manifest()
        del value['format']
        with self.assertRaisesRegex(ValueError, 'format'):
            self.run_verify(self.encode(value))

    def test_signs_under_the_shapebox_domain(self):
        # The exact separator, NUL included; the frozen pre-rename one is v3's.
        self.assertEqual(m.DOMAIN, NEW_DOMAIN)
        self.assertEqual(v3.DOMAIN, OLD_DOMAIN)
        self.assertEqual(v1.DOMAIN, OLD_DOMAIN)

    def test_refuses_another_product(self):
        for product in ('agents-cloud', 'Shapebox', 'shapebox ', '', None):
            with self.subTest(product=product):
                with self.assertRaisesRegex(ValueError, 'release identity'):
                    self.run_verify(self.encode(manifest(product=product)))
        value = manifest()
        del value['product']
        with self.assertRaisesRegex(ValueError, 'release identity'):
            self.run_verify(self.encode(value))

    def test_refuses_a_missing_companion_entry(self):
        # The companion's bytes under any other path, including the pre-rename
        # bin/vmctl and another binary, are not the companion entry.
        for path in ('bin/vmctl', 'bin/node-agent', 'shapebox', 'bin/shapebox/', 'bin/Shapebox', 'sbom/shapebox.spdx.json', None):
            with self.subTest(path=path):
                with self.assertRaisesRegex(ValueError, 'verifier entry'):
                    self.run_verify(self.encode(manifest(files=[entry(path=path)])))
        with self.assertRaisesRegex(ValueError, 'verifier entry'):
            self.run_verify(self.encode(manifest(files=['bin/shapebox'])))

    def test_refuses_an_extra_companion_entry(self):
        for files in ([entry(), entry()], [entry(), entry(sha256='0' * 64)], [entry(sha256='0' * 64), entry()],
                      [entry(), entry(path='bin/node-agent'), entry()]):
            with self.subTest(files=files):
                with self.assertRaisesRegex(ValueError, 'verifier entry'):
                    self.run_verify(self.encode(manifest(files=files)))

    def test_other_entries_are_the_companions_business(self):
        files = [entry(path='LICENSE', mode=420), entry(path='bin/node-agent', sha256='0' * 64), entry(), entry(path='sbom/shapebox.spdx.json', mode=420)]
        result, _ = self.run_verify(self.encode(manifest(files=files)))
        self.assertTrue(result['verified'])

    def test_same_path_rules_as_the_pre_rename_helpers(self):
        self.assertEqual(hashlib.sha256(V1.read_bytes()).hexdigest(), V1_PIN)
        self.assertEqual(hashlib.sha256(V3.read_bytes()).hexdigest(), V3_PIN)
        for old in (v1, v3):
            self.assertEqual(m.read_input.__code__.co_code, old.read_input.__code__.co_code)
            self.assertEqual(m.unique.__code__.co_code, old.unique.__code__.co_code)

    def test_pre_rename_helpers_refuse_format_four(self):
        for old in (v1, v3):
            with self.subTest(helper=old.__name__):
                with self.assertRaises(ValueError):
                    self.run_verify(self.encode(manifest()), module=old)
        # And the v3 helper still accepts formats 1-3 of the old product.
        for fmt in (1, 2, 3):
            files = [entry(path='bin/vmctl')]
            result, _ = self.run_verify(self.encode(manifest(fmt, product='agents-cloud', files=files)), module=v3)
            self.assertEqual(result['format'], fmt)

    def test_signature_precedes_parsing(self):
        with patch.object(m.json, 'loads') as parse:
            with self.assertRaisesRegex(ValueError, 'signature refused'):
                self.run_verify(b'not JSON', verified=False)
            parse.assert_not_called()
        with self.assertRaisesRegex(ValueError, 'signature size'):
            self.run_verify(self.encode(manifest()), signature=b'x' * 63)

    def test_requires_one_headerless_public_key(self):
        for key in (PEM + PEM, PEM + b'extra', b'prefix\n' + PEM, DER,
                    PEM.replace(b'PUBLIC KEY', b'CERTIFICATE'),
                    PEM.replace(b'\n', b'\nComment: publisher\n', 1),
                    PEM.replace(b'\n', b'\n!', 1)):
            with self.subTest(key=key):
                with self.assertRaises(ValueError):
                    self.run_verify(self.encode(manifest()), key=key)

    def test_openssl_must_read_the_supplied_der(self):
        other = DER_PREFIX + b'x' * 32
        raw = self.encode(manifest(key_id=hashlib.sha256(other).hexdigest()))
        with self.assertRaisesRegex(ValueError, 'Ed25519'):
            self.run_verify(raw, der=other)

    def test_refuses_a_non_ed25519_key(self):
        for der in (b'', DER[:-1], DER + b'x', bytes.fromhex('302a300506032b6571032100') + b'k' * 32):
            with self.assertRaisesRegex(ValueError, 'Ed25519'):
                self.run_verify(self.encode(manifest()), der=der)

    def test_refuses_identity_and_key_mismatches(self):
        cases = {'key_id': 'a' * 64, 'version': 'v1.2.4', 'os': 'darwin', 'arch': 'arm64'}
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
        # An empty companion matching an empty entry is refused by the bound itself.
        with self.assertRaisesRegex(ValueError, 'verifier bounds'):
            self.run_verify(self.encode(manifest(files=[entry(size=0, sha256=hashlib.sha256(b'').hexdigest())])), companion=b'')
        # The bounds are inclusive: 64 entries.
        bound = [entry(path='share/f%d' % i) for i in range(63)] + [entry()]
        self.run_verify(self.encode(manifest(files=bound)))

    def test_duplicate_authenticated_fields_rejected(self):
        raw = self.encode(manifest())[:-2] + b',"format":4}\n'
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            self.run_verify(raw)


def find_openssl():
    candidates = [os.environ.get('SHAPEBOX_TEST_OPENSSL', ''), '/opt/homebrew/opt/openssl@3/bin/openssl',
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


def check_readme_chain(test, directory, version, key, manifest_path, signature, companion, archive=None):
    """Run the trusted checkout's installation example on disposable copies."""
    readme = (HERE.parents[1] / 'README.md').read_text(encoding='utf-8')
    example = readme.split('## Installing\n', 1)[1].split('```sh\n', 1)[1].split('```', 1)[0]
    # Keep the actual shell operators. No set -e to mask a missing &&.
    script = (example.replace('version=v1.2.3', 'version="$TEST_VERSION"')
              .replace('/PROTECTED/new-release', '"$TEST_DIR/new-release"')
              .replace('/PROTECTED', '$TEST_DIR')
              .replace('python3 /TRUSTED/CHECKOUT/scripts/release/verify-bootstrap-v4.py',
                       shlex.join([sys.executable, '-I', '-B', str(V4)]))
              .replace('/usr/bin/openssl', shlex.quote(OPENSSL)))
    env = dict(os.environ, TEST_DIR=str(directory), TEST_VERSION=version)
    base = directory / ('shapebox-' + version + '-linux-amd64')
    staged = Path(str(base) + '.shapebox')
    sig = Path(str(base) + '.manifest.sig')
    destination = directory / 'new-release'
    for src, dst in [(key, directory / 'publisher.pem'), (manifest_path, Path(str(base) + '.manifest.json')),
                     (signature, sig), (companion, staged)]:
        shutil.copyfile(src, dst)
        dst.chmod(0o600)
    if archive is not None:
        shutil.copyfile(archive, str(base) + '.tar.gz')

    def run():
        return subprocess.run(['/bin/sh', '-c', script], env=env, cwd=directory, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)

    original = sig.read_bytes()
    sig.write_bytes(bytes([original[0] ^ 1]) + original[1:])
    refused = run()
    test.assertNotEqual(refused.returncode, 0)
    test.assertIn(b'no artifact executed', refused.stderr)
    test.assertEqual(stat.S_IMODE(staged.stat().st_mode), 0o600)
    test.assertFalse(destination.exists())
    test.assertFalse(Path(str(staged) + '.ran').exists())

    sig.write_bytes(original)
    verified = run()
    test.assertEqual(verified.returncode, 0, verified.stderr)
    test.assertTrue(json.loads(verified.stdout.splitlines()[0])['verified'])
    test.assertEqual(stat.S_IMODE(staged.stat().st_mode), 0o700)
    if archive is None:
        args = Path(str(staged) + '.ran').read_text().splitlines()
        test.assertEqual(args[:2], ['release', 'extract'])
        test.assertEqual(args[-2:], ['--destination', str(destination)])
    else:
        test.assertEqual((destination / 'bin/shapebox').read_bytes(), staged.read_bytes())


@unittest.skipIf(OPENSSL is None, 'no OpenSSL with Ed25519 (set SHAPEBOX_TEST_OPENSSL)')
class RealOpenSSL(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=str(Path.home()), prefix='.bootstrap-v4-test-')
        self.dir = Path(os.path.realpath(self.tmp.name))
        os.chmod(str(self.dir), 0o700)
        self.key, self.pub, self.key_id = self.make_key('A')
        self.companion = self.dir / 'shapebox'
        self.companion.write_bytes(b'#!/bin/sh\necho executed > "$0.ran"\n')
        os.chmod(str(self.companion), 0o700)

    def make_key(self, name):
        key = self.dir / (name + '-signing.pem')
        pub = self.dir / (name + '-publisher.pem')
        subprocess.run([OPENSSL, 'genpkey', '-algorithm', 'ed25519', '-out', str(key)], check=True, stdin=subprocess.DEVNULL)
        subprocess.run([OPENSSL, 'pkey', '-in', str(key), '-pubout', '-out', str(pub)], check=True, stdin=subprocess.DEVNULL)
        der = subprocess.run([OPENSSL, 'pkey', '-pubin', '-in', str(pub), '-outform', 'DER'], check=True, stdout=subprocess.PIPE,
                             stdin=subprocess.DEVNULL).stdout
        for p in (key, pub):
            os.chmod(str(p), 0o600)
        return key, pub, hashlib.sha256(der).hexdigest()

    def tearDown(self):
        self.tmp.cleanup()

    def sign(self, name, value, domain, key=None):
        raw = json.dumps(value, separators=(',', ':')).encode() + b'\n'
        mp, sp, msg = self.dir / (name + '.json'), self.dir / (name + '.sig'), self.dir / (name + '.msg')
        mp.write_bytes(raw)
        msg.write_bytes(domain + raw)
        subprocess.run([OPENSSL, 'pkeyutl', '-sign', '-inkey', str(key or self.key), '-rawin', '-in', str(msg), '-out', str(sp)], check=True,
                       stdin=subprocess.DEVNULL)
        msg.unlink()
        for p in (mp, sp):
            os.chmod(str(p), 0o600)
        return mp, sp

    def release(self, fmt, product='shapebox', companion='bin/shapebox'):
        data = self.companion.read_bytes()
        files = [{'path': 'LICENSE', 'size': 1, 'sha256': 'a' * 64, 'mode': 420},
                 {'path': companion, 'size': len(data), 'sha256': hashlib.sha256(data).hexdigest(), 'mode': 493}]
        return {'format': fmt, 'product': product, 'version': 'v1.2.3', 'source_commit': 'a' * 40, 'go_version': 'go1.27.3',
                'os': 'linux', 'arch': 'amd64', 'key_id': self.key_id, 'files': files}

    def code(self, helper, mp, sp, version='v1.2.3', trusted=None):
        r = run_helper(helper, OPENSSL, trusted or self.pub, mp, sp, self.companion, version)
        if r.returncode:
            self.assertEqual(r.stdout, b'')
            self.assertIn(b'no artifact executed', r.stderr)
        return r

    def test_readme_authenticates_before_enabling_companion(self):
        self.companion.write_bytes(b'#!/bin/sh\nprintf "%s\\n" "$@" > "$0.ran"\n')
        mp, sp = self.sign('readme', self.release(4), NEW_DOMAIN)
        check_readme_chain(self, self.dir, 'v1.2.3', self.pub, mp, sp, self.companion)

    def test_v4_accepts_format_four_and_the_old_helpers_refuse_it(self):
        mp, sp = self.sign('f4', self.release(4), NEW_DOMAIN)
        r = self.code(V4, mp, sp)
        self.assertEqual(r.returncode, 0, r.stderr)
        out = json.loads(r.stdout)
        self.assertEqual((out['verified'], out['executed'], out['format']), (True, False, 4))
        for helper in (V3, V1):
            self.assertEqual(self.code(helper, mp, sp).returncode, 1, helper.name)
        self.assertEqual(self.code(V4, mp, sp, 'v1.2.4').returncode, 1)
        self.assertFalse((self.dir / 'shapebox.ran').exists(), 'a helper executed the companion')

    def test_v4_single_publisher_pem(self):
        mp, sp = self.sign('pem', self.release(4), NEW_DOMAIN)
        pem = self.pub.read_bytes()
        self.pub.write_bytes(pem.replace(b'\n', b'\r\n'))
        self.assertEqual(self.code(V4, mp, sp).returncode, 0)
        _, other, _ = self.make_key('B')
        for data in (pem + other.read_bytes(), pem + pem, pem + b'extra\n'):
            self.pub.write_bytes(data)
            self.assertEqual(self.code(V4, mp, sp).returncode, 1)
        self.assertFalse((self.dir / 'shapebox.ran').exists())

    def test_v4_trusted_key(self):
        keys = {'A': (self.key, self.pub, self.key_id), 'B': self.make_key('B')}
        self.assertNotEqual(keys['A'][2], keys['B'][2])
        # A signature under the trusted key with a different signed key ID
        # and a matching key ID signed by someone else must both fail.
        for signer, (key, _, _) in keys.items():
            for claim, (_, _, key_id) in keys.items():
                value = self.release(4)
                value['key_id'] = key_id
                mp, sp = self.sign(signer + claim, value, NEW_DOMAIN, key=key)
                for trust, (_, pub, _) in keys.items():
                    with self.subTest(signer=signer, claim=claim, trust=trust):
                        result = self.code(V4, mp, sp, trusted=pub)
                        if signer == claim == trust:
                            self.assertEqual(result.returncode, 0, result.stderr)
                            receipt = json.loads(result.stdout)
                            self.assertIs(receipt['verified'], True)
                            self.assertIs(receipt['executed'], False)
                        else:
                            self.assertEqual(result.returncode, 1)
                        self.assertFalse((self.dir / 'shapebox.ran').exists())

    def test_v4_refuses_the_pre_rename_domain_product_and_formats(self):
        cases = {
            # Format 4 signed under the frozen pre-rename domain.
            'old domain': (self.release(4), OLD_DOMAIN),
            # The separator without its NUL.
            'no NUL': (self.release(4), NEW_DOMAIN[:-1]),
            'printable separator': (self.release(4), NEW_DOMAIN[:-1] + br'\x00'),
            'old product': (self.release(4, product='agents-cloud'), NEW_DOMAIN),
            'old companion path': (self.release(4, companion='bin/vmctl'), NEW_DOMAIN),
            'format 3 new domain': (self.release(3), NEW_DOMAIN),
        }
        for name, (value, domain) in cases.items():
            with self.subTest(case=name):
                mp, sp = self.sign(name.replace(' ', '-'), value, domain)
                self.assertEqual(self.code(V4, mp, sp).returncode, 1)
        # Pre-rename releases as release-build made them: v3 verifies, v4 refuses.
        for fmt in (1, 2, 3):
            with self.subTest(format=fmt):
                mp, sp = self.sign('old%d' % fmt, self.release(fmt, product='agents-cloud', companion='bin/vmctl'), OLD_DOMAIN)
                r = self.code(V3, mp, sp)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(json.loads(r.stdout)['format'], fmt)
                self.assertEqual(self.code(V4, mp, sp).returncode, 1)
        # The reverse separation: a pre-rename release signed under the shapebox domain
        # is refused by the pre-rename helpers at the signature, not by its format.
        for fmt in (1, 2, 3):
            with self.subTest(new_domain_format=fmt):
                mp, sp = self.sign('swapped%d' % fmt, self.release(fmt, product='agents-cloud', companion='bin/vmctl'), NEW_DOMAIN)
                self.assertEqual(self.code(V3, mp, sp).returncode, 1)
                if fmt == 1:
                    self.assertEqual(self.code(V1, mp, sp).returncode, 1)
        self.assertFalse((self.dir / 'shapebox.ran').exists(), 'a helper executed the companion')

    def test_v4_refuses_tampering(self):
        mp, sp = self.sign('good', self.release(4), NEW_DOMAIN)
        raw = mp.read_bytes()
        bad = self.dir / 'bad.json'
        for tampered in (raw.replace(b'"format":4', b'"format":3'), raw.replace(b'"shapebox"', b'"agents-cloud"'), raw + b' '):
            bad.write_bytes(tampered)
            os.chmod(str(bad), 0o600)
            self.assertEqual(self.code(V4, bad, sp).returncode, 1, tampered)
        # A relative --openssl is refused before anything is read.
        r = subprocess.run([sys.executable, '-I', str(V4), '--openssl', 'openssl', '--trusted-key', str(self.pub), '--manifest', str(mp),
                            '--signature', str(sp), '--companion', str(self.companion), '--version', 'v1.2.3'],
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        self.assertEqual(r.returncode, 2)


def lab_releases():
    found = []
    if TOOLS.is_dir():
        for d in sorted(TOOLS.glob('m3-release-*-*')):
            for mp in sorted((d / 'build-a').glob('agents-cloud-*-linux-amd64.manifest.json')):
                base = str(mp)[:-len('.manifest.json')]
                version = Path(base).name[len('agents-cloud-'):-len('-linux-amd64')]
                found.append((d.name.split('-')[2], version, d / 'release-signing-test.pub.pem', mp, Path(base + '.manifest.sig'), Path(base + '.vmctl')))
    return found


@unittest.skipIf(OPENSSL is None, 'no OpenSSL with Ed25519 (set SHAPEBOX_TEST_OPENSSL)')
class RealLabReleases(unittest.TestCase):
    """The pre-rename lab releases on this machine still verify with v3 and are refused by v4."""

    def test_every_lab_release_verifies_with_v3_only(self):
        releases = lab_releases()
        if not releases:
            self.skipTest('no lab releases on this machine')
        for rev, version, key, mp, sp, companion in releases:
            with self.subTest(rev=rev):
                r = run_helper(V3, OPENSSL, key, mp, sp, companion, version)
                self.assertEqual(r.returncode, 0, (rev, r.stderr))
                r = run_helper(V4, OPENSSL, key, mp, sp, companion, version)
                self.assertEqual(r.returncode, 1, rev)


@unittest.skipIf(OPENSSL is None or not os.environ.get('SHAPEBOX_TEST_RELEASE_DIR'),
                 'set SHAPEBOX_TEST_RELEASE_DIR to a format-4 release-build output (and an Ed25519 OpenSSL)')
class RealBuild(unittest.TestCase):
    """A test-key release-build output: v4 verifies it, the pre-rename helpers refuse it."""

    @unittest.skipUnless(os.environ.get('SHAPEBOX_TEST_EXECUTE_COMPANION') == '1',
                         'opt in to executing the trusted Linux amd64 test release')
    def test_readme_extracts_verified_companion(self):
        out = Path(os.environ['SHAPEBOX_TEST_RELEASE_DIR'])
        key = Path(os.environ['SHAPEBOX_TEST_RELEASE_KEY'])
        manifests = list(out.glob('shapebox-*-linux-amd64.manifest.json'))
        self.assertEqual(len(manifests), 1)
        base = str(manifests[0])[:-len('.manifest.json')]
        version = Path(base).name[len('shapebox-'):-len('-linux-amd64')]
        with tempfile.TemporaryDirectory(dir=str(Path.home()), prefix='.readme-v4-') as tmp:
            check_readme_chain(self, Path(tmp).resolve(), version, key, manifests[0], Path(base + '.manifest.sig'),
                               Path(base + '.shapebox'), Path(base + '.tar.gz'))

    def test_format_four_build_verifies_with_v4_only(self):
        out = Path(os.environ['SHAPEBOX_TEST_RELEASE_DIR'])
        key = out / 'publisher.pem'
        if not key.exists():
            key = out.parent / 'publisher.pem'
        manifests = sorted(out.glob('shapebox-*-linux-amd64.manifest.json'))
        self.assertEqual(len(manifests), 1, manifests)
        base = str(manifests[0])[:-len('.manifest.json')]
        version = Path(base).name[len('shapebox-'):-len('-linux-amd64')]
        mp, sp, companion = manifests[0], Path(base + '.manifest.sig'), Path(base + '.shapebox')
        self.assertTrue(Path(base + '.tar.gz').exists())
        self.assertFalse(list(out.glob('*.vmctl')) or list(out.glob('agents-cloud-*')), 'pre-rename names in the build output')
        r = run_helper(V4, OPENSSL, key, mp, sp, companion, version)
        self.assertEqual(r.returncode, 0, r.stderr)
        receipt = json.loads(r.stdout)
        self.assertEqual((receipt['format'], receipt['executed'], receipt['sha256']), (4, False, hashlib.sha256(companion.read_bytes()).hexdigest()))
        manifest_value = json.loads(mp.read_bytes())
        self.assertEqual((manifest_value['format'], manifest_value['product']), (4, 'shapebox'))
        self.assertIn('bin/shapebox', [f['path'] for f in manifest_value['files']])
        for helper, requested in ((V4, version + '.wrong'), (V3, version), (V1, version)):
            with self.subTest(helper=helper.name, version=requested):
                refused = run_helper(helper, OPENSSL, key, mp, sp, companion, requested)
                self.assertEqual(refused.returncode, 1)
                self.assertEqual(refused.stdout, b'')
                self.assertEqual(refused.stderr, b'Release bootstrap verification failed; no artifact executed.\n')


if __name__ == '__main__':
    unittest.main()
