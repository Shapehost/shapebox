"""Tests for the M5 release verify payload scripts/lab/m5_lab02/release-verify.sh.

Run from the repository root under the Mac interpreters (/bin/bash 3.2,
/usr/bin/python3 3.9):
  /usr/bin/python3 -I -B -m unittest discover -s scripts/lab -p test_m5_lab02_release_verify.py

The payload is the fresh-cycle C.2 payload (scripts/lab/m3_lab02_fresh/release-verify.sh,
unchanged and still pinned) with the release version as a composed input, VER,
whose profile tag is exactly m3 or m5. These tests prove:

- the M5 body is the M3 body with exactly the version input and the second
  wrong-version refusal added, so every M3 safety property is kept (the
  fail-closed verify of the PR #452 review, the refusal of a rerun, the hash
  self-check, the upload allowlist, no secret);
- every missing or malformed value, VER included, is refused before anything runs;
- on the fresh-cycle relocated root (test_m3_lab02_fresh.Relocated) with fakes,
  the payload extracts only a release whose bootstrap verified it, and the
  companion never runs otherwise;
- with the real W1 releases built on this Mac (2026-11-21; read, never changed),
  the m3 version string refuses an m5 release and the m5 string accepts it,
  both with the Mac vmctl and through the payload itself, which then leaves the
  extracted/ that B.3 (minimal-admission.sh) and H (handoff-stage.sh) read.
"""
import base64
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

from test_m3_lab02_fresh import Relocated, sha

LAB = Path(__file__).resolve().parent
ROOT = LAB.parents[1]
PAYLOAD = 'scripts/lab/m5_lab02/release-verify.sh'
M3_PAYLOAD = 'scripts/lab/m3_lab02_fresh/release-verify.sh'
M3_PIN = 'd61ccf2f826652198ba6fd21ed6b30588e587114680eddad97143d2f8cc7e5ac'  # fresh-cycle pins table
VERIFY_PIN = '34f2592d2625502c0e3983ebd02b2277a0edf529a6e604a331d4088531d749b6'
BASH = '/bin/bash'
H8 = '0123abcd'
H64 = 'a' * 64
VALID = {'REL': H8, 'DAY': '20261120', 'VER': 'v0.0.0-lab+m5.0123abcd', 'ARCHIVE_SHA': H64, 'MANIFEST_SHA': H64,
         'SIG_SHA': H64, 'COMPANION_SHA': H64, 'KEY_SHA': H64}
BAD = ['', 'X', H8 + '0', H64[:63], 'A' * 64, '0123abcd x', '../0123ab', '2026112', '20261120;id', 'other']
BAD_VER = ['v0.0.0-lab+m4.0123abcd', 'v0.0.0-lab+m35.0123abcd', 'v0.0.0-lab+M5.0123abcd', 'v0.0.0-lab+m5.0123abce',
           'v0.0.0-lab+m3.0123abce', 'v0.0.0-lab+m5.0123ABCD', 'v0.0.0-lab+m5.0123abcd0', 'v0.0.0-labXm5.0123abcd',
           'v0.0.0-lab+m5x0123abcd', 'v0a0a0-lab+m5.0123abcd', ' v0.0.0-lab+m5.0123abcd', 'v0.0.0-lab+m5.0123abcd ',
           'v0.0.0-lab+m5.0123abcd-linux-amd64', 'v0.0.0-lab+m5.$REL', 'v0.0.0-lab+m5.0123abcd;id',
           'v0.0.0-lab+m5.0123abcd\nid', 'v0.0.0-lab+other', 'v0.0.0-lab+m5.', 'v1.0.0-lab+m5.0123abcd']

TOOLS = Path.home() / '.local/share/agents-cloud-tools'
W1_EVIDENCE = TOOLS / 'm5-lab02-w1-20261121-mac'
W1_DAY = '20261121'
MAC_VMCTL_SHA = 'd95032dbe85efa3a73d5d55cd98bd1d51677054a47033feed7f25b8ba317ad00'
AGENT = '656c6a33e6c4f8d32b8c7ae075bf440659d4850066487c5fc7839f459fe7f356'  # release A bin/guest-agent (B.3 AGENT)
# The W1 report's values (docs/reports/m5-lab02-w1-2026-11-21.md); the rerun reuses these exact builds.
W1 = {
    'A': {'rev': '188b31a03ad5dff4b2e92017af84e300a2f1895c',
          'archive': '8880aa692c52094d3a00a239fe46f47a4a4acb48055ee9f2e25849d394465398',
          'manifest': '117e9b5ea535f3c03516d5bfd6beb8fe1f6faad3b453a4c7c26727ca9488b8f0',
          'sig': '19bbdc43f07b98a808a93462fd885d25e1cb9b121d180b0aa30d9a96ff7d6a5f',
          'companion': '68c46778c87143c8bafbb88ffc6477931beb5b5f4ea56eba61df21238f8f79d4',
          'key': '049085869eb395269fd322fd83bf0af5484c5b68a966643bc4ebb76dc0ed468a',
          'node_agent': 'd9784ab021194f6563b5597d3b3e303368259e714e4482d31ea629a258912a8b'},
    'B': {'rev': 'da88244332e20f834b4cbbe00158454df8918a09',
          'archive': 'd59fe9421dd781b7001a07330db44935648b8c343b2641a1a27bf99844a9c012',
          'manifest': 'd61c28e9ceccbd74bd4a90315c300c6f0cab1f46df91307a20f183843cd66a71',
          'sig': '14fe323fe8a9f021f248f52b9259815956c4e44dbd2ac17dcea46432516fd637',
          'companion': '68c46778c87143c8bafbb88ffc6477931beb5b5f4ea56eba61df21238f8f79d4',
          'key': '58bb2b9460ebfcb0539fefb326e4037dd05dcd98980c238199105215c4e057b0',
          'node_agent': 'b2aab4a4ea0c082f595275adee928d16d6176ebe6c9af66008fadbf181b0f4b9'},
}
for _r in W1.values():
    _r['rel'] = _r['rev'][:8]
    _r['dir'] = TOOLS / ('m3-release-%s-%s' % (_r['rel'], W1_DAY))
    _r['ver'] = 'v0.0.0-lab+m5.' + _r['rel']
MAC_VMCTL = W1['A']['dir'] / 'tools/vmctl-darwin'
HAVE_W1 = all(r['dir'].is_dir() for r in W1.values()) and MAC_VMCTL.is_file()


def text(path):
    return (ROOT / path).read_text()


def send(values, header=None):
    """Run the payload as the QGA runner does, with assignment lines prepended (quoted unless `header` is given)."""
    if header is None:
        header = ''.join("%s='%s'\n" % item for item in values.items())
    env = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': tempfile.gettempdir(), 'LC_ALL': 'C'}
    return subprocess.run([BASH, '-c', header + text(PAYLOAD)], capture_output=True, text=True, timeout=30, env=env)


def body(script):
    """The executable lines (no leading comment block)."""
    return script[script.index('set -u\n'):]


class Validation(unittest.TestCase):
    def test_parses_under_bash_3_2(self):
        version = subprocess.run([BASH, '--version'], capture_output=True, text=True).stdout
        self.assertIn('version 3.2', version.splitlines()[0])
        self.assertEqual(subprocess.run([BASH, '-n', str(ROOT / PAYLOAD)]).returncode, 0)

    def test_values_are_checked_before_the_host(self):
        script = text(PAYLOAD)
        first_host = script.index('[ "$(id -u)" = 0 ]')
        for key in ('REL', 'DAY', 'VER'):
            self.assertLess(script.index('${%s-}' % key), first_host, key)
        loop = script.index('for k in ARCHIVE_SHA MANIFEST_SHA SIG_SHA COMPANION_SHA KEY_SHA; do\n  eval "v=\\${$k-}"\n')
        self.assertLess(loop, first_host)
        self.assertLess(script.index('refuse()'), first_host)
        self.assertIn("[ \"$(id -u)\" = 0 ] || refuse 'run as root'", script)
        self.assertIn('= agents-cloud-m0-02 ] ||', script)
        self.assertIn('= cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] ||', script)

    def test_missing_and_malformed_values_refuse_by_name(self):
        result = send({})
        self.assertEqual((result.returncode, result.stdout.count('\n')), (2, 1), result.stdout)
        self.assertTrue(result.stdout.startswith('refused: '))
        for key in VALID:
            for bad in BAD + (BAD_VER if key == 'VER' else []):
                if bad == VALID[key]:
                    continue
                result = send(dict(VALID, **{key: bad}))
                self.assertEqual(result.returncode, 2, (key, bad, result.stdout))
                self.assertEqual(result.stdout.count('\n'), 1, (key, bad, result.stdout))
                self.assertRegex(result.stdout, r'^refused: %s must be prepended' % key, (key, bad))
        values = dict(VALID)
        del values['VER']
        self.assertEqual(send(values).stdout, 'refused: VER must be prepended as v0.0.0-lab+m5.$REL (or +m3.$REL)\n')

    @unittest.skipIf(os.geteuid() == 0, 'expects a non-root runner')
    def test_well_formed_values_reach_only_the_root_check(self):
        for ver in ('v0.0.0-lab+m5.0123abcd', 'v0.0.0-lab+m3.0123abcd'):
            result = send(dict(VALID, VER=ver))
            self.assertEqual((result.returncode, result.stdout.strip()), (2, 'refused: run as root'), ver)
        # As the runbook's compose() prepends them: unquoted KEY=VALUE lines.
        header = ''.join('%s=%s\n' % item for item in VALID.items())
        result = send(None, header=header)
        self.assertEqual((result.returncode, result.stdout.strip()), (2, 'refused: run as root'))


class SameAsM3(unittest.TestCase):
    def test_m3_payload_is_unchanged(self):
        self.assertEqual(sha(ROOT / M3_PAYLOAD), M3_PIN)
        self.assertIn('| `release-verify.sh` | `%s` |' % M3_PIN, text('docs/runbooks/m3-lab02-fresh-cycle.md'))

    def test_body_is_the_m3_body_with_only_the_version_input_and_second_refusal(self):
        m3, m5 = body(text(M3_PAYLOAD)), body(text(PAYLOAD))
        day = "[[ ${DAY-} =~ ^20[0-9]{6}$ ]] || refuse 'DAY must be prepended as YYYYMMDD'\n"
        version = ("ver_re='^v0\\.0\\.0-lab\\+(m3|m5)\\.([0-9a-f]{8})$'\n"
                   "[[ ${VER-} =~ $ver_re ]] && [ \"${BASH_REMATCH[2]}\" = \"$REL\" ] || refuse 'VER must be prepended as "
                   "v0.0.0-lab+m5.$REL (or +m3.$REL)'\n"
                   "case $VER in *+m5.*) OTHER=v0.0.0-lab+m3.$REL ;; *) OTHER=v0.0.0-lab+m5.$REL ;; esac\n")
        old_negative = ("echo '== negative: wrong version'\n"
                        'if python3 -I "$T/tools/verify-bootstrap.py" --trusted-key "$T/trust/release-signing-test.pub.pem" '
                        '--manifest "$T/dist/$B.manifest.json" \\\n'
                        '  --signature "$T/dist/$B.manifest.sig" --companion "$T/dist/$B.vmctl" --version v0.0.0-lab+other '
                        '--openssl /usr/bin/openssl; then\n'
                        '  echo UNEXPECTED_ACCEPT; exit 1\nfi\necho refused_as_expected\n')
        new_negative = ('for wrong in v0.0.0-lab+other "$OTHER"; do\n'
                        '  echo "== negative: wrong version $wrong"\n'
                        '  if python3 -I "$T/tools/verify-bootstrap.py" --trusted-key "$T/trust/release-signing-test.pub.pem" '
                        '--manifest "$T/dist/$B.manifest.json" \\\n'
                        '    --signature "$T/dist/$B.manifest.sig" --companion "$T/dist/$B.vmctl" --version "$wrong" '
                        '--openssl /usr/bin/openssl; then\n'
                        '    echo UNEXPECTED_ACCEPT; exit 1\n  fi\n  echo "refused_as_expected $wrong"\ndone\n')
        for old, new in ((day, day + version), ('V=v0.0.0-lab+m3.$REL\n', 'V=$VER\n'), (old_negative, new_negative)):
            self.assertEqual(m3.count(old), 1, old)
            m3 = m3.replace(old, new)
        self.assertEqual(m3, m5)

    def test_kept_safety_properties(self):
        script = body(text(PAYLOAD))
        # Hash self-check: the uploaded verifier is the reviewed file, and every upload is checked before use.
        self.assertEqual(re.findall(r'^VERIFY_SHA=([0-9a-f]{64})$', script, re.M), [VERIFY_PIN])
        self.assertEqual(VERIFY_PIN, sha(ROOT / 'scripts/release/verify-bootstrap.py'))
        self.assertIn('| sha256sum -c --strict -\n', script)
        # Fail closed: pipefail before the first check, the receipt bound to COMPANION_SHA and VER.
        self.assertLess(script.index('set -e -o pipefail'), script.index('sha256sum -c'))
        self.assertIn('r.get("verified") is True and r.get("executed") is False and r.get("sha256")==sys.argv[2] '
                      'and r.get("version")==sys.argv[3]', script)
        self.assertIn('"$T/bootstrap-receipt.json" "$COMPANION_SHA" "$V"', script)
        self.assertLess(script.index('bootstrap_verified_companion'), script.index('install -m 0500'))
        # A rerun is refused once extracted/ exists; the stage is root 0700.
        self.assertIn('[ -e "$T/extracted" ] || [ -L "$T/extracted" ] && refuse "$T/extracted already exists"', script)
        self.assertIn('T=/opt/agents-cloud-lab/release-m3-$REL-$DAY\n', script)
        # No secret: only the public key is an accepted upload, and nothing names a private key.
        self.assertNotRegex(text(PAYLOAD), r'(?i)private|\.key\b|secret_key|BEGIN [A-Z ]*KEY')
        self.assertIn(' trust/release-signing-test.pub.pem ', script)

    def test_stage_path_is_the_one_g3_b3_and_h_read(self):
        self.assertIn('R=/opt/agents-cloud-lab/release-m3-$REL-$DAY/extracted\n', text('scripts/lab/m5_lab02/minimal-admission.sh'))
        self.assertIn('TGT=/opt/agents-cloud-lab/release-m3-$REL_T-$DAY_T/extracted/bin/node-agent\n',
                      text('scripts/lab/m5_lab02/handoff-stage.sh'))
        install = text('scripts/lab/m5_lab02_install.py')
        self.assertIn("re.fullmatch(r'release-m3-([0-9a-f]{8})-20[0-9]{6}', RELEASE_DIR_NAME)", install)
        self.assertIn("re.fullmatch(r'v0\\.0\\.0-lab\\+m5\\.([0-9a-f]{8})', RELEASE_VERSION)", install)
        self.assertIn('D=/opt/agents-cloud-lab/release-m3-$REL-$DAY\n', text('scripts/lab/m3_lab02_fresh/release-stage.sh'))


class RelocatedM5Release(Relocated):
    """The payload past the host check with fakes, as the M3 payload's RelocatedRelease tests run."""
    REL, DAY = H8, '20261120'
    T = '/opt/agents-cloud-lab/release-m3-0123abcd-20261120'
    VERIFY = r"""import json, os, sys
a = dict(zip(sys.argv[1::2], sys.argv[2::2]))
mode = os.environ.get('FAKE_VERIFY', 'ok')
accept = {os.environ['FAKE_VER']}
if mode == 'acceptall':
    accept.add('v0.0.0-lab+other')
if mode in ('acceptall', 'acceptother'):
    accept.update({'v0.0.0-lab+m3.0123abcd', 'v0.0.0-lab+m5.0123abcd'})
open(os.environ['FAKE_LOG'] + '.verify', 'a').write(a['--version'] + '\n')
if mode == 'fail' or a['--version'] not in accept:
    sys.exit('Release bootstrap verification failed; no artifact executed.')
import hashlib
digest = hashlib.sha256(open(a['--companion'], 'rb').read()).hexdigest()
print(json.dumps({'verified': mode != 'lie', 'executed': False, 'sha256': digest,
                  'version': a['--version'] if mode != 'wrongversion' else 'v0.0.0-lab+m3.0123abcd'}))
"""
    COMPANION = """#!/bin/sh
echo "$1 $2 $*" >> "%s.companion"
if [ "$2" = verify ]; then echo '{"operation":"verify","manifest":{"source_commit":"c","archive":{"sha256":"a"}}}'; exit 0; fi
while [ $# -gt 1 ]; do [ "$1" = --destination ] && d=$2; shift; done
mkdir -p "$d/bin" "$d/share/systemd" && echo x > "$d/bin/x" && echo u > "$d/share/systemd/u" && echo '{"operation":"extract"}'
"""

    def stage(self, ver):
        t = self.at(self.T)
        b = 'agents-cloud-%s-linux-amd64' % ver
        for d in ('dist', 'trust', 'tools'):
            (t / d).mkdir(parents=True, exist_ok=True)
        os.chmod(t, 0o700)
        self.files = {}
        for suffix in ('tar.gz', 'manifest.json', 'manifest.sig'):
            self.files[suffix] = self.write(t / 'dist' / ('%s.%s' % (b, suffix)), suffix)
        self.files['vmctl'] = self.write(t / 'dist' / (b + '.vmctl'), self.COMPANION % self.log, 0o644)
        self.files['key'] = self.write(t / 'trust/release-signing-test.pub.pem', 'public key')
        self.verify = self.write(t / 'tools/verify-bootstrap.py', self.VERIFY)
        self.values = {'REL': self.REL, 'DAY': self.DAY, 'VER': ver, 'ARCHIVE_SHA': sha(self.files['tar.gz']),
                       'MANIFEST_SHA': sha(self.files['manifest.json']), 'SIG_SHA': sha(self.files['manifest.sig']),
                       'COMPANION_SHA': sha(self.files['vmctl']), 'KEY_SHA': sha(self.files['key'])}
        self.pins = [(VERIFY_PIN, sha(self.verify))]

    def run_payload(self, values=None, **env):
        env.setdefault('FAKE_VER', self.values['VER'])
        return self.send(PAYLOAD, values or self.values, pins=self.pins, **env)

    def companion_calls(self):
        p = Path(str(self.log) + '.companion')
        return p.read_text().splitlines() if p.exists() else []

    def test_m5_release_is_verified_and_extracted(self):
        for ver, other in (('v0.0.0-lab+m5.0123abcd', 'v0.0.0-lab+m3.0123abcd'),
                           ('v0.0.0-lab+m3.0123abcd', 'v0.0.0-lab+m5.0123abcd')):
            with self.subTest(ver=ver):
                if self.at(self.T).exists():
                    shutil.rmtree(str(self.at(self.T)))
                for p in (Path(str(self.log) + '.companion'), Path(str(self.log) + '.verify')):
                    p.unlink() if p.exists() else None
                self.stage(ver)
                result = self.run_payload()
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                for line in ('bootstrap_verified_companion %s' % self.values['COMPANION_SHA'],
                             'refused_as_expected v0.0.0-lab+other', 'refused_as_expected %s' % other,
                             'release_verified_and_extracted'):
                    self.assertIn(line + '\n', result.stdout)
                self.assertEqual(Path(str(self.log) + '.verify').read_text().split(), [ver, 'v0.0.0-lab+other', other])
                calls = self.companion_calls()
                self.assertEqual([c.split()[:2] for c in calls], [['release', 'verify'], ['release', 'extract']])
                for call in calls:
                    self.assertIn(' --version %s ' % ver, call)
                    self.assertIn('/dist/agents-cloud-%s-linux-amd64.manifest.json ' % ver, call)
                self.assertEqual(self.mode(self.files['tar.gz']), 0o400)
                self.assertTrue(self.at(self.T + '/extracted/bin/x').is_file())
                # A second send is refused before any change.
                rerun = self.run_payload()
                self.assert_refused(rerun, 'already exists')
                self.assertEqual(len(self.companion_calls()), 2)

    def test_m3_version_refuses_m5_uploads_before_any_change(self):
        self.stage('v0.0.0-lab+m5.0123abcd')
        result = self.run_payload(dict(self.values, VER='v0.0.0-lab+m3.0123abcd'))
        self.assert_refused(result, 'unexpected file dist/agents-cloud-v0.0.0-lab+m5.0123abcd-linux-amd64.')
        self.assertEqual(self.mode(self.files['tar.gz']), 0o600)
        self.assertEqual(self.companion_calls(), [])
        self.assertFalse(Path(str(self.log) + '.verify').exists())

    def test_refuses_before_any_change(self):
        self.stage('v0.0.0-lab+m5.0123abcd')
        t = self.at(self.T)
        for extra in ('dist/other.bin', 'tools/.hidden', 'trust/release-signing-test.key'):
            path = self.write(t / extra, 'x')
            self.assert_refused(self.run_payload(), 'unexpected file %s' % extra)
            path.unlink()
        self.files['key'].unlink()
        os.symlink(str(self.files['tar.gz']), str(self.files['key']))
        self.assert_refused(self.run_payload(), 'not a single-link regular file')
        self.files['key'].unlink()
        os.link(str(self.files['manifest.sig']), str(self.files['key']))
        self.assert_refused(self.run_payload(), 'not a single-link regular file')
        self.files['key'].unlink()
        self.assert_refused(self.run_payload(), 'missing')
        self.write(self.files['key'], 'public key')
        (t / 'extracted').mkdir()
        self.assert_refused(self.run_payload(), 'already exists')
        (t / 'extracted').rmdir()
        os.symlink('/nonexistent', str(t / 'extracted'))
        self.assert_refused(self.run_payload(), 'already exists')
        (t / 'extracted').unlink()
        os.chmod(t, 0o755)
        self.assert_refused(self.run_payload(), 'not the root 0700 release stage')
        self.assertEqual(self.mode(self.files['tar.gz']), 0o600)
        self.assertEqual(self.companion_calls(), [])

    def test_companion_never_runs_unless_the_bootstrap_verified_it(self):
        self.stage('v0.0.0-lab+m5.0123abcd')
        cases = [(dict(self.values, ARCHIVE_SHA='f' * 64), {}, 'FAILED'),
                 (dict(self.values, MANIFEST_SHA='f' * 64), {}, 'FAILED'),
                 (dict(self.values, SIG_SHA='f' * 64), {}, 'FAILED'),
                 (dict(self.values, KEY_SHA='f' * 64), {}, 'FAILED'),
                 (dict(self.values, COMPANION_SHA=self.values['KEY_SHA']), {}, 'FAILED'),
                 (self.values, {'FAKE_VERIFY': 'fail'}, 'Release bootstrap verification failed'),
                 (self.values, {'FAKE_VERIFY': 'lie'}, 'AssertionError'),
                 (self.values, {'FAKE_VERIFY': 'wrongversion'}, 'AssertionError'),
                 (self.values, {'FAKE_VERIFY': 'acceptall'}, 'UNEXPECTED_ACCEPT'),
                 # A bootstrap that refuses the unrelated version but accepts the other profile tag.
                 (self.values, {'FAKE_VERIFY': 'acceptother'}, 'UNEXPECTED_ACCEPT')]
        for values, env, marker in cases:
            result = self.run_payload(values, **env)
            self.assertNotEqual(result.returncode, 0, (env, result.stdout))
            self.assertIn(marker, result.stdout + result.stderr, env)
            self.assertNotIn('release_verified_and_extracted', result.stdout)
            self.assertEqual(self.companion_calls(), [], (env, result.stdout))
            self.assertFalse(self.at(self.T + '/extracted').exists())
        # A changed verifier is refused by its pin.
        result = self.send(PAYLOAD, self.values, pins=(), FAKE_VER=self.values['VER'])
        self.assertIn('verify-bootstrap.py: FAILED', result.stdout)
        self.assertEqual(self.companion_calls(), [])


# A test-only `openssl` for verify-bootstrap.py on the Mac: /usr/bin/openssl is LibreSSL 3.3, which
# cannot load an Ed25519 key. It implements the two calls the bootstrap makes, with the RFC 8032
# reference verification, so the real bootstrap checks the real W1 signatures.
ED25519_OPENSSL = r'''#!/usr/bin/python3 -I
import base64, hashlib, sys
p = 2 ** 255 - 19
q = 2 ** 252 + 27742317777372353535851937790883648493
d = -121665 * pow(121666, p - 2, p) % p
I = pow(2, (p - 1) // 4, p)
def inv(x): return pow(x, p - 2, p)
def add(P, Q):
    A, B = (P[1] - P[0]) * (Q[1] - Q[0]) % p, (P[1] + P[0]) * (Q[1] + Q[0]) % p
    C, D = 2 * P[3] * Q[3] * d % p, 2 * P[2] * Q[2] % p
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F % p, G * H % p, F * G % p, E * H % p)
def mul(s, P):
    Q = (0, 1, 1, 0)
    while s:
        if s & 1: Q = add(Q, P)
        P, s = add(P, P), s >> 1
    return Q
def recover_x(y, sign):
    if y >= p: return None
    x2 = (y * y - 1) * inv(d * y * y + 1) % p
    if x2 == 0: return None if sign else 0
    x = pow(x2, (p + 3) // 8, p)
    if (x * x - x2) % p: x = x * I % p
    if (x * x - x2) % p: return None
    return p - x if (x & 1) != sign else x
def decompress(s):
    y = int.from_bytes(s, 'little'); sign = y >> 255; y &= (1 << 255) - 1
    x = recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % p)
gy = 4 * inv(5) % p; gx = recover_x(gy, 0); G = (gx, gy, 1, gx * gy % p)
def equal(P, Q): return (P[0] * Q[2] - Q[0] * P[2]) % p == 0 and (P[1] * Q[2] - Q[1] * P[2]) % p == 0
def verify(pub, msg, sig):
    if len(pub) != 32 or len(sig) != 64: return False
    A, R = decompress(pub), decompress(sig[:32])
    if A is None or R is None: return False
    s = int.from_bytes(sig[32:], 'little')
    if s >= q: return False
    h = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), 'little') % q
    return equal(mul(s, G), add(R, mul(h, A)))
def der(path):
    lines = open(path).read().strip().splitlines()
    if lines[0] != '-----BEGIN PUBLIC KEY-----' or lines[-1] != '-----END PUBLIC KEY-----': sys.exit('not a public key')
    return base64.b64decode(''.join(lines[1:-1]), validate=True)
a = sys.argv[1:]
opt = dict(zip(a, a[1:]))
if a[:2] == ['pkey', '-pubin'] and opt.get('-outform') == 'DER':
    sys.stdout.buffer.write(der(opt['-in'])); sys.exit(0)
if a[:3] == ['pkeyutl', '-verify', '-pubin'] and '-rawin' in a:
    key = der(opt['-inkey'])
    if len(key) != 44 or not key.startswith(bytes.fromhex('302a300506032b6570032100')): sys.exit('not ed25519')
    ok = verify(key[12:], open(opt['-in'], 'rb').read(), open(opt['-sigfile'], 'rb').read())
    print('Signature Verified Successfully' if ok else 'Signature Verification Failure'); sys.exit(0 if ok else 1)
sys.exit('test openssl: unsupported call %r' % a)
'''

COMPANION_INSTALL = r'''#!/usr/bin/python3 -I
# Test-only `install`: copies like the fresh-cycle fake, except that the companion (the Linux
# bin/vmctl the bootstrap verified against COMPANION_SHA) is replaced by a wrapper around the
# darwin vmctl W1 built from the same REV_S, which is what can run here.
import hashlib, os, shutil, sys
a, mode, rest, i = sys.argv[1:], None, [], 0
while i < len(a):
    if a[i] == '-m':
        mode, i = int(a[i + 1], 8), i + 2
    elif a[i] in ('-o', '-g'):
        i += 2
    else:
        rest, i = rest + [a[i]], i + 1
src, dst = rest
if os.path.basename(dst) == 'vmctl-companion':
    if hashlib.sha256(open(src, 'rb').read()).hexdigest() != os.environ['REAL_COMPANION_SHA']:
        sys.exit('test install: companion is not the verified Linux vmctl')
    with open(dst, 'x') as f:
        f.write('#!/bin/sh\necho "$1 $2" >> "%s.companion"\nexec %s "$@"\n' % (os.environ['FAKE_LOG'], os.environ['MAC_VMCTL']))
else:
    shutil.copyfile(src, dst)
if mode is not None:
    os.chmod(dst, mode)
'''


def protected_ancestry(path):
    """vmctl `release extract` refuses a destination with a group/world-writable or foreign-owned ancestor."""
    path = Path(os.path.realpath(str(path)))
    for p in [path] + list(path.parents):
        st = os.stat(str(p))
        if st.st_mode & 0o022 or st.st_uid not in (0, os.geteuid()):
            return str(p)
    return None


@unittest.skipUnless(HAVE_W1, 'the W1 release builds of 2026-11-21 are not on this machine')
class RealW1Releases(Relocated):
    """The real W1 releases A and B (copies; the W1 directories are only read)."""

    def setUp(self):
        super().setUp()
        bad = protected_ancestry(self.root)
        if bad:
            self.skipTest('TMPDIR ancestor %s is group/world-writable; vmctl release extract refuses it' % bad)
        self.openssl = self.write(self.bin / 'test-openssl', ED25519_OPENSSL, 0o755)
        self.write(self.bin / 'install', COMPANION_INSTALL, 0o755)

    @staticmethod
    def base(r, ver=None):
        return r['dir'] / 'build-a' / ('agents-cloud-%s-linux-amd64' % (ver or r['ver']))

    def vmctl(self, r, op, ver, dest=None):
        b = self.base(r)
        args = [str(MAC_VMCTL), 'release', op, '--manifest', str(b) + '.manifest.json', '--signature',
                str(b) + '.manifest.sig', '--archive', str(b) + '.tar.gz', '--trusted-key',
                str(r['dir'] / 'release-signing-test.pub.pem'), '--version', ver, '--os', 'linux', '--arch', 'amd64']
        if dest:
            args += ['--destination', str(dest)]
        return subprocess.run(args, capture_output=True, text=True, timeout=60)

    def test_w1_builds_are_unchanged(self):
        self.assertEqual(sha(MAC_VMCTL), MAC_VMCTL_SHA)
        for name, r in W1.items():
            b = str(self.base(r))
            got = {'archive': sha(b + '.tar.gz'), 'manifest': sha(b + '.manifest.json'), 'sig': sha(b + '.manifest.sig'),
                   'companion': sha(b + '.vmctl'), 'key': sha(r['dir'] / 'release-signing-test.pub.pem')}
            self.assertEqual(got, {k: r[k] for k in got}, name)
            manifest = json.loads(Path(b + '.manifest.json').read_text())
            self.assertEqual((manifest['version'], manifest['source_commit']), (r['ver'], r['rev']), name)

    def test_mac_vmctl_m5_accepts_and_m3_refuses(self):
        for name, r in W1.items():
            ok = self.vmctl(r, 'verify', r['ver'])
            self.assertEqual(ok.returncode, 0, (name, ok.stderr))
            receipt = json.loads(ok.stdout)
            self.assertEqual((receipt['operation'], receipt['manifest']['source_commit'], receipt['manifest']['archive']['sha256']),
                             ('verify', r['rev'], r['archive']), name)
            for wrong in ('v0.0.0-lab+m3.' + r['rel'], 'v0.0.0-lab+other'):
                refused = self.vmctl(r, 'verify', wrong)
                self.assertEqual((refused.returncode, refused.stdout), (1, ''), (name, wrong))
                self.assertIn('invalid release artifact', refused.stderr, (name, wrong))
        # Each key verifies only its own release.
        a, b = W1['A'], W1['B']
        cross = subprocess.run([str(MAC_VMCTL), 'release', 'verify', '--manifest', str(self.base(a)) + '.manifest.json',
                                '--signature', str(self.base(a)) + '.manifest.sig', '--archive', str(self.base(a)) + '.tar.gz',
                                '--trusted-key', str(b['dir'] / 'release-signing-test.pub.pem'), '--version', a['ver'],
                                '--os', 'linux', '--arch', 'amd64'], capture_output=True, text=True, timeout=60)
        self.assertEqual(cross.returncode, 1)

    def test_test_openssl_is_a_real_ed25519_verifier(self):
        work = Path(self.tmp.name)
        # RFC 8032 section 7.1, TEST 1 (empty message).
        pub = bytes.fromhex('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a')
        sig = bytes.fromhex('e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46b'
                            'd25bf5f0595bbe24655141438e7a100b')
        pem = '-----BEGIN PUBLIC KEY-----\n%s\n-----END PUBLIC KEY-----\n' % base64.b64encode(
            bytes.fromhex('302a300506032b6570032100') + pub).decode()
        cases = [(pem, b'', sig, 0), (pem, b'x', sig, 1), (pem, b'', sig[:63] + bytes([sig[63] ^ 1]), 1)]
        # The real W1 signatures: over the domain-separated manifest (scripts/release/verify-bootstrap.py DOMAIN).
        domain = re.search(rb"^DOMAIN = (b'[^'\n]+')$", (ROOT / 'scripts/release/verify-bootstrap.py').read_bytes(), re.M)
        self.assertIsNotNone(domain)
        domain = eval(domain.group(1), {'__builtins__': {}})  # a bytes literal
        for r in W1.values():
            key = (r['dir'] / 'release-signing-test.pub.pem').read_text()
            manifest = Path(str(self.base(r)) + '.manifest.json').read_bytes()
            real = Path(str(self.base(r)) + '.manifest.sig').read_bytes()
            cases += [(key, domain + manifest, real, 0), (key, domain + manifest + b' ', real, 1), (key, manifest, real, 1)]
        other = (W1['B']['dir'] / 'release-signing-test.pub.pem').read_text()
        cases.append((other, domain + Path(str(self.base(W1['A'])) + '.manifest.json').read_bytes(),
                      Path(str(self.base(W1['A'])) + '.manifest.sig').read_bytes(), 1))
        for i, (key, msg, signature, want) in enumerate(cases):
            for name, data in (('k.pem', key.encode()), ('m', msg), ('s', signature)):
                (work / name).write_bytes(data)
            result = subprocess.run([str(self.openssl), 'pkeyutl', '-verify', '-pubin', '-inkey', str(work / 'k.pem'), '-rawin',
                                     '-in', str(work / 'm'), '-sigfile', str(work / 's')], capture_output=True, timeout=60)
            self.assertEqual(result.returncode, want, (i, result.stdout, result.stderr))

    def stage(self, r, upload_ver=None):
        """Copy release r into a fresh relocated stage, named for upload_ver (default: its own version)."""
        t = self.at('/opt/agents-cloud-lab/release-m3-%s-%s' % (r['rel'], W1_DAY))
        for d in ('dist', 'trust', 'tools'):
            (t / d).mkdir(parents=True)
        os.chmod(str(t), 0o700)
        name = 'agents-cloud-%s-linux-amd64' % (upload_ver or r['ver'])
        for suffix in ('tar.gz', 'manifest.json', 'manifest.sig', 'vmctl'):
            shutil.copyfile(str(self.base(r)) + '.' + suffix, str(t / 'dist' / (name + '.' + suffix)))
        shutil.copyfile(str(r['dir'] / 'release-signing-test.pub.pem'), str(t / 'trust/release-signing-test.pub.pem'))
        shutil.copyfile(str(ROOT / 'scripts/release/verify-bootstrap.py'), str(t / 'tools/verify-bootstrap.py'))
        return t

    def payload(self, r, ver):
        values = {'REL': r['rel'], 'DAY': W1_DAY, 'VER': ver, 'ARCHIVE_SHA': r['archive'], 'MANIFEST_SHA': r['manifest'],
                  'SIG_SHA': r['sig'], 'COMPANION_SHA': r['companion'], 'KEY_SHA': r['key']}
        pins = [('--openssl /usr/bin/openssl', '--openssl %s' % self.openssl)]
        return self.send(PAYLOAD, values, pins=pins, REAL_COMPANION_SHA=r['companion'], MAC_VMCTL=str(MAC_VMCTL))

    def companion_calls(self):
        p = Path(str(self.log) + '.companion')
        return p.read_text().splitlines() if p.exists() else []

    def test_payload_m5_accepts_each_real_release(self):
        admission = text('scripts/lab/m5_lab02/minimal-admission.sh')
        handoff = text('scripts/lab/m5_lab02/handoff-stage.sh')
        for name, r in W1.items():
            with self.subTest(release=name):
                t = self.stage(r)
                result = self.payload(r, r['ver'])
                out = result.stdout
                self.assertEqual(result.returncode, 0, out + result.stderr)
                self.assertEqual(out.count(': OK\n'), 6, out)
                self.assertIn('bootstrap_verified_companion %s\n' % r['companion'], out)
                self.assertIn('refused_as_expected v0.0.0-lab+other\n', out)
                self.assertIn('refused_as_expected v0.0.0-lab+m3.%s\n' % r['rel'], out)
                self.assertIn('verify %s %s\n' % (r['rev'], r['archive']), out)
                self.assertTrue(out.endswith('release_verified_and_extracted\n'), out[-300:])
                receipt = json.loads((t / 'bootstrap-receipt.json').read_text())
                self.assertEqual((receipt['verified'], receipt['executed'], receipt['version']), (True, False, r['ver']))
                # Every extracted file equals the signed manifest, and B.3 / H find what they read.
                manifest = json.loads(Path(str(self.base(r)) + '.manifest.json').read_text())
                for entry in manifest['files']:
                    self.assertEqual(sha(t / 'extracted' / entry['path']), entry['sha256'], entry['path'])
                    if entry['path'].startswith(('bin/', 'share/')):
                        self.assertIn('%s  %s\n' % (entry['sha256'], entry['path']), out)
                self.assertEqual(sha(t / 'extracted/bin/node-agent'), r['node_agent'])
                admitted = re.search(r'^R=(\S+)$', admission, re.M).group(1).replace('$REL', r['rel']).replace('$DAY', W1_DAY)
                self.assertEqual(sha(self.at(admitted) / 'bin/guest-agent'), AGENT)
                target = re.search(r'^TGT=(\S+)$', handoff, re.M).group(1)
                target = target.replace('$REL_T', r['rel']).replace('$DAY_T', W1_DAY)
                self.assertEqual(sha(self.at(target)), r['node_agent'])
                self.assertEqual([c for c in self.companion_calls()][-2:], ['release verify', 'release extract'])
                # The rerun is refused.
                self.assertIn('already exists', self.payload(r, r['ver']).stdout)

    def test_payload_m3_string_refuses_each_real_m5_release(self):
        for name, r in W1.items():
            with self.subTest(release=name):
                # As uploaded (m5 names): the allowlist refuses before any change.
                t = self.stage(r)
                archive = t / 'dist' / ('agents-cloud-%s-linux-amd64.tar.gz' % r['ver'])
                before = self.mode(archive)
                result = self.payload(r, 'v0.0.0-lab+m3.' + r['rel'])
                self.assert_refused(result, 'unexpected file dist/agents-cloud-%s-linux-amd64.' % r['ver'])
                self.assertEqual(self.mode(archive), before)
                self.assertNotEqual(before, 0o400)
                shutil.rmtree(str(t))
                # Renamed to the m3 names: the hashes pass, and the real bootstrap refuses the signed version.
                m3 = 'v0.0.0-lab+m3.' + r['rel']
                t = self.stage(r, upload_ver=m3)
                result = self.payload(r, m3)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertEqual(result.stdout.count(': OK\n'), 6, result.stdout)
                self.assertIn('Release bootstrap verification failed; no artifact executed.', result.stderr)
                self.assertNotIn('bootstrap_verified_companion', result.stdout)
                self.assertFalse((t / 'tools/vmctl-companion').exists())
                self.assertFalse((t / 'extracted').exists())
                shutil.rmtree(str(t))
        self.assertEqual(self.companion_calls(), [])


if __name__ == '__main__':
    unittest.main()
