"""Tests for the B.2 manifest comparison scripts/lab/m5_manifest_compare.py (gap G11a).

Run from the repository root under the Mac interpreter (/usr/bin/python3 3.9):
  /usr/bin/python3 -I -B -m unittest discover -s scripts/lab -p test_m5_manifest_compare.py

The script is byte-equal to the listing that W1 (2026-11-21) extracted from the
runbook and ran (SHA-256 ae2a82ed...), so W1's recorded `manifest-cmp.txt` is
output of these exact bytes. These tests prove:

- on the two real W1 release builds (read only), it reproduces W1's output byte
  for byte: `manifest_cmp=0`, the exact seven differing files, every
  supply-chain file `normalized_equal`, and the two helper hashes;
- on fixtures derived from those builds (the real manifests, and archives that
  hold the real supply-chain members), the unchanged pair still passes, and
  each defect is refused with exit 1: an extra differing file (by hash, size,
  mode, or a file only one release has), a changed guest agent, a supply-chain
  difference the normalization cannot remove, equal helpers, and a missing
  input.
"""
import copy
import hashlib
import io
import json
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

LAB = Path(__file__).resolve().parent
ROOT = LAB.parents[1]
SCRIPT = LAB / 'm5_manifest_compare.py'
W1_LISTING_SHA = 'ae2a82ed9deda17d38ba6435fb033620a7b20a662c12d0eabebe6d03cc9fb65a'
W1_OUTPUT_SHA = 'd2edcbef051f3309c5c68c8f04bd0d95a5f0f81155fe92c369418627dbca13ae'
TOOLS = Path.home() / '.local/share/agents-cloud-tools'
W1_EVIDENCE = TOOLS / 'm5-lab02-w1-20261121-mac'
RA, RB = TOOLS / 'm3-release-188b31a0-20261121', TOOLS / 'm3-release-da882443-20261121'
VA, VB = 'v0.0.0-lab+m5.188b31a0', 'v0.0.0-lab+m5.da882443'
HELPER_A = 'd9784ab021194f6563b5597d3b3e303368259e714e4482d31ea629a258912a8b'
HELPER_B = 'b2aab4a4ea0c082f595275adee928d16d6176ebe6c9af66008fadbf181b0f4b9'
NAMES = ('control-plane', 'control-plane-recovery', 'guest-agent', 'node-agent', 'vmctl')
SUPPLY = sorted({'THIRD_PARTY_NOTICES'} | {'sbom/%s.spdx.json' % n for n in NAMES})
DIFFERS = sorted(SUPPLY + ['bin/node-agent'])
# W1's manifest-cmp.txt (docs/reports/m5-lab02-w1-2026-11-21.md), verbatim.
W1_OUTPUT = ("differs ['THIRD_PARTY_NOTICES', 'bin/node-agent', 'sbom/control-plane-recovery.spdx.json', "
             "'sbom/control-plane.spdx.json', 'sbom/guest-agent.spdx.json', 'sbom/node-agent.spdx.json', "
             "'sbom/vmctl.spdx.json']\n"
             + ''.join('%s normalized_equal\n' % p for p in SUPPLY)
             + 'helper_a %s\nhelper_b %s\n' % (HELPER_A, HELPER_B))
HAVE_W1 = (RA / 'build-a').is_dir() and (RB / 'build-a').is_dir()


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run(da, db, va=VA, vb=VB):
    return subprocess.run(['/usr/bin/python3', '-I', str(SCRIPT), str(da), str(db), va, vb],
                          capture_output=True, text=True, timeout=120)


class Bytes(unittest.TestCase):
    def test_script_is_the_listing_w1_ran(self):
        self.assertEqual(sha(SCRIPT), W1_LISTING_SHA)
        self.assertEqual(hashlib.sha256(W1_OUTPUT.encode()).hexdigest(), W1_OUTPUT_SHA)

    @unittest.skipUnless((W1_EVIDENCE / 'manifest-cmp.py').is_file(), 'W1 evidence directory not on this machine')
    def test_script_equals_w1_evidence_copy(self):
        self.assertEqual(SCRIPT.read_bytes(), (W1_EVIDENCE / 'manifest-cmp.py').read_bytes())
        self.assertEqual((W1_EVIDENCE / 'manifest-cmp.txt').read_text(), W1_OUTPUT)


@unittest.skipUnless(HAVE_W1, 'the W1 release builds of 2026-11-21 are not on this machine')
class RealW1Builds(unittest.TestCase):
    def test_reproduces_w1(self):
        result = run(RA / 'build-a', RB / 'build-a')
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, W1_OUTPUT, ''))

    def test_swapped_or_same_release_is_refused(self):
        # B against A: the same sets differ, but helper_a/helper_b swap; the check is symmetric and passes.
        swapped = run(RB / 'build-a', RA / 'build-a', VB, VA)
        self.assertEqual(swapped.returncode, 0, swapped.stdout)
        self.assertIn('helper_a %s\nhelper_b %s\n' % (HELPER_B, HELPER_A), swapped.stdout)
        # A against itself: nothing differs, so the exact differing set and distinct helpers fail.
        same = run(RA / 'build-a', RA / 'build-a', VA, VA)
        self.assertEqual(same.returncode, 1, same.stdout)
        self.assertIn('differs []\n', same.stdout)
        # A version that names no file: refused (an exception exits 1).
        wrong = run(RA / 'build-a', RB / 'build-a', VA, 'v0.0.0-lab+m3.da882443')
        self.assertEqual(wrong.returncode, 1)
        self.assertIn('FileNotFoundError', wrong.stderr)


@unittest.skipUnless(HAVE_W1, 'the W1 release builds of 2026-11-21 are not on this machine')
class DerivedFixtures(unittest.TestCase):
    """Real manifests and real supply-chain members; each test changes one thing in release B."""

    @classmethod
    def setUpClass(cls):
        cls.real = {}
        for key, d, v in (('a', RA, VA), ('b', RB, VB)):
            base = d / 'build-a' / ('agents-cloud-%s-linux-amd64' % v)
            manifest = json.loads(Path(str(base) + '.manifest.json').read_text())
            with tarfile.open(str(base) + '.tar.gz') as t:
                members = {p: t.extractfile(p).read() for p in SUPPLY}
            cls.real[key] = (v, manifest, members)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.a, self.b = self.root / 'a', self.root / 'b'
        self.va, self.ma, self.ta = copy.deepcopy(self.real['a'])
        self.vb, self.mb, self.tb = copy.deepcopy(self.real['b'])

    def tearDown(self):
        self.tmp.cleanup()

    @staticmethod
    def write(d, v, manifest, members):
        if d.exists():
            shutil.rmtree(str(d))
        d.mkdir()
        base = d / ('agents-cloud-%s-linux-amd64' % v)
        Path(str(base) + '.manifest.json').write_text(json.dumps(manifest))
        with tarfile.open(str(base) + '.tar.gz', 'w:gz') as t:
            for name, data in sorted(members.items()):
                info = tarfile.TarInfo(name)
                info.size, info.mode = len(data), 0o644
                t.addfile(info, io.BytesIO(data))

    def compare(self):
        self.write(self.a, self.va, self.ma, self.ta)
        self.write(self.b, self.vb, self.mb, self.tb)
        return run(self.a, self.b, self.va, self.vb)

    def entry(self, manifest, path):
        found = [f for f in manifest['files'] if f['path'] == path]
        self.assertEqual(len(found), 1, path)
        return found[0]

    def refused(self, marker=None):
        result = self.compare()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        if marker:
            self.assertIn(marker, result.stdout + result.stderr)
        return result

    def test_unchanged_fixture_passes_as_w1(self):
        result = self.compare()
        self.assertEqual((result.returncode, result.stdout), (0, W1_OUTPUT))

    def test_extra_differing_file_is_refused(self):
        for path, field, value in (('bin/control-plane', 'sha256', '0' * 64), ('bin/vmctl', 'size', 1),
                                   ('share/systemd/agents-cloud-control-plane.service', 'mode', 0o644 | 0o111),
                                   ('share/sysusers.d/agents-cloud-control-plane.conf', 'sha256', 'f' * 64)):
            with self.subTest(path=path, field=field):
                self.mb = copy.deepcopy(self.real['b'][1])
                self.entry(self.mb, path)[field] = value
                result = self.refused()
                self.assertIn("'%s'" % path, result.stdout.splitlines()[0])
        # A file only release B has.
        self.mb = copy.deepcopy(self.real['b'][1])
        self.mb['files'].append({'path': 'bin/extra', 'size': 1, 'sha256': '1' * 64, 'mode': 0o755})
        self.assertIn("'bin/extra'", self.refused().stdout)
        # A file only release A has.
        self.mb = copy.deepcopy(self.real['b'][1])
        self.mb['files'] = [f for f in self.mb['files'] if f['path'] != 'bin/control-plane-recovery']
        self.assertIn("'bin/control-plane-recovery'", self.refused().stdout)

    def test_changed_guest_agent_is_refused(self):
        self.entry(self.mb, 'bin/guest-agent')['sha256'] = '5' * 64
        result = self.refused()
        self.assertIn("'bin/guest-agent'", result.stdout.splitlines()[0])
        # Also when its SBOM carries the new hash consistently: normalization removes only the node-agent hash.
        old = self.entry(self.ma, 'bin/guest-agent')['sha256']
        self.tb['sbom/guest-agent.spdx.json'] = self.tb['sbom/guest-agent.spdx.json'].replace(old.encode(), b'5' * 64)
        result = self.refused('sbom/guest-agent.spdx.json DIFFERS')
        self.assertIn("'bin/guest-agent'", result.stdout.splitlines()[0])

    def test_non_normalizable_supply_chain_difference_is_refused(self):
        for path in SUPPLY:
            with self.subTest(path=path):
                self.tb = copy.deepcopy(self.real['b'][2])
                data = self.tb[path]
                if path.endswith('.json'):
                    doc = json.loads(data)
                    doc['name'] = doc.get('name', '') + '-changed'
                    self.tb[path] = json.dumps(doc).encode()
                else:
                    self.tb[path] = data + b'\nextra line\n'
                result = self.refused('%s DIFFERS' % path)
                self.assertEqual(result.stdout.splitlines()[0], 'differs %s' % DIFFERS)
        # REV_T's short form alone, outside the version string, is not normalized.
        self.tb = copy.deepcopy(self.real['b'][2])
        path = 'sbom/vmctl.spdx.json'
        doc = json.loads(self.tb[path])
        doc['comment'] = 'built from da882443'
        self.tb[path] = json.dumps(doc).encode()
        doc_a = json.loads(self.ta[path])
        doc_a['comment'] = 'built from 188b31a0'
        self.ta[path] = json.dumps(doc_a).encode()
        self.refused('%s DIFFERS' % path)

    def test_equal_helpers_are_refused(self):
        b = self.entry(self.mb, 'bin/node-agent')
        a = self.entry(self.ma, 'bin/node-agent')
        b['sha256'], b['size'] = a['sha256'], a['size']
        result = self.refused()
        self.assertIn('helper_a %s\nhelper_b %s\n' % (HELPER_A, HELPER_A), result.stdout)

    def test_equal_helper_hashes_are_refused_even_when_the_entry_differs(self):
        # B's node-agent has A's hash and size but another mode, and B's supply-chain files name A's
        # hash and size: the differing set is exact and every file normalizes, so only the distinct
        # helper check (na[0] != nb[0]) refuses.
        b = self.entry(self.mb, 'bin/node-agent')
        a = self.entry(self.ma, 'bin/node-agent')
        for path in SUPPLY:
            self.tb[path] = (self.tb[path].replace(b['sha256'].encode(), a['sha256'].encode())
                             .replace(b'Shipped binary, %d bytes' % b['size'], b'Shipped binary, %d bytes' % a['size']))
        b['sha256'], b['size'], b['mode'] = a['sha256'], a['size'], a['mode'] | 0o20
        result = self.refused()
        self.assertEqual(result.stdout.splitlines()[0], 'differs %s' % DIFFERS)
        self.assertEqual(result.stdout.count(' normalized_equal\n'), len(SUPPLY), result.stdout)
        self.assertIn('helper_a %s\nhelper_b %s\n' % (HELPER_A, HELPER_A), result.stdout)

    def test_missing_input_is_refused(self):
        del self.tb['sbom/node-agent.spdx.json']
        self.refused('KeyError')
        self.tb = copy.deepcopy(self.real['b'][2])
        self.mb['files'] = [f for f in self.mb['files'] if f['path'] != 'bin/node-agent']
        self.refused('KeyError')
        self.mb = copy.deepcopy(self.real['b'][1])
        self.write(self.a, self.va, self.ma, self.ta)
        self.write(self.b, self.vb, self.mb, self.tb)
        short = subprocess.run(['/usr/bin/python3', '-I', str(SCRIPT), str(self.a), str(self.b), self.va],
                               capture_output=True, text=True, timeout=60)
        self.assertEqual(short.returncode, 1)  # too few arguments
        self.assertIn('ValueError', short.stderr)
        self.assertEqual(short.stdout, '')


if __name__ == '__main__':
    unittest.main()
