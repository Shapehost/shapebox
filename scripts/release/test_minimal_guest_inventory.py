import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import minimal_guest_inventory as m

EVIDENCE = Path(__file__).resolve().parents[2] / 'docs/reports/evidence'
BUILDS = EVIDENCE / 'desktop-rebuild-2026-12-13'
TABLE = EVIDENCE / 'm3-owned-guest-pty/images/candidate-HyMlpykt'
LAB = Path(__file__).resolve().parents[1] / 'lab'
FIRST = BUILDS / 'check-m.txt', '5e1cb9f9a7ae252a401f28697cbb9ca929869976895eaf9041b60bf2b6650559'
SECOND = BUILDS / 'check-n.txt', '2199ad07869dbf9d39b3692b7e1ce9beeeb53c0d660842fefbdd156e1698985f'
REBUILD = EVIDENCE / 'desktop-rebuild-2026-12-14'
M = REBUILD / 'check-m.txt', 'cba6a0c73bb4faff950eaccf2cb2bf99e32644d65bbd0f36325d0757b8c6f4da'
N = REBUILD / 'check-n.txt', '06e5e4ef8ba345fc45d8603cc092bf459612c4c333baecc2ecb26dd2415c406f'


class MinimalInventory(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_published_only(self):
        result = m.compare(FIRST, SECOND)
        self.assertFalse(result['package_records_checked'])
        self.assertFalse(result['disk_bytes_verified'])
        self.assertNotIn('packages', result)
        self.assertEqual(result['builds'][0]['root.ext4'], '0a240a18817227aac515e04b95462935bfdbfdb55fecae844c1702967ced1323')
        with self.assertRaises(ValueError):
            m.compare(FIRST, SECOND, [TABLE, TABLE])

    def test_rebuild_receipts_do_not_identify_packages(self):
        result = m.compare(M, N)
        self.assertEqual(result['builds'][0]['root.ext4'], '2adf1851c23723c3d39c4d7429ae4bedc9381e819d55304b3d27a4d45112f533')
        self.assertFalse(result['package_records_checked'])
        self.assertNotIn('packages', result)
        with self.assertRaisesRegex(ValueError, 'different disk hashes'):
            m.compare(FIRST, N)
        with self.assertRaisesRegex(ValueError, 'retained digest mismatch'):
            m.compare(M, N, [TABLE, TABLE])
        with self.assertRaisesRegex(ValueError, 'SPDX requires retained package records'):
            m.spdx(result)

    def test_retained_rebuild_spdx(self):
        dirs = [REBUILD / 'm', REBUILD / 'n']
        result = m.compare(M, N, dirs)
        self.assertTrue(result['package_records_checked'])
        self.assertEqual(len(result['packages']), 126)
        self.assertEqual(result['shared']['guest-agent'],
                         '7d3f8e199ec88a0e4747c773a1ff62269bfc0c35c0fd8ee10ecf21c3ed3580e2')
        command = [sys.executable, '-I', '-B', m.__file__, M[0], N[0], '--pins', M[1], N[1], '--spdx']
        for extra in ([], ['--records', *reversed(dirs)]):
            rejected = subprocess.run(command + extra, capture_output=True, timeout=10)
            self.assertNotEqual(rejected.returncode, 0)
            self.assertFalse(rejected.stdout)
        raw = subprocess.check_output(command + ['--records', *dirs], timeout=10)
        self.assertEqual(raw, (EVIDENCE / 'rel12-minimal-5c2bfd537-2026-12-14.spdx.json').read_bytes())
        doc = json.loads(raw)
        root, = doc['documentDescribes']
        packages = {p['SPDXID']: p for p in doc['packages']}
        self.assertEqual(len(packages), 129)
        self.assertEqual(len(packages), len(doc['packages']))
        self.assertEqual(packages[root]['checksums'][0]['checksumValue'], result['shared']['root.ext4'])
        self.assertCountEqual([r['relatedSpdxElement'] for r in doc['relationships']
                               if r['relationshipType'] == 'CONTAINS' and r['spdxElementId'] == root],
                              set(packages) - {root})
        dpkg = [p for key, p in packages.items() if key.startswith('SPDXRef-deb-')]
        self.assertEqual(sum('explicit builder pin' in p['sourceInfo'] for p in dpkg), 9)
        self.assertEqual(sum('archive SHA256' in p['sourceInfo'] for p in dpkg), 40)
        self.assertTrue(all('checksums' not in p for p in dpkg))

    def test_fixed_inputs_match_verifier(self):
        verifier = (LAB / 'm5_lab02/minimal-verify.sh').read_text().splitlines()
        for field, name in [('BUILDER_SHA', 'build-script.sh'), ('NORMALIZER_SHA', 'normalize-linux-ext4.py'),
                            ('BUSYBOX_SHA', 'busybox')]:
            self.assertIn(field + '=' + m.FIXED[name], verifier)
        keys = m.network_keys()
        self.assertEqual(len(keys), 4)
        self.assertEqual(sum(name.endswith('/network-rebind-profile.json') for name in keys), 1)
        self.assertIn('SNAPSHOT_PINS_SHA=' + m.sha((LAB / 'linux_snapshot_pins.json').read_bytes()), verifier)

    def test_changed_incomplete_or_duplicate_verifier(self):
        with self.assertRaises(ValueError):
            m.compare(FIRST, FIRST)
        with self.assertRaises(ValueError):
            m.compare(FIRST, (SECOND[0], FIRST[1]))
        raw = FIRST[0].read_bytes()
        for bad in (raw.replace(b'check_ok manifest\n', b''), raw.replace(b'OK\n', b'FAILED\n'),
                    raw + b'\n', raw.replace(b'0a240a18', b'aaaaaaaa'), raw.replace(b'  data.ext4', b'  root.ext4')):
            path = self.root / 'bad'
            path.write_bytes(bad)
            with self.assertRaises(ValueError):
                m.compare((path, m.sha(bad)), SECOND)

    def fixture(self, label, record, change=None, apt=None):
        # Synthetic binding only. The archived November table is test input.
        folder = self.root / label
        folder.mkdir()
        pins = m.verifier(record[0].read_bytes(), record[1])
        sums = m.checksums((TABLE / 'SHA256SUMS').read_bytes())
        sums.update({key: pins[key] for key in m.DISKS})
        sums['build-script.sh'] = m.sha((LAB / 'build-linux-rootfs.sh').read_bytes())
        sums['normalize-linux-ext4.py'] = m.sha((LAB / 'normalize-linux-ext4.py').read_bytes())
        sums['root.ext4.normalization.json'] = m.sha(label.encode())
        sums['network-tool-versions.txt'] = m.sha(b'tools')
        for key in m.FILES:
            raw = apt if key == 'apt-inputs.sha256' and apt is not None else (TABLE / key).read_bytes()
            (folder / key).write_bytes(raw)
            sums[key] = m.sha(raw)
        inputs = {key: sums[key] for key in json.loads((TABLE / 'build-manifest.json').read_bytes())['inputs']}
        inputs['network-tool-versions.txt'] = sums['network-tool-versions.txt']
        for key in sorted(m.network_keys()):
            inputs[key] = m.sha(key.encode())
        manifest = dict(m.PROFILE, inputs=inputs)
        if change:
            change(sums, manifest)
        for key, raw in [('SHA256SUMS', ''.join(f'{v}  {k}\n' for k, v in sums.items()).encode()),
                         ('build-manifest.json', json.dumps(manifest, indent=2).encode())]:
            (folder / key).write_bytes(raw)
            pins[key] = m.sha(raw)
        raw = record[0].read_bytes()
        for key, original in m.verifier(raw, record[1]).items():
            raw = raw.replace(original.encode(), pins[key].encode())
        path = self.root / (label + '.txt')
        path.write_bytes(raw)
        return path, m.sha(raw)

    def test_matching_invalid_records_refused(self):
        apt = (TABLE / 'apt-inputs.sha256').read_bytes()

        def stale(sums, doc):
            sums['build-script.sh'] = doc['inputs']['build-script.sh'] = '1' * 64

        def omitted(sums, doc):
            doc['inputs'].pop('network-profile:etc/resolv.conf')

        for i, (change, metadata) in enumerate((
                (stale, apt), (omitted, apt),
                (None, b''.join(line for line in apt.splitlines(True) if b'_InRelease' not in line)),
                (None, apt.replace(b'cdb2f31d', b'00000000')))):
            left, right = str(i) + 'a', str(i) + 'b'
            a = self.fixture(left, FIRST, change, metadata)
            b = self.fixture(right, SECOND, change, metadata)
            with self.subTest(case=i), self.assertRaises(ValueError):
                m.compare(a, b, [self.root / left, self.root / right])

    def test_complete_then_missing_or_changed(self):
        a, b = self.fixture('a', FIRST), self.fixture('b', SECOND)
        dirs = [self.root / 'a', self.root / 'b']
        result = m.compare(a, b, dirs)
        self.assertTrue(result['package_records_checked'])
        self.assertEqual(len(result['packages']), 126)
        self.assertEqual(sum(row['requested'] for row in result['packages']), 9)
        self.assertFalse(result['signed'])
        path = dirs[1] / 'packages.tsv'
        path.write_bytes(path.read_bytes() + b'\n')
        with self.assertRaises(ValueError):
            m.compare(a, b, dirs)
        path.unlink()
        path.symlink_to(dirs[0] / 'packages.tsv')
        with self.assertRaises(OSError):
            m.compare(a, b, dirs)

    def test_rebound_inconsistent_records(self):
        def renamed_profile(sums, doc):
            inputs = doc['inputs']
            archived = next(k for k in inputs if k.endswith('/network-rebind-profile.json'))
            inputs['network-profile:etc/shapebox/network-rebind-profile.json'] = inputs.pop(archived)

        a = self.fixture('a', FIRST)
        for label, change in (
                ('b', lambda sums, doc: sums.update({'data.ext4': '1' * 64})),
                ('c', lambda sums, doc: doc.update(qualified=True)),
                ('d', lambda sums, doc: doc['inputs'].update({'packages.tsv': '2' * 64})),
                ('e', lambda sums, doc: (sums.update(busybox='3' * 64), doc['inputs'].update(busybox='3' * 64))),
                ('f', lambda sums, doc: doc['inputs'].update({'network-profile:etc/resolv.conf': '3' * 64})),
                ('g', lambda sums, doc: doc['inputs'].update({'data.ext4.normalization.json': '1' * 64})),
                ('h', renamed_profile)):
            b = self.fixture(label, SECOND, change)
            with self.subTest(label=label), self.assertRaises(ValueError):
                m.compare(a, b, [self.root / 'a', self.root / label])


if __name__ == '__main__':
    unittest.main()
