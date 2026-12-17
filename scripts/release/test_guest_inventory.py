"""Run with python3 -I -B scripts/release/test_guest_inventory.py."""
from copy import deepcopy
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import guest_inventory as inv
import guest_spdx

ROOT = HERE.parents[1]
EVIDENCE = ROOT / 'docs/reports/evidence'
M3 = EVIDENCE / 'm3-owned-guest-pty'
CANDIDATE = M3 / 'images/candidate-HyMlpykt'
RUN = M3 / 'service-split-939e8ab6f236.json'
KERNEL = ROOT / 'scripts/lab/artifacts.json'
VMM = EVIDENCE / 'fresh-m0-lab-02/firecracker.json'


class Inventory(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def cli(self, candidate=CANDIDATE, run=RUN, kernel=KERNEL, vmm=VMM):
        return subprocess.run([sys.executable, '-I', '-B', HERE / 'guest_inventory.py',
                               candidate, run, kernel, vmm], capture_output=True, timeout=10)

    def test_companion_keeps_disk_pairs_and_historical_runtime_separate(self):
        raw = subprocess.check_output([sys.executable, '-I', '-B', HERE / 'guest_spdx.py',
                                       '--companion', EVIDENCE], timeout=10)
        doc = json.loads(raw)
        self.assertEqual(doc, guest_spdx.companion(EVIDENCE))
        self.assertEqual(doc['spdxVersion'], 'SPDX-2.3')
        self.assertNotIn('relationships', doc)
        self.assertIn('Unsigned', doc['comment'])
        self.assertCountEqual(doc['documentDescribes'], [p['SPDXID'] for p in doc['packages']])
        parts = {p['name']: p for p in doc['packages']}
        self.assertEqual(len(parts), 7)
        for template, data in [('minimal', '93016547743b9765a209c4634e29a80074b6d842d4a900d41fe0599d337aef17'),
                               ('desktop', '543a7a2d4a43a49f40257e9f8c425b07447d27be1f0e7222777dfddb7e69f828')]:
            prior = inv.decode((EVIDENCE / ('rel12-' + template + '-5c2bfd537-2026-12-14.spdx.json')).read_bytes())
            root = prior['packages'][0]
            self.assertEqual(parts[root['name']]['checksums'], root['checksums'])
            disk = parts['linux-' + template + '-data.ext4']
            self.assertEqual(disk['checksums'], [dict(algorithm='SHA256', checksumValue=data)])
            self.assertEqual(disk['sourceInfo'], parts[root['name']]['sourceInfo'])
        runtime = inv.inventory(CANDIDATE, RUN, KERNEL, VMM)['runtime']
        for name, row in runtime.items():
            self.assertIn('November', parts[name]['sourceInfo'])
            self.assertEqual(parts[name]['checksums'], [dict(algorithm='SHA256', checksumValue=row['sha256'])])
            self.assertEqual(parts[name]['versionInfo'], row['version'])

    def test_companion_rejects_replaced_records_without_partial_output(self):
        builds = Path('desktop-rebuild-2026-12-14')
        (self.root / builds).mkdir()
        paths = [builds / ('check-' + x + '.txt') for x in 'abmn']
        paths.append(Path('rel12-guest-inventory-2026-12-14.json'))
        for path in paths:
            shutil.copyfile(EVIDENCE / path, self.root / path)
        self.assertEqual(guest_spdx.companion(self.root), guest_spdx.companion(EVIDENCE))
        for path in paths:
            with self.subTest(path=path):
                (self.root / path).write_bytes((EVIDENCE / path).read_bytes() + b' ')
                result = subprocess.run([sys.executable, '-I', '-B', HERE / 'guest_spdx.py',
                                         '--companion', self.root], capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, b'')
                shutil.copyfile(EVIDENCE / path, self.root / path)

    def test_runtime_checks_all_four_files_and_both_image_documents(self):
        self.check_runtime_files(False)

    def test_rebuild_runtime_checks_all_four_files_and_both_image_documents(self):
        self.check_runtime_files(True)

    def check_runtime_files(self, rebuild):
        # Pin small synthetic files instead of shipping binaries to CI.
        revision, day, _, _ = guest_spdx.selection(rebuild)
        builds = 'desktop-rebuild-' + day
        suffix = f'-{revision}-{day}.spdx.json'
        (self.root / builds).mkdir()
        for label in 'abmn':
            relative = Path(builds) / ('check-' + label + '.txt')
            shutil.copyfile(EVIDENCE / relative, self.root / relative)
        runtime = 'rel12-guest-inventory-2026-12-14.json'
        record = inv.decode((EVIDENCE / runtime).read_bytes())
        for name, row in record['runtime'].items():
            data = name.encode()
            (self.root / ('vmlinux' if name == 'kernel' else name)).write_bytes(data)
            row['sha256'] = inv.sha(data)
        raw = json.dumps(record).encode()
        (self.root / runtime).write_bytes(raw)
        agent = self.root / 'guest-agent'
        agent.write_bytes(b'agent')
        pins = {}
        files = [self.root / name for name in ('vmlinux', 'firecracker', 'jailer')] + [agent]
        for template in ('minimal', 'desktop'):
            name = 'rel12-' + template + suffix
            doc = inv.decode((EVIDENCE / name).read_bytes())
            doc['packages'][1]['checksums'][0]['checksumValue'] = inv.sha(agent.read_bytes())
            payload = json.dumps(doc).encode()
            (self.root / name).write_bytes(payload)
            pins[template] = inv.sha(payload)
            files.append(self.root / name)
        key = {False: 'IMAGE_DOCUMENTS', True: 'REBUILD_DOCUMENTS', '099cfea86': 'DOCUMENTS_099CFEA86'}[rebuild]
        with patch.object(guest_spdx, 'HISTORICAL', inv.sha(raw)), patch.object(guest_spdx, key, pins):
            result = guest_spdx.checked_runtime(self.root, self.root, agent, rebuild)
            self.assertEqual([p['name'] for p in result['packages']], ['kernel', 'firecracker', 'jailer', 'guest-agent'])
            self.assertNotIn('relationships', result)
            self.check_disk_files(rebuild, agent, pins, suffix)
            for path in files:
                with self.subTest(path=path):
                    original = path.read_bytes()
                    path.write_bytes(original + b' ')
                    with self.assertRaises(inv.EvidenceError):
                        guest_spdx.checked_runtime(self.root, self.root, agent, rebuild)
                    path.write_bytes(original)
            # Even newly pinned inventories must agree on agent and disk.
            original = files[-1].read_bytes()
            for index in (0, 1):
                bad = inv.decode(files[-1].read_bytes())
                bad['packages'][index]['checksums'][0]['checksumValue'] = '0' * 64
                payload = json.dumps(bad).encode()
                files[-1].write_bytes(payload)
                pins['desktop'] = inv.sha(payload)
                with self.assertRaises(inv.EvidenceError):
                    guest_spdx.checked_runtime(self.root, self.root, agent, rebuild)
                files[-1].write_bytes(original)

    def check_disk_files(self, rebuild, agent, pins, suffix):
        # Replace the paired verifier digests and image records together.
        retained = guest_spdx.companion(self.root, rebuild)
        by_name = {p['name']: p for p in retained['packages']}
        disks = [self.root / template for template in ('minimal', 'desktop')]
        sizes = {}
        local_pins = {}
        originals = {}
        for directory in disks:
            directory.mkdir()
            template = directory.name
            sizes[template] = {}
            for name in ('root.ext4', 'data.ext4'):
                data = (template + name).encode().ljust((1 << 20) + 1, b'0')
                (directory / name).write_bytes(data)
                sizes[template][name] = len(data)
                by_name['linux-' + template + '-' + name]['checksums'][0]['checksumValue'] = inv.sha(data)
            path = self.root / ('rel12-' + template + suffix)
            originals[path] = path.read_bytes()
            doc = inv.decode(originals[path])
            doc['packages'][0]['checksums'] = by_name['linux-' + template + '-root.ext4']['checksums']
            path.write_bytes(json.dumps(doc).encode())
            local_pins[template] = inv.sha(path.read_bytes())

        def check():
            return guest_spdx.checked_runtime(self.root, self.root, agent, rebuild, disks)

        with patch.dict(pins, local_pins), patch.object(guest_spdx, 'DISK_BYTES', sizes), \
                patch.object(guest_spdx, 'companion', side_effect=lambda *_: deepcopy(retained)):
            runtime = guest_spdx.checked_runtime(self.root, self.root, agent, rebuild)
            result = check()
            self.assertEqual(result, check())
            self.assertEqual(result['packages'][:4], runtime['packages'])
            self.assertNotEqual(result['documentNamespace'], runtime['documentNamespace'])
            self.assertEqual(len(result['documentDescribes']), 8)
            self.assertEqual(len(result['packages']), 8)
            self.assertNotIn(str(self.root), json.dumps(result))
            if rebuild == '099cfea86':
                self.check_both_sets(disks, agent, result)
            self.check_disk_set_changes(check, disks, result)
            for directory in disks:
                for name in sizes[directory.name]:
                    path = directory / name
                    data = path.read_bytes()
                    for changed in (data[:-1], data + b'0', data[:-1] + b'1'):
                        path.write_bytes(changed)
                        with self.assertRaises(inv.EvidenceError):
                            check()
                    path.unlink()
                    with self.assertRaises(OSError):
                        check()
                    other = self.root / 'same-content'
                    other.write_bytes(data)
                    path.symlink_to(other)
                    with self.assertRaises(OSError):
                        check()
                    path.unlink()
                    path.write_bytes(data)
            disks.reverse()
            with self.assertRaises(inv.EvidenceError):
                check()
        for path, data in originals.items():
            path.write_bytes(data)

    def check_both_sets(self, disks, agent, result):
        names = ('candidate-u9YLNuHQ', 'candidate-SDjdN59j', 'candidate-csNuiDcw', 'candidate-mk6JG2Yw')
        candidates = [shutil.copytree(source, self.root / name) for source, name in zip(disks * 2, names)]
        args = ['--companion', str(self.root), '--rebuild-099cfea86', '--check-runtime', str(self.root),
                str(agent), '--check-both-sets', *map(str, candidates)]

        def refused(argv):
            with patch('sys.stdout', new_callable=io.StringIO) as out, patch('sys.stderr', new_callable=io.StringIO):
                with self.assertRaises(SystemExit) as failure:
                    guest_spdx.main(argv)
                self.assertEqual(failure.exception.code, 2)
                self.assertEqual(out.getvalue(), '')

        with patch('sys.stdout', new_callable=io.StringIO) as out:
            guest_spdx.main(args)
            self.assertEqual(json.loads(out.getvalue()), result)
        refused(args[:2] + args[3:])  # Missing build.
        refused(args[:3] + args[6:])  # Missing runtime.
        refused(args + ['--check-disks', *args[-4:-2]])
        refused(args[:-4] + args[-2:] + args[-4:-2])
        refused(args[:-2] + args[-4:-2])

        first = candidates[0] / 'root.ext4'
        duplicate = candidates[2] / 'root.ext4'
        duplicate.unlink()
        duplicate.hardlink_to(first)
        with patch.object(guest_spdx, 'check_disk') as read:
            refused(args)
            read.assert_not_called()
        duplicate.unlink()
        shutil.copyfile(first, duplicate)

        # Both sets must already be open at the first read and remain
        # pinned through the last read, even for byte-identical replacements.
        verify = guest_spdx.check_disk
        for position, path in [(1, candidates[-1] / 'data.ext4'), (8, first)]:
            reads = 0

            def replace_after_read(*values):
                nonlocal reads
                verify(*values)
                reads += 1
                if reads == position:
                    shutil.copyfile(path, self.root / 'next').replace(path)

            with patch.object(guest_spdx, 'check_disk', replace_after_read):
                refused(args)
                self.assertEqual(reads, 8)
        with patch.object(guest_spdx, 'runtime_document', side_effect=[result, dict(result, name='different')]):
            refused(args)

    def check_disk_set_changes(self, check, disks, result):
        verify = guest_spdx.check_disk

        def refuse_after(count, change):
            reads = 0

            def after_read(*args):
                nonlocal reads
                verify(*args)
                reads += 1
                if reads == count:
                    change()

            with patch.object(guest_spdx, 'check_disk', after_read):
                with self.assertRaisesRegex(inv.EvidenceError, 'disk set changed during comparison'):
                    check()
            self.assertEqual(reads, 4)

        first = disks[0] / 'root.ext4'
        original = first.read_bytes()
        refuse_after(4, lambda: first.write_bytes(original[:-1] + b'1'))
        first.write_bytes(original)

        # Also pin the last file before hashing the first. Its replacement
        # has the same digest, so a fresh open and hash would accept it.
        last = disks[1] / 'data.ext4'
        replacement = self.root / 'replacement'
        replacement.write_bytes(last.read_bytes())
        refuse_after(1, lambda: replacement.replace(last))

        def replace_directory():
            saved = disks[0].rename(self.root / 'saved-minimal')
            shutil.copytree(saved, disks[0])

        refuse_after(4, replace_directory)
        self.assertEqual(check(), result)

    def test_disk_cli_requires_runtime(self):
        result = subprocess.run([sys.executable, '-IB', HERE / 'guest_spdx.py', '--companion', EVIDENCE,
                                 '--check-disks', self.root, self.root], capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, b'')
        self.assertIn(b'--check-disks requires --check-runtime', result.stderr)

    def test_rebuild_binds_both_package_inventories(self):
        builds = EVIDENCE / 'desktop-rebuild-2026-12-15'
        raw = subprocess.check_output([sys.executable, '-IB', HERE / 'desktop_guest_inventory.py',
                                       builds, EVIDENCE / 'm3-desktop-integration'], timeout=10)
        self.assertEqual(raw, (EVIDENCE / 'rel12-desktop-4b4fd2469-2026-12-15.spdx.json').read_bytes())
        self.assertEqual(inv.sha(raw), guest_spdx.REBUILD_DOCUMENTS['desktop'])
        packages = {p['SPDXID']: p for p in inv.decode(raw)['packages']}
        self.assertEqual(sum(key.startswith('SPDXRef-deb-') for key in packages), 332)
        disks = subprocess.check_output([sys.executable, '-IB', HERE / 'guest_spdx.py',
                                         '--companion', EVIDENCE, '--rebuild-4b4fd2469'], timeout=10)
        self.assertEqual(inv.sha(disks), '6094871fc0a2f7eedfebadd1a4361ba209a54890d4a1a11d0010715d5556aaaf')
        parts = {p['name']: p for p in inv.decode(disks)['packages']}
        self.assertEqual(parts['linux-desktop-root.ext4']['checksums'], packages['SPDXRef-Desktop']['checksums'])
        self.assertNotIn('relationships', inv.decode(disks))
        runtime_raw = (EVIDENCE / 'rel12-runtime-2026-12-15.spdx.json').read_bytes()
        self.assertEqual(inv.sha(runtime_raw), '210cbeb845e535bccd07f987bcd900ca374f5baa636510beaeb0e46cebd7abec')
        runtime = inv.decode(runtime_raw)
        checked = {p['name']: p for p in runtime['packages']}
        self.assertEqual(set(checked), {'kernel', 'firecracker', 'jailer', 'guest-agent'})
        for name in ('kernel', 'firecracker', 'jailer'):
            self.assertEqual(checked[name]['checksums'], parts[name]['checksums'])
        agent = checked['guest-agent']
        self.assertEqual(agent['checksums'], packages['SPDXRef-guest-agent']['checksums'])
        minimal = subprocess.check_output([
            sys.executable, '-IB', HERE / 'minimal_guest_inventory.py', builds / 'check-m.txt',
            builds / 'check-n.txt', '--pins', *guest_spdx.REBUILD_PAIRS['minimal'].values(),
            '--records', builds / 'm', builds / 'n', '--spdx'], timeout=10)
        self.assertEqual(minimal, (EVIDENCE / 'rel12-minimal-4b4fd2469-2026-12-15.spdx.json').read_bytes())
        self.assertEqual(inv.sha(minimal), guest_spdx.REBUILD_DOCUMENTS['minimal'])
        rows = {p['SPDXID']: p for p in inv.decode(minimal)['packages']}
        self.assertEqual(parts['linux-minimal-root.ext4']['checksums'], rows['SPDXRef-Minimal']['checksums'])
        self.assertEqual(rows['SPDXRef-guest-agent'], packages['SPDXRef-guest-agent'])
        debs = [row for key, row in rows.items() if key.startswith('SPDXRef-deb-')]
        self.assertEqual(len(debs), 126)
        self.assertEqual(sum('explicit builder pin' in row['sourceInfo'] for row in debs), 9)
        self.assertEqual(sum('recorded source archive SHA256' in row['sourceInfo'] for row in debs), 40)
        self.assertEqual(agent['sourceInfo'], 'Local file SHA256 matched minimal and desktop inventories: ' +
                         inv.sha(minimal) + ', ' + inv.sha(raw))

    def test_rebuild_rejects_mixed_verifier_records(self):
        builds = self.root / 'desktop-rebuild-2026-12-15'
        builds.mkdir()
        for label in 'abmn':
            name = 'check-' + label + '.txt'
            shutil.copyfile(EVIDENCE / builds.name / name, builds / name)
        record = 'rel12-guest-inventory-2026-12-14.json'
        shutil.copyfile(EVIDENCE / record, self.root / record)
        self.assertEqual(guest_spdx.companion(self.root, True), guest_spdx.companion(EVIDENCE, True))
        for label in 'abmn':
            name = 'check-' + label + '.txt'
            shutil.copyfile(EVIDENCE / 'desktop-rebuild-2026-12-14' / name, builds / name)
            with self.subTest(label=label), self.assertRaises(inv.EvidenceError):
                guest_spdx.companion(self.root, True)
            shutil.copyfile(EVIDENCE / builds.name / name, builds / name)

    def test_dec16_runtime_and_disk_files(self):
        self.check_runtime_files('099cfea86')

    def test_dec16_reproduces_both_image_documents(self):
        builds = EVIDENCE / 'desktop-rebuild-2026-12-16'
        command = [sys.executable, '-IB', HERE / 'guest_spdx.py', '--companion', EVIDENCE, '--rebuild-099cfea86']
        raw = subprocess.check_output(command, timeout=10)
        self.assertEqual(inv.decode(raw), guest_spdx.companion(EVIDENCE, '099cfea86'))
        self.assertEqual(raw, (EVIDENCE / 'rel12-disks-099cfea86-2026-12-16.spdx.json').read_bytes())
        parts = {p['name']: p for p in inv.decode(raw)['packages']}
        for kind, args in [
            ('minimal', [builds / 'check-m.txt', builds / 'check-n.txt', '--pins',
                         *guest_spdx.PAIRS_099CFEA86['minimal'].values(), '--records', builds / 'm', builds / 'n', '--spdx']),
            ('desktop', [builds, EVIDENCE / 'm3-desktop-integration']),
        ]:
            doc = subprocess.check_output([sys.executable, '-IB', HERE / (kind + '_guest_inventory.py'), *args],
                                          timeout=10)
            self.assertEqual(inv.sha(doc), guest_spdx.DOCUMENTS_099CFEA86[kind])
            self.assertEqual(doc, (EVIDENCE / f'rel12-{kind}-099cfea86-2026-12-16.spdx.json').read_bytes())
            by_id = {p['SPDXID']: p for p in inv.decode(doc)['packages']}
            self.assertEqual(parts[f'linux-{kind}-root.ext4']['checksums'],
                             by_id['SPDXRef-' + kind.capitalize()]['checksums'])
            self.assertEqual(by_id['SPDXRef-guest-agent']['checksums'], [dict(
                algorithm='SHA256', checksumValue='5214cae0ba696b202422da2e9e34975384a8b8d9f57d165defe4036bf96beb7c')])

    def test_dec16_runtime_record_matches_companion_and_both_images(self):
        # Reconstruct the expected package list from separately pinned records.
        # This checks the recorded comparison without claiming a fresh artifact read.
        raw = inv.read(EVIDENCE / 'rel12-runtime-2026-12-16.spdx.json')
        self.assertEqual(inv.sha(raw), '7436295c57bc6527092d8f38d7edf769de832330251228f63ddd94bac7741c44')
        runtime = inv.decode(raw)
        companion = guest_spdx.companion(EVIDENCE, '099cfea86')
        expected = []
        for name in ('kernel', 'firecracker', 'jailer'):
            item, = [p for p in companion['packages'] if p['name'] == name]
            expected.append(dict(item, sourceInfo=item['sourceInfo'] + '. Local file SHA256 matched.'))
        agents, pins = [], []
        for kind in ('minimal', 'desktop'):
            image = inv.read(EVIDENCE / f'rel12-{kind}-099cfea86-2026-12-16.spdx.json')
            self.assertEqual(inv.sha(image), guest_spdx.DOCUMENTS_099CFEA86[kind])
            pins.append(inv.sha(image))
            agent, = [p for p in inv.decode(image)['packages'] if p['SPDXID'] == 'SPDXRef-guest-agent']
            agents.append(agent)
        self.assertEqual(agents[0], agents[1])
        prefix = 'Local file SHA256 matched minimal and desktop inventories: '
        expected.append(dict(agents[0], sourceInfo=prefix + ', '.join(pins)))

        def namespace(packages):
            payload = json.dumps(packages, sort_keys=True, separators=(',', ':')).encode()
            return 'https://spdx.org/spdxdocs/shapebox-runtime-' + inv.sha(payload)

        def matches(doc):
            return (doc['packages'] == expected and
                    doc['documentDescribes'] == [p['SPDXID'] for p in expected] and
                    doc['documentNamespace'] == namespace(doc['packages']))

        self.assertTrue(matches(runtime))
        # A self-consistent namespace alone cannot establish what was compared.
        for change in ('kernel checksum', 'VMM version', 'agent checksum', 'reversed image pins',
                       'duplicate package', 'wrong subject', 'wrong namespace'):
            with self.subTest(change=change):
                altered = deepcopy(runtime)
                packages = altered['packages']
                if change == 'kernel checksum':
                    packages[0]['checksums'][0]['checksumValue'] = '0' * 64
                elif change == 'VMM version':
                    packages[1]['versionInfo'] = '0.0.0'
                elif change == 'agent checksum':
                    packages[3]['checksums'][0]['checksumValue'] = '0' * 64
                elif change == 'reversed image pins':
                    packages[3]['sourceInfo'] = prefix + ', '.join(reversed(pins))
                elif change == 'duplicate package':
                    packages.append(packages[2])
                elif change == 'wrong subject':
                    altered['documentDescribes'][0] = 'SPDXRef-linux-minimal-root.ext4'
                altered['documentNamespace'] = namespace(packages)
                if change == 'wrong namespace':
                    altered['documentNamespace'] = companion['documentNamespace']
                self.assertFalse(matches(altered))

    def test_dec16_refuses_mixed_receipts(self):
        builds = self.root / 'desktop-rebuild-2026-12-16'
        builds.mkdir()
        record = 'rel12-guest-inventory-2026-12-14.json'
        shutil.copyfile(EVIDENCE / record, self.root / record)
        for label in 'abmn':
            name = 'check-' + label + '.txt'
            shutil.copyfile(EVIDENCE / builds.name / name, builds / name)
        expected = guest_spdx.companion(EVIDENCE, '099cfea86')
        self.assertEqual(guest_spdx.companion(self.root, '099cfea86'), expected)
        for label in 'abmn':
            name = 'check-' + label + '.txt'
            shutil.copyfile(EVIDENCE / 'desktop-rebuild-2026-12-15' / name, builds / name)
            with self.subTest(label=label), self.assertRaises(inv.EvidenceError):
                guest_spdx.companion(self.root, '099cfea86')
            shutil.copyfile(EVIDENCE / builds.name / name, builds / name)

    def test_rebuild_selection_never_combines_or_defaults_unknown_records(self):
        for options in [('--rebuild-4b4fd2469', '--rebuild-099cfea86'), ('--rebuild-unknown',),
                        ('--rebuild-4',), ('--rebuild-099cfea8',)]:
            result = subprocess.run([sys.executable, '-IB', HERE / 'guest_spdx.py', '--companion', EVIDENCE,
                                     *options], capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 2)
            self.assertFalse(result.stdout)
        with self.assertRaises(inv.EvidenceError):
            guest_spdx.companion(EVIDENCE, 'unknown')

    def test_check_runtime_cli_never_falls_back_to_record_only(self):
        (self.root / 'vmlinux').write_bytes(b'wrong')
        result = subprocess.run([sys.executable, '-I', '-B', HERE / 'guest_spdx.py',
                                 '--companion', EVIDENCE, '--check-runtime', self.root, self.root / 'agent'],
                                capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, b'')
        self.assertNotIn(str(self.root).encode(), result.stderr)

    def test_retained_fixture_and_deterministic_output(self):
        result = self.cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, self.cli().stdout)
        self.assertEqual(result.stdout, (EVIDENCE / 'rel12-guest-inventory-2026-12-14.json').read_bytes())
        data = json.loads(result.stdout)
        self.assertFalse(data['signed'])
        self.assertFalse(data['artifact_bytes_verified'])
        self.assertEqual(data['scope'], 'historical_linux_smoke_only')
        self.assertEqual({k: v['version'] for k, v in data['runtime'].items()},
                         {'kernel': '6.1.155', 'firecracker': '1.16.0', 'jailer': '1.16.0'})
        packages = {r['name']: r for r in data['packages']}
        self.assertEqual(len(packages), 126)
        self.assertEqual(list(packages), sorted(packages))
        self.assertEqual(sum(r['requested'] for r in packages.values()), 9)
        self.assertEqual(sum('archive_sha256' in r for r in packages.values()), 40)
        self.assertEqual(packages['libbpf1']['version'], '1:1.3.0-2build2')
        self.assertEqual(packages['libbpf1']['archive_sha256'],
                         '5654cbb145c2b299472cd208dd06c7dc09bf06cad4c4663fc42a865a51a0d96f')
        self.assertNotIn(b'boot_id', result.stdout)
        self.assertNotIn(b'/var/lib', result.stdout)

    def test_changed_evidence_produces_no_report(self):
        clone = shutil.copytree(CANDIDATE, self.root / 'build')
        for name in ('packages.tsv', 'requested-package-pins.txt', 'root.ext4.normalization.json',
                     'data.ext4.normalization.json', 'apt-inputs.sha256', 'build-manifest.json', 'SHA256SUMS'):
            with self.subTest(name=name):
                path = clone / name
                raw = path.read_bytes()
                path.write_bytes(raw + (raw.splitlines(keepends=True)[0] if name == 'SHA256SUMS' else b' '))
                result = self.cli(candidate=clone)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, b'')
                path.write_bytes(raw)

    def test_cross_build_and_runtime_substitution(self):
        other = self.root / 'other.json'
        for path, old, new in (
                (KERNEL, 'e20e46d0', 'f20e46d0'), (VMM, '9b15fcdc', '0b15fcdc'),
                (VMM, 'Jailer v1.16.0', 'Jailer v1.16.1'), (RUN, 'b4ea0498', 'c4ea0498'),
                (RUN, 'b7cd5c63', '07cd5c63')):
            with self.subTest(old=old):
                raw = path.read_text()
                self.assertIn(old, raw)
                other.write_text(raw.replace(old, new))
                with self.assertRaises(ValueError):
                    inv.inventory(CANDIDATE, *(other if p == path else p for p in (RUN, KERNEL, VMM)))

    def test_challenge_and_receipt_must_describe_the_same_run(self):
        path = self.root / 'run.json'
        for change in (
                {'receipt': {'operation_id': 'f' * 32}},
                {'receipt': {'profile_sha256': 'e' * 64}},
                {'receipt': {'version': 1}},
                {'receipt': {'error_code': 'smoke_failed'}},
                {'challenge': {'id': 'b' * 32}, 'accepted': {'challenge_id': 'b' * 32}},
                {'challenge': {'id': 'x'}, 'accepted': {'challenge_id': 'x'}, 'receipt': {'operation_id': 'x'}},
                {'accepted': {'epoch': True}}, {'challenge': {'epoch': 1.0}},
                {'challenge': {'epoch': 2}}, {'accepted': {'epoch': 0}, 'challenge': {'epoch': 0}},
                {'accepted': {'epoch': 2**63}, 'challenge': {'epoch': 2**63}},
                {'challenge': {'issued_at': '2026-11-13T11:55:42.704308251Z'}},
                {'challenge': {'expires_at': '2026-11-13T11:55:57.136024Z'}},
                {'accepted': {'valid_until': '2026-11-13T11:55:57.136024Z'}},
                {'receipt': {'completed_at': '2026-11-13T11:55:42.70430825Z'}},
                {'receipt': {'completed_at': '2026-11-13T11:56:02.136024001Z'}},
                {'receipt': {'completed_at': '2026-11-13T11:57:42.704308251Z'},
                 'accepted': {'accepted_at': '2026-11-13T11:57:43Z'}}):
            with self.subTest(change=change):
                data = json.loads(RUN.read_bytes())
                q = data['linux_product_candidate']['qualification']
                for section, fields in change.items():
                    q[section].update(fields)
                # Recompute the digest so the relationship itself must be checked.
                q['accepted']['receipt_sha256'] = inv.record_hash(q['receipt'])
                path.write_text(json.dumps(data))
                with self.assertRaises(ValueError):
                    inv.inventory(CANDIDATE, path, KERNEL, VMM)

    def test_challenge_time_boundaries(self):
        q = json.loads(RUN.read_bytes())['linux_product_candidate']['qualification']
        receipt, challenge, accepted = q['receipt'], q['challenge'], q['accepted']
        receipt['started_at'] = challenge['issued_at'] = '2026-11-13T11:55:42.000000001Z'
        receipt['completed_at'] = challenge['expires_at'] = '2026-11-13T11:57:42.000000001Z'
        accepted['accepted_at'] = '2026-11-13T11:57:37.000000001Z'
        inv.check_challenge(receipt, accepted, challenge)
        accepted['accepted_at'] = '2026-11-13T11:57:37Z'
        with self.assertRaises(ValueError):
            inv.check_challenge(receipt, accepted, challenge)

    def test_snapshot_metadata_is_bound_even_after_rehash(self):
        clone = shutil.copytree(CANDIDATE, self.root / 'build')
        apt = clone / 'apt-inputs.sha256'
        sums = clone / 'SHA256SUMS'
        raw, original = apt.read_bytes(), sums.read_bytes()
        rows = [line for line in raw.splitlines(True) if line.rstrip().endswith(
            (b'_InRelease', b'_main_binary-amd64_Packages', b'_universe_binary-amd64_Packages'))]
        self.assertEqual(len(rows), 9)
        for i, changed in enumerate([raw.replace(row, b'0' * 64 + row[64:]) for row in rows] +
                                    [raw.replace(rows[0], b''), raw + b'0' * 64 + b'  apt-metadata/extra_InRelease\n']):
            with self.subTest(case=i):
                apt.write_bytes(changed)
                sums.write_bytes(original.replace(inv.sha(raw).encode(), inv.sha(changed).encode()))
                with self.assertRaises(ValueError):
                    inv.inventory(clone, RUN, KERNEL, VMM)

    def test_package_consistency_independent_of_checksums(self):
        tsv, pins, archives = [(CANDIDATE / name).read_bytes() for name in
                               ('packages.tsv', 'requested-package-pins.txt', 'apt-inputs.sha256')]
        for records, requested, apt in (
                (tsv + tsv.splitlines(keepends=True)[0], pins, archives),
                (tsv.replace(b'ii ', b'rc ', 1), pins, archives),
                (tsv.replace(b'amd64', b'arm64', 1), pins, archives),
                (tsv, pins.replace(b'curl=', b'curl=0'), archives),
                (tsv, pins.replace(b'curl=', b'apt='), archives),
                (tsv, pins, archives.replace(b'libbpf1_1%3a', b'libbpf1_2%3a')),
                (tsv, pins, archives + archives)):
            with self.assertRaises(ValueError):
                inv.packages(records, requested, apt)

    def test_ambiguous_or_unbounded_input(self):
        with self.assertRaises(ValueError):
            inv.decode(b'{"inputs":{"packages.tsv":"x","packages.tsv":"y"}}')
        with self.assertRaises(ValueError):
            inv.read(RUN, 64)
        link = self.root / 'manifest'
        link.symlink_to(RUN)
        with self.assertRaises(OSError):
            inv.read(link)


if __name__ == '__main__':
    unittest.main()
