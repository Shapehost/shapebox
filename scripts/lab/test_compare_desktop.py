"""Replay public checksum records and exercise the comparator with synthetic candidates."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import capture_linux_inputs as capture
import compare_desktop as c

HELLO = 'Package: hello\nArchitecture: amd64\nVersion: 2.10-3build1\n\n'
MAIN = 'apt-metadata/snapshot.ubuntu.com_ubuntu_20261111T000000Z_dists_noble_main_binary-amd64_Packages'
VNC = 'SecurityTypes AlwaysShared AcceptCutText SendCutText rfbport'



def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_sums(path, rows):
    path.write_text(''.join(f'{digest}  {name}\n' for name, digest in sorted(rows.items())))


def reseal(root):
    build = {k: sha(root / k) for k in c.LOCAL}
    build.update({c.MK: c.PINS[c.MK], c.CA: '1' * 64, sorted(c.KEYRINGS)[0]: '2' * 64})
    write_sums(root / 'build-inputs.sha256', build)
    checks = {k: sha(root / k) for k in c.SUMS}
    write_sums(root / 'SHA256SUMS', checks)
    manifest = dict(c.MANIFEST, root_bytes=c.IMAGES['root.ext4'], data_bytes=c.IMAGES['data.ext4'],
                    inputs={k: checks[k] for k in c.INPUTS})
    (root / 'build-manifest.json').write_text(json.dumps(manifest))


def update_json(path, **values):
    path.write_text(json.dumps({**json.loads(path.read_text()), **values}))


class SourcePins(unittest.TestCase):
    def test_december_16_linux_checksum_rows(self):
        # Replay the two checksum lists from retained digests. Neither private
        # disk bytes nor raw loader lines are available in the public evidence.
        lab = Path(__file__).resolve().parent
        evidence = lab.parents[1] / 'docs/reports/evidence/desktop-rebuild-2026-12-16'
        report = json.loads((evidence / 'desktop-comparison.json').read_text(), object_pairs_hook=c.unique)
        desktop = {row['SHA256SUMS']: row for row in report['candidates'].values()}
        self.assertEqual(len(desktop), 2)
        host = next(iter(desktop.values()))

        def digest(names, rows):
            raw = ''.join(f'{rows[name]}  {name}\n' for name in names).encode('ascii')
            return hashlib.sha256(raw).hexdigest()

        for kind, labels in (('desktop', 'ab'), ('linux', 'mn')):
            builder = lab / f'build-{kind}-rootfs.sh'
            source = builder.read_text()
            names = re.search(r'^sha256sum (.+) > SHA256SUMS$', source, re.M)[1].split()
            if kind == 'linux':
                names.append('network-tool-versions.txt')
            inputs = re.search(r'^sha256sum (.+) > build-inputs.sha256$', source, re.M)[1].split()
            inputs.append(c.MK)
            inputs.extend(re.search(r'^sha256sum (mke2fs-version.+) >> build-inputs.sha256$', source, re.M)[1].split())
            keys = re.search(r'^for key in (.+); do$', source, re.M)[1].split()
            inputs.extend(key for key in keys if key in host)
            inputs.append(c.CA)
            pair = []
            for label in labels:
                with self.subTest(candidate=label):
                    verifier = (evidence / f'check-{label}.txt').read_text()
                    pin, = re.findall(r'^([a-f0-9]{64})  SHA256SUMS$', verifier, re.M)
                    if kind == 'desktop':
                        rows = desktop[pin]
                    else:
                        path = evidence / label / 'SHA256SUMS'
                        self.assertEqual(sha(path), pin)
                        rows = c.sums(path)
                        # Test whether the same host pins and the three source
                        # files complete the minimal list against its own hash.
                        for name in (c.MK, c.CA, 'mke2fs.conf', *keys):
                            if name in host:
                                rows[name] = host[name]
                        for name in ('verified_package_cache.py', 'verified_snapshot_cache.py', 'linux_snapshot_pins.json'):
                            rows[name] = sha(lab / name)
                    self.assertEqual(sha(builder), rows['build-script.sh'])
                    self.assertEqual(digest(names, rows), pin)
                    self.assertEqual(digest(inputs, rows), rows['build-inputs.sha256'])
                    pair.append({name: rows[name] for name in inputs})
            self.assertEqual(len(pair), 2)
            self.assertEqual(c.changes(*pair), ['mke2fs-ldd.txt'])

    def test_modified_snapshot_pin_file(self):
        with patch.object(c, 'read', return_value='{}'), self.assertRaisesRegex(ValueError, 'pin file mismatch'):
            c.snapshot_pins()

    def test_pins_match_sources(self):
        lab = Path(__file__).parent
        builder = lab / 'build-desktop-rootfs.sh'
        self.assertEqual(sha(builder), c.PINS['build-script.sh'])
        self.assertEqual(sha(lab / 'normalize-linux-ext4.py'), c.PINS['normalize-linux-ext4.py'])
        snapshot = c.snapshot_pins()
        self.assertEqual(len(snapshot), 9)
        self.assertEqual(sum(pin['bytes'] for pin in snapshot.values()), 113559026)
        self.assertIn('SNAPSHOT_PINS_SHA=' + c.SNAPSHOT_PINS_SHA,
                      (lab / 'm5_lab02/minimal-build.sh').read_text())
        script = builder.read_text()
        self.assertIn('snapshot=' + c.SNAPSHOT + '\n', script)
        self.assertIn('snapshot_url=' + c.MANIFEST['snapshot_url'], script.replace('$snapshot', c.SNAPSHOT))
        self.assertEqual(set(re.search(r'^sha256sum (.+) > SHA256SUMS$', script, re.M)[1].split()), c.SUMS)
        self.assertIn(c.FIREFOX, script)
        self.assertIn('for option in ' + ' '.join(c.VNC_OPTIONS) + ';', script)
        verifier = (lab / 'm3_lab02_fresh/candidate-verify.sh').read_text()
        self.assertIn('Version: ' + c.HELLO_VERSION, verifier)
        self.assertIn(MAIN.split('/', 1)[1], verifier)
        for k, pin in c.PINS.items():
            if k not in ('build-script.sh', 'normalize-linux-ext4.py'):
                self.assertIn(pin, script)


class Desktop(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name).resolve()
        self.left = root = base / 'candidate-00000001'
        self.right = base / 'candidate-00000002'
        root.mkdir()
        for name in c.SUMS | c.LOCAL:
            (root / name).write_text(name)
        (root / 'exit-code').write_text('0\n')
        (root / 'build-script.sh').write_text('packages=(pkg)\n')
        (root / 'requested-package-pins.txt').write_text('pkg=1\n')
        (root / 'packages.tsv').write_text('pkg\t1\tall\tii \n')
        self.agent = sha(root / 'guest-agent')
        pins = {k: sha(root / k) for k in c.PINS if k != c.MK}
        for change in (patch.dict(c.PINS, pins),
                       patch.dict(c.IMAGES, {k: len(k) for k in c.IMAGES}),
                       patch.object(c, 'FIREFOX', hashlib.sha512(b'firefox.tar.xz').hexdigest())):
            change.start()
            self.addCleanup(change.stop)
        for image in c.IMAGES:
            report = dict(version=1, epoch=1794355200, tools=c.TOOLS, fsck_clean=True,
                          reproducibility_verified=False, image_after_sha256=sha(root / image),
                          allocated_inodes=12, normalized_inodes=3, kbytes_written_before=1,
                          kbytes_written_after=2, image_before_sha256='3'*64, preserved_bytes_sha256='4'*64)
            (root / (image + '.normalization.json')).write_text(json.dumps(report))
        (root / 'apt-metadata').mkdir()
        (root / 'package-archives').mkdir()
        for suite in ('noble', 'noble-security', 'noble-updates'):
            prefix = f'snapshot.ubuntu.com_ubuntu_20261111T000000Z_dists_{suite}_'
            (root / 'apt-metadata' / (prefix + 'InRelease')).write_text(suite)
            for section in ('main', 'universe'):
                (root / 'apt-metadata' / (prefix + section + '_binary-amd64_Packages')).write_text(section)
        (root / MAIN).write_text(HELLO)
        self.snapshot = {key: {'sha256': sha(root / name), 'bytes': (root / name).stat().st_size}
                         for name, key in c.SNAPSHOT_FILES.items()}
        snapshot = patch.object(c, 'snapshot_pins', return_value=self.snapshot)
        snapshot.start()
        self.addCleanup(snapshot.stop)
        for name in ('firefox-version.txt', 'firefox-unprivileged-version.txt'):
            (root / name).write_text('Mozilla Firefox 160.0\n')
        (root / 'tigervnc-help.txt').write_text(VNC)
        (root / 'package-archives/p.deb').write_text('pkg')
        write_sums(root / 'apt-inputs.sha256', {k: sha(root / k) for k in c.apt_files(root)})
        lib = dict(loader_path='/lib/a', resolved_path='/usr/lib/a', bytes=30, sha256='5'*64)
        (root / 'mke2fs-libraries.json').write_text(json.dumps([lib]))
        write_sums(root / 'mke2fs-libraries.sha256', {'/usr/lib/a': lib['sha256']})
        (root / 'mke2fs-ldd.txt').write_text('/lib/a (0xab)\n')
        reseal(root)
        shutil.copytree(root, self.right)

    def run_cli(self, code):
        output = io.StringIO()
        errors = io.StringIO()
        args = ['compare_desktop.py', str(self.left), str(self.right), '--guest-agent-sha256', self.agent]
        with patch.object(sys, 'argv', args), contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            self.assertEqual(c.main(), code, errors.getvalue())
        if code == 2:
            self.assertEqual(output.getvalue(), '')
            return errors.getvalue()
        result = json.loads(output.getvalue())
        self.assertIs(result['qualified'], False)
        self.assertIs(result['reproducibility_verified'], False)
        self.assertIs(result['identical'], code == 0)
        return result

    def test_identical_and_metadata(self):
        self.assertEqual(self.run_cli(0)['ldd_comparison'], 'identical')
        (self.right / 'mke2fs-ldd.txt').write_text('/lib/a (0xcd)\n')
        update_json(self.right / 'data.ext4.normalization.json', image_before_sha256='6'*64)
        reseal(self.right)
        result = self.run_cli(1)
        self.assertEqual(result['image_differences'], [])
        self.assertEqual(result['input_differences'], [])
        self.assertIn('mke2fs-ldd.txt', result['metadata_differences'])
        self.assertEqual(result['ldd_comparison'], 'addresses_only')
        self.assertEqual(result['normalization_differences']['data.ext4'], ['image_before_sha256'])

    def test_capture_cli_keeps_raw_evidence_and_checks_verifier_pin(self):
        def run(root, pin, code):
            result = subprocess.run([sys.executable, '-IB', capture.__file__, str(root),
                                     '--sums-sha256', pin], capture_output=True, timeout=15)
            self.assertEqual(result.returncode, code, result.stderr)
            if code:
                self.assertEqual(result.stdout, b'')
            return result.stdout

        listing = self.right / 'mke2fs-ldd.txt'
        listing.write_bytes(b'/lib/a (0x1234)\n')
        left_pin = sha(self.left / 'SHA256SUMS')
        run(self.right, left_pin, 2)  # stale raw digest
        reseal(self.right)
        right_pin = sha(self.right / 'SHA256SUMS')
        run(self.right, left_pin, 2)  # wrong verifier pin
        before = {p: sha(p) for p in self.right.iterdir() if p.is_file()}
        view = run(self.right, right_pin, 0)
        self.assertEqual(view, run(self.left, left_pin, 0))
        self.assertEqual(before, {p: sha(p) for p in self.right.iterdir() if p.is_file()})
        self.assertEqual(self.run_cli(1)['ldd_comparison'], 'addresses_only')
        listing.unlink()
        run(self.right, right_pin, 2)

    def test_capture_keeps_minimal_inputs_and_order(self):
        root = self.left

        def project(rows):
            build = root / 'build-inputs.sha256'
            build.write_text(''.join(f'{digest}  {name}\n' for name, digest in rows))
            checks = {name: sha(root / name) for name in c.LOCAL - {'mke2fs.conf'}}
            checks['build-inputs.sha256'] = sha(build)
            write_sums(root / 'SHA256SUMS', checks)
            return capture.capture(root, sha(root / 'SHA256SUMS'))

        rows = list(c.sums(root / 'build-inputs.sha256').items())
        names = ('verified_package_cache.py', 'verified_snapshot_cache.py', 'linux_snapshot_pins.json')
        rows.extend((name, '4' * 64) for name in names)
        expected = project(rows)
        self.assertEqual([name for name, _ in expected['build_inputs']], [name for name, _ in rows])
        self.assertNotEqual(project(rows[::-1]), expected)
        self.assertNotEqual(project(rows[:-1] + [(names[-1], '5' * 64)]), expected)
        for invalid in (rows + rows[:1], [(k, v) for k, v in rows if k != c.MK],
                        [(k, '8' * 64 if k == 'mke2fs-ldd.txt' else v) for k, v in rows]):
            with self.assertRaises(ValueError):
                project(invalid)

    def test_loader_metadata_preserves_everything_but_addresses(self):
        left = '\tlinux-vdso.so.1 (0x1234)\n\tliba.so => /lib/a (0xabcd)\n'
        (self.left / 'mke2fs-ldd.txt').write_bytes(left.encode())
        reseal(self.left)
        original = capture.capture(self.left, sha(self.left / 'SHA256SUMS'))
        moved = left.replace('1234', 'FF').replace('abcd', '56789')
        for change, listing in (
            ('addresses_only', moved),
            ('other_differences', moved.replace('liba.so', 'libb.so')),
            ('other_differences', moved.replace('so.1', 'so.2')),
            ('other_differences', ''.join(reversed(moved.splitlines(keepends=True)))),
            ('other_differences', moved.replace('\n', '\r\n')),
            ('other_differences', moved.rstrip()),
            ('other_differences', moved.replace('\t', ' ')),
        ):
            with self.subTest(listing=listing):
                (self.right / 'mke2fs-ldd.txt').write_bytes(listing.encode())
                reseal(self.right)
                result = self.run_cli(1)
                self.assertEqual(result['ldd_comparison'], change)
                captured = capture.capture(self.right, sha(self.right / 'SHA256SUMS'))
                self.assertEqual(captured == original, change == 'addresses_only')
                self.assertEqual(result['image_differences'], [])
                self.assertIn('mke2fs-ldd.txt', result['metadata_differences'])
        (self.right / 'mke2fs-ldd.txt').write_text(moved.replace('/lib/a', '/lib/b'))
        reseal(self.right)
        self.assertIn('ldd dependency mismatch', self.run_cli(2))
        with self.assertRaisesRegex(ValueError, 'ldd dependency mismatch'):
            capture.capture(self.right, sha(self.right / 'SHA256SUMS'))

    def test_changed_bytes_and_stale_report(self):
        image = self.right / 'data.ext4'
        image.write_bytes(b'changed!!')
        self.run_cli(2)
        reseal(self.right)
        self.run_cli(2)
        update_json(self.right / 'data.ext4.normalization.json', image_after_sha256=sha(image))
        reseal(self.right)
        self.assertEqual(self.run_cli(1)['image_differences'], ['data.ext4'])
        image.write_bytes(b'short')
        update_json(self.right / 'data.ext4.normalization.json', image_after_sha256=sha(image))
        reseal(self.right)
        self.run_cli(2)

    def test_inputs(self):
        (self.right / 'packages.tsv').write_text('pkg\t2\tall\tii \n')
        reseal(self.right)
        self.run_cli(2)
        (self.right / 'packages.tsv').write_text('pkg\t1\tall\tii \nextra\t2\tamd64\tii \n')
        (self.right / 'package-archives/p.deb').write_text('changed')
        reseal(self.right)
        self.run_cli(2)
        write_sums(self.right / 'apt-inputs.sha256', {k: sha(self.right / k) for k in c.apt_files(self.right)})
        reseal(self.right)
        result = self.run_cli(1)
        self.assertEqual(result['input_differences'], ['packages.tsv'])
        self.assertEqual(result['apt_differences'], ['package-archives/p.deb'])

    def test_resealed_missing_index(self):
        missing = next((self.right / 'apt-metadata').glob('*_universe_binary-amd64_Packages'))
        missing.unlink()
        path = self.right / 'apt-inputs.sha256'
        rows = c.sums(path)
        del rows[str(missing.relative_to(self.right))]
        write_sums(path, rows)
        reseal(self.right)
        self.run_cli(2)

    def test_identical_candidates_can_both_lack_the_install_prerequisite(self):
        for index in ('', HELLO.replace('amd64', 'arm64'), HELLO.replace('2.10-3build1', '2.10-3'),
                      HELLO.replace('Version:', '\nPackage: other\nVersion:'), HELLO + HELLO,
                      HELLO.replace('Architecture:', 'Version: 0\nArchitecture:')):
            with self.subTest(index=index):
                for root in (self.left, self.right):
                    (root / MAIN).write_text(index)
                    write_sums(root / 'apt-inputs.sha256', {k: sha(root / k) for k in c.apt_files(root)})
                    reseal(root)
                self.assertIn(self.left.name, self.run_cli(2))

    def test_realistic_package_stanzas_and_descriptions(self):
        other = 'Package: other\nVersion: 0\nDescription: unrelated\n Package: hello\n\n'
        (self.right / MAIN).write_text(other + HELLO.rstrip() + '\nDescription: greeting')
        write_sums(self.right / 'apt-inputs.sha256', {k: sha(self.right / k) for k in c.apt_files(self.right)})
        reseal(self.right)
        c.workflow_inputs(self.right)  # Legal stanza structure, different snapshot bytes.
        self.assertIn('snapshot pin mismatch noble.main.Packages', self.run_cli(2))

    def test_resealed_pair_must_match_each_reviewed_snapshot_file(self):
        def replace_pair(name, data):
            for root in (self.left, self.right):
                (root / name).write_bytes(data)
                write_sums(root / 'apt-inputs.sha256', {k: sha(root / k) for k in c.apt_files(root)})
                reseal(root)

        for name, key in c.SNAPSHOT_FILES.items():
            with self.subTest(key=key):
                original = (self.left / name).read_bytes()
                # Same length, preserving the hello stanza in the main index.
                replace_pair(name, original[:-1] + b' ')
                self.assertIn(f'{self.left.name}: snapshot pin mismatch {key}', self.run_cli(2))
                replace_pair(name, original)
        self.run_cli(0)

    def test_snapshot_size_must_match_independently_of_digest(self):
        self.snapshot['noble.main.Packages']['bytes'] += 1
        self.assertIn('snapshot pin mismatch noble.main.Packages', self.run_cli(2))

    def test_resealed_inventory_cannot_hide_preinstalled_hello_or_conflicting_pins(self):
        path = self.right / 'packages.tsv'
        original = path.read_text()
        for row in ('hello\t2.10-3build1\tamd64\tii ', 'pkg\t2\tall\tii ', 'pkg\t1\tall\trc '):
            with self.subTest(row=row):
                path.write_text(original + row + '\n')
                reseal(self.right)
                self.run_cli(2)

    def test_resealed_browser_and_viewer_prerequisites(self):
        for name, text in [('firefox-version.txt', 'Mozilla Firefox 160.1'),
                           ('firefox-unprivileged-version.txt', 'failed'),
                           ('tigervnc-help.txt', VNC.replace('AlwaysShared', ''))]:
            with self.subTest(name=name):
                (self.right / name).write_text(text)
                reseal(self.right)
                self.assertIn(self.right.name, self.run_cli(2))
                shutil.copyfile(self.left / name, self.right / name)

    def test_exact_sets(self):
        for name in ('SHA256SUMS', 'apt-inputs.sha256', 'build-inputs.sha256', 'mke2fs-libraries.sha256'):
            path = self.right / name
            original = path.read_text()
            for changed in (original.split('\n', 1)[1], original * 2, original + '0'*64 + '  ../other\n'):
                with self.subTest(name=name):
                    path.write_text(changed)
                    if name in ('apt-inputs.sha256', 'mke2fs-libraries.sha256'):
                        reseal(self.right)
                    self.run_cli(2)
            path.write_text(original)
            reseal(self.right)

    def test_resealed_stale_pins(self):
        for name in ('guest-agent', 'build-script.sh', 'normalize-linux-ext4.py', 'firefox.tar.xz'):
            path = self.right / name
            path.write_text('stale')
            reseal(self.right)
            self.run_cli(2)
            shutil.copyfile(self.left / name, path)
        reseal(self.right)
        self.agent = '0'*64
        self.run_cli(2)

    def test_manifest_and_normalizer(self):
        for name, fields in [
            ('build-manifest.json', dict(qualified=0, reproducibility_verified=True, inputs={}, snapshot_url='stale')),
            ('root.ext4.normalization.json', dict(fsck_clean=1, epoch=1, tools={}, normalized_inodes=13)),
        ]:
            path = self.right / name
            for key, value in fields.items():
                with self.subTest(key=key):
                    shutil.copyfile(self.left / name, path)
                    update_json(path, **{key: value})
                    if name.endswith('normalization.json'):
                        reseal(self.right)
                    self.run_cli(2)
            shutil.copyfile(self.left / name, path)
            path.write_text('{"version":1,' + path.read_text()[1:])
            if name.endswith('normalization.json'):
                reseal(self.right)
            self.run_cli(2)
            shutil.copyfile(self.left / name, path)
            reseal(self.right)

    def test_aliases(self):
        with self.assertRaises(ValueError):
            c.compare(self.left, self.left, self.agent)
        alias = self.left.parent / 'candidate-00000003'
        alias.symlink_to(self.right)
        with self.assertRaises(ValueError):
            c.compare(self.left, alias, self.agent)
        image = self.right / 'root.ext4'
        image.unlink()
        image.symlink_to(self.left / image.name)
        self.run_cli(2)
        image.unlink()
        os.link(self.left / image.name, image)
        self.run_cli(2)


if __name__ == '__main__':
    unittest.main()
