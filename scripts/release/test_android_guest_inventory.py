"""Offline B.3a inventory tests, synthetic transfer only."""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import android_guest_inventory as reader


OLD = '2026-12-14'
NEW = '2026-12-15'
SORTED_BUILDS = ('2026-12-26', '2026-12-29', '2026-12-30', '2026-12-31')
BUILDS = (OLD, NEW, '2026-12-16', *SORTED_BUILDS)


class AndroidInventory(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / 'candidate.tar.gz'
        self.rows = {name: '1.0' for name in reader.REQUESTED}
        self.rows.update(reader.PINS)
        self.tsv = ''.join(f'{name}\t{version}\n' for name, version in sorted(self.rows.items())).encode()

    def fixture(self, *, date=OLD, root=None, data=None, symlink=False, name='packages.tsv', layout=None):
        expected = reader.TRANSFERS[date]
        pins = {'root.ext4': root or expected.root, 'packages.tsv': reader.sha(self.tsv)}
        pins.update({f'file-{i}': '0' * 64 for i in range(12)})
        manifest = ''.join(f'{digest}  {key}\n' for key, digest in pins.items()).encode()
        members = [('base.tar.gz', b'x'), ('docker.asc', b'y'), ('guest-agent', b'z'),
                   (name, data if data is not None else self.tsv)]
        if (layout or date) in SORTED_BUILDS:
            members.extend((key, b'x') for key in (
                'android-adb.service', 'android-desktop.service', 'android-file-stream.service',
                'android-profile.json', 'android-startup.service', 'android-text-ime.apk',
                'build-script.sh', 'busybox', 'data.ext4'))
            members.sort()
        with tarfile.open(self.path, mode='w:gz') as archive:
            for label, raw in [('SHA256SUMS', manifest), *members]:
                entry = tarfile.TarInfo(label)
                if label == name and symlink:
                    entry.type = tarfile.SYMTYPE
                    entry.linkname = 'private'
                entry.size = len(raw)
                archive.addfile(entry, io.BytesIO(raw))
        synthetic = expected._replace(size=self.path.stat().st_size, digest=reader.sha(self.path.read_bytes()),
                                      manifest=reader.sha(manifest))
        return patch.dict(reader.TRANSFERS, {date: synthetic})

    def test_inventory(self):
        with self.fixture():
            doc = reader.inventory(self.path)
            self.assertEqual(doc, reader.inventory(self.path))
        root, *packages = doc['packages']
        self.assertEqual(doc['documentDescribes'], [root['SPDXID']])
        self.assertEqual(root['checksums'][0]['checksumValue'], reader.TRANSFERS[OLD].root)
        self.assertEqual({p['name']: p['versionInfo'] for p in packages}, self.rows)
        self.assertEqual({p['name'] for p in packages if 'explicit' in p['sourceInfo']}, set(reader.PINS))
        self.assertEqual([r['relatedSpdxElement'] for r in doc['relationships']], [p['SPDXID'] for p in packages])
        self.assertEqual({r['relationshipType'] for r in doc['relationships']}, {'OTHER'})
        self.assertNotIn(str(self.path), json.dumps(doc))

    def test_cli_build_selection(self):
        for date in BUILDS:
            with self.subTest(date=date), self.fixture(date=date):
                output = io.StringIO()
                with redirect_stdout(output):
                    reader.main(['--build-date', date, str(self.path)])
                doc = json.loads(output.getvalue())
                expected = reader.TRANSFERS[date]
                self.assertTrue(doc['documentNamespace'].endswith(expected.digest))
                root = doc['packages'][0]
                self.assertEqual(root['checksums'][0]['checksumValue'], expected.root)
                self.assertIn(expected.manifest, root['sourceInfo'])
                if date == OLD:
                    default = io.StringIO()
                    with redirect_stdout(default):
                        reader.main([str(self.path)])
                    self.assertEqual(default.getvalue(), output.getvalue())
                else:
                    with self.assertRaises(ValueError):
                        reader.inventory(self.path)
                for other in BUILDS:
                    if date != other:
                        with self.subTest(other=other), self.assertRaises(ValueError):
                            reader.inventory(self.path, other)

    def test_same_day_transfer_requires_date_and_digest(self):
        date, root = '2026-12-30', 'e' * 64
        with self.fixture(date=date, root=root):
            extra = reader.TRANSFERS[date]._replace(root=root)
        original = reader.TRANSFERS[date]
        selected = ['--build-date', date, '--transfer-sha256', extra.digest]

        def reject(args):
            output = io.StringIO()
            with redirect_stdout(output), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exc:
                reader.main([*args, str(self.path)])
            self.assertEqual(exc.exception.code, 2)
            self.assertEqual(output.getvalue(), '')

        # Knowing the file's actual digest cannot authorize an unpublished row.
        with patch.dict(reader.ADDITIONAL_TRANSFERS, {}, clear=True):
            reject(selected)
        with patch.dict(reader.ADDITIONAL_TRANSFERS, {date: (extra,)}):
            output = io.StringIO()
            with redirect_stdout(output):
                reader.main([*selected, str(self.path)])
            doc = json.loads(output.getvalue())
            self.assertTrue(doc['documentNamespace'].endswith(extra.digest))
            self.assertEqual(doc['packages'][0]['checksums'][0]['checksumValue'], root)
            self.assertIn(extra.manifest, doc['packages'][0]['sourceInfo'])

            with patch.object(reader.os, 'open') as opened:
                reject(['--transfer-sha256', extra.digest])
                reject([*selected, '--transfer-sha256', extra.digest])
                reject(['--build-date', '2026-12-29', '--transfer-sha256', extra.digest])
                for digest in ('', '*', extra.digest[:12], extra.digest + '0', 'A' * 64, 'z' * 64, '0' * 64):
                    reject(['--build-date', date, '--transfer-sha256', digest])
                with patch.dict(reader.ADDITIONAL_TRANSFERS, {date: (extra, extra._replace(root=original.root))}):
                    reject(selected)
                opened.assert_not_called()

            for changed in (extra._replace(root=original.root), extra._replace(manifest=original.manifest)):
                with patch.dict(reader.ADDITIONAL_TRANSFERS, {date: (changed,)}):
                    reject(selected)
            with patch.object(reader, 'table') as parse:
                reject(['--build-date', date])
                reject(['--build-date', date, '--transfer-sha256', original.digest])
                self.path.write_bytes(b'x' + self.path.read_bytes()[1:])
                reject(selected)
                parse.assert_not_called()

            # An additional row must never change the original date-only selection.
            with self.fixture(date=date):
                first = reader.TRANSFERS[date]
                self.assertEqual(reader.inventory(self.path, date),
                                 reader.inventory(self.path, date, transfer_sha256=first.digest))
                reject(selected)

    def test_cli_unknown_or_ambiguous_build(self):
        with patch.object(reader, 'inventory') as read, redirect_stderr(io.StringIO()):
            for args in (['--build-date', '2026-12-17'], ['--build-date', OLD, '--build-date', NEW]):
                with self.assertRaises(SystemExit) as exc:
                    reader.main([str(self.path)] + args)
                self.assertEqual(exc.exception.code, 2)
            read.assert_not_called()

    def test_pins_match_published_inputs(self):
        repo = Path(__file__).resolve().parents[2]
        self.assertCountEqual(BUILDS, reader.TRANSFERS)
        self.assertLessEqual(reader.ADDITIONAL_TRANSFERS.keys(), reader.TRANSFERS.keys())
        for date, original in reader.TRANSFERS.items():
            report = (repo / f'docs/reports/android-builder-{date}.md').read_text()
            transfers = (original, *reader.ADDITIONAL_TRANSFERS.get(date, ()))
            self.assertEqual(len(transfers), len({item.digest for item in transfers}), date)
            for transfer in transfers:
                self.assertEqual(transfer.sorted_payloads, date in SORTED_BUILDS, date)
                for pin in (transfer.digest, transfer.root, transfer.manifest, f'{transfer.size:,}'):
                    self.assertIn(pin, report)
        builder = (repo / 'scripts/lab/build-android-rootfs.sh').read_text()
        for field, name in [('docker_version', 'docker-ce'), ('containerd_version', 'containerd.io')]:
            self.assertIn(f"{field}='{reader.PINS[name]}'", builder)
        self.assertEqual(reader.PINS['docker-ce'], reader.PINS['docker-ce-cli'])

    def test_external_pins_before_parsing(self):
        with self.fixture(), patch.object(reader, 'table') as parse:
            link = self.path.with_name('link')
            link.symlink_to(self.path)
            with self.assertRaises(OSError):
                reader.inventory(link)
            raw = self.path.read_bytes()
            for changed in (raw[:-1], raw + b'x', b'x' + raw[1:]):
                self.path.write_bytes(changed)
                with self.assertRaises(ValueError):
                    reader.inventory(self.path)
            parse.assert_not_called()

    def test_manifest_and_table_binding(self):
        for date in BUILDS:
            with self.fixture(date=date), self.assertRaises(ValueError):
                reader.TRANSFERS[date] = reader.TRANSFERS[date]._replace(manifest='f' * 64)
                reader.inventory(self.path, date)
        for kwargs in [dict(root='f' * 64), dict(data=self.tsv + b'extra\t1\n'), dict(symlink=True),
                       dict(name='../packages.tsv'), dict(name='docker.asc')]:
            with self.subTest(kwargs=kwargs), self.fixture(**kwargs), self.assertRaises(ValueError):
                reader.inventory(self.path)

    def test_layout_is_bound_to_selected_build(self):
        with self.fixture(date=OLD, layout=SORTED_BUILDS[0]), self.assertRaises(ValueError):
            reader.inventory(self.path, OLD)
        for date in SORTED_BUILDS:
            for change in (dict(layout=OLD), dict(data=b'changed')):
                with self.subTest(date=date, **change), self.fixture(date=date, **change):
                    with self.assertRaises(ValueError):
                        reader.inventory(self.path, date)

    def test_invalid_packages(self):
        mutations = [self.tsv[:-1], self.tsv + b'adb\t2\n', self.tsv + b'invalid\t1\tamd64\tii \n',
                     self.tsv + b'private/other\t1\n', self.tsv + b'xtra\t\xff\n', self.tsv + b'extra\t1\r\n']
        for name, version in self.rows.items():
            mutations.append(self.tsv.replace(f'{name}\t{version}\n'.encode(), b''))
            if name in reader.PINS:
                mutations.append(self.tsv.replace(f'{name}\t{version}\n'.encode(), f'{name}\t1\n'.encode()))
        for raw in mutations:
            with self.assertRaises(ValueError):
                reader.versions(raw)


if __name__ == '__main__':
    unittest.main()
