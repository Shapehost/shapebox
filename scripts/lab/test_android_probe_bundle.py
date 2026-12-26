"""Small synthetic archives only. No APK execution or extraction of nested archives."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import stat
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import android_probe_bundle as bundle  # noqa: E402


def digest(data):
    return hashlib.sha256(data).hexdigest()


PROBE = 'acceptance-inputs/android-api-probe.apk'
FILES = {
    'delivery.tar.gz': b'opaque delivery',
    'android-inputs.tar.gz': b'opaque android inputs',
    'acceptance-inputs/acceptance-plan.json': b'{"plan":1}\n',
    PROBE: b'synthetic probe\x00\xff',
    'acceptance-inputs/probe-build-receipt.json': b'{"probe":1}\n',
}


class ProbeBundle(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.root.chmod(0o700)
        self.path = self.root / 'acceptance.tar.gz'
        self.out = self.root / 'probe.apk'

    def pack(self, names=tuple(FILES), kind=tarfile.REGTYPE, files=FILES):
        with tarfile.open(self.path, 'w:gz') as archive:
            for name in names:
                entry = tarfile.TarInfo(name)
                entry.type = kind if name == PROBE else tarfile.REGTYPE
                if entry.islnk() or entry.issym():
                    entry.linkname = 'delivery.tar.gz'
                data = files.get(name, b'extra')
                entry.size = len(data) if entry.isfile() else 0
                archive.addfile(entry, io.BytesIO(data))
        return self.receipt(files)

    def receipt(self, files=FILES):
        raw = self.path.read_bytes()
        return dict(acceptance_archive_bytes=len(raw), acceptance_archive_sha256=digest(raw),
                    delivery_archive_sha256=digest(files['delivery.tar.gz']),
                    android_inputs_archive_sha256=digest(files['android-inputs.tar.gz']),
                    files={k: digest(v) for k, v in files.items() if k.startswith('acceptance-inputs/')})

    def refuse(self, receipt):
        with self.assertRaises((ValueError, OSError)):
            bundle.read_probe(self.path, receipt)
        self.assertFalse(self.out.exists())

    def test_only_probe_returned_after_all_members_verified(self):
        receipt = self.pack(reversed(FILES), tarfile.AREGTYPE)
        self.assertEqual(bundle.read_probe(self.path, receipt), FILES[PROBE])
        self.assertEqual(list(self.root.iterdir()), [self.path])

    def test_outer_pins_checked_before_tar_parser(self):
        receipt = self.pack()
        size = receipt['acceptance_archive_bytes']
        with patch.object(tarfile, 'open', side_effect=AssertionError('opened unverified tar')):
            for value in (True, float(size), size - 1, size + 1, 0, (64 << 20) + 1):
                with self.subTest(size=value):
                    self.refuse(dict(receipt, acceptance_archive_bytes=value))
            self.refuse(dict(receipt, acceptance_archive_sha256='0' * 64))

    def test_receipt_requires_exact_metadata(self):
        receipt = self.pack()
        pins = receipt['files']
        self.refuse(dict(receipt, files=dict(pins, extra=digest(b'extra'))))
        self.refuse(dict(receipt, files={k: v for k, v in pins.items() if k != PROBE}))
        for key in receipt:
            with self.subTest(missing=key):
                self.refuse({k: v for k, v in receipt.items() if k != key})

    def test_missing_and_duplicate_members(self):
        for name in FILES:
            with self.subTest(missing=name):
                self.refuse(self.pack(k for k in FILES if k != name))
            with self.subTest(duplicate=name):
                self.refuse(self.pack([*FILES, name]))

    def test_inner_pins_checked_even_after_probe(self):
        for name in FILES:
            with self.subTest(changed=name):
                self.pack([PROBE] + [k for k in FILES if k != PROBE],
                          files={**FILES, name: FILES[name] + b'changed'})
                self.refuse(self.receipt())

    def test_non_regular_members(self):
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.DIRTYPE, tarfile.FIFOTYPE):
            with self.subTest(kind=kind):
                self.refuse(self.pack(kind=kind))

    def test_extra_members(self):
        for name in ('unreviewed', './' + PROBE, '../probe.apk', str(self.out)):
            with self.subTest(name=name):
                self.refuse(self.pack([*FILES, name]))

    def test_probe_size_boundary(self):
        limit = 1 << 20
        exact = b'x' * limit
        receipt = self.pack(files={**FILES, PROBE: exact})
        self.assertEqual(bundle.read_probe(self.path, receipt), exact)
        for data in (b'', exact + b'x'):
            with self.subTest(size=len(data)):
                self.refuse(self.pack(files={**FILES, PROBE: data}))

    def test_invalid_archive_with_correct_outer_pins(self):
        self.pack()
        for raw in (b'not compressed', self.path.read_bytes()[:16]):
            with self.subTest(length=len(raw)):
                self.path.write_bytes(raw)
                self.refuse(self.receipt())

    def test_symlink_input(self):
        receipt = self.pack()
        target = self.path.rename(self.root / 'original')
        self.path.symlink_to(target)
        self.refuse(receipt)

    def test_stage_private_exclusive(self):
        bundle.stage(self.out, FILES[PROBE])
        info = self.out.lstat()
        self.assertEqual((stat.S_IMODE(info.st_mode), info.st_nlink), (0o600, 1))
        with self.assertRaises((ValueError, OSError)):
            bundle.stage(self.out, b'replacement')
        self.assertEqual(self.out.read_bytes(), FILES[PROBE])

    def test_stage_requires_private_real_directory(self):
        directory = self.root / 'public'
        directory.mkdir()
        directory.chmod(0o755)
        link = self.root / 'redirect'
        link.symlink_to(self.root, target_is_directory=True)
        for path in (directory / self.out.name, link / self.out.name, directory / '..' / self.out.name,
                     Path(self.out.name)):
            with self.subTest(path=path), self.assertRaises((ValueError, OSError)):
                bundle.stage(path, FILES[PROBE])
        self.assertFalse(self.out.exists())
        self.assertFalse(list(directory.iterdir()))

    def test_stage_refuses_symlink_destination(self):
        self.path.write_bytes(b'preserve')
        self.out.symlink_to(self.path)
        with self.assertRaises((ValueError, OSError)):
            bundle.stage(self.out, FILES[PROBE])
        self.assertTrue(self.out.is_symlink())
        self.assertEqual(self.path.read_bytes(), b'preserve')

    def test_cli_inspect_stage_and_refuse(self):
        pin = self.root / 'receipt.json'
        pin.write_text(json.dumps(self.pack()))
        args = ['--bundle', str(self.path)]
        with patch.object(bundle.inputs, 'RECEIPT', pin):
            for staged in (False, True):
                if staged:
                    args.extend(['--out', str(self.out)])
                with contextlib.redirect_stdout(io.StringIO()) as out:
                    self.assertEqual(bundle.main(args), 0)
                self.assertEqual(json.loads(out.getvalue()), dict(
                    staged=staged, bytes=len(FILES[PROBE]), probe_sha256=digest(FILES[PROBE])))
                self.assertEqual(self.out.exists(), staged)
            self.path.write_bytes(b'changed')
            with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(bundle.main(args), 2)
            self.assertEqual(out.getvalue(), '')
            self.assertEqual(set(json.loads(err.getvalue())), {'refused'})
            self.assertNotIn(str(self.root), err.getvalue())
            self.assertEqual(self.out.read_bytes(), FILES[PROBE])


if __name__ == '__main__':
    unittest.main()
