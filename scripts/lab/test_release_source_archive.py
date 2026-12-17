"""Small in-memory USTAR fixtures for offline build information replay."""
import gzip
import hashlib
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
from release_source_archive import inspect_archive
from release_source_manifest import BINARIES


class ArchiveReplay(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.archive = Path(work.name) / 'release.tar.gz'
        self.files = []
        self.blocks = []
        for name in ['LICENSE', *('bin/' + binary for binary in BINARIES), 'sbom/test.json']:
            payload = name.encode()
            header = tarfile.TarInfo(name)
            header.size = len(payload)
            header.mode = 0o755 if name.startswith('bin/') else 0o644
            self.files.append(dict(path=name, size=len(payload),
                                   sha256=hashlib.sha256(payload).hexdigest(), mode=header.mode))
            self.blocks.extend([header.tobuf(tarfile.USTAR_FORMAT), payload.ljust(512, b'\0')])
        self.raw = b''.join(self.blocks) + bytes(1024)

    def store(self, data):
        self.archive.write_bytes(data)
        return dict(archive=dict(name=self.archive.name, size=len(data),
                                 sha256=hashlib.sha256(data).hexdigest()), files=self.files)

    def test_only_one_private_program_at_a_time(self):
        paths = []

        def inspect(binary, path):
            self.assertFalse(any(previous.exists() for previous in paths))
            paths.append(path)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            return path.read_bytes()

        result = inspect_archive(self.archive, self.store(gzip.compress(self.raw)), inspect)
        self.assertEqual(result, {name: ('bin/' + name).encode() for name in BINARIES})
        self.assertFalse(any(path.exists() for path in paths))

    def test_container_identity_before_inspection(self):
        inspect = Mock()
        for key, value in [('size', 1), ('sha256', '0' * 64)]:
            record = self.store(gzip.compress(self.raw))
            record['archive'][key] = value
            with self.assertRaises(ValueError):
                inspect_archive(self.archive, record, inspect)
        inspect.assert_not_called()

    def test_rejects_malformed_content_even_with_matching_container_digest(self):
        header = tarfile.TarInfo.frombuf(self.blocks[0], 'utf-8', 'strict')
        for field, value in [('name', 'other'), ('uid', 1), ('mtime', 42), ('mode', 0o755),
                             ('size', 2), ('type', tarfile.SYMTYPE)]:
            original = getattr(header, field)
            setattr(header, field, value)
            with self.subTest(field=field), self.assertRaises(ValueError):
                raw = header.tobuf(tarfile.USTAR_FORMAT) + self.raw[512:]
                inspect_archive(self.archive, self.store(gzip.compress(raw)), Mock())
            setattr(header, field, original)
        for offset in (0, 512, 1023, 1536, len(self.raw) - 1536, len(self.raw) - 1):
            raw = bytearray(self.raw)
            raw[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                inspect_archive(self.archive, self.store(gzip.compress(raw)), Mock())
        for data in (gzip.compress(self.raw[:-512]), gzip.compress(self.raw + bytes(512)),
                     gzip.compress(self.raw)[:-4], gzip.compress(self.raw) + gzip.compress(b''),
                     gzip.compress(self.raw) + b'junk'):
            with self.assertRaises(ValueError):
                inspect_archive(self.archive, self.store(data), Mock())

    def test_failed_inspection_cleans_up(self):
        paths = []

        def fail(binary, path):
            paths.append(path)
            raise RuntimeError('inspection failed')

        with self.assertRaisesRegex(RuntimeError, 'inspection failed'):
            inspect_archive(self.archive, self.store(gzip.compress(self.raw)), fail)
        self.assertEqual(len(paths), 1)
        self.assertFalse(paths[0].exists())
