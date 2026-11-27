import contextlib
import hashlib
import io
import json
import os
import pathlib
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import browser_deps_archive as archive  # noqa: E402

A = b'alpha package bytes'
B = b'beta package bytes!!'


def entry(name, data, sources=None):
    return {'package': name.split('_')[0], 'version': '1', 'architecture': 'arm64', 'filename': name,
            'size': len(data), 'sha256': hashlib.sha256(data).hexdigest(),
            'sources': sources or [f'https://one.example/{name}', f'http://two.example/{name}']}


def lock():
    return {'version': 1, 'packages': [entry('liba_1.0-1_arm64.deb', A), entry('libb-tools_1.0-1_arm64.deb', B)]}


class Opener:
    def __init__(self, responses):
        self.responses = responses
        self.calls = []

    def __call__(self, url):
        self.calls.append(url)
        value = self.responses.get(url)
        if isinstance(value, Exception):
            raise value
        if value is None:
            raise OSError('404')
        return contextlib.closing(io.BytesIO(value))


class BrowserDepsArchiveTests(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)

    def write(self, name, data):
        (self.dir / name).write_bytes(data)

    def test_committed_lock_pins_the_report_versions(self):
        pinned = archive.load_lock()
        by_name = {p['package']: p for p in pinned['packages']}
        self.assertEqual(set(by_name), {'libnss3', 'libnss3-tools'})
        for p in by_name.values():
            self.assertEqual((p['version'], p['architecture']), ('2:3.98-1ubuntu0.3', 'arm64'))
            self.assertTrue(p['sources'][0].startswith('https://launchpad.net/'))
        self.assertEqual(by_name['libnss3']['sha256'], 'dbdcb63bf349baea2c8dcbd28166ca2b659bed428e5712dbd667dfc068abfe1a')
        self.assertEqual(by_name['libnss3-tools']['sha256'], 'f6f1f244dcf90322f2c8733589c35ee0c66f647ea065b1ac9f5452afe110c4dd')

    def test_verify_accepts_exact_set(self):
        self.write('liba_1.0-1_arm64.deb', A)
        self.write('libb-tools_1.0-1_arm64.deb', B)
        self.assertEqual(archive.verify(self.dir, lock()), ['liba_1.0-1_arm64.deb', 'libb-tools_1.0-1_arm64.deb'])

    def test_verify_refuses_substitutes(self):
        cases = {
            'same size, other bytes': (b'ALPHA package bytes', 'sha256 mismatch'),
            'other size': (A + b'x', 'size'),
        }
        for label, (data, message) in cases.items():
            with self.subTest(label):
                self.write('liba_1.0-1_arm64.deb', data)
                self.write('libb-tools_1.0-1_arm64.deb', B)
                with self.assertRaisesRegex(archive.ArchiveError, message):
                    archive.verify(self.dir, lock())

    def test_verify_refuses_missing_extra_and_symlinked_entries(self):
        self.write('libb-tools_1.0-1_arm64.deb', B)
        with self.assertRaisesRegex(archive.ArchiveError, 'missing'):
            archive.verify(self.dir, lock())
        self.write('liba_1.0-1_arm64.deb', A)
        self.write('liba_1.1-1_arm64.deb', A)
        with self.assertRaisesRegex(archive.ArchiveError, 'unexpected'):
            archive.verify(self.dir, lock())
        os.unlink(self.dir / 'liba_1.1-1_arm64.deb')
        outside = pathlib.Path(tempfile.mkdtemp()) / 'real.deb'
        outside.write_bytes(A)
        self.addCleanup(shutil.rmtree, outside.parent)
        os.unlink(self.dir / 'liba_1.0-1_arm64.deb')
        os.symlink(outside, self.dir / 'liba_1.0-1_arm64.deb')
        with self.assertRaisesRegex(archive.ArchiveError, 'without following links'):
            archive.verify(self.dir, lock())

    def test_fetch_uses_next_source_when_first_is_wrong_and_keeps_only_pinned_bytes(self):
        opener = Opener({
            'https://one.example/liba_1.0-1_arm64.deb': b'ALPHA package bytes',  # same size
            'http://two.example/liba_1.0-1_arm64.deb': A,
            'https://one.example/libb-tools_1.0-1_arm64.deb': B,
        })
        self.assertEqual(archive.fetch(self.dir, lock(), opener), ['liba_1.0-1_arm64.deb', 'libb-tools_1.0-1_arm64.deb'])
        self.assertEqual((self.dir / 'liba_1.0-1_arm64.deb').read_bytes(), A)
        self.assertEqual(sorted(os.listdir(self.dir)), ['liba_1.0-1_arm64.deb', 'libb-tools_1.0-1_arm64.deb'])
        self.assertNotIn('http://two.example/libb-tools_1.0-1_arm64.deb', opener.calls)
        again = Opener({})
        self.assertEqual(archive.fetch(self.dir, lock(), again), [])
        self.assertEqual(again.calls, [])

    def test_fetch_fails_closed_without_writing_unpinned_bytes(self):
        opener = Opener({
            'https://one.example/liba_1.0-1_arm64.deb': A + b'trailing',
            'http://two.example/liba_1.0-1_arm64.deb': OSError('gone'),
        })
        with self.assertRaisesRegex(archive.ArchiveError, 'no source matched the pin'):
            archive.fetch(self.dir, lock(), opener)
        self.assertEqual(os.listdir(self.dir), [])

    def test_fetch_reads_at_most_one_byte_past_the_pin(self):
        reads = []

        class Endless:
            def read(self, n=-1):
                reads.append(n)
                return b'x' * (n if n > 0 else 1 << 20)

        with self.assertRaisesRegex(archive.ArchiveError, 'no source matched the pin'):
            archive.fetch(self.dir, lock(), lambda url: contextlib.closing(Endless()))
        self.assertEqual(reads, [len(A) + 1, len(A) + 1])
        self.assertEqual(os.listdir(self.dir), [])

    def test_fetch_refuses_existing_mismatch_without_overwriting(self):
        self.write('liba_1.0-1_arm64.deb', b'ALPHA package bytes')
        opener = Opener({'https://one.example/liba_1.0-1_arm64.deb': A})
        with self.assertRaisesRegex(archive.ArchiveError, 'sha256 mismatch'):
            archive.fetch(self.dir, lock(), opener)
        self.assertEqual((self.dir / 'liba_1.0-1_arm64.deb').read_bytes(), b'ALPHA package bytes')
        self.assertEqual(opener.calls, [])

    def test_lock_rejects_unsafe_names_and_mismatched_sources(self):
        bad = {
            'traversal': entry('../liba_1.0-1_arm64.deb', A),
            'source basename': entry('liba_1.0-1_arm64.deb', A, ['https://one.example/other_1.0-1_arm64.deb']),
            'file url': entry('liba_1.0-1_arm64.deb', A, ['file:///tmp/liba_1.0-1_arm64.deb']),
        }
        for label, package in bad.items():
            with self.subTest(label):
                path = self.dir / 'lock.json'
                path.write_text(json.dumps({'version': 1, 'packages': [package]}))
                with self.assertRaises(archive.ArchiveError):
                    archive.load_lock(path)
                path.unlink()


    def test_refuses_symlinked_archive_directory(self):
        real = self.dir / 'real'
        real.mkdir()
        (real / 'liba_1.0-1_arm64.deb').write_bytes(A)
        (real / 'libb-tools_1.0-1_arm64.deb').write_bytes(B)
        link = self.dir / 'link'
        link.symlink_to(real)
        with self.assertRaisesRegex(archive.ArchiveError, 'real directory'):
            archive.verify(link, lock())
        with self.assertRaisesRegex(archive.ArchiveError, 'real directory'):
            archive.fetch(link, lock(), opener=Opener({}))

    def test_fetch_never_replaces_an_entry_created_during_download(self):
        intruder = b'planted while downloading'
        name = 'liba_1.0-1_arm64.deb'
        inner = Opener({f'https://one.example/{name}': A})

        def racing(url):
            (self.dir / name).write_bytes(intruder)
            return inner(url)
        with self.assertRaises(FileExistsError):
            archive.fetch(self.dir, {'version': 1, 'packages': [lock()['packages'][0]]}, opener=racing)
        self.assertEqual((self.dir / name).read_bytes(), intruder)
        self.assertEqual(sorted(os.listdir(self.dir)), [name])


if __name__ == '__main__':
    unittest.main()
