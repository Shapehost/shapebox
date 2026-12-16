"""Offline comparison against a synthetic Go module download cache."""
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_source_licences as review

KEY = ('example.org/Lib', 'v1.0.0')
H1 = 'h1:Mo935NmK4IlcZObCaJ9JGgTtqV2hPxjRM3ULv3jUfTU='
HEADER = b'\n' + review._RULE + b'Applies to:\n'
SHARED = (HEADER + b'  example.org/Lib v1.0.0 (LICENSE)\n  go go1.27.3 (LICENSE)\n'
          + b'Recognized as: MIT\n' + review._RULE + b'Terms\n')
CREDIT = HEADER + b'  example.org/Lib v1.0.0 (NOTICE.txt)\n' + review._RULE + b'Credit\n'


class LicenceText(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name).resolve()
        self.go = self.root / 'bin/go'
        (self.root / 'LICENSE').write_bytes(b'Terms\n')
        self.archive = self.root / 'cache/download/example.org/!lib/@v/v1.0.0.zip'
        self.archive.parent.mkdir(parents=True)
        self.write_zip()
        self.embedded = {'node-agent': {KEY: H1}, 'shapebox': {KEY: H1}}

    def write_zip(self, code=b'code', extra=None):
        with zipfile.ZipFile(self.archive, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
            for name, value in [('main.go', code), ('NOTICE.txt', b'Credit'), ('LICENSE', b'Terms\n')]:
                archive.writestr('example.org/Lib@v1.0.0/' + name, value)
            if extra:
                archive.writestr(extra, b'other')

    def check(self, notices=SHARED + CREDIT):
        return review.check_texts(notices, self.embedded, self.root, self.go)

    def test_shared_text_and_notice_without_final_newline(self):
        self.assertEqual(self.check(), dict(module_zips=1, attributions=3, distinct_texts=2))

    def test_mutated_or_misplaced_text(self):
        for changed in (SHARED, CREDIT, SHARED + CREDIT * 2, SHARED + CREDIT.rstrip(),
                        SHARED + CREDIT + b'\n', SHARED + CREDIT.replace(b'Credit', b'credit'),
                        SHARED.replace(b'Terms', b'TermS') + CREDIT,
                        SHARED + CREDIT.replace(b'NOTICE.txt', b'NOTICE'),
                        SHARED.replace(b'LICENSE', b'NOTICE.txt', 1) + CREDIT.replace(b'NOTICE.txt', b'LICENSE')):
            with self.assertRaises(ValueError):
                self.check(changed)
        (self.root / 'LICENSE').write_bytes(b'changed\n')
        with self.assertRaises(ValueError):
            self.check()

    def test_full_zip_hash_even_with_matching_sidecar(self):
        self.archive.with_suffix('.ziphash').write_text(H1)
        self.write_zip(code=b'changed')
        with self.assertRaisesRegex(ValueError, 'checksum mismatch'):
            self.check()
        self.embedded['shapebox'][KEY] = 'h1:different'
        with self.assertRaisesRegex(ValueError, 'conflicting'):
            self.check()

    def test_archive_constraints(self):
        with patch.object(review, '_MAX_ZIP', 1), self.assertRaises(ValueError):
            self.check()
        for extra in ('wrong/prefix', 'example.org/Lib@v1.0.0/../LICENSE'):
            self.write_zip(extra=extra)
            with self.assertRaisesRegex(ValueError, 'invalid module ZIP entry'):
                self.check()
        with self.assertWarns(UserWarning):
            self.write_zip(extra='example.org/Lib@v1.0.0/LICENSE')
        with self.assertRaisesRegex(ValueError, 'invalid module ZIP entry'):
            self.check()
        self.archive.write_bytes(b'corrupt')
        with self.assertRaisesRegex(ValueError, 'unreadable module ZIP'):
            self.check()

    def test_cache_paths(self):
        for path, version in (('../example', 'v1'), ('a/b', '../v1'), ('/absolute', 'v2')):
            with self.assertRaisesRegex(ValueError, 'invalid module cache component'):
                review._texts(self.root, path, version, H1)


if __name__ == '__main__':
    unittest.main()
