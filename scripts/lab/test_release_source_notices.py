"""Offline publication checks using the repository's browser sources."""
import hashlib
import json
from pathlib import Path
import sys
import unittest

LAB = Path(__file__).resolve().parent
ROOT = LAB.parents[1]
sys.path.insert(0, str(LAB))
import release_source_notices as check  # noqa: E402

COMMIT = 'abcde12345' * 4
LINK = f'https://github.com/Shapehost/shapebox/blob/{COMMIT}/internal/httpapi/vendor/novnc/core/rfb.js'
RULE = b'=' * 78 + b'\n'


def encoded(data):
    return json.dumps(data).encode()


class SourceNotices(unittest.TestCase):
    def setUp(self):
        self.public = {path: (ROOT / path).read_bytes() for path in check.PUBLIC_PATHS}
        self.provenance = json.loads(self.public[check.PROVENANCE])
        self.notices = (f'THIRD-PARTY NOTICES for shapebox v1.0.0 (source commit {COMMIT})\n'
                        f'\n{LINK}\n').encode()
        packages = [{'name': 'bin/control-plane',
                     'sourceInfo': f'Go main module example built from source commit {COMMIT} with go1.27.3'}]
        files = []
        for path, name, version, licence in (
            ('novnc/LICENSE.txt', 'noVNC', '1.7.0', 'MPL-2.0'),
            ('novnc/vendor/pako/LICENSE', 'pako', '1.0.3', 'MIT'),
            ('addon-fit-LICENSE', '@xterm/addon-fit', '0.11.0', 'MIT'),
            ('xterm-LICENSE', '@xterm/xterm', '6.0.0', 'MIT'),
        ):
            packages.append({'name': name, 'versionInfo': version})
            text = self.public[check.VENDOR + path]
            self.notices += (b'\n' + RULE + b'Applies to:\n'
                             + f'  {name} {version} ({path.removeprefix("novnc/")})\n'.encode()
                             + f'Recognized as: {licence}\n'.encode() + RULE + text.removesuffix(b'\n') + b'\n')
        for path in (check.RFB, *check.LICENCES):
            digest = hashlib.sha256(self.public[path]).hexdigest()
            files.append({'fileName': './' + path,
                          'checksums': [{'algorithm': 'SHA256', 'checksumValue': digest}]})
        self.spdx = {'spdxVersion': 'SPDX-2.3', 'packages': packages, 'files': files}

    def verify(self, **changes):
        args = dict(commit=COMMIT, public=self.public, notices=self.notices, spdx=encoded(self.spdx))
        return check.check_notices(**{**args, **changes})

    def test_summary(self):
        self.assertEqual(self.verify(), {
            'source_url': LINK, 'browser_licences': 4,
            'rfb_sha256': self.provenance['files']['core/rfb.js']})

    def test_exact_input_set(self):
        for path in check.PUBLIC_PATHS:
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.verify(public={k: v for k, v in self.public.items() if k != path})
        with self.assertRaises(ValueError):
            self.verify(public={**self.public, 'unexpected': b'bytes'})

    def test_source_reference(self):
        for commit in (COMMIT.upper(), COMMIT[:7], COMMIT + '\n', '0' * 40):
            with self.subTest(commit=commit), self.assertRaises(ValueError):
                self.verify(commit=commit)
        for link in ('', LINK + '?raw=yes', LINK.replace(COMMIT, 'main'), LINK + '\n' + LINK):
            with self.subTest(link=link), self.assertRaises(ValueError):
                self.verify(notices=self.notices.replace(LINK.encode(), link.encode()))
        with self.assertRaises(ValueError):
            self.verify(notices=self.notices.replace(COMMIT.encode(), b'0' * 40, 1))
        self.public['NOTICE'] = b'no public repository'
        with self.assertRaises(ValueError):
            self.verify()

    def test_patch_scope_and_hashes(self):
        patch, = self.provenance['local_patches']
        for patches in ([], [patch, patch], [None], [{**patch, 'file': 'other.js'}],
                        [{**patch, 'upstream_sha256': 'a' * 64}], [{**patch, 'patched_sha256': 'a' * 64}]):
            self.public[check.PROVENANCE] = encoded({**self.provenance, 'local_patches': patches})
            with self.subTest(patches=patches), self.assertRaises(ValueError):
                self.verify()
        for path in ('core/rfb.js', 'LICENSE.txt', 'vendor/pako/LICENSE'):
            files = {**self.provenance['files'], path: 'a' * 64}
            self.public[check.PROVENANCE] = encoded({**self.provenance, 'files': files})
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.verify()

    def test_public_bytes(self):
        for path in (check.RFB, *check.LICENCES):
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.verify(public={**self.public, path: self.public[path] + b'x'})

    def test_spdx_bindings(self):
        files = self.spdx['files']
        for row in files:
            checks = row['checksums']
            for replacement in ([], checks * 2, [{**checks[0], 'checksumValue': '0' * 64}]):
                row['checksums'] = replacement
                with self.subTest(path=row['fileName']), self.assertRaises(ValueError):
                    self.verify()
            row['checksums'] = checks
        for rows in (None, files[1:], files + files, [None]):
            with self.assertRaises(ValueError):
                self.verify(spdx=encoded({**self.spdx, 'files': rows}))
        with self.assertRaises(ValueError):
            self.verify(spdx=encoded(self.spdx).replace(COMMIT.encode(), b'0' * 40))

    def test_licence_text_and_attribution(self):
        for path in check.LICENCES:
            text = self.public[path]
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.verify(notices=self.notices.replace(text, text + b'extra'))
        with self.assertRaises(ValueError):
            self.verify(notices=self.notices.replace(b'  noVNC ', b'  other '))

    def test_ambiguous_documents(self):
        for bad in (b'[]', b'\xff', b'{"a":NaN}', b'{"a":1,"a":2}'):
            with self.assertRaises(ValueError):
                self.verify(spdx=bad)
        with self.assertRaises(ValueError):
            self.verify(spdx=b'{"files":[],' + encoded(self.spdx)[1:])
        self.public[check.PROVENANCE] = b'{"local_patches":[],' + encoded(self.provenance)[1:]
        with self.assertRaises(ValueError):
            self.verify()


if __name__ == '__main__':
    unittest.main()
