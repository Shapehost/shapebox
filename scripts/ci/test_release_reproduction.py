"""Tiny offline fixtures for the cross-runner release comparison."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).with_name('release_reproduction.py')
COMMIT = 'a' * 40
FIRST = dict(commit=COMMIT, archive=hashlib.sha256(b'archive').hexdigest(),
             companion=hashlib.sha256(b'companion').hexdigest(), key_id='b' * 64)
SECOND = dict(FIRST, key_id='c' * 64)


class Reproduction(unittest.TestCase):
    def invoke(self, *args, ok=False, **env):
        result = subprocess.run([sys.executable, '-IB', SCRIPT, *args], env=dict(os.environ, **env),
                                capture_output=True, text=True, timeout=10)
        if ok:
            self.assertEqual((result.returncode, result.stderr), (0, ''))
        else:
            self.assertEqual((result.returncode, result.stdout, result.stderr),
                             (1, '', 'Release reproduction refused\n'))
        return result.stdout

    def test_record(self):
        with tempfile.TemporaryDirectory() as work:
            base = str(Path(work) / 'release')
            manifest = dict(source_commit=COMMIT, key_id=FIRST['key_id'], archive=dict(sha256=FIRST['archive']),
                            files=[dict(path='bin/shapebox', sha256=FIRST['companion'])])
            Path(base + '.manifest.json').write_text(json.dumps(manifest))
            archive, companion = Path(base + '.tar.gz'), Path(base + '.shapebox')
            archive.write_bytes(b'archive')
            companion.write_bytes(b'companion')
            self.assertEqual(self.invoke('record', base, COMMIT, ok=True), json.dumps(FIRST, separators=(',', ':')) + '\n')
            self.invoke('record', base, 'd' * 40)
            for path in (archive, companion):
                original = path.read_bytes()
                path.write_bytes(b'changed')
                self.invoke('record', base, COMMIT)
                path.write_bytes(original)

    def test_compare(self):
        def compare(raw, commit=COMMIT, ok=False):
            return self.invoke('compare', FIRST_RECORD=json.dumps(FIRST), SECOND_RECORD=raw, GITHUB_SHA=commit, ok=ok)

        valid = json.dumps(SECOND)
        self.assertEqual(compare(valid, ok=True), 'Release payloads match archive={archive} companion={companion}\n'.format(**FIRST))
        compare(valid, 'd' * 40)
        for raw in ('', '[]', 'null', '{"commit":"' + COMMIT + '",' + valid[1:], json.dumps(FIRST),
                    json.dumps(dict(SECOND, extra=True)), json.dumps(dict(SECOND, key_id=None)),
                    json.dumps(dict(SECOND, key_id='0' * 64)), json.dumps(dict(SECOND, key_id='G' * 64))):
            with self.subTest(raw=raw):
                compare(raw)
        for key in SECOND:
            row = SECOND.copy()
            del row[key]
            with self.subTest(missing=key):
                compare(json.dumps(row))
            if key != 'key_id':
                with self.subTest(changed=key):
                    compare(json.dumps(dict(SECOND, **{key: 'd' * len(SECOND[key])})))


if __name__ == '__main__':
    unittest.main()
