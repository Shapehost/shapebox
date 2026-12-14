import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from checkpoint_network_manifest import BINS, MIB, network_inputs, render
from checkpoint_network_config import NAMES
from qualification_provenance_fixture import NAME


class ManifestTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.binaries = Path(tmp.name)
        for name in BINS:
            path = self.binaries / Path(name).name
            path.write_bytes(b'local-fixture')
            path.chmod(0o755)
        self.sources = sorted(network_inputs() - BINS)

    def archive(self, entries):
        data = io.BytesIO()
        with tarfile.open(fileobj=data, mode='w') as archive:
            for name in entries:
                info = tarfile.TarInfo(name)
                blob = b'' if name == 'empty.log' else b'input'
                info.size = len(blob)
                archive.addfile(info, io.BytesIO(blob))
        data.seek(0)
        return data

    def test_exact_pins_and_compact_bytes(self):
        self.assertEqual(BINS, {'bin/' + name for name in (*NAMES, NAME)})
        self.assertIn('scripts/lab/checkpoint_joint_capacity.py', self.sources)
        raw = render(self.archive(self.sources + ['empty.log']), self.binaries)
        expected = {key: hashlib.sha256(b'input').hexdigest() for key in self.sources}
        expected.update({key: hashlib.sha256(b'local-fixture').hexdigest() for key in BINS})
        expected['empty.log'] = hashlib.sha256(b'').hexdigest()
        self.assertEqual(raw, json.dumps(expected, sort_keys=True, separators=(',', ':')).encode())
        self.assertEqual(raw, render(self.archive(['empty.log'] + self.sources[::-1]), self.binaries))

    def test_incomplete_or_foreign_sources(self):
        for name in ('../outside', '/absolute', 'x/../y', 'source-sha256.json', 'x.pyc',
                     'bin/node-agent', self.sources[0]):
            with self.subTest(name=name), self.assertRaises(ValueError):
                render(self.archive(self.sources + [name]), self.binaries)
        self.sources.remove('scripts/lab/checkpoint_joint_capacity.py')
        with self.assertRaisesRegex(ValueError, 'Missing required'):
            render(self.archive(self.sources), self.binaries)

    def test_wrong_binary(self):
        path = self.binaries / 'lab-network-io'
        with path.open('wb') as stream:
            stream.truncate(64 * MIB + 1)
        with self.assertRaisesRegex(ValueError, 'file size'):
            render(self.archive(self.sources), self.binaries)
        path.unlink()
        path.symlink_to(self.binaries / 'node-agent')
        with self.assertRaises(OSError):
            render(self.archive(self.sources), self.binaries)

    def test_over_budget_even_after_compaction(self):
        names = [str(i) + '/' + '/'.join(['a' * 180] * 8) for i in range(700)]
        with self.assertRaisesRegex(ValueError, '1 MiB'):
            render(self.archive(self.sources + names), self.binaries)


if __name__ == '__main__':
    unittest.main()
