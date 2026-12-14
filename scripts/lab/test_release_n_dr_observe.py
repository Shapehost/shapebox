"""Relocated, offline DR collector fixtures. Never probe installed host paths."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_n_dr_observe as tool  # noqa: E402


class Observe(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.bin = self.root / 'opt/shapebox/bin'
        self.bin.mkdir(parents=True)
        for part in (self.bin, self.bin.parent, self.bin.parent.parent):
            part.chmod(0o755)
        self.expected = {}
        for name in ('control-plane', 'control-plane-recovery', 'shapebox'):
            path = self.bin / name
            data = name.encode() * 90000
            path.write_bytes(data)
            path.chmod(0o755)
            self.expected['/opt/shapebox/bin/' + name] = hashlib.sha256(data).hexdigest()

    def collect(self):
        return tool.collect(self.root, os.geteuid(), os.getegid())

    def test_hashes_and_fixed_cli(self):
        result = self.collect()
        self.assertEqual(result, {'release_sha256': self.expected})
        with patch.object(tool, 'collect', return_value=result) as collect, contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(tool.main([]), 0)
            collect.assert_called_once_with('/', 0, 0)
            self.assertEqual(out.getvalue(), json.dumps(result, sort_keys=True, separators=(',', ':')))

    def test_cli_no_partial_output_or_overrides(self):
        with patch.object(tool, 'collect', side_effect=OSError('private')) as collect, \
                contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(tool.main([str(self.root)]), 2)
            collect.assert_not_called()
            self.assertEqual(tool.main([]), 2)
            self.assertEqual(out.getvalue(), '')
            self.assertNotIn('private', err.getvalue())

    def test_metadata_refusals(self):
        for uid, gid in ((os.geteuid()+1, os.getegid()), (os.geteuid(), os.getegid()+1)):
            with self.assertRaises(ValueError):
                tool.collect(self.root, uid, gid)
        for part in (self.bin, self.bin.parent, self.bin.parent.parent):
            part.chmod(0o775)
            with self.assertRaises(ValueError):
                self.collect()
            part.chmod(0o755)
        path = self.bin / 'control-plane'
        for mode in (0o644, 0o775, 0o4755):
            path.chmod(mode)
            with self.assertRaises(ValueError):
                self.collect()
        path.chmod(0o755)
        for size in (0, tool.MAX_BYTES+1):
            with path.open('wb') as f:
                f.truncate(size)
            with self.assertRaises(ValueError):
                self.collect()

    def test_links_and_nonregular(self):
        path = self.bin / 'shapebox'
        real = self.root / 'other'
        os.link(path, real)
        with self.assertRaises(ValueError):
            self.collect()
        path.unlink()
        path.symlink_to(real)
        with self.assertRaises(ValueError):
            self.collect()
        path.unlink()
        os.mkfifo(path)
        with self.assertRaises(ValueError):
            self.collect()
        path.unlink()
        real.rename(path)
        self.bin.rename(real)
        self.bin.symlink_to(real)
        with self.assertRaises(ValueError):
            self.collect()

    def test_change_during_final_read(self):
        original = tool.digest
        path = self.bin / 'control-plane'

        def alter_first(fd, size):
            if size == (self.bin / 'shapebox').stat().st_size:
                with path.open('r+b') as f:
                    f.write(b'X')
                os.utime(path, (1, 1))
            return original(fd, size)

        with patch.object(tool, 'digest', side_effect=alter_first), self.assertRaises(ValueError):
            self.collect()

    def test_replaced_directory_during_hash(self):
        original = tool.digest

        def replace(fd, size):
            if self.bin.exists() and not self.bin.is_symlink():
                self.bin.rename(self.root / 'previous')
                self.bin.symlink_to(self.root / 'previous')
            return original(fd, size)

        with patch.object(tool, 'digest', side_effect=replace), self.assertRaises(ValueError):
            self.collect()


if __name__ == '__main__':
    unittest.main()
