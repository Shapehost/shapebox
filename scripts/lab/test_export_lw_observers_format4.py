"""Local filesystem checks only. No shell payload is executed."""

import hashlib
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import export_lw_observers_format4 as tool  # noqa: E402


class Export(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.parent = Path(tmp.name)
        self.dest = self.parent / tool.DEST
        self.payloads = tool.observers.candidates()
        self.expected = subprocess.check_output([sys.executable, '-IB', tool.observers.__file__])
        report = (tool.observers.ROOT / 'docs/reports/format4-lab-payloads-2026-12-15.md').read_text()
        self.assertEqual(len(self.expected.splitlines()), 3)
        for line in self.expected.decode().splitlines():
            self.assertIn(line.split()[1], report)

    def invoke(self, expected, *args, status=2):
        result = subprocess.run([sys.executable, '-IB', tool.__file__, *args], input=expected,
                                capture_output=True, cwd=self.parent, timeout=10)
        self.assertEqual(result.returncode, status, result.stderr)
        self.assertEqual(result.stdout, b'' if status else expected)
        if status:
            self.assertIn(b'export refused', result.stderr)

    def test_exact_copies_no_overwrite(self):
        self.invoke(self.expected, status=0)
        self.assertEqual(stat.S_IMODE(self.dest.stat().st_mode), 0o700)
        self.assertEqual(set(os.listdir(self.dest)), set(self.payloads))
        for line in self.expected.decode().splitlines():
            name, digest = line.split()
            path = self.dest / name
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(path.read_bytes(), self.payloads[name])
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest)
        file = self.dest / tool.observers.OPS
        file.write_bytes(b'preserved')
        self.invoke(self.expected)
        self.assertEqual(file.read_bytes(), b'preserved')

    def test_no_creation_on_unreviewed_input(self):
        lines = self.expected.splitlines(keepends=True)
        other_digest = self.expected[:-2] + (b'0' if self.expected[-2:-1] != b'0' else b'1') + b'\n'
        for bad in (b'', b'x' * 1025, self.expected[:-1], self.expected + lines[0],
                    self.expected.replace(lines[0], lines[1]), b''.join(reversed(lines)),
                    self.expected.replace(b'.sh ', b'.sh  '), other_digest):
            self.invoke(bad)
            self.assertFalse(os.path.lexists(self.dest))
        self.invoke(self.expected, '--dispatch')
        self.assertFalse(os.path.lexists(self.dest))

    def test_refuse_shared_parent_and_existing_link(self):
        self.parent.chmod(0o750)
        self.invoke(self.expected)
        self.assertFalse(self.dest.exists())
        self.parent.chmod(0o700)
        other = self.parent / 'other'
        other.mkdir(mode=0o700)
        self.dest.symlink_to(other)
        self.invoke(self.expected)
        self.assertTrue(self.dest.is_symlink())
        self.assertEqual(list(other.iterdir()), [])

    def test_detect_changed_output_before_success(self):
        original = tool.verify

        def tamper(directory, payloads):
            (self.dest / tool.observers.NET).write_bytes(b'different')
            original(directory, payloads)

        cwd = Path.cwd()
        try:
            os.chdir(self.parent)
            with patch.object(tool, 'verify', tamper), self.assertRaises(ValueError):
                tool.export(self.expected)
        finally:
            os.chdir(cwd)
        self.invoke(self.expected)


if __name__ == '__main__':
    unittest.main()
