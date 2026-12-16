"""Offline checks for isolated Colima fixture placement."""
import argparse
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('memory_probe', Path(__file__).with_name('memory_probe.py'))
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


class ProbeParentTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.home = self.root / 'home'
        self.parent = self.home / 'shared'
        self.home.mkdir(mode=0o700)
        self.parent.mkdir(mode=0o700)
        home = patch.object(Path, 'home', return_value=self.home)
        home.start()
        self.addCleanup(home.stop)

    def test_only_owned_private_subdirectory(self):
        self.assertEqual(probe.private_parent(str(self.parent)), self.parent)
        alias = self.home / 'alias'
        alias.symlink_to(self.parent, target_is_directory=True)
        for name in ('a,b', 'a\nb', 'a\rb'):
            (self.home / name).mkdir(mode=0o700)
        for path in [self.home, self.root, alias, Path('relative'), self.home / 'missing',
                     self.home / 'a,b', self.home / 'a\nb', self.home / 'a\rb']:
            with self.subTest(path=path), self.assertRaises(argparse.ArgumentTypeError):
                probe.private_parent(str(path))
        with patch.object(os, 'getuid', return_value=os.getuid() + 1):
            with self.assertRaises(argparse.ArgumentTypeError):
                probe.private_parent(str(self.parent))
        self.parent.chmod(0o755)
        with self.assertRaises(argparse.ArgumentTypeError):
            probe.private_parent(str(self.parent))

    def test_failure_removes_only_new_probe_directory(self):
        existing = self.parent / 'existing'
        existing.touch()

        def fail(name, root, phases):
            self.assertEqual(root.parent, self.parent)
            self.assertTrue(root.name.startswith('m3-memory-probe-'))
            self.assertEqual(root.stat().st_mode & 0o777, 0o700)
            raise RuntimeError('fixture failure')

        # Exercise main's lifecycle on hosts whose real UID differs from the lab Mac's.
        with patch.object(probe, 'private_parent', return_value=self.parent), \
                patch.object(probe, 'DOCKER', str(existing)), patch.object(probe, 'scenario', fail), \
                patch.object(os, 'getuid', return_value=501), patch.object(probe.sys, 'argv', [
                    'memory_probe.py', '--temp-parent', str(self.parent)]):
            with self.assertRaisesRegex(RuntimeError, 'fixture failure'):
                probe.main()
        self.assertEqual(list(self.parent.iterdir()), [existing])


if __name__ == '__main__':
    unittest.main()
