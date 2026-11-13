import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from service_split_smoke import require_no_persistent_namespaces


class NamespaceCleanupTests(unittest.TestCase):
    def test_missing_empty_and_unrelated_namespaces_are_safe(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'netns'
            require_no_persistent_namespaces(path)
            path.mkdir()
            require_no_persistent_namespaces(path)
            (path / 'unrelated-app').touch()
            require_no_persistent_namespaces(path)
            self.assertTrue((path / 'unrelated-app').exists())

    def test_owned_namespaces_retain_fixture(self):
        for name in ('ac-persistent-example', 'ac-qualification-example'):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                path = Path(directory)
                (path / name).touch()
                with self.assertRaisesRegex(RuntimeError, 'Persistent namespace remains'):
                    require_no_persistent_namespaces(path)
                self.assertTrue((path / name).exists())

    def test_file_and_symlinks_fail_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'file').touch()
            (root / 'link').symlink_to(root, target_is_directory=True)
            (root / 'dangling').symlink_to(root / 'absent')
            for name in ('file', 'link', 'dangling'):
                with self.subTest(name=name), self.assertRaises(RuntimeError):
                    require_no_persistent_namespaces(root / name)

    def test_permission_and_disappearance_errors_are_not_absence(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            with patch.object(Path, 'lstat', side_effect=PermissionError('denied')):
                with self.assertRaises(PermissionError):
                    require_no_persistent_namespaces(path)
            with patch('service_split_smoke.os.open', side_effect=FileNotFoundError('raced removal')):
                with self.assertRaises(FileNotFoundError):
                    require_no_persistent_namespaces(path)
            with patch('service_split_smoke.os.scandir', side_effect=PermissionError('denied')):
                with self.assertRaises(PermissionError):
                    require_no_persistent_namespaces(path)


if __name__ == '__main__':
    unittest.main()
