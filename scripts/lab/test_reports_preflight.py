import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from service_split_smoke import require_lab_storage


class ReportsPreflightTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name).resolve()/'reports'
        self.original=Path.lstat

    def root_stat(self,path):
        # Real local filesystem/type/mode; controlled UID/GID for non-root runners.
        values=list(self.original(path));values[4]=values[5]=0
        return os.stat_result(values)

    def test_missing_parent_clear_refusal_without_creation(self):
        with patch.object(Path,'lstat',lambda path:self.root_stat(path)), self.assertRaisesRegex(RuntimeError,'prerequisite missing'):
            require_lab_storage(self.path)
        self.assertFalse(self.path.exists())

    def test_protected_existing_directory_preserved(self):
        self.path.mkdir(mode=0o700);(self.path/'old-report').write_text('preserve')
        with patch.object(Path,'lstat',lambda path:self.root_stat(path)):require_lab_storage(self.path)
        self.assertEqual((self.path/'old-report').read_text(),'preserve')

    def test_wrong_mode_refused(self):
        self.path.mkdir(mode=0o700)
        self.path.chmod(0o755)
        with patch.object(Path,'lstat',lambda path:self.root_stat(path)),self.assertRaisesRegex(RuntimeError,'mode0700'):
            require_lab_storage(self.path)

    def test_data_root_mode0755_refused(self):
        data=self.path.parent/'data'
        data.mkdir(mode=0o700)
        data.chmod(0o755)
        with patch.object(Path,'lstat',lambda path:self.root_stat(path)),self.assertRaisesRegex(RuntimeError,'mode0700'):
            require_lab_storage(data)
        self.assertEqual(data.stat().st_mode & 0o777,0o755)

    def test_file_and_symlink_refused(self):
        self.path.touch()
        with patch.object(Path,'lstat',lambda path:self.root_stat(path)),self.assertRaisesRegex(RuntimeError,'Unsafe lab storage'):
            require_lab_storage(self.path)
        self.path.unlink();self.path.symlink_to(self.path.parent,target_is_directory=True)
        with patch.object(Path,'lstat',lambda path:self.root_stat(path)),self.assertRaisesRegex(RuntimeError,'Unsafe lab storage'):
            require_lab_storage(self.path)

    def test_foreign_owner_refused(self):
        self.path.mkdir(mode=0o700)
        def foreign(path):
            values=list(self.original(path));values[4]=12345;return os.stat_result(values)
        with patch.object(Path,'lstat',foreign),self.assertRaisesRegex(RuntimeError,'Unsafe lab storage'):
            require_lab_storage(self.path)

    def test_writable_ancestor_refused(self):
        self.path.mkdir(mode=0o700)
        def unsafe(path):
            values=list(self.root_stat(path))
            if path==self.path.parent:values[0]|=0o020
            return os.stat_result(values)
        with patch.object(Path,'lstat',unsafe),self.assertRaisesRegex(RuntimeError,'Unsafe lab storage'):
            require_lab_storage(self.path)


if __name__=='__main__':unittest.main()
