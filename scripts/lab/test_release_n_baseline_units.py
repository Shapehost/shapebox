"""Use only a private fake root and synthetic systemd results."""
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_n_baseline_units as tool
import release_n_reinstall_preflight as check


def systemctl(argv, **kwargs):
    unit = argv[-1]
    raw = ('UnitFileState=\nId=' + unit + '\nLoadState=not-found\nActiveState=inactive\n'
           'SubState=dead\nMainPID=0\nFragmentPath=\nDropInPaths=\n').encode()
    return subprocess.CompletedProcess(argv, 4, raw, b'')


class BaselineUnits(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for path in tool.DEFAULT_PATHS | {tool.SYSTEMCTL}:
            self.local(path).parent.mkdir(parents=True, exist_ok=True)
        for directory in self.root.rglob('*'):
            directory.chmod(0o700)
        self.local(tool.DEFAULT_DATA).chmod(0o700)
        self.local(tool.SYSTEMCTL).touch(mode=0o755)
        self.local(tool.SYSTEMCTL).chmod(0o755)
        self.run = Mock(side_effect=systemctl)
        self.host = Mock()
        self.host.open.side_effect = self.open_directory
        self.host.close.side_effect = os.close
        self.host.fstat.side_effect = lambda fd: self.identity(os.fstat(fd))
        self.host.lstat.side_effect = lambda name, dir_fd: self.identity(os.lstat(name, dir_fd=dir_fd))
        self.host.geteuid.return_value = 0

    def local(self, path):
        return self.root / path.lstrip('/')

    def open_directory(self, path, flags, dir_fd=None):
        self.assertEqual(flags, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY | os.O_CLOEXEC)
        if dir_fd is None:
            self.assertEqual(path, '/')
            return os.open(self.root, flags)
        self.assertTrue(path not in ('', '.', '..') and '/' not in path)
        return os.open(path, flags, dir_fd=dir_fd)

    @staticmethod
    def identity(st):
        return SimpleNamespace(st_uid=0, st_gid=0, st_mode=st.st_mode, st_dev=st.st_dev, st_ino=st.st_ino)

    def invoke(self, expected=2, args=(), platform='linux'):
        out, err = io.StringIO(), io.StringIO()
        with patch.object(tool, 'os', self.host), patch.object(tool.sys, 'platform', platform), \
                patch.object(tool.subprocess, 'run', self.run), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = tool.main(args)
        self.assertEqual(code, expected)
        if expected == 2:
            self.assertEqual((out.getvalue(), err.getvalue()), ('', 'v3 path and unit observation refused\n'))
            return None
        self.assertEqual(err.getvalue(), '')
        return json.loads(out.getvalue())

    def test_exact_v3_projection_and_fixed_calls(self):
        expected = dict(load_state='not-found', active_state='inactive', main_pid=0, fragment_path='',
                        drop_ins=[], unit_file_state='')
        self.assertEqual(self.invoke(0), dict(paths=dict.fromkeys(check.DEFAULT_PATHS, 'absent'),
                                              units=dict.fromkeys(check.UNITS, expected)))
        self.assertEqual((len(check.DEFAULT_PATHS), len(check.UNITS)), (46, 6))
        self.assertEqual(self.host.lstat.call_count, 2 * (len(check.DEFAULT_PATHS) + 1))
        self.assertEqual([call.args[0][-1] for call in self.run.call_args_list], sorted(check.UNITS))
        for call in self.run.call_args_list:
            self.assertEqual(call.args[0][:-1], ['/usr/bin/systemctl', '--system', '--no-pager', 'show', '--all',
                            '--property=Id,LoadState,ActiveState,SubState,MainPID,FragmentPath,DropInPaths,UnitFileState'])
            self.assertEqual(call.kwargs, dict(env=dict(LANG='C', LC_ALL='C', PATH='/usr/bin:/bin'),
                                               stdin=subprocess.DEVNULL, capture_output=True, timeout=10))

    def test_clean_zero_and_refusal_of_incomplete_systemctl(self):
        def changed(argv, **kwargs):
            result = systemctl(argv)
            result.returncode = 0
            return result
        self.run.side_effect = changed
        self.invoke(0)
        name = sorted(tool.UNITS)[0]
        raw = systemctl([name]).stdout
        self.run.side_effect = None
        for bad in (b'', raw[:-1], raw + b'Id=other\n', raw + b'MainPID=0\n', raw + b'\xff\n',
                    raw.replace(name.encode(), b'other'), raw.replace(b'not-found', b'loaded'),
                    raw.replace(b'inactive', b'active'), raw.replace(b'dead', b'failed'),
                    raw.replace(b'0', b'7'), raw.replace(b'DropInPaths=', b'DropInPaths=/override'),
                    raw.replace(b'FragmentPath=', b'FragmentPath=/private'), raw.replace(b'UnitFileState=\n', b'')):
            with self.subTest(bad=bad):
                self.run.reset_mock()
                self.run.return_value = subprocess.CompletedProcess([], 0, bad, b'')
                self.invoke()
                self.run.assert_called_once()
        for code, stderr in ((1, b''), (4, b'private diagnostics')):
            self.run.reset_mock()
            self.run.return_value = subprocess.CompletedProcess([], code, raw, stderr)
            self.invoke()
            self.run.assert_called_once()
        self.run.side_effect = subprocess.TimeoutExpired('private', 10)
        self.invoke()

    def test_existing_paths_and_dangling_links_preserved(self):
        for path in sorted(check.DEFAULT_PATHS):
            leaf = self.local(path)
            leaf.symlink_to('absent')
            self.invoke()
            self.assertTrue(leaf.is_symlink())
            leaf.unlink()
        self.local(check.DATA).mkdir()
        self.invoke()
        self.run.assert_not_called()

    def test_ancestor_and_binary_protection(self):
        data = self.local(tool.DEFAULT_DATA)
        data.chmod(0o755)
        self.invoke()
        data.chmod(0o700)
        opt = self.local('/opt')
        opt.chmod(0o777)
        self.invoke()
        opt.rmdir()
        self.invoke()
        opt.symlink_to('run')
        self.invoke()
        opt.unlink()
        opt.mkdir(mode=0o700)
        binary = self.local(tool.SYSTEMCTL)
        binary.chmod(0o666)
        self.invoke()
        binary.unlink()
        self.invoke()
        binary.symlink_to('missing')
        self.invoke()
        self.run.assert_not_called()

    def test_foreign_ancestor_and_failure_other_than_absence(self):
        for field in ('st_uid', 'st_gid'):
            def foreign(fd):
                st = self.identity(os.fstat(fd))
                setattr(st, field, 123)
                return st
            self.host.fstat.side_effect = foreign
            self.invoke()
        self.host.fstat.side_effect = lambda fd: self.identity(os.fstat(fd))
        self.host.lstat.side_effect = PermissionError('private error')
        self.invoke()
        self.run.assert_not_called()

    def test_recheck_refuses_residue_or_replaced_parent(self):
        opt = self.local('/opt')
        def change(argv, **kwargs):
            if argv[-1] == sorted(tool.UNITS)[-1]:
                opt.rename(self.root / 'saved')
                opt.mkdir(mode=0o700)
            return systemctl(argv)
        self.run.side_effect = change
        self.invoke()
        self.assertEqual(self.run.call_count, len(check.UNITS))

    def test_wrong_platform_user_or_options(self):
        self.invoke(args=['--apply'])
        self.invoke(platform='darwin')
        self.host.geteuid.return_value = 1000
        self.invoke()
        self.host.open.assert_not_called()
        self.run.assert_not_called()


if __name__ == '__main__':
    unittest.main()
