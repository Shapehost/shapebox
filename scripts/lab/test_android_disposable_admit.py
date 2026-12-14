#!/usr/bin/env python3
"""Exercise the guest-local preflight with synthetic observations, no root or VM."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
import android_disposable_admit as tool  # noqa: E402


class Admission(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.identity = str(uuid.uuid4())
        record = dict(version='v0.0.0-lab', rev='a' * 40, hashes={'archive': 'b' * 64},
                      manifest_files={'bin/guest-agent': 'c' * 64, 'bin/node-agent': 'd' * 64})
        _, plan = tool.bundle.render(record, 'e' * 64, self.identity)
        self.raw = plan.encode()
        self.plan = json.loads(plan)
        self.pin = tool.sha_text(self.raw)

    def test_exact_plan_and_inputs(self):
        self.assertIn('android_disposable_admit.py', self.plan['build_commands'][3])
        inputs = self.plan['inputs']
        calls = []

        def observed(path, limit, metadata=False):
            calls.append(path)
            return self.raw if metadata else inputs[str(path)]

        with patch.object(tool, 'protected', observed), patch.object(tool, 'host', return_value='boot') as host, \
                patch.object(tool, 'workspace', return_value={}):
            result = tool.admission(self.pin)
            host.assert_called_once_with(self.identity)
            self.assertEqual(calls, [tool.PLAN] + list(map(Path, inputs)))
            self.assertFalse(result['qualified'])
            for path, digest in inputs.items():
                with self.subTest(path=path), patch.dict(inputs, {path: '0' * 64}), \
                        self.assertRaisesRegex(tool.Refused, 'digest differs'):
                    tool.admission(self.pin)
        self.plan['build_commands'].pop()
        changed = tool.bundle.release.dumps(self.plan).encode()
        with self.assertRaisesRegex(tool.Refused, 'reviewed digest'):
            tool.reviewed(changed, self.pin)
        with self.assertRaisesRegex(tool.Refused, 'unexpected plan'):
            tool.reviewed(changed, tool.sha_text(changed))

    def test_guest_identity_and_os(self):
        with patch.object(tool.os, 'geteuid', return_value=0), patch.object(tool.platform, 'system', return_value='Linux'), \
                patch.object(tool.platform, 'machine', return_value='x86_64'), \
                patch.object(tool.socket, 'gethostname', return_value=tool.bundle.HOST) as name, \
                patch.object(Path, 'read_text', return_value=self.identity), \
                patch.object(tool.platform, 'freedesktop_os_release', create=True,
                             return_value=dict(ID='ubuntu', VERSION_ID='24.04')) as distro, \
                patch.object(tool, 'system', return_value='kvm') as virt, \
                patch.object(tool.shutil, 'which', return_value='present') as tools, \
                patch.object(Path, 'is_file', return_value=True):
            self.assertEqual(tool.host(self.identity), self.identity)
            with self.assertRaisesRegex(tool.Refused, 'identity'):
                tool.host(str(uuid.uuid4()))
            tools.return_value = None
            with self.assertRaisesRegex(tool.Refused, 'missing tool'):
                tool.host(self.identity)
            virt.return_value = 'docker'
            with self.assertRaisesRegex(tool.Refused, 'KVM'):
                tool.host(self.identity)
            distro.return_value = dict(ID='ubuntu', VERSION_ID='22.04')
            with self.assertRaisesRegex(tool.Refused, 'Ubuntu'):
                tool.host(self.identity)
            name.return_value = 'agents-cloud-m0-01'
            with self.assertRaisesRegex(tool.Refused, 'identity'):
                tool.host(self.identity)

    def test_protected_file(self):
        path = self.root / 'file'
        path.write_bytes(b'xyz')
        path.chmod(0o600)
        fstat = os.fstat

        def root_info(fd):
            info = fstat(fd)
            return SimpleNamespace(**{key: getattr(info, key) for key in
                                      ('st_mode', 'st_nlink', 'st_size', 'st_dev', 'st_ino', 'st_ctime_ns')},
                                   st_uid=0)

        with patch.object(tool, 'directory') as protected, patch.object(os, 'fstat', root_info):
            self.assertEqual(tool.protected(path, 3), tool.sha_text(b'xyz'))
            protected.assert_called_with(self.root)
            with self.assertRaises(tool.Refused):
                tool.protected(path, 2)
            path.chmod(0o666)
            with self.assertRaises(tool.Refused):
                tool.protected(path, 3)
            path.chmod(0o600)
            os.link(path, self.root / 'link')
            with self.assertRaises(tool.Refused):
                tool.protected(path, 3)
            path.unlink()
            path.symlink_to(self.root / 'link')
            with self.assertRaises(OSError):
                tool.protected(path, 3)
        for mode, uid in ((stat.S_IFLNK, 0), (stat.S_IFDIR | 0o777, 0), (stat.S_IFDIR | 0o700, 1000)):
            with patch.object(Path, 'lstat', return_value=SimpleNamespace(st_mode=mode, st_uid=uid)), \
                    self.assertRaises(tool.Refused):
                tool.directory(self.root)

    def test_mount_and_capacity(self):
        data = self.root / 'data'
        stage = self.root / 'stage'
        stage.mkdir()
        (data / 'artifacts').mkdir(parents=True)
        (data / 'artifacts' / Path(tool.bundle.release.KERNEL_PATH).name).touch()
        for path in [str(tool.PLAN)] + list(self.plan['inputs']):
            if path.startswith(tool.bundle.STAGE):
                (stage / Path(path).name).touch()
        with patch.object(tool, 'DATA', data), patch.object(tool, 'STAGE', stage), patch.object(tool, 'directory'), \
                patch.object(tool, 'system', return_value=str(data)) as mount, \
                patch.object(Path, 'stat', side_effect=lambda: SimpleNamespace(st_dev=next(devices))), \
                patch.object(os, 'ST_NOEXEC', 8, create=True), \
                patch.object(os, 'statvfs', return_value=SimpleNamespace(f_flag=0)) as filesystem, \
                patch.object(Path, 'read_text', return_value='MemAvailable: 6291456 kB') as memory, \
                patch.object(tool.shutil, 'disk_usage', return_value=SimpleNamespace(free=24 * tool.GIB)) as disk:
            devices = iter([1, 2] * 8)
            self.assertEqual(tool.workspace()['free_bytes'], 24 * tool.GIB)
            filesystem.return_value.f_flag = os.ST_NOEXEC
            with self.assertRaisesRegex(tool.Refused, 'allowing execution'):
                tool.workspace()
            filesystem.return_value.f_flag = 0
            memory.return_value = 'MemAvailable: 6291455 kB'
            with self.assertRaisesRegex(tool.Refused, '6 GiB'):
                tool.workspace()
            memory.return_value = 'MemAvailable: 6291456 kB'
            disk.return_value = SimpleNamespace(free=24 * tool.GIB - 1)
            with self.assertRaisesRegex(tool.Refused, '24 GiB'):
                tool.workspace()
            (data / 'android-images').mkdir()
            with self.assertRaisesRegex(tool.Refused, 'fresh'):
                tool.workspace()
            mount.return_value = '/'
            with self.assertRaisesRegex(tool.Refused, 'mount'):
                tool.workspace()


if __name__ == '__main__':
    unittest.main()
