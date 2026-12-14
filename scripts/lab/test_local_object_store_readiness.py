"""LAB-14. No Linux mounts, services or network endpoints are used here."""
import contextlib
import io
import json
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import patch

import prepare_local_object_store as fixture


class LabReadinessTests(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        mock = stack.enter_context
        mock(patch.object(sys, 'argv', ['fixture', '--verify-existing']))
        self.stdout = mock(contextlib.redirect_stdout(io.StringIO()))
        self.lab = mock(patch.object(fixture, 'require_lab', return_value='agents-cloud-m0-02'))
        self.existing = mock(patch.object(Path, 'exists', return_value=True))
        self.info = types.SimpleNamespace(st_dev=1, st_ino=2, st_size=fixture.SIZE, st_mode=0o600)
        mock(patch.object(fixture, 'safe', return_value=self.info))
        mock(patch.object(Path, 'stat', return_value=types.SimpleNamespace(st_size=512, st_mode=0o600, st_dev=1, st_ino=2)))
        mock(patch.object(Path, 'read_bytes', return_value=b'pinned fixture'))
        mock(patch.object(fixture, 'SHA', fixture.hashlib.sha256(b'pinned fixture').hexdigest()))
        mock(patch.object(fixture.os, 'stat', return_value=self.info))
        mock(patch.object(fixture.os, 'statvfs', return_value=types.SimpleNamespace(f_blocks=100, f_frsize=4096)))
        mock(patch.object(fixture.pwd, 'getpwnam', return_value=types.SimpleNamespace(
            pw_uid=61003, pw_gid=61003, pw_shell='/usr/sbin/nologin')))
        mock(patch.object(fixture.grp, 'getgrnam', return_value=types.SimpleNamespace(gr_gid=61003)))
        mock(patch.object(fixture, 'exclusive', side_effect=AssertionError('unexpected provisioning')))
        mock(patch.object(fixture, 'free_ports', side_effect=AssertionError('unexpected planning')))
        self.active = 'active'
        self.base_options = 'rw,relatime'
        self.options = 'rw,nodev,nosuid,noexec'
        self.pid = iter(['123', '123'])
        self.boot = '01234567-89ab-cdef-0123-456789abcdef'
        self.boots = iter([self.boot, self.boot])
        self.mounts = ''.join('tmpfs '+p+' tmpfs rw,nosuid,nodev,noexec,size=65536k 0 0\n' for p in ['/tmp', '/var/tmp'])
        self.listener = 'LISTEN 0 80 127.0.0.1:8333 0.0.0.0:* users:(("weed",pid=123,fd=4))'
        mock(patch.object(Path, 'read_text', lambda path: self.read(path)))
        mock(patch.object(fixture, 'run', side_effect=self.command))
        mock(patch.object(fixture.time, 'monotonic', side_effect=[0, 1, 31]))
        mock(patch.object(fixture.time, 'sleep'))
        self.http = mock(patch.object(fixture.http.client, 'HTTPConnection'))
        self.response = self.http.return_value.getresponse.return_value.__enter__.return_value
        self.response.status = 403

    def read(self, path):
        if str(path) == '/proc/sys/kernel/random/boot_id':
            return next(self.boots)
        if path == fixture.RECEIPT:
            return json.dumps(dict(state='complete', version=1, binary_sha256=fixture.SHA, image_identity=[1, 2, fixture.SIZE], filesystem_uuid='owned'))
        if str(path) == '/proc/123/mounts':
            return self.mounts
        mount, service = fixture.units('fixture.mount')
        return {'fixture.mount': mount, fixture.SERVICE: service}[path.name]

    def command(self, *args):
        if args[0] == 'findmnt':
            if args[-1] == 'OPTIONS':
                return self.base_options
            if args[3] == str(fixture.BASE):
                return json.dumps({'filesystems': [dict(source='/dev/vdb', fstype='xfs')]})
            return json.dumps({'filesystems': [dict(source='/dev/loop9', fstype='ext4', uuid='owned', options=self.options)]})
        if args[0] == 'losetup' and '--list' in args:
            return json.dumps({'loopdevices': [{'name': '/dev/loop9', 'back-file': str(fixture.IMAGE)}]})
        if args[0] == 'systemd-escape':
            return 'fixture.mount'
        if args[0] == 'blkid':
            return 'owned'
        if args == ('systemctl', 'show', fixture.SERVICE, '--property=MainPID', '--value'):
            return next(self.pid)
        if args in [('systemctl', 'show', fixture.SERVICE, '--property=ActiveState', '--value'),
                    ('systemctl', 'is-active', fixture.SERVICE)]:
            return self.active
        if args == ('ss', '-H', '-ltnp'):
            return self.listener
        self.fail('unexpected command ' + str(args[:2]))

    def refuse(self, message):
        with self.assertRaisesRegex(RuntimeError, message):
            fixture.main()
        self.assertEqual(self.stdout.getvalue(), '')

    def test_existing_ready(self):
        fixture.main()
        self.lab.assert_called_once_with()
        self.http.assert_called_once_with('127.0.0.1', 8333, timeout=2)
        self.http.return_value.request.assert_called_once_with('GET', '/')
        self.http.return_value.close.assert_called_once_with()
        self.assertEqual(json.loads(self.stdout.getvalue()), dict(
            state='verified_existing', restarted=False, endpoint='http://127.0.0.1:8333',
            off_host=False, lab='agents-cloud-m0-02', boot_id=self.boot))

    def test_no_provisioning_fallback(self):
        self.existing.return_value = False
        self.refuse('Missing fixture receipt')
        self.http.assert_not_called()

    def test_inactive_after_reboot(self):
        self.active = 'inactive'
        self.refuse('Fixture service inactive')
        self.http.assert_not_called()

    def test_read_only_data_mount(self):
        self.base_options = 'ro,relatime'
        self.refuse('Lab data mount is not writable')

    def test_read_only_mount(self):
        self.options = 'ro,nodev,nosuid,noexec'
        self.refuse('not writable')

    def test_changed_boot(self):
        self.boots = iter([self.boot, '1'+self.boot[1:]])
        self.refuse('rebooted')

    def test_changed_process(self):
        self.pid = iter(['123', '456'])
        self.refuse('service changed')

    def test_no_stop_on_mount_drift(self):
        self.mounts = ''
        self.refuse('Temporary filesystem limit')

    def test_no_stop_on_listener_drift(self):
        self.listener = self.listener.replace('127.0.0.1', '0.0.0.0')
        self.refuse('Unexpected fixture listener')

    def test_no_redirect_or_stop_on_timeout(self):
        self.response.status = 302
        self.refuse('startup not verified')
        self.http.assert_called_once_with('127.0.0.1', 8333, timeout=2)

    def test_provisioning_still_stops_on_failed_start(self):
        with patch.object(fixture.time, 'monotonic', side_effect=[0, 31]), patch.object(fixture, 'run') as command:
            with self.assertRaisesRegex(RuntimeError, 'owned service stopped'):
                fixture.verify_service(stop_on_failure=True)
            command.assert_called_once_with('systemctl', 'stop', fixture.SERVICE)

    def test_cannot_mix_verification_and_provisioning(self):
        with contextlib.redirect_stderr(io.StringIO()), patch.object(sys, 'argv', ['fixture', '--verify-existing', '--apply']):
            with self.assertRaises(SystemExit) as error:
                fixture.main()
        self.assertEqual(error.exception.code, 2)
        self.lab.assert_not_called()
