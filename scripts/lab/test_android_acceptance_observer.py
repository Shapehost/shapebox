import contextlib
import hashlib
import io
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import android_acceptance_observer as observer
from android_persistent_acceptance import PROFILE, canonical
from android_smoke import IMAGE_ID

BOOT = '01234567-89ab-cdef-0123-456789abcdef'
CONTAINER = 'c' * 64
OP = 'a' * 32
SERVICE = ('/usr/bin/systemctl', 'show', 'agents-cloud-android.service', '--property=ActiveState', '--property=Result')


class FakeRuntime:
    def __init__(self, outputs, stage='ready', agent_up=True, unconfirmed=False):
        self.outputs = {SERVICE: 'ActiveState=active\nResult=success\n', **outputs}
        self.stage, self.agent_up, self.unconfirmed = stage, agent_up, unconfirmed
        self.requests = []

    def request(self, request):
        self.requests.append(request)
        if not self.agent_up:
            raise RuntimeError('Vsock handshake rejected')
        if request['op'] == 'ready':
            return {'capabilities': ['android-readiness-v1', 'shutdown-v1'], 'android_boot_id': BOOT,
                    'pty_agent_epoch': 'e' * 32, 'shutdown_boot_id': BOOT,
                    'android_profile_sha256': hashlib.sha256(canonical(PROFILE)).hexdigest()}
        if self.unconfirmed:
            return {'error': 'android_observation_unconfirmed'}
        ready = self.stage == 'ready'
        value = {'version': 1, 'binding': request['android'], 'image_id': IMAGE_ID, 'stage': self.stage, 'ready': ready}
        if ready:
            value.update(width=720, height=1280)
        return {'android': value}

    def command(self, *argv, allow_failure=False, allow_timeout=False):
        value = self.outputs.get(argv)
        if value is None:
            if not allow_failure:
                raise RuntimeError('Guest command failed: ' + repr(argv))
            return {'exit_code': 1, 'timed_out': False, 'stdout': '', 'stderr': ''}
        return {'exit_code': 0, 'timed_out': False, 'stdout': value, 'stderr': ''}


INSPECT = ('/usr/bin/timeout', '8', '/usr/bin/docker', 'inspect', '--type', 'container', '--format', '{{.Id}}', 'agents-cloud-android')


STARTUP = ('/usr/local/bin/guest-agent', '--android-startup-observation')


def startup_reply(privileged=True):
    return canonical({'version': 1, 'guest_boot_id': BOOT, 'container_id': CONTAINER, 'container_epoch': 'b' * 64,
                      'privileged': privileged, 'before_bytes': 65536, 'after_bytes': 8192}).decode() + '\n'


MOUNTS = ('/usr/bin/docker', 'inspect', '--format', '{{json .Mounts}}', CONTAINER)
DISKS = ('/usr/bin/stat', '-c', '%f %r %d %i', '/dev/vda', '/dev/vdb', '/', '/data', '/data/android',
         '/data/runtime', '/data/runtime/docker', '/data/runtime/containerd', '/data/import')
ANDROID = ('/usr/bin/docker', 'exec', '--user', '0', CONTAINER, '/system/bin/toybox', 'stat', '-c', '%d %i', '/data')
BIND = dict(Type='bind', Source='/data/android', Destination='/data', Propagation='rprivate', RW=True)
STATS = '61b0 64768 5 1\n61b0 64784 5 2\n41ed 0 64768 2\n41ed 0 64784 2\n41f9 0 64784 1234\n'
STATS += ''.join(f'41ed 0 64784 {ino}\n' for ino in range(1235, 1239))
STORAGE = {MOUNTS: json.dumps([BIND]), DISKS: STATS, ANDROID: '64784 1234\n'}


SSH_LIST = ('/usr/bin/ls', '-1A', '/etc/ssh/')
ADB_PREFIX = ('/usr/bin/docker', 'exec', '--user', '0', CONTAINER)
ADB_LIST = (*ADB_PREFIX, '/system/bin/toybox', 'ls', '-1A', '/data/misc/adb/')
SETTINGS = ('/usr/bin/docker', 'exec', CONTAINER, '/system/bin/settings', 'get', 'secure', 'android_id')


class ObserverTests(unittest.TestCase):
    def test_parse_requires_exact_identities(self):
        ok = observer.parse(['--workspace', '/var/lib/ws', 'readiness', '--machine', 'm1', '--owner-operation', OP, '--current-operation', OP])
        self.assertEqual(ok.verb, 'readiness')
        for argv in (['--workspace', 'rel', 'clock', '--machine', 'm', '--owner-operation', OP, '--current-operation', OP],
                     ['--workspace', '/w', 'clock', '--machine', 'm', '--owner-operation', 'x', '--current-operation', OP],
                     ['--workspace', '/w', 'leaks', '--machine', 'm', '--operation', OP],
                     ['--workspace', '/w', 'leaks'],
                     ['--workspace', '/w', 'reset', '--machine', 'm', '--owner-operation', OP, '--current-operation', OP]):
            with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                observer.parse(argv)

    def test_readiness_reports_typed_stage_with_product_binding_validation(self):
        rt = FakeRuntime({INSPECT: CONTAINER + '\n'}, stage='binder')
        self.assertEqual(observer.readiness(rt), {'stage': 'binder', 'guest_boot_id': BOOT, 'container_id': CONTAINER})
        self.assertEqual(rt.requests[1]['android']['container_id'], CONTAINER)
        self.assertEqual(observer.readiness(FakeRuntime({INSPECT: CONTAINER}))['stage'], 'ready')

    def test_readiness_waits_for_completed_startup_and_fresh_portrait(self):
        starting = 'ActiveState=activating\nResult=success\n'
        active = 'Result=success\nActiveState=active\n'

        class Runtime(FakeRuntime):
            def __init__(self, states, geometry=(720, 1280), foreign=False):
                super().__init__({INSPECT: CONTAINER})
                self.states, self.geometry, self.foreign = iter(states), geometry, foreign
                self.events = []

            def command(self, *argv, **opts):
                if argv == SERVICE:
                    self.events.append('service')
                    return {'stdout': next(self.states)}
                return super().command(*argv, **opts)

            def request(self, request):
                reply = super().request(request)
                if request['op'] == 'android_observe':
                    self.events.append('sample')
                    value = reply['android']
                    value['width'], value['height'] = self.geometry
                    if self.foreign:
                        value['binding'] = dict(value['binding'], container_id='d' * 64)
                return reply

        for screen in ((1280, 720), (720, 1280)):
            rt = Runtime([starting, active, active], screen)
            expected = {'guest_boot_id': BOOT, 'container_id': CONTAINER}
            with self.subTest(screen=screen):
                self.assertEqual(observer.readiness(rt), dict(expected, stage='display'))
                self.assertEqual(rt.events, ['service', 'sample'])
                rt.geometry = (720, 1280)
                self.assertEqual(observer.readiness(rt), dict(expected, stage='ready'))
                self.assertEqual(rt.events, ['service', 'sample', 'service', 'sample', 'service'])
                self.assertNotEqual(rt.requests[1]['id'], rt.requests[3]['id'])

        for reason, rt in [
                ('display geometry', Runtime([starting], (800, 600))),
                ('display geometry', Runtime([active], (1280, 720))),
                ('startup changed', Runtime([active, starting])),
                ('not successful', Runtime(['ActiveState=failed\nResult=exit-code\n'])),
                ('not successful', Runtime([active, active.replace('success', 'timeout')])),
                ('Foreign Android observation', Runtime([starting], foreign=True))]:
            with self.subTest(reason=reason), self.assertRaisesRegex(RuntimeError, reason):
                observer.readiness(rt)

    def test_readiness_unobservable_agent_or_container_is_agent_stage(self):
        self.assertEqual(observer.readiness(FakeRuntime({}, agent_up=False))['stage'], 'agent')
        self.assertEqual(observer.readiness(FakeRuntime({}))['stage'], 'agent')
        self.assertEqual(observer.readiness(FakeRuntime({INSPECT: CONTAINER}, unconfirmed=True))['stage'], 'agent')

    def test_readiness_refuses_inconsistent_observation(self):
        rt = FakeRuntime({INSPECT: CONTAINER})
        rt.stage = 'booting'
        with self.assertRaises(RuntimeError):
            observer.readiness(rt)

    def test_exposure_collects_raw_evidence_without_judging(self):
        ports = {'5555/tcp': [{'HostIp': '127.0.0.1', 'HostPort': '5555'}]}
        outputs = {('/usr/bin/ss', '-H', '-ltn'): 'LISTEN 0 1 127.0.0.1:5555 0.0.0.0:*\n',
                   ('/usr/bin/docker', 'inspect', '--format', '{{json .NetworkSettings.Ports}}', 'agents-cloud-android'): json.dumps(ports),
                   ('/usr/bin/docker', 'inspect', '--format', '{{json .HostConfig.PortBindings}}', 'agents-cloud-android'): json.dumps(ports),
                   ('/usr/bin/docker', 'inspect', '--format', '{{json .HostConfig.PublishAllPorts}}', 'agents-cloud-android'): 'false',
                   ('/usr/bin/docker', 'inspect', '--format', '{{json .HostConfig.NetworkMode}}', 'agents-cloud-android'): '"bridge"',
                   ('/usr/sbin/iptables', '-S', 'INPUT'): '-A INPUT -p tcp -m tcp --dport 5555 -j DROP\n',
                   ('/usr/sbin/ip6tables', '-S', 'INPUT'): '-A INPUT -p tcp -m tcp --dport 5555 -j DROP\n',
                   ('/usr/sbin/iptables', '-S', 'DOCKER-USER'): '-A DOCKER-USER -p tcp -m tcp --dport 5555 -j DROP\n',
                   ('/usr/bin/ls', '/sys/class/net'): 'lo\ndocker0\n'}
        with patch.object(observer, 'host_listeners', return_value='LISTEN 0 1 0.0.0.0:22 0.0.0.0:*'):
            body = observer.exposure(FakeRuntime(outputs), {'prepared': {'network_mode': 'isolated_no_nic'}})
            field = ('/usr/bin/docker', 'inspect', '--format', '{{json .HostConfig.PublishAllPorts}}', 'agents-cloud-android')
            enabled = observer.exposure(FakeRuntime({**outputs, field: 'true'}), {'prepared': {}})
            self.assertIs(enabled['publish_all_ports'], True)
            for raw in ('', 'null', '0', '1', '"false"', '{}', '[]', 'invalid'):
                with self.subTest(raw=raw), self.assertRaisesRegex(RuntimeError, 'PublishAllPorts'):
                    observer.exposure(FakeRuntime({**outputs, field: raw}), {'prepared': {}})
        with patch.object(observer, 'host_listeners', return_value='LISTEN 0 1 *:22'):
            with self.assertRaisesRegex(RuntimeError, 'Invalid host listener'):
                observer.exposure(FakeRuntime(outputs), {'prepared': {}})
        guest_ss = ('/usr/bin/ss', '-H', '-ltn')
        self.assertEqual(body['guest_listeners'], outputs[guest_ss])
        with patch.object(observer, 'host_listeners', return_value=''):
            with self.assertRaisesRegex(RuntimeError, 'Invalid guest listener'):
                observer.exposure(FakeRuntime({**outputs, guest_ss: outputs[guest_ss] + 'LISTEN 0 1 *:5555'}),
                                  {'prepared': {}})
        self.assertEqual(body['container_ports'], ports)
        self.assertEqual(body['network_mode'], 'bridge')
        self.assertIs(body['publish_all_ports'], False)
        self.assertEqual(body['guest_interfaces'], ['docker0', 'lo'])
        self.assertEqual(body['runtime_network_mode'], 'isolated_no_nic')

    def test_guest_listeners_reject_partial_output_without_disclosing_diagnostics(self):
        rt = FakeRuntime({})
        valid = 'LISTEN 0 1 127.0.0.1:5555 0.0.0.0:*\nLISTEN 0 1 127.0.0.1:5037 0.0.0.0:*\n'
        result = dict(exit_code=0, timed_out=False, stdout=valid, stderr='private diagnostic')
        with patch.object(rt, 'command', return_value=result) as command:
            with self.assertRaisesRegex(RuntimeError, '^Incomplete guest listener scan$'):
                observer.guest_listeners(rt)
            command.assert_called_once_with('/usr/bin/ss', '-H', '-ltn')
        with patch.object(rt, 'command', side_effect=RuntimeError('private diagnostic')):
            with self.assertRaisesRegex(RuntimeError, '^Incomplete guest listener scan$'):
                observer.guest_listeners(rt)
        for raw in ('', valid, 'LISTEN 0 1 *:5555 *:*\n'):
            with self.subTest(raw=raw):
                # The driver judges whether the observed sockets satisfy the ADB policy.
                self.assertEqual(observer.guest_listeners(FakeRuntime({('/usr/bin/ss', '-H', '-ltn'): raw})), raw)

    def identity_runtime(self, android_id):
        outputs = {('/usr/bin/cat', '/etc/machine-id'): 'a' * 32 + '\n', ('/usr/bin/cat', '/etc/hostname'): 'host\n',
                   SSH_LIST: '', ADB_LIST: '',
                   INSPECT: CONTAINER,
                   SETTINGS: android_id}
        return FakeRuntime({**outputs, **STORAGE})

    def test_identity_prints_digests_only(self):
        body = observer.identity(self.identity_runtime('abcdef\n'))
        self.assertEqual(body['android_data_inode'], 1234)
        self.assertEqual(body['os_machine_id_sha256'], hashlib.sha256(b'a' * 32).hexdigest())
        self.assertEqual(body['android_id_sha256'], hashlib.sha256(b'abcdef').hexdigest())
        self.assertEqual(body['ssh_host_keys_sha256'], '')
        self.assertEqual(body['adb_keys_sha256'], '')
        self.assertNotIn('abcdef', json.dumps(body))

    def test_identity_requires_canonical_platform_identifiers(self):
        machine = 'a' * 32
        hostname = 'ac-' + 'b' * 32
        for ending in ('', '\n'):
            rt = self.identity_runtime('abcdef')
            rt.outputs[('/usr/bin/cat', '/etc/machine-id')] = machine + ending
            rt.outputs[('/usr/bin/cat', '/etc/hostname')] = hostname + ending
            body = observer.identity(rt)
            self.assertEqual(body['os_machine_id_sha256'], hashlib.sha256(machine.encode()).hexdigest())
            self.assertEqual(body['hostname_sha256'], hashlib.sha256(hostname.encode()).hexdigest())
        for path, invalid in (('/etc/machine-id', ('', '0' * 32, 'f' * 31, 'g' * 32, machine.upper(),
                                                  machine + '\n\n', machine + ' ', 'uninitialized\n')),
                              ('/etc/hostname', ('', hostname + '\n\n', ' ' + hostname, hostname + '\nextra'))):
            for value in invalid:
                with self.subTest(path=path, value=value), self.assertRaises(RuntimeError):
                    rt = self.identity_runtime('abcdef')
                    rt.outputs[('/usr/bin/cat', path)] = value
                    observer.identity(rt)

    def test_identity_rejects_missing_or_malformed_android_id(self):
        for value in (None, '', '  ', 'null\n', 'error', '1234567890abcdef0', 'abcd\n1234'):
            with self.subTest(value=value):
                rt = self.identity_runtime(value)
                with self.assertRaisesRegex(RuntimeError, '^Missing or invalid Android ID$'):
                    observer.identity(rt)

    def test_optional_file_read_uses_explicit_binary_without_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / 'sample data'
            sample.write_bytes(b'synthetic public data\n')
            link = Path(tmp) / 'link'
            link.symlink_to(sample)

            def read(path):
                return subprocess.run(['/bin/sh', '-c', observer.OPTIONAL_FILE_READ, 'identity',
                                       str(path), '/bin/cat'], env={'PATH': ''}, capture_output=True)

            result = read(sample)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, sample.read_bytes())
            for path in (link, Path(tmp), Path(tmp) / 'missing'):
                with self.subTest(path=path):
                    result = read(path)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(result.stdout, b'')

    def test_optional_identity_requires_confirmed_absence_or_complete_read(self):
        for listing, name, read, field in (
                (SSH_LIST, 'ssh_host_test_key.pub', ('/bin/sh', '-c', observer.OPTIONAL_FILE_READ,
                                                    'identity', '/etc/ssh/ssh_host_test_key.pub', '/usr/bin/cat'), 'ssh_host_keys_sha256'),
                (ADB_LIST, 'adb_keys', (*ADB_PREFIX, '/system/bin/sh', '-c', observer.OPTIONAL_FILE_READ,
                                       'identity', '/data/misc/adb/adb_keys', '/system/bin/cat'), 'adb_keys_sha256')):
            with self.subTest(field=field):
                rt = self.identity_runtime('abcd')
                del rt.outputs[listing]
                with self.assertRaisesRegex(RuntimeError, 'observation failed'):
                    observer.identity(rt)
                directory = Path(listing[-1])
                parent = (*listing[:-1], str(directory.parent) + '/')
                rt.outputs[parent] = directory.name + '\n'
                with self.assertRaisesRegex(RuntimeError, 'observation failed'):
                    observer.identity(rt)
                rt.outputs[parent] = 'unrelated\n'
                self.assertEqual(observer.identity(rt)[field], '')
                del rt.outputs[parent]
                ancestor = (*listing[:-1], str(directory.parent.parent).rstrip('/') + '/')
                rt.outputs[ancestor] = 'unrelated\n'
                self.assertEqual(observer.identity(rt)[field], '')
                rt.outputs[ancestor] = directory.parent.name + '\n'
                with self.assertRaisesRegex(RuntimeError, 'observation failed'):
                    observer.identity(rt)
                rt.outputs[listing] = 'unrelated\n'
                self.assertEqual(observer.identity(rt)[field], '')
                rt.outputs[listing] += name + '\n'
                with self.assertRaisesRegex(RuntimeError, 'observation failed'):
                    observer.identity(rt)
                rt.outputs[read] = '  '
                with self.assertRaisesRegex(RuntimeError, 'Empty identity file'):
                    observer.identity(rt)
                rt.outputs[read] = 'synthetic public data\n'
                body = observer.identity(rt)
                self.assertEqual(body[field], hashlib.sha256(b'synthetic public data').hexdigest())
                self.assertNotIn('synthetic public data', json.dumps(body))

    def test_identity_requires_a_container_before_any_exec(self):
        for outputs in ({}, {INSPECT: ''}, {INSPECT: 'not-an-id'}, {INSPECT: CONTAINER + '\n' + CONTAINER}):
            rt = FakeRuntime(outputs)
            with self.subTest(outputs=outputs), patch.object(rt, 'command', wraps=rt.command) as command:
                with self.assertRaisesRegex(RuntimeError, 'Missing Android container'):
                    observer.identity(rt)
                command.assert_called_once_with(*INSPECT, allow_failure=True, allow_timeout=True)

    def test_guest_stat_units_against_local_coreutils(self):
        # The guest uses GNU stat. A Mac can run the same format via gstat.
        binary = shutil.which('gstat') or (shutil.which('stat') if sys.platform == 'linux' else None)
        if not binary or 'GNU coreutils' not in subprocess.run(
                [binary, '--version'], capture_output=True, text=True).stdout:
            self.skipTest('GNU stat required')
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            observed = path.stat()
            raw = subprocess.check_output([binary, '-c', DISKS[2], temp], text=True)
            self.assertEqual(raw, f'{observed.st_mode:x} {observed.st_rdev} {observed.st_dev} {observed.st_ino}\n')
            raw = subprocess.check_output([binary, '-c', '%r', '/dev/null'], text=True)
            self.assertEqual(raw, f"{Path('/dev/null').stat().st_rdev}\n")

    def test_runtime_directories_are_distinct_on_the_data_disk(self):
        for i in range(5, 9):
            for replacement in ('41ed 0 64768 900', 'a1ff 0 64784 900', '41ed 0 64784 1234', '41ed 0 64784 2'):
                rows = STATS.splitlines()
                rows[i] = replacement
                with self.subTest(path=DISKS[i + 3], row=replacement), self.assertRaises(RuntimeError):
                    observer.android_data_inode(FakeRuntime({**STORAGE, DISKS: '\n'.join(rows)}), CONTAINER)

    def test_data_mount_refuses_foreign_units(self):
        for raw in (STATS.replace('61b0', '25008'), STATS.replace('64784', 'fd10'),
                    STATS.replace('64784', '253:16'), STATS.replace('1234', '0x4d2')):
            with self.subTest(raw=raw), self.assertRaises(RuntimeError):
                observer.android_data_inode(FakeRuntime({**STORAGE, DISKS: raw}), CONTAINER)
        for live in ('fd10 1234', '253:16 1234', '64784 0x4d2', '64784 1234\n64784 1234'):
            with self.subTest(live=live), self.assertRaises(RuntimeError):
                observer.android_data_inode(FakeRuntime({**STORAGE, ANDROID: live}), CONTAINER)

    def test_data_mount_requires_the_reviewed_live_bind(self):
        for mounts in ([], [BIND, BIND], [dict(BIND, RW=False)], [dict(BIND, RW=1)],
                       [dict(BIND, Source='/data/other')], [dict(BIND, Destination='/other')],
                       [dict(BIND, Propagation='shared')], [dict(BIND, Type='volume')]):
            with self.subTest(mounts=mounts), self.assertRaises(RuntimeError):
                observer.android_data_inode(FakeRuntime({**STORAGE, MOUNTS: json.dumps(mounts)}), CONTAINER)

    def test_data_mount_requires_matching_block_and_directory_identities(self):
        for raw in ('', STATS + STATS, STATS.replace('61b0', 'a1ff'),
                    STATS.replace('64784', '64768'), STATS.replace('64768 2', '64784 2'),
                    STATS.replace('64784 2', '64784 3'), STATS.replace('41f9', 'a1ff'),
                    STATS.replace('64784 1234', '64768 1234'), STATS.replace('1234', '2')):
            with self.subTest(stat=raw), self.assertRaises(RuntimeError):
                observer.android_data_inode(FakeRuntime({**STORAGE, DISKS: raw}), CONTAINER)
        for live in ('', '64784 1235', '64768 1234', '64784 1234 extra'):
            with self.subTest(live=live), self.assertRaises(RuntimeError):
                observer.android_data_inode(FakeRuntime({**STORAGE, ANDROID: live}), CONTAINER)

    def test_clock_brackets_guest_read(self):
        body = observer.clock(FakeRuntime({('/bin/busybox', 'date', '+%s'): '1800000000\n'}))
        self.assertEqual(body['guest_unix_s'], 1800000000)
        self.assertLessEqual(body['host_before_unix_ms'], body['host_after_unix_ms'])

    def test_host_listener_warning_refuses_partial_evidence(self):
        for result in ('', 'LISTEN 0 1 *:22 *:*'):
            probe = subprocess.CompletedProcess(['ss'], 0, stdout=result, stderr='private diagnostics')
            with patch.object(observer.subprocess, 'run', return_value=probe):
                with self.assertRaisesRegex(RuntimeError, '^Incomplete host listener scan$'):
                    observer.host_listeners()

    def test_listener_scan_requires_complete_numeric_rows(self):
        self.assertEqual(observer.adb_listeners(''), [])
        good = 'LISTEN 0 128 127.0.0.1%lo:22 0.0.0.0:*'
        for local in ('*:5037', '[::]:5555', '[fe80::1%eth0]:5037', '[::]%lo:5555', '0.0.0.0:5555'):
            with self.subTest(local=local):
                self.assertEqual(observer.adb_listeners(good + '\nLISTEN 0 1 ' + local + ' *:*'), [local])
        for bad in (' ', '\n', 'LISTEN 0', 'LISTEN 0 1 *:22\u00a0*:*', 'ESTAB 0 1 *:22 *:*', 'LISTEN -1 0 *:22 *:*',
                    'LISTEN 0 ? *:22 *:*', 'LISTEN 0 1 *:5555', 'LISTEN 0 1 *:22 [::]:* extra',
                    'LISTEN 0 1 *:22 broken', 'LISTEN 0 1 *:22 *:0',
                    *('LISTEN 0 1 ' + local + ' *:*' for local in (
                        '*:*', '*:0', '*:65536', '*:+22', '*:５５５５', '[::]:', '::1:22',
                        '[::%]:22', '127.0.0.1%?:22', 'invalid:22', '999.0.0.1:22'))):
            with self.subTest(bad=bad), self.assertRaisesRegex(RuntimeError, 'Invalid host listener'):
                observer.adb_listeners(good + '\n' + bad)

    def test_leaks_refuse_incomplete_live_process_evidence(self):
        for field in ('cmdline', 'exe', 'cgroup'):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as root:
                proc, cg = self.privilege_world(Path(root))
                (proc / '80' / field).unlink()
                with patch.object(observer.os, 'getpid', return_value=53), \
                        self.assertRaisesRegex(RuntimeError, 'Incomplete host process'):
                    observer.leaks(root, [OP], proc=proc, cgroups=cg, netns=Path(root), listeners='')

    def test_leaks_finds_owned_leftovers_only(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            proc, cg, ns, ws = root / 'proc', root / 'cg', root / 'ns', root / 'ws'
            for p in (proc / '10', proc / '11', proc / 'self', cg / OP, ns, ws / 'fleet' / 'owner' / 'persistent-disks' / OP):
                p.mkdir(parents=True)
            (proc / '10' / 'cmdline').write_bytes(b'firecracker\0--id\0' + OP.encode())
            (proc / '11' / 'cmdline').write_bytes(b'unrelated\0')
            for pid, binary in [('10', 'firecracker'), ('11', 'unrelated')]:
                (proc / pid / 'cgroup').write_text('0::/user.slice\n')
                (proc / pid / 'exe').symlink_to('/bin/' + binary)
            (ns / ('ac-persistent-' + OP)).touch()
            found = observer.leaks(str(ws), [OP, 'b' * 32], proc=proc, cgroups=cg, netns=ns,
                                   listeners='LISTEN 0 1 [::]:5037 [::]:*\nLISTEN 0 1 0.0.0.0:22 0.0.0.0:*')
        self.assertEqual(found['live_processes'], ['10'])
        self.assertEqual(len(found['work_paths']), 1)
        self.assertEqual(len(found['cgroups']), 1)
        self.assertEqual(len(found['namespaces']), 1)
        self.assertEqual(found['host_adb_listeners'], ['[::]:5037'])
        with tempfile.TemporaryDirectory() as empty:
            clean = observer.leaks(empty, [OP], proc=Path(empty), cgroups=Path(empty), netns=Path(empty), listeners='')
        self.assertFalse(any(clean.values()))

    def test_leaks_ignore_observer_lineage_and_unowned_mentions(self):
        """TST-001: the observer, its ssh/sudo ancestors and any other process
        that merely mentions an operation ID are not runtime leaks."""
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            proc, empty = root / 'proc', root / 'empty'
            empty.mkdir()
            other = 'c' * 32
            helper = '0::/system.slice/shapebox-helper.service/persistent/'

            def scan(ops, pid):
                with patch.object(observer.os, 'getpid', return_value=pid):
                    found = observer.leaks(str(root / 'ws'), ops, proc=proc, cgroups=empty, netns=empty, listeners='')
                return found['live_processes']

            def process(pid, ppid, argv, cgroup='0::/user.slice/session-1.scope'):
                (proc / str(pid)).mkdir(parents=True)
                (proc / str(pid) / 'cmdline').write_bytes(b'\0'.join(a.encode() for a in argv) + b'\0')
                (proc / str(pid) / 'exe').symlink_to(argv[0])
                (proc / str(pid) / 'stat').write_text(f'{pid} ({argv[0][-15:]}) S {ppid} 1 1 0 -1')
                (proc / str(pid) / 'cgroup').write_text(cgroup + '\n')
            process(1, 0, ['/sbin/init'])
            process(50, 1, ['sshd: lab@notty'])
            process(51, 50, ['bash', '-c', 'sudo /usr/bin/python3 observer.py --workspace /w leaks --operation ' + OP])
            process(52, 51, ['sudo', '/usr/bin/python3', 'observer.py', 'leaks', '--operation', OP])
            process(53, 52, ['/usr/bin/python3', 'observer.py', '--workspace', '/w', 'leaks', '--operation', OP])
            process(60, 1, ['grep', OP, '/var/log/agents-cloud.log'])
            process(61, 1, ['/usr/bin/vim', '/tmp/notes-' + OP])
            process(70, 1, ['/firecracker', '--id', OP, '--start-time-us', '1', '--api-sock', '/api.socket'])
            process(71, 1, ['/usr/local/bin/jailer', '--id', other, '--chroot-base-dir', '/w/fleet/o/persistent-disks/' + other + '/jails'])
            process(72, 1, ['/usr/bin/firecracker', '--id', 'x' + OP])
            # The operation as a path component or an --opt=value argument.
            process(73, 1, ['/w/fleet/o/persistent-disks/' + OP + '/jailer', '--chroot-base-dir', '/w/fleet/o/persistent-disks/' + OP + '/jails'])
            process(74, 1, ['firecracker', '--id=' + OP])
            process(80, 1, ['/usr/bin/socat', 'vsock'], helper + OP + '/child')
            process(81, 1, ['/usr/bin/sleep', '1'], helper + 'd' * 32)
            self.assertEqual(scan([OP, other], 53), ['70', '71', '73', '74', '80'])
            self.assertEqual(observer.lineage(proc, 53), {'53', '52', '51', '50', '1'})
            # Outside the lineage the observer chain is still not a runtime
            # process: only runtime binaries and the helper cgroup count.
            self.assertEqual(scan([OP], 999), ['70', '73', '74', '80'])
            # A process in the lineage is never reported, even a runtime one.
            self.assertEqual(scan([OP], 70), ['73', '74', '80'])

    def privilege_world(self, root, *, extra=()):
        """A fake /proc with the jailed VMM (pid 70, two threads) in its
        helper cgroup, the observer lineage and unrelated processes."""
        proc, cg = root / 'proc', root / 'cg'
        (cg / OP).mkdir(parents=True)
        (cg / OP / 'cgroup.procs').write_text('70\n')
        helper = '0::/system.slice/shapebox-helper.service/persistent/' + OP

        def process(pid, ppid, argv, exe, cgroup='0::/user.slice/session-1.scope', threads=None):
            entry = proc / str(pid)
            entry.mkdir(parents=True)
            (entry / 'cmdline').write_bytes(b'\0'.join(a.encode() for a in argv) + b'\0')
            (entry / 'stat').write_text(f'{pid} ({argv[0][-15:]}) S {ppid} 1 1 0 -1')
            (entry / 'cgroup').write_text(cgroup + '\n')
            (root / 'bin').mkdir(exist_ok=True)
            (root / 'bin' / exe).touch()
            (entry / 'exe').symlink_to(root / 'bin' / exe)
            for tid, status in (threads or {}).items():
                (entry / 'task' / str(tid)).mkdir(parents=True)
                (entry / 'task' / str(tid) / 'status').write_text(status)
        good = ('Name:\tfirecracker\nUid:\t71000\t71000\t71000\t71000\nGid:\t72000\t72000\t72000\t72000\n'
                'NoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t1\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapBnd:\t000001ffffffffff\n')
        process(1, 0, ['/sbin/init'], 'systemd')
        process(50, 1, ['sshd: lab@notty'], 'sshd')
        process(53, 50, ['/usr/bin/python3', 'observer.py', 'privilege', '--machine', 'agents-cloud-android'], 'python3.11')
        process(70, 1, ['/firecracker', '--id', OP], 'firecracker', helper, {70: good, 71: good})
        process(80, 1, ['/usr/bin/sleep', '1'], 'sleep')
        for args in extra:
            process(*args)
        return proc, cg

    def test_startup_observation_keeps_only_counts_and_binding(self):
        proof = {'operation_id': OP, 'launched': {'process': {'pid': 70, 'start_ticks': 9}},
                 'launched_process_verified': True, 'prepared_resources_verified': True}
        rt = FakeRuntime({STARTUP: startup_reply()})
        rt.alive = lambda: proof
        with patch.object(rt, 'command', wraps=rt.command) as command:
            container, privileged, counts = observer.startup_observation(rt, proof, 'm1', OP, OP)
        command.assert_called_once_with(*STARTUP)
        self.assertEqual([r['op'] for r in rt.requests], ['ready', 'ready'])
        self.assertEqual((container, privileged), (CONTAINER, True))
        self.assertEqual(set(counts), {'binding_sha256', 'before_bytes', 'after_bytes'})
        self.assertEqual((counts['before_bytes'], counts['after_bytes']), (65536, 8192))
        self.assertRegex(counts['binding_sha256'], r'^[0-9a-f]{64}$')

    def test_startup_observation_rejects_bad_identity_or_output(self):
        proof = {'operation_id': OP, 'launched': {'process': {'pid': 70, 'start_ticks': 9}},
                 'launched_process_verified': True, 'prepared_resources_verified': True}
        for fault in ('owner', 'epoch', 'agent', 'profile', 'boot', 'moved', 'stderr', 'timed_out', 'extra',
                      'duplicate', 'bool', 'oversize', 'zero', 'private', 'diagnostic'):
            with self.subTest(fault=fault):
                rt = FakeRuntime({STARTUP: startup_reply()})
                raw = startup_reply()
                value = json.loads(raw)
                if fault == 'epoch':
                    value['container_epoch'] = 'bad'
                elif fault == 'boot':
                    value['guest_boot_id'] = '0' * 36
                elif fault == 'bool':
                    value['before_bytes'] = True
                elif fault == 'oversize':
                    value['after_bytes'] = 65537
                elif fault == 'zero':
                    value['before_bytes'] = 0
                elif fault == 'extra':
                    value['unknown'] = 'private'
                raw = canonical(value).decode() + '\n'
                if fault == 'duplicate':
                    raw = '{"version":1,' + raw[1:]
                if fault == 'private':
                    raw = 'private payload'
                first = rt.request({'op': 'ready'})
                last = first.copy()
                if fault == 'agent':
                    last['pty_agent_epoch'] = 'b' * 32
                if fault == 'profile':
                    last['android_profile_sha256'] = 'b' * 64
                if fault == 'moved':
                    last['android_boot_id'] = last['shutdown_boot_id'] = '12345678-9abc-def0-1234-56789abcdef0'
                reply = {'exit_code': 0, 'timed_out': fault == 'timed_out', 'stdout': raw,
                         'stderr': 'private' if fault == 'stderr' else ''}
                changed = dict(proof, launched={'process': {'pid': 70, 'start_ticks': 10}})
                owners = [proof, proof, changed if fault == 'owner' else proof, proof]
                with patch.object(rt, 'request', side_effect=[first, last]), \
                        patch.object(rt, 'command', return_value=reply) as command, \
                        patch.object(rt, 'alive', create=True, side_effect=owners):
                    if fault == 'diagnostic':
                        command.side_effect = RuntimeError('private guest error')
                    with self.assertRaisesRegex(RuntimeError, '^Android startup observation unconfirmed$'):
                        observer.startup_observation(rt, proof, 'm1', OP, OP)

    def privilege_body(self, proc, cg, outputs=None):
        rt = FakeRuntime({STARTUP: startup_reply()} if outputs is None else outputs)
        proof = {'operation_id': OP, 'launched': {'process': {'pid': 70}},
                 'prepared': {'runtime_uid': 71000, 'runtime_gid': 72000, 'network_mode': 'isolated_no_nic'},
                 'launched_process_verified': True, 'prepared_resources_verified': True}
        rt.alive = lambda: proof
        with patch.object(observer.os, 'getpid', return_value=53):
            return observer.privilege(rt, proof, OP, OP, machine='m1', proc=proc, cgroups=cg)

    def test_privilege_reports_jailed_vmm_and_guest_only_container(self):
        with tempfile.TemporaryDirectory() as root:
            proc, cg = self.privilege_world(Path(root))
            body = self.privilege_body(proc, cg)
        self.assertEqual(body['vmm_pid'], 70)
        self.assertEqual(body['vmm_exe'], 'firecracker')
        self.assertEqual(body['vmm_cgroup'], '/system.slice/shapebox-helper.service/persistent/' + OP)
        self.assertEqual(len(body['vmm_threads']), 2)
        self.assertEqual(body['vmm_threads'][0], {'uid': ['71000'] * 4, 'gid': ['72000'] * 4, 'seccomp': '2', 'no_new_privs': '1',
                                                  'cap_eff': '0000000000000000', 'cap_prm': '0000000000000000'})
        self.assertEqual(body['helper_cgroup_members'], [{'pid': 70, 'exe': 'firecracker'}])
        self.assertEqual((body['runtime_uid'], body['runtime_gid'], body['runtime_network_mode']), (71000, 72000, 'isolated_no_nic'))
        self.assertTrue(body['ownership_verified'])
        self.assertEqual(body['host_container_runtimes'], [])
        # The observer's own lineage names the container but is excluded.
        self.assertEqual(body['host_android_processes'], [])
        self.assertEqual(body['guest_container_id'], CONTAINER)
        self.assertIs(body['guest_container_privileged'], True)

    def test_privilege_reports_host_docker_and_android_processes(self):
        helper = '0::/system.slice/shapebox-helper.service/persistent/' + OP
        extra = [(90, 1, ['/usr/bin/dockerd', '-H', 'fd://'], 'dockerd'),
                 (91, 1, ['/usr/bin/containerd'], 'containerd'),
                 (92, 1, ['/usr/bin/containerd-shim-runc-v2', '-namespace', 'moby', '-id', CONTAINER], 'containerd-shim-runc-v2'),
                 (93, 1, ['/usr/bin/redroid-init', 'androidboot.use_memfd=true'], 'init', '0::/system.slice/docker-' + CONTAINER + '.scope'),
                 (94, 1, ['/usr/bin/sleep', 'agents-cloud-android'], 'sleep'),
                 (95, 1, ['/usr/bin/tar', 'xf', 'redroid-' + observer.IMAGE_HEX + '.tar'], 'tar'),
                 (96, 1, ['/usr/bin/socat', 'vsock'], 'socat', helper)]
        with tempfile.TemporaryDirectory() as root:
            proc, cg = self.privilege_world(Path(root), extra=extra)
            (cg / OP / 'cgroup.procs').write_text('70\n96\n')
            body = self.privilege_body(proc, cg)
        self.assertEqual(body['host_container_runtimes'], ['90', '91', '92'])
        self.assertEqual(body['host_android_processes'], ['92', '93', '94', '95'])
        self.assertEqual(body['helper_cgroup_members'], [{'pid': 70, 'exe': 'firecracker'}, {'pid': 96, 'exe': 'socat'}])

    def test_deleted_images_do_not_hide_runtimes_or_validate_vmm(self):
        with tempfile.TemporaryDirectory() as root:
            proc, cg = self.privilege_world(Path(root))
            for pid, name in [('70', 'firecracker'), ('80', 'dockerd')]:
                link = proc / pid / 'exe'
                link.unlink()
                link.symlink_to('/bin/' + name + ' (deleted)')
            body = self.privilege_body(proc, cg)
            self.assertEqual(body['host_container_runtimes'], ['80'])
            self.assertEqual(body['vmm_exe'], 'firecracker (deleted)')
            self.assertEqual(body['helper_cgroup_members'][0]['exe'], 'firecracker (deleted)')

    def test_privilege_refuses_incomplete_host_process_scan(self):
        for field in ('cmdline', 'exe', 'cgroup'):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as root:
                proc, cg = self.privilege_world(Path(root))
                (proc / '80' / field).unlink()
                with self.assertRaisesRegex(RuntimeError, 'Incomplete host process'):
                    self.privilege_body(proc, cg)
        with tempfile.TemporaryDirectory() as root:
            proc, cg = self.privilege_world(Path(root))
            with patch.object(Path, 'read_bytes', side_effect=PermissionError('private')):
                with self.assertRaisesRegex(RuntimeError, 'Unreadable host process'):
                    self.privilege_body(proc, cg)
            (proc / '80/cgroup').write_text('1:cpu:/legacy\n')
            with self.assertRaisesRegex(RuntimeError, 'unified cgroup'):
                self.privilege_body(proc, cg)

    def test_privilege_distinguishes_exit_and_threads_without_executables(self):
        with tempfile.TemporaryDirectory() as root:
            proc, cg = self.privilege_world(Path(root))
            self.assertIsNone(observer.host_process(proc / '999'))
            (proc / '80/exe').unlink()
            (proc / '80/cmdline').write_bytes(b'')
            status = proc / '80/status'
            status.write_text('State:\tS (sleeping)\n')
            with self.assertRaisesRegex(RuntimeError, 'Incomplete host process'):
                self.privilege_body(proc, cg)
            for raw in ('Kthread:\t1\n', 'State:\tZ (zombie)\n'):
                status.write_text(raw)
                body = self.privilege_body(proc, cg)
                self.assertEqual(body['host_container_runtimes'], [])
                self.assertEqual(body['host_android_processes'], [])

    def test_privilege_reports_unprivileged_container_and_unverified_ownership(self):
        with tempfile.TemporaryDirectory() as root:
            proc, cg = self.privilege_world(Path(root))
            outputs = {STARTUP: startup_reply(False)}
            body = self.privilege_body(proc, cg, outputs)
            self.assertIs(body['guest_container_privileged'], False)
            proof = {'launched': {'process': {'pid': 70}}, 'prepared': {'runtime_uid': 71000, 'runtime_gid': 72000},
                     'launched_process_verified': True, 'prepared_resources_verified': False}
            proof['operation_id'] = OP
            rt = FakeRuntime({STARTUP: startup_reply()})
            rt.alive = lambda: proof
            with patch.object(observer.os, 'getpid', return_value=53), self.assertRaisesRegex(RuntimeError, 'unconfirmed'):
                observer.privilege(rt, proof, OP, OP, machine='m1', proc=proc, cgroups=cg)

    def test_privilege_edge_cases_from_review(self):
        # Any containerd shim counts as a host runtime, not only the listed
        # runc one; a non-boolean Privileged value is not "privileged"; the
        # VMM thread list is bounded.
        extra = [(97, 1, ['/usr/local/bin/containerd-shim-kata-v2', '-id', 'x'], 'containerd-shim-kata-v2')]
        with tempfile.TemporaryDirectory() as root:
            proc, cg = self.privilege_world(Path(root), extra=extra)
            with patch.object(observer, 'MAX_THREADS', 2):
                with self.assertRaisesRegex(RuntimeError, 'unconfirmed'):
                    self.privilege_body(proc, cg, {STARTUP: startup_reply("true")})
                body = self.privilege_body(proc, cg, {STARTUP: startup_reply(False)})
        self.assertEqual(body['host_container_runtimes'], ['97'])
        self.assertIs(body['guest_container_privileged'], False)
        self.assertEqual(len(body['vmm_threads']), 2)

    def test_privilege_refuses_partial_thread_or_member_list(self):
        with tempfile.TemporaryDirectory() as root:
            proc, cg = self.privilege_world(Path(root))
            extra = proc / '70/task/72'
            extra.mkdir()
            (extra / 'status').write_text('Seccomp: 0\n')
            with patch.object(observer, 'MAX_THREADS', 2), self.assertRaisesRegex(RuntimeError, 'VMM thread'):
                self.privilege_body(proc, cg)
            (cg / OP / 'cgroup.procs').write_text('70\n80\n')
            with patch.object(observer, 'MAX_LISTED', 1), self.assertRaisesRegex(RuntimeError, 'helper cgroup'):
                self.privilege_body(proc, cg)

    def test_privilege_refuses_thread_replacement_during_status_reads(self):
        with tempfile.TemporaryDirectory() as root:
            proc, cg = self.privilege_world(Path(root))
            parse = observer.status_fields
            tasks = proc / '70/task'

            def replace_thread(raw):
                if (tasks / '70').exists():
                    (tasks / '70').rename(tasks / '72')
                return parse(raw)

            with patch.object(observer, 'status_fields', side_effect=replace_thread):
                with self.assertRaisesRegex(RuntimeError, 'VMM thread set changed'):
                    self.privilege_body(proc, cg)

    def test_privilege_without_guest_observation_refuses(self):
        with tempfile.TemporaryDirectory() as root:
            proc, cg = self.privilege_world(Path(root))
            with self.assertRaisesRegex(RuntimeError, 'unconfirmed'):
                self.privilege_body(proc, cg, outputs={})

    def test_privilege_verb_parses_and_reads_only(self):
        ok = observer.parse(['--workspace', '/w', 'privilege', '--machine', 'm1', '--owner-operation', OP, '--current-operation', OP])
        self.assertEqual(ok.verb, 'privilege')
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            observer.parse(['--workspace', '/w', 'privilege', '--operation', OP])
        source = Path(observer.__file__).read_text()
        body = source[source.index('def privilege('):source.index('def parse(')]
        for verb in ('write_', 'unlink', 'rmdir', 'mkdir', 'kill', 'subprocess', "'rm'", "'stop'", "'exec'", 'open('):
            self.assertNotIn(verb, body)

    def test_main_envelope_for_privilege_binds_both_operations(self):
        owner, current = 'a' * 32, 'b' * 32
        seen = {}

        def fake_runtime(workspace, o, c):
            seen['runtime'] = (workspace, o, c)
            return 'rt', 'proof'

        def fake_privilege(rt, proof, o, c, *, machine):
            self.assertEqual(machine, "m1")
            seen['privilege'] = (rt, proof, o, c)
            return {'owner_operation': o, 'current_operation': c}
        with tempfile.TemporaryDirectory() as ws, patch.object(observer.os, 'geteuid', return_value=0), \
                patch.object(observer, 'runtime', fake_runtime), patch.object(observer, 'privilege', fake_privilege):
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                observer.main(['--workspace', ws, 'privilege', '--machine', 'm1', '--owner-operation', owner, '--current-operation', current])
            self.assertEqual(seen['runtime'], (ws, owner, current))
        self.assertEqual(seen['privilege'], ('rt', 'proof', owner, current))
        self.assertEqual(json.loads(stdout.getvalue()), {'version': 1, 'verb': 'privilege', 'machine_id': 'm1', 'owner_operation': owner, 'current_operation': current})

    def test_main_envelope_for_leaks(self):
        with tempfile.TemporaryDirectory() as ws, patch.object(observer.os, 'geteuid', return_value=0), \
                patch.object(observer, 'leaks', return_value={'live_processes': [], 'work_paths': [], 'cgroups': [], 'namespaces': [], 'host_adb_listeners': []}):
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                observer.main(['--workspace', ws, 'leaks', '--operation', OP])
        self.assertEqual(json.loads(stdout.getvalue()), {'version': 1, 'verb': 'leaks', 'operations': [OP], 'live_processes': [], 'work_paths': [], 'cgroups': [], 'namespaces': [], 'host_adb_listeners': []})

    def test_installed_helper_cgroup_matches_runtime_and_driver(self):
        root = Path(__file__).resolve().parents[2]
        group = '/system.slice/shapebox-helper.service'
        self.assertIn('const DelegatedCgroupRoot = "/sys/fs/cgroup' + group + '"',
                      (root / 'internal/hostruntime/cgroup.go').read_text())
        self.assertIn('const helperCgroup = "' + group + '/persistent/"',
                      (root / 'internal/androidacceptance/observer.go').read_text())
        self.assertEqual(observer.HELPER_CGROUP_REL, group + '/persistent')
        self.assertEqual(observer.HELPER_CGROUP, Path('/sys/fs/cgroup' + group + '/persistent'))

    def test_cpu_reads_only_the_runtime_cgroup_usage(self):
        with tempfile.TemporaryDirectory() as root:
            groups = Path(root)
            (groups / OP).mkdir()
            (groups / OP / 'cpu.stat').write_text('usage_usec 123456\nuser_usec 100000\nsystem_usec 23456\n')
            got = observer.cpu(OP, cgroups=groups, monotonic_ns=lambda: 77)
            self.assertEqual(got, {'cgroup': '/system.slice/shapebox-helper.service/persistent/' + OP, 'usage_usec': 123456, 'host_monotonic_ns': 77})
            for bad in ('user_usec 1\n', 'usage_usec x\n', 'usage_usec -1\n', 'usage_usec 1\nusage_usec 2\n', 'usage_usec 1\n' + 'x' * 5000):
                with self.subTest(bad=bad[:30]):
                    (groups / OP / 'cpu.stat').write_text(bad)
                    with self.assertRaises(RuntimeError):
                        observer.cpu(OP, cgroups=groups)
            with self.assertRaises(FileNotFoundError):
                observer.cpu('f' * 32, cgroups=groups)

    def test_main_envelope_for_cpu_binds_the_runtime_first(self):
        with tempfile.TemporaryDirectory() as ws, patch.object(observer.os, 'geteuid', return_value=0), \
                patch.object(observer, 'runtime', return_value=(object(), {})) as bound, \
                patch.object(observer, 'cpu', return_value={'cgroup': 'g/' + OP, 'usage_usec': 5, 'host_monotonic_ns': 9}) as sampled:
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                observer.main(['--workspace', ws, 'cpu', '--machine', 'm1', '--owner-operation', OP, '--current-operation', OP])
        bound.assert_called_once_with(ws, OP, OP)
        sampled.assert_called_once_with(OP)
        self.assertEqual(json.loads(stdout.getvalue()), {'version': 1, 'verb': 'cpu', 'machine_id': 'm1', 'cgroup': 'g/' + OP, 'usage_usec': 5, 'host_monotonic_ns': 9})


if __name__ == '__main__':
    unittest.main()
