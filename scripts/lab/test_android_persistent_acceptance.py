import copy
import hashlib
import json
import os
from pathlib import Path
import struct
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import mock_open, patch

import android_persistent_acceptance as a


class ColdAdmission(unittest.TestCase):
    def attempt(self, shortfall=None, late=False):
        base = Path('/synthetic')
        validated = False

        def validate(*args):
            nonlocal validated
            validated = True
            return {}

        def insufficient(field):
            return field == shortfall and validated == late

        def meminfo():
            kib = 8*a.GIB//1024 - insufficient('memory')
            line = f'MemAvailable: {kib} kB'
            if insufficient('units'):
                return line.replace('kB', 'B')
            return line + ('\n'+line if insufficient('duplicate') else '')

        def disk(path):
            free = 16*a.GIB - (insufficient('disk') and path == base/'runs')
            return SimpleNamespace(free=free)

        with patch('sys.argv', ['cold', '--image-dir', '/candidate', '--guest-agent-sha256', 'a'*64]), \
                patch.multiple(a, BASE=base, require_lab=lambda: None, run=lambda *args: 'xfs',
                               PINS={}, digest=lambda path: a.KERNEL_SHA, validate_candidate=validate), \
                patch('builtins.open', mock_open()), patch.object(a.fcntl, 'flock'), \
                patch.object(Path, 'read_text', side_effect=meminfo), \
                patch.object(a.shutil, 'disk_usage', side_effect=disk), \
                patch.object(os, 'sched_getaffinity', create=True, side_effect=lambda pid: {0} if insufficient('cpu') else {0, 1}), \
                patch.object(Path, 'mkdir', side_effect=AssertionError('allocation reached')) as mkdir:
            if shortfall:
                with self.assertRaisesRegex((RuntimeError, ValueError), 'Android'):
                    a.main()
                mkdir.assert_not_called()
                self.assertEqual(validated, late)
            else:
                with self.assertRaisesRegex(AssertionError, 'allocation reached'):
                    a.main()
                self.assertTrue(validated)

    def test_exact_cold_capacity(self):
        self.attempt()

    def test_refuse_before_allocation_even_if_capacity_changes_during_validation(self):
        for late in (False, True):
            for field in ('memory', 'units', 'duplicate', 'disk', 'cpu'):
                with self.subTest(field=field, late=late):
                    self.attempt(field, late)


class AcceptanceContracts(unittest.TestCase):
    def binding(self):
        ready = {'capabilities': ['android-readiness-v1', 'shutdown-v1'],
                 'android_boot_id': '11111111-2222-3333-4444-555555555555',
                 'shutdown_boot_id': '11111111-2222-3333-4444-555555555555',
                 'pty_agent_epoch': 'b'*32,
                 'android_profile_sha256': hashlib.sha256(a.canonical(a.PROFILE)).hexdigest()}
        return ready, a.readiness_binding(ready, 'c'*64)

    def test_exact_manifest_rejects_historical_and_path_escape(self):
        raw = ''.join((a.TEXT_IME_SHA if n=='android-text-ime.apk' else 'a'*64)+'  '+n+'\n' for n in sorted(a.FILES | a.PROFILE_FILES)).encode()
        self.assertEqual(set(a.validate_manifest(raw)), a.FILES | a.PROFILE_FILES)
        self.assertEqual(a.validate_manifest(raw+(a.BUSYBOX_SHA+'  busybox\n').encode())['busybox'], a.BUSYBOX_SHA)
        with self.assertRaises(RuntimeError): a.validate_manifest(raw+b'0'*64+b'  busybox\n')
        for invalid in [raw.replace(a.TEXT_IME_SHA.encode(), b'0'*64), b'\n'.join(line for line in raw.splitlines() if b'android-text-ime.apk' not in line), raw+raw.splitlines()[0]+b'\n', raw.replace(b'android-profile.json', b'../profile.json'),
                        b'\n'.join(line for line in raw.splitlines() if b'android-file-stream.service' not in line),
                        b'\n'.join(line for line in raw.splitlines() if b'android-desktop.service' not in line),
                        b'\n'.join(line for line in raw.splitlines() if b'android-' not in line)]:
            with self.assertRaises(RuntimeError): a.validate_manifest(invalid)

    def test_candidate_profile_requires_integer_version(self):
        a.validate_profile(a.canonical(a.PROFILE))
        for version in (True, 1.0, '1', 2):
            with self.subTest(version=repr(version)), self.assertRaisesRegex(RuntimeError, 'Unexpected Android profile'):
                a.validate_profile(a.canonical(dict(a.PROFILE, version=version)))
        with self.assertRaisesRegex(RuntimeError, 'Duplicate JSON field'):
            a.validate_profile(b'{"version":1,' + a.canonical(a.PROFILE)[1:])

    def test_profile_and_observation_binding(self):
        ready, binding = self.binding()
        value = {'version': 1, 'binding': binding, 'image_id': a.IMAGE_ID,
                 'stage': 'ready', 'ready': True, 'width': 720, 'height': 1280}
        self.assertTrue(a.validate_observation(value, binding))
        for key, replacement in [('image_id', 'foreign'), ('ready', False), ('width', 1080), ('binding', {})]:
            wrong = copy.deepcopy(value); wrong[key] = replacement
            with self.assertRaises(RuntimeError): a.validate_observation(wrong, binding)
        ready['android_profile_sha256'] = '0'*64
        with self.assertRaises(RuntimeError): a.readiness_binding(ready, 'c'*64)

    def test_cold_reopen_requires_new_boot_but_same_container(self):
        _, before = self.binding()
        after = dict(before, guest_boot_id='22222222-2222-3333-4444-555555555555', agent_epoch='d'*32)
        a.validate_cold(before, after)
        for bad in [before, dict(after, container_id='e'*64), dict(after, agent_epoch=before['agent_epoch'])]:
            with self.assertRaises(RuntimeError): a.validate_cold(before, bad)

    def test_cold_move_preserves_exact_inodes(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory); source = base/'source'; target = base/'target'; source.mkdir(); target.mkdir()
            for name in a.GEOMETRY: (source/name).write_bytes(name.encode())
            kernel = base/'kernel'; kernel.write_bytes(b'pinned')
            class Runtime: jail = target
            before = {n: (source/n).stat().st_ino for n in a.GEOMETRY}
            with patch.object(a, 'KERNEL', kernel), patch.object(a, 'KERNEL_SHA', hashlib.sha256(b'pinned').hexdigest()), patch.object(a.os, 'chown'):
                identities, _ = a.prepare_runtime(Runtime(), source, move=True)
            self.assertEqual({n: v['inode'] for n, v in identities.items()}, before)
            self.assertTrue(all(not (source/n).exists() for n in a.GEOMETRY))

    def test_action_and_observation_transport_deadlines(self):
        reply = dict(version=1, id='request')
        raw = a.canonical(reply)
        for op, delay, outer, allowed in [('android_action', 27, None, True), ('android_observe', 27, None, False),
                                          ('android_action', 32, None, False), ('android_action', 33, None, False),
                                          ('android_action', 12, 12, False)]:
            runtime = object.__new__(a.PersistentRuntime)
            runtime.alive = lambda: None
            runtime.proc = SimpleNamespace(pid=123)
            if outer is not None:
                runtime.deadline = outer
            with self.subTest(op=op, delay=delay, outer=outer), patch.object(a, 'time') as clock, \
                    patch.object(a.socket, 'socket') as sock:
                clock.monotonic.return_value = 0
                stream = sock.return_value.__enter__.return_value
                pending = bytearray(b'OK 3\n'+struct.pack('!I', len(raw))+raw)

                def receive(size):
                    chunk = bytes(pending[:size])
                    del pending[:size]
                    # The last read can complete just as the caller loses its budget.
                    if len(pending) == len(raw):
                        clock.monotonic.return_value = delay - 1
                    if not pending:
                        clock.monotonic.return_value = delay
                    return chunk

                stream.recv.side_effect = receive
                request = dict(reply, op=op)
                if allowed:
                    self.assertEqual(runtime.request(request), reply)
                    self.assertFalse(pending)
                    stream.settimeout.assert_called_with(6)
                else:
                    with self.assertRaisesRegex(RuntimeError, 'transport deadline'):
                        runtime.request(request)
                sock.assert_called_once()
                self.assertEqual(stream.sendall.call_count, 2)

    def test_transport_allows_only_typed_transient_observation_failure(self):
        class Stream:
            def __init__(self, reply):
                raw = json.dumps(reply).encode(); self.raw = b'OK 3\n'+struct.pack('!I', len(raw))+raw
            def __enter__(self): return self
            def __exit__(self, *args): pass
            def settimeout(self, value): self.timeout = value
            def connect(self, value): pass
            def sendall(self, value): pass
            def recv(self, size): part, self.raw = self.raw[:size], self.raw[size:]; return part
        runtime = object.__new__(a.PersistentRuntime)
        runtime.alive = lambda: None
        class Process: pid = 123
        runtime.proc = Process()
        request = {'version': 1, 'id': 'test', 'op': 'android_observe'}
        for error, allowed in [('android_observation_unconfirmed', True), ('stale_incarnation', False), ('invalid_android_observe', False)]:
            runtime._cold_probe = {'counts': {'stale_identity': 65535}}
            with patch.object(a.socket, 'socket', return_value=Stream({'version': 1, 'id': 'test', 'error': error})):
                if allowed: self.assertEqual(runtime.request(request)['error'], error)
                else:
                    with self.assertRaises(RuntimeError): runtime.request(request)
            self.assertEqual(runtime._cold_probe.get('latest'), 'stale_identity' if error == 'stale_incarnation' else None)
            self.assertEqual(runtime._cold_probe['counts'], {'stale_identity': 65535})

        with patch.object(a.socket, 'socket', return_value=Stream({'version': 1, 'id': 'test'})), patch.object(a.time, 'monotonic', side_effect=[0, 21]):
            with self.assertRaisesRegex(RuntimeError, 'transport deadline'):
                runtime.request(request)

    def test_startup_inspect_timeout_retries_without_readiness_credit(self):
        ready, binding = self.binding()
        class Runtime:
            attempts = 0
            observations = 0
            def alive(self): pass
            def command(self, *argv, **options):
                if argv[0] == '/usr/bin/docker':
                    assert argv == ('/usr/bin/docker', 'inspect', '--type', 'container', '--format',
                                    '{{.Id}}', 'agents-cloud-android')
                    self.attempts += 1
                    assert options == {'allow_failure': True, 'allow_timeout': True}
                    # Even apparently valid partial output must not become authority.
                    return dict(exit_code=0, timed_out=self.attempts == 1, stdout='c'*64)
                return dict(stdout='ActiveState=active\nResult=success\n')
            def request(self, query):
                self.observations += 1
                return {'android': dict(version=1, binding=binding, image_id=a.IMAGE_ID,
                                        stage='ready', ready=True, width=720, height=1280)}
        runtime = Runtime(); evidence = []
        with patch.object(a.time, 'monotonic', return_value=0), patch.object(a.time, 'sleep'):
            self.assertEqual(a.observe(runtime, ready, 10, evidence), binding)
        self.assertEqual((runtime.attempts, runtime.observations, len(evidence)), (2, 1, 1))
        runtime = Runtime(); evidence = []
        with patch.object(a.time, 'monotonic', side_effect=[0, 11]), patch.object(a.time, 'sleep'):
            with self.assertRaises(TimeoutError): a.observe(runtime, ready, 10, evidence)
        self.assertEqual((runtime.observations, evidence), (0, []))

    def test_startup_waits_for_a_fresh_portrait_after_rotation(self):
        ready, binding = self.binding()
        active = 'Result=success\nActiveState=active\n'
        starting = 'ActiveState=activating\nResult=success\n'
        portrait, landscape = (720, 1280), (1280, 720)

        class Runtime:
            def __init__(self, states, screens, ids=('c', 'c')):
                self.states, self.screens, self.ids = map(iter, (states, screens, ids))
                self.requests = []

            def alive(self): pass

            def command(self, *argv, **options):
                if argv[0] == '/usr/bin/docker':
                    return dict(exit_code=0, timed_out=False, stdout=next(self.ids)*64)
                assert argv == ('/usr/bin/systemctl', 'show', 'agents-cloud-android.service',
                                '--property=ActiveState', '--property=Result')
                return dict(stdout=next(self.states))

            def request(self, query):
                self.requests.append(query)
                screen = next(self.screens)
                if screen is None:
                    return {'error': 'android_observation_unconfirmed'}
                width, height = screen
                return {'android': dict(version=1, binding=query['android'], image_id=a.IMAGE_ID,
                                        stage='ready', ready=True, width=width, height=height)}

        for screen in (landscape, portrait):
            runtime = Runtime([starting, active, active], [screen, portrait])
            evidence = []
            with patch.object(a.time, 'monotonic', return_value=0), patch.object(a.time, 'sleep') as sleep:
                self.assertEqual(a.observe(runtime, ready, 10, evidence), binding)
                sleep.assert_called_once_with(2)
            self.assertEqual([q['android'] for q in runtime.requests], [binding, binding])
            self.assertNotEqual(runtime.requests[0]['id'], runtime.requests[1]['id'])
            self.assertEqual([(v['width'], v['height']) for v in evidence], [portrait])

        for failure, runtime in [
                ('Container changed', Runtime([starting], [landscape], ('c', 'd'))),
                ('Container changed', Runtime([starting], [None], ('c', 'd'))),
                ('display geometry', Runtime([active], [landscape])),
                ('display geometry', Runtime([starting], [(800, 600)])),
                ('startup changed', Runtime([active, starting], [portrait])),
                ('not successful', Runtime(['ActiveState=failed\nResult=exit-code\n'], [])),
                ('not successful', Runtime([starting.replace('success', 'timeout')], [])),
                ('not successful', Runtime([active + 'Result=success\n'], []))]:
            evidence = []
            with self.subTest(failure=failure), patch.object(a.time, 'monotonic', return_value=0), \
                    patch.object(a.time, 'sleep'), self.assertRaisesRegex(RuntimeError, failure):
                a.observe(runtime, ready, 10, evidence)
            self.assertEqual(evidence, [])

        for runtime in (Runtime([starting], [landscape]), Runtime([active, active], [portrait])):
            evidence = []
            with patch.object(a.time, 'monotonic', side_effect=[0, 10]), \
                    patch.object(a.time, 'sleep'), self.assertRaises(TimeoutError):
                a.observe(runtime, ready, 10, evidence)
            self.assertEqual(evidence, [])

    def test_shutdown_ack_is_not_vmm_exit(self):
        _, binding = self.binding()
        class Process:
            returncode = 1
            def wait(self, timeout): pass
        class Runtime:
            proc = Process()
            def request(self, envelope):
                q = envelope['shutdown']
                return {'shutdown': dict(version=1, request_sha256=hashlib.sha256(a.canonical(q)).hexdigest(),
                                         **{k:q[k] for k in ('stop_operation_id','start_operation_id','guest_boot_id','agent_epoch')},
                                         accepted=True, drained=True, synced=True)}
            def stop(self): raise AssertionError('must not credit failed VMM exit')
        with self.assertRaises(RuntimeError): a.shutdown(Runtime(), binding, 'a'*64)


if __name__ == '__main__': unittest.main()
