"""Synthetic disposable cold-boot contracts. No KVM, network, guest or privileged operation."""
import base64
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

import android_disposable_cold as d
import android_persistent_acceptance as cold
import lab_identity


def uid(n):
    return '00000000-0000-4000-8000-%012d' % n


def example():
    return dict(scope=d.SCOPE, qualified=False, host=d.HOST, smbios_uuid=uid(1),
                builder_uuid=uid(2), data_uuid=uid(3), rev='a'*40, day='20261231',
                candidate='candidate-ForTest1', pins={name: 'b'*64 for name in d.PINS},
                sources={name: 'c'*64 for name in d.SOURCES})


def minimum():
    return dict(available_memory_bytes=8*d.GIB, free_bytes=16*d.GIB, vcpus=2)


class Admission(unittest.TestCase):
    def test_jail_mount_must_allow_device_nodes(self):
        # Use the Linux statvfs flags even on test coordinators without them.
        with patch.object(d.os, 'ST_NODEV', 4, create=True), patch.object(d.os, 'ST_NOEXEC', 8, create=True), \
                patch.object(d.os, 'statvfs') as statvfs:
            for flags in (0, d.os.ST_NOSUID):
                statvfs.return_value.f_flag = flags
                d.require_jail_mount()
            for denied in (d.os.ST_NODEV, d.os.ST_RDONLY, d.os.ST_NOEXEC):
                statvfs.return_value.f_flag = denied | d.os.ST_NOSUID
                with self.subTest(denied=denied), self.assertRaisesRegex(ValueError, 'jail mount'):
                    d.require_jail_mount()
            statvfs.assert_called_with(d.BASE)
            statvfs.return_value.f_flag = d.os.ST_NODEV
            for second in (False, True):
                with patch.object(d, 'directory'), self.assertRaisesRegex(ValueError, 'jail mount'):
                    d.workspace(example(), second)

    def test_strict_scope_and_inventory(self):
        plan = d.schema(example())
        for changes in ({'qualified': 0}, {'qualified': True}, {'cycles': 2}, {'host': 'other'},
                        {'candidate': '../candidate-X'}, {'candidate': 'candidate-HhKzHJPb'},
                        {'smbios_uuid': uid(2)}, {'smbios_uuid': uid(3)}, {'rev': 'a'*8},
                        {'sources': {}}, {'pins': dict(plan['pins'], initrd='0'*64)},
                        {'pins': dict(plan['pins'], unrelated='b'*64)}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                d.schema(dict(plan, **changes))

    def test_no_protected_guest_or_builder(self):
        plan = d.schema(example())
        d.guest_identity(plan, lab_identity.LABS, d.HOST, uid(1))
        for name, identity in lab_identity.LABS.items():
            for hostname, actual in ((name, identity), (d.HOST, identity), (name, uid(1))):
                with self.assertRaises(ValueError):
                    d.guest_identity(plan, lab_identity.LABS, hostname, actual)
            with self.assertRaises(ValueError):
                d.guest_identity(dict(plan, smbios_uuid=identity), lab_identity.LABS, d.HOST, identity)
        with self.assertRaises(ValueError):
            d.guest_identity(plan, lab_identity.LABS, d.HOST, uid(2))
        with self.assertRaises(RuntimeError):
            lab_identity.validate_identity(d.HOST, uid(1), 0)

    def test_dip_at_either_sample(self):
        for i in range(2):
            for k, v in minimum().items():
                for bad in (v - 1, float(v), True):
                    samples = [minimum(), minimum()]
                    samples[i][k] = bad
                    with self.assertRaises(ValueError):
                        d.admission(example(), 'e'*64, uid(4), samples)
        with self.assertRaises(ValueError):
            d.admission(example(), 'e'*64, uid(4), [minimum()])

    def test_only_exact_first_admission_same_boot(self):
        plan, pin, boot = example(), 'e'*64, uid(4)
        record = d.admission(plan, pin, boot, [minimum(), minimum()])
        first = d.encode(record)
        proof = d.sha(first)
        confirm = 'android-cold:' + uid(1) + ':' + boot
        d.link(first, proof, plan, pin, boot, confirm)
        for args in ((first, 'd'*64, plan, pin, boot, confirm),
                     (first, proof, plan, pin, uid(5), confirm),
                     (first, proof, plan, 'c'*64, boot, confirm),
                     (first, proof, plan, pin, boot, ''),
                     (first, proof, dict(plan, data_uuid=uid(6)), pin, boot, confirm)):
            with self.assertRaises(ValueError):
                d.link(*args)
        for changes in ({'managed_cycles': 2}, {'qualified': True}, {'boot_id': uid(5)}):
            wrong = d.encode(dict(record, **changes))
            with self.assertRaises(ValueError):
                d.link(wrong, d.sha(wrong), plan, pin, boot, confirm)

    def test_changed_scripts_or_noncanonical_plan(self):
        plan = dict(example(), sources={name: d.sha(name.encode()) for name in d.SOURCES})
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in plan['sources']:
                (root/name).write_text(name)
            raw = d.encode(plan)
            (root/'plan.json').write_bytes(raw)
            with patch.object(d, 'HERE', root), patch.object(d, 'STAGE', root), \
                    patch.object(d, 'directory'), patch.object(d, 'read', side_effect=lambda p, n: p.read_bytes()):
                self.assertEqual(d.load_plan(d.sha(raw)), plan)
                with self.assertRaisesRegex(ValueError, 'plan pin'):
                    d.load_plan('f'*64)
                for name in ('lab_identity.py', 'android_disposable_cold.py'):
                    (root/name).write_text('different')
                    with self.assertRaisesRegex(ValueError, 'script pin'):
                        d.load_plan(d.sha(raw))
                    (root/name).write_text(name)
                (root/'plan.json').write_bytes(raw + b'\n')
                with self.assertRaisesRegex(ValueError, 'noncanonical'):
                    d.load_plan(d.sha(raw + b'\n'))

    def test_initrd_pin_before_candidate_or_launch(self):
        plan = example()
        plan['pins']['kernel'] = d.sha(b'expected')
        cold = SimpleNamespace(PINS={}, KERNEL=d.KERNEL, BASE=d.BASE, RUNTIME=d.RUNTIME, UID=61000,
                               KERNEL_SHA=plan['pins']['kernel'], validate_candidate_manifest=Mock())
        with patch.object(d, 'directory'), patch.object(Path, 'iterdir', return_value=[]), \
                patch.object(d, 'read', side_effect=[b'expected', b'unexpected']):
            with self.assertRaisesRegex(ValueError, 'boot input pin'):
                d.artifacts(plan, cold)
        cold.validate_candidate_manifest.assert_not_called()

    def test_outer_nic_or_listener_refused(self):
        with patch.object(d.os.path, 'samefile', return_value=True), \
                patch.object(Path, 'iterdir', return_value=[Path('lo'), Path('eth0')]):
            with self.assertRaisesRegex(ValueError, 'outer NIC'):
                d.isolation()
        with patch.object(d.os.path, 'samefile', return_value=True), \
                patch.object(Path, 'iterdir', return_value=[Path('lo')]), \
                patch.object(Path, 'glob', return_value=[]), patch.object(d, 'system', return_value='LISTEN'):
            with self.assertRaisesRegex(ValueError, 'listener'):
                d.isolation()


class Boot(unittest.TestCase):
    def test_live_first_boot_requires_two_bound_measurements(self):
        boot, container = uid(9), 'c'*64
        ready = dict(capabilities=['android-readiness-v1', 'shutdown-v1'], android_boot_id=boot,
                     shutdown_boot_id=boot, pty_agent_epoch='d'*32,
                     android_profile_sha256=d.sha(cold.canonical(cold.PROFILE)))
        binding = cold.readiness_binding(ready, container)
        observation = dict(version=1, guest_boot_id=boot, container_id=container, container_epoch='e'*64,
                           privileged=True, before_bytes=4096, after_bytes=65536)

        def capture(last=ready, **changes):
            rt = Mock()
            rt.request.side_effect = [ready, last]
            rt.command.return_value = dict(exit_code=0, timed_out=False, stderr='',
                                           stdout=d.encode(dict(observation, **changes)).decode())
            sample = d.startup(rt, cold, binding)
            rt.command.assert_called_once_with('/usr/local/bin/guest-agent', '--android-startup-observation')
            self.assertEqual([x.args[0]['op'] for x in rt.request.call_args_list], ['ready', 'ready'])
            return sample

        sample = capture()
        self.assertEqual(set(sample), {'before_bytes', 'after_bytes', 'observation_sha256'})
        self.assertEqual((sample['before_bytes'], sample['after_bytes']), (4096, 65536))
        self.assertNotEqual(capture(container_epoch='f'*64), sample)
        for changes in ({'privileged': False}, {'container_id': 'a'*64}, {'guest_boot_id': uid(5)},
                        {'after_bytes': 65537}, {'before_bytes': True}, {'startup_pid': 1},
                        {'last': dict(ready, pty_agent_epoch='a'*32)}):
            with self.subTest(changes=changes), self.assertRaises((ValueError, RuntimeError)):
                capture(**changes)

    def test_report_contains_only_recognized_stages_on_timeout(self):
        def observe(_, __, ___, stages):
            stages.extend([dict(stage='storage', extra='private'), dict(stage='unrecognized')])
            raise TimeoutError

        result, rt = {}, Mock()
        with patch.object(d, 'jail_proof', return_value={}), self.assertRaises(TimeoutError):
            d.exercise(rt, SimpleNamespace(observe=observe), result)
        self.assertEqual(result, {'jail': {}, 'phase': 'readiness', 'stages': ['storage']})
        rt.command.assert_not_called()

    def test_only_exact_guest_failure_stage_is_retained(self):
        message = 'Android startup unconfirmed (stage=container_start)\n'
        ok = dict(exit_code=0, timed_out=False, stdout=message, stderr='')
        for reply in [ok, dict(ok, stdout=message*2), dict(ok, stdout='private\n'+message),
                      dict(ok, stdout=message.replace('container_start', 'private')),
                      dict(ok, stdout=message.rstrip()), dict(ok, timed_out=True),
                      dict(ok, exit_code=1), dict(ok, stderr='private'), {}, RuntimeError('private')]:
            rt = Mock()
            rt.command.side_effect = [reply]
            with self.subTest(reply=reply):
                self.assertEqual(d.failed_startup_stage(rt), 'container_start' if reply is ok else 'unknown')
                rt.alive.assert_called_once_with()
                rt.command.assert_called_once_with(
                    '/usr/bin/journalctl', '--boot=0', '--no-pager', '--quiet', '--lines=2', '--output=cat',
                    '_SYSTEMD_UNIT=agents-cloud-android.service', '_EXE=/usr/local/bin/guest-agent',
                    allow_failure=True)
        rt = Mock()
        rt.alive.side_effect = RuntimeError('private')
        self.assertEqual(d.failed_startup_stage(rt), 'unknown')
        rt.command.assert_not_called()

    def test_cold_probe_bounds_counters_and_first_id_time(self):
        probe = {'counts': {'identity': 65535}, 'started': 0}
        runtime = SimpleNamespace(_cold_probe=probe)
        with patch.object(cold.time, 'monotonic', side_effect=[2.5, 3.5]):
            cold._probe(runtime, 'identity')
            cold._probe(runtime, 'identity')
        self.assertEqual((probe['counts']['identity'], probe['first_id_ms']), (65535, 2500))

    def test_readiness_probe_keeps_only_bounded_failure_categories(self):
        boot = uid(9)
        ready = dict(capabilities=['android-readiness-v1', 'shutdown-v1'], android_boot_id=boot,
                     shutdown_boot_id=boot, pty_agent_epoch='d'*32,
                     android_profile_sha256=d.sha(cold.canonical(cold.PROFILE)))
        found = dict(exit_code=0, stdout='c'*64)
        starting = dict(stdout='ActiveState=activating\nResult=success\n')
        landscape = dict(version=1, binding=cold.readiness_binding(ready, found['stdout']),
                         image_id=cold.IMAGE_ID, stage='ready', ready=True, width=1280, height=720)
        for tail, phase, latest in [
                ([found, dict(stdout='ActiveState=failed\nResult=exit-code\n')], 'service', 'service_exit_code'),
                ([found, dict(stdout='Result=timeout\nActiveState=failed\n')], 'service', 'service_timeout'),
                ([found, dict(stdout='private')], 'service', 'invalid_command_reply'),
                ([dict(found, stdout='private')], 'inspect', 'invalid_command_reply'),
                ([dict(found, stdout='f'*64)], 'identity', 'stale_identity'),
                ([RuntimeError('private')], 'inspect', 'unconfirmed')]:
            with self.subTest(latest=latest, phase=phase):
                rt, result = Mock(), {}
                rt.launch.return_value = ready
                rt.command.side_effect = [
                    dict(found, timed_out=True),
                    dict(exit_code=1, stderr='Error: No such object: agents-cloud-android\n'),
                    dict(exit_code=1, stderr='private'),
                    found, starting, found, starting, *tail]
                if latest == 'service_exit_code':
                    rt.command.side_effect = [*rt.command.side_effect, dict(
                        exit_code=0, timed_out=False, stderr='',
                        stdout='Android startup unconfirmed (stage=container_start)\n')]
                rt.request.side_effect = [dict(error='android_observation_unconfirmed'), dict(android=landscape)]
                with patch.object(d, 'jail_proof', return_value={}), patch.object(cold.time, 'sleep'), \
                        self.assertRaises(RuntimeError):
                    d.exercise(rt, cold, result)
                self.assertEqual(result['stages'], [])
                probe = result['readiness_probe']
                self.assertEqual((probe['phase'], probe['latest']), (phase, latest))
                self.assertEqual(probe['counts']['inspect'], 6)
                for status in ('inspect_timeout', 'container_missing', 'inspect_error',
                               'agent_unconfirmed', 'display_activating'):
                    self.assertEqual(probe['counts'][status], 1)
                self.assertEqual(rt.request.call_count, 2)
                self.assertLessEqual(probe['first_id_ms'], probe['poll_ms'])
                self.assertGreaterEqual(probe['launch_and_jail_ms'], 0)
                self.assertEqual(rt.command.call_count, 7 + len(tail) + int(latest == 'service_exit_code'))
                if latest == 'service_exit_code':
                    self.assertEqual(probe['startup_stage'], 'container_start')
                else:
                    self.assertNotIn('startup_stage', probe)
                for token in ('private', boot, 'c'*64, 'd'*32, 'f'*64):
                    self.assertNotIn(token, json.dumps(result))
                self.assertFalse(hasattr(rt, '_cold_probe'))

    def test_normal_boot_only(self):
        cfg = d.config()
        self.assertEqual(set(cfg), {'boot-source', 'machine-config', 'drives', 'vsock'})
        self.assertEqual(cfg['boot-source'], {'kernel_image_path': '/vmlinux', 'initrd_path': '/initrd',
                          'boot_args': 'console=ttyS0 reboot=k panic=1 pci=off psi=1 root=/dev/vda rw init=/init ac.boot=normal'})
        self.assertEqual(cfg['machine-config'], {'vcpu_count': 2, 'mem_size_mib': 4096})
        self.assertEqual(cfg['vsock'], {'guest_cid': 3, 'uds_path': '/vsock.sock'})
        self.assertEqual([(x['path_on_host'], x['is_root_device'], x['is_read_only']) for x in cfg['drives']],
                         [('/root.ext4', True, False), ('/data.ext4', False, False)])

    def test_no_skip_or_false_ack(self):
        for failure in ('no-observation', 'shutdown', 'exit', 'changed', None):
            cold, rt = Mock(), Mock()
            rt.proc.returncode = 1 if failure == 'exit' else 0
            cold.shutdown.return_value = dict(accepted=True, drained=True, synced=failure != 'shutdown',
                                              extra='private')
            cold.validate_observation.return_value = True
            if failure != 'no-observation':
                cold.observe.side_effect = lambda *args: args[-1].append(dict(stage='ready', extra='private'))
            result = dict(stages=[], config_sha256='e'*64)
            with patch.object(d, 'jail_proof', return_value={}), patch.object(d, 'ready_check'), \
                    patch.object(d, 'startup', side_effect=[1, 2 if failure == 'changed' else 1]):
                if failure is None:
                    d.exercise(rt, cold, result)
                    cold.shutdown.assert_called_once()
                    self.assertEqual(result['stages'], ['ready'])
                    self.assertNotIn('readiness_probe', result)
                    self.assertNotIn('private', json.dumps(result))
                    self.assertNotIn('phase', result)
                else:
                    with self.assertRaises(ValueError):
                        d.exercise(rt, cold, result)
                    expected = {'no-observation': 'readiness', 'changed': 'startup recheck'}
                    self.assertEqual(result['phase'], expected.get(failure, 'shutdown'))

    def test_launch_failure_no_false_success_or_free_form_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            for name in ('runs', 'reports'):
                (base/name).mkdir()
            ctor = Mock()
            with patch.object(d, 'BASE', base), patch.object(d, 'nested_probe'), \
                    patch.object(d, 'bounded_runtime', return_value=ctor), \
                    patch.object(d, 'stage', return_value='d'*64), patch.object(d, 'isolation'), \
                    patch.object(d.signal, 'signal'), \
                    patch.object(d, 'exercise', side_effect=RuntimeError('sensitive raw stdout')), \
                    patch.object(d, 'release', side_effect=RuntimeError('uncertain stop')):
                ctor.return_value.cg = base/'cg'
                ctor.return_value.namespace = base/'ns'
                cold = SimpleNamespace(PINS={}, require_cold_capacity=Mock())
                summary = d.smoke(example(), 'b'*64, {}, 'c'*64, {}, cold)
            raw = (base/'reports'/summary['id']/'result.json').read_text()
            self.assertEqual(d.sha(raw.encode()), summary['result_sha256'])
            self.assertNotIn('sensitive raw stdout', raw)
            result = json.loads(raw)
            self.assertFalse(result['passed'])
            self.assertFalse(result['qualified'])
            self.assertFalse(result['cleanup_verified'])
            self.assertTrue(result['work_retained'])
            self.assertEqual(result['managed_cycles'], 0)
            self.assertEqual(result['failed_phase'], 'launch')
            self.assertIn('cleanup_error', result)

    def test_unconfirmed_stop_never_retires_backing(self):
        rt = Mock()
        rt.stop.side_effect = RuntimeError('unconfirmed')
        with patch.object(d.shutil, 'rmtree') as remove:
            with self.assertRaises(RuntimeError):
                d.release(rt, Path('/synthetic'), True)
            remove.assert_not_called()
            rt._remove_namespace.assert_not_called()



class InputChecks(unittest.TestCase):
    def test_input_failure_retains_only_a_bound_category_without_retry(self):
        self.check_input_failure(['describe', 'text'], 'text without editor')
        self.check_input_failure(['describe', 'text', 'orientation'], 'rotate landscape')

    def check_input_failure(self, actions, phase):
        import struct
        rotate = actions[-1] == 'orientation'
        binding = dict(version=1, guest_boot_id=uid(4), agent_epoch='b'*32,
                       container_id='c'*64, profile_sha256='d'*64)
        ready = dict(capabilities=['android-actions-v2'])
        current = dict(binding, version=2, container_epoch='e'*64)
        for changes, status in [
                ({}, 'unconfirmed'), (dict(error='stale_incarnation'), 'stale_identity'),
                (dict(error='invalid_android_action'), 'invalid_action'),
                (dict(error='unsupported_android_action'), 'unsupported'),
                (dict(error='private'), 'invalid_reply'), (dict(id='private'), 'invalid_reply'),
                (dict(extra='private'), 'invalid_reply'), (dict(version=True), 'invalid_reply'),
                (dict(error={'private': True}), 'invalid_reply')]:
            rt = object.__new__(cold.PersistentRuntime)
            rt.alive = lambda: None
            rt.proc = SimpleNamespace(pid=123)
            operations, ids = [], []
            marks = (dict(wm_user_rotation='lock_1', wm_ignore_orientation_request='true',
                          wm_fixed_rotation='enabled', rotation_observation='portrait') if rotate else
                     dict(listener='no_match', client_exit='unknown', marker='unknown'))
            replies = bytearray()

            def send(data):
                if data == b'CONNECT 1024\n':
                    return
                self.assertEqual(struct.unpack('!I', data[:4])[0], len(data)-4)
                request = json.loads(data[4:])
                body = request['android_action']
                operations.append(body['action'])
                ids.append(request['id'])
                reply = dict(version=1, id=request['id'])
                if len(operations) == 1:
                    display = dict(epoch='f'*32, orientation='portrait', width=720, height=1280, ready=True)
                    value = dict(version=1, operation_id=request['id'], device_id=body['device_id'],
                                 action='describe', binding=current, display=display)
                    reply['exec'] = dict(exit_code=0, timed_out=False, canceled=False, truncated=False,
                                         stdout=base64.b64encode(d.encode(value)).decode())
                elif rotate and len(operations) == 2:
                    reply['exec'] = dict(exit_code=1, timed_out=False, canceled=False, truncated=False)
                else:
                    reply.update(error='android_action_unconfirmed')
                    reply.update(changes)
                raw = d.encode(reply)
                replies.extend(struct.pack('!I', len(raw))+raw)

            def receive(size):
                part = bytes(replies[:size])
                del replies[:size]
                return part

            result = {}
            with self.subTest(phase=phase, status=status, changes=changes), patch.object(cold.socket, 'socket') as sock, \
                    patch.object(d, 'failed_text_probe', return_value=marks) as text, \
                    patch.object(d, 'failed_orientation_probe', return_value=marks) as orientation:
                stream = sock.return_value.__enter__.return_value
                stream.connect.side_effect = lambda _: replies.extend(b'OK 3\n')
                stream.sendall.side_effect = send
                stream.recv.side_effect = receive
                with self.assertRaises(RuntimeError):
                    d.check_inputs(rt, cold, ready, binding, 'e'*64, result)
            self.assertEqual(operations, actions)
            probe, unused = (orientation, text) if rotate else (text, orientation)
            unused.assert_not_called()
            self.assertFalse(hasattr(rt, '_cold_input'))
            self.assertGreaterEqual(result['input_probe'].pop('elapsed_ms'), 0)
            expected = {'status': status}
            if status == 'unconfirmed':
                probe.assert_called_once_with(rt, cold, binding, 'e'*64, ids[-1])
                self.assertEqual(len(set(ids)), len(actions))
                expected.update(marks)
            else:
                probe.assert_not_called()
            self.assertEqual(result, {'phase': phase, 'input_probe': expected})

    def test_orientation_failure_keeps_only_bound_read_only_samples(self):
        cid, epoch, op = 'c'*64, 'e'*64, 'a'*32
        binding = dict(version=1, guest_boot_id=uid(4), agent_epoch='b'*32,
                       container_id=cid, profile_sha256='d'*64)
        startup = dict(container_epoch=epoch, observation_sha256='a'*64)
        base = dict(version=1, binding=binding, image_id=cold.IMAGE_ID)
        frame = dict(base, stage='ready', ready=True, width=1280, height=720)
        ok = dict(exit_code=0, timed_out=False, stderr='')
        lock = dict(ok, stdout='lock 1\n')
        ignore = dict(ok, stdout='ignoreOrientationRequest true for displayId=0\n')
        seen = dict(wm_user_rotation='lock_1', wm_ignore_orientation_request='true',
                    wm_fixed_rotation='enabled', rotation_observation='landscape')

        def sample(first=startup, last=startup, rotation=lock, flag=ignore, finish=3,
                   deadline=100, fixed='enabled', **reply):
            rt = SimpleNamespace(deadline=deadline, command=Mock(side_effect=[rotation, flag, dict(ok, stdout=fixed)]))
            rt.request = Mock(side_effect=lambda q: {'version': 1, 'id': q['id'], **reply})
            with patch.object(d.time, 'monotonic', side_effect=[2, 2, finish]), \
                    patch.object(d, 'startup', side_effect=[first, last]) as reads:
                result = d.failed_orientation_probe(rt, cold, binding, epoch, op)
            self.assertEqual(rt.deadline, deadline)
            if first != startup:
                rt.command.assert_not_called()
                rt.request.assert_not_called()
            else:
                self.assertEqual(rt.command.call_args_list, [
                    call('/usr/bin/docker', 'exec', '--user', '0', cid, '/system/bin/wm', name,
                         allow_failure=True) for name in ('user-rotation', 'get-ignore-orientation-request',
                                                          'fixed-to-user-rotation')])
                rt.request.assert_called_once()
                token = rt.request.call_args.args[0]['id']
                self.assertRegex(token, '^[a-f0-9]{32}$')
                self.assertNotEqual(token, op)
                rt.request.assert_called_once_with(dict(version=1, id=token, op='android_observe', android=binding))
            if result:
                self.assertEqual(reads.call_args_list, [call(rt, cold, binding, include_epoch=True)]*2)
            return result

        self.assertEqual(sample(android=frame), seen)
        for fixed in ('enabled', 'default', 'disabled', 'unexpected', 'enabled\nprivate'):
            expected = fixed if fixed in ('enabled', 'default', 'disabled') else 'unknown'
            self.assertEqual(sample(android=frame, fixed=fixed), dict(seen, wm_fixed_rotation=expected))
        self.assertEqual(sample(android=dict(frame, width=720, height=1280), rotation=dict(ok, stdout='lock 0')),
                         dict(seen, wm_user_rotation='lock_0', rotation_observation='portrait'))
        self.assertEqual(sample(android=dict(base, stage='display', ready=False), rotation=dict(ok, stdout='free'),
                                flag=dict(ok, stdout='ignoreOrientationRequest false for displayId=0\n')),
                         dict(wm_user_rotation='free', wm_ignore_orientation_request='false',
                              wm_fixed_rotation='enabled', rotation_observation='display'))
        self.assertEqual(sample(error='android_observation_unconfirmed'),
                         dict(seen, rotation_observation='unconfirmed'))
        for invalid in [dict(lock, stdout='lock 1\nprivate'), dict(lock, stdout='lock 1'+' '*123),
                        dict(lock, exit_code=False), dict(lock, timed_out=True), dict(lock, stderr='private')]:
            self.assertEqual(sample(android=frame, rotation=invalid,
                                    flag=dict(ok, stdout='ignoreOrientationRequest true for displayId=1')),
                             dict(seen, wm_user_rotation='unknown', wm_ignore_orientation_request='unknown'))
        for change in (dict(width=720), dict(width=1280.0), dict(version=True), dict(extra='private'),
                       dict(binding=dict(binding, agent_epoch='0'*32)), dict(image_id='private')):
            self.assertEqual(sample(android=dict(frame, **change)), {})
        for changes in (dict(first=dict(startup, container_epoch='f'*64)),
                        dict(last=dict(startup, observation_sha256='0'*64)), dict(last=RuntimeError('private')),
                        dict(id='foreign'), dict(error='stale_incarnation'), dict(finish=14),
                        dict(deadline=3, finish=3)):
            self.assertEqual(sample(android=frame, **changes), {})

    def test_text_listener_filters_in_guest_and_rechecks_incarnation(self):
        import re
        trace = patch.object(d, 'text_client_trace')
        trace.start()
        self.addCleanup(trace.stop)
        binding = dict(container_id='d'*64)
        sample = dict(container_epoch='e'*64, observation_sha256='a'*64)
        changed = dict(sample, container_epoch='f'*64)
        pattern = d.IME_LISTENER.replace('[[:space:]]', ' ')
        row = '00000000: 00000002 00000000 00010000 0001 01  402 @agents-cloud-managed-text-v1'
        self.assertRegex(row, pattern)
        for invalid in [row+'-other', row.replace('00010000', '00000000'),
                        row.replace('0001 01', '0002 01'), row.replace('0001 01', '0001 03')]:
            self.assertIsNone(re.fullmatch(pattern, invalid))
        good = dict(exit_code=0, timed_out=False, stdout='1\n', stderr='')
        for first, last, reply, status in (
                (sample, sample, good, 'single_match'),
                (sample, sample, dict(good, exit_code=1, stdout='0\n'), 'no_match'),
                (sample, sample, dict(good, timed_out=True), 'unknown'),
                (sample, sample, dict(good, exit_code=True, stdout='0\n'), 'unknown'),
                (sample, sample, dict(good, exit_code=2), 'unknown'),
                (sample, sample, dict(good, stderr='private'), 'unknown'),
                (sample, sample, dict(good, stdout='2\n'), 'unknown'),
                (sample, sample, dict(good, stdout='1\nprivate'), 'unknown'),
                (changed, sample, good, 'unknown'), (sample, changed, good, 'unknown'),
                (sample, dict(sample, observation_sha256='b'*64), good, 'unknown'),
                (sample, RuntimeError('private'), good, 'unknown')):
            rt = SimpleNamespace(deadline=100, command=Mock(return_value=reply))
            with patch.object(d.time, 'monotonic', return_value=2), \
                    patch.object(d, 'startup', side_effect=[first, last]) as startup:
                self.assertEqual(d.failed_text_probe(rt, cold, binding, 'e'*64, 'a'*32)['listener'], status)
            self.assertEqual(rt.deadline, 100)
            if first == changed:
                rt.command.assert_not_called()
            else:
                self.assertEqual(startup.call_count, 2)
                rt.command.assert_called_once_with('/usr/bin/docker', 'exec', '--user', '0', 'd'*64,
                                                   '/system/bin/toybox', 'grep', '-E', '-c', d.IME_LISTENER,
                                                   '/proc/net/unix', allow_failure=True)
        for deadline, budget in [(100, 14), (3, 3)]:
            rt = SimpleNamespace(deadline=deadline, command=Mock(return_value=good))
            with patch.object(d.time, 'monotonic', side_effect=[2, 2, budget]), \
                    patch.object(d, 'startup', return_value=sample):
                self.assertEqual(d.failed_text_probe(rt, cold, binding, 'e'*64, 'a'*32)['listener'], 'unknown')
            self.assertEqual(rt.deadline, deadline)
        with patch.object(d, 'startup') as startup:
            for deadline, cid in [(0, 'd'*64), (float('inf'), 'private')]:
                rt = SimpleNamespace(deadline=deadline)
                self.assertEqual(d.failed_text_probe(rt, cold, dict(container_id=cid), 'e'*64, 'a'*32)['listener'], 'unknown')
            startup.assert_not_called()

    def test_text_client_exit_needs_one_exact_start_and_matching_later_exit(self):
        key = 'b'*64
        start = f'S {key}\n'
        end = f'D {key} 0\n'
        other = f'D {"c"*64} 1\n'
        self.assertEqual(d.client_exit('\n' + other + start + end), 'zero')
        self.assertEqual(d.client_exit(start + f'D {key} 137\n'), 'nonzero')
        for events in ('', start, end, end+start, start+other, start+start+end, start+end+end,
                       start+end[:-1], start+end+'private\n', start+end+'\n'*8192,
                       start+f'D {key} 256\n', start+f'D {key} 00\n',
                       (start+end).replace(key, '0'*64), (start+end).replace(key, 'private')):
            self.assertEqual(d.client_exit(events), 'unknown')

    def test_text_marker_and_client_exit_are_bounded_observations(self):
        cid, op = 'd'*64, 'a'*32
        sample = dict(container_epoch='e'*64, observation_sha256='a'*64)
        ok = dict(exit_code=0, timed_out=False, stderr='')
        uid = 'package:com.agentscloud.textime uid:10123\n'
        key = 'b'*64
        date = '1798676159.012345678\n'
        rows = [dict(ok, stdout=s) for s in ('1\n', uid, '8180:10123:0:1\n', date, f'S {key}\nD {key} 1\n')]
        seen = dict(listener='single_match', marker='observed', client_exit='nonzero')
        no_marker = dict(seen, marker='unknown')
        missing = dict(listener='single_match', marker='unknown', client_exit='unknown')
        for i, patch_row, expected in (
                (0, {}, seen), (1, dict(stdout=uid+'private'), missing),
                (1, dict(stdout=uid.replace('10123', '200000')), missing),
                (2, dict(stdout='8180:10124:0:1\n'), no_marker),
                (2, dict(stdout='a180:10123:0:1\n'), no_marker),
                (2, dict(stdout='8180:10123:1:1\n'), no_marker),
                (2, dict(stdout='8180:10123:0:2\n'), no_marker),
                (2, dict(stderr='private', exit_code=1), no_marker),
                (3, dict(stdout=date+'private'), dict(seen, client_exit='unknown')),
                (4, dict(timed_out=True), dict(seen, client_exit='unknown')),
                (4, dict(exit_code=False), dict(seen, client_exit='unknown'))):
            replies = rows.copy()
            replies[i] = dict(rows[i], **patch_row)
            rt = SimpleNamespace(deadline=100, command=Mock(side_effect=replies))
            with patch.object(d.time, 'monotonic', return_value=2), \
                    patch.object(d, 'startup', return_value=sample):
                value = d.failed_text_probe(rt, cold, dict(container_id=cid), 'e'*64, op)
            self.assertEqual(value, expected)
            self.assertEqual(rt.deadline, 100)
            calls = rt.command.call_args_list
            self.assertEqual(len(calls), {1: 2, 3: 4}.get(i, 5))
            self.assertEqual(calls[1].args, ('/usr/bin/docker', 'exec', '--user', '0', cid,
                                             '/system/bin/pm', 'list', 'packages', '-U', '--user', '0',
                                             'com.agentscloud.textime'))
            if len(calls) >= 3:
                self.assertEqual(calls[2].args, ('/usr/bin/docker', 'exec', '--user', '0', cid,
                                                 '/system/bin/toybox', 'stat', '-c', '%f:%u:%s:%h',
                                                 '/data/user/0/com.agentscloud.textime/files/operations/'+op))
            if len(calls) == 5:
                self.assertEqual(calls[3].args, ('/usr/bin/date', '+%s.%N'))
                self.assertEqual(calls[4].args, ('/usr/bin/docker', 'events', '--since', '45s',
                                                 '--until', date[:-1], '--filter', 'type=container',
                                                 '--filter', 'container='+cid, '--filter', 'event=exec_start',
                                                 '--filter', 'event=exec_die', '--format',
                                                 d.CLIENT_EVENTS.replace('UIDARG', '10123')))
                self.assertNotIn('{{.Action}}', calls[4].args[-1])
        unknown = dict.fromkeys(seen, 'unknown')
        for last in [dict(sample, observation_sha256='f'*64), RuntimeError('private')]:
            rt = SimpleNamespace(deadline=100, command=Mock(side_effect=rows))
            with patch.object(d.time, 'monotonic', return_value=2), \
                    patch.object(d, 'startup', side_effect=[sample, last]):
                self.assertEqual(d.failed_text_probe(rt, cold, dict(container_id=cid), 'e'*64, op), unknown)
        with patch.object(d, 'startup') as startup:
            for bad in (op+'/', 'private', '../'+op, 'a'*31, '0'*32):
                self.assertEqual(d.failed_text_probe(rt, cold, dict(container_id=cid), 'e'*64, bad), unknown)
            startup.assert_not_called()

    def test_explicit_scope_and_confirmation(self):
        plan = d.schema(dict(example(), scope=d.INPUT_SCOPE))
        pin, boot = 'e'*64, uid(4)
        admission = d.encode(d.admission(plan, pin, boot, [minimum(), minimum()]))
        confirm = 'android-cold-input:' + uid(1) + ':' + boot
        d.link(admission, d.sha(admission), plan, pin, boot, confirm)
        for other, token in [(plan, confirm.replace('-input:', ':')), (example(), confirm)]:
            with self.assertRaises(ValueError):
                d.link(admission, d.sha(admission), other, pin, boot, token)
        with self.assertRaises(ValueError):
            d.schema(dict(plan, scope='managed acceptance'))

    def exercise(self, fault=None):
        binding = dict(version=1, guest_boot_id=uid(4), agent_epoch='b'*32,
                       container_id='c'*64, profile_sha256='d'*64)
        current = dict(binding, version=2, container_epoch='e'*64)
        initial, landscape, final = '1'*32, '2'*32, '3'*32
        actions = [
            ('describe', {}, initial),
            ('text', dict(text='acceptance', display_epoch=initial), None),
            ('orientation', dict(orientation='landscape', display_epoch=initial), landscape),
            ('orientation', dict(orientation='portrait', display_epoch=initial), None),
            ('describe', {}, landscape),
            ('orientation', dict(orientation='portrait', display_epoch=landscape), final),
            ('describe', {}, final),
        ]
        operations = set()
        device = None

        def request(frame):
            nonlocal device
            action, extra, epoch = actions[len(operations)]
            body = frame['android_action']
            device = device or body['device_id']
            expected = dict(version=1, action=action, device_id=device, **extra)
            if action != 'describe':
                expected['binding'] = current
            self.assertEqual(frame, dict(version=1, id=frame['id'], op='android_action', android_action=expected))
            self.assertRegex(frame['id'], r'^[0-9a-f]{32}$')
            self.assertNotIn(frame['id'], operations)
            operations.add(frame['id'])
            n = len(operations)
            execution = dict(exit_code=int(epoch is None), canceled=False, timed_out=False, truncated=False)
            reply = dict(version=1, id=frame['id'], exec=execution)
            if epoch is None:
                if fault == 'foreign reply':
                    reply['id'] = '9'*32
                if fault == 'success':
                    execution['exit_code'] = 0
                if fault == 'boolean':
                    execution['exit_code'] = True
                if fault == 'refusal output':
                    execution['stderr'] = 'private'
                if fault in ('canceled', 'timed_out', 'truncated'):
                    execution[fault] = True
                if fault == 'unconfirmed' and n == 4:
                    return dict(version=1, id=frame['id'], error='android_action_unconfirmed')
                return reply
            wide = epoch == landscape
            if fault == 'reused epoch' and n == 6:
                epoch = initial
            if fault == 'changed on refusal' and n == 5:
                epoch = 'f'*32
            display = dict(epoch=epoch, orientation='landscape' if wide else 'portrait',
                           width=1280 if wide else 720, height=720 if wide else 1280, ready=True)
            data = dict(version=1, operation_id=frame['id'], device_id=device, action=action,
                        binding=current, display=display)
            if fault == 'other incarnation' and n == 3:
                data['binding'] = dict(current, container_epoch='f'*64)
            if fault == 'other operation':
                data['operation_id'] = '0'*32
            if fault == 'foreign field':
                data['log'] = 'private'
            if fault == 'not ready':
                display['ready'] = False
            if fault == 'bad geometry':
                display['height'] = 0
            raw = d.encode(data)
            if fault == 'duplicate':
                raw = b'{"version":1,' + raw[1:]
            execution['stdout'] = base64.b64encode(raw).decode()
            return reply

        result = {}
        ready = dict(capabilities=[] if fault == 'no capability' else ['android-actions-v2'])
        answers = d.check_inputs(SimpleNamespace(request=request), cold, ready, binding, 'e'*64, result)
        self.assertEqual(len(operations), 7)
        self.assertNotIn('input_probe', result)
        self.assertEqual(answers, dict(no_editor_refused=True, stale_epoch_refused=True,
                                       distinct_display_epochs=3, final_orientation='portrait'))

    def test_only_reviewed_mode_checks_inputs_and_rechecks_startup(self):
        for fault in ('refusal', 'changed startup', 'none'):
            with self.subTest(fault=fault):
                rt, runtime = Mock(), Mock()
                rt.proc.returncode = 0
                ready = rt.launch.return_value
                runtime.observe.side_effect = lambda *a: a[-1].append(dict(stage='ready'))
                runtime.validate_observation.return_value = True
                runtime.shutdown.return_value = dict(accepted=True, drained=True, synced=True)
                readings = [dict(container_epoch='e'*64, observation_sha256='f'*64) for _ in range(2)]
                readings.append(dict(observation_sha256=('0' if fault == 'changed startup' else 'f')*64))
                result = dict(scope=d.INPUT_SCOPE, config_sha256='d'*64)
                with patch.object(d, 'jail_proof', return_value={}), patch.object(d, 'ready_check') as check, \
                        patch.object(d, 'startup', side_effect=readings), patch.object(d, 'check_inputs') as inputs:
                    inputs.return_value = dict(no_editor_refused=True)
                    if fault == 'refusal':
                        inputs.side_effect = ValueError('unconfirmed')
                    if fault == 'none':
                        d.exercise(rt, runtime, result)
                        self.assertEqual(result['inputs_checked'], inputs.return_value)
                        self.assertNotIn('container_epoch', result['startup'])
                        self.assertEqual(check.call_count, 2)
                        runtime.shutdown.assert_called_once()
                    else:
                        with self.assertRaises(ValueError):
                            d.exercise(rt, runtime, result)
                        runtime.shutdown.assert_not_called()
                    inputs.assert_called_once_with(rt, runtime, ready, None, 'e'*64, result)

    def test_exact_input_actions(self):
        self.exercise()

    def test_uncertain_actions_and_inconsistent_displays_fail(self):
        for fault in ('foreign reply', 'success', 'boolean', 'refusal output', 'canceled', 'timed_out',
                      'truncated', 'unconfirmed', 'reused epoch', 'changed on refusal', 'other incarnation',
                      'other operation', 'foreign field', 'not ready', 'bad geometry', 'duplicate', 'no capability'):
            with self.subTest(fault=fault), self.assertRaises((ValueError, RuntimeError)):
                self.exercise(fault)


if __name__ == '__main__':
    unittest.main()
