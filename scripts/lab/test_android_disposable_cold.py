"""Synthetic disposable cold-boot contracts. No KVM, network, guest or privileged operation."""
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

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
                (root/'lab_identity.py').write_text('different')
                with self.assertRaisesRegex(ValueError, 'script pin'):
                    d.load_plan(d.sha(raw))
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


if __name__ == '__main__':
    unittest.main()
