"""Static fixtures and simulated replies only. Does not launch a VM."""
import base64
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import ops19_cold as cold


def fixture():
    a = dict(initrd='1' * 64, architecture='amd64', helper='2' * 64,
             firecracker=cold.PINS['firecracker-v1.16.0-x86_64'],
             jailer=cold.PINS['jailer-v1.16.0-x86_64'], kernel=cold.KERNEL,
             rootfs='3' * 64, data_disk='4' * 64)
    identity = dict(version=1, snapshot_id='a' * 32, machine_id='b' * 32, operation_id='c' * 32, nonce='d' * 64)
    payload = base64.urlsafe_b64encode(cold.canonical(identity)).decode().rstrip('=')
    h = dict(version=1, scope='disposable_scheduled_fenced_disk_fixture',
             simulated=['source_runtime', 'shutdown', 'qualification', 'helper'], guest_booted=False,
             installed_recovery=False, artifacts=a, artifacts_sha256=cold.sha(cold.canonical(a)),
             backup_manifest_sha256='5' * 64, snapshot_manifest_sha256='6' * 64,
             publication_manifest_sha256='7' * 64, publication_id='8' * 32, command_sha256='9' * 64,
             network_mode='isolated_no_nic', restore_identity=identity, kernel_args='ac.boot=fork ac.fork=' + payload)
    p = dict(version=1, hostname='test-only', smbios_uuid='10476856-5eaf-4e8d-a5a2-f3a961018d50',
             challenge='e' * 32, source_machine_id='f' * 32, source_hostname='seed',
             guest_agent_sha256='a' * 64, bootstrap_sha256='b' * 64, artifacts_sha256=h['artifacts_sha256'],
             handoff_sha256=cold.sha(cold.canonical(h)))
    return p, h


BOOT = '12476856-5eaf-4e8d-a5a2-f3a961018d50'
READY = dict(capabilities=['exec-v1', 'shutdown-v1'], shutdown_boot_id=BOOT, pty_agent_epoch='d' * 32)


class ColdTests(unittest.TestCase):
    def test_exact_pins_config_and_duplicate_fields(self):
        p, h = fixture()
        raw = cold.canonical(p)
        self.assertEqual(cold.plan(raw, cold.sha(raw)), p)
        self.assertEqual(cold.handoff(cold.canonical(h), p), h)
        cfg = cold.config(h)
        self.assertNotIn('network-interfaces', cfg)
        self.assertEqual([x['drive_id'] for x in cfg['drives']], ['root', 'data'])
        self.assertEqual(cfg['boot-source']['initrd_path'], '/initrd')
        self.assertEqual(cfg['boot-source']['boot_args'], cold.PREFIX + h['kernel_args'])
        with self.assertRaises(RuntimeError):
            cold.plan(raw, '0' * 64)
        bad = b'{"version":1,' + raw[1:]
        with self.assertRaises(RuntimeError):
            cold.plan(bad, cold.sha(bad))
        for change in (dict(version=True), dict(hostname=next(iter(cold.LABS))),
                       dict(smbios_uuid=next(iter(cold.LABS.values()))), dict(extra='ignored'),
                       dict(challenge='bad challenge')):
            raw = cold.canonical(dict(p, **change))
            with self.assertRaises(RuntimeError):
                cold.plan(raw, cold.sha(raw))

    def test_reject_rebound_handoff_even_with_new_digest(self):
        p, h = fixture()
        for change in (dict(kernel_args='ac.boot=normal'), dict(kernel_args=h['kernel_args'] + ' init=/bin/sh'),
                       dict(restore_identity=dict(h['restore_identity'], nonce='0' * 64)),
                       dict(network_mode='bridge'), dict(simulated=[]), dict(installed_recovery=0),
                       dict(guest_booted=True), dict(artifacts=dict(h['artifacts'], helper='9' * 64))):
            raw = cold.canonical(dict(h, **change))
            with self.assertRaises(RuntimeError):
                cold.handoff(raw, dict(p, handoff_sha256=cold.sha(raw)))
        for change in (dict(kernel='e' * 64), dict(helper=p['guest_agent_sha256']),
                       dict(rootfs=h['artifacts']['data_disk']), dict(jailer='a' * 64)):
            a = dict(h['artifacts'], **change)
            pin = cold.sha(cold.canonical(a))
            raw = cold.canonical(dict(h, artifacts=a, artifacts_sha256=pin))
            with self.assertRaises(RuntimeError):
                cold.handoff(raw, dict(p, handoff_sha256=cold.sha(raw), artifacts_sha256=pin))

    def test_no_aliases_or_world_readable_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / 'source'
            src.write_bytes(b'a')
            src.chmod(0o600)
            uid = src.stat().st_uid
            cold.regular(src, uid)
            link = src.with_name('link')
            link.symlink_to(src)
            with self.assertRaises(RuntimeError):
                cold.regular(link, uid)
            src.chmod(0o644)
            with self.assertRaises(RuntimeError):
                cold.regular(src, uid)
            src.chmod(0o600)
            os.link(src, src.with_name('other'))
            with self.assertRaises(RuntimeError):
                cold.regular(src, uid)

    def test_bounded_exact_output(self):
        value = dict(stdout='YQo=', exit_code=0, timed_out=False, canceled=False, truncated=False)
        self.assertEqual(cold.stdout(value), 'a\n')
        for change in (dict(exit_code=False), dict(stderr='YQo='), dict(canceled=True),
                       dict(truncated=True), dict(timed_out=True), dict(exit_code=1),
                       dict(stdout=base64.b64encode(b'a' * 8193).decode())):
            with self.assertRaises(RuntimeError):
                cold.stdout(dict(value, **change))

    def test_bind_shutdown_to_actual_launch_and_require_exit(self):
        _, h = fixture()
        for failure in ('none', 'stale', 'hash', 'type', 'exit'):
            rt = Mock()
            rt.proc.wait.return_value = int(failure == 'exit')

            def reply(envelope):
                q = envelope['shutdown']
                self.assertEqual(envelope['id'], q['stop_operation_id'])
                self.assertEqual(q['start_operation_id'], h['restore_identity']['operation_id'])
                self.assertEqual(q['start_command_sha256'], h['command_sha256'])
                self.assertEqual((q['guest_boot_id'], q['agent_epoch']), cold.binding(READY))
                ack = dict(q, request_sha256=cold.sha(cold.canonical(q)), accepted=True, drained=True, synced=True)
                del ack['start_command_sha256']
                if failure == 'stale':
                    ack['agent_epoch'] = 'f' * 32
                if failure == 'hash':
                    ack['request_sha256'] = '0' * 64
                if failure == 'type':
                    ack['synced'] = 1
                return dict(version=1, id=envelope['id'], shutdown=ack)

            rt.request.side_effect = reply
            if failure == 'none':
                cold.shutdown(rt, h, cold.binding(READY))
            else:
                with self.assertRaises(RuntimeError):
                    cold.shutdown(rt, h, cold.binding(READY))
            self.assertEqual(rt.request.call_count, 1)
            self.assertEqual(rt.proc.wait.call_count, int(failure in ('none', 'exit')))

    @patch.object(cold, 'read_fork_identity', return_value=({'instance': 1}, ['expected']))
    @patch.object(cold, 'observe_markers')
    @patch.object(cold, 'ForkQueue')
    def test_restart_requires_new_epoch_and_stable_identity(self, queue, markers, identity):
        p, h = fixture()
        rt = Mock()
        rt.ready.return_value = READY
        current = cold.binding(READY)
        rt.script.return_value = BOOT + '\n' + p['guest_agent_sha256'] + '  /usr/local/bin/guest-agent\n'
        seen = cold.workload(rt, h, p, {}, None, current)
        self.assertEqual([c.args[2] for c in queue.return_value.observe.call_args_list], ['captured', 'published'])
        self.assertTrue(queue.return_value.observe.call_args.kwargs['write'])
        other = ('different boot', 'different epoch', seen[2])
        for i in range(3):
            bad = list(other)
            bad[i] = seen[i] if i != 2 else 'changed'
            with self.assertRaises(RuntimeError):
                cold.workload(rt, h, p, {}, bad, current)
        cold.workload(rt, h, p, {}, other, current)
        self.assertEqual(queue.return_value.observe.call_args.args[2], 'published')
        self.assertFalse(queue.return_value.observe.call_args.kwargs)
        queue.return_value.observe.reset_mock()
        markers.side_effect = RuntimeError('mixed disks')
        with self.assertRaises(RuntimeError):
            cold.workload(rt, h, p, {}, None, current)
        queue.return_value.observe.assert_not_called()

    @patch.object(cold, 'Guest')
    @patch.object(cold, 'stage')
    @patch.object(cold, 'workload')
    @patch.object(cold, 'shutdown', side_effect=RuntimeError('lost reply'))
    def test_ambiguous_shutdown_never_reboots(self, stop, workload, stage, guest):
        p, h = fixture()
        rt = guest.return_value
        rt.ready.return_value = READY
        stage.return_value = ({k: ('d' * 64, b'uuid') for k in cold.DISKS}, 'e' * 64)
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(cold, 'NETNS', Path(tmp)), patch.object(cold, 'CGROUP', Path(tmp) / 'absent'):
                with self.assertRaisesRegex(RuntimeError, 'lost reply'):
                    cold.exercise(h, p, {'cycles': []})
        guest.assert_called_once()
        workload.assert_called_once()
        stop.assert_called_once()
        rt.release.assert_called_once()


if __name__ == '__main__':
    unittest.main()
