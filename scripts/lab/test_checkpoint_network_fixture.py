import base64
import copy
import hashlib
import hmac
import json
import tempfile
from pathlib import Path
from unittest.mock import Mock, patch
import unittest

from checkpoint_network_fixture import canonical, canonical_utc, payload, private_secret, validate_progress, validate_network_restore, uploaded_record, NetworkCheckpointCycles


class NetworkFixtureTests(unittest.TestCase):
    def fixture(self):
        run_id, key, seq, size = 'a' * 32, bytes(range(32)), 5, 4096
        req_sha = hashlib.sha256(payload(run_id, seq, 'request', size)).hexdigest()
        body = payload(run_id, seq, 'response', size)
        body_sha = hashlib.sha256(body).hexdigest()
        identity = dict(Domain='agents-cloud-lab-network-request-v1', Method='POST', Path='/v1/exchange',
                        Version=1, RunID=run_id, Sequence=seq, Bytes=size, PayloadSHA256=req_sha)
        message = dict(Domain='agents-cloud-lab-network-response-v1', RequestSHA256=hashlib.sha256(canonical(identity)).hexdigest(),
                       Version=1, RunID=run_id, Sequence=seq, Bytes=size, PayloadSHA256=req_sha,
                       ResponseSHA256=body_sha, CommittedAt='2026-11-15T12:00:00.123Z')
        receipt = dict(version=1, run_id=run_id, sequence=seq, payload_sha256=req_sha,
                       response=base64.b64encode(body).decode(), response_sha256=body_sha,
                       committed_at=message['CommittedAt'], mac=hmac.new(key, canonical(message), hashlib.sha256).hexdigest())
        p = dict(version=1, run_id=run_id, endpoint='http://8.8.8.8/v1/exchange', pinned_ipv4='8.8.8.8',
                 local_contract_only=False, different_filesystems=True, sequence=seq, payload_bytes=size,
                 verified_request_payload_bytes=seq * size, verified_response_payload_bytes=seq * size,
                 acknowledged_bytes_per_ledger=2000, receipt=receipt)
        return p, dict(run_id=run_id, endpoint='http://8.8.8.8', secret=key)

    def test_authentic_receipt_and_nonsecret_ledger_summary(self):
        p, args = self.fixture()
        result = validate_progress(p, **args)
        self.assertEqual(result['sequence'], 5)
        self.assertNotIn('response', result)
        self.assertNotIn('secret', result)

    def test_corruption_scope_and_counter_refusals(self):
        for field, value in [('local_contract_only', True), ('different_filesystems', False),
                             ('pinned_ipv4', '192.168.50.141'), ('sequence', 6),
                             ('verified_response_payload_bytes', 1), ('acknowledged_bytes_per_ledger', 129 << 20)]:
            p, args = self.fixture(); p[field] = value
            with self.assertRaises(RuntimeError): validate_progress(p, **args)
        for field, value in [('mac', '0' * 64), ('payload_sha256', '0' * 64), ('response', ''),
                             ('run_id', 'b' * 32), ('committed_at', '2026-11-15T12:00:00+02:00')]:
            p, args = self.fixture(); p['receipt'][field] = value
            with self.assertRaises(RuntimeError): validate_progress(p, **args)
        p, args = self.fixture(); args['secret'] = b'0' * 32
        with self.assertRaises(RuntimeError): validate_progress(p, **args)

    def test_restore_requires_fresh_slot_and_bound_activation(self):
        old = dict(slot=1, guest_cidr='10.252.0.6/30', gateway='10.252.0.5', mac='06:00:fc:00:01:02', gateway_mac='02:00:00:00:00:01')
        target = dict(slot=2, guest_cidr='10.252.0.10/30', gateway='10.252.0.9', mac='06:00:fc:00:02:02', gateway_mac='02:00:00:00:00:02')
        source = dict(network=dict(config=old, rebind_sequence=0, agent_epoch='a'*32, ifindex=2), source=dict(guest_boot_id='boot'))
        stage = dict(operation_id='b'*32, claim_sha256='c'*64, config=dict(target, guest_ip='10.252.0.10', dns_server='1.1.1.1', tap_name='tap0'), gateway_mac=target['gateway_mac'])
        request = dict(source_config=old, target_config=target, generation=1, guest_boot_id='boot', agent_epoch='a'*32,
                       claim_sha256='c'*64, resume_operation_id='b'*32, resume_command_sha256='d'*64)
        ack = dict(guest_boot_id='boot', agent_epoch='a'*32, generation=1,
                   observed=dict(config=target.copy(), ifindex=2, up=True, ipv6_disabled=True, dns='1.1.1.1'))
        proof = dict(version=1, stage=stage, request=request, acknowledgement=ack, activation=dict(stage=stage.copy()))
        receipt = dict(status=dict(state='running', network_mode='restricted_ipv4_egress', command_sha256='d'*64,
                                   evidence=dict(checkpoint_network=proof)))
        self.assertEqual(validate_network_restore(source, receipt), proof)
        for change in (lambda p: p['request'].update(generation=2),
                       lambda p: p['request']['target_config'].update(slot=1),
                       lambda p: p['request']['target_config'].update(gateway_mac=old['gateway_mac']),
                       lambda p: p['stage'].update(gateway_mac='02:ff:ff:ff:ff:ff'),
                       lambda p: p['activation'].update(stage={}),
                       lambda p: p['acknowledgement']['observed'].update(ifindex=3),
                       lambda p: p['acknowledgement']['observed'].update(up=False)):
            bad = copy.deepcopy(receipt); change(bad['status']['evidence']['checkpoint_network'])
            with self.assertRaises(RuntimeError): validate_network_restore(source, bad)

    def test_stream_upload_ndjson_requires_same_committed_identity(self):
        admission = dict(id='a'*32, phase='allocated')
        committed = dict(id='a'*32, phase='committed', receipt=dict(state='committed'))
        encode = lambda rows: b'\n'.join(json.dumps(row).encode() for row in rows) + b'\n'
        self.assertEqual(uploaded_record('file-upload', encode([admission, committed])), committed)
        self.assertEqual(uploaded_record('file-upload', encode([committed])), committed)
        for rows in ([admission], [admission, dict(committed, id='b'*32)],
                     [admission, dict(committed, receipt={})], [committed]*5):
            with self.assertRaises(RuntimeError): uploaded_record('file-upload', encode(rows))
        self.assertEqual(uploaded_record('file-put', encode([dict(id='a'*32,status='completed')]))['status'], 'completed')

    def test_go_utc_timestamp(self):
        for fraction in ('', '.1', '.000000001', '.123456789'):
            self.assertTrue(canonical_utc('2024-02-29T23:59:59' + fraction + 'Z'))
        for stamp in ('0001-01-01T00:00:00Z', '2026-02-29T00:00:00Z', '2024-02-29T23:59:60Z',
                      '2024-02-29T23:59:59.10Z', '2024-02-29T23:59:59.1234567891Z', 'started', None):
            with self.subTest(stamp=stamp):
                self.assertFalse(canonical_utc(stamp))

    def test_live_ledger_growth_allows_polling_but_rejects_reuse(self):
        cycle = NetworkCheckpointCycles.__new__(NetworkCheckpointCycles)
        cycle.previous, cycle.ledger_hashes = None, set()
        first = dict(pid=77, start_ticks=88, boot_id='boot', process_started_at='2026-11-15T00:00:00Z',
                     pinned_ipv4='8.8.8.8', sequence=2, ledger_bytes=800, ledger_sha256='a'*64)
        cycle._record_observation(first)
        self.assertEqual(cycle._record_observation(first.copy()), first)
        with self.assertRaisesRegex(RuntimeError, 'same sequence'):
            cycle._record_observation(dict(first, ledger_bytes=801))
        with self.assertRaisesRegex(RuntimeError, 'did not advance'):
            cycle._record_observation(dict(first, sequence=3, ledger_bytes=1200))
        cycle._record_observation(dict(first, sequence=3, ledger_bytes=1200, ledger_sha256='b'*64))
        with self.assertRaisesRegex(RuntimeError, 'did not advance'):
            cycle._record_observation(dict(first, sequence=4, ledger_bytes=1600))

    def test_initial_sequence_zero_waits_for_same_client_ack(self):
        cycle = NetworkCheckpointCycles.__new__(NetworkCheckpointCycles)
        cycle.control, cycle.run_id, cycle.endpoint = '/run/network-fixture', 'a'*32, 'http://8.8.8.8'
        cycle.previous = None
        initial = dict(version=1, run_id=cycle.run_id, endpoint=cycle.endpoint+'/v1/exchange', sequence=0,
                       local_contract_only=False, different_filesystems=True, payload_bytes=32768,
                       process_started_at='2026-11-15T00:00:00.123456789Z')
        for change in (dict(payload_bytes=4096), dict(process_started_at='started')):
            raw = json.dumps(dict(initial, **change))
            cycle.execute = Mock(side_effect=['ready', '', str(len(raw)), raw])
            with self.assertRaisesRegex(RuntimeError, 'checkpoint client profile'):
                cycle.observe()
        raw = json.dumps(initial)
        cycle.execute = Mock(side_effect=['ready', '', str(len(raw)), raw])
        self.assertIsNone(cycle.observe())
        self.assertEqual(cycle.execute.call_count, 4)
        cycle.observe = Mock(side_effect=[None, dict(sequence=1)])
        cycle.execute = Mock()
        self.assertEqual(cycle.advancing(), dict(sequence=1))
        cycle.execute.assert_called_once_with(['/bin/sleep', '1'])

    def test_private_credential_refuses_public_file_or_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / 'key'; path.write_text('ab' * 32 + '\n'); path.chmod(0o600)
            self.assertEqual(private_secret(path), bytes.fromhex('ab' * 32))
            path.chmod(0o644)
            with self.assertRaises(RuntimeError): private_secret(path)
            link = Path(d) / 'link'; link.symlink_to(path)
            with self.assertRaises(OSError): private_secret(link)


class LedgerHeadroomTests(unittest.TestCase):
    def fixture(self, before, after):
        from checkpoint_joint_capacity import BEFORE_PROBE_SCRIPT, PROBE_SCRIPT
        from checkpoint_io_reliability_fixture import CheckpointIOCycles
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        binary = Path(root.name) / 'client'
        binary.write_bytes(b'client')
        key = Path(root.name) / 'key'
        key.write_text('ab' * 32 + '\n')
        key.chmod(0o600)
        profile = dict(version=1, interface='eth0', capability='network-rebind-v1', dns='1.1.1.1',
                       ipv6_disabled=True, initial_rebind_sequence=0)

        def execute(argv):
            if argv[0] == '/bin/cat':
                return json.dumps(profile)
            if argv[-1] == BEFORE_PROBE_SCRIPT:
                return before
            if argv[-1] == '/bin/sleep 3 || exit 1\n' + PROBE_SCRIPT:
                return after
            return ''

        disk = CheckpointIOCycles(cycles=2, execute=execute, progress={})
        disk.suspend = Mock(return_value='admitted')
        instance = NetworkCheckpointCycles(
            disk_cycles=disk, execute=execute, vmctl='/test', common=[], project='project', machine='machine',
            binary=binary, credential_file=key, endpoint='https://witness.example', run_id='a' * 32, progress={})
        instance.upload = Mock(side_effect=['/data/workspace/client', '/data/workspace/key'])
        instance.advancing = Mock(return_value={'sequence': 1})
        return instance

    def test_client_uses_witness_payload_size(self):
        instance = self.fixture('1 50000 4096\n2 50000 4096', '')
        instance.execute = Mock(wraps=instance.execute)
        instance.start()
        launch, = (call.args[0] for call in instance.execute.call_args_list
                   if call.args[0][0] == '/usr/bin/systemd-run')
        for flag, value in (('--payload-bytes', '32768'), ('--retry-window', '5m')):
            self.assertEqual(launch.count(flag), 1)
            self.assertEqual(launch[launch.index(flag) + 1], value)

    def test_insufficient_actual_guest_space_refuses_before_upload(self):
        for before in ('1 10 4096\n2 10 4096', '1 50000 4096\n2 40960 4096', '1 50000 4096\n1 50000 4096'):
            instance = self.fixture(before, '')
            with self.subTest(before=before), self.assertRaisesRegex(RuntimeError, 'disk headroom'):
                instance.start()
            instance.upload.assert_not_called()

    def test_after_upload_pressure_or_device_change_stops_writer(self):
        for after in ('1 50000 4096\n2 40961 4096', '1 50000 4096\n3 50000 4096', ''):
            instance = self.fixture('1 50000 4096\n2 50000 4096', after)
            with self.subTest(after=after), self.assertRaisesRegex(RuntimeError, 'disk headroom'):
                instance.suspend(0, None, {})
            self.assertEqual(instance.upload.call_count, 2)
            instance.disk.suspend.assert_not_called()
            self.assertNotIn('max_records', instance.progress['joint_capacity'])

    def test_capacity_must_allow_initial_ack_and_both_phases(self):
        for cycles in (2, 100):
            # One extra block beyond the record count covers 19 bytes
            # over 4 KiB per record at these two test sizes.
            limit = 2 * cycles + 2
            def snapshot(count):
                return f'1 {40960 + count + 1} 4096\n2 50000 4096'
            enough, short = snapshot(limit), snapshot(limit - 1)
            for before, after, calls in ((short, enough, 0), (enough, short, 2)):
                instance = self.fixture(before, after)
                instance.cycles = instance.disk.cycles = cycles
                with self.assertRaisesRegex(RuntimeError, 'requested cycles'):
                    instance.suspend(0, None, {})
                self.assertEqual(instance.upload.call_count, calls)
                instance.disk.suspend.assert_not_called()
            instance = self.fixture(enough, enough)
            instance.cycles = instance.disk.cycles = cycles
            self.assertEqual(instance.suspend(0, None, {}), 'admitted')
            self.assertEqual(instance.disk.progress['max_records'], limit)

    def test_disk_writer_gets_smaller_of_two_observations(self):
        from checkpoint_io_reliability_fixture import RECORD_BYTES
        samples = ['1 50000 4096\n2 49000 4096', '1 45000 4096\n2 50000 4096']
        for before, after in (samples, reversed(samples)):
            instance = self.fixture(before, after)
            self.assertEqual(instance.suspend(0, None, {}), 'admitted')
            bound = (45000 * 4096 - (160 << 20)) // RECORD_BYTES
            self.assertEqual(instance.progress['joint_capacity']['max_records'], bound)
            self.assertEqual(instance.disk.progress['max_records'], bound)
            self.assertEqual(instance.disk.progress['max_bytes_per_disk'], bound * RECORD_BYTES)
            self.assertEqual(instance.upload.call_count, 2)
            instance.suspend(1, None, {})
            self.assertEqual(instance.upload.call_count, 2)


if __name__ == '__main__':
    unittest.main()
