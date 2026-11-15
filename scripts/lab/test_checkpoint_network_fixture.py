import base64
import copy
import hashlib
import hmac
import json
import tempfile
from pathlib import Path
from unittest.mock import Mock, patch
import unittest

from checkpoint_network_fixture import canonical, payload, private_secret, validate_progress, validate_network_restore, uploaded_record, NetworkCheckpointCycles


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

    def test_initial_sequence_zero_waits_for_same_client_ack(self):
        cycle = NetworkCheckpointCycles.__new__(NetworkCheckpointCycles)
        cycle.control, cycle.run_id, cycle.endpoint = '/run/network-fixture', 'a'*32, 'http://8.8.8.8'
        cycle.previous = None
        initial = dict(version=1, run_id=cycle.run_id, endpoint=cycle.endpoint+'/v1/exchange', sequence=0,
                       local_contract_only=False, different_filesystems=True)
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


if __name__ == '__main__': unittest.main()

class LedgerHeadroomTests(unittest.TestCase):
    def test_insufficient_actual_guest_space_refuses_before_upload(self):
        instance=NetworkCheckpointCycles.__new__(NetworkCheckpointCycles)
        profile=dict(version=1,interface='eth0',capability='network-rebind-v1',dns='1.1.1.1',ipv6_disabled=True,initial_rebind_sequence=0)
        def execute(argv):
            if argv[0]=='/bin/cat':return json.dumps(profile)
            if argv[0]=='/bin/df':return 'Avail\n1000\n1000\n'
            return ''
        instance.execute=execute;instance.progress={};instance.upload=Mock()
        with self.assertRaisesRegex(RuntimeError,'disk headroom'):instance.start()
        instance.upload.assert_not_called()
