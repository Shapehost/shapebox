import base64
import copy
import hashlib
import hmac
import tempfile
from pathlib import Path
import unittest

from checkpoint_network_fixture import canonical, payload, private_secret, validate_progress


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
        receipt = dict(Version=1, RunID=run_id, Sequence=seq, PayloadSHA256=req_sha,
                       Response=base64.b64encode(body).decode(), ResponseSHA256=body_sha,
                       CommittedAt=message['CommittedAt'], MAC=hmac.new(key, canonical(message), hashlib.sha256).hexdigest())
        p = dict(version=1, run_id=run_id, endpoint='http://8.8.8.8/v1/exchange', pinned_ipv4='8.8.8.8',
                 local_contract_only=False, different_filesystems=True, sequence=seq, payload_bytes=size,
                 verified_request_payload_bytes=seq * size, verified_response_payload_bytes=seq * size,
                 acknowledged_bytes_per_ledger=2000, receipt=receipt)
        return p, dict(run_id=run_id, endpoint='http://8.8.8.8', secret=key)

    def test_authentic_receipt_and_nonsecret_ledger_summary(self):
        p, args = self.fixture()
        result = validate_progress(p, **args)
        self.assertEqual(result['sequence'], 5)
        self.assertNotIn('Response', result)
        self.assertNotIn('secret', result)

    def test_corruption_scope_and_counter_refusals(self):
        for field, value in [('local_contract_only', True), ('different_filesystems', False),
                             ('pinned_ipv4', '192.168.50.141'), ('sequence', 6),
                             ('verified_response_payload_bytes', 1), ('acknowledged_bytes_per_ledger', 65 << 20)]:
            p, args = self.fixture(); p[field] = value
            with self.assertRaises(RuntimeError): validate_progress(p, **args)
        for field, value in [('MAC', '0' * 64), ('PayloadSHA256', '0' * 64), ('Response', ''),
                             ('RunID', 'b' * 32), ('CommittedAt', '2026-11-15T12:00:00+02:00')]:
            p, args = self.fixture(); p['receipt'][field] = value
            with self.assertRaises(RuntimeError): validate_progress(p, **args)
        p, args = self.fixture(); args['secret'] = b'0' * 32
        with self.assertRaises(RuntimeError): validate_progress(p, **args)

    def test_private_credential_refuses_public_file_or_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / 'key'; path.write_text('ab' * 32 + '\n'); path.chmod(0o600)
            self.assertEqual(private_secret(path), bytes.fromhex('ab' * 32))
            path.chmod(0o644)
            with self.assertRaises(RuntimeError): private_secret(path)
            link = Path(d) / 'link'; link.symlink_to(path)
            with self.assertRaises(OSError): private_secret(link)


if __name__ == '__main__': unittest.main()
