"""Private synthetic copies only. Never invoke a verifier supplied by a fixture."""
import contextlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import android_qualification_review as tool


class Review(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home = Path(tmp.name).resolve()
        fixture = home / 'fixture'
        fixture.mkdir(mode=0o700)
        self.verifier = home / 'verifier'
        self.verifier.write_bytes(b'fake verifier')
        self.verifier.chmod(0o700)
        self.capture = home / 'capture.json'
        self.receipt = 'e'*64
        self.capture.write_text(json.dumps(dict(receipt_sha256=self.receipt, node='a'*32, generation='b'*64)))
        self.capture.chmod(0o600)
        approval = fixture / 'approval.json'
        target = dict(boot_id='private-boot', machine_id_hash='private-machine',
                      filesystem_uuid='private-device', data_device=2**63+3)
        android = dict(cycles=2, guest_profile_sha256='1'*64, candidate_manifest_sha256='2'*64)
        approval.write_text(json.dumps(dict(target=target, android=android)))
        approval.chmod(0o600)
        self.profile = fixture / 'smoke-profile.json'
        self.profile.write_text(json.dumps(dict(uid=61001, qualification_allow_probe_retry=False)))
        self.profile.chmod(0o600)
        self.snapshot = fixture / 'preflight-snapshot.json'
        self.snapshot.write_text(json.dumps(dict(kernel='6.8.0-155-generic', memory_total_bytes=32 << 30)))
        self.snapshot.chmod(0o600)
        self.services = fixture / 'services.json'
        managed = tool.v4.android.resources(android['cycles'])
        self.runtime = dict(capacity=dict(uid_base=65536, gid_base=65536, **managed['runtime_capacity']),
                            qualification_reserve=managed['qualification_reserve'],
                            trust_file='/etc/shapebox-input/runtime-trust.json')
        self.policy = dict(version=1, node=dict(memory_max_bytes=512 << 20, swap_max_bytes=0, transfer_slots=1),
                           host=dict(system_reserve_bytes=2 << 30, helper_reserve_bytes=1 << 30,
                                     node_reserve_bytes=1 << 30, runtime_budget_bytes=20 << 30))
        self.services.write_text(json.dumps(dict(runtime=self.runtime, resource_policy=self.policy)))
        self.services.chmod(0o600)
        self.plan = dict(preflight=dict(snapshot_sha256=tool.v4.build.sha_file(self.snapshot)),
                         service_inputs=dict(smoke_profile_sha256=tool.v4.build.sha_file(self.profile),
                                             services_sha256=tool.v4.build.sha_file(self.services)),
                         android=android, service_plan={}, restore=True, review_sha256='9'*64,
                         node=dict(expected_node_id='a'*32, artifact=dict(sha256='b'*64)),
                         artifacts=dict(initrd=dict(sha256='c'*64)))
        self.args = ['--fixture', str(fixture), '--approval-sha256', tool.v4.build.sha_file(approval),
                     '--tools', str(home), '--replay-sha256', self.plan['review_sha256'],
                     '--plan-verifier', str(home / 'plan-verifier'),
                     '--capture', str(self.capture), '--receipt-verifier', str(self.verifier),
                     '--receipt-verifier-sha256', tool.v4.build.sha_file(self.verifier),
                     '--start-us', '1', '--end-us', '99', '--capture-sha256', tool.v4.build.sha_file(self.capture)]

    def invoke(self, expected, code=0, stdout=None):
        out, err = io.StringIO(), io.StringIO()
        if stdout is None:
            stdout = (self.receipt+'\n').encode()
        with patch.object(tool.v4, 'review', return_value=self.plan) as replay, \
                patch.object(tool.subprocess, 'run', return_value=subprocess.CompletedProcess([], code, stdout)) as run, \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = tool.main(self.args)
        self.assertNotIn('private-', out.getvalue()+err.getvalue())
        if expected:
            self.assertEqual(status, 0)
            for flag in ('linux-go', 'openssl'):
                option = '--' + flag
                value = self.args[self.args.index(option)+1] if option in self.args else None
                self.assertEqual(getattr(replay.call_args.args[0], flag.replace('-', '_')), value)
            result = json.loads(out.getvalue())
            self.assertFalse(result['applicable'])
            self.assertEqual(result['target_sha256'], 'bbd1a9b3041a705fa0baf3ceda086a6877db387ce728c5de5791205513608e65')
            self.assertNotIn('a'*32, out.getvalue())
            self.assertNotIn('b'*64, out.getvalue())
            self.assertEqual(result['initrd_sha256'], 'c'*64)
            self.assertEqual(result['receipt_sha256'], self.receipt)
        else:
            self.assertEqual((status, out.getvalue()), (2, ''))
        return run

    def test_linux_replay_keeps_openssl_selection(self):
        self.args.extend(['--linux-go', '/trusted/go'])
        self.invoke(True)
        self.args.extend(['--openssl', '/trusted/openssl'])
        self.invoke(True)

    def test_invalid_target(self):
        for fields in (dict(node='a'*32), dict(node='a'*32, generation='B'*64),
                       dict(node='f'*32, generation='b'*64)):
            self.capture.write_text(json.dumps(dict(receipt_sha256=self.receipt, **fields)))
            self.args[-1] = tool.v4.build.sha_file(self.capture)
            self.invoke(False)

    def test_pinned_input_and_private_projection(self):
        run = self.invoke(True)
        self.assertEqual(run.call_args.args, ([self.verifier],))
        self.assertEqual(run.call_args.kwargs['env'], {})
        raw = run.call_args.kwargs['input']
        data = json.loads(raw)
        self.assertEqual(raw, json.dumps(data, sort_keys=True, separators=(',', ':')).encode())
        expected = data['expected']
        self.assertNotIn('resources', expected)
        self.assertEqual(expected['profile'], {'uid': 61001})
        self.assertEqual(expected['host_kernel_release'], '6.8.0-155-generic')
        self.assertEqual(expected['machine'], 'private-machine')
        self.assertEqual(expected['device'], 2**63+3)
        self.assertEqual(expected['artifacts'], dict(helper='b'*64, initrd='c'*64, architecture='amd64'))

    def test_pinned_resource_envelope(self):
        services = dict(runtime=self.runtime, resource_policy=self.policy, resource_envelope=True)
        self.services.write_text(json.dumps(services))
        self.invoke(False).assert_not_called()
        self.plan['service_inputs']['services_sha256'] = tool.v4.build.sha_file(self.services)
        expected = json.loads(self.invoke(True).call_args.kwargs['input'])['expected']
        self.assertEqual(expected['resources'], dict(policy=self.policy, fleet=self.runtime['capacity'],
                                                     qualification_reserve=self.runtime['qualification_reserve'],
                                                     host_total_bytes=32 << 30))
        services['resource_envelope'] = False
        self.services.write_text(json.dumps(services))
        self.invoke(False).assert_not_called()
        self.plan['service_inputs']['services_sha256'] = tool.v4.build.sha_file(self.services)
        self.assertNotIn('resources', json.loads(self.invoke(True).call_args.kwargs['input'])['expected'])

    def test_changed_preflight_refused_before_verifier(self):
        self.snapshot.write_text(json.dumps(dict(kernel='6.8.0-156-generic')))
        self.invoke(False).assert_not_called()

    def test_changed_profile_refused_and_pinned_retry_preserved(self):
        self.profile.write_text(json.dumps(dict(uid=61001, qualification_allow_probe_retry=True)))
        self.invoke(False).assert_not_called()
        self.plan['service_inputs']['smoke_profile_sha256'] = tool.v4.build.sha_file(self.profile)
        data = json.loads(self.invoke(True).call_args.kwargs['input'])
        self.assertIs(data['expected']['profile']['qualification_allow_probe_retry'], True)

    def test_wrong_receipt_or_failed_verifier_no_partial_report(self):
        self.invoke(False, code=1)
        self.invoke(False, stdout=b'private-line\n')
        self.invoke(False, stdout=('d'*64+'\n').encode())

    def test_untrusted_or_changed_inputs(self):
        self.capture.chmod(0o644)
        self.invoke(False).assert_not_called()
        self.capture.chmod(0o600)
        self.capture.write_bytes(self.capture.read_bytes() + b'\n')
        self.invoke(False).assert_not_called()
        self.args[-1] = tool.v4.build.sha_file(self.capture)
        self.verifier.write_bytes(b'changed')
        self.invoke(False).assert_not_called()

    def test_duplicate_field_inside_capture(self):
        self.capture.write_text('{"receipt_sha256":"%s","receipt":{"ok":true,"ok":false}}' % self.receipt)
        self.args[-1] = tool.v4.build.sha_file(self.capture)
        self.invoke(False).assert_not_called()

    def test_incomplete_replay(self):
        for key in ('service_plan', 'android', 'preflight'):
            value = self.plan.pop(key)
            self.invoke(False).assert_not_called()
            self.plan[key] = value
        self.plan['restore'] = False
        self.invoke(False).assert_not_called()
        self.plan['restore'] = True
        self.plan['review_sha256'] = 'f'*64
        self.invoke(False).assert_not_called()


if __name__ == '__main__':
    unittest.main()
