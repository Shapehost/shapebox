import copy
import json
import types
import unittest
from unittest.mock import patch

from service_split_smoke import validate_generation_metrics, capture_generation_metrics


def metrics():
    metric = dict(count=1, bytes=4096, nanoseconds=100, outcomes=[1, 0, 0, 0], duration_buckets=[1, 0, 0, 0, 0, 0, 0, 0], cancellation_nanoseconds=0, cancellation_samples=0)
    return dict(scope='process_lifetime_fresh_generation_validation', operation_labels=['observation', 'export', 'import', 'other'], artifact_role_labels=['firecracker', 'jailer', 'kernel', 'rootfs', 'data', 'initrd', 'helper'], outcome_labels=['success', 'error', 'canceled', 'deadline'], duration_bucket_upper_nanoseconds=[1000000, 10000000, 100000000, 1000000000, 10000000000, 60000000000, 600000000000], measurement=dict(version=1, active=0, max_active=1, operations=[copy.deepcopy(metric) for _ in range(4)], artifacts=[[copy.deepcopy(metric) for _ in range(7)] for _ in range(4)]))


class GenerationCaptureTests(unittest.TestCase):
    def test_strict_schema_and_counter_invariants(self):
        self.assertEqual(validate_generation_metrics(json.dumps(metrics())), metrics())
        for mutate in (lambda v: v['operation_labels'].append('private-path'), lambda v: v['measurement']['operations'][0].update(bytes=True), lambda v: v['measurement']['operations'][0].update(count=2), lambda v: v.update(secret='x'), lambda v: v['measurement'].update(active=2)):
            value = metrics(); mutate(value)
            with self.assertRaises(RuntimeError):
                validate_generation_metrics(json.dumps(value))
        for raw in ('x' * 65537, '{"scope":1,"scope":2}'):
            with self.assertRaises(RuntimeError):
                validate_generation_metrics(raw)
        with self.assertRaises(json.JSONDecodeError):
            validate_generation_metrics('{')

    def test_read_only_transport_and_same_process_required(self):
        identity = dict(pid=12, start_ticks=34, executable_sha256='a' * 64, mount_namespace='mnt:[5]', boot_id='boot')
        response = types.SimpleNamespace(returncode=0, stdout=json.dumps(metrics()).encode())
        with patch('service_split_smoke.generation_helper_identity', return_value=identity), patch('service_split_smoke.subprocess.run', return_value=response) as run:
            before = capture_generation_metrics('a' * 64)
            capture_generation_metrics('a' * 64, before)
            script = run.call_args.args[0][2]
            self.assertIn("request('GET','/v1/linux-smoke/generation-metrics')", script)
            self.assertNotIn("request('GET','/v1/linux-smoke/generation')", script)
            self.assertEqual(run.call_args.kwargs['timeout'], 15)
            with patch('service_split_smoke.os.setgroups') as groups, patch('service_split_smoke.os.setgid') as gid, patch('service_split_smoke.os.setuid') as uid:
                run.call_args.kwargs['preexec_fn']()
                groups.assert_called_once_with([61002]); gid.assert_called_once_with(61002); uid.assert_called_once_with(61002)
        changed = dict(identity, start_ticks=35)
        with patch('service_split_smoke.generation_helper_identity', side_effect=[identity, changed]), patch('service_split_smoke.subprocess.run', return_value=response):
            with self.assertRaisesRegex(RuntimeError, 'changed while'):
                capture_generation_metrics('a' * 64)
        lower = metrics(); lower['measurement']['operations'][0]['bytes'] = 0
        with patch('service_split_smoke.generation_helper_identity', return_value=identity), patch('service_split_smoke.subprocess.run', return_value=types.SimpleNamespace(returncode=0, stdout=json.dumps(lower).encode())):
            with self.assertRaisesRegex(RuntimeError, 'decreased'):
                capture_generation_metrics('a' * 64, before)


if __name__ == '__main__':
    unittest.main()
