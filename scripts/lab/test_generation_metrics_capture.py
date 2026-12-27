import copy
import json
import types
import unittest
from unittest.mock import Mock, patch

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
            for call in run.call_args_list:
                self.assertEqual(call.args[0][3:], ['12'])
                self.assertIn('read_metrics(connection, int(sys.argv[1]))', call.args[0][2])
            self.assertIn("request('GET','/v1/linux-smoke/generation-metrics')", script)
            self.assertNotIn("request('GET','/v1/linux-smoke/generation')", script)
            self.assertEqual(run.call_args.kwargs['timeout'], 15)
            self.assertEqual(run.call_args_list[0].kwargs['timeout'], 25)
            self.assertIn('connection.sock=connect_metrics(True)', run.call_args_list[0].args[0][2])
            self.assertIn('connection.sock=connect_metrics(False)', script)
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

class GenerationCaptureBoundaryTests(unittest.TestCase):
    def test_baseline_required_once_and_identity_still_checked(self):
        from service_split_smoke import GenerationMetricsCapture
        evidence = {'completed': False}
        capture = GenerationMetricsCapture('a' * 64, evidence)
        with self.assertRaisesRegex(RuntimeError, 'missing'):
            capture.finish()
        before = {'helper_identity': {'pid': 20}, 'metrics': {}}
        with patch('service_split_smoke.capture_generation_metrics', return_value=before) as read:
            capture.after_helper_restart()
            with self.assertRaisesRegex(RuntimeError, 'twice'):
                capture.after_helper_restart()
            read.assert_called_once_with('a' * 64)
        with patch('service_split_smoke.capture_generation_metrics', side_effect=RuntimeError('helper changed')) as read:
            with self.assertRaisesRegex(RuntimeError, 'helper changed'):
                capture.finish()
            read.assert_called_once_with('a' * 64, before)
        self.assertFalse(evidence['completed'])
        with patch('service_split_smoke.capture_generation_metrics', return_value=before):
            capture.finish()
            with self.assertRaisesRegex(RuntimeError, 'twice'):
                capture.finish()

    def test_real_fixture_hook_runs_after_restart_before_node_start(self):
        import linux_product_fixture
        from pathlib import Path
        events = []
        class ReachedBaseline(Exception):
            pass
        def command(*args):
            events.append(args)
        def baseline():
            self.assertEqual(events, [('systemctl', 'stop', 'shapebox-node.service'), ('systemctl', 'restart', 'shapebox-helper.service')])
            events.append(('baseline',))
            raise ReachedBaseline()
        def read(path, *args, **kwargs):
            return json.dumps({'node_id': 'node'}) if str(path).endswith('identity.json') else '{}'
        with patch.object(Path, 'read_text', read), patch.object(Path, 'write_text'), patch.object(Path, 'chmod'), patch('linux_product_fixture.subprocess.check_output', return_value=b'a' * 44):
            with self.assertRaises(ReachedBaseline):
                linux_product_fixture.run(work=Path('/private-fixture'), fixture=None, provenance={'shape': {}, 'shape_sha256': 'a' * 64}, request=lambda *args: self.fail('runtime request before baseline'), command=command, vmctl=None, origin=None, password=None, ca_file=None, sql=None, progress={}, after_initial_helper_restart=baseline)
        self.assertEqual(events[-1], ('baseline',))

class GenerationConnectTests(unittest.TestCase):
    def connector(self, errors, wait=True):
        import errno
        from service_split_smoke import GENERATION_METRICS_CONNECT
        clock = [0.0]
        sockets = []
        class Client:
            def __init__(self):
                self.closed = False
                sockets.append(self)
            def settimeout(self, value):
                self.timeout = value
            def connect(self, path):
                self.path = path
                if errors:
                    code = errors.pop(0)
                    if code:
                        raise OSError(code, 'private error')
            def close(self):
                self.closed = True
        namespace = dict(socket=types.SimpleNamespace(socket=lambda *_: Client(), AF_UNIX=1, SOCK_STREAM=1), errno=errno, time=types.SimpleNamespace(monotonic=lambda: clock[0], sleep=lambda duration: clock.__setitem__(0, clock[0] + duration)))
        exec(GENERATION_METRICS_CONNECT, namespace)
        return lambda: namespace['connect_metrics'](wait), sockets, clock

    def test_metrics_read_is_bound_to_the_expected_root_helper(self):
        import errno
        import struct
        import sys
        from service_split_smoke import GENERATION_METRICS_CONNECT
        # The helper unit runs as root with the node group. Supply the Linux
        # socket constants here so these synthetic tests also work on macOS.
        socket = types.SimpleNamespace(SOL_SOCKET=1, SO_PEERCRED=17)
        namespace = dict(socket=socket, struct=struct, sys=sys)
        exec(GENERATION_METRICS_CONNECT, namespace)
        read = namespace['read_metrics']
        for name, peer, error in (
                ('same_helper', struct.pack('=iII', 12, 0, 61002), None),
                ('different_process', struct.pack('=iII', 13, 0, 61002), SystemExit),
                ('different_uid', struct.pack('=iII', 12, 61002, 61002), SystemExit),
                ('short', bytes(11), struct.error),
                ('refused', OSError(errno.ECONNREFUSED, 'fixture'), OSError)):
            with self.subTest(name=name):
                connection = Mock()
                connection.sock.getsockopt.side_effect = [peer]
                if error is None:
                    response = connection.getresponse.return_value
                    response.status = 200
                    response.read.return_value = b'{}'
                    response.getheader.return_value = 'no-store'
                    self.assertEqual(read(connection, 12), b'{}')
                    connection.request.assert_called_once_with('GET', '/v1/linux-smoke/generation-metrics')
                    self.assertFalse(connection.auto_open)
                else:
                    with self.assertRaises(error):
                        read(connection, 12)
                    connection.request.assert_not_called()
                    connection.getresponse.assert_not_called()
                connection.sock.getsockopt.assert_called_once_with(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
                connection.close.assert_called_once_with()

    def test_initial_transients_retry_then_success_closes_failed_sockets(self):
        import errno
        connect, sockets, clock = self.connector([errno.ENOENT, errno.ECONNREFUSED, None])
        result = connect()
        self.assertEqual(len(sockets), 3)
        self.assertTrue(all(s.closed for s in sockets[:2]))
        self.assertFalse(result.closed)
        self.assertEqual(result.path, '/run/shapebox-helper/helper.sock')
        self.assertLess(clock[0], 10)

    def test_permission_read_errors_and_final_capture_never_retry(self):
        import errno
        for code, wait in ((errno.EACCES, True), (errno.EIO, True), (errno.ENOENT, False), (errno.ECONNREFUSED, False)):
            connect, sockets, clock = self.connector([code], wait)
            with self.assertRaises(OSError):
                connect()
            self.assertEqual(len(sockets), 1)
            self.assertTrue(sockets[0].closed)
            self.assertEqual(clock[0], 0)

    def test_initial_deadline_is_bounded(self):
        import errno
        connect, sockets, clock = self.connector([errno.ENOENT] * 1000)
        with self.assertRaises(TimeoutError):
            connect()
        self.assertLessEqual(clock[0], 10)
        self.assertTrue(all(s.closed for s in sockets))


if __name__ == '__main__':
    unittest.main()
