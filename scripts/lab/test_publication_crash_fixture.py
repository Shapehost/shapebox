import copy
import signal
import unittest
from publication_crash_fixture import make_interrupt_callback


class FakeRuntime:
    def __init__(self, publication):
        self.signals = []
        self.recovered = False
        self.closed = False
        self.changed_config = False
        self.command = {'publication_id': publication['id'], 'operation_id': publication['operation_id'],
                        'project_id': publication['project_id'], 'snapshot_id': publication['snapshot_id'],
                        'snapshot_manifest_sha256': publication['source_manifest_sha256'],
                        'source': publication['source'], 'backend_id': publication['backend']['id'],
                        'backend_scope': 'local', 'backend_config_sha256': publication['backend']['config_sha256']}
        self.value = {'prepared': {'state': 'prepared'}, 'command': self.command, 'command_sha256': 'c'*64}
    def peers(self): return (31, 1, 32, 2)
    def configs(self): return ['changed' if self.changed_config and signal.SIGKILL in self.signals else 'original']
    def observe(self, publication): return {'completed': True, 'manifest_absent': True}
    def confirm_observation(self, publication): return {'completed': True, 'manifest_absent': True}
    def node(self): return {'pid': 41, 'restarts': 0, 'start_time': '100'}
    def open_pid(self, pid): return 42
    def send(self, fd, sig): self.signals.append(sig)
    def stopped(self, pid): return True
    def journal(self, publication): return copy.deepcopy(self.value)
    def exited(self, fd): return True
    def replacement(self, old): return {'pid': 43, 'restarts': 1, 'start_time': '200'}
    def close_pid(self, fd): self.closed = True
    def recover(self): self.recovered = True


class PublicationCrashTests(unittest.TestCase):
    def setUp(self):
        self.publication = {'id': 'a'*32, 'snapshot_id': 'b'*32, 'operation_id': 'd'*32,
                            'project_id': 'project', 'state': 'pending', 'source_manifest_sha256': 'f'*64,
                            'source': {'Root': {'Bytes': 1024, 'SHA256': 'e'*64}},
                            'backend': {'id': 'local-lab', 'scope': 'local', 'config_sha256': '1'*64}}
        self.runtime = FakeRuntime(self.publication)
        self.progress = {}
        self.sql_calls = []
        self.cp_state = 'pending'
        self.delete_code = 409
    def callback(self):
        def request(path, body=None):
            if path.endswith('/delete'): return self.delete_code, {}
            return 200, dict(self.publication, state=self.cp_state)
        return make_interrupt_callback(work='/unused', workspace='/unused', expected_node_exe='/unused',
                                       gateway_pid=32, observer_binary='/unused', request=request,
                                       sql=self.sql_calls.append, progress=self.progress, runtime=self.runtime)
    def test_observed_pending_boundary_kills_exact_process_and_preserves_identity(self):
        evidence = self.callback()(self.publication)
        self.assertTrue(evidence['completed'])
        self.assertEqual(self.runtime.signals, [signal.SIGSTOP, signal.SIGKILL])
        self.assertEqual(len(self.sql_calls), 1)
        self.assertEqual(evidence['command_sha256'], 'c'*64)
        self.assertNotEqual(evidence['old_pid'], evidence['new_pid'])
        self.assertTrue(self.runtime.closed)
        self.assertFalse(self.runtime.recovered)
    def test_missed_result_boundary_resumes_without_crash_claim(self):
        self.runtime.value['result'] = {'manifest_sha256': '2'*64}
        with self.assertRaises(RuntimeError): self.callback()(self.publication)
        self.assertEqual(self.runtime.signals, [signal.SIGSTOP, signal.SIGCONT])
        self.assertTrue(self.runtime.recovered)
        self.assertFalse(self.progress['completed'])
    def test_cp_verified_or_missing_delete_fence_fails_safely(self):
        for change in ('cp', 'fence'):
            with self.subTest(change=change):
                self.setUp()
                if change == 'cp': self.cp_state = 'verified'
                else: self.delete_code = 202
                with self.assertRaises(RuntimeError): self.callback()(self.publication)
                self.assertNotIn(signal.SIGKILL, self.runtime.signals)
                self.assertIn(signal.SIGCONT, self.runtime.signals)
                self.assertTrue(self.runtime.recovered)
    def test_postkill_failure_recovers_service_without_success_claim(self):
        self.runtime.changed_config = True
        with self.assertRaises(RuntimeError): self.callback()(self.publication)
        self.assertTrue(self.runtime.recovered)
        self.assertTrue(self.runtime.closed)
        self.assertFalse(self.progress['completed'])
    def test_manifest_visible_after_suspend_resumes_without_killing(self):
        def reject(publication): raise RuntimeError('manifest exists')
        self.runtime.confirm_observation = reject
        with self.assertRaises(RuntimeError): self.callback()(self.publication)
        self.assertEqual(self.runtime.signals, [signal.SIGSTOP, signal.SIGCONT])
        self.assertTrue(self.runtime.recovered)

    def test_wrong_backend_journal_is_not_a_valid_crash_boundary(self):
        self.runtime.command['backend_config_sha256'] = '2'*64
        with self.assertRaises(RuntimeError): self.callback()(self.publication)
        self.assertNotIn(signal.SIGKILL, self.runtime.signals)
        self.assertTrue(self.runtime.recovered)


if __name__ == '__main__': unittest.main()
