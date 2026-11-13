import copy
import signal
import unittest

from publication_cancel_fixture import make_callback


class Runtime:
    def __init__(self):
        self.signals = []
        self.closed = False
        self.scanned = False
        self.missed = False
    def peers(self): return ('helper', 'gateway')
    def configs(self): return ['unchanged']
    def node(self): return {'pid': 7, 'start_time': '10', 'restarts': 0}
    def open_pid(self, pid): return 70
    def send(self, fd, sig): self.signals.append(sig)
    def stopped(self, pid): return True
    def close_pid(self, fd): self.closed = True
    def observe(self, publication): return {'chunk_sha256': 'c'*64, 'manifest_absent': True}
    def confirm_observation(self, publication):
        if self.missed: raise RuntimeError('manifest appeared')
        return self.observe(publication)
    def cleanup_record(self, result, digest):
        self.scanned = True
        return {'full_source_hashes_verified': True, 'known_chunks': 4}


class CancelFixtureTest(unittest.TestCase):
    def setUp(self):
        self.runtime = Runtime()
        self.publication = {'id':'a'*32,'operation_id':'b'*32,'snapshot_id':'d'*32,'project_id':'project','state':'pending'}
        self.final = dict(self.publication, state='canceled_dispatched', cancel_operation_id='e'*32, remote_cleanup_required=True)
        self.cancel_calls = 0
        self.sql_calls = []
        self.fence_status = 409
        self.bad_replay = False
        self.no_debt = False
    def request(self, path, body=None):
        if path.endswith('/delete'):
            self.assertEqual(self.runtime.signals, [signal.SIGSTOP])
            return self.fence_status, {}
        if path.endswith('/cancel'):
            self.cancel_calls += 1
            value = dict(self.final, state='canceling' if self.cancel_calls <= 2 else 'canceled_dispatched')
            if self.bad_replay and self.cancel_calls == 2: value['cancel_operation_id'] = 'f'*32
            return 202, {'publication':value,'replayed':self.cancel_calls>1}
        value = dict(self.final)
        if self.no_debt: value['remote_cleanup_required'] = False
        return 200, value
    def callback(self):
        return make_callback(work='/unused',workspace='/unused',gateway_pid=4,observer_binary='/unused',request=self.request,sql=self.sql_calls.append,wait=lambda fn,message,seconds:fn(),expected_node_sha256='f'*64,runtime=self.runtime)
    def test_cancel_drains_then_scans_full_source_for_exact_cleanup(self):
        result = self.callback()(copy.deepcopy(self.publication))
        self.assertTrue(result['completed'])
        self.assertTrue(result['remote_charge_retained'])
        self.assertTrue(self.runtime.scanned)
        self.assertEqual(len(self.sql_calls), 2)
        self.assertEqual(self.runtime.signals, [signal.SIGSTOP, signal.SIGCONT])
        self.assertTrue(self.runtime.closed)
    def test_missed_boundary_resumes_without_cancel_or_cleanup(self):
        self.runtime.missed = True
        with self.assertRaises(RuntimeError): self.callback()(self.publication)
        self.assertEqual(self.cancel_calls, 0)
        self.assertEqual(self.runtime.signals, [signal.SIGSTOP, signal.SIGCONT])
        self.assertTrue(self.runtime.closed)
        self.assertFalse(self.runtime.scanned)
    def test_early_source_release_fails_and_resumes(self):
        self.fence_status = 202
        with self.assertRaises(RuntimeError): self.callback()(self.publication)
        self.assertEqual(self.runtime.signals, [signal.SIGSTOP, signal.SIGCONT])
        self.assertFalse(self.runtime.scanned)
    def test_cancel_replay_identity_change_fails_before_resume_success(self):
        self.bad_replay = True
        with self.assertRaises(RuntimeError): self.callback()(self.publication)
        self.assertEqual(self.runtime.signals[-1], signal.SIGCONT)
        self.assertFalse(self.runtime.scanned)
    def test_remote_debt_cannot_disappear_at_local_release(self):
        self.no_debt = True
        with self.assertRaises(RuntimeError): self.callback()(self.publication)
        self.assertFalse(self.runtime.scanned)
