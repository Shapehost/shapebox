import unittest
from types import SimpleNamespace
from service_split_smoke import cleanup_preview_after_forwarding_failure

class PreviewFailureCleanupTests(unittest.TestCase):
    def test_stop_and_log_failure_still_restore_hosts(self):
        calls=[]
        def stop():
            calls.append('stop')
            raise RuntimeError('stop failed')
        def log_close():
            calls.append('log')
            raise RuntimeError('log failed')
        def restore():
            calls.append('hosts')
            guard.restored=True
        guard=SimpleNamespace(close=restore,restored=False,evidence={'owned':True})
        result={}
        cleanup_preview_after_forwarding_failure(stop,SimpleNamespace(close=log_close),guard,result)
        self.assertEqual(calls,['stop','log','hosts'])
        self.assertTrue(guard.restored)
        self.assertTrue(result['preview_gateway_stop_failed'])
        self.assertTrue(result['preview_gateway_log_close_failed'])
        self.assertNotIn('preview_hosts_restore_failed',result)

    def test_foreign_drift_refusal_remains_failed_and_preserves_evidence(self):
        def refuse():raise RuntimeError('foreign drift')
        guard=SimpleNamespace(close=refuse,restored=False,evidence={'restored':False,'foreign_drift':True})
        result={}
        cleanup_preview_after_forwarding_failure(lambda:None,None,guard,result)
        self.assertTrue(result['preview_hosts_restore_failed'])
        self.assertEqual(result['preview_hosts'],guard.evidence)
        self.assertFalse(guard.restored)

if __name__=='__main__':unittest.main()
