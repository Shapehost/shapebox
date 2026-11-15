import json,unittest
from types import SimpleNamespace
from unittest.mock import patch
from checkpoint_retirement_admission import ENVELOPE,retry_cli,request_adapter

class RetirementAdmissionTests(unittest.TestCase):
    def result(self,code=75,body=ENVELOPE,stdout=b''):
        return SimpleNamespace(returncode=code,stdout=stdout,stderr=json.dumps(body).encode())
    def test_same_identity_retries_only_proven_non_admission(self):
        argv=['vmctl','user','suspend','--request','unchanged-key'];calls=[];results=[self.result(),self.result(),self.result(0,{})];progress={}
        def invoke():calls.append(tuple(argv));return results.pop(0)
        with patch('checkpoint_retirement_admission.time.sleep'):
            self.assertEqual(retry_cli(invoke,action='suspend',deadline=10**12,progress=progress).returncode,0)
        self.assertEqual(calls,[tuple(argv)]*3);self.assertEqual(progress['not_admitted_retries'],2)
    def test_generic_failures_partial_success_and_exec_never_retry(self):
        for action,result in [('suspend',self.result(1)),('suspend',self.result(stdout=b'{}')),('suspend',self.result(body=dict(ENVELOPE,extra=True))),('exec',self.result()),('suspend',self.result(body=dict(ENVELOPE,retryable=1)))]:
            calls=[]
            self.assertIs(retry_cli(lambda:calls.append(1) or result,action=action,deadline=10**12,progress={}),result);self.assertEqual(calls,[1])
    def test_deadline_preserves_failure_and_does_not_retry(self):
        calls=[]
        with self.assertRaisesRegex(RuntimeError,'original identity retained'):retry_cli(lambda:calls.append(1) or self.result(),action='suspend',deadline=0,progress={})
        self.assertEqual(calls,[1])
    def test_stop_delete_http_exact_body_and_no_generic_retry(self):
        path='/v1/projects/'+'a'*32+'/machines/'+'b'*32+'/delete';body={'key':'same'};calls=[];results=[(409,ENVELOPE),(202,{'operation_id':'c'*32})]
        def invoke(path,value,**kwargs):calls.append((path,json.dumps(value)));return results.pop(0)
        with patch('checkpoint_retirement_admission.time.sleep'):
            wrapped=request_adapter(invoke,deadline=10**12,progress={});self.assertEqual(wrapped(path,body)[0],202)
        self.assertEqual(calls,[calls[0]]*2)
        for code,value in [(500,ENVELOPE),(409,{'error':'conflict'}),(409,dict(ENVELOPE,retryable=False))]:
            calls=[];wrapped=request_adapter(lambda *args,**kwargs:calls.append(1) or (code,value),deadline=10**12,progress={});self.assertEqual(wrapped(path,body),(code,value));self.assertEqual(calls,[1])
if __name__=='__main__':unittest.main()
