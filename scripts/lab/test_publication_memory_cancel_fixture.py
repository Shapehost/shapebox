import copy
import signal
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from test_publication_crash_fixture import FakeRuntime
from publication_memory_cancel_fixture import make_callback, verify_terminal,Runtime,parse_time

class MemoryCancelTests(unittest.TestCase):
    def setUp(self):
        self.publication={'id':'a'*32,'snapshot_id':'b'*32,'operation_id':'d'*32,'project_id':'project','state':'pending','source_manifest_sha256':'f'*64,'source':{'Root':{'Bytes':1024,'SHA256':'e'*64}},'backend':{'id':'local-lab','scope':'local','config_sha256':'1'*64}}
        self.runtime=FakeRuntime(self.publication);self.runtime.command['version']=1
        self.runtime.observe=lambda p:dict(chunk_sha256='4'*64,manifest_absent=True,completed=True)
        self.runtime.value['prepared'].update(command=copy.deepcopy(self.runtime.command),command_sha256='c'*64)
        self.runtime.cgroup_identity=lambda:[5,6]
        self.runtime.cleanup_record=lambda p,h:dict(full_source_hashes_verified=True,record='fixture',known_chunks=1)
        old_node=self.runtime.node()
        self.runtime.node=lambda:dict(old_node,pid=43,start_time='101',restarts=old_node['restarts']+1) if self.induced else old_node
        self.progress={};self.sql=[];self.calls=[];self.cancelop='9'*32;self.induced=False;self.cancel_count=0;self.fence=409
    def terminal(self):
        cancellation={'command':copy.deepcopy(self.runtime.command),'cancel_operation_id':self.cancelop,'requested_at':'2026-11-14T00:00:00Z'}
        decision=dict(version=1,publication_id=self.publication['id'],operation_id=self.publication['operation_id'],command_sha256='c'*64,outcome='canceled')
        complete={'cancellation':cancellation,'decision':decision,'state':'drained','drained_at':'2026-11-14T00:01:00Z'}
        self.runtime.value.update(cancellation=cancellation,drained=True,cancel_completion=complete,cancel_helper_released=dict(version=1,command=copy.deepcopy(self.runtime.command),command_sha256='c'*64,state='released',decision=decision),cancel_released=dict(complete,state='released',released_at='2026-11-14T00:02:00Z'))
    def request(self,path,body=None):
        self.calls.append(path)
        value=dict(self.publication,state='canceled_dispatched' if self.induced else 'canceling',cancel_operation_id=self.cancelop,remote_cleanup_required=True)
        if path.endswith('/delete'):return self.fence,{}
        if path.endswith('/cancel'):
            self.cancel_count+=1
            return 202,dict(publication=value,replayed=self.cancel_count>1)
        return 200,value
    def callback(self,recover=None, *, request=None):
        def pressure(expected,progress):
            self.assertEqual(expected,{'pid':41,'start_ticks':'100','cgroup_identity':[5,6]})
            self.assertEqual(self.cancel_count,2)
            self.assertTrue(any('Canceling holds missing' in s for s in self.sql))
            self.induced=True;self.terminal()
            return dict(completed=True,old_pid=41,old_start_time='100',new_pid=43,new_start_time='101')
        return make_callback(work='/unused',workspace='/unused',gateway_pid=32,observer_binary='/unused',request=request or self.request,sql=self.sql.append,wait=lambda fn,*a,**kw:fn(),expected_node_sha256='a'*64,progress=self.progress,runtime=self.runtime,recover_node=recover or pressure)
    def test_cancel_before_oom_then_exact_drain_release_and_debt(self):
        result=self.callback()(self.publication)
        self.assertTrue(result['completed']);self.assertTrue(result['same_cancellation_recovered']);self.assertTrue(result['remote_charge_retained'])
        self.assertEqual(self.runtime.signals,[signal.SIGSTOP,signal.SIGCONT]);self.assertTrue(self.runtime.closed);self.assertFalse(self.runtime.recovered)
        self.assertIn('c.release_receipt',self.sql[-1]);self.assertTrue(any('r.remote_released_at IS NULL' in s and 'r.staging_released_at IS NOT NULL' in s for s in self.sql))
        self.assertEqual(result['cancellation_operation_id'],self.cancelop)
        self.assertIn("p.cancel_operation_id='" + self.cancelop + "'", self.sql[1])

    def test_reject_inconsistent_cancellation_before_and_after_pressure(self):
        for stage, change in (
                (1, {'operation_id': 'f'*32}),
                (1, {'replayed': True}),
                (2, {'project_id': 'other'}),
                (2, {'state': 'canceled_dispatched'}),
                (2, {'remote_cleanup_required': False}),
                ('get', {'snapshot_id': 'f'*32}),
                (3, {'id': 'e'*32}),
                (3, {'cancel_operation_id': 'e'*32}),
                (3, {'state': 'canceling'}),
                (3, {'remote_cleanup_required': False}),
                (3, {'publication': {'state': 'canceled_dispatched'}})):
            with self.subTest(stage=stage, change=change):
                self.setUp()

                def altered(path, body=None):
                    code, response = self.request(path, body)
                    if stage == 'get' and body is None:
                        response.update(change)
                    elif path.endswith('/cancel') and self.cancel_count == stage:
                        if 'replayed' in change or 'publication' in change:
                            response.update(change)
                        else:
                            response['publication'].update(change)
                    return code, response

                with patch.object(self.runtime, 'cleanup_record') as cleanup:
                    with self.assertRaises(RuntimeError):
                        self.callback(request=altered)(self.publication)
                    cleanup.assert_not_called()
                self.assertEqual(self.induced, stage in ('get', 3))
                self.assertFalse(self.progress['completed'])
                self.assertTrue(self.runtime.closed)
                self.assertEqual(self.runtime.signals, [signal.SIGSTOP, signal.SIGCONT])

    def test_reject_boundary_or_fence_before_pressure(self):
        for reason in ('result','prepared','manifest','fence','v2'):
            with self.subTest(reason=reason):
                self.setUp()
                if reason=='result':self.runtime.value['result']={'exists':True}
                if reason=='prepared':self.runtime.value['prepared']['command_sha256']='0'*64
                if reason=='manifest':self.runtime.confirm_observation=lambda p:(_ for _ in ()).throw(RuntimeError('manifest exists'))
                if reason=='fence':self.fence=202
                if reason=='v2':self.runtime.command['version']=2
                with self.assertRaises(RuntimeError):self.callback()(self.publication)
                self.assertFalse(self.induced);self.assertFalse(self.progress['completed']);self.assertTrue(self.runtime.closed);self.assertIn(signal.SIGCONT,self.runtime.signals)
    def test_pressure_failure_has_no_success_or_manual_recovery(self):
        def fail(*args):raise RuntimeError('pressure failed')
        with self.assertRaisesRegex(RuntimeError,'pressure failed'):self.callback(fail)(self.publication)
        self.assertFalse(self.progress['completed']);self.assertTrue(self.runtime.closed);self.assertFalse(self.runtime.recovered);self.assertEqual(self.runtime.signals,[signal.SIGSTOP,signal.SIGCONT])
    def test_cleanup_record_failure_prevents_success(self):
        self.runtime.cleanup_record=lambda *args:(_ for _ in ()).throw(OSError('directory sync failure'))
        with self.assertRaises(OSError):self.callback()(self.publication)
        self.assertFalse(self.progress['completed']);self.assertTrue(self.runtime.closed)
    def test_terminal_wrong_cancel_or_manifest_decision_rejected(self):
        self.terminal();base=copy.deepcopy(self.runtime.value)
        for mutate in (lambda j:j['cancellation'].update(cancel_operation_id='8'*32),lambda j:j['cancel_helper_released']['decision'].update(manifest_sha256='a'*64),lambda j:j['cancel_released'].update(state='drained'),lambda j:j['cancel_released'].update(drained_at='2026-11-14T00:01:01Z'),lambda j:j['cancel_released'].update(released_at='2026-11-13T00:00:00Z'),lambda j:j['cancellation'].update(requested_at='invalid'),lambda j:j.update(result={'unexpected':True}),lambda j:j['cancel_helper_released'].update(command_sha256='a'*64)):
            j=copy.deepcopy(base);mutate(j)
            with self.assertRaises(RuntimeError):verify_terminal(j,self.runtime.command,'c'*64,base['prepared'],self.cancelop)

class CleanupDurabilityTests(unittest.TestCase):
    def test_directory_sync_follows_record_and_failure_propagates(self):
        from publication_cancel_fixture import Runtime as Base
        runtime=Runtime.__new__(Runtime);runtime.work=Path('/owned/work')
        st=SimpleNamespace(st_uid=0,st_mode=0o40700,st_dev=1,st_ino=2)
        for fail in (False,True):
            events=[]
            def record(*args):events.append('record');return {'record':'owned'}
            def sync(fd):
                events.append('directory_sync')
                if fail:raise OSError('fixture sync failure')
            with patch.object(Base,'cleanup_record',side_effect=record),patch('publication_memory_cancel_fixture.os.open',side_effect=[10,11,12]),patch('publication_memory_cancel_fixture.os.fstat',return_value=st),patch('publication_memory_cancel_fixture.os.stat',return_value=st),patch('publication_memory_cancel_fixture.os.close') as close,patch('publication_memory_cancel_fixture.os.fsync',side_effect=sync):
                if fail:
                    with self.assertRaises(OSError):runtime.cleanup_record({},'hash')
                else:self.assertEqual(runtime.cleanup_record({},'hash'),{'record':'owned'})
                self.assertEqual(events,['record','directory_sync']);self.assertEqual(close.call_args.args,(12,))
    def test_time_comparison_preserves_nanoseconds(self):
        self.assertLess(parse_time('2026-11-14T00:00:00.000000001Z'),parse_time('2026-11-14T00:00:00.000000002Z'))


class MemoryCancelFlags(unittest.TestCase):
    def test_mode_is_fresh_and_separate(self):
        import service_split_smoke as smoke
        args=['probe','--publication-memory-cancel','--runtime-install-policy','--linux-product-candidate','/fixture','--paired-snapshots','--snapshot-initrd','/fixture/initrd','--snapshot-publication']
        with patch('sys.argv',args),patch.object(smoke.os,'geteuid',return_value=123):
            with self.assertRaisesRegex(RuntimeError,'Wrong host'):smoke.main()
        for other in ('--publication-memory-pressure','--node-memory-pressure','--publication-cancellation','--publication-worker-crash','--publication-managed-restore','--publication-import-abort'):
            with patch('sys.argv',args+[other]),patch.object(smoke.os,'geteuid',side_effect=AssertionError('host touched')),patch('sys.stderr'):
                with self.assertRaises(SystemExit):smoke.main()

if __name__=='__main__':unittest.main()
