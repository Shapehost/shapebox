import copy
import signal
import unittest
from unittest.mock import patch
from test_publication_crash_fixture import FakeRuntime
from publication_memory_fixture import make_callback
from node_memory_pressure import validate_expected_identity


class PublicationMemoryTests(unittest.TestCase):
    def setUp(self):
        self.publication={'id':'a'*32,'snapshot_id':'b'*32,'operation_id':'d'*32,'project_id':'project','state':'pending','source_manifest_sha256':'f'*64,'source':{'Root':{'Bytes':1024,'SHA256':'e'*64}},'backend':{'id':'local-lab','scope':'local','config_sha256':'1'*64}}
        self.runtime=FakeRuntime(self.publication);self.runtime.cgroup_identity=lambda:[5,6]
        self.runtime.value['prepared'].update(command=copy.deepcopy(self.runtime.command),command_sha256='c'*64)
        self.progress={};self.pressure=[];self.sql=[];self.delete_code=409
    def callback(self,recover=None):
        def recovery(expected,progress):
            self.pressure.append(expected)
            return {'completed':True,'old_pid':41,'old_start_time':'100','new_pid':43}
        def request(path,body=None):
            return (self.delete_code,{}) if path.endswith('/delete') else (200,self.publication)
        return make_callback(work='/unused',workspace='/unused',gateway_pid=32,observer_binary='/unused',request=request,sql=self.sql.append,expected_node_sha256='a'*64,progress=self.progress,runtime=self.runtime,recover_node=recover or recovery)
    def test_exact_frozen_boundary_then_same_command_terminal_resume(self):
        callback=self.callback();e=callback(self.publication)
        self.assertTrue(e['completed']);self.assertFalse(e['recovery_completed'])
        self.assertEqual(self.pressure,[{'pid':41,'start_ticks':'100','cgroup_identity':[5,6]}])
        self.assertEqual(self.runtime.signals,[signal.SIGSTOP,signal.SIGCONT])
        self.assertTrue(self.runtime.closed);self.assertFalse(self.runtime.recovered)
        self.assertIn('staging_released_at IS NULL',self.sql[0])
        manifest='2'*64;decision=dict(version=1,publication_id=self.publication['id'],operation_id=self.publication['operation_id'],command_sha256='c'*64,outcome='verified',manifest_sha256=manifest)
        self.runtime.value.update(result={'command':copy.deepcopy(self.runtime.command),'manifest_sha256':manifest},completion={'decision':decision},helper_released={'state':'released','decision':decision},released={'state':'released','decision':decision})
        final=callback.finalize(dict(self.publication,state='released'))
        self.assertTrue(final['recovery_completed']);self.assertEqual(final['manifest_sha256'],manifest)
        self.runtime.value['released']['decision']=dict(decision,manifest_sha256='3'*64)
        with self.assertRaisesRegex(RuntimeError,'decision'):callback.finalize(dict(self.publication,state='released'))
    def test_missed_boundary_and_absent_fence_never_induce(self):
        for reason in ('manifest','result','fence','command'):
            with self.subTest(reason=reason):
                self.setUp()
                if reason=='manifest':self.runtime.confirm_observation=lambda p:(_ for _ in ()).throw(RuntimeError('manifest exists'))
                if reason=='result':self.runtime.value['result']={'manifest_sha256':'2'*64}
                if reason=='fence':self.delete_code=202
                if reason=='command':self.runtime.command['backend_id']='foreign'
                with self.assertRaises(RuntimeError):self.callback()(self.publication)
                self.assertEqual(self.pressure,[]);self.assertIn(signal.SIGCONT,self.runtime.signals);self.assertTrue(self.runtime.closed)
    def test_pre_supervisor_failure_resumes_original_pidfd_without_success(self):
        def fail(*args):raise RuntimeError('preflight failed')
        with self.assertRaisesRegex(RuntimeError,'preflight'):self.callback(fail)(self.publication)
        self.assertEqual(self.runtime.signals,[signal.SIGSTOP,signal.SIGCONT]);self.assertFalse(self.progress['completed']);self.assertFalse(self.runtime.recovered)
    def test_unexpected_resume_error_still_closes_exact_pidfd(self):
        original_send=self.runtime.send
        def send(fd,sig):
            if sig==signal.SIGCONT:raise OSError('resume failed')
            original_send(fd,sig)
        self.runtime.send=send
        def fail(*args):raise RuntimeError('preflight failed')
        with self.assertRaisesRegex(OSError,'resume failed'):self.callback(fail)(self.publication)
        self.assertTrue(self.runtime.closed)
        self.assertFalse(self.progress['completed'])
        self.assertFalse(self.progress['recovery_completed'])

    def test_changed_victim_or_journal_is_not_recovery(self):
        def wrong(expected,progress):return {'completed':True,'old_pid':99,'old_start_time':'100','new_pid':43}
        with self.assertRaisesRegex(RuntimeError,'victim'):self.callback(wrong)(self.publication)
        self.assertFalse(self.progress['completed']);self.assertTrue(self.runtime.closed)
        self.setUp()
        def changed(expected,progress):
            self.runtime.value['command_sha256']='e'*64
            return {'completed':True,'old_pid':41,'old_start_time':'100','new_pid':43}
        with self.assertRaisesRegex(RuntimeError,'journal'):self.callback(changed)(self.publication)
    def test_expected_victim_gate_binds_pid_start_and_cgroup(self):
        expected={'pid':41,'start_ticks':'100','cgroup_identity':[5,6]}
        validate_expected_identity(None,41,'100',[5,6]);validate_expected_identity(expected,41,'100',[5,6])
        for actual in ((42,'100',[5,6]),(41,'101',[5,6]),(41,'100',[5,7])):
            with self.assertRaisesRegex(RuntimeError,'changed'):validate_expected_identity(expected,*actual)


class PublicationMemoryFlagTests(unittest.TestCase):
    def test_only_fresh_publication_mode_reaches_host_guard(self):
        import service_split_smoke as smoke
        args=['probe','--publication-memory-pressure','--runtime-install-policy','--linux-product-candidate','/fixture','--paired-snapshots','--snapshot-initrd','/fixture/initrd','--snapshot-publication']
        with patch('sys.argv',args),patch.object(smoke.os,'geteuid',return_value=123):
            with self.assertRaisesRegex(RuntimeError,'Wrong host'):smoke.main()
        for extra in (['--node-memory-pressure'],['--publication-worker-crash'],['--publication-cancellation']):
            with patch('sys.argv',args+extra),patch.object(smoke.os,'geteuid',side_effect=AssertionError('Host work before flag rejection')),patch('sys.stderr'):
                with self.assertRaises(SystemExit):smoke.main()

if __name__=='__main__':unittest.main()
