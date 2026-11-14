import copy
import unittest
from contextlib import contextmanager
from resource_envelope_fixture import replacement_candidate, LabRuntime, configure_installer, policy_digest, verify_capacity_and_restart, verify_drift_cleanup


class ResourceFixtureTests(unittest.TestCase):
    def setUp(self):
        self.policy={'version':1,'node':{'memory_max_bytes':256<<20,'swap_max_bytes':0,'transfer_slots':1},'host':{'system_reserve_bytes':1<<30,'helper_reserve_bytes':512<<20,'node_reserve_bytes':256<<20,'runtime_budget_bytes':6<<30}}
        self.fleet={'uid_base':200000,'gid_base':200000,'vcpus':2,'memory_mib':3072,'disk_mib':12288}
        self.config={'resource_policy':self.policy,'runtime':{'capacity':self.fleet,'qualification_reserve':{'vcpus':1,'memory_mib':1536,'disk_mib':6144}}}
        configure_installer(self.config)
        self.before={'scope':'generation_observation','ready':False,'sha256':'a'*64,'generation':{'resource_envelope':{'version':1,'policy':self.policy,'fleet':self.fleet,'qualification_reserve':self.config['runtime']['qualification_reserve'],'node_executable_sha256':'b'*64}}}
        self.calls=[];self.progress={}
    def run_initial(self,after=None,request=None):
        readings=iter([self.before,after or self.before])
        def req(path,body):
            self.calls.append(copy.deepcopy(body))
            return (409 if any(body[k]>self.fleet[k] for k in ('vcpus','memory_mib','disk_mib')) else 204),{}
        return verify_capacity_and_restart(config=self.config,node_id='c'*32,executable_sha256='b'*64,
            qualification={'receipt':{'host_generation':self.before['generation']},'generation':'a'*64},
            observe=lambda:next(readings),restart=lambda:{'completed':True,'old_pid':11,'new_pid':12,'identity_preserved':True,'configuration_unchanged':True},
            request=request or req,assert_capacity=lambda c,p:self.assertEqual(p,policy_digest(self.policy)),progress=self.progress)
    def test_three_ceilings_pin_omission_null_and_restart(self):
        self.assertEqual(self.run_initial(),self.before)
        self.assertEqual(len(self.calls),6)
        self.assertNotIn('resource_policy_sha256',self.calls[-2])
        self.assertIsNone(self.calls[-1]['resource_policy_sha256'])
        self.assertTrue(self.progress['completed'])
        self.assertFalse(self.progress['root_attestation'])
    def test_excess_acceptance_fails_before_restart(self):
        with self.assertRaisesRegex(RuntimeError,'Excess helper'):
            self.run_initial(request=lambda p,b:(204,{}))
        self.assertFalse(self.progress['completed'])
    def test_restart_generation_change_rejected(self):
        after=copy.deepcopy(self.before);after['sha256']='d'*64
        with self.assertRaisesRegex(RuntimeError,'changed generation'):self.run_initial(after)
        self.assertFalse(self.progress['completed'])
    def test_installer_requires_explicit_inputs(self):
        config={}
        with self.assertRaises(RuntimeError):configure_installer(config)
        self.assertNotIn('resource_envelope',config)
    def test_policy_digest_independent_of_python_order(self):
        reversed_policy={k:self.policy[k] for k in reversed(self.policy)}
        reversed_policy['host']=dict(reversed(list(self.policy['host'].items())))
        self.assertEqual(policy_digest(self.policy),policy_digest(reversed_policy))
    def drift(self,cleanup):
        state={'restored':False,'active':False}
        @contextmanager
        def scope():
            state['active']=True
            try:yield
            finally:state.update(active=False,restored=True)
        def denied():
            self.assertTrue(state['active']);return True
        def observe():
            self.assertTrue(state['restored']);return self.before
        try:
            verify_drift_cleanup(baseline=self.before,scoped_drift=scope,observe_denied=denied,
                historical_cleanup=cleanup,observe=observe,progress=self.progress)
        finally:self.assertTrue(state['restored'])
    def test_historical_cleanup_then_restored_observation(self):
        self.drift(lambda:{'completed':True,'reservations_released':True})
        self.assertTrue(self.progress['completed'])
        self.assertFalse(self.progress['immediate_cp_invalidation_claimed'])
    def test_cleanup_failure_still_restores_and_never_completes(self):
        with self.assertRaisesRegex(RuntimeError,'Historical cleanup'):
            self.drift(lambda:{'completed':True,'reservations_released':False})
        self.assertFalse(self.progress['completed'])
    def test_cleanup_exception_still_restores(self):
        def fail():raise ValueError('injected')
        with self.assertRaises(ValueError):self.drift(fail)
        self.assertFalse(self.progress['completed'])

class ObservationAdapterTests(unittest.TestCase):
    def test_replacement_wait_rejects_old_and_preexec_before_exact_node(self):
        from unittest.mock import Mock
        runtime=Mock()
        old={'pid':11,'start_time':'100'}
        new={'pid':12,'start_time':'110'}
        runtime.node.side_effect=[old,RuntimeError('Node executable ownership differs'),new]
        self.assertIsNone(replacement_candidate(runtime,old))
        self.assertIsNone(replacement_candidate(runtime,old))
        self.assertEqual(replacement_candidate(runtime,old),new)

    def test_permanently_wrong_replacement_never_qualifies(self):
        from unittest.mock import Mock
        runtime=Mock()
        runtime.node.side_effect=RuntimeError('Node executable ownership differs')
        for _ in range(3):
            self.assertIsNone(replacement_candidate(runtime,{'pid':11,'start_time':'100'}))
        from publication_crash_fixture import wait_for
        from unittest.mock import patch
        with patch('publication_crash_fixture.time.monotonic',side_effect=[0,0,46]), patch('publication_crash_fixture.time.sleep'):
            with self.assertRaisesRegex(RuntimeError,'replacement timeout'):
                wait_for(lambda:replacement_candidate(runtime,{'pid':11,'start_time':'100'}),'replacement timeout',45)


    def test_busy_then_success_or_exact_drift_denial(self):
        from unittest.mock import Mock, patch
        for terminal, drift in [({'status':200,'body':'{"ok":true}'},False),
                                ({'status':503,'body':'generation unavailable'},True)]:
            runtime=object.__new__(LabRuntime)
            runtime._observe=Mock(side_effect=[{'status':503,'body':'smoke busy'},terminal])
            with patch('publication_crash_fixture.time.sleep'):
                self.assertEqual(runtime.observe_denied() if drift else runtime.observe(),True if drift else {'ok':True})
            self.assertEqual(runtime._observe.call_count,2)

    def test_permanent_busy_times_out_for_both_paths(self):
        from unittest.mock import Mock,patch
        for drift in (False,True):
            runtime=object.__new__(LabRuntime)
            runtime._observe=Mock(return_value={'status':503,'body':'smoke busy'})
            with patch('publication_crash_fixture.time.monotonic',side_effect=[0,0,46]),patch('publication_crash_fixture.time.sleep'):
                with self.assertRaisesRegex(RuntimeError,'smoke_busy'):
                    runtime.observe_denied() if drift else runtime.observe()

    def test_nonbusy_failure_is_not_retried_or_exposed(self):
        from unittest.mock import Mock
        for body,kind in [('generation unavailable','generation_unavailable'),('secret arbitrary body','unexpected_response')]:
            runtime=object.__new__(LabRuntime)
            runtime._observe=Mock(return_value={'status':503,'body':body})
            with self.assertRaisesRegex(RuntimeError,'status=503 class='+kind) as failure:runtime.observe()
            self.assertNotIn('secret',str(failure.exception))
            self.assertEqual(runtime._observe.call_count,1)
        runtime._observe=Mock(return_value={'status':403,'body':'generation unavailable'})
        with self.assertRaisesRegex(RuntimeError,'status=403'):runtime.observe_denied()

    def test_actual_drift_adapter_restores_on_body_failure(self):
        import tempfile
        from pathlib import Path
        from unittest.mock import patch, Mock
        with tempfile.TemporaryDirectory() as directory:
            leaf=Path(directory)
            (leaf/'memory.max').write_text(str(256<<20))
            (leaf/'cgroup.procs').write_text('123')
            st=leaf.stat();identity=[st.st_dev,st.st_ino]
            runtime=object.__new__(LabRuntime)
            runtime.runtime=Mock()
            runtime.runtime.node.return_value={'pid':123,'start_time':'5'}
            with patch('node_memory_pressure.host_guard'), patch('node_memory_pressure.LEAF',directory), patch('node_memory_pressure.protected_directory',return_value=identity):
                with self.assertRaisesRegex(ValueError,'injected'):
                    with runtime.scoped_drift():
                        self.assertEqual((leaf/'memory.max').read_text(),str((256<<20)+4096))
                        raise ValueError('injected')
            self.assertEqual((leaf/'memory.max').read_text(),str(256<<20))

    def test_observe_refuses_http_error(self):
        runtime=object.__new__(LabRuntime)
        runtime._observe=lambda:{'status':503,'body':'generation unavailable'}
        with self.assertRaises(RuntimeError):runtime.observe()

if __name__=='__main__':unittest.main()
