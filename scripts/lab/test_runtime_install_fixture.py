import copy
import unittest
from runtime_install_fixture import runtime_contract,validate_installed_runtime

class RuntimeInstallTests(unittest.TestCase):
    def test_preinstalled_contract_rejects_identity_and_budget_drift(self):
        node_id='a'*32
        c=runtime_contract('/etc/agents-cloud-services/runtime-trust.json')
        node=dict(expected_node_id=node_id,auto_qualification=True,runtime_reconciliation=True,lifecycle_reconciliation=True,exec_reconciliation=True,helper_socket='/run/agents-cloud-helper/helper.sock')
        helper=dict(runtime_trust_file=c['trust_file'],runtime_capacity=c['capacity'],qualification_reserve=c['qualification_reserve'])
        trust={'node_id':node_id}
        validate_installed_runtime(node_id,node,helper,trust)
        for field,value in [('expected_node_id','b'*32),('runtime_reconciliation',False),('helper_socket','/foreign')]:
            bad=dict(node);bad[field]=value
            with self.assertRaises(RuntimeError):validate_installed_runtime(node_id,bad,helper,trust)
        with self.assertRaises(RuntimeError):validate_installed_runtime(node_id,node,helper,{'node_id':'b'*32})
        bad=copy.deepcopy(helper);bad['runtime_capacity']['memory_mib']+=1
        with self.assertRaises(RuntimeError):validate_installed_runtime(node_id,node,bad,trust)
        bad=copy.deepcopy(helper);bad['qualification_reserve']['memory_mib']+=1
        with self.assertRaises(RuntimeError):validate_installed_runtime(node_id,node,bad,trust)

    def test_publication_requires_fixed_service_path_and_paired_capacity(self):
        node_id='a'*32
        c=runtime_contract('/etc/agents-cloud-services/runtime-trust.json',True)
        node=dict(expected_node_id=node_id,auto_qualification=True,runtime_reconciliation=True,lifecycle_reconciliation=True,exec_reconciliation=True,helper_socket='/run/agents-cloud-helper/helper.sock',publication_reconciliation=True,publication_backend_file='/run/credentials/agents-cloud-node.service/publication-backend.json')
        helper=dict(runtime_trust_file=c['trust_file'],runtime_capacity=c['capacity'],qualification_reserve=c['qualification_reserve'])
        trust={'node_id':node_id}
        validate_installed_runtime(node_id,node,helper,trust,True,True)
        for field,value in [('publication_reconciliation',False),('publication_backend_file','/tmp/backend.json')]:
            bad=dict(node);bad[field]=value
            with self.assertRaises(RuntimeError):validate_installed_runtime(node_id,bad,helper,trust,True,True)
        with self.assertRaises(RuntimeError):validate_installed_runtime(node_id,node,helper,trust,False,True)

class FinalRuntimeReplayTests(unittest.TestCase):
    def test_paired_baseline_is_captured_before_apply(self):
        from runtime_install_fixture import verify_final_runtime_replay
        events=[];pid=[222]
        def observe():events.append('observe');return pid[0]
        def apply():events.append('apply')
        self.assertEqual(verify_final_runtime_replay(observe,apply,111,paired_snapshots=True),222)
        self.assertEqual(events,['observe','apply','observe'])
        def replacing_apply():events.append('apply');pid[0]=333
        with self.assertRaisesRegex(RuntimeError,'replaced'):
            verify_final_runtime_replay(observe,replacing_apply,111,paired_snapshots=True)

    def test_normal_and_pressure_identity_checks_remain_strict(self):
        from runtime_install_fixture import verify_final_runtime_replay
        for initial,pressure,current in [(111,None,111),(111,222,222)]:
            with self.subTest(pressure=pressure):
                calls=[]
                self.assertEqual(verify_final_runtime_replay(lambda:current,lambda:calls.append('apply'),initial,pressure_pid=pressure),current)
                self.assertEqual(calls,['apply'])
                with self.assertRaisesRegex(RuntimeError,'unexpectedly'):
                    verify_final_runtime_replay(lambda:333,lambda:self.fail('Applied after unexpected process change'),initial,pressure_pid=pressure)
        for missing in (0,-1,None,True):
            with self.assertRaisesRegex(RuntimeError,'unavailable'):
                verify_final_runtime_replay(lambda:missing,lambda:self.fail('Applied without node'),111,paired_snapshots=True)

if __name__=='__main__':unittest.main()
