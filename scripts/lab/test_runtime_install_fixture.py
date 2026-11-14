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

if __name__=='__main__':unittest.main()
