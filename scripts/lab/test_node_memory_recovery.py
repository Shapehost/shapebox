import json
import unittest
from pathlib import Path
from unittest.mock import patch
from node_memory_recovery import recover

class FakeRuntime:
    def __init__(self,*args):self.calls=0
    def node(self):return {'pid':12,'start_time':'123','restarts':0}
    def peers(self):return (20,'2',30,'3')
    def replacement(self,old):return {'pid':13,'start_time':'124','restarts':1}

class RecoveryTests(unittest.TestCase):
    def run_case(self,alter=None):
        identity=dict(node_id='a'*32,key_pem='private',csr_pem='csr',certificate_pem='cert',sequence=1)
        count=[0]
        def read(path):
            if path.name=='identity.json':
                count[0]+=1;value=dict(identity)
                if count[0]>1:
                    value['sequence']=2
                    if alter:value.update(alter)
                return json.dumps(value)
            return '268435456' if path.name=='memory.max' else '0'
        progress={}
        with patch('node_memory_recovery.Runtime',FakeRuntime),patch('node_memory_recovery.installed_configuration_hashes',return_value={'owned':'hash'}),patch.object(Path,'read_bytes',return_value=b'config'),patch.object(Path,'read_text',read):
            recover(work=Path('/owned'),expected_node_exe=Path('/release/node-agent'),gateway_pid=30,progress=progress,induce=lambda *a:dict(old_pid=12,old_start_ticks='123',**{k:True for k in ('completed','node_pidfd_exited','pressure_child_reaped','kernel_memcg_pid_attributed','kernel_killed_node_attributed')}))
        return progress
    def test_recovery_requires_same_identity_and_heartbeat(self):
        result=self.run_case()
        self.assertTrue(result['completed'])
        self.assertTrue(result['heartbeat_advanced'])
        self.assertFalse(result['publication_recovery_qualified'])
        self.assertNotIn('key_pem',json.dumps(result))
        with self.assertRaisesRegex(RuntimeError,'identity changed'):
            self.run_case({'node_id':'b'*32})
        with self.assertRaisesRegex(RuntimeError,'identity changed'):
            self.run_case({'key_pem':'replacement'})
    def test_extra_restart_is_not_accepted(self):
        with patch.object(FakeRuntime,'replacement',return_value={'pid':13,'start_time':'124','restarts':2}):
            with self.assertRaisesRegex(RuntimeError,'restart count'):self.run_case()

if __name__=='__main__':unittest.main()
