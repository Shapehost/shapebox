import unittest
from unittest.mock import patch
from service_split_smoke import lab_node_memory_policy,verify_lab_node_memory

class NodeMemoryPolicyTests(unittest.TestCase):
    def test_budget_is_explicit_inventory_experiment(self):
        p=lab_node_memory_policy()
        self.assertEqual(p['node'],{'memory_max_bytes':256<<20,'swap_max_bytes':0,'transfer_slots':1})
        self.assertEqual(sum(p['host'].values()),(4<<30)+(512<<20))
    def test_drift_refusal_restores_limit_even_on_failed_assertion(self):
        state={'limit':str(256<<20)}
        def read(path):
            s=str(path)
            if s.endswith('/memory.max'):return state['limit']
            if s.endswith('/memory.swap.max'):return '0'
            if s.endswith('/cgroup'):return '0::/system.slice/shapebox-node.service'
            if s.endswith('/stat'):return '123 (node) '+' '.join(['S']+['0']*18+['42'])
            raise AssertionError(s)
        def write(path,value):state['limit']=value
        unit=b'MemoryMax=268435456\nMemorySwapMax=0\nControlGroup=/system.slice/shapebox-node.service\n'
        with patch('service_split_smoke.Path.read_text',read),patch('service_split_smoke.Path.write_text',write),patch('service_split_smoke.subprocess.check_output',return_value=unit):
            with self.assertRaisesRegex(RuntimeError,'accepted kernel'):
                verify_lab_node_memory(lambda *a,**k:0,'plan',lambda:123)
            self.assertEqual(state['limit'],str(256<<20))
            calls=[]
            def command(*a,**k):
                self.assertTrue(a[0].endswith('/shapebox'))
                self.assertEqual(a[1:],('node','service-apply','--plan','plan'))
                calls.append(state['limit'])
                return 1 if k.get('check') is False else 0
            result=verify_lab_node_memory(command,'plan',lambda:123)
            self.assertTrue(result['kernel_drift_rejected']);self.assertFalse(result['compressed_v2_qualified'])
            self.assertEqual(calls,[str(512<<20),str(256<<20)])

if __name__=='__main__':unittest.main()
