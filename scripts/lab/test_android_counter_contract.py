import json
import unittest
from android_counter_contract import observe, warm_progress, parse

class CounterContracts(unittest.TestCase):
    def memory(self, n):return dict(version=1,run_id='a'*32,boot_id='11111111-2222-3333-4444-555555555555',pid=42,start_ticks=100,canary='b'*64,ram_sequence=n,durable_sequence=n)
    def observation(self,n):
        b=self.memory(n);a=self.memory(n+1);d={k:v for k,v in b.items() if k not in ('ram_sequence','durable_sequence')};d['sequence']=n
        return observe(json.dumps(b),json.dumps(d),json.dumps(a),run_id='a'*32,process={k:b[k] for k in ('pid','start_ticks','boot_id')})
    def test_real_memory_disk_bracket_and_warm_progress(self):warm_progress(self.observation(1),self.observation(4))
    def test_restarted_or_reconstructed_identity_refused(self):
        first=self.observation(1)
        for key,value in [('pid',43),('start_ticks',101),('canary','c'*64),('boot_id','22222222-2222-3333-4444-555555555555')]:
            after=self.observation(4);after[key]=value
            with self.assertRaises(ValueError):warm_progress(first,after)
        with self.assertRaises(ValueError):warm_progress(first,first)
    def test_bounds_and_ambiguous_receipts(self):
        for raw in ['null', '[]', '1', '{}','{"version":1,"version":1}', 'x'*1025]:
            with self.assertRaises(ValueError):parse(raw)
        for change in [dict(ram_sequence=200001),dict(durable_sequence=False),dict(ram_sequence=3,durable_sequence=0)]:
            value=self.memory(1);value.update(change)
            with self.assertRaises(ValueError):parse(json.dumps(value),True)

if __name__=='__main__':unittest.main()
