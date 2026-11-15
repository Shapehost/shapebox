import datetime
import unittest
import time
from checkpoint_network_witness_observer import validate_gate, measure_clock, stable_clock_bounds

class WitnessGateTests(unittest.TestCase):
    def fixture(self):
        base=datetime.datetime(2026,11,15,tzinfo=datetime.timezone.utc)
        stamp=lambda value:(base+datetime.timedelta(seconds=value)).isoformat()
        gate=dict(operation_id='b'*32,run_id='a'*32,helper_detached=True,local_gate_verified=True,held_start_utc=stamp(1),held_end_utc=stamp(3),released_utc=stamp(3.1))
        rows=[dict(version=1,run_id='a'*32,max_sequence=200000,sequence=7 if i<=31 else 8,observed_utc=stamp(i/10),monotonic_ns=i*100000000+1) for i in range(40)]
        return gate,rows
    def test_covered_hold_and_progress(self):
        gate,rows=self.fixture()
        self.assertTrue(validate_gate(rows,gate,run_id='a'*32,operation_id='b'*32,witness_offset=(-.02,.02),lab_offset=(-.02,.02))['external_witness_verified'])
    def test_refuses_progress_gaps_missing_and_foreign(self):
        for fault in ('advanced','gap','missing','foreign','no-after','regressed','clock','clock-jump'):
            with self.subTest(fault=fault):
                gate,rows=self.fixture();bounds=(0,0)
                if fault=='advanced':
                    for row in rows[20:]:row['sequence']+=1
                if fault=='gap':del rows[15:22]
                if fault=='missing':rows=[]
                if fault=='foreign':rows[0]['run_id']='b'*32
                if fault=='no-after':rows=rows[:31]
                if fault=='regressed':rows[19]['monotonic_ns']=1
                if fault=='clock':bounds=(-1,1)
                if fault=='clock-jump':rows[20]['observed_utc']=rows[21]['observed_utc']
                with self.assertRaises(ValueError):validate_gate(rows,gate,run_id='a'*32,operation_id='b'*32,witness_offset=bounds,lab_offset=(0,0))

    def test_clock_probe_bounds_remote_reading_and_rejects_invalid(self):
        low,high=measure_clock(lambda:time.time()+2)
        self.assertLessEqual(low,2)
        self.assertGreaterEqual(high,2)
        with self.assertRaises(ValueError):measure_clock(lambda:float('nan'))

    def test_clock_bounds_require_stable_overlap_and_preserve_uncertainty(self):
        self.assertEqual(stable_clock_bounds((0,.1),(.05,.2)),(0,.2))
        with self.assertRaises(ValueError):stable_clock_bounds((0,.1),(.2,.3))
    def test_missing_or_foreign_local_gate_is_not_external_acceptance(self):
        for change in ({'local_gate_verified':False},{'operation_id':'c'*32},{'run_id':'d'*32},{'helper_detached':False}):
            gate,rows=self.fixture();gate.update(change)
            with self.assertRaises(ValueError):validate_gate(rows,gate,run_id='a'*32,operation_id='b'*32,witness_offset=(0,0),lab_offset=(0,0))
