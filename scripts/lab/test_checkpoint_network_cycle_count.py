import json
import unittest
from checkpoint_network_cycle_count import validate_cycle_count,run_budgets,MAX_SAMPLER_SECONDS,MAX_WITNESS_SAMPLE_ROWS,MAX_NETWORK_REQUESTS,MAX_NETWORK_LEDGER_BYTES
from checkpoint_network_witness_controller import validate_acceptance
from checkpoint_network_two_cycle_launcher import guest_command
from test_checkpoint_network_witness_controller import fixture

class CycleCountTests(unittest.TestCase):
    def test_exact_100_proof_and_requested_launcher_count(self):
        values=fixture();report=json.loads(values['report_raw'])
        for name in ('managed_checkpoint','checkpoint_network'):
            report['linux_product_candidate'][name]['cycles'] += [{} for _ in range(98)]
        values['report_raw']=json.dumps(report).encode();values['summary']['checkpoint_network_cycles']=100
        proof=validate_acceptance(**values,expected_cycles=100)
        self.assertEqual((proof['requested_cycles'],proof['observed_cycles']),(100,100))
        payload=guest_command('/opt/bundle','/var/candidate','/opt/config','/opt/initrd','a'*64,'b'*40,100)
        self.assertTrue(payload['arguments']['arg'][1].endswith(' 100'))

    def test_two_cannot_satisfy_100_and_counts_cannot_disagree(self):
        with self.assertRaises(ValueError):validate_acceptance(**fixture(),expected_cycles=100)
        for managed,network in ((100,2),(2,100),(99,100),(100,101)):
            report={'linux_product_candidate':{name:{'completed':True,'cycles':[{}]*count} for name,count in (('managed_checkpoint',managed),('checkpoint_network',network))}}
            with self.subTest(managed=managed,network=network),self.assertRaises(ValueError):validate_cycle_count(report,100)
        values=fixture();values['summary']['checkpoint_network_cycles']=100
        with self.assertRaises(ValueError):validate_acceptance(**values,expected_cycles=2)

    def test_only_explicit_supported_integer_counts(self):
        for count in (True,1,99,101,'100'):
            with self.assertRaises(ValueError):validate_cycle_count({},count)

class NetworkBudgetTests(unittest.TestCase):
    def test_end_to_end_defaults_cover_fixture_and_cleanup(self):
        self.assertEqual(run_budgets(100),dict(fixture=37800,launcher=39600,controller=40200,sampler=40320))
        self.assertEqual(run_budgets(2),dict(fixture=2520,launcher=4320,controller=4920,sampler=5040))
        self.assertEqual(MAX_WITNESS_SAMPLE_ROWS,403201)
        self.assertLess(MAX_SAMPLER_SECONDS,43200)
        self.assertGreaterEqual(MAX_NETWORK_REQUESTS,43200*4+1)
        self.assertLess(388*MAX_NETWORK_REQUESTS,MAX_NETWORK_LEDGER_BYTES)
        from checkpoint_network_two_cycle_launcher import run_budgets as launcher_budget
        self.assertEqual(launcher_budget(100),run_budgets(100))
