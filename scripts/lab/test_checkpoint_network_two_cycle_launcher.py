import ast
import base64
import json
from pathlib import Path
import tempfile
import unittest
from checkpoint_network_two_cycle_launcher import GUEST,PARENT,guest_command,observe

class LauncherTests(unittest.TestCase):
    def test_exact_two_cycles_and_explicit_paths(self):
        value=guest_command('/opt/new-bundle','/var/new-candidate','/opt/private/config.json','/opt/initrd','a'*64)
        self.assertEqual(value['execute'],'guest-exec')
        self.assertIn("'2'",value['arguments']['arg'][1])
        self.assertNotIn('agents-cloud-io-reliability-state',value['arguments']['arg'][1])
        ast.parse(GUEST);ast.parse(PARENT)
        with self.assertRaises(ValueError):guest_command('/opt/../old','/var/new','/opt/config','/opt/initrd','a'*64)

    def test_terminal_summary_only_after_actual_exit(self):
        summary=dict(id='service-split-'+'a'*12,passed=True,cleanup_verified=True)
        rows=iter([{'exited':False},{'exited':True,'exitcode':0,'out-data':base64.b64encode(json.dumps(summary).encode()).decode()}])
        with tempfile.TemporaryDirectory() as d:
            result=observe(lambda value:next(rows),{'pid':42},Path(d),10,sleep=lambda n:None)
            self.assertEqual(result,summary)
            self.assertTrue((Path(d)/'terminal.json').exists())

    def test_failure_truncation_and_live_timeout_do_not_report_success(self):
        for result in ({'exited':True,'exitcode':7},{'exited':True,'exitcode':0,'out-truncated':True}):
            with tempfile.TemporaryDirectory() as d,self.assertRaises(ValueError):observe(lambda value:result,{'pid':42},Path(d),10)
        times=iter([0,0,11])
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(TimeoutError):observe(lambda value:{'exited':False},{'pid':42},Path(d),10,sleep=lambda n:None,monotonic=lambda:next(times))
            self.assertFalse((Path(d)/'terminal.json').exists())
