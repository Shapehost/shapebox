import json
import os
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import patch

from checkpoint_exec_budget import HelperExecBudget,count_intents,request_name

class BudgetTests(unittest.TestCase):
    def setup_owners(self,root):
        primary={'id':'a'*32,'operation_id':'b'*32,'generation':1}
        peer={'id':'c'*32,'operation_id':'d'*32,'generation':1}
        for item in (primary,peer):(root/item['operation_id']/'guest-exec').mkdir(parents=True,mode=0o700)
        return primary,peer

    def intent(self,directory,index):
        identifier='%032x'%index;path=directory/(identifier+'.intent.json')
        path.write_text(json.dumps(dict(version=1,exec_id=identifier,command_sha256='e'*64)))
        path.chmod(0o600)

    def test_100_cycle_reservation_uses_actual_stable_owner_counts(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);primary,peer=self.setup_owners(root);directory=root/primary['operation_id']/'guest-exec'
            self.intent(directory,1);progress={}
            budget=HelperExecBudget(root,primary,peer,100,progress,uid=os.getuid())
            self.assertEqual(progress['owners'][primary['id']]['initial_intents'],1)
            self.assertEqual(progress['owners'][primary['id']]['reserved_additional'],832)
            self.assertEqual(progress['owners'][peer['id']]['reserved_additional'],432)
            before=budget.before(primary['id']);self.intent(directory,2)
            primary['generation']=78 # Owner identity cannot change with generation.
            budget.after(primary['id'],before)
            self.assertEqual(progress['owners'][primary['id']]['owner'],'b'*32)
            self.assertEqual(progress['owners'][primary['id']]['observed_intents'],2)
            self.assertEqual(progress['owners'][primary['id']]['remaining_helper'],1022)

    def test_insufficient_owner_capacity_refused_before_work(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);primary,peer=self.setup_owners(root)
            for index in range(193):self.intent(root/primary['operation_id']/'guest-exec',index)
            with self.assertRaisesRegex(RuntimeError,'Insufficient'):HelperExecBudget(root,primary,peer,100,{},uid=os.getuid())

    def test_unexpected_growth_replay_or_foreign_owner_refused(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);primary,peer=self.setup_owners(root);directory=root/primary['operation_id']/'guest-exec'
            budget=HelperExecBudget(root,primary,peer,2,{},uid=os.getuid())
            with self.assertRaises(RuntimeError):budget.before('f'*32)
            before=budget.before(primary['id'])
            with self.assertRaises(RuntimeError):budget.after(primary['id'],before) # no new intent
            self.intent(directory,1);self.intent(directory,2)
            with self.assertRaises(RuntimeError):budget.after(primary['id'],before)
            with self.assertRaises(RuntimeError):budget.before(primary['id'])

    def test_symlink_and_unbound_intents_refused(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);primary,peer=self.setup_owners(root);directory=root/primary['operation_id']/'guest-exec'
            self.intent(directory,1);path=directory/('%032x.intent.json'%1)
            path.write_text('{}')
            with self.assertRaises(RuntimeError):count_intents(directory,uid=os.getuid())
            path.unlink();path.symlink_to('/dev/null')
            with self.assertRaises(RuntimeError):count_intents(directory,uid=os.getuid())

    def test_expiring_identity_is_generated_once_with_expected_shape(self):
        with patch('checkpoint_exec_budget.time.time',return_value=1800000000),patch('checkpoint_exec_budget.secrets.token_hex',return_value='a'*32):
            self.assertEqual(request_name(),'exec-v2-1800000000-'+'a'*32)
        self.assertTrue(re.fullmatch('exec-v2-[0-9]{10}-[0-9a-f]{32}',request_name()))

if __name__=='__main__':unittest.main()

class FixtureWiringTests(unittest.TestCase):
    def test_only_disk_mode_uses_one_stable_expiring_name_and_budget(self):
        import ast
        import base64
        import secrets
        import subprocess
        import time
        from types import SimpleNamespace
        source=ast.parse((Path(__file__).parent/'linux_product_fixture.py').read_text())
        execute=next(node for node in ast.walk(source) if isinstance(node,ast.FunctionDef) and node.name=='execute')
        compiled=compile(ast.Module(body=[execute],type_ignores=[]),'fixture-execute','exec')
        for enabled in (False,True):
            calls=[];checks=[];mid='a'*32
            budget=SimpleNamespace(before=lambda machine:checks.append(('before',machine)) or 7,after=lambda machine,before:checks.append(('after',machine,before))) if enabled else None
            def run(argv,**kwargs):
                calls.append(argv)
                return SimpleNamespace(returncode=0,stdout=json.dumps(dict(id='e'*32,machine_id=mid,status='completed',result=dict(exit_code=0,timed_out=False,stdout=base64.b64encode(b'ok').decode()))).encode())
            def check(ok,message):
                if not ok:raise RuntimeError(message)
            progress={'exec_attempts':[]}
            scope=dict(mid=mid,deadline=time.monotonic()+1000,check=check,checkpoint_io_reliability=enabled,helper_exec_budget=budget,secrets=secrets,time=time,json=json,subprocess=SimpleNamespace(run=run),vmctl=Path('/fixture/vmctl'),common=[],project='p',progress=progress,exec_ids=[],base64=base64)
            exec(compiled,scope)
            def fresh_identity():
                self.assertEqual(checks,[('before',mid)] if enabled else [])
                return 'exec-v2-1800000000-'+'f'*32
            with patch('checkpoint_exec_budget.request_name',side_effect=fresh_identity) as identity:
                self.assertEqual(scope['execute'](['/bin/true']),'ok')
                self.assertEqual(identity.call_count,1 if enabled else 0)
            sent=calls[0][calls[0].index('--request')+1]
            self.assertEqual(sent,progress['exec_attempts'][0]['request_key'])
            self.assertTrue(sent.startswith('exec-v2-' if enabled else 'candidate-'))
            self.assertEqual(checks,[('before',mid),('after',mid,7)] if enabled else [])
