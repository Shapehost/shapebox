import ast
import contextlib
import tempfile
import types
import json
import subprocess
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import helper_crash_fixture as fixture


def stat_line(pid,ticks):
    return str(pid)+' (helper ) tricky) S '+'0 '*18+str(ticks)+' 0'


def proof(operation,helper):
    return {'prepared':{'operation_id':operation,'command_sha256':'b'*64,'profile_sha256':'c'*64,'helper':helper},'prepared_sha256':'d'*64,'launched':{'process':{'pid':400+int(operation[0],16),'start_ticks':99}}}


def receipt(proof,recovery):
    p=proof['prepared']
    return {'version':1,'scope':'persistent_linux_recovery','operation_id':p['operation_id'],'command_sha256':p['command_sha256'],'profile_sha256':p['profile_sha256'],'prepared_sha256':proof['prepared_sha256'],'recovery_id':recovery,'cause':'helper_owner_lost','cleanup_verified':True,'disks_preserved':True,'status':{'state':'stopped','operation_id':p['operation_id'],'command_sha256':p['command_sha256'],'evidence':{'cleanup_verified':True}}}


class HelperCrashTests(unittest.TestCase):
    def test_process_identity_uses_final_comm_boundary(self):
        self.assertEqual(fixture.process_identity(stat_line(123,456)),{'pid':123,'start_ticks':456})
        self.assertNotEqual(fixture.process_identity(stat_line(123,456)),fixture.process_identity(stat_line(123,457)))
        for invalid in ('1 (init) S '+'0 '*18+'3','123 (bad) S 0','123 x S '+'0 '*18+'3'):
            with self.assertRaises((RuntimeError,ValueError)):fixture.process_identity(invalid)

    def test_receipt_binding_and_preservation_required(self):
        p=proof('a'*32,{'pid':123,'start_ticks':5});r=receipt(p,'e'*32)
        fixture.receipt_valid(r,p,'e'*32)
        for key,bad in (('operation_id','f'*32),('prepared_sha256','0'*64),('cleanup_verified',False),('disks_preserved',False),('recovery_id','f'*32)):
            changed=dict(r);changed[key]=bad
            with self.assertRaises(RuntimeError):fixture.receipt_valid(changed,p,'e'*32)

    def test_failed_attempt_retains_recovery_context_before_cleanup(self):
        source=Path(__file__).with_name('service_split_smoke.py').read_text()
        tree=ast.parse(source)
        branch=next(node for node in ast.walk(tree) if isinstance(node,ast.If) and isinstance(node.test,ast.BoolOp) and 'options.helper_crash_recovery' in ast.unparse(node.test) and 'helper_crash_process' in ast.unparse(node.test))
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);work=root/'private-work';work.mkdir();report=root/'report';report.mkdir()
            sentinel=work/'trusted-config';sentinel.write_text('retained')
            commands=[];stopped=[]
            result={'passed':False,'helper_crash_process':{'stage':'explicit_recovery'}}
            environment={'options':types.SimpleNamespace(helper_crash_recovery=True),'result':result,'deferred_cleanup':False,'command':lambda *args:commands.append(args),'stop':lambda:stopped.append(True),'runtime_fixture':None,'subprocess':fixture.subprocess,'report':report,'work':work,'schema':'owned_schema','time':time,'started':time.monotonic(),'json':json,'ident':'owned','print':lambda *args,**kwargs:None}
            with patch.object(fixture.subprocess,'run',return_value=subprocess.CompletedProcess([],0,b'bounded logs',b'')):
                exec(compile(ast.Module(body=[branch],type_ignores=[]),'retention-branch','exec'),environment)
            self.assertTrue(environment['deferred_cleanup']);self.assertTrue(result['retained_for_recovery']);self.assertFalse(result['cleanup_verified'])
            self.assertEqual(commands,[('systemctl','stop','agents-cloud-node.service')]);self.assertEqual(stopped,[True])
            self.assertTrue(sentinel.exists());self.assertTrue((report/'result.json').exists())

    def mocked_recovery(self,changed_before_signal=False,failed_recovery=False):
        old={'pid':123,'start_ticks':45};new={'pid':124,'start_ticks':46}
        proofs=[proof('a'*32,old),proof('c'*32,old)]
        state={'NRestarts':'2','ExecMainCode':'0','ExecMainStatus':'0'}
        killed=dict(state,ExecMainCode='2',ExecMainStatus='9');after=dict(state,NRestarts='3')
        ids=['e'*32,'f'*32];calls=[]
        def run(args,**kwargs):
            if args[:2]==['systemctl','is-active']:return subprocess.CompletedProcess(args,3,'inactive\n','')
            calls.append(args)
            operation=args[args.index('--operation')+1];command=args[args.index('--command-sha')+1];recovery=args[args.index('--recovery-id')+1]
            if len(calls)==1 or command=='0'*64 or failed_recovery:return subprocess.CompletedProcess(args,1,b'',b'recovery refused')
            p=next(p for p in proofs if p['prepared']['operation_id']==operation)
            return subprocess.CompletedProcess(args,0,json.dumps(receipt(p,recovery)).encode(),b'')
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.object(fixture,'inspect_unit',side_effect=[state,state,killed,after]))
            stack.enter_context(patch.object(fixture,'verify_owned',side_effect=[old,new if changed_before_signal else old,new]))
            stack.enter_context(patch.object(fixture,'alive',side_effect=[True,True,False,False,False,True]))
            stack.enter_context(patch.object(fixture,'verify_disks'))
            stack.enter_context(patch.object(fixture.subprocess,'run',side_effect=run))
            stack.enter_context(patch.object(fixture.secrets,'token_hex',side_effect=ids))
            stack.enter_context(patch.object(Path,'read_bytes',return_value=b'unchanged'))
            stack.enter_context(patch.object(Path,'read_text',return_value=stat_line(999,42)))
            stack.enter_context(patch.object(Path,'is_socket',return_value=True))
            stack.enter_context(patch.object(fixture.os,'pidfd_open',return_value=88,create=True))
            stack.enter_context(patch.object(fixture.os,'close'))
            signal=stack.enter_context(patch.object(fixture.signal,'pidfd_send_signal',create=True))
            stack.enter_context(patch.object(fixture.select,'select',side_effect=[([],[],[]),([88],[],[])]))
            progress={}
            if changed_before_signal or failed_recovery:
                with self.assertRaises(RuntimeError):fixture.recover(workspace='/owned',proofs=proofs,expected_executable='/owned/agent',gateway_pid=999,vmctl='/owned/vmctl',progress=progress,parent_deadline=time.monotonic()+600)
            else:
                fixture.recover(workspace='/owned',proofs=proofs,expected_executable='/owned/agent',gateway_pid=999,vmctl='/owned/vmctl',progress=progress,parent_deadline=time.monotonic()+600)
            self.assertEqual(signal.call_count,0 if changed_before_signal else 1)
            if not changed_before_signal:signal.assert_called_once_with(88,fixture.signal.SIGKILL)
            return progress,calls

    def test_exact_helper_kill_once_and_two_recovery_replays(self):
        progress,calls=self.mocked_recovery()
        self.assertTrue(progress['resources_recovered']);self.assertEqual(len(progress['recoveries']),2)
        self.assertEqual(len(calls),7)
        self.assertEqual(calls[2],calls[3]);self.assertEqual(calls[5],calls[6])

    def test_identity_change_prevents_signal(self):
        progress,calls=self.mocked_recovery(changed_before_signal=True)
        self.assertEqual(len(calls),1);self.assertFalse(progress['completed'])

    def test_refused_recovery_is_not_automatically_retried(self):
        progress,calls=self.mocked_recovery(failed_recovery=True)
        self.assertEqual(len(calls),3);self.assertFalse(progress['completed'])
        self.assertEqual(progress['recoveries'],[])


if __name__=='__main__':unittest.main()
