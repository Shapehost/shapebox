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
        # Execute the real predicate and its adjacent assignment. A failed
        # managed checkpoint can require the same retention without a helper crash.
        block = next(n.finalbody for n in ast.walk(tree)
                     if isinstance(n, ast.Try) and branch in n.finalbody)
        assignment = block[block.index(branch)-1]
        self.assertIsInstance(assignment, ast.Assign)
        self.assertEqual(ast.unparse(assignment.targets[0]), 'failed_checkpoint')
        code = compile(ast.Module(body=[assignment, branch], type_ignores=[]),
                       'retention-branch', 'exec')
        for helper in (True, False):
            with self.subTest(helper_crash=helper), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                work, report = root/'private-work', root/'report'
                work.mkdir()
                report.mkdir()
                sentinel = work/'trusted-config'
                sentinel.write_text('retained')
                commands, stopped = [], []
                result = {'passed': False}
                if helper:
                    result['helper_crash_process'] = {'stage': 'explicit_recovery'}
                environment = {
                    'options': types.SimpleNamespace(helper_crash_recovery=helper, managed_checkpoint=not helper),
                    'applied': True, 'result': result, 'deferred_cleanup': False,
                    'command': lambda *args: commands.append(args), 'stop': lambda: stopped.append(True),
                    'runtime_fixture': None, 'subprocess': fixture.subprocess, 'report': report,
                    'work': work, 'schema': 'owned_schema', 'time': time, 'started': time.monotonic(),
                    'json': json, 'ident': 'owned', 'print': lambda *args, **kwargs: None,
                }
                with patch.object(fixture.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, b'bounded logs', b'')):
                    exec(code, environment)
                self.assertTrue(environment['deferred_cleanup'])
                self.assertTrue(result['retained_for_recovery'])
                self.assertFalse(result['cleanup_verified'])
                self.assertNotIn('retention_errors', result)
                self.assertEqual(commands, [('systemctl', 'stop', 'shapebox-node.service')])
                self.assertEqual(stopped, [True])
                self.assertEqual(sentinel.read_text(), 'retained')
                self.assertEqual(json.loads((report/'result.json').read_bytes()), result)

    def test_ready_requires_exact_node_scope_and_generation_bound_capability(self):
        qualification={'generation':'g','receipt':{'host_generation':{'runtime_profile_sha256':'shape'}}}
        node={'id':'node','state':'Ready','readiness_scope':'linux_microvm','linux_smoke_current':True,'artifact_policy_approved':True,'capabilities':{'host_generation_sha256':'g','runtime_profiles_generation_sha256':'g','runtime_profiles':['shape']}}
        self.assertTrue(fixture.ready_node({'nodes':[node]},'node',qualification))
        for key,value in (('id','other'),('state','Validating'),('readiness_scope','other'),('artifact_policy_approved',False)):
            bad=dict(node);bad[key]=value
            self.assertFalse(fixture.ready_node({'nodes':[bad]},'node',qualification))
        bad=dict(node,capabilities=dict(node['capabilities'],runtime_profiles_generation_sha256='stale'))
        self.assertFalse(fixture.ready_node({'nodes':[bad]},'node',qualification))
        self.assertFalse(fixture.ready_node({'nodes':[node,node]},'node',qualification))

    def test_start_failure_retains_exact_key_and_bounded_response(self):
        progress={};calls=[]
        def request(path,body):calls.append((path,body));return 409,{'error':'no_capacity','details':'x'*9000}
        with self.assertRaises(RuntimeError):fixture.start_capture(request,'/start','machine',progress)
        self.assertEqual(len(calls),1)
        attempt=progress['cold_start_attempts'][0]
        self.assertEqual(attempt['request_key'],calls[0][1]['key']);self.assertEqual(attempt['http_status'],409)
        self.assertTrue(attempt['response_truncated']);self.assertEqual(len(attempt['response']),8192)

    def test_stop_observation_without_server_completion_is_not_enough(self):
        proofs=[proof('a'*32,{}),proof('c'*32,{})]
        machines=[{'id':'machine1','current_operation_id':'a'*32},{'id':'machine2','current_operation_id':'c'*32}]
        with tempfile.TemporaryDirectory() as temporary:
            directory=Path(temporary)/'runtime-stops';directory.mkdir()
            records=[]
            for index,(machine,p) in enumerate(zip(machines,proofs)):
                operation=machine['current_operation_id'];stop=('e' if index==0 else 'f')*32
                completion={'operation_id':stop,'create_operation_id':operation,'machine_id':machine['id'],'node_id':'node','command_sha256':p['prepared']['command_sha256'],'observed_state':'stopped','compute_released':True,'reservations_held':True,'completed_at':'2026-11-13T12:00:00Z'}
                record={'version':1,'operation_id':operation,'command_sha256':p['prepared']['command_sha256'],'stop_operation_id':stop,'completion':completion}
                path=directory/(operation+'.json');path.write_text(json.dumps(record));path.chmod(0o600);records.append((path,record))
            original=Path.lstat
            def metadata(path):
                st=original(path)
                return types.SimpleNamespace(st_mode=st.st_mode,st_uid=61002,st_nlink=st.st_nlink,st_size=st.st_size)
            with patch.object(Path,'lstat',metadata):
                self.assertEqual(len(fixture.stop_completions(temporary,machines,proofs,'node')),2)
                path,record=records[0];saved=record.pop('completion');path.write_text(json.dumps(record))
                self.assertIsNone(fixture.stop_completions(temporary,machines,proofs,'node'))
                record['completion']=dict(saved,compute_released=False);path.write_text(json.dumps(record))
                with self.assertRaises(RuntimeError):fixture.stop_completions(temporary,machines,proofs,'node')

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
