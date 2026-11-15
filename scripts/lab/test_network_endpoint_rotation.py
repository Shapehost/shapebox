import copy
import hashlib
import hmac
import json
import unittest

from checkpoint_network_terminal import terminal_client
from network_endpoint_rotation import authenticated_journal, FIELDS


def completed_fixture():
    runtime=dict(operation_id='b'*32,command_sha256='c'*64,pid=123,start_ticks=456)
    client=dict(pid=77,start_ticks=88,boot_id='guest-boot',process_started_at='started',sequence=3,receipt=dict(run_id='a'*32,sequence=3))
    command=dict(operation_id='d'*32,start_operation_id='e'*32,start_command_sha256='f'*64,machine_id='1'*32,node_id='node',node_generation_sha256='8'*64,checkpoints=[dict(checkpoint_id='2'*32)])
    cleanup=dict(version=1,command=command,artifacts_removed=True,deleted=dict(scope='persistent_linux_delete',runtime_stopped=True,disks_removed=True,delete_operation_id='d'*32,original_operation_id='e'*32,command_sha256='f'*64))
    cycle=dict(resume_runtime=runtime,machine=dict(id='1'*32,current_operation_id='b'*32,node_id='node',node_generation_sha256='8'*64),checkpoint_id='2'*32)
    network=dict(after=client,network_restore=dict(request=dict(resume_operation_id='b'*32,resume_command_sha256='c'*64,guest_boot_id='guest-boot')))
    report=dict(id='service-split-'+'3'*12,passed=True,cleanup_verified=True,linux_product_candidate=dict(managed_checkpoint=dict(completed=True,stage='complete',source_and_successor_exited=True,artifacts_removed=True,reservations_released=True,cleanup_receipt=cleanup,cycles=[cycle,cycle]),checkpoint_network=dict(run_id='a'*32,completed=True,same_ram_network_process=True,cycles=[network,network])))
    return report


def evidence(report):
    raw=json.dumps(report).encode()
    return raw,dict(completed=True,report_id=report['id'],report_sha256=hashlib.sha256(raw).hexdigest(),requested_cycles=2,observed_cycles=2)


class TerminalTests(unittest.TestCase):
    def test_complete_report_adapter(self):
        proof=terminal_client(*evidence(completed_fixture()))
        self.assertEqual(proof['last_acknowledged_sequence'],3)
        self.assertNotIn('exit_code',proof)
        self.assertEqual(proof['termination_basis'],'exact_final_vmm_exit_and_completed_typed_checkpoint_cleanup')

    def test_failure_or_foreign_cleanup_never_terminal(self):
        for fault in ('exit','holds','machine','binding','cleanup','report_hash','count','failed_report','failed_cleanup','unaccepted'):
            report=completed_fixture(); m=report['linux_product_candidate']['managed_checkpoint']; n=report['linux_product_candidate']['checkpoint_network']
            if fault=='exit':m['source_and_successor_exited']=False
            elif fault=='holds':m['reservations_released']=False
            elif fault=='machine':m['cleanup_receipt']['command']['machine_id']='9'*32
            elif fault=='binding':n['cycles'][-1]['network_restore']['request']['resume_command_sha256']='9'*64
            elif fault=='cleanup':m['cleanup_receipt']['deleted']['runtime_stopped']=False
            if fault=='failed_report':report['passed']=False
            if fault=='failed_cleanup':report['cleanup_verified']=False
            raw,accepted=evidence(report)
            if fault=='unaccepted':accepted['completed']=False
            if fault=='report_hash':accepted['report_sha256']='9'*64
            if fault=='count':accepted['requested_cycles']=100
            with self.subTest(fault=fault),self.assertRaises(ValueError):terminal_client(raw,accepted)

    def test_receipt_wire_identity_is_required(self):
        for value in (dict(RunID='a'*32,Sequence=3),dict(run_id='b'*32,sequence=3),
                      dict(run_id='a'*32,sequence=4),dict(run_id='a'*32,sequence=True),None):
            report=completed_fixture()
            report['linux_product_candidate']['checkpoint_network']['cycles'][-1]['after']['receipt']=value
            with self.subTest(receipt=value),self.assertRaises(ValueError):
                terminal_client(*evidence(report))


class JournalTests(unittest.TestCase):
    def make(self,seq):
        value=dict(lock_device=1,lock_inode=2,version=1,run_id='a'*32,payload_bytes=32768,max_sequence=200000,sequence=seq,payload_sha256='b'*64 if seq else '',response_sha256='c'*64 if seq else '',committed_at='2026-11-15T19:00:00Z' if seq else '0001-01-01T00:00:00Z',mac='')
        secret=b'd'*64+b'\n'; message=b'agents-cloud-lab-network-journal-v1\n'+json.dumps(value,separators=(',',':')).encode()
        value['mac']=hmac.new(bytes.fromhex(secret.decode().strip()),message,hashlib.sha256).hexdigest()
        return value,secret
    def test_actual_go_server_journal_oracle(self):
        from pathlib import Path
        raw=(Path(__file__).parent/'testdata/network-rotation-go-journal.json').read_bytes()
        self.assertEqual(authenticated_journal(raw,b'd'*64+b'\n')['sequence'],1)

    def test_consumed_journal_authentication(self):
        for seq in (0,3,200000):
            value,key=self.make(seq);self.assertEqual(authenticated_journal(json.dumps(value).encode(),key)['sequence'],seq)
        value,key=self.make(3);value['sequence']=4
        with self.assertRaises(RuntimeError):authenticated_journal(json.dumps(value).encode(),key)
        value,key=self.make(3)
        with self.assertRaises(RuntimeError):authenticated_journal(json.dumps(value).encode(),b'e'*64)
        raw=json.dumps(value).encode()[:-1]+b',"sequence":3}'
        with self.assertRaises(RuntimeError):authenticated_journal(raw,key)

if __name__=='__main__':unittest.main()

class PreparationTests(unittest.TestCase):
    def test_local_package_uses_completed_current_run_and_preserves_inputs(self):
        import os
        from pathlib import Path
        import tempfile
        from unittest.mock import patch
        from prepare_network_endpoint_rotation import prepare
        from network_endpoint_transition import make_unit,digest,json_bytes
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);prior=root/'prior';controller=root/'controller';prior.mkdir(mode=0o700);controller.mkdir(mode=0o700)
            binary='/usr/local/lib/ac-net-fixture/releases/'+'b'*64+'/lab-network-endpoint'
            key='/etc/agents-cloud-network-witness/runs/'+'a'*32+'/credential'
            unit=make_unit(b'[Service]\nExecStart=old\n','a'*32,binary,key)
            old=dict(version=1,new_run_id='a'*32,binary_path=binary,binary_sha256='b'*64,credential_path=key,new_credential_sha256='c'*64,new_unit_sha256=digest(unit))
            (prior/'plan.json').write_bytes(json_bytes(old));(prior/'new.service').write_bytes(unit)
            baseline=root/'baseline.json';baseline.write_bytes(json_bytes(dict(machine_id='d'*32)))
            raw,accepted=evidence(completed_fixture());(controller/'lab-result.json').write_bytes(raw);(controller/'acceptance.json').write_bytes(json_bytes(accepted))
            with patch('prepare_network_endpoint_rotation.protected_package_path'):
                result=prepare(prior,controller,baseline,root/'new')
            plan=json.loads((root/'new/plan.json').read_bytes())
            self.assertEqual(plan['old_run_id'],'a'*32);self.assertNotEqual(plan['new_run_id'],'a'*32)
            self.assertEqual(result['plan_sha256'],digest((root/'new/plan.json').read_bytes()))
            self.assertEqual((prior/'new.service').read_bytes(),unit)
            self.assertEqual((root/'new/credential').stat().st_mode&0o777,0o400)
            accepted['completed']=False;(controller/'acceptance.json').write_bytes(json_bytes(accepted))
            with patch('prepare_network_endpoint_rotation.protected_package_path'),self.assertRaises(ValueError):prepare(prior,controller,baseline,root/'refused')
            self.assertFalse((root/'refused').exists())

import os
import sys
from pathlib import Path
import tempfile
from network_endpoint_rotation import RotationHost
from network_endpoint_transition import UNIT,STATE,TRANSITIONS,write_new,json_bytes,digest,make_unit

@unittest.skipUnless(sys.platform=='linux' and os.geteuid()==0,'requires isolated Linux root /run')
class RotationFilesystemTests(unittest.TestCase):
    def fixture(self,root):
        class Fake(RotationHost):
            def __init__(self,root):super().__init__(root,uid=61003,gid=61003);self.active=True;self.calls=[]
            def runtime(self):
                args=self.path(UNIT).read_text().split('ExecStart=',1)[1].splitlines()[0].split()
                return dict(active=self.active,pid=123 if self.active else 0,**(dict(binary_path=args[0],binary_sha256=digest(self.path(args[0]).read_bytes()),start_ticks='1') if self.active else {}))
            def initialize(self,run,seq,key):
                state=self.path(STATE);state.mkdir(parents=True,exist_ok=True,mode=0o700);os.chown(state,self.uid,self.gid)
                (state/'owner.lock').touch(mode=0o600);os.chown(state/'owner.lock',self.uid,self.gid);lock=(state/'owner.lock').stat()
                value,_=JournalTests().make(seq);value.update(run_id=run,lock_device=lock.st_dev,lock_inode=lock.st_ino,mac='')
                message=b'agents-cloud-lab-network-journal-v1\n'+json.dumps(value,separators=(',',':')).encode()
                value['mac']=hmac.new(bytes.fromhex(key.decode().strip()),message,hashlib.sha256).hexdigest()
                write_new(state/'state.json',json_bytes(value));os.chown(state/'state.json',self.uid,self.gid)
            def control(self,action):
                self.calls.append(action)
                if action=='stop':self.active=False
                elif action=='start':
                    self.active=True;args=self.path(UNIT).read_text().split('ExecStart=',1)[1].splitlines()[0].split()
                    self.initialize(args[args.index('--run-id')+1],0,self.path(args[args.index('--credential-file')+1]).read_bytes())
        host=Fake(root);key=b'd'*64+b'\n';newkey=b'e'*64+b'\n';binary=b'pinned';bp='/usr/local/lib/ac-net-fixture/releases/'+digest(binary)+'/lab-network-endpoint';oldcp='/etc/agents-cloud-network-witness/runs/'+'a'*32+'/credential';newcp='/etc/agents-cloud-network-witness/runs/'+'b'*32+'/credential'
        unit=make_unit(b'[Service]\nExecStart=old\nMemoryMax=128M\n','a'*32,bp,oldcp);newunit=make_unit(unit,'b'*32,bp,newcp)
        for path,data,mode in [(UNIT,unit,0o644),(bp,binary,0o755),(oldcp,key,0o600),('/etc/machine-id',b'c'*32+b'\n',0o644)]:
            f=host.path(path);f.parent.mkdir(parents=True,exist_ok=True);write_new(f,data,mode)
        os.chown(host.path(oldcp),host.uid,host.gid);host.initialize('a'*32,3,key)
        package=root/'package';package.mkdir(mode=0o700)
        raw,accepted=evidence(completed_fixture());acceptedraw=json_bytes(accepted);terminalraw=json_bytes(terminal_client(raw,accepted))
        p=dict(version=2,scope='completed_network_run_rotation',machine_id='c'*32,old_run_id='a'*32,new_run_id='b'*32,binary_path=bp,binary_sha256=digest(binary),old_credential_path=oldcp,credential_path=newcp,old_credential_sha256=digest(key),new_credential_sha256=digest(newkey),old_unit_sha256=digest(unit),new_unit_sha256=digest(newunit),report_sha256=digest(raw),acceptance_sha256=digest(acceptedraw),terminal_sha256=digest(terminalraw))
        for name,data in [('lab-result.json',raw),('acceptance.json',acceptedraw),('terminal-client.json',terminalraw),('credential',newkey)]:write_new(package/name,data)
        return host,package,p,terminal_client(raw,accepted)

    def test_consumed_archive_preserves_inodes_and_starts_fresh(self):
        with tempfile.TemporaryDirectory(dir='/run') as tmp:
            h,d,p,t=self.fixture(Path(tmp));before=h.inspect_rotation(p,t);archive=h.rotate(d,p,before)
            self.assertEqual(h.state_for(archive/'old-state',h.path(p['old_credential_path']).read_bytes()),before['state'])
            self.assertEqual(h.state_for(h.path(STATE),h.path(p['credential_path']).read_bytes())['sequence'],0)
            self.assertEqual(h.calls,['stop','daemon-reload','start'])
            with self.assertRaises(RuntimeError):h.rotate(d,p,before)

    def test_new_traffic_after_preflight_refuses_after_stop_without_archive(self):
        with tempfile.TemporaryDirectory(dir='/run') as tmp:
            h,d,p,t=self.fixture(Path(tmp));before=h.inspect_rotation(p,t);control=h.control
            def racing(action):
                control(action)
                if action=='stop':
                    path=h.path(STATE)/'state.json';v=json.loads(path.read_bytes());v['sequence']=4;path.write_bytes(json_bytes(v))
            h.control=racing
            with self.assertRaises(RuntimeError):h.rotate(d,p,before)
            self.assertTrue(h.path(STATE).exists());self.assertEqual(h.calls,['stop'])

    def test_archive_interruption_and_uncertain_start_never_rollback(self):
        for phase in ('archived','start'):
            with tempfile.TemporaryDirectory(dir='/run') as tmp:
                h,d,p,t=self.fixture(Path(tmp));before=h.inspect_rotation(p,t);original=h.phase;control=h.control
                def injected(path,value):
                    if phase==value['phase']:raise RuntimeError('interrupted')
                    original(path,value)
                def uncertain(action):
                    control(action)
                    if phase==action:raise RuntimeError('lost response')
                h.phase=injected;h.control=uncertain
                with self.assertRaises(RuntimeError):h.rotate(d,p,before)
                archive=h.path(TRANSITIONS)/('rotation-'+p['new_run_id'])
                self.assertEqual(h.state_for(archive/'old-state',h.path(p['old_credential_path']).read_bytes()),before['state'])
                self.assertNotIn('rollback',h.calls)
                if phase=='start':self.assertTrue(h.active)

    def test_changed_evidence_and_unknown_state_refuse_before_service(self):
        for fault in ('evidence','extra-file'):
            with tempfile.TemporaryDirectory(dir='/run') as tmp:
                h,d,p,t=self.fixture(Path(tmp));before=h.inspect_rotation(p,t)
                if fault=='evidence':(d/'terminal-client.json').write_bytes(b'{}')
                else:(h.path(STATE)/'foreign').write_bytes(b'held')
                with self.assertRaises(RuntimeError):h.rotate(d,p,before)
                self.assertEqual(h.calls,[])
