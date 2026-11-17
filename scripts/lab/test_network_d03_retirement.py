import copy
from datetime import datetime,timezone,timedelta
import json
import unittest
from unittest.mock import patch
import plan_network_d03_retirement as p

class D03Tests(unittest.TestCase):
    def fixture(self):
        now=datetime(2026,11,17,13,tzinfo=timezone.utc)
        r=json.dumps(dict(id=p.REPORT,passed=False,cleanup_verified=False,retained_for_recovery=True,plan_sha256='a'*64,linux_product_candidate=dict(checkpoint_network=dict(run_id=p.RUN)))).encode()
        proof=dict(version=1,scope='failed_d03_typed_receipts',**p.PINS,cleanup_operation_id='b'*32,peer_delete_operation_id='c'*32,cleanup_completed_at=now.isoformat(),peer_deleted_at=now.isoformat(),**{k:'d'*64 for k in ('cleanup_sha256','recovery_sha256','disposal_sha256','peer_delete_sha256')})
        cp=dict(observation_sha256='e'*64,primary_deleted=True,peer_deleted=True,remaining_machine_holds=0,remaining_checkpoint_holds=0,**{k:proof[k] for k in ('cleanup_operation_id','cleanup_sha256','peer_delete_operation_id','peer_delete_sha256')})
        a=dict(observation_sha256='f'*64,installation_plan_sha256='a'*64,controller_qga_pid=4268,**{k:True for k in p.ABSENCE})
        t=dict(version=1,scope=p.SCOPE,run_id=p.RUN,report_sha256=p.digest(r),vm_uuid=p.VM,vm_boot_id=p.BOOT,observed_at=now.isoformat(),typed_receipts=proof,receipt_input_sha256='1'*64,validator_sha256='2'*64,cp_acceptance=cp,absence=a)
        e=dict(version=1,scope='failed_endpoint_readonly_observation',observed_at=now.isoformat(),run_id=p.RUN,machine_id=p.MACHINE,binary_sha256=p.ENDPOINT_BINARY,unit_sha256=p.ENDPOINT_UNIT,journal_sha256='3'*64,sequence=8249,payload_bytes=32768,max_sequence=200000,journal_authenticated=True,lock_binding_verified=True,state_entries=['owner.lock','state.json'],service_active=True,service_pid=45134,service_start_ticks=15902706,credential_path='/etc/agents-cloud-network-witness/runs/'+p.RUN+'/credential')
        return r,t,e,now
    def plan(self,r,t,e,now):
        with patch.object(p,'REPORT_SHA',p.digest(r)):
            return p.plan(r,json.dumps(t).encode(),json.dumps(e).encode(),now)
    def test_failed_report_preserved_and_no_fresh_identity(self):
        args=self.fixture();r=self.plan(*args)
        self.assertFalse(r['execution_allowed']);self.assertFalse(r['original_run_passed']);self.assertIsNone(r['new_run_id']);self.assertEqual(r['recorded_cycles'],12)
    def test_each_remaining_resource_and_hold_blocks_retirement(self):
        for k in p.ABSENCE:
            r,t,e,n=self.fixture();t['absence'][k]=False
            with self.subTest(k=k),self.assertRaises(ValueError):self.plan(r,t,e,n)
        for k in ('remaining_machine_holds','remaining_checkpoint_holds'):
            for v in (1,False):
                r,t,e,n=self.fixture();t['cp_acceptance'][k]=v
                with self.subTest(k=k,v=v),self.assertRaises(ValueError):self.plan(r,t,e,n)
    def test_exact_receipt_endpoint_boot_and_freshness(self):
        for change in ('receipt','boot','stale','sequence','machine','unit','future','extra'):
            r,t,e,n=self.fixture()
            if change=='receipt':t['cp_acceptance']['cleanup_sha256']='9'*64
            if change=='boot':t['vm_boot_id']='other'
            if change=='stale':t['observed_at']=(n-timedelta(minutes=6)).isoformat()
            if change=='sequence':e['sequence']=8248
            if change=='machine':e['machine_id']='9'*32
            if change=='unit':e['unit_sha256']='9'*64
            if change=='future':t['typed_receipts']['cleanup_completed_at']=(n+timedelta(seconds=1)).isoformat()
            if change=='extra':t['credential']='forbidden'
            with self.subTest(change=change),self.assertRaises(ValueError):self.plan(r,t,e,n)
    def test_real_report_pin_not_replaceable(self):
        r,t,e,n=self.fixture()
        with self.assertRaises(ValueError):p.plan(r,json.dumps(t).encode(),json.dumps(e).encode(),n)
if __name__=='__main__':unittest.main()

class HistoryTests(unittest.TestCase):
    def fixture(self):
        import archive_network_d03_witness as a
        pins=copy.deepcopy(a.history_pins());entries={};documents={}
        for pin in pins:
            n=pin['name'];entries[n]=dict(device=pin['device'],inode=pin['inode'],mode=0o700,directory=True)
            values={'phase.json':{'phase':'archived'},'plan.json':{},'baseline.json':{}}
            if n=='rotation-'+p.RUN:
                values={'phase.json':dict(phase='active',state=dict(run_id=p.RUN,sequence=0)), 'plan.json':dict(new_run_id=p.RUN,old_run_id='4'*32,machine_id=p.MACHINE,new_unit_sha256=p.ENDPOINT_UNIT),'baseline.json':dict(state=dict(sequence=1045,run_id='4'*32))}
            documents[n]={k:json.dumps(v).encode() for k,v in values.items()}
            pin['files']={k:dict(size=len(v),sha256=p.digest(v)) for k,v in documents[n].items()}
        return entries,documents,pins
    def test_exact_history_and_rotation_link(self):
        import archive_network_d03_witness as a
        args=self.fixture();a.validate_history(*args)
        for mode in ('extra','inode','changed','missing'):
            entries,docs,pins=self.fixture()
            if mode=='extra':entries['pending']={}
            if mode=='inode':entries[next(iter(entries))]['inode']+=1
            if mode=='changed':docs[next(iter(docs))]['phase.json']+=b' '
            if mode=='missing':entries.pop(next(iter(entries)))
            with self.subTest(mode=mode),self.assertRaises(RuntimeError):a.validate_history(entries,docs,pins)
