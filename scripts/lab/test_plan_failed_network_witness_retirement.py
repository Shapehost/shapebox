import copy
from datetime import datetime,timezone,timedelta
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import plan_failed_network_witness_retirement as planner


class FailedRetirementPlanTests(unittest.TestCase):
    def fixture(self):
        now=datetime(2026,11,15,23,0,tzinfo=timezone.utc)
        owners=[dict(operation_id=x*32,prepared=dict(boot_id='original-boot'),launched=dict(operation_id=x*32,process=dict(pid=100+i,start_ticks=200+i))) for i,x in enumerate(('a','b'))]
        report=dict(id=planner.REPORT,passed=False,linux_product_candidate=dict(checkpoint_network=dict(run_id=planner.RUN),runtime_ownership=owners))
        raw=json.dumps(report).encode();digest=planner.digest(raw)
        terminal=dict(version=1,scope='failed_network_clients_terminal',report_sha256=digest,run_id=planner.RUN,vm_uuid=planner.VM,vm_boot_id='original-boot',observed_at=now.isoformat(),controller_qga_pid=65615,controller_exited=True,node_helper_inactive=True,checkpoints_quarantined_or_absent=True,owners=[dict(operation_id=o['operation_id'],**o['launched']['process'],exact_vmm_absent=True,owned_cgroup_empty=True,client_contained_in_vmm=True) for o in owners])
        endpoint=dict(version=1,scope='failed_endpoint_readonly_observation',observed_at=now.isoformat(),run_id=planner.RUN,machine_id='c'*32,binary_sha256=planner.ENDPOINT_BINARY,unit_sha256='d'*64,journal_sha256='e'*64,sequence=141,payload_bytes=32768,max_sequence=200000,journal_authenticated=True,lock_binding_verified=True,state_entries=['owner.lock','state.json'],service_active=True,service_pid=5166,service_start_ticks=789,credential_path='/etc/agents-cloud-network-witness/runs/'+planner.RUN+'/credential')
        return raw,terminal,endpoint,now

    def execute(self,raw,t,e,now):
        with patch.object(planner,'REPORT_SHA',planner.digest(raw)):
            return planner.plan(raw,json.dumps(t).encode(),json.dumps(e).encode(),now)

    def test_valid_failure_plan_never_authorizes_or_allocates(self):
        values=self.fixture();result=self.execute(*values)
        self.assertFalse(result['execution_allowed']);self.assertFalse(result['original_run_passed'])
        self.assertIsNone(result['new_run_id']);self.assertFalse(result['credential_generated'])
        self.assertIn('fsync_archived_phase_before_generating_any_fresh_id_or_key',result['steps'])
        self.assertNotIn('credential_sha256',json.dumps(result))

    def test_missing_or_uncertain_client_proof_refused(self):
        for key in ('controller_exited','node_helper_inactive','checkpoints_quarantined_or_absent'):
            raw,t,e,now=self.fixture();t[key]=False
            with self.subTest(key=key),self.assertRaises(ValueError):self.execute(raw,t,e,now)
        for key in ('exact_vmm_absent','owned_cgroup_empty','client_contained_in_vmm','pid','start_ticks','operation_id'):
            raw,t,e,now=self.fixture();t['owners'][0][key]=False if type(t['owners'][0][key]) is bool else ('f'*32 if key=='operation_id' else 999)
            with self.subTest(key=key),self.assertRaises(ValueError):self.execute(raw,t,e,now)
        for change in ('duplicate','missing','boot','qga','vm'):
            raw,t,e,now=self.fixture()
            if change=='duplicate':t['owners'][1]=copy.deepcopy(t['owners'][0])
            if change=='missing':t['owners'].pop()
            if change=='boot':t['vm_boot_id']='new-boot'
            if change=='qga':t['controller_qga_pid']=1
            if change=='vm':t['vm_uuid']='other'
            with self.subTest(change=change),self.assertRaises(ValueError):self.execute(raw,t,e,now)

    def test_stale_journal_identity_and_secret_fields_refused(self):
        for key,value in [('sequence',0),('sequence',True),('sequence',200001),('run_id','f'*32),('binary_sha256','f'*64),('journal_authenticated',False),('lock_binding_verified',False),('state_entries',['owner.lock','state.json','state.next']),('credential_path','/other/credential'),('service_pid',0),('service_active',False),('payload_bytes',1),('max_sequence',100000),('credential','never-copy-a-secret')]:
            raw,t,e,now=self.fixture();e[key]=value
            with self.subTest(key=key,value=value),self.assertRaises(ValueError):self.execute(raw,t,e,now)
        for where in ('terminal','endpoint'):
            raw,t,e,now=self.fixture();(t if where=='terminal' else e)['observed_at']=(now-timedelta(minutes=6)).isoformat()
            with self.subTest(where=where),self.assertRaises(ValueError):self.execute(raw,t,e,now)

    def test_failed_report_exact_hash_and_unique_json_required(self):
        raw,t,e,now=self.fixture()
        with self.assertRaises(ValueError):planner.plan(raw,json.dumps(t).encode(),json.dumps(e).encode(),now)
        changed=json.loads(raw);changed['passed']=True;changedraw=json.dumps(changed).encode();t['report_sha256']=planner.digest(changedraw)
        with self.assertRaises(ValueError):self.execute(changedraw,t,e,now)
        raw,t,e,now=self.fixture()
        with patch.object(planner,'REPORT_SHA',planner.digest(raw)),self.assertRaises(RuntimeError):
            planner.plan(raw,b'{"version":1,"version":1}',json.dumps(e).encode(),now)

    def test_private_inputs_reject_links_permissions_and_bounds(self):
        with tempfile.TemporaryDirectory() as root:
            p=Path(root)/'receipt';p.write_bytes(b'{}');p.chmod(0o600)
            self.assertEqual(planner.private_input(p,2),b'{}')
            with self.assertRaises(RuntimeError):planner.private_input(p,1)
            link=Path(root)/'link';link.symlink_to(p)
            with self.assertRaises((ValueError,OSError)):planner.private_input(link,2)
            p.chmod(0o644)
            with self.assertRaises(ValueError):planner.private_input(p,2)
            p.chmod(0o600);os.link(p,Path(root)/'hardlink')
            with self.assertRaises(ValueError):planner.private_input(p,2)


if __name__=='__main__':unittest.main()
