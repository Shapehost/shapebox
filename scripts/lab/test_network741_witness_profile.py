import copy
from contextlib import ExitStack
from datetime import datetime,timezone,timedelta
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import plan_network741_witness_retirement as profile
import plan_failed_network_witness_retirement as legacy
import archive_failed_network_witness as archive
import activate_fresh_failed_witness as fresh
import completed_rotation_fresh_adapter as adapter
import prepare_network_endpoint_rotation as rotation
from network_endpoint_transition import json_bytes,digest,STATE
from test_plan_failed_network_witness_retirement import FailedRetirementPlanTests
from test_archive_failed_network_witness import ArchiveTests
from test_activate_fresh_failed_witness import FreshTests
from test_completed_rotation_fresh_adapter import AdapterTests


def selected():
    stack=ExitStack()
    stack.enter_context(patch.object(archive,'planner',profile))
    stack.enter_context(patch.object(fresh,'planner',profile))
    stack.enter_context(patch.object(archive.FailedArchiveHost,'planner',profile))
    stack.enter_context(patch.object(archive,'CREDENTIAL','/etc/agents-cloud-network-witness/runs/'+profile.RUN+'/credential'))
    return stack


def evidence():
    raw,t,e,_=FailedRetirementPlanTests().fixture();report=json.loads(raw)
    report.update(id=profile.REPORT,retained_for_recovery=True,cleanup_verified=False)
    report['linux_product_candidate']['checkpoint_network']['run_id']=profile.RUN
    raw=json_bytes(report);now=datetime.now(timezone.utc)
    t.update(report_sha256=digest(raw),run_id=profile.RUN,controller_qga_pid=profile.QGA,observed_at=now.isoformat(),retired_runtime_root='/var/lib/agents-cloud/runs/managed-'+profile.REPORT+'/runtime',recovery_services_stopped=True,recovery_observation_sha256='d'*64)
    t['retained_source_containment']=dict(checkpoint_id=profile.CHECKPOINT,manifest_sha256=profile.MANIFEST,mechanism='quarantined_installation',restart_unavailable=True,source_files_preserved=True,holds_preserved=True,observation_sha256='c'*64)
    t['partial_resume']=dict(operation_id=profile.RESUME,command_sha256=profile.RESUME_COMMAND,exact_process_lineage_absent=True,owned_cgroup_empty=True,namespace_absent=True,retired_receipt_sha256='b'*64)
    e.update(run_id=profile.RUN,unit_sha256=profile.ENDPOINT_UNIT,sequence=310,observed_at=now.isoformat(),credential_path='/etc/agents-cloud-network-witness/runs/'+profile.RUN+'/credential')
    return raw,t,e,now


class ProfileTests(unittest.TestCase):
    def test_plan_is_only_dry_run_and_legacy_rejects_741(self):
        raw,t,e,now=evidence()
        with patch.object(profile,'REPORT_SHA',digest(raw)):
            p=profile.plan(raw,json_bytes(t),json_bytes(e),now)
        self.assertFalse(p['execution_allowed']);self.assertIsNone(p['new_run_id']);self.assertEqual(p['old_run_id'],profile.RUN)
        with self.assertRaises(ValueError):legacy.plan(raw,json_bytes(t),json_bytes(e),now)

    def test_missing_containment_and_substituted_resume_refused(self):
        for fault in ('retryable','missing','files','holds','checkpoint','manifest','resume','command','process','namespace','services','qga','old_unit','sequence_rollback','stale','secret'):
            raw,t,e,now=evidence();c=t['retained_source_containment'];r=t['partial_resume']
            if fault=='retryable':c['restart_unavailable']=False
            if fault=='missing':del t['retained_source_containment']
            if fault=='files':c['source_files_preserved']=False
            if fault=='holds':c['holds_preserved']=False
            if fault=='checkpoint':c['checkpoint_id']='0'*32
            if fault=='manifest':c['manifest_sha256']='0'*64
            if fault=='resume':r['operation_id']='0'*32
            if fault=='command':r['command_sha256']='0'*64
            if fault=='process':r['exact_process_lineage_absent']=False
            if fault=='namespace':r['namespace_absent']=False
            if fault=='services':t['recovery_services_stopped']=False
            if fault=='qga':t['controller_qga_pid']=65615
            if fault=='sequence_rollback':e['sequence']=309
            if fault=='old_unit':e['unit_sha256']=legacy.ENDPOINT_UNIT
            if fault=='stale':t['observed_at']=(now-timedelta(seconds=301)).isoformat()
            if fault=='secret':t['credential']='secret'
            with self.subTest(fault=fault),patch.object(profile,'REPORT_SHA',digest(raw)),self.assertRaises(ValueError):profile.plan(raw,json_bytes(t),json_bytes(e),now)

    def test_offline_domain_allows_bound_config_only_with_exact_full_proof(self):
        raw,t,e,now=evidence();c=t['retained_source_containment'];c['mechanism']='offline_isolated_vm'
        c['offline_domain']=dict(name='agents-cloud-m0-01',uuid=profile.VM,state='shut off',autostart=False,managed_save_absent=True,parent_qemu_pid=1234,parent_qemu_start_ticks=5678,exact_parent_qemu_lineage_absent=True,observation_sha256='a'*64)
        for service in t['services']:service['retired_installation_unbound']=False
        with patch.object(profile,'REPORT_SHA',digest(raw)):
            self.assertFalse(profile.plan(raw,json_bytes(t),json_bytes(e),now)['execution_allowed'])
            for field,value in [('name','agents-cloud-m0-02'),('uuid','other'),('state','running'),('autostart',True),('managed_save_absent',False),('parent_qemu_pid',0),('parent_qemu_start_ticks',False),('exact_parent_qemu_lineage_absent',False),('observation_sha256','bad')]:
                bad=copy.deepcopy(t);bad['retained_source_containment']['offline_domain'][field]=value
                with self.subTest(field=field),self.assertRaises(ValueError):profile.plan(raw,json_bytes(bad),json_bytes(e),now)
            del c['offline_domain']
            with self.assertRaises(ValueError):profile.plan(raw,json_bytes(t),json_bytes(e),now)
            c['mechanism']='quarantined_installation'
            with self.assertRaises(ValueError):profile.plan(raw,json_bytes(t),json_bytes(e),now)

    def test_prepare_activation_containment_must_be_fresh_and_same_scope(self):
        raw,t,e,now=evidence()
        with patch.object(profile,'REPORT_SHA',digest(raw)):
            profile.continuing_containment(raw,json_bytes(t),json_bytes(t))
            for fault in ('stale','scope','missing','revived'):
                changed=copy.deepcopy(t)
                if fault=='stale':changed['observed_at']=(now-timedelta(seconds=301)).isoformat()
                if fault=='scope':changed['run_id']=legacy.RUN
                if fault=='missing':del changed['partial_resume']
                if fault=='revived':changed['retained_source_containment']['restart_unavailable']=False
                with self.subTest(fault=fault),self.assertRaises(ValueError):profile.continuing_containment(raw,json_bytes(t),json_bytes(changed))

    def test_archive_preserves_741_state_and_original_history(self):
        with selected(),tempfile.TemporaryDirectory() as d:
            helper=ArchiveTests();host,p,key=helper.fixture(Path(d));before=(host.path(STATE)/'state.json').read_bytes()
            with helper.protections(p),patch.object(host,'no_pending_transition'),patch.object(profile,'MIN_SEQUENCE',141):result=host.archive(p,b'report',b'terminal',b'endpoint')
            self.assertEqual(result['old_run_id'],profile.RUN)
            saved=host.path('/var/lib/agents-cloud-endpoint-transitions/failed-'+profile.RUN+'/old-state/state.json')
            self.assertEqual(saved.read_bytes(),before);self.assertEqual(host.calls,['stop'])

    def test_historical_chain_requires_exact_active_741_child(self):
        with tempfile.TemporaryDirectory() as d:
            helper=FreshTests();historical,r,u=helper.fixture(Path(d).resolve())
            with helper.environment(r,u),patch.object(fresh.secrets,'token_hex',side_effect=[profile.RUN,'2'*64]):
                prepared=historical.prepare('1'*32)
                historical.activate('1'*32,profile.RUN,prepared['new_unit_sha256'])
                target=archive.FailedArchiveHost(historical.root,historical.uid,historical.gid);target.planner=profile
                with patch.object(profile,'ENDPOINT_UNIT',prepared['new_unit_sha256']),patch.object(archive,'protected_package_path'),patch.object(archive,'read_file',side_effect=lambda p,bound,uid=None: p.read_bytes()):
                    target.no_pending_transition(historical.transition().parent)
                    phase=historical.transition()/'fresh/phase.json';raw=phase.read_bytes()
                    value=json.loads(raw);value['phase']='configured';phase.write_bytes(json_bytes(value))
                    with self.assertRaises(RuntimeError):target.no_pending_transition(historical.transition().parent)
                    phase.write_bytes(raw)
                    (historical.transition()/'old-state/state.json').write_bytes(b'{}')
                    with self.assertRaises(RuntimeError):target.no_pending_transition(historical.transition().parent)

    def test_no_fresh_identity_when_containment_missing(self):
        with selected(),tempfile.TemporaryDirectory() as d,patch.object(profile,'MIN_SEQUENCE',141):
            helper=FreshTests();host,r,u=helper.fixture(Path(d))
            with helper.environment(r,u),patch.object(fresh.secrets,'token_hex') as random,self.assertRaises(RuntimeError):host.prepare('1'*32)
            random.assert_not_called();self.assertEqual(host.calls,[])

    def test_741_activation_and_completed_rotation_profile(self):
        # Controlled filesystem/systemd fixture; real journal HMAC and archive
        # checks. Containment gate is tested independently above, not live proof.
        with selected(),tempfile.TemporaryDirectory() as d,patch.object(profile,'MIN_SEQUENCE',141),patch.object(profile,'continuing_containment'):
            root=Path(d).resolve();helper=AdapterTests()
            with patch.object(fresh.FreshHost,'containment_raw',b'fixture current observation',create=True):f=helper.fixture(root)
            source=json.loads(f['source'].read_bytes());source['source_commit']='a'*40
            source['implementation_sha256']={n:digest(Path(__file__).with_name(n).read_bytes()) for n in (*adapter.SOURCE_PINS,'plan_network741_witness_retirement.py')}
            f['source'].write_bytes(json_bytes(source))
            with helper.environment(f),patch.object(profile,'REPORT_SHA',f['report_sha']),patch.object(profile,'ENDPOINT_UNIT',f['unit_sha']),patch.object(rotation.secrets,'token_hex',side_effect=['3'*32,'4'*64]):
                result=rotation.prepare(f['prior'],f['controller'],f['baseline'],root/'next',failed_archive=f['archive'],deployment_source_manifest=f['source'],deployment_verification=f['proof'],failed_witness_profile='741',reviewed_source_commit='a'*40)
            self.assertEqual(result['new_run_id'],'3'*32)
            for fault in ('missing_review','wrong_commit','wrong_hash','wrong_profile'):
                changed=copy.deepcopy(source)
                if fault=='wrong_hash':changed['implementation_sha256']['plan_network741_witness_retirement.py']='0'*64
                f['source'].write_bytes(json_bytes(changed))
                with self.subTest(fault=fault),helper.environment(f),patch.object(profile,'REPORT_SHA',f['report_sha']),patch.object(profile,'ENDPOINT_UNIT',f['unit_sha']),patch.object(rotation.secrets,'token_hex') as random,self.assertRaises(ValueError):
                    rotation.prepare(f['prior'],f['controller'],f['baseline'],root/fault,failed_archive=f['archive'],deployment_source_manifest=f['source'],deployment_verification=f['proof'],failed_witness_profile='e604' if fault=='wrong_profile' else '741',reviewed_source_commit=None if fault=='missing_review' else ('b'*40 if fault=='wrong_commit' else 'a'*40))
                random.assert_not_called()

if __name__=='__main__':unittest.main()
