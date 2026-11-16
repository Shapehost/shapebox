import copy
from datetime import datetime,timezone,timedelta
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import plan_network_cdc7_retirement as p
import collect_network_cdc7_terminal as collector
from retire_unaccepted_network_witness import UnacceptedHost
from checkpoint_network_terminal import typed_cleanup,terminal_client
from test_network_endpoint_rotation import completed_fixture,evidence
import test_plan_failed_network_witness_retirement as legacy_tests
from network_endpoint_transition import json_bytes,digest

class RetirementTests(unittest.TestCase):
    def fixture(self):
        report=completed_fixture();report['id']=p.REPORT
        n=report['linux_product_candidate']['checkpoint_network'];n['run_id']=p.RUN
        for c in n['cycles']:c['after']['receipt']['run_id']=p.RUN
        raw=json_bytes(report);now=datetime.now(timezone.utc)
        flags={k:True for k in ('launcher_pid_absent','all_owned_lineages_absent','owned_cgroups_absent','owned_namespaces_absent','services_absent','install_paths_absent','account_absent')}
        flags.update(source_bound_collector_sha256=digest(Path(collector.__file__).read_bytes()),observation_sha256='9'*64)
        t=dict(version=1,scope=p.SCOPE,**p.OUTCOME,run_id=p.RUN,report_sha256=digest(raw),vm_uuid=p.VM,vm_boot_id=p.BOOT,observed_at=now.isoformat(),artifact_sha256=p.pins(),typed_cleanup=typed_cleanup(raw,report_id=p.REPORT,count=2,observed_cycles=2),current_absence=flags)
        e=legacy_tests.FailedRetirementPlanTests().fixture()[2]
        e.update(scope=p.ENDPOINT_OBSERVATION_SCOPE,observed_at=now.isoformat(),run_id=p.RUN,unit_sha256=p.ENDPOINT_UNIT,sequence=1265,credential_path='/etc/agents-cloud-network-witness/runs/'+p.RUN+'/credential')
        return raw,t,e,now
    def plan(self,raw,t,e,now):
        with patch.object(p,'REPORT_SHA',digest(raw)):return p.plan(raw,json_bytes(t),json_bytes(e),now)
    def test_guest_success_is_not_external_acceptance(self):
        raw,t,e,now=self.fixture();v=self.plan(raw,t,e,now)
        self.assertTrue(v['guest_report_passed']);self.assertTrue(v['cleanup_verified']);self.assertFalse(v['external_acceptance_completed'])
        self.assertNotIn('original_run_passed',v);self.assertIsNone(v['new_run_id']);self.assertFalse(v['execution_allowed'])
        with self.assertRaises(ValueError):terminal_client(raw,dict(completed=False))
    def test_each_absence_outcome_identity_and_freshness_required(self):
        raw,t,e,now=self.fixture()
        changes=[('scope','failed_network_clients_terminal'),('vm_boot_id','other'),('vm_uuid','other'),('run_id','a'*32),('report_sha256','0'*64),('external_acceptance_completed',True),('guest_report_passed',False),('cleanup_verified',False),('observed_at',(now-timedelta(minutes=6)).isoformat())]
        for key,value in changes:
            changed=copy.deepcopy(t);changed[key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):self.plan(raw,changed,e,now)
        for key in t['current_absence']:
            changed=copy.deepcopy(t);changed['current_absence'][key]=False
            with self.subTest(absence=key),self.assertRaises(ValueError):self.plan(raw,changed,e,now)
    def test_consumed_identity_and_historical_floor(self):
        raw,t,e,now=self.fixture()
        for key,value in [('sequence',1264),('sequence',True),('run_id','a'*32),('journal_authenticated',False),('lock_binding_verified',False),('unit_sha256','0'*64),('state_entries',['owner.lock','state.json','state.next'])]:
            changed=dict(e);changed[key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):self.plan(raw,t,changed,now)
    def test_typed_cleanup_rejects_hold_or_foreign_receipt(self):
        raw,t,e,now=self.fixture();report=json.loads(raw)
        for fault in ('reservations_released','source_and_successor_exited','artifacts_removed'):
            changed=copy.deepcopy(report);changed['linux_product_candidate']['managed_checkpoint'][fault]=False
            with self.subTest(fault=fault),self.assertRaises(ValueError):typed_cleanup(json_bytes(changed),report_id=p.REPORT,count=2,observed_cycles=2)
    def test_artifact_reader_refuses_extra_acceptance_tamper_and_symlink(self):
        raw,t,e,now=self.fixture()
        values={'report.json':raw,'failure.json':json_bytes(dict(completed=False,error_type='ValueError',command_pid=67316,command_running=False)), 'launcher-terminal.json':json_bytes(dict(exited=True,exitcode=0,signal=None,out_truncated=False,err_truncated=False)), 'launcher-handle.json':json_bytes(dict(pid=p.QGA,vm='agents-cloud-m0-02',uuid=p.VM))}
        with tempfile.TemporaryDirectory() as d:
            directory=Path(d)
            for name,value in values.items():(directory/name).write_bytes(value);(directory/name).chmod(0o600)
            with patch.object(p,'REPORT_SHA',digest(raw)),patch.object(p,'pins',return_value={k:digest(v) for k,v in values.items()}),patch.object(collector,'protected_package_path'):
                self.assertEqual(collector.artifacts(directory),raw)
                extra=directory/'acceptance.json';extra.write_bytes(b'{}')
                with self.assertRaises(ValueError):collector.artifacts(directory)
                extra.unlink();target=directory/'failure.json';target.write_bytes(b'{}')
                with self.assertRaises(ValueError):collector.artifacts(directory)
                target.unlink();target.symlink_to(directory/'report.json')
                with self.assertRaises((ValueError,OSError)):collector.artifacts(directory)
    def test_exact_empty_stderr_retains_private_file_checks(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'run-stderr.log';path.touch(mode=0o400)
            self.assertEqual(collector.artifact_input(path,collector.EMPTY_SHA256),b'')
            for fault in ('wrong_pin','mode','hardlink','symlink','nonempty','directory','foreign_owner'):
                with self.subTest(fault=fault),tempfile.TemporaryDirectory() as case:
                    target=Path(case)/'run-stderr.log';target.touch(mode=0o400)
                    if fault=='mode':target.chmod(0o644)
                    if fault=='hardlink':os.link(target,Path(case)/'alias')
                    if fault=='symlink':target.unlink();target.symlink_to(path)
                    if fault=='nonempty':target.chmod(0o600);target.write_bytes(b'x')
                    if fault=='directory':target.unlink();target.mkdir(mode=0o700)
                    with patch.object(collector.os,'geteuid',return_value=os.geteuid()+1 if fault=='foreign_owner' else os.geteuid()):
                        with self.assertRaises((ValueError,RuntimeError,OSError)):
                            collector.artifact_input(target,'0'*64 if fault=='wrong_pin' else collector.EMPTY_SHA256)
            for name in ('report.json','launcher-terminal.json','failure.json'):
                target=Path(d)/name;target.touch(mode=0o400)
                with self.subTest(name=name),self.assertRaises(RuntimeError):collector.artifact_input(target,collector.EMPTY_SHA256)

    def test_scope_hooks_cannot_label_guest_failed(self):
        host=UnacceptedHost(uid=os.geteuid(),gid=os.getegid());self.assertEqual(host.outcome(),dict(scope=p.SCOPE,**p.OUTCOME))
        self.assertEqual(host.report_name(),'guest-report.json');self.assertEqual(host.transition_name(),'unaccepted-'+p.RUN)
        self.assertEqual(host.fresh_scope(),'fresh_after_unaccepted_external_witness_archive')

    def test_actual_observer_absence_and_refusal_boundaries(self):
        from types import SimpleNamespace
        raw,_,_,_=self.fixture();report=json.loads(raw);product=report['linux_product_candidate']
        product['runtime_ownership']=[dict(operation_id='a'*32,prepared=dict(boot_id=p.BOOT,helper=dict(pid=90,start_ticks=1),cgroup=dict(device=999,inode=1),namespace=dict(device=999,inode=2)),launched=dict(process=dict(pid=91,start_ticks=2)))]
        for c in product['managed_checkpoint']['cycles']:c['resume_runtime'].update(host_boot_id=p.BOOT,cgroup_device=999,cgroup_inode=3)
        for fault in (None,'boot','launcher','uid','exe','cgroup','namespace','installation','account','service'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d:
                root=Path(d)
                def write(name,value):
                    path=root/name.lstrip('/');path.parent.mkdir(parents=True,exist_ok=True);path.write_text(value)
                write('/sys/class/dmi/id/product_uuid',p.VM);write('/etc/hostname','agents-cloud-m0-02')
                write('/proc/sys/kernel/random/boot_id','other' if fault=='boot' else p.BOOT)
                write('/proc/50/status','Uid: '+('200000 '*4 if fault=='uid' else '0 '*4))
                (root/'sys/fs/cgroup').mkdir(parents=True,exist_ok=True)
                if fault=='launcher':(root/'proc'/str(p.QGA)).mkdir()
                if fault=='exe':(root/'proc/50/exe').symlink_to('/opt/versioned/firecracker-v1.16')
                if fault=='cgroup':(root/'sys/fs/cgroup'/('owned-'+'a'*32)).mkdir()
                if fault=='namespace':write('/run/netns/ac-persistent-'+'a'*32,'')
                if fault=='installation':(root/'opt/agents-cloud-services').mkdir(parents=True)
                response=SimpleNamespace(returncode=0,stdout=b'LoadState=not-found\nActiveState=inactive\nMainPID=0\n',stderr=b'')
                if fault=='service':response.stdout=b'LoadState=loaded\nActiveState=active\nMainPID=50\n'
                with patch.object(collector.pwd,'getpwuid',side_effect=None if fault=='account' else KeyError),patch.object(collector.subprocess,'run',return_value=response):
                    if fault:
                        with self.assertRaises(ValueError):collector.Observer(root).observe(report)
                    else:self.assertEqual(collector.Observer(root).observe(report)['scanned_processes'],1)

    def test_scoped_archive_and_activation_preserve_distinct_outcomes(self):
        import test_archive_failed_network_witness as at
        import test_activate_fresh_failed_witness as ft
        import archive_failed_network_witness as archive
        class ScopeArchive(at.Fake,UnacceptedHost):
            def no_pending_transition(self,parent):pass  # fixture has no historical installation
        class ScopeFresh(ft.Fake,UnacceptedHost):
            def prior_chain(self):pass  # separate historical validation remains required in production
            def legacy_history(self,parent):return set()  # fixture has no legacy transitions
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);helper=at.ArchiveTests();host,plan,key=helper.fixture(root);host.__class__=ScopeArchive
            with patch.object(p,'RUN',archive.planner.RUN),patch.object(p,'MIN_SEQUENCE',141),patch.object(p,'plan',return_value=plan),helper.protections(plan):
                receipt=host.archive(plan,b'report',b'terminal',b'endpoint')
                self.assertTrue(receipt['guest_report_passed']);self.assertFalse(receipt['external_acceptance_completed'])
                self.assertNotIn('original_run_passed',receipt)
                self.assertEqual((host.transition()/'guest-report.json').read_bytes(),b'report')
        with tempfile.TemporaryDirectory() as d:
            helper=ft.FreshTests();host,r,u=helper.fixture(Path(d));old=host.transition();host.__class__=ScopeFresh
            with patch.object(p,'RUN',archive.planner.RUN),patch.object(p,'MIN_SEQUENCE',141),patch.object(p,'REPORT_SHA',r),patch.object(p,'ENDPOINT_UNIT',u),patch.object(p,'continuing_containment'),helper.environment(r,u):
                old.rename(host.transition());directory=host.transition()
                phase=json.loads((directory/'phase.json').read_bytes());phase.pop('original_run_passed');phase.update(scope=p.SCOPE,**p.OUTCOME)
                (directory/'phase.json').write_bytes(json_bytes(phase))
                plan=json.loads((directory/'plan.json').read_bytes());plan.update(scope=p.SCOPE,**p.OUTCOME)
                (directory/'plan.json').write_bytes(json_bytes(plan))
                (directory/'failed-report.json').rename(directory/'guest-report.json');host.containment_raw=b'{}'
                prepared=host.prepare('1'*32)
                self.assertEqual(json.loads((directory/'fresh/plan.json').read_bytes())['scope'],host.fresh_scope())
                result=host.activate('1'*32,prepared['new_run_id'],prepared['new_unit_sha256'])
                self.assertEqual(result['sequence'],0);self.assertTrue(result['guest_report_passed']);self.assertFalse(result['external_acceptance_completed'])
                self.assertNotIn('original_run_passed',result)
                with self.assertRaises(RuntimeError):host.activate('1'*32,prepared['new_run_id'],prepared['new_unit_sha256'])

    def test_completed_rotation_still_requires_new_run_acceptance(self):
        import test_completed_rotation_fresh_adapter as ta
        import completed_rotation_fresh_adapter as adapter
        import prepare_network_endpoint_rotation as prepare
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();helper=ta.AdapterTests();f=helper.fixture(root)
            def change(path,edit):
                value=json.loads(path.read_bytes());edit(value);path.chmod(0o600);path.write_bytes(json_bytes(value));return value
            def outcome(v):v.pop('original_run_passed');v.update(scope=p.SCOPE,**p.OUTCOME)
            change(f['archive']/'phase.json',outcome)
            sha=digest((f['archive']/'phase.json').read_bytes())
            change(f['prior']/'plan.json',lambda v:v.update(scope='fresh_after_unaccepted_external_witness_archive',archive_receipt_sha256=sha))
            def active(v):outcome(v);v['archive_receipt_sha256']=sha
            receipt=change(f['prior']/'phase.json',active)
            change(f['proof'],lambda v:v.update(receipt=receipt))
            (f['archive']/'failed-report.json').rename(f['archive']/'guest-report.json')
            names=(*adapter.SOURCE_PINS,'plan_network741_witness_retirement.py','plan_network_cdc7_retirement.py','collect_network_cdc7_terminal.py','collect_network741_terminal.py','retire_unaccepted_network_witness.py','network_cdc7_retirement_pins.json')
            source=dict(source_commit='f'*40,implementation_sha256={n:digest(Path(__file__).with_name(n).read_bytes()) for n in names})
            f['source'].write_bytes(json_bytes(source))
            with helper.environment(f),patch.object(p,'RUN',adapter.RUN),patch.object(p,'REPORT_SHA',f['report_sha']),patch.object(p,'ENDPOINT_UNIT',f['unit_sha']),patch.object(p,'MIN_SEQUENCE',141):
                def run(out):return prepare.prepare(f['prior'],f['controller'],f['baseline'],out,failed_archive=f['archive'],deployment_source_manifest=f['source'],deployment_verification=f['proof'],failed_witness_profile='cdc7',reviewed_source_commit='f'*40)
                result=run(root/'next');self.assertEqual(result['old_run_id'],'1'*32)
                change(f['controller']/'acceptance.json',lambda v:v.update(completed=False))
                with patch.object(prepare.secrets,'token_hex') as random,self.assertRaises(ValueError):run(root/'refused')
                random.assert_not_called();self.assertFalse((root/'refused').exists())

if __name__=='__main__':unittest.main()
