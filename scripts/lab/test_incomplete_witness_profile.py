import copy
from dataclasses import replace,FrozenInstanceError
from datetime import datetime,timezone,timedelta
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from network_incomplete_profile import load,Profile,freeze,file_bytes,ABSENCE
from collect_incomplete_witness import command_snapshot
from incomplete_witness_host import predecessor_documents,ProfileHost
from network_endpoint_transition import digest,json_bytes


class ProfileTests(unittest.TestCase):
    def test_registry_is_fixed_and_immutable(self):
        p=load('7d0')
        for name in ('cdc7','../7d0','/tmp/custom.json',''):
            with self.assertRaises(ValueError):load(name)
        with self.assertRaises(TypeError):p.data['run_id']='a'*32
        with self.assertRaises(TypeError):p.data['artifacts'][0]['sha256']='a'*64
        with self.assertRaises(FrozenInstanceError):p.sha256='a'*64
        self.assertEqual(p.OUTCOME['controller_outcome'],'incomplete_no_final_receipt')
        self.assertFalse(p.OUTCOME['external_acceptance_completed'])
    def test_original_vs_staged_permissions_and_exact_empty_logs(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'controller-stderr.log'
            p.touch(mode=0o600)
            p.chmod(0o644)
            self.assertEqual(file_bytes(p,0,digest(b''),original=True),b'')
            with self.assertRaises(ValueError):file_bytes(p,0,digest(b''))
            p.chmod(0o600);self.assertEqual(file_bytes(p,0,digest(b'')),b'')
            for mode in (0o666,0o622,0o700,0o460):
                p.chmod(mode)
                with self.assertRaises(ValueError):file_bytes(p,0,digest(b''),original=True)
            p.chmod(0o400)
            with self.assertRaises(ValueError):file_bytes(p,1,digest(b''))
            os.link(p,Path(d)/'extra')
            with self.assertRaises(ValueError):file_bytes(p,0,digest(b''))
            (Path(d)/'extra').unlink();p.unlink();p.symlink_to('/dev/null')
            with self.assertRaises(OSError):file_bytes(p,0,digest(b''))
            p.unlink();p=Path(d)/'failure.json';p.touch(mode=0o400)
            with self.assertRaises(ValueError):file_bytes(p,0,digest(b''))
    def test_process_inventory_requires_more_than_missing_runner_pid(self):
        p=load('7d0');self.assertEqual(command_snapshot(b'1 0 /sbin/launchd\n99 1 collector\n',p,99)['count'],2)
        # Only this collector's exact PID is excluded. Parent/child/other
        # controller, launcher and sampler commands never inherit that exemption.
        for text in ('7870 1 unrelated-reused-pid',
                     '100 99 '+p.RUN,
                     '100 99 '+str(p.original_path()),
                     '100 99 python checkpoint_network_witness_controller.py',
                     '100 1 python checkpoint_network_two_cycle_launcher.py',
                     'badps','0 1 bad','1 x bad','1 0 a\n1 0 duplicate'):
            with self.subTest(text=text),self.assertRaises(ValueError):command_snapshot((text+'\n').encode(),p,99)
        self.assertEqual(command_snapshot(('99 1 '+p.RUN+'\n').encode(),p,99)['count'],1)
    def test_required_missing_receipts_cannot_be_fabricated(self):
        p=load('7d0')
        with tempfile.TemporaryDirectory() as d:
            home=Path(d).resolve();root=home/p.data['original_directory'][6:];(root/'controller').mkdir(mode=0o700,parents=True);q=p
            with patch('network_incomplete_profile.protected_package_path'),patch('network_incomplete_profile.pwd.getpwuid',return_value=SimpleNamespace(pw_dir=str(home))):
                with self.assertRaises(ValueError):q.missing(home)
                q.missing(root)
                for name in p.data['absent']:
                    path=root/name;path.write_bytes(b'{}')
                    with self.subTest(name=name),self.assertRaises(ValueError):q.missing(root)
                    path.unlink()
                (root/'controller/failure.json').symlink_to(root/'missing')
                with self.assertRaises(ValueError):q.missing(root)
    def fixture(self):
        from test_network_endpoint_rotation import completed_fixture
        from test_plan_failed_network_witness_retirement import FailedRetirementPlanTests
        p=load('7d0');report=completed_fixture();report['id']=p.REPORT
        network=report['linux_product_candidate']['checkpoint_network'];network['run_id']=p.RUN
        for c in network['cycles']:c['after']['receipt']['run_id']=p.RUN
        raw=json_bytes(report);data=dict(p.data);data['report_sha256']=digest(raw)
        q=replace(p,data=freeze(data));now=datetime.now(timezone.utc)
        op=dict(version=1,scope='incomplete_controller_terminal_observation',profile_sha256=q.sha256,run_id=q.RUN,observed_at=now.isoformat(),original_artifact_sha256=q.pins(),original_absent=list(q.data['absent']),collector_sha256=digest(Path(__file__).with_name('collect_incomplete_witness.py').read_bytes()),process_observation=dict(platform='darwin',boot_session='11111111-2222-3333-4444-555555555555',runner_pid=7870,runner_pid_absent=True,matching_processes_absent=True,snapshots=[dict(sha256='a'*64,count=2),dict(sha256='b'*64,count=3)],identity_basis='original_pid_plus_full_command_inventory_no_original_start_time'))
        flags={k:True for k in ABSENCE};flags.update(observation_sha256='d'*64,source_bound_collector_sha256=op['collector_sha256'],observer_sha256=digest(Path(__file__).with_name('collect_network_cdc7_terminal.py').read_bytes()))
        t=dict(version=2,scope=q.SCOPE,profile_sha256=q.sha256,**q.OUTCOME,run_id=q.RUN,report_sha256=q.REPORT_SHA,vm_uuid=q.VM,vm_boot_id=q.BOOT,observed_at=now.isoformat(),artifact_sha256=q.pins(),typed_cleanup=q.cleanup(raw),current_absence=flags,operator_terminal=op)
        e=FailedRetirementPlanTests().fixture()[2];e.update(scope=q.ENDPOINT_OBSERVATION_SCOPE,observed_at=now.isoformat(),run_id=q.RUN,unit_sha256=q.ENDPOINT_UNIT,sequence=q.MIN_SEQUENCE,credential_path='/etc/agents-cloud-network-witness/runs/'+q.RUN+'/credential')
        return q,raw,t,e,now
    def test_terminal_requires_fresh_operator_and_guest_evidence(self):
        q,raw,t,e,now=self.fixture();v=q.plan(raw,json_bytes(t),json_bytes(e),now)
        self.assertFalse(v['external_acceptance_completed']);self.assertEqual(v['controller_outcome'],'incomplete_no_final_receipt')
        for kind in ('operator_stale','guest_stale','outcome','profile','absence','process','missing_outputs','clock_failure_invented','guest_boot','sequence'):
            x=copy.deepcopy(t);endpoint=dict(e)
            if kind=='operator_stale':x['operator_terminal']['observed_at']=(now-timedelta(minutes=6)).isoformat()
            if kind=='guest_stale':x['observed_at']=(now-timedelta(minutes=6)).isoformat()
            if kind=='outcome':x['external_acceptance_completed']=True
            if kind=='profile':x['profile_sha256']='0'*64
            if kind=='absence':x['current_absence']['all_owned_lineages_absent']=False
            if kind=='process':x['operator_terminal']['process_observation']['matching_processes_absent']=False
            if kind=='missing_outputs':x['operator_terminal']['original_absent']=[]
            if kind=='clock_failure_invented':x['controller_outcome']='clock_failure'
            if kind=='guest_boot':x['vm_boot_id']='other'
            if kind=='sequence':endpoint['sequence']=q.MIN_SEQUENCE-1
            with self.subTest(kind=kind),self.assertRaises(ValueError):q.plan(raw,json_bytes(x),json_bytes(endpoint),now)
    def test_fresh_renewal_changes_only_observation_fields(self):
        q,raw,t,e,now=self.fixture();new=copy.deepcopy(t);new['operator_terminal']['process_observation']['snapshots'][0]['sha256']='f'*64
        q.continuing_containment(raw,json_bytes(t),json_bytes(new))
        new['controller_outcome']='failed'
        with self.assertRaises(ValueError):q.continuing_containment(raw,json_bytes(t),json_bytes(new))
    def test_history_unknown_directory_refuses_before_any_stop(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();h=ProfileHost(root,os.geteuid(),os.getegid());parent=h.path('/var/lib/agents-cloud-endpoint-transitions');parent.mkdir(parents=True)
            for n in ('known','unexpected'):(parent/n).mkdir()
            with patch.object(h,'history',return_value={'known'}),patch.object(h,'control') as control:
                with self.assertRaises(RuntimeError):h.no_pending_transition(parent)
                control.assert_not_called()

    def test_shared_prepare_activate_keeps_incomplete_disposition(self):
        import test_activate_fresh_failed_witness as ft
        import archive_failed_network_witness as archive
        class Fake(ft.Fake,ProfileHost):
            def history(self):return set()  # No historical prefix in this controlled fixture.
        with tempfile.TemporaryDirectory() as d:
            helper=ft.FreshTests();host,r,u=helper.fixture(Path(d));old=host.transition();host.__class__=Fake
            p=load('7d0');data=dict(p.data);data.update(run_id=archive.planner.RUN,report_sha256=r,endpoint_unit_sha256=u,minimum_sequence=141)
            host.planner=replace(p,data=freeze(data));old.rename(host.transition());directory=host.transition()
            phase=json.loads((directory/'phase.json').read_bytes());phase.pop('original_run_passed');phase.update(host.outcome());(directory/'phase.json').write_bytes(json_bytes(phase))
            plan=json.loads((directory/'plan.json').read_bytes());plan.update(host.outcome(),profile_sha256=p.sha256);(directory/'plan.json').write_bytes(json_bytes(plan))
            (directory/'failed-report.json').rename(directory/'guest-report.json');host.containment_raw=b'{}'
            with helper.environment(r,u),patch.object(Profile,'continuing_containment'):
                prepared=host.prepare('1'*32);self.assertEqual(host.calls,[])
                result=host.activate('1'*32,prepared['new_run_id'],prepared['new_unit_sha256'])
                self.assertEqual(result['controller_outcome'],'incomplete_no_final_receipt');self.assertFalse(result['external_acceptance_completed'])
                self.assertTrue(result['guest_report_passed']);self.assertEqual(result['sequence'],0)
                with self.assertRaises(RuntimeError):host.activate('1'*32,prepared['new_run_id'],prepared['new_unit_sha256'])
                self.assertEqual(host.calls,['daemon-reload','start'])

    def test_next_completed_rotation_still_requires_actual_acceptance(self):
        import test_completed_rotation_fresh_adapter as ta
        import completed_rotation_fresh_adapter as adapter
        import prepare_network_endpoint_rotation as prepare
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();helper=ta.AdapterTests();f=helper.fixture(root)
            p=load('7d0');data=dict(p.data);data.update(run_id=adapter.RUN,report_sha256=f['report_sha'],endpoint_unit_sha256=f['unit_sha'],minimum_sequence=141);p=replace(p,data=freeze(data))
            def change(path,fn):
                value=json.loads(path.read_bytes());fn(value);path.chmod(0o600);path.write_bytes(json_bytes(value));return value
            def outcome(v):v.pop('original_run_passed');v.update(scope=p.SCOPE,**p.OUTCOME)
            change(f['archive']/'plan.json',lambda v:v.update(profile_sha256=p.sha256,**p.OUTCOME))
            change(f['archive']/'phase.json',outcome);sha=digest((f['archive']/'phase.json').read_bytes())
            change(f['prior']/'plan.json',lambda v:v.update(scope='fresh_after_unaccepted_external_witness_archive',archive_receipt_sha256=sha))
            def active(v):outcome(v);v['archive_receipt_sha256']=sha
            receipt=change(f['prior']/'phase.json',active);change(f['proof'],lambda v:v.update(receipt=receipt))
            (f['archive']/'failed-report.json').rename(f['archive']/'guest-report.json')
            names=(*adapter.SOURCE_PINS,'plan_network741_witness_retirement.py','plan_network_cdc7_retirement.py','collect_network_cdc7_terminal.py','collect_network741_terminal.py','retire_unaccepted_network_witness.py','network_cdc7_retirement_pins.json','network_incomplete_profile.py','network_incomplete_profiles.json','collect_incomplete_witness.py','incomplete_witness_host.py')
            f['source'].write_bytes(json_bytes(dict(source_commit='f'*40,implementation_sha256={n:digest(Path(__file__).with_name(n).read_bytes()) for n in names})))
            with helper.environment(f),patch('network_incomplete_profile.load',return_value=p):
                def run(out):return prepare.prepare(f['prior'],f['controller'],f['baseline'],out,failed_archive=f['archive'],deployment_source_manifest=f['source'],deployment_verification=f['proof'],failed_witness_profile='7d0',reviewed_source_commit='f'*40)
                self.assertEqual(run(root/'next')['old_run_id'],'1'*32)
                change(f['controller']/'acceptance.json',lambda v:v.update(completed=False))
                with patch.object(prepare.secrets,'token_hex') as random,self.assertRaises(ValueError):run(root/'refused')
                random.assert_not_called();self.assertFalse((root/'refused').exists())

class OriginalDirectoryTests(unittest.TestCase):
    """The registry stores no account name. The directory is resolved under the invoking account's home only where it is read."""
    REGISTRY=Path(__file__).with_name('network_incomplete_profiles.json')
    REL='.local/share/agents-cloud-network-run-7d0b22c6'
    def account(self,home):return patch('network_incomplete_profile.pwd.getpwuid',return_value=SimpleNamespace(pw_dir=home))
    def test_profile_and_digest_do_not_depend_on_the_account(self):
        self.assertEqual(json.loads(self.REGISTRY.read_bytes())['7d0']['original_directory'],'$HOME/'+self.REL)
        with self.account('/Users/OPERATOR'):mac=load('7d0')
        with self.account('/root'):root=load('7d0')
        self.assertEqual(mac.sha256,root.sha256);self.assertEqual(mac.data,root.data)
        self.assertEqual(mac.data['original_directory'],'$HOME/'+self.REL)
        self.assertEqual(mac.sha256,digest(json_bytes(json.loads(self.REGISTRY.read_bytes())['7d0'])))
    def test_operator_evidence_from_one_account_is_accepted_under_another(self):
        # The 7d0 chain: the Mac operator writes profile_sha256, root in the guest and on the lab host compares it.
        now=datetime.now(timezone.utc)
        with self.account('/Users/OPERATOR'):
            p=load('7d0');op=dict(version=1,scope='incomplete_controller_terminal_observation',profile_sha256=p.sha256,run_id=p.RUN,observed_at=now.isoformat(),original_artifact_sha256=p.pins(),original_absent=list(p.data['absent']),collector_sha256=digest(Path(__file__).with_name('collect_incomplete_witness.py').read_bytes()),process_observation=dict(platform='darwin',boot_session='11111111-2222-3333-4444-555555555555',runner_pid=p.data['runner_pid'],runner_pid_absent=True,matching_processes_absent=True,snapshots=[dict(sha256='a'*64,count=2),dict(sha256='b'*64,count=3)],identity_basis='original_pid_plus_full_command_inventory_no_original_start_time'))
            p.validate_operator(op,now)
        with self.account('/root'):
            q=load('7d0');q.validate_operator(json.loads(json_bytes(op)),now)
            other=dict(op,profile_sha256='0'*64)
            with self.assertRaises(ValueError):q.validate_operator(other,now)
    def test_directory_resolves_under_password_database_home_not_environment(self):
        import pwd
        p=load('7d0')
        with patch.dict(os.environ,{'HOME':'/nonexistent/environment-home'}):self.assertEqual(p.original_path(),Path(pwd.getpwuid(os.geteuid()).pw_dir)/self.REL)
        with self.account('/srv/operator'):self.assertEqual(p.original_path(),Path('/srv/operator')/self.REL)
        with self.account('/root'):self.assertEqual(p.original_path(),Path('/root')/self.REL)
        for home in ('relative/home','','.','/srv/../root'):
            with self.subTest(home=home),self.account(home),self.assertRaises(ValueError):p.original_path()
    def test_original_readers_refuse_another_directory(self):
        p=load('7d0')
        with self.account('/srv/operator'),patch('network_incomplete_profile.protected_package_path'):
            for other in (Path('/srv/operator'),Path('/root')/self.REL,Path('$HOME')/self.REL):
                with self.subTest(other=other),self.assertRaises(ValueError):p.missing(other)
                with self.subTest(other=other,reader='artifacts'),self.assertRaises(ValueError):p.artifacts(other,original=True)
            for text,ok in (('100 99 python x /srv/operator/'+self.REL+'/controller',False),('100 99 python x /root/'+self.REL,True)):
                with self.subTest(text=text):
                    if ok:self.assertEqual(command_snapshot((text+'\n').encode(),p,99)['count'],1)
                    else:
                        with self.assertRaises(ValueError):command_snapshot((text+'\n').encode(),p,99)
    def test_registry_directory_must_be_home_relative(self):
        raw=json.loads(self.REGISTRY.read_bytes())
        for bad in ('/srv/operator/.local/share/run','$HOME','$HOME/','$HOME/../x','$HOME/a/../b','~/x','relative/x','$HOME/a b',7):
            value=copy.deepcopy(raw);value['7d0']['original_directory']=bad
            with self.subTest(bad=bad),patch.object(Path,'read_bytes',return_value=json.dumps(value).encode()),self.assertRaises(ValueError):load('7d0')

if __name__=='__main__':unittest.main()
