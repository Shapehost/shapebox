import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest import mock
import desktop_fixture as fixture

class DesktopFixtureTests(unittest.TestCase):
    def test_explicit_runtime_accounts_full_disk_and_qualification(self):
        c=fixture.runtime_contract('/protected/trust')
        self.assertEqual(c['capacity']['disk_mib'],fixture.SHAPE['disk_mib']+fixture.SHAPE['snapshot_mib'])
        self.assertEqual(c['qualification_reserve']['memory_mib'],fixture.SHAPE['memory_mib']+fixture.SHAPE['overhead_mib'])
        self.assertLessEqual((c['capacity']['memory_mib']+c['qualification_reserve']['memory_mib'])<<20,6<<30)
    def test_browser_receipt_requires_exact_phase_identity_and_all_checks(self):
        for changed in ('none','identity','phase','missing','false'):
            with self.subTest(changed=changed),tempfile.TemporaryDirectory() as temporary:
                work=Path(temporary);progress={}
                def receipt(path):
                    handoff=json.loads((work/'desktop-browser-connection.json').read_text())
                    value={k:handoff[k] for k in ('project_id','machine_id','phase','receipt_id')}
                    value['checks']={k:True for k in fixture.browser_checks('initial')}
                    if changed=='identity':value['machine_id']='c'*32
                    if changed=='phase':value['phase']='foreign'
                    if changed=='missing':value['checks'].pop('control_input')
                    if changed=='false':value['checks']['viewer_input_refused']=False
                    return value
                with mock.patch.object(fixture,'_read_private',side_effect=receipt):
                    if changed=='none':fixture.browser_hold(work,'https://127.0.0.1:1234','private','a'*32,'b'*32,'initial',progress,time.monotonic()+10,{'relay_ip':'192.0.2.2','relay_port':1234})
                    else:
                        with self.assertRaisesRegex(RuntimeError,'Invalid desktop browser receipt'):fixture.browser_hold(work,'https://127.0.0.1:1234','private','a'*32,'b'*32,'initial',progress,time.monotonic()+10,{'relay_ip':'192.0.2.2','relay_port':1234})
                self.assertFalse((work/'desktop-browser-connection.json').exists())
                self.assertEqual('browser' in progress,changed=='none')
    def test_timeout_never_counts_as_browser_proof_and_removes_credentials(self):
        with tempfile.TemporaryDirectory() as temporary:
            work=Path(temporary);progress={}
            with self.assertRaisesRegex(RuntimeError,'timed out'):fixture.browser_hold(work,'https://127.0.0.1:1234','private','a'*32,'b'*32,'initial',progress,time.monotonic()-1,{'relay_ip':'192.0.2.2','relay_port':1234})
            self.assertNotIn('browser',progress);self.assertFalse((work/'desktop-browser-connection.json').exists())
    def test_phase_specific_lifecycle_proof(self):
        self.assertIn('reconnected_stream_active',fixture.browser_checks('initial'))
        self.assertNotIn('stale_generation_refused',fixture.browser_checks('initial'))
        self.assertTrue({'lifecycle_stream_closed','stale_generation_refused'} <= fixture.browser_checks('cold_restart'))

    def test_nonloopback_origin_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaisesRegex(RuntimeError,'loopback'):fixture.browser_hold(Path(temporary),'https://public.example:443','private','a'*32,'b'*32,'initial',{},time.monotonic()+1)
    def test_desktop_mode_only_reaches_fixed_host_guard(self):
        import service_split_smoke as harness
        with mock.patch('sys.argv',['fixture','--desktop-candidate','/candidate','--runtime-install-policy']),mock.patch.object(harness.os,'geteuid',return_value=1),mock.patch('lab_identity.Path.read_text',return_value='not-the-lab-uuid'):
            with self.assertRaisesRegex(RuntimeError,'exact pinned isolated lab hostname/SMBIOS UUID'):harness.main()

class DesktopRelayTests(unittest.TestCase):
    def test_single_relay_spans_both_phases_and_closes_on_failure(self):
        for fail in (False,True):
            events=[];progress={}
            class Relay:
                port=4321
                def __init__(self,*args,**kwargs):
                    events.append(('open',args,kwargs))
                def close(self):events.append(('close',))
            with mock.patch.object(fixture,'_route',return_value=('192.0.2.2','192.0.2.1')),mock.patch.object(fixture,'_Relay',Relay):
                try:
                    with fixture.browser_relay('https://127.0.0.1:1234',progress) as endpoint:
                        events.append(('initial',endpoint.copy()))
                        events.append(('stop-start',))
                        self.assertFalse(progress['relay_closed'])
                        events.append(('cold_restart',endpoint.copy()))
                        if fail:raise RuntimeError('phase failed')
                except RuntimeError:
                    self.assertTrue(fail)
            self.assertEqual([e[0] for e in events],['open','initial','stop-start','cold_restart','close'])
            self.assertEqual(events[1][1],events[3][1])
            self.assertEqual(events[0][2],dict(idle_seconds=90,max_bytes=256<<20,lifetime_seconds=1200))
            self.assertTrue(progress['relay_closed'])
    def test_relay_bounds_preserve_defaults_and_refuse_invalid_before_socket(self):
        import browser_machine_fixture as browser
        with mock.patch.object(browser.socket,'socket') as socket,mock.patch.object(browser.threading,'Thread'):
            socket.return_value.getsockname.return_value=('192.0.2.2',1234)
            relay=browser._Relay('192.0.2.2','192.0.2.1',('127.0.0.1',1234))
            self.assertEqual((relay.idle_seconds,relay.max_bytes,relay.lifetime_seconds),(30,64<<20,300))
        for options in ({'idle_seconds':0},{'idle_seconds':91},{'idle_seconds':True},{'max_bytes':0},{'max_bytes':(256<<20)+1},{'lifetime_seconds':1201},{'lifetime_seconds':29}):
            with mock.patch.object(browser.socket,'socket') as socket:
                with self.assertRaisesRegex(RuntimeError,'bounds'):browser._Relay('192.0.2.2','192.0.2.1',('127.0.0.1',1234),**options)
                socket.assert_not_called()

class DesktopSigningConfigurationTests(unittest.TestCase):
    def test_all_runtime_modes_build_protected_signing_config(self):
        from types import SimpleNamespace
        from service_split_smoke import configure_execution_signer
        for mode in ('persistent_runtime','linux_product_candidate','desktop_candidate'):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as directory:
                work=Path(directory);config={'listen':'127.0.0.1:1234'};calls=[]
                flags=dict(persistent_runtime=False,linux_product_candidate=None,desktop_candidate=None);flags[mode]=True if mode=='persistent_runtime' else '/candidate'
                def command(*args):
                    calls.append(args)
                    self.assertEqual(args[:5],('openssl','genpkey','-algorithm','ED25519','-out'))
                    Path(args[5]).write_text('non-secret fixture input')
                    Path(args[5]).chmod(0o644)
                configure_execution_signer(SimpleNamespace(**flags),work,config,command)
                self.assertEqual(len(calls),1)
                self.assertEqual(config['execution_signing_key_file'],str(work/'execution-key.pem'))
                self.assertEqual((work/'execution-key.pem').stat().st_mode&0o777,0o600)
                with self.assertRaisesRegex(RuntimeError,'already exists'):configure_execution_signer(SimpleNamespace(**flags),work,config,lambda *args:self.fail('existing key overwritten'))
    def test_inventory_mode_does_not_gain_signer(self):
        from types import SimpleNamespace
        from service_split_smoke import configure_execution_signer
        config={}
        configure_execution_signer(SimpleNamespace(persistent_runtime=False,linux_product_candidate=None,desktop_candidate=None),Path('/unused'),config,lambda *args:self.fail('unexpected signing input'))
        self.assertEqual(config,{})

class DesktopForwardingTests(unittest.TestCase):
    def test_explicit_policy_and_private_exact_zero_baseline(self):
        config={};fixture.configure_forwarding(config)
        self.assertEqual(config,{'managed_ipv4_forwarding':True})
        before={'boot_id':'fixture','values':{'ip_forward':0,'eth0/forwarding':0}}
        with tempfile.TemporaryDirectory() as directory:
            work=Path(directory)
            fixture.record_forwarding({'forwarding':{'before':before}},work)
            record=work/'forwarding-fixture-original.json'
            self.assertEqual(json.loads(record.read_text()),before)
            self.assertEqual(record.stat().st_mode&0o777,0o600)
            with self.assertRaises(FileExistsError):fixture.record_forwarding({'forwarding':{'before':before}},work)
    def test_foreign_ownership_refused_before_service_probe(self):
        import managed_forwarding_reboot as forwarding
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            for kind in ('directory','broken-link'):
                path=root/'service-network'
                if kind=='directory':path.mkdir()
                else:path.symlink_to(root/'missing')
                with mock.patch.object(forwarding,'DATA',root),mock.patch.object(forwarding,'UNIT_ROOT',root),mock.patch.object(forwarding,'run') as run:
                    with self.assertRaisesRegex(RuntimeError,'ownership'):fixture.forwarding_preflight()
                    run.assert_not_called()
                if kind=='directory':path.rmdir()
                else:path.unlink()
    def test_loaded_foreign_unit_refused_and_absence_accepted(self):
        import managed_forwarding_reboot as forwarding
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as directory:
            for state in (b'loaded',b'not-found'):
                with mock.patch.object(forwarding,'DATA',Path(directory)),mock.patch.object(forwarding,'UNIT_ROOT',Path(directory)),mock.patch.object(forwarding,'run',return_value=SimpleNamespace(stdout=state)):
                    if state==b'loaded':
                        with self.assertRaisesRegex(RuntimeError,'service'):fixture.forwarding_preflight()
                    else:fixture.forwarding_preflight()
    def test_cleanup_delegates_exact_context_and_propagates_failure(self):
        import managed_forwarding_reboot as forwarding
        context={'work':Path('/private-fixture'),'plan':{'forwarding':{}}}
        for error in (None,RuntimeError('rollback failed')):
            with mock.patch.object(forwarding,'before_cleanup',side_effect=error) as recover:
                if error:
                    with self.assertRaisesRegex(RuntimeError,'rollback failed'):fixture.cleanup_forwarding(context)
                else:fixture.cleanup_forwarding(context)
                recover.assert_called_once_with(context)

class DesktopDiskPreflightTests(unittest.TestCase):
    def test_full_reserved_budgets_and_floor_before_acceptance(self):
        from types import SimpleNamespace
        required=(2*(fixture.SHAPE['disk_mib']+fixture.SHAPE['snapshot_mib'])+768)<<20
        self.assertEqual(required,26575110144)
        for available in (required-4096,required,required+4096):
            with mock.patch.object(fixture.os,'statvfs',return_value=SimpleNamespace(f_bavail=available//4096,f_frsize=4096)) as probe:
                if available<required:
                    with self.assertRaisesRegex(RuntimeError,'full fleet'):fixture.disk_preflight()
                else:
                    evidence=fixture.disk_preflight()
                    self.assertEqual(evidence['available_bytes'],available)
                    self.assertEqual(evidence['required_bytes'],required)
                    self.assertEqual(evidence['fleet_disk_mib'],12288)
                    self.assertEqual(evidence['qualification_disk_mib'],12288)
                    self.assertEqual(evidence['free_floor_mib'],768)
                probe.assert_called_once_with('/var/lib/agents-cloud')

if __name__=='__main__':unittest.main()
