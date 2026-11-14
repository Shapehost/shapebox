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
                    if changed=='none':fixture.browser_hold(work,'https://127.0.0.1:1234','private','a'*32,'b'*32,'initial',progress,time.monotonic()+10)
                    else:
                        with self.assertRaisesRegex(RuntimeError,'Invalid desktop browser receipt'):fixture.browser_hold(work,'https://127.0.0.1:1234','private','a'*32,'b'*32,'initial',progress,time.monotonic()+10)
                self.assertFalse((work/'desktop-browser-connection.json').exists())
                self.assertEqual('browser' in progress,changed=='none')
    def test_timeout_never_counts_as_browser_proof_and_removes_credentials(self):
        with tempfile.TemporaryDirectory() as temporary:
            work=Path(temporary);progress={}
            with self.assertRaisesRegex(RuntimeError,'timed out'):fixture.browser_hold(work,'https://127.0.0.1:1234','private','a'*32,'b'*32,'initial',progress,time.monotonic()-1)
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
        with mock.patch('sys.argv',['fixture','--desktop-candidate','/candidate','--runtime-install-policy']),mock.patch.object(harness.os,'geteuid',return_value=1):
            with self.assertRaisesRegex(RuntimeError,'Wrong host or user'):harness.main()

if __name__=='__main__':unittest.main()
