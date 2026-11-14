from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from service_split_smoke import forwarding_cleanup_with_runtime_proof,verify_runtime_children_before_stop

class DelegatedCleanupOrderTests(unittest.TestCase):
    def test_records_real_empty_children_before_helper_removes_directories(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            for name in ('smoke','persistent'):(root/name).mkdir()
            fixture=SimpleNamespace(cgroup_root=root);result={'passed':True,'delegated_cgroups':{}};events=[]
            def stop(*args):events.append(args)
            def cleanup(context):
                self.assertTrue(result['delegated_cgroups']['runtime_children_empty_before_helper_stop'])
                self.assertEqual(events,[('systemctl','stop','agents-cloud-node.service')])
                for name in ('smoke','persistent'):(root/name).rmdir()
                events.append('helper-stopped')
            verified=forwarding_cleanup_with_runtime_proof(result,fixture,stop,cleanup,{})
            self.assertTrue(verified)
            self.assertEqual(events[-1],'helper-stopped')
    def test_missing_or_live_children_never_prove_cleanup_or_stop_helper(self):
        for kind in ('missing','live','symlink'):
            with self.subTest(kind=kind),tempfile.TemporaryDirectory() as directory:
                root=Path(directory);(root/'smoke').mkdir()
                if kind!='missing':(root/'persistent').mkdir()
                if kind=='live':(root/'persistent'/'runtime').mkdir()
                if kind=='symlink':(root/'persistent'/'runtime').symlink_to(root/'absent')
                result={'passed':True,'delegated_cgroups':{}}
                with self.assertRaisesRegex(RuntimeError,'children remain'):
                    forwarding_cleanup_with_runtime_proof(result,SimpleNamespace(cgroup_root=root),lambda *args:None,lambda ctx:self.fail('helper stopped without proof'),{})
                self.assertNotIn('runtime_children_empty_before_helper_stop',result['delegated_cgroups'])
    def test_failed_run_does_not_acquire_success_proof(self):
        result={'passed':False};calls=[]
        verified=forwarding_cleanup_with_runtime_proof(result,SimpleNamespace(cgroup_root=Path('/absent')),lambda *args:self.fail('extra stop'),lambda ctx:calls.append('recover'),{})
        self.assertFalse(verified);self.assertEqual(calls,['recover'])

if __name__=='__main__':unittest.main()
