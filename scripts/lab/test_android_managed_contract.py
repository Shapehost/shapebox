import copy
import unittest
from android_managed_contract import resources, admit, MIB, bind_profile

class ResourceContracts(unittest.TestCase):
    def observed(self):
        p=resources(100)
        return dict(runtime_capacity=p['runtime_capacity'],project_quota=p['project_quota'],qualification_reserve=p['qualification_reserve'],free_bytes=p['required_free_bytes'],available_memory_bytes=p['required_available_memory_bytes'],vcpus=p['required_vcpus'],historical_collection=True,exec_retirement=True)
    def test_two_store_peak_and_full_peer_qualification_budget(self):
        p=admit(self.observed(),100)
        self.assertEqual(p['per_checkpoint_mib'],49344)
        self.assertEqual(p['runtime_capacity'],dict(vcpus=4,memory_mib=12288,disk_mib=147840))
        self.assertEqual(p['helper_total_disk_mib'],172416)
        self.assertEqual(p['required_free_bytes'],201088*MIB)
        self.assertEqual(resources(2)['runtime_capacity'],p['runtime_capacity'])
    def test_every_enforcement_point_and_dependency_fails_closed(self):
        original=self.observed()
        for field in ('runtime_capacity','project_quota','qualification_reserve'):
            bad=copy.deepcopy(original);bad[field]['disk_mib']-=1
            with self.assertRaises(ValueError):admit(bad,100)
        for field in ('free_bytes','available_memory_bytes','vcpus'):
            bad=copy.deepcopy(original);bad[field]-=1
            with self.assertRaises(ValueError):admit(bad,100)
        for field in ('historical_collection','exec_retirement'):
            bad=copy.deepcopy(original);bad[field]=False
            with self.assertRaises(ValueError):admit(bad,100)
        for cycles in (1,99,101,True):
            with self.assertRaises(ValueError):resources(cycles)

    def test_capacity_fields_require_integers(self):
        for section in ('runtime_capacity', 'project_quota', 'qualification_reserve'):
            bad = self.observed()
            bad[section]['vcpus'] = float(bad[section]['vcpus'])
            with self.subTest(section=section), self.assertRaises(ValueError):
                admit(bad, 2)

    def test_profile_binding_preserves_base_and_refuses_foreign_inputs(self):
        import hashlib
        from android_persistent_acceptance import KERNEL_SHA, PROFILE, canonical
        base={'version':1,'workspace':'/owned','persistent_network_mode':'isolated_no_nic'}
        args=dict(kernel_path='/candidate/kernel',kernel_sha256=KERNEL_SHA,
                  root_path='/candidate/root',root_sha256='a'*64,data_path='/candidate/data',data_sha256='b'*64,
                  guest_profile_sha256=hashlib.sha256(canonical(PROFILE)).hexdigest())
        bound=bind_profile(base,**args)
        self.assertNotIn('android_boot',base)
        self.assertEqual(bound['android_boot']['rootfs_sha256'],bound['rootfs']['sha256'])
        for field,value in [('guest_profile_sha256','f'*64),('kernel_sha256','f'*64),('root_path','/candidate/../foreign'),
                            ('root_path','//candidate/data'), ('kernel_path','/'), ('data_path',None),
                            ('kernel_path','/candidate/kernel\x00')]:
            bad=dict(args);bad[field]=value
            with self.assertRaises(ValueError):bind_profile(base,**bad)
        self.assertTrue(bind_profile(dict(base,restricted_network=True),**args)['restricted_network'])
        with self.assertRaises(ValueError):bind_profile(dict(base,persistent_network_mode='restricted_ipv4_egress'),**args)

if __name__=='__main__':unittest.main()
