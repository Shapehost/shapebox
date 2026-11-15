import copy
import hashlib
import json
from pathlib import Path
import unittest
from unittest.mock import patch
import android_api_fixture as a
from android_managed_contract import resources as managed_resources
from android_persistent_acceptance import PROFILE,canonical

class SingleAndroidAPIContracts(unittest.TestCase):
    def observed(self):
        r=a.resources();return dict(runtime_capacity=r['runtime_capacity'],qualification_reserve=r['qualification_reserve'],project_quota=r['project_quota'],available_memory_bytes=r['required_available_memory_bytes'],free_bytes=r['required_free_bytes'],vcpus=4)
    def test_one_slot_full_shape_and_existing_managed_gate_unchanged(self):
        r=a.admit(self.observed());self.assertEqual(r['project_quota']['machines'],1);self.assertEqual(r['shape']['memory_mib'],4096)
        self.assertEqual(r['runtime_capacity'],dict(vcpus=2,memory_mib=6144,disk_mib=24576));self.assertEqual(r['qualification_reserve'],r['runtime_capacity'])
        full=managed_resources(2);self.assertEqual(full['required_vcpus'],6);self.assertEqual(full['required_available_memory_bytes'],20992*1024**2)
        for key in ('available_memory_bytes','free_bytes','vcpus'):
            bad=copy.deepcopy(self.observed());bad[key]-=1
            with self.assertRaises(ValueError):a.admit(bad)
        for key in ('runtime_capacity','qualification_reserve','project_quota'):
            bad=copy.deepcopy(self.observed());bad[key]['memory_mib']-=1
            with self.assertRaises(ValueError):a.admit(bad)
    def config(self):
        sha=hashlib.sha256(b'fixture').hexdigest();return dict(candidate='/candidate',apk='/app.apk',apk_sha256=sha,kernel='/kernel',source_commit='a'*40,binary_sha256={n:sha for n in ('control-plane','node-agent','guest-agent','vmctl')})
    def test_config_refuses_checkpoint_and_wrong_source_inputs(self):
        value=self.config()
        def read(path,limit):return json.dumps(value).encode() if path==Path('/config') else b'fixture'
        with patch.object(a,'private_read',read):
            self.assertTrue(a.load('/config','/bin')['api_only'])
            for name,change in [('cycles',2),('snapshot_initrd','/initrd'),('apk','/x/../app.apk'),('source_commit','main'),('apk_sha256','f'*64)]:
                original=copy.deepcopy(value);value[name]=change
                with self.assertRaises(ValueError):a.load('/config','/bin')
                value.clear();value.update(original)
            value['binary_sha256']['guest-agent']='f'*64
            with self.assertRaises(ValueError):a.load('/config','/bin')
    def test_installed_identity_capacity_and_both_relays(self):
        r=a.runtime_contract('/etc/agents-cloud-services/runtime-trust.json');policy={'host':{'runtime_budget_bytes':12<<30}}
        node=dict(expected_node_id='node',helper_socket='/run/agents-cloud-helper/helper.sock',**{k:True for k in ('auto_qualification','runtime_reconciliation','lifecycle_reconciliation','exec_reconciliation','desktop_relay','file_stream_relay')})
        helper=dict(runtime_trust_file=r['trust_file'],runtime_capacity=r['capacity'],qualification_reserve=r['qualification_reserve'],resource_policy=policy)
        a.validate_installed(node,helper,{'node_id':'node'},'node',policy)
        for k in ('desktop_relay','file_stream_relay','auto_qualification','runtime_reconciliation'):
            bad=dict(node);bad[k]=False
            with self.assertRaises(ValueError):a.validate_installed(bad,helper,{'node_id':'node'},'node',policy)
        bad=copy.deepcopy(helper);bad['qualification_reserve']['memory_mib']-=1
        with self.assertRaises(ValueError):a.validate_installed(node,bad,{'node_id':'node'},'node',policy)
    def receipt(self):
        return dict(receipt_id='token',project_id='project',machine_id='machine',checks={k:True for k in a.BROWSER_CHECKS},operation_ids={k:n*32 for k,n in zip(('describe','install','list','launch'),'1234')},transfer_id='5'*32,package='com.agentscloud.counter',installed_sha256='a'*64,binding=dict(version=2,guest_boot_id='11111111-1111-1111-1111-111111111111',agent_epoch='b'*32,profile_sha256=hashlib.sha256(canonical(PROFILE)).hexdigest(),container_id='c'*64,container_epoch='d'*64),screenshot=dict(width=720,height=1280,sha256='e'*64))
    def test_browser_receipt_needs_all_proofs_and_exact_identity(self):
        kwargs=dict(token='token',project='project',machine='machine',apk_sha256='a'*64);a.validate_browser_receipt(self.receipt(),**kwargs)
        for field in ('receipt_id','project_id','machine_id','installed_sha256'):
            bad=self.receipt();bad[field]='foreign'
            with self.assertRaises(ValueError):a.validate_browser_receipt(bad,**kwargs)
        for check in a.BROWSER_CHECKS:
            bad=self.receipt();bad['checks'][check]=False
            with self.assertRaises(ValueError):a.validate_browser_receipt(bad,**kwargs)
        for category,key,value in [('binding','container_epoch',''),('binding','version',1),('binding','profile_sha256','f'*64),('screenshot','width',1280),('operation_ids','install','1'*32)]:
            bad=self.receipt();bad[category][key]=value
            with self.assertRaises(ValueError):a.validate_browser_receipt(bad,**kwargs)

if __name__=='__main__':unittest.main()
