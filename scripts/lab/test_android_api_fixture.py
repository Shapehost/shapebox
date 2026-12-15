from contextlib import nullcontext
from types import SimpleNamespace
import argparse
import ast
import sys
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
    def test_exclusive_harness_mode_dispatches_without_snapshot_flags(self):
        source=Path(__file__).with_name('service_split_smoke.py');tree=ast.parse(source.read_text());main=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='main');statements=[]
        for n in main.body:
            statements.append(n)
            if isinstance(n,ast.Delete) and any(isinstance(t,ast.Attribute) and t.attr=='android_managed_config' for t in n.targets):break
        code=compile(ast.Module(body=statements,type_ignores=[]),str(source),'exec')
        for extra in ([],['--managed-checkpoint'],['--snapshot-initrd','/foreign'],['--android-managed-config','/other']):
            with self.subTest(extra=extra),patch.object(sys,'argv',['fixture','--android-api-config','/config',*extra]),patch.object(a,'load',return_value={'candidate':'/candidate','api_only':True}):
                env={'argparse':argparse,'__doc__':'test','BIN':Path('/bins')}
                if extra:
                    with patch('sys.stderr'),self.assertRaises(SystemExit):exec(code,env)
                else:
                    exec(code,env);options=env['options'];self.assertTrue(options.runtime_install_policy);self.assertEqual(options.linux_product_candidate,'/candidate');self.assertFalse(options.managed_checkpoint);self.assertFalse(options.checkpoint_io_reliability);self.assertIsNone(options.snapshot_initrd)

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
            for name,change in [('cycles',2),('snapshot_initrd','/initrd'),('apk','/x/../app.apk'),('apk','//app.apk'),('kernel','/app.apk'),('candidate','/'),('kernel',None),('source_commit','main'),('apk_sha256','f'*64)]:
                original=copy.deepcopy(value);value[name]=change
                with self.assertRaises(ValueError):a.load('/config','/bin')
                value.clear();value.update(original)
            value['binary_sha256']['guest-agent']='f'*64
            with self.assertRaises(ValueError):a.load('/config','/bin')
    def test_installed_identity_capacity_and_both_relays(self):
        r=a.runtime_contract('/etc/agents-cloud-services/runtime-trust.json');policy={'version':1,'node':{'memory_max_bytes':256<<20,'swap_max_bytes':0,'transfer_slots':1},'host':{'system_reserve_bytes':2<<30,'helper_reserve_bytes':256<<20,'node_reserve_bytes':256<<20,'runtime_budget_bytes':12<<30}}
        node=dict(expected_node_id='node',helper_socket='/run/agents-cloud-helper/helper.sock',**{k:True for k in ('auto_qualification','runtime_reconciliation','lifecycle_reconciliation','exec_reconciliation','desktop_relay','file_stream_relay')})
        helper=dict(runtime_trust_file=r['trust_file'],runtime_capacity=r['capacity'],qualification_reserve=r['qualification_reserve'],resource_policy=policy)
        a.validate_installed(node,helper,{'node_id':'node'},'node',policy)
        for k in ('desktop_relay','file_stream_relay','auto_qualification','runtime_reconciliation'):
            bad=dict(node);bad[k]=False
            with self.assertRaises(ValueError):a.validate_installed(bad,helper,{'node_id':'node'},'node',policy)
        bad=copy.deepcopy(helper);bad['qualification_reserve']['memory_mib']-=1
        with self.assertRaises(ValueError):a.validate_installed(node,bad,{'node_id':'node'},'node',policy)
    def test_run_uses_one_public_machine_and_waits_for_browser_before_cleanup(self):
        r=a.resources();contract=a.runtime_contract('/etc/agents-cloud-services/runtime-trust.json');policy={'version':1,'node':{'memory_max_bytes':256<<20,'swap_max_bytes':0,'transfer_slots':1},'host':{'system_reserve_bytes':2<<30,'helper_reserve_bytes':256<<20,'node_reserve_bytes':256<<20,'runtime_budget_bytes':12<<30}}
        node=dict(expected_node_id='n',helper_socket='/run/agents-cloud-helper/helper.sock',**{k:True for k in ('auto_qualification','runtime_reconciliation','lifecycle_reconciliation','exec_reconciliation','desktop_relay','file_stream_relay')})
        helper=dict(runtime_trust_file=contract['trust_file'],runtime_capacity=contract['capacity'],qualification_reserve=contract['qualification_reserve'],resource_policy=policy)
        generation=dict(runtime_profile=a.SHAPE,runtime_profile_sha256=a.SHAPE_SHA,artifacts={'rootfs':'root','data_disk':'data'},resource_envelope=dict(version=1,policy=policy,fleet=contract['capacity'],qualification_reserve=contract['qualification_reserve'],node_executable_sha256='nsha'))
        identity=dict(node_id='n',qualification=dict(accepted=True,receipt={'host_generation':generation}))
        def read(path,*args,**kwargs):return json.dumps({'identity.json':identity,'node.json':node,'helper.json':helper,'runtime-trust.json':{'node_id':'n'}}[path.name])
        calls=[];created=0;deleted=False;browser=[];queries=[]
        def request(path,body=None):
            nonlocal created,deleted
            calls.append((path,body))
            if path=='/v1/projects':return 200,{'projects':[{'id':'p'}]}
            if path=='/v1/node-artifact-policies':return 200,{'id':'policy'}
            if path.startswith(('/v1/node-capacities/','/v1/project-quotas/')):return 204,{}
            if path=='/v1/machine-templates':return 200,{'template':{'id':'t'}}
            if path=='/v1/projects/p/machines':
                if body is None:return 200,{'machines':[{'id':'m','observed_state':'deleted' if deleted else 'running','generation':1}]}
                created+=1;return (202,{'machine':{'id':'m'}}) if created==1 else (409,{})
            if path.endswith('/m/delete'):
                self.assertTrue(browser);deleted=True;return 202,{}
            self.fail('Unexpected API '+path)
        fixture=SimpleNamespace(profile={'rootfs':{'path':'root'},'data_disk':{'path':'data'}});progress={}
        with patch.object(a,'provision_test_identities',return_value={'viewer':{'user_id':'v','password':'private'},'foreign_owner':{'user_id':'f','password':'private'}}),patch.object(Path,'read_text',read),patch('linux_product_fixture.digest',side_effect=lambda path:path),patch('desktop_fixture.browser_relay',return_value=nullcontext({'relay_ip':'10.0.0.1','relay_port':443})),patch.object(a,'browser_hold',side_effect=lambda *args:browser.append(True)):
            a.run(android_config={'binary_sha256':{'node-agent':'nsha'}},android_api_policy=policy,work=Path('/owned'),fixture=fixture,provenance={'root_sha256':'root','data_sha256':'data'},request=request,origin='https://localhost:443',password='fixture',sql=queries.append,progress=progress)
        self.assertTrue(progress['completed']);self.assertEqual(created,2);self.assertTrue(deleted);self.assertEqual(len(queries),1)
        self.assertEqual(next(body for path,body in calls if path.startswith('/v1/project-quotas/'))['machines'],1)
        self.assertIn('resource_policy_sha256',next(body for path,body in calls if path.startswith('/v1/node-capacities/')))

    def test_extra_identities_use_normal_admin_provisioning(self):
        calls=[];users=['e'*32,'a'*32,'b'*32]
        def request(path,body):
            calls.append((path,body))
            if path=='/v1/admin/users':return 200,{'user_id':users.pop(0)}
            if path.endswith('/members/'+'a'*32):return 200,{'project_id':'c'*32,'user_id':'a'*32,'role':'viewer'}
            if path.endswith('/members/'+'e'*32):return 200,{'project_id':'c'*32,'user_id':'e'*32,'role':'operator'}
            if path=='/v1/admin/projects':return 200,{'project_id':'d'*32,'user_id':'b'*32}
            self.fail(path)
        result=a.provision_test_identities(request,'c'*32)
        self.assertEqual(len(calls),6);self.assertEqual(result['foreign_owner']['project_id'],'d'*32)
        self.assertNotEqual(result['viewer']['password'],result['foreign_owner']['password'])
        self.assertTrue(all(path.startswith('/v1/admin/') for path,body in calls))
        for code in (403,409,503):
            with self.assertRaises(ValueError):a.provision_test_identities(lambda *args:(code,{}),'c'*32)

    def receipt(self):
        value=dict(receipt_id='token',project_id='project',machine_id='machine',checks={k:True for k in a.BROWSER_CHECKS},operation_ids={k:n*32 for k,n in zip(('describe','install','list','launch'),'1234')},transfer_id='5'*32,package='com.agentscloud.counter',installed_sha256='a'*64,binding=dict(version=2,guest_boot_id='11111111-1111-1111-1111-111111111111',agent_epoch='b'*32,profile_sha256=hashlib.sha256(canonical(PROFILE)).hexdigest(),container_id='c'*64,container_epoch='d'*64),screenshot=dict(width=720,height=1280,sha256='e'*64))
        value['version']=2
        ids={name:format(i+1,'032x') for i,name in enumerate(a.BROWSER_OPERATIONS)};value['operation_ids']=ids
        initial='1'*32
        value['product_proofs']=dict(
            results={name:dict(operation_id=ids[name],action='orientation' if name.startswith('orientation_') else 'list' if name=='list_after_uninstall' else name,status='completed',exit_code=0,timed_out=False,canceled=False,truncated=False,binding=dict(value['binding'])) for name in a.BROWSER_OPERATIONS[4:]},
            logcat=dict(bytes=32,sha256='f'*64,truncated=False),
            text=dict(helper_sha256=a.TEXT_IME_SHA,focused_package='com.example.focusprobe',submitted_sha256=hashlib.sha256(a.TEXT_PROBE.encode()).hexdigest(),observed_sha256=hashlib.sha256(a.TEXT_PROBE.encode()).hexdigest(),display_epoch=initial,replay_operation_id=ids['text'],observed_occurrences=1),
            orientation=dict(initial_epoch=initial,landscape=dict(epoch='2'*32,ready=True,width=1280,height=720,sha256='a'*64,desktop_session_id='a'*32),portrait=dict(epoch='3'*32,ready=True,width=720,height=1280,sha256='b'*64,desktop_session_id='b'*32)),
            uninstall=dict(package=value['package'],absent=True,list_operation_id=ids['list_after_uninstall']))
        return value
    def test_browser_receipt_needs_all_proofs_and_exact_identity(self):
        kwargs=dict(token='token',project='project',machine='machine',apk_sha256='a'*64);a.validate_browser_receipt(self.receipt(),**kwargs)
        for field in ('receipt_id','project_id','machine_id','installed_sha256'):
            bad=self.receipt();bad[field]='foreign'
            with self.assertRaises(ValueError):a.validate_browser_receipt(bad,**kwargs)
        for check in a.BROWSER_CHECKS:
            bad=self.receipt();bad['checks'][check]=False
            with self.assertRaises(ValueError):a.validate_browser_receipt(bad,**kwargs)
        for category,key,value in [('binding','container_epoch',''),('binding','version',1),('binding','profile_sha256','f'*64),('screenshot','width',1280),('operation_ids','install',format(1,'032x'))]:
            bad=self.receipt();bad[category][key]=value
            with self.assertRaises(ValueError):a.validate_browser_receipt(bad,**kwargs)

    def test_expanded_receipt_refuses_each_omitted_gate_and_legacy(self):
        kwargs=dict(token='token',project='project',machine='machine',apk_sha256='a'*64)
        for group in ('checks','operation_ids','product_proofs'):
            for key in self.receipt()[group]:
                bad=self.receipt();del bad[group][key]
                with self.subTest(group=group,key=key),self.assertRaises(ValueError):a.validate_browser_receipt(bad,**kwargs)
        for key in ('version','product_proofs'):
            bad=self.receipt();del bad[key]
            with self.assertRaises(ValueError):a.validate_browser_receipt(bad,**kwargs)
        for version in (1,True,'2'):
            bad=self.receipt();bad['version']=version
            with self.assertRaises(ValueError):a.validate_browser_receipt(bad,**kwargs)
        for name in a.BROWSER_OPERATIONS[4:]:
            for change in ('pending','foreign_binding','foreign_operation','failed','canceled','timed_out','truncated'):
                bad=self.receipt();r=bad['product_proofs']['results'][name]
                if change=='pending':r['status']='pending'
                elif change=='foreign_binding':r['binding']['container_epoch']='f'*64
                elif change=='foreign_operation':r['operation_id']='f'*32
                elif change=='failed':r['exit_code']=1
                else:r[change]=True
                with self.subTest(name=name,change=change),self.assertRaises(ValueError):a.validate_browser_receipt(bad,**kwargs)
    def test_expanded_receipt_rejects_false_text_rotation_log_and_removal_proofs(self):
        kwargs=dict(token='token',project='project',machine='machine',apk_sha256='a'*64)
        cases=[(('logcat','truncated'),True),(('logcat','bytes'),1025),(('logcat','bytes'),True),(('text','helper_sha256'),'0'*64),
            (('text','observed_sha256'),'0'*64),(('text','observed_occurrences'),2),(('text','replay_operation_id'),'f'*32),
            (('text','display_epoch'),'f'*32),(('orientation','landscape','epoch'),'1'*32),
            (('orientation','landscape','ready'),False),(('orientation','landscape','width'),720),
            (('orientation','portrait','epoch'),'2'*32),(('orientation','portrait','desktop_session_id'),'a'*32),
            (('uninstall','absent'),False),(('uninstall','package'),'foreign.app'),(('uninstall','list_operation_id'),'f'*32)]
        for path,new in cases:
            bad=self.receipt();target=bad['product_proofs']
            for key in path[:-1]:target=target[key]
            target[path[-1]]=new
            with self.subTest(path=path),self.assertRaises(ValueError):a.validate_browser_receipt(bad,**kwargs)

if __name__=='__main__':unittest.main()
