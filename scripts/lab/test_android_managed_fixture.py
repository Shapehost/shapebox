import hashlib
import json
import tempfile
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch
from android_managed_fixture import AndroidCycles, runtime_contract, load, installed_apk, UPLOAD_CREATE_SCRIPT
from android_managed_contract import resources
from runtime_install_fixture import validate_installed_runtime

class ManagedAndroidTests(unittest.TestCase):
    def test_exclusive_upload_preserves_existing_file_and_symlink(self):
        with tempfile.TemporaryDirectory() as directory:
            p=Path(directory)/'fixture.apk';p.write_bytes(b'preserve')
            link=Path(directory)/'alias.apk';link.symlink_to(p)
            for target in (p,link):
                r=subprocess.run(['/bin/sh','-c',UPLOAD_CREATE_SCRIPT,'sh',str(target)],capture_output=True)
                self.assertNotEqual(r.returncode,0)
                self.assertEqual(p.read_bytes(),b'preserve')
            fresh=Path(directory)/'fresh.apk'
            subprocess.run(['/bin/sh','-c',UPLOAD_CREATE_SCRIPT,'sh',str(fresh)],check=True)
            self.assertEqual(fresh.stat().st_mode & 0o777,0o600)

    def test_installed_package_provenance_rejects_ambiguous_or_foreign_bytes(self):
        path='/data/app/~~token/com.agentscloud.counter-token/base.apk';sha='a'*64
        def execute(argv):return 'package:'+path if 'pm' in argv else sha+'  '+path
        self.assertEqual(installed_apk(execute,['adb'],sha),path)
        for reply in ('', 'package:'+path+'\npackage:'+path, 'package:/data/app/../base.apk'):
            with self.assertRaises(ValueError):installed_apk(lambda argv:reply,['adb'],sha)
        with self.assertRaises(ValueError):installed_apk(execute,['adb'],'b'*64)

    def test_config_pins_and_exact_cycle_gate(self):
        blob=b'input';pin=hashlib.sha256(blob).hexdigest()
        value=dict(candidate='/candidate',apk='/fixture.apk',apk_sha256=pin,kernel='/kernel',snapshot_initrd='/initrd',initrd_sha256=pin,cycles=2,source_commit='a'*40,binary_sha256={n:pin for n in ('control-plane','node-agent','guest-agent','vmctl')})
        def read(path,bound):return json.dumps(value).encode() if str(path)=='/config' else blob
        with patch('android_managed_fixture.private_read',read):
            self.assertEqual(load('/config','/bins')['cycles'],2)
            value['cycles']=3
            with self.assertRaises(ValueError):load('/config','/bins')
            value['cycles']=100;value['binary_sha256']['vmctl']='0'*64
            with self.assertRaises(ValueError):load('/config','/bins')

    def test_exact_capacity_installer_and_verifier(self):
        for count in (2,100):
            c=runtime_contract('/etc/agents-cloud-services/runtime-trust.json',count);r=resources(count)
            self.assertEqual(c['capacity']['disk_mib'],147840)
            node=dict(expected_node_id='n',auto_qualification=True,runtime_reconciliation=True,lifecycle_reconciliation=True,exec_reconciliation=True,helper_socket='/run/agents-cloud-helper/helper.sock')
            helper=dict(runtime_trust_file=c['trust_file'],runtime_capacity=c['capacity'],qualification_reserve=c['qualification_reserve'])
            validate_installed_runtime('n',node,helper,{'node_id':'n'},android_cycles=count)
            helper['runtime_capacity']=dict(c['capacity'],disk_mib=45056)
            with self.assertRaises(RuntimeError):validate_installed_runtime('n',node,helper,{'node_id':'n'},android_cycles=count)
    def test_one_install_launch_and_retained_failure(self):
        class Disk:
            cycles=2;progress={}
            def suspend(self,*args):return {'id':'checkpoint'}
            def resume(self,*args):return {'id':'checkpoint'}
            def after_resume(self,*args):pass
        n=[1];calls=[];ready=[]
        def sample(run):return dict(run_id=run,boot_id='boot',pid=42,start_ticks=1,canary='canary',ram_sequence=n[0],durable_sequence=n[0],observed_disk_sequence=n[0])
        sample.ready=lambda:ready.append(True)
        with tempfile.TemporaryDirectory() as directory:
            p=Path(directory)/'counter.apk';p.write_bytes(b'apk'*4000);sha=hashlib.sha256(p.read_bytes()).hexdigest()
            def execute(argv,**kwargs):
                calls.append(argv)
                self.assertLessEqual(max(map(len,argv)),4096)
                self.assertLessEqual(kwargs.get('timeout',30000),30000)
                if argv[0].endswith('sha256sum'):return sha+'  file'
                if 'install' in argv:return 'Performing Push Install\nSuccess\n'
                if 'pm' in argv:return 'package:/data/app/~~token/com.agentscloud.counter-token/base.apk\n'
                if 'sha256sum' in argv:return sha+'  '+argv[-1]+'\n'
                return ''
            with patch('android_managed_fixture.private_read',lambda path,maximum:path.read_bytes()):
                strategy=AndroidCycles(disk=Disk(),execute=execute,config={'apk':str(p),'apk_sha256':sha},sample=sample,progress={})
                strategy.suspend(0,None,{})
                with self.assertRaises(ValueError):strategy.after_resume(0,{'generation':2})
                self.assertFalse(strategy.progress['completed']);self.assertIsNotNone(strategy.counter.pending)
                n[0]=2;strategy.after_resume(0,{'generation':2})
                n[0]=3;strategy.suspend(1,None,{})
                n[0]=4;strategy.after_resume(1,{'generation':3})
                self.assertTrue(strategy.progress['completed'])
                self.assertEqual(len(ready),1)
                self.assertEqual(sum('install' in a for a in calls),1)
                self.assertEqual(sum('start' in a for a in calls),1)
                self.assertFalse(any('clear' in a or 'force-stop' in a for a in calls))

if __name__=='__main__':unittest.main()
