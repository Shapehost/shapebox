import ast
from types import SimpleNamespace
import hashlib
import json
import tempfile
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch
from android_managed_fixture import AndroidCycles, runtime_contract, load, prepare, installed_apk, UPLOAD_CREATE_SCRIPT
from android_managed_contract import resources
from runtime_install_fixture import validate_installed_runtime

class ManagedAndroidTests(unittest.TestCase):
    def test_managed_android_wires_both_control_plane_and_node_relays(self):
        # Evaluate the real harness argv expression and relay assignments without
        # importing its host-mutating main function or launching subprocesses.
        source=Path(__file__).with_name('service_split_smoke.py')
        tree=ast.parse(source.read_text(),filename=str(source))
        launch=next(n for n in ast.walk(tree) if isinstance(n,ast.FunctionDef) and n.name=='launch')
        popen=next(n for n in ast.walk(launch) if isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and isinstance(n.func.value,ast.Name) and n.func.value.id=='subprocess' and n.func.attr=='Popen')
        keys={'desktop_relay','file_stream_relay'}
        statements=[]
        helpers=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in ('file_stream_enabled','file_transfer_control_plane_flags','file_transfer_node_flags')]
        for n in ast.walk(tree):
            if isinstance(n,ast.Expr) and isinstance(n.value,ast.Call) and isinstance(n.value.func,ast.Attribute) and isinstance(n.value.func.value,ast.Name) and n.value.func.value.id=='node_cfg' and n.value.func.attr=='update' and n.value.args and isinstance(n.value.args[0],ast.Call) and isinstance(n.value.args[0].func,ast.Name) and n.value.args[0].func.id=='file_transfer_node_flags':
                statements.append(n)
            if not isinstance(n,ast.If):continue
            if any(isinstance(a,ast.Assign) and any(isinstance(target,ast.Subscript) and isinstance(target.value,ast.Name) and target.value.id=='node_cfg' and isinstance(target.slice,ast.Constant) and target.slice.value in keys for target in a.targets) for a in n.body):
                statements.append(n)
        self.assertEqual(len(statements),2)
        class Options(SimpleNamespace):
            def __getattr__(self,name):return False
        for android,desktop,files,expected in [(True,False,False,keys),(False,False,False,set()),(False,True,False,{'desktop_relay'}),(False,False,True,{'file_stream_relay'})]:
            with self.subTest(android=android,desktop=desktop,files=files):
                env=dict(android_config={'cycles':2} if android else None,options=Options(desktop_candidate=desktop,file_stream=files),BIN=Path('/fixture/bin'),work=Path('/fixture/work'),preview_mode=False,node_cfg={})
                exec(compile(ast.Module(body=helpers,type_ignores=[]),str(source),'exec'),env)
                argv=eval(compile(ast.Expression(popen.args[0]),str(source),'eval'),env)
                exec(compile(ast.Module(body=statements,type_ignores=[]),str(source),'exec'),env)
                flags={key for key in keys if '--'+key.replace('_','-') in argv}
                self.assertEqual(flags,expected)
                self.assertEqual({key for key in keys if env['node_cfg'].get(key) is True},expected)
                self.assertEqual(argv[0],'/fixture/bin/control-plane')

    @unittest.skipUnless(hasattr(hashlib,'file_digest'),'Initrd preparation requires Python 3.11+')
    def test_profile_rechecks_managed_initrd_after_candidate_preparation(self):
        from paired_snapshot_fixture import prepare_initrd
        source=Path(__file__).with_name('service_split_smoke.py')
        tree=ast.parse(source.read_text())
        call,=[n for n in ast.walk(tree) if isinstance(n,ast.Call)
               and isinstance(n.func,ast.Name) and n.func.id=='prepare_initrd']
        code=compile(ast.Expression(call),str(source),'eval')
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            path=root/'initrd'
            pin=hashlib.sha256(b'approved').hexdigest()
            fixture=SimpleNamespace(root=root,profile={'kernel':'unchanged'})
            profile=root/'profile.json'
            profile.write_text(json.dumps(fixture.profile))
            env=dict(prepare_initrd=prepare_initrd,runtime_fixture=fixture,
                     options=SimpleNamespace(snapshot_initrd=path),android_config={'initrd_sha256':pin})
            # Simulate trusted ownership on an unprivileged test runner.
            info=SimpleNamespace(st_mode=0o100600,st_uid=0,st_nlink=1,st_size=8)
            with patch.object(Path,'lstat',return_value=info):
                path.write_bytes(b'replaced')
                with self.assertRaisesRegex(RuntimeError,'Initrd pin'):
                    eval(code,env)
                self.assertEqual(fixture.profile,{'kernel':'unchanged'})
                self.assertEqual(json.loads(profile.read_text()),fixture.profile)
                path.write_bytes(b'approved')
                self.assertEqual(eval(code,env)['sha256'],pin)
                self.assertEqual(json.loads(profile.read_text())['initrd']['sha256'],pin)
                env['android_config']=None
                path.write_bytes(b'ordinary')
                self.assertEqual(eval(code,env)['sha256'],hashlib.sha256(b'ordinary').hexdigest())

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
        required_kib = resources(2)['required_available_memory_bytes'] // 1024
        available = f'MemAvailable: {required_kib} kB\n'
        with patch('android_managed_fixture.private_read',read), \
                patch('android_managed_contract.shutil.disk_usage', return_value=SimpleNamespace(free=resources(2)['required_free_bytes'])) as disk, \
                patch.object(Path, 'read_text', return_value=available) as memory, \
                patch('android_managed_contract.os.sched_getaffinity', create=True, return_value=set(range(6))) as affinity:
            for cycles in (2,100):
                value['cycles'] = cycles
                with self.subTest(cycles=cycles):
                    disk.return_value.free -= 1
                    with self.assertRaisesRegex(ValueError, 'free_bytes'):
                        load('/config','/bins')
                    disk.return_value.free += 1
                    affinity.return_value = set(range(5))
                    with self.assertRaisesRegex(ValueError, 'vcpus'):
                        load('/config','/bins')
                    affinity.return_value = set(range(6))
                    memory.return_value = f'MemAvailable: {required_kib-1} kB\n'
                    with self.assertRaisesRegex(ValueError, 'available_memory_bytes'):
                        load('/config','/bins')
                    memory.return_value = available
                    self.assertEqual(load('/config','/bins')['cycles'],cycles)
                    disk.assert_called_with(Path('/var/lib/agents-cloud/runs'))
            for malformed in ('', available + available, available.replace('kB', 'B')):
                memory.return_value = malformed
                with self.assertRaisesRegex(ValueError, 'available_memory_bytes'):
                    load('/config','/bins')
            memory.return_value = available
            for name, bad in [('candidate', '/'), ('kernel', '//kernel'), ('apk', '/initrd'),
                              ('snapshot_initrd', '/initrd\x00'), ('kernel', None), ('apk_sha256', None),
                              ('kernel', '/inputs/caf\udcc3\udca9')]:
                original = value[name]
                value[name] = bad
                with self.subTest(field=name), self.assertRaises(ValueError):
                    load('/config','/bins')
                value[name] = original
            value['cycles']=3
            with self.assertRaises(ValueError):load('/config','/bins')
            value['cycles']=100;value['binary_sha256']['vmctl']='0'*64
            with self.assertRaises(ValueError):load('/config','/bins')

    def test_sampler_looks_up_only_the_named_container(self):
        from android_managed_fixture import sampler
        machine = dict(operation_id='a'*32, current_operation_id='b'*32)
        proof = dict(launched=dict(process=dict(pid=123)))
        seen = []
        def execute(argv):
            seen.append(argv)
            return ''
        with patch('runtime_ownership_fixture.read_record', return_value=({}, None)), \
                patch('runtime_ownership_fixture.verify', return_value=proof), \
                patch('android_persistent_acceptance.PersistentRuntime.request', return_value={}):
            sample = sampler(workspace='/fixture', state=lambda _: machine, execute=execute, progress={})
            with self.assertRaisesRegex(RuntimeError, 'container lost'):
                sample('run')
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0][:2], ['/bin/sh', '-c'])
        self.assertIn("/usr/bin/docker inspect --type container --format '{{.Id}}' agents-cloud-android)",
                      seen[0][2])

    def test_workspace_rechecked_before_candidate_binding(self):
        profile = {'workspace': '/fixture/runtime'}
        fixture = SimpleNamespace(profile=profile)
        r = resources(2)
        available = "MemAvailable: %d kB\n" % (r['required_available_memory_bytes'] // 1024)
        with patch.object(Path, 'read_text', return_value=available), \
                patch('android_managed_contract.os.sched_getaffinity', create=True, return_value=set(range(6))), \
                patch('android_managed_contract.shutil.disk_usage', return_value=SimpleNamespace(free=r['required_free_bytes']-1)) as disk:
            with self.assertRaisesRegex(ValueError, 'free_bytes'):
                prepare(fixture, {'candidate': '/fixture/candidate', 'cycles': 2})
            disk.assert_called_once_with(Path(profile['workspace']))
            self.assertEqual(fixture.profile, {'workspace': '/fixture/runtime'})

    def test_exact_capacity_installer_and_verifier(self):
        for count in (2,100):
            c=runtime_contract('/etc/shapebox-services/runtime-trust.json',count);r=resources(count)
            self.assertEqual(c['capacity']['disk_mib'],147840)
            node=dict(expected_node_id='n',auto_qualification=True,runtime_reconciliation=True,lifecycle_reconciliation=True,exec_reconciliation=True,helper_socket='/run/shapebox-helper/helper.sock')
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
        interactions=[]
        def interact(identity,sequence):
            interactions.append(sequence);return {"input_sequence":sequence}
        sample.input_probe=interact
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
                self.assertEqual(interactions,[1,2])
                self.assertEqual(strategy.progress["cycles"][-1]["input_response"],{"input_sequence":2})
                self.assertEqual(sum('install' in a for a in calls),1)
                self.assertEqual(sum('start' in a for a in calls),1)
                self.assertFalse(any('clear' in a or 'force-stop' in a for a in calls))

if __name__=='__main__':unittest.main()
