import json,os,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from network_endpoint_transition import Host,OLD_RUN,EXPECTED_SOURCE,UNIT,STATE,OLD_BINARY,OLD_CREDENTIAL,TRANSITIONS,read_file,read_credential,digest,json_bytes,make_unit,validate_package,write_new,protected_package_path,pinned_input,executing_driver_matches,process_executable,transition_summary
from prepare_network_endpoint_transition import prepare

OLD_UNIT=('''[Service]
User=ac-net-fixture
Group=ac-net-fixture
ExecStart=/usr/local/bin/lab-network-endpoint --listen 0.0.0.0:80 --state-dir /var/lib/ac-net-fixture/state --credential-file /etc/ac-net-fixture/credential --run-id '''+OLD_RUN+'''
MemoryMax=128M
NoNewPrivileges=yes
''').encode()

class PreparationTests(unittest.TestCase):
    def setup(self,root):
        build=root/'build';prior=root/'prior';build.mkdir();prior.mkdir();(build/'bin').mkdir()
        binary=b'\x7fELF\x02'+b'\0'*13+b'\x3e\x00'+b'fixture-binary'
        pins={}
        for name in ('control-plane','node-agent','vmctl','guest-agent','lab-network-io','lab-network-gate-symbol','lab-network-endpoint'):
            write_new(build/'bin'/name,binary);pins[name]=digest(binary)
        write_new(build/'build-receipt.json',json_bytes(dict(source_commit=EXPECTED_SOURCE,binary_sha256=pins,source_archive_sha256='a'*64,source_manifest_sha256='b'*64)))
        write_new(prior/'deployment.json',json_bytes(dict(ready_run_id=OLD_RUN,binary_sha256=digest(binary),unit_sha256=digest(OLD_UNIT))))
        write_new(prior/'agents-cloud-network-endpoint.service',OLD_UNIT);write_new(prior/'endpoint.credential',b'a'*64+b'\n')
        driver=root/'driver.py';write_new(driver,b'# bounded driver fixture\n')
        return build,prior,driver
    def test_local_package_preserves_old_key_and_pins_new_bounds(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();build,prior,driver=self.setup(root);output=root/'prepared'
            before={p.name:p.read_bytes() for p in prior.iterdir()}
            result=prepare(build=build,prior=prior,output=output,driver=driver,driver_commit='c'*40)
            plan=validate_package(output)
            self.assertEqual(before,{p.name:p.read_bytes() for p in prior.iterdir()})
            self.assertNotEqual(result['new_run_id'],OLD_RUN)
            self.assertNotEqual(read_credential(output/'credential',os.getuid()),before['endpoint.credential'])
            unit=(output/'new.service').read_text();self.assertIn('--max-sequence 200000',unit);self.assertIn('--payload-bytes 32768',unit)
            self.assertIn('MemoryMax=128M',unit);self.assertEqual(plan['source_commit'],EXPECTED_SOURCE)
            self.assertEqual(os.stat(output/'credential').st_mode&0o777,0o400)
            os.chmod(output,0o700) # temporary test cleanup only
    def test_wrong_pin_symlink_and_public_secret_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();build,prior,driver=self.setup(root)
            (build/'bin'/'node-agent').write_bytes(b'changed')
            with self.assertRaises(RuntimeError):prepare(build=build,prior=prior,output=root/'bad',driver=driver,driver_commit='c'*40)
            self.assertFalse((root/'bad').exists())
            secret=prior/'endpoint.credential';secret.chmod(0o644)
            with self.assertRaises(RuntimeError):read_credential(secret,os.getuid())
            link=root/'link';link.symlink_to(driver)
            with self.assertRaises(OSError):read_file(link,65536,os.getuid())

    def test_executing_code_and_changed_input_do_not_self_certify(self):
        original=b'value=1\n';code=compile(original,'driver.py','exec')
        self.assertTrue(executing_driver_matches(original,code))
        self.assertFalse(executing_driver_matches(b'value=2\n',code))
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();package=root/'package';package.mkdir(mode=0o700);path=package/'new.service';write_new(path,b'pinned')
            p={'new_unit_sha256':digest(b'pinned')};self.assertEqual(pinned_input(package,p,'new.service','new_unit_sha256',16384),b'pinned')
            path.write_bytes(b'replaced')
            with self.assertRaises(RuntimeError):pinned_input(package,p,'new.service','new_unit_sha256',16384)
            alias=root/'alias';alias.symlink_to(package)
            with self.assertRaises(RuntimeError):protected_package_path(alias,os.getuid())
            root.chmod(0o777)
            with self.assertRaises(RuntimeError):protected_package_path(package,os.getuid())
            root.chmod(0o700)

    def test_rollback_summary_reports_original_active_cap(self):
        plan=dict(new_run_id='b'*32,old_run_id=OLD_RUN)
        value=transition_summary('rollback',plan,'/retained/transition')
        self.assertEqual((value['active_run_id'],value['max_sequence']),(OLD_RUN,100000))
        self.assertEqual(transition_summary('apply',plan,'/retained/transition')['max_sequence'],200000)

class StateTests(unittest.TestCase):
    def test_unknown_or_consumed_run_cannot_be_rolled_back_as_fresh(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);host=Host(root,uid=os.getuid(),gid=os.getgid());state=host.path(STATE);state.mkdir(parents=True,mode=0o700);(state/'owner.lock').touch(mode=0o600);lock=(state/'owner.lock').stat()
            value=dict(version=1,payload_bytes=32768,sequence=1,run_id='a'*32,max_sequence=200000,lock_device=lock.st_dev,lock_inode=lock.st_ino)
            write_new(state/'state.json',json_bytes(value))
            with self.assertRaises(RuntimeError):host.state()

@unittest.skipUnless(os.geteuid()==0 and sys.platform=='linux','isolated Linux root contract test only')
class RootTransitionTests(unittest.TestCase):
    def test_apply_rollback_preserves_old_state_inode_binary_and_key(self):
        with tempfile.TemporaryDirectory(dir='/run') as tmp:
            root=Path(tmp);host=self.fixture(root);p=host.plan;baseline=host.inspect(p);old_state=baseline['state'];old_key=host.path(OLD_CREDENTIAL).read_bytes();old_binary=host.path(OLD_BINARY).read_bytes()
            transition=host.apply(host.package,p,baseline,'a'*32)
            self.assertEqual(host.state(transition/'old-state'),old_state)
            self.assertEqual(host.path(OLD_CREDENTIAL).read_bytes(),old_key);self.assertEqual(host.path(OLD_BINARY).read_bytes(),old_binary)
            host.rollback(host.package,p,'a'*32)
            self.assertEqual(host.state(),old_state);self.assertEqual(host.path(UNIT).read_bytes(),OLD_UNIT)
            self.assertTrue((transition/'new-state-sequence-zero').is_dir())
    def test_consumed_new_run_refuses_before_stopping_service(self):
        with tempfile.TemporaryDirectory(dir='/run') as tmp:
            host=self.fixture(Path(tmp));host.apply(host.package,host.plan,host.inspect(host.plan),'a'*32)
            path=host.path(STATE)/'state.json';value=json.loads(path.read_text());value['sequence']=1;path.write_text(json.dumps(value));calls=len(host.calls)
            with self.assertRaises(RuntimeError):host.rollback(host.package,host.plan,'a'*32)
            self.assertEqual(len(host.calls),calls);self.assertTrue(host.active)
    def test_interrupted_archive_is_explicitly_recoverable(self):
        with tempfile.TemporaryDirectory(dir='/run') as tmp:
            host=self.fixture(Path(tmp));baseline=host.inspect(host.plan);original=host.phase
            def interrupted(path,value):
                if value['phase']=='archived':raise RuntimeError('injected after rename')
                return original(path,value)
            host.phase=interrupted
            with self.assertRaises(RuntimeError):host.apply(host.package,host.plan,baseline,'a'*32)
            transition=host.path(TRANSITIONS)/host.plan['new_run_id']
            self.assertEqual(json.loads((transition/'phase.json').read_text())['phase'],'stopped')
            self.assertTrue((transition/'old-state').is_dir());self.assertFalse(host.path(STATE).exists())
            host.phase=original;host.rollback(host.package,host.plan,'a'*32)
            self.assertEqual(host.state(),baseline['state'])
    def test_uncertain_start_keeps_record_and_never_rolls_back_automatically(self):
        with tempfile.TemporaryDirectory(dir='/run') as tmp:
            host=self.fixture(Path(tmp));original=host.control
            def uncertain(action):
                original(action)
                if action=='start':raise RuntimeError('lost start acknowledgement')
            host.control=uncertain
            with self.assertRaises(RuntimeError):host.apply(host.package,host.plan,host.inspect(host.plan),'a'*32)
            transition=host.path(TRANSITIONS)/host.plan['new_run_id']
            self.assertEqual(json.loads((transition/'phase.json').read_text())['phase'],'configured')
            self.assertTrue(host.active);self.assertEqual(host.state()['run_id'],host.plan['new_run_id'])
    def test_altered_unit_and_wrong_executable_inode_refused(self):
        with tempfile.TemporaryDirectory(dir='/run') as tmp:
            host=self.fixture(Path(tmp));baseline=host.inspect(host.plan)
            unit=(host.package/'new.service').read_bytes().replace(b'MemoryMax=128M',b'MemoryMax=infinity')
            (host.package/'new.service').write_bytes(unit);host.plan['new_unit_sha256']=digest(unit)
            # Baseline is refreshed to the altered plan, so only reconstruction
            # from the pinned old unit can catch this self-consistent package.
            baseline=host.inspect(host.plan)
            with self.assertRaises(RuntimeError):host.apply(host.package,host.plan,baseline,'a'*32)
            self.assertEqual(host.calls,[])
            actual=Path(os.readlink('/proc/'+str(os.getpid())+'/exe'))
            self.assertEqual(process_executable(os.getpid(),actual),digest(read_file(actual,64<<20,0)))
            with self.assertRaises(RuntimeError):process_executable(os.getpid(),host.path(OLD_BINARY))
    def test_incompatible_destination_refuses_before_service_stop(self):
        with tempfile.TemporaryDirectory(dir='/run') as tmp:
            host=self.fixture(Path(tmp));baseline=host.inspect(host.plan)
            destination=host.path('/etc/agents-cloud-network-witness');destination.mkdir(mode=0o700);os.chown(destination,host.uid,host.gid)
            with self.assertRaises(RuntimeError):host.apply(host.package,host.plan,baseline,'a'*32)
            self.assertEqual(host.calls,[]);self.assertEqual(host.state(),baseline['state'])
            self.assertEqual(host.path(OLD_CREDENTIAL).parent.stat().st_uid,61003)
    def fixture(self,root):
        class FakeHost(Host):
            active=True
            def __init__(self,root):super().__init__(root,uid=61003,gid=61003);self.calls=[]
            def runtime(self):
                args=self.path(UNIT).read_text().split('ExecStart=',1)[1].splitlines()[0].split()
                return dict(active=self.active,pid=123 if self.active else 0,**(dict(binary_path=args[0],binary_sha256=digest(self.path(args[0]).read_bytes()),start_ticks='1') if self.active else {}))
            def control(self,action):
                self.calls.append(action)
                if action=='stop':self.active=False
                if action=='start':
                    self.active=True
                    if not (self.path(STATE)/'state.json').exists():
                        args=self.path(UNIT).read_text().split('ExecStart=',1)[1].splitlines()[0].split();self.initialize(args[args.index('--run-id')+1],200000)
            def initialize(self,run,cap):
                state=self.path(STATE);state.mkdir(parents=True,exist_ok=True,mode=0o700);os.chown(state,self.uid,self.gid);os.chown(state.parent,self.uid,self.gid);os.chmod(state.parent,0o700);(state/'owner.lock').touch(mode=0o600);os.chown(state/'owner.lock',self.uid,self.gid);lock=(state/'owner.lock').stat();write_new(state/'state.json',json_bytes(dict(version=1,payload_bytes=32768,sequence=0,run_id=run,max_sequence=cap,lock_device=lock.st_dev,lock_inode=lock.st_ino)));os.chown(state/'state.json',self.uid,self.gid)
        host=FakeHost(root)
        for path,data in [(UNIT,OLD_UNIT),(OLD_BINARY,b'old-binary'),(OLD_CREDENTIAL,b'a'*64+b'\n'),('/etc/machine-id',b'a'*32+b'\n')]:
            file=host.path(path);file.parent.mkdir(parents=True,exist_ok=True);write_new(file,data,0o600 if path==OLD_CREDENTIAL else 0o755 if path==OLD_BINARY else 0o644)
        os.chown(host.path(OLD_CREDENTIAL),host.uid,host.gid);os.chown(host.path(OLD_CREDENTIAL).parent,host.uid,host.gid);os.chmod(host.path(OLD_CREDENTIAL).parent,0o700)
        host.initialize(OLD_RUN,100000);package=root/'package';package.mkdir(mode=0o700);binary=b'new-binary';run='b'*32;binary_path='/usr/local/lib/ac-net-fixture/releases/'+digest(binary)+'/lab-network-endpoint';credential_path='/etc/agents-cloud-network-witness/runs/'+run+'/credential';unit=make_unit(OLD_UNIT,run,binary_path,credential_path)
        p=dict(new_run_id=run,old_run_id=OLD_RUN,binary_path=binary_path,credential_path=credential_path,binary_sha256=digest(binary),old_binary_sha256=digest(b'old-binary'),old_credential_sha256=digest(b'a'*64+b'\n'),old_unit_sha256=digest(OLD_UNIT),new_unit_sha256=digest(unit),new_credential_sha256=digest(b'b'*64+b'\n'))
        for name,data in [('lab-network-endpoint',binary),('credential',b'b'*64+b'\n'),('new.service',unit)]:write_new(package/name,data)
        host.package=package;host.plan=p;return host

if __name__=='__main__':unittest.main()
