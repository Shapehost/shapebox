"""Explicit local-container tests with real systemd/freezer and synthetic agents.

Never run on a lab/production host. The two stub binaries are built from the
adjacent fixture source. Device aliases are synthetic; no KVM VM is created.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

import checkpoint_transition_handoff as h

ROOT=Path('/opt/handoff-test')


def run(*args):
    return subprocess.run(args,check=True,capture_output=True,text=True,timeout=45).stdout


def pin(path):return dict(path=str(path),sha256=h.digest(path))


def write(path,raw,mode=0o600):
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_bytes(raw if isinstance(raw,bytes) else json.dumps(raw).encode());path.chmod(mode)
    return pin(path)


class CrashHandoff(h.Handoff):
    def record(self,stage,**fields):
        super().record(stage,**fields)
        if stage==os.environ.get('HANDOFF_CRASH_STAGE'):os._exit(77)
    def replace(self,destination,raw):
        super().replace(destination,raw)
        if os.environ.get('HANDOFF_CRASH_STAGE')=='partial-target' and self.r['stage']=='target_files_intent' and destination.endswith(h.UNITS[0]):os._exit(77)
    def helper_running(self,expected):
        row=super().helper_running(expected)
        if self.r and os.environ.get('HANDOFF_CRASH_STAGE')=='target-live' and self.r['stage']=='target_helper_start_intent' and expected==self.r['config']['target_binary']['sha256']:os._exit(77)
        return row
    def command(self,*args):
        if args==('/usr/bin/systemctl','stop',h.UNITS[1]) and self.r['stage']=='kill_intent':
            # Wait beyond the fixture's RestartSec to expose an unwanted restart
            # before issuing a stop job (which would otherwise hide the race).
            import time
            time.sleep(.4)
            row=self.service(h.UNITS[1])
            h.require(row['MainPID']=='0' and row['ActiveState'] in ('inactive','failed'),'Killed helper restarted before stop')
            self.r['no_restart_after_frozen_kill']=True
            if os.environ.get('HANDOFF_CRASH_STAGE')=='after-kill':os._exit(77)
        return super().command(*args)


@unittest.skipUnless(os.environ.get('AGENTS_HANDOFF_TEST_CONTAINER')=='isolated-local-systemd','requires explicit isolated systemd fixture')
class SystemdHandoffTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        h.require(Path('/.dockerenv').exists() and Path('/proc/1/comm').read_text().strip()=='systemd','Refuse non-container systemd')
        h.require(not any((Path('/etc/systemd/system')/u).exists() for u in h.UNITS),'Refuse pre-existing project units')
        h.require((ROOT/'source').is_file() and (ROOT/'target').is_file(),'Synthetic binaries required')
        # /dev/kvm is a synthetic identity using /dev/full's major/minor.
        # Ordinary /dev/null descriptors remain distinct. Never open real KVM.
        h.require(not Path('/dev/kvm').exists(),'Refuse real/existing KVM device')
        os.mknod('/dev/kvm',stat.S_IFCHR|0o600,os.makedev(1,7))
        os.mknod('/opt/handoff-test/alternate-device',stat.S_IFCHR|0o600,os.makedev(1,7))

    @classmethod
    def tearDownClass(cls):
        for path in ('/dev/kvm','/opt/handoff-test/alternate-device'):
            p=Path(path)
            if p.exists():
                h.require(p.stat().st_rdev==os.makedev(1,7),'Synthetic device identity changed')
                p.unlink()

    def setUp(self):
        self.base=Path(tempfile.mkdtemp(prefix='handoff-',dir='/run'));self.base.chmod(0o700)
        source_sha=h.digest(ROOT/'source');target_sha=h.digest(ROOT/'target')
        self.source=Path('/opt/agents-cloud-services/releases')/source_sha/'node-agent'
        self.target_release=Path('/opt/agents-cloud-services/releases')/target_sha
        self.source.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(ROOT/'source',self.source);self.source.chmod(0o555)
        self.c=dict(version=1,scope='isolated_m5_same_boot_binary_handoff',boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),installed_binary=pin(self.source),target_binary=pin(ROOT/'target'),units={},target_units={},configs=[],deadline_seconds=60)
        config=Path('/etc/agents-cloud-services');config.mkdir(exist_ok=True)
        values={'helper.json':{'smoke_profile_file':str(config/'smoke-profile.json'),'runtime_trust_file':str(config/'runtime-trust.json'),'resource_policy':{'fixture':True},'runtime_capacity':{'fixture':True}},'smoke-profile.json':{'cgroup_root':'/sys/fs/cgroup/system.slice/agents-cloud-helper.service'},'node.json':{'fixture':True},'runtime-trust.json':{'fixture':True},'preflight.json':{'artifacts':[{'kind':'node-agent',**pin(self.source)}]}}
        for name,value in values.items():self.c['configs'].append(write(config/name,value))
        target_preflight={'artifacts':[{'kind':'node-agent','path':str(self.target_release/'node-agent'),'sha256':target_sha}]}
        self.c['target_preflight']=write(self.base/'target-preflight.json',target_preflight)
        self.c['installer_journal']=write(self.base/'installer.json',{'fixture':'immutable installer journal'})
        self.config_path=self.base/'config.json';self.work=self.base/'work'

    def start_fixture(self,device=False):
        for unit in h.UNITS:
            helper=unit==h.UNITS[1]
            env='Environment=HANDOFF_THREAD_DEVICE=/opt/handoff-test/alternate-device\n' if helper and device else ''
            raw=('[Unit]\nDescription=isolated handoff fixture\n[Service]\nType='+('notify' if helper else 'simple')+'\nExecStart='+str(self.source)+(' helper' if helper else ' run')+'\nRestart=on-failure\nRestartSec=100ms\nTimeoutStartSec=10s\nTimeoutStopSec=5s\nDelegate=yes\n'+env).encode()
            self.c['units'][unit]=write(Path('/etc/systemd/system')/unit,raw,0o644)
            self.c['target_units'][unit]=write(self.base/(unit+'.target'),raw.replace(str(self.source).encode(),str(self.target_release/'node-agent').encode()))
        write(self.config_path,self.c)
        run('/usr/bin/systemctl','daemon-reload')
        for unit in reversed(h.UNITS):run('/usr/bin/systemctl','start',unit)
        self.original_helper=run('/usr/bin/systemctl','show',h.UNITS[1],'-p','MainPID','--value').strip()

    def execute(self,stage=None):
        env=dict(os.environ);env['HANDOFF_CRASH_STAGE']=stage or ''
        code="from test_checkpoint_transition_handoff_systemd import *; c=h.load_config(sys.argv[1]); w=Path(sys.argv[2]); w.mkdir(mode=0o700); CrashHandoff(w).run(c)"
        return subprocess.run([sys.executable,'-c',code,str(self.config_path),str(self.work)],capture_output=True,text=True,timeout=90,env=env)

    def recover(self):
        return subprocess.run([sys.executable,str(ROOT/'checkpoint_transition_handoff.py'),'--work-dir',str(self.work),'--recover','--execute-isolated-lab-handoff'],capture_output=True,text=True,timeout=90)

    def assert_source(self):
        for unit in h.UNITS:self.assertEqual(h.digest(Path('/etc/systemd/system')/unit),self.c['units'][unit]['sha256'])
        self.assertEqual(h.digest(self.source),self.c['installed_binary']['sha256'])
        self.assertEqual(h.digest(self.c['installer_journal']['path']),self.c['installer_journal']['sha256'])
        self.assertEqual(run('/usr/bin/systemctl','show',h.UNITS[1],'-p','Restart','--value').strip(),'on-failure')
        self.assertEqual(run('/usr/bin/systemctl','is-active',*h.UNITS).split(),['active','active'])

    def tearDown(self):
        # Only this freshly created fixture container and its exact synthetic
        # service names are touched. A frozen refusal must be thawed for teardown.
        group=Path('/sys/fs/cgroup/system.slice/agents-cloud-helper.service')
        if group.exists():(group/'cgroup.freeze').write_text('0')
        for unit in h.UNITS:subprocess.run(['/usr/bin/systemctl','stop',unit],capture_output=True,timeout=10)
        for unit in h.UNITS:(Path('/etc/systemd/system')/unit).unlink(missing_ok=True)
        run('/usr/bin/systemctl','daemon-reload');subprocess.run(['/usr/bin/systemctl','reset-failed'],capture_output=True)
        shutil.rmtree(self.target_release,ignore_errors=True)
        shutil.rmtree('/etc/agents-cloud-services',ignore_errors=True)
        shutil.rmtree(self.base,ignore_errors=True)

    def test_untrusted_ancestor_refused(self):
        parent=self.base/'unsafe';parent.mkdir(mode=0o700)
        child=parent/'private';child.mkdir(mode=0o700)
        leaf=child/'input';leaf.write_bytes(b'pinned');leaf.chmod(0o600)
        parent.chmod(0o777)
        with self.assertRaisesRegex(RuntimeError,'directory ancestor'):h.pin_file(pin(leaf))
        parent.chmod(0o700);os.chown(parent,12345,12345)
        with self.assertRaisesRegex(RuntimeError,'directory ancestor'):h.pin_file(pin(leaf))
        os.chown(parent,0,0)
        self.assertEqual(h.pin_file(pin(leaf)),leaf)

    def test_complete_and_restart_suppression(self):
        self.start_fixture();p=self.execute();self.assertEqual(p.returncode,0,p.stderr)
        receipt=json.loads((self.work/'handoff.json').read_text());self.assertTrue(receipt['completed']);self.assertTrue(receipt['no_restart_after_frozen_kill']);self.assertFalse(receipt['runtime_acceptance'])
        self.assertEqual(h.digest(self.source),self.c['installed_binary']['sha256'])
        self.assertEqual(h.digest(self.c['installer_journal']['path']),self.c['installer_journal']['sha256'])

    def test_thread_private_device_refuses_and_restores(self):
        self.start_fixture(device=True)
        pid=self.original_helper
        leader=[os.readlink(p) for p in (Path('/proc')/pid/'fd').iterdir()]
        self.assertNotIn('/opt/handoff-test/alternate-device',leader)
        task=[os.readlink(p) for p in (Path('/proc')/pid/'task').glob('*/fd/*')]
        self.assertIn('/opt/handoff-test/alternate-device',task)
        p=self.execute();self.assertNotEqual(p.returncode,0)
        self.assert_source();self.assertEqual(run('/usr/bin/systemctl','show',h.UNITS[1],'-p','MainPID','--value').strip(),pid)
        self.assertTrue(json.loads((self.work/'handoff.json').read_text())['rollback_completed'])

    def test_crash_recovery_boundaries(self):
        for stage in ('restart_suppressed','frozen','partial-target','target-live'):
            with self.subTest(stage=stage):
                self.start_fixture();p=self.execute(stage);self.assertEqual(p.returncode,77,p.stderr)
                r=self.recover();self.assertEqual(r.returncode,0,r.stderr);self.assert_source()
                if stage in ('restart_suppressed','frozen'):self.assertEqual(run('/usr/bin/systemctl','show',h.UNITS[1],'-p','MainPID','--value').strip(),self.original_helper)
                self.tearDown();self.setUp()

    def test_kill_boundary_recovery(self):
        for stage in ('kill_intent','after-kill'):
            with self.subTest(stage=stage):
                try:
                    self.start_fixture();p=self.execute(stage)
                    self.assertEqual(p.returncode,77,p.stderr)
                    before=run('/usr/bin/systemctl','show',h.UNITS[1],'-p','MainPID','--value').strip()
                    self.assertEqual(before,self.original_helper if stage=='kill_intent' else '0')
                    r=self.recover();self.assertEqual(r.returncode,0,r.stderr);self.assert_source()
                    after=run('/usr/bin/systemctl','show',h.UNITS[1],'-p','MainPID','--value').strip()
                    if stage=='kill_intent':self.assertEqual(after,self.original_helper)
                    else:self.assertNotEqual(after,self.original_helper)
                finally:
                    self.tearDown();self.setUp()

    def test_reopened_admission_refuses_recovery(self):
        self.start_fixture();p=self.execute('target_admission_reopen_intent');self.assertEqual(p.returncode,77,p.stderr)
        before=run('/usr/bin/systemctl','show',h.UNITS[1],'-p','MainPID','--value')
        r=self.recover();self.assertNotEqual(r.returncode,0);self.assertEqual(run('/usr/bin/systemctl','show',h.UNITS[1],'-p','MainPID','--value'),before)

if __name__=='__main__':unittest.main()
