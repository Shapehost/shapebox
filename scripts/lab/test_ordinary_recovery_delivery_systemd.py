"""Opt-in disposable-container systemd acceptance of delivery, not host recovery."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

import checkpoint_transition_delivery as d
import ordinary_recovery_delivery as r


def ctl(*args):
    return subprocess.run(['/usr/bin/systemctl', *args], check=True, capture_output=True, text=True, timeout=30).stdout


def pin(p): return {'path':str(p),'sha256':hashlib.sha256(p.read_bytes()).hexdigest()}


class CrashDelivery(r.RecoveryDelivery):
    def stage(self, stage, **fields):
        super().stage(stage, **fields)
        if stage == os.environ.get('RECOVERY_WRAPPER_CRASH_STAGE'): os._exit(77)


@unittest.skipUnless(os.environ.get('AGENTS_STOPPED_DELIVERY_CONTAINER') == 'isolated-local-systemd', 'requires isolated systemd fixture')
class SystemdStoppedDeliveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        assert Path('/.dockerenv').exists() and Path('/proc/1/comm').read_text().strip() == 'systemd'
        assert not Path('/dev/kvm').exists()
        # This container has a fresh private tmpfs at /run and no host binds.
        mount = subprocess.check_output(['findmnt','-n','-o','TARGET,FSTYPE','/run'],text=True).split()
        assert mount == ['/run','tmpfs']
        subprocess.run(['mount','--make-shared','/run'],check=True)
        assert not any((Path('/etc/systemd/system')/name).exists() for name in (d.NODE,d.HELPER))
        assert Path('/opt/recovery-test/stub').is_file()
        subprocess.run(['groupadd','-g','61002','recovery-fixture'],check=True)
        subprocess.run(['useradd','-u','61002','-g','61002','-M','-s','/usr/sbin/nologin','recovery-fixture'],check=True)

    def setUp(self):
        self.root=Path(tempfile.mkdtemp(prefix='delivery-',dir='/run'));self.root.chmod(0o700)
        self.addCleanup(self.cleanup_fixture)
        stub=Path('/opt/recovery-test/stub')
        self.source_binary=Path('/opt/agents-cloud-services/releases')/pin(stub)['sha256']/'node-agent'
        self.source_binary.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(stub,self.source_binary);self.source_binary.chmod(0o555)
        self.binary=self.root/'node-agent';shutil.copyfile(stub,self.binary);self.binary.chmod(0o555)
        self.binary_pin=self.binary.stat()
        self.execution_parent=r.execution_parent()
        self.execution_entries=sorted(p.name for p in r.EXEC_ROOT.iterdir())
        self.config=self.root/'helper.json';self.config.write_text('{}');self.config.chmod(0o600)
        self.node=self.root/'node.json';self.node.write_text('{"fixture":true}');self.node.chmod(0o600)
        self.state=self.root/'state';self.state.mkdir(mode=0o755)
        (self.state/'marker').write_text('installed-state');(self.state/'marker').chmod(0o644)
        Path('/var/lib/agents-cloud-node').mkdir(exist_ok=True)
        self.helper_raw=('[Service]\nType=simple\nUser=root\nGroup=61002\nExecStart='+str(self.binary)+' helper-recovery --config '+str(self.config)+'\nRestart=no\nTimeoutStopSec=5s\n').encode()
        self.node_raw=('[Service]\nType=simple\nUser=61002\nGroup=61002\nExecStart='+str(self.source_binary)+' run --ensure-enrolled --config '+d.CONFIG+'\nRestart=on-failure\nLoadCredential=node.json:'+str(self.node)+'\nBindPaths='+str(self.state)+':/var/lib/agents-cloud-node\nReadWritePaths=/var/lib/agents-cloud-node\nProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\nPrivateDevices=yes\nProtectKernelTunables=yes\nProtectKernelModules=yes\nProtectKernelLogs=yes\nProtectControlGroups=yes\nRestrictSUIDSGID=yes\nLockPersonality=yes\nMemoryDenyWriteExecute=yes\nRestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\nCapabilityBoundingSet=\nAmbientCapabilities=\nNoNewPrivileges=yes\nUMask=0077\nTimeoutStopSec=5s\n').encode()
        for name,raw in ((d.NODE,self.node_raw),(d.HELPER,self.helper_raw)):
            p=Path('/etc/systemd/system')/name;p.write_bytes(raw);p.chmod(0o644)
        ctl('daemon-reload');ctl('start',d.HELPER)
        self.helper_id=d.identity(d.HELPER,str(self.binary))
        self.c=dict(version=1,scope=r.SCOPE,boot_id=r.current_boot(),source_binary_sha256=pin(self.binary)['sha256'],node_unit_sha256=d.digest(self.node_raw),recovery_binary=pin(self.binary),helper_config=pin(self.config),helper_gid=61002,command='ordinary-resume-recovery-deliver',arguments={'operation':'b'*32,'command_sha256':'c'*64})
        self.input=self.root/'input.json';self.input.write_text(json.dumps(self.c));self.input.chmod(0o600)
        self.work=self.root/'work';self.work.mkdir(mode=0o700)

    def cleanup_fixture(self):
        # Only the synthetic unit pair installed by this isolated fixture.
        ctl('stop',d.NODE,d.HELPER)
        if d.OVERRIDE.parent.exists():shutil.rmtree(d.OVERRIDE.parent)
        for name in (d.NODE,d.HELPER):
            p=Path('/etc/systemd/system')/name
            if p.exists():p.unlink()
        ctl('daemon-reload');ctl('reset-failed')
        shutil.rmtree(self.root)

    def assert_closed(self):
        self.assertFalse(Path('/run/ordinary-daemon-unexpected').exists())
        s=d.show(d.NODE);r.closed_node(s)
        self.assertEqual(s['Type'],'simple');self.assertEqual(s['DropInPaths'],'')
        self.assertEqual(d.UNIT.read_bytes(),self.node_raw)
        self.assertEqual(d.identity(d.HELPER,str(self.binary)),self.helper_id)
        self.assertFalse(d.OVERRIDE.exists())
        self.assertFalse(r.EXEC_BINARY.exists(), 'namespace target leaked to host')
        self.assertEqual(r.execution_parent(),self.execution_parent)
        self.assertEqual(sorted(p.name for p in r.EXEC_ROOT.iterdir()),self.execution_entries)
        self.assertEqual(self.root.stat().st_mode & 0o777,0o700)
        self.assertEqual((self.binary.stat().st_dev,self.binary.stat().st_ino),(self.binary_pin.st_dev,self.binary_pin.st_ino))

    def test_preexisting_target_or_namespace_refused(self):
        for kind in ('file','dangling-symlink'):
            with self.subTest(kind=kind):
                if kind=='file':r.EXEC_BINARY.write_text('foreign')
                else:r.EXEC_BINARY.symlink_to('/missing-recovery-target')
                try:
                    with self.assertRaisesRegex(RuntimeError,'Preexisting execution namespace'):
                        r.RecoveryDelivery(self.work).run(r.load_config(self.input))
                    self.assertTrue(os.path.lexists(r.EXEC_BINARY));self.assertFalse(d.OVERRIDE.exists())
                finally:r.EXEC_BINARY.unlink()
        d.UNIT.write_bytes(self.node_raw+b'TemporaryFileSystem=/run/lock:ro\n');ctl('daemon-reload')
        try:
            with self.assertRaisesRegex(RuntimeError,'Preexisting execution namespace'):
                r.RecoveryDelivery(self.work).run(r.load_config(self.input))
            self.assertFalse(d.OVERRIDE.exists())
        finally:d.UNIT.write_bytes(self.node_raw);ctl('daemon-reload')
        self.assert_closed()

    def test_private_ancestor_before_fix_exec203_then_bound_delivery(self):
        d.OVERRIDE.parent.mkdir(mode=0o700)
        d.OVERRIDE.write_text('[Service]\nType=oneshot\nRestart=no\nExecStart=\nExecStart='+str(self.binary)+' certificate-recovery-prepare --config '+d.CONFIG+'\n')
        d.OVERRIDE.chmod(0o600);ctl('daemon-reload')
        failed=subprocess.run(['/usr/bin/systemctl','start',d.NODE],capture_output=True,text=True,timeout=30)
        self.assertNotEqual(failed.returncode,0)
        observed=d.show(d.NODE);self.assertEqual(observed['ExecMainStatus'],'203')
        print('before-fix private ancestor ExecMainStatus='+observed['ExecMainStatus'],flush=True)
        ctl('stop',d.NODE);d.OVERRIDE.unlink();d.OVERRIDE.parent.rmdir();ctl('daemon-reload');ctl('reset-failed',d.NODE)
        self.c.update(command='certificate-recovery-prepare',arguments={});self.input.write_text(json.dumps(self.c))
        f=r.RecoveryDelivery(self.work);self.assertTrue(f.run(r.load_config(self.input)),(self.work/'error.txt').read_text())
        out=json.loads((self.work/'output.json').read_text())
        self.assertEqual((out['executable_device'],out['executable_inode']),(self.binary_pin.st_dev,self.binary_pin.st_ino))
        self.assertTrue(out['credential_read'] and out['state_binding_read']);self.assert_closed()

    def test_real_credential_and_state_delivery_leaves_stopped(self):
        f=r.RecoveryDelivery(self.work);self.assertTrue(f.run(r.load_config(self.input)),(self.work/'error.txt').read_text())
        out=json.loads((self.work/'output.json').read_text())
        self.assertTrue(out['credential_read'] and out['state_binding_read']);self.assertEqual(out['uid'],61002)
        self.assertEqual((out['executable_device'],out['executable_inode']),(self.binary_pin.st_dev,self.binary_pin.st_ino))
        self.assertTrue(f.receipt['node_left_stopped']);self.assert_closed()

    def test_failed_cli_leaves_stopped_with_actual_exit(self):
        self.c['arguments']['operation']='f'*32;self.input.write_text(json.dumps(self.c))
        f=r.RecoveryDelivery(self.work);self.assertFalse(f.run(r.load_config(self.input)))
        self.assertEqual(f.receipt['cli_exit']['ExecMainStatus'],'17',(self.work/'error.txt').read_text());self.assert_closed()

    def test_certificate_commands_preserve_installed_bindings(self):
        ticket=self.state/('recovery-ticket-'+'a'*32+'.json')
        ticket.write_text('synthetic-fixture-ticket');ticket.chmod(0o600);os.chown(ticket,61002,61002)
        for command in ('certificate-recovery-prepare','certificate-recovery-redeem'):
            with self.subTest(command=command):
                self.c.update(command=command,arguments={} if command.endswith('prepare') else {'ticket_id':'a'*32})
                self.input.write_text(json.dumps(self.c))
                work=self.root/command;work.mkdir(mode=0o700)
                f=r.RecoveryDelivery(work);self.assertTrue(f.run(r.load_config(self.input)))
                out=json.loads((work/'output.json').read_text())
                self.assertTrue(out['credential_read']);self.assertTrue(out['state_binding_read'])
                self.assertEqual(out['ticket_read'],command.endswith('redeem'))
                self.assert_closed()

    def test_cleanup_commands_preserve_installed_bindings(self):
        for command in ('ordinary-resume-cleanup-deliver','ordinary-resume-cleanup-progress','ordinary-resume-cleanup-repair-deliver'):
            with self.subTest(command=command):
                self.c['command']=command
                self.c['arguments']={'operation':'b'*32,'command_sha256':'c'*64}
                if command.endswith('repair-deliver'):self.c['arguments']['repair_operation']='d'*32
                self.input.write_text(json.dumps(self.c))
                work=self.root/command;work.mkdir(mode=0o700)
                f=r.RecoveryDelivery(work);self.assertTrue(f.run(r.load_config(self.input)))
                output=json.loads((work/'output.json').read_text())
                self.assertTrue(output['credential_read']);self.assertTrue(output['state_binding_read'])
                self.assertEqual(output['selector'],'b'*32)
                self.assertEqual(output['repair_operation'], 'd'*32 if command.endswith('repair-deliver') else '')
                self.assert_closed()

    def test_retained_peer_commands_preserve_installed_bindings(self):
        for command in ('retained-stop-reconcile','retained-delete-deliver'):
            with self.subTest(command=command):
                self.c['command']=command
                self.c['arguments']={'operation':'b'*32,'command_sha256':'c'*64,'admission':'d'*32}
                self.input.write_text(json.dumps(self.c))
                work=self.root/command;work.mkdir(mode=0o700)
                f=r.RecoveryDelivery(work);self.assertTrue(f.run(r.load_config(self.input)))
                output=json.loads((work/'output.json').read_text())
                self.assertTrue(output['credential_read']);self.assertTrue(output['state_binding_read'])
                self.assertEqual(output['admission'],'d'*32)
                self.assert_closed()

    def test_disposal_commands_preserve_installed_bindings(self):
        for command in ('ordinary-resume-disposal-deliver','ordinary-resume-disposal-progress','ordinary-resume-disposal-repair-deliver'):
            with self.subTest(command=command):
                self.c['command']=command
                self.c['arguments']={'operation':'b'*32,'command_sha256':'c'*64}
                if command.endswith('repair-deliver'):self.c['arguments']['repair_operation']='d'*32
                self.input.write_text(json.dumps(self.c))
                work=self.root/command;work.mkdir(mode=0o700)
                f=r.RecoveryDelivery(work);self.assertTrue(f.run(r.load_config(self.input)))
                self.assertTrue(json.loads((work/'output.json').read_text())['credential_read'])
                self.assert_closed()

    def test_wrapper_crash_recovery_never_reopens_daemon(self):
        for stage in ('override_install_intent','cli_exited','terminal_stop_intent','override_remove_intent'):
            with self.subTest(stage=stage):
                work=self.root/stage;work.mkdir(mode=0o700)
                env=dict(os.environ,RECOVERY_WRAPPER_CRASH_STAGE=stage)
                result=subprocess.run([sys.executable,__file__,'--crash-child',str(self.input),str(work)],env=env,capture_output=True,text=True,timeout=30)
                self.assertEqual(result.returncode,77,result.stdout+result.stderr)
                f=r.RecoveryDelivery(work);f.recover()
                self.assertTrue(f.receipt['node_left_stopped']);self.assert_closed()


if __name__ == '__main__':
    if len(sys.argv)==4 and sys.argv[1]=='--crash-child':
        assert os.environ.get('AGENTS_STOPPED_DELIVERY_CONTAINER')=='isolated-local-systemd'
        CrashDelivery(sys.argv[3]).run(r.load_config(sys.argv[2]))
    else:unittest.main()
