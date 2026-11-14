import copy
import contextlib
import io
import sys
import stat
from types import SimpleNamespace
import service_split_smoke as smoke
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import checkpoint_ack_fixture as f


class BoundaryTests(unittest.TestCase):
    def boundary(self):
        arm=dict(nonce='a'*32,node_id='b'*32,checkpoint_id='c'*32,manifest_sha256='d'*64)
        nested=dict(manifest_sha256=arm['manifest_sha256'])
        command=dict(operation_id='e'*32,checkpoint_resume=nested)
        receipt=dict(command=nested,runtime=dict(command_sha256='f'*64))
        reached=dict(version=1,committed=True,**arm,command_sha256='f'*64,resume_receipt=receipt)
        admitted=dict(resume_command=command)
        committed=dict(id=arm['checkpoint_id'],state='running',resume_command=command,resume_receipt=receipt)
        journal=dict(version=1,phase='resume',checkpoint_id=arm['checkpoint_id'],sha256='f'*64,intent=True,completed=False,resume=command,resume_result=receipt)
        return arm,reached,admitted,committed,journal

    def test_exact_pending_committed_boundary(self):
        self.assertEqual(f.validate_boundary(*self.boundary())[0],'f'*64)

    def test_changed_or_already_acknowledged_boundary_refused(self):
        for index,key,value in [(1,'nonce','0'*32),(1,'manifest_sha256','0'*64),(1,'resume_receipt',{}),(1,'command_sha256','0'*64),(3,'state','resuming'),(4,'completed',True),(4,'resume_result',{}),(4,'intent',False)]:
            with self.subTest(key=key):
                values=copy.deepcopy(self.boundary());values[index][key]=value
                with self.assertRaises(RuntimeError):f.validate_boundary(*values)

    def test_atomic_publication_refuses_overwrite_and_cleans_temporary(self):
        with tempfile.TemporaryDirectory() as root:
            path=Path(root)/'arm.json'
            f.publish(path,{'version':1})
            self.assertEqual(json.loads(path.read_text()),{'version':1})
            self.assertEqual(path.stat().st_mode & 0o777,0o600)
            with self.assertRaises(FileExistsError):f.publish(path,{'version':2})
            self.assertEqual(list(Path(root).iterdir()),[path])
            self.assertEqual(json.loads(path.read_text()),{'version':1})

    def test_failed_publication_never_exposes_partial_final(self):
        with tempfile.TemporaryDirectory() as root:
            path=Path(root)/'arm.json'
            with mock.patch.object(f.os,'fsync',side_effect=OSError('disk')):
                with self.assertRaises(OSError):f.publish(path,{'version':1})
            self.assertEqual(list(Path(root).iterdir()),[])

    def test_additional_restart_refuses_qualification(self):
        probe=f.ResumeAckLoss('/unused',None,{})
        probe.crash=dict(new_pid=123,restarts_after=1)
        with mock.patch.object(f.subprocess,'check_output',return_value='MainPID=123\nNRestarts=1\n'):
            probe.verify_restart_count()
        for response in ('MainPID=124\nNRestarts=1\n','MainPID=123\nNRestarts=2\n'):
            with mock.patch.object(f.subprocess,'check_output',return_value=response):
                with self.assertRaises(RuntimeError):probe.verify_restart_count()

class ProcessIdentityTests(unittest.TestCase):
    def process_stat(self, ticks):
        return '123 (jailed vmm) ' + ' '.join(['S'] + ['0'] * 18 + [str(ticks)])

    def test_jailed_executable_uses_proc_magic_link_inode(self):
        metadata=SimpleNamespace(st_mode=stat.S_IFREG|0o755,st_dev=17,st_ino=99)
        with mock.patch.object(Path,'read_text',return_value=self.process_stat(456)), mock.patch.object(f.os,'readlink',return_value='/firecracker'), mock.patch.object(f.os,'stat',return_value=metadata) as observed, mock.patch.object(Path,'resolve',side_effect=AssertionError('must not resolve chroot path')):
            identity=f.process_identity(123)
        observed.assert_called_once_with(Path('/proc/123/exe'))
        self.assertEqual(identity,dict(pid=123,start_ticks=456,executable='/firecracker',executable_device=17,executable_inode=99))

    def test_changed_process_during_observation_refused(self):
        metadata=SimpleNamespace(st_mode=stat.S_IFREG|0o755,st_dev=17,st_ino=99)
        with mock.patch.object(Path,'read_text',side_effect=[self.process_stat(456),self.process_stat(457)]), mock.patch.object(f.os,'readlink',return_value='/firecracker'), mock.patch.object(f.os,'stat',return_value=metadata):
            with self.assertRaisesRegex(RuntimeError,'Process changed'):
                f.process_identity(123)

    def test_replaced_executable_changes_identity_even_with_same_link_text(self):
        first=SimpleNamespace(st_mode=stat.S_IFREG|0o755,st_dev=17,st_ino=99)
        second=SimpleNamespace(st_mode=stat.S_IFREG|0o755,st_dev=17,st_ino=100)
        with mock.patch.object(Path,'read_text',return_value=self.process_stat(456)), mock.patch.object(f.os,'readlink',return_value='/firecracker'), mock.patch.object(f.os,'stat',side_effect=[first,second]):
            self.assertNotEqual(f.process_identity(123),f.process_identity(123))

class ArgumentTests(unittest.TestCase):
    valid=['--checkpoint-resume-ack','--managed-checkpoint','--runtime-install-policy','--linux-product-candidate=/unused/candidate','--snapshot-initrd=/unused/initrd']

    def invoke(self, arguments):
        with mock.patch.object(sys,'argv',['service_split_smoke.py',*arguments]), mock.patch.object(smoke.os,'geteuid',return_value=0), mock.patch.object(smoke.socket,'gethostname',return_value='not-the-lab'), mock.patch.object(smoke.os,'open',side_effect=AssertionError('filesystem action before host guard')), contextlib.redirect_stderr(io.StringIO()):
            smoke.main()

    def test_valid_mode_reaches_host_guard_without_filesystem_actions(self):
        with self.assertRaisesRegex(RuntimeError,'Wrong host or user'):
            self.invoke(self.valid)

    def test_missing_prerequisites_and_mixed_faults_refused(self):
        for flag in ('--managed-checkpoint','--runtime-install-policy','--linux-product-candidate','--snapshot-initrd'):
            with self.subTest(missing=flag), self.assertRaises(SystemExit):
                self.invoke([x for x in self.valid if x.split('=',1)[0]!=flag])
        for flag in ('--terminal-node-crash','--paired-snapshots','--file-stream','--node-memory-pressure'):
            with self.subTest(extra=flag), self.assertRaises(SystemExit):
                self.invoke(self.valid+[flag])

if __name__=='__main__':unittest.main()
