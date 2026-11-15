import copy
import hashlib
import hmac
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import archive_failed_network_witness as archive
from network_endpoint_transition import STATE, TRANSITIONS, json_bytes, digest


class Fake(archive.FailedArchiveHost):
    def __init__(self,root):
        super().__init__(root.resolve(),os.geteuid(),os.getegid())
        self.active=True;self.calls=[];self.fault=None
    def unit_and_binary(self,p):
        if self.fault=='unit_after_stop' and not self.active:raise RuntimeError('changed unit')
        return b'fixture unit'
    def runtime(self):
        return dict(active=self.active,pid=5166 if self.active else 0,start_ticks='17',binary_path=archive.BINARY,binary_sha256=archive.planner.ENDPOINT_BINARY)
    def cgroup_identity(self):return archive.CGROUP
    def stopped(self):
        archive.check(not self.active)
        if self.fault=='populated':raise RuntimeError('populated cgroup')
    def control(self,action):
        self.calls.append(action);self.active=False
        if self.fault=='journal_after_stop':
            p=self.path(STATE)/'state.json';p.write_bytes(p.read_bytes()+b' ')
        if self.fault=='stop_failure':raise RuntimeError('stop failure')


class ArchiveTests(unittest.TestCase):
    def fixture(self,root):
        host=Fake(root);state=host.path(STATE);state.mkdir(parents=True,mode=0o700);state.parent.chmod(0o700)
        lock=state/'owner.lock';lock.touch(mode=0o600);info=lock.stat()
        key=b'd'*64+b'\n'
        credential=host.path(archive.CREDENTIAL);credential.parent.mkdir(parents=True);credential.write_bytes(key);credential.chmod(0o600)
        value=dict(lock_device=info.st_dev,lock_inode=info.st_ino,version=1,run_id=archive.planner.RUN,payload_bytes=32768,max_sequence=200000,sequence=141,payload_sha256=archive.payload_hash(archive.planner.RUN,141,'request'),response_sha256=archive.payload_hash(archive.planner.RUN,141,'response'),committed_at='2026-11-15T21:16:24.477245021Z',mac='')
        value['mac']=hmac.new(bytes.fromhex(key.decode().strip()),b'agents-cloud-lab-network-journal-v1\n'+json.dumps(value,separators=(',',':')).encode(),hashlib.sha256).hexdigest()
        journal=state/'state.json';journal.write_bytes(json.dumps(value,separators=(',',':')).encode());journal.chmod(0o600)
        p=dict(created_at='original',endpoint=dict(machine_id='1'*32,service_pid=5166,service_start_ticks=17,journal_sha256=digest(journal.read_bytes()),sequence=141))
        return host,p,key

    def protections(self,p):
        from contextlib import ExitStack
        stack=ExitStack()
        stack.enter_context(patch.object(archive.planner,'plan',return_value=dict(p,created_at='new timestamp')))
        stack.enter_context(patch.object(archive,'checked_parent'))
        stack.enter_context(patch.object(archive,'preflight_root_directory'))
        stack.enter_context(patch.object(archive,'ensure_root_directory',side_effect=lambda path,mode:path.mkdir(parents=True,exist_ok=True,mode=mode)))
        return stack

    def test_archive_preserves_authenticated_directory_and_original_key(self):
        with tempfile.TemporaryDirectory() as d:
            host,p,key=self.fixture(Path(d))
            original=host.path(STATE).stat();lock=(host.path(STATE)/'owner.lock').stat()
            with self.protections(p):result=host.archive(p,b'report',b'terminal',b'endpoint')
            destination=host.path(TRANSITIONS)/('failed-'+archive.planner.RUN)
            self.assertEqual(host.calls,['stop']);self.assertFalse(host.active)
            self.assertEqual(host.path(STATE).parent.stat().st_mode&0o777,0o750)
            self.assertEqual(json.loads((destination/'baseline.json').read_bytes())['original_service_parent']['mode'],0o700)
            self.assertFalse(host.path(STATE).exists());self.assertEqual((destination/'old-state').stat().st_ino,original.st_ino)
            self.assertEqual((destination/'old-state/owner.lock').stat().st_ino,lock.st_ino)
            self.assertEqual((destination/'old.credential').read_bytes(),key)
            self.assertEqual(host.path(archive.CREDENTIAL).read_bytes(),key)
            self.assertEqual(result['phase'],'archived');self.assertIsNone(result['new_run_id'])
            self.assertFalse(result['credential_generated']);self.assertFalse(result['original_run_passed'])
            self.assertNotIn(key.decode().strip(),json.dumps(result))
            with self.protections(p),self.assertRaises(RuntimeError):host.archive(p,b'report',b'terminal',b'endpoint')
            self.assertEqual(host.calls,['stop'])

    def test_post_stop_failure_retains_state_and_never_restarts(self):
        for fault in ('populated','journal_after_stop','unit_after_stop','stop_failure'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d:
                host,p,key=self.fixture(Path(d));host.fault=fault
                with self.protections(p),self.assertRaises(RuntimeError):host.archive(p,b'report',b'terminal',b'endpoint')
                self.assertEqual(host.calls,['stop']);self.assertTrue(host.path(STATE).exists())
                transition=host.path(TRANSITIONS)/('failed-'+archive.planner.RUN)
                self.assertNotEqual(json.loads((transition/'phase.json').read_bytes())['phase'],'archived')
                self.assertFalse((transition/'old.credential').exists())

    def test_preflight_does_not_stop_on_identity_or_journal_error(self):
        for fault in ('pid','ticks','journal_hash','sequence','unexpected_entry','foreign_key','intent_exists','pending_transition'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d:
                host,p,key=self.fixture(Path(d))
                if fault=='pid':p['endpoint']['service_pid']=1
                if fault=='ticks':p['endpoint']['service_start_ticks']=18
                if fault=='journal_hash':p['endpoint']['journal_sha256']='0'*64
                if fault=='sequence':p['endpoint']['sequence']=142
                if fault=='unexpected_entry':(host.path(STATE)/'state.next').touch()
                if fault=='foreign_key':host.path(archive.CREDENTIAL).write_bytes(b'e'*64+b'\n')
                if fault=='intent_exists':(host.path(TRANSITIONS)/('failed-'+archive.planner.RUN)).mkdir(parents=True)
                if fault=='pending_transition':
                    pending=host.path(TRANSITIONS)/'other';pending.mkdir(parents=True,mode=0o700);(pending/'phase.json').write_bytes(json_bytes(dict(phase='prepared')))
                with self.protections(p),self.assertRaises(RuntimeError):host.archive(p,b'report',b'terminal',b'endpoint')
                self.assertEqual(host.calls,[])

    def test_parent_identity_mode_and_replacement_fail_closed(self):
        for fault in ('mode','symlink','replacement'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d:
                host,p,key=self.fixture(Path(d));parent=host.path(STATE).parent
                if fault=='mode':parent.chmod(0o777)
                if fault=='symlink':
                    moved=parent.with_name('moved');parent.rename(moved);parent.symlink_to(moved)
                if fault=='replacement':
                    with patch.object(archive,'checked_parent'):expected=host.service_parent()
                    parent.rename(parent.with_name('moved'));parent.mkdir(mode=0o700)
                    with patch.object(archive,'checked_parent'),self.assertRaises(RuntimeError):host.harden_service_parent(expected)
                    continue
                with self.protections(p),self.assertRaises(RuntimeError):host.archive(p,b'report',b'terminal',b'endpoint')
                self.assertEqual(host.calls,[])

    def test_owner_lock_contention_blocks_archive_after_stop(self):
        import fcntl
        with tempfile.TemporaryDirectory() as d:
            host,p,key=self.fixture(Path(d))
            with (host.path(STATE)/'owner.lock').open('rb') as lock:
                fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                with self.protections(p),self.assertRaises(BlockingIOError):host.archive(p,b'report',b'terminal',b'endpoint')
            self.assertEqual(host.calls,['stop']);self.assertTrue(host.path(STATE).exists())

    def test_post_rename_failure_preserves_journal_without_archived_credit(self):
        with tempfile.TemporaryDirectory() as d:
            host,p,key=self.fixture(Path(d));original=host.path(STATE).stat().st_ino
            writer=archive.write_new
            def failing(path,raw,*args):
                if path.name=='old.credential':raise OSError('injected write failure')
                return writer(path,raw,*args)
            with self.protections(p),patch.object(archive,'write_new',side_effect=failing),self.assertRaises(OSError):host.archive(p,b'report',b'terminal',b'endpoint')
            transition=host.path(TRANSITIONS)/('failed-'+archive.planner.RUN)
            self.assertEqual((transition/'old-state').stat().st_ino,original)
            self.assertEqual(json.loads((transition/'phase.json').read_bytes())['phase'],'parent_hardened')
            self.assertEqual(host.path(archive.CREDENTIAL).read_bytes(),key)
            self.assertEqual(host.calls,['stop'])

    def test_real_stopped_parser_rejects_populated_subtree_or_listener(self):
        for fault in ('none','populated','listener'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d:
                host=Fake(Path(d));host.active=False
                cgroup=host.path('/sys/fs/cgroup'+archive.CGROUP);cgroup.mkdir(parents=True)
                (cgroup/'cgroup.events').write_text('populated '+('1' if fault=='populated' else '0')+'\n')
                net=host.path('/proc/net');net.mkdir(parents=True)
                for name in ('tcp','tcp6'):(net/name).write_text('header\n'+('0: 00000000:0050 00000000:0000 0A\n' if fault=='listener' else ''))
                if fault=='none':archive.FailedArchiveHost.stopped(host)
                else:
                    with self.assertRaises(RuntimeError):archive.FailedArchiveHost.stopped(host)

    def test_authenticated_but_nondeterministic_payload_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            host,p,key=self.fixture(Path(d));path=host.path(STATE)/'state.json';value=json.loads(path.read_bytes());value['payload_sha256']='0'*64;value['mac']=''
            value['mac']=hmac.new(bytes.fromhex(key.decode().strip()),b'agents-cloud-lab-network-journal-v1\n'+json.dumps(value,separators=(',',':')).encode(),hashlib.sha256).hexdigest()
            path.write_bytes(json.dumps(value,separators=(',',':')).encode());p['endpoint']['journal_sha256']=digest(path.read_bytes())
            with self.protections(p),self.assertRaises(RuntimeError):host.archive(p,b'report',b'terminal',b'endpoint')
            self.assertEqual(host.calls,[])

if __name__=='__main__':unittest.main()
