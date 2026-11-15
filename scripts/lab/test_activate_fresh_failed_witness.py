import copy
import hashlib
import hmac
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from contextlib import ExitStack

import activate_fresh_failed_witness as fresh
import archive_failed_network_witness as archive
import test_archive_failed_network_witness as archive_tests
from network_endpoint_transition import read_file, json_bytes, digest, STATE, UNIT, TRANSITIONS, make_unit


class Fake(fresh.FreshHost):
    def __init__(self,root):super().__init__(root.resolve(),os.geteuid(),os.getegid());self.active=False;self.calls=[];self.fail_start=False;self.nonzero=False
    def unit_and_binary(self,p):
        unit=self.path(UNIT).read_bytes();archive.check(digest(unit)==archive.planner.ENDPOINT_UNIT);return unit
    def stopped(self):archive.check(not self.active)
    def cgroup_identity(self):return archive.CGROUP
    def runtime(self):return dict(active=self.active,pid=5166 if self.active else 0,binary_path=archive.BINARY,binary_sha256=archive.planner.ENDPOINT_BINARY)
    def control(self,action):
        self.calls.append(action)
        if action!='start':return
        if self.fail_start:raise RuntimeError('injected start failure')
        self.active=True
        args=self.path(UNIT).read_text().split('ExecStart=')[1].splitlines()[0].split()
        run=args[args.index('--run-id')+1];credential=args[args.index('--credential-file')+1]
        key=self.path(credential).read_bytes();state=self.path(STATE)
        (state/'owner.lock').touch(mode=0o600);lock=(state/'owner.lock').stat()
        value=dict(lock_device=lock.st_dev,lock_inode=lock.st_ino,version=1,run_id=run,payload_bytes=32768,max_sequence=200000,sequence=0,payload_sha256='',response_sha256='',committed_at='0001-01-01T00:00:00Z',mac='')
        if self.nonzero:value.update(sequence=1,payload_sha256='b'*64,response_sha256='c'*64,committed_at='2026-11-15T21:16:24Z')
        value['mac']=hmac.new(bytes.fromhex(key.decode().strip()),b'agents-cloud-lab-network-journal-v1\n'+json.dumps(value,separators=(',',':')).encode(),hashlib.sha256).hexdigest()
        (state/'state.json').write_bytes(json.dumps(value,separators=(',',':')).encode());(state/'state.json').chmod(0o600)


class FreshTests(unittest.TestCase):
    def fixture(self,root):
        old,p,key=archive_tests.ArchiveTests().fixture(root);host=Fake(root);transition=host.transition();transition.mkdir(parents=True,mode=0o700)
        state=old.path(STATE);state.rename(transition/'old-state');state.parent.chmod(0o750)
        report=b'original failed report';terminal=b'{}';endpoint=b'{}'
        unit=make_unit(b'[Service]\nExecStart=old\n',archive.planner.RUN,archive.BINARY,archive.CREDENTIAL)
        host.path(UNIT).parent.mkdir(parents=True,exist_ok=True);host.path(UNIT).write_bytes(unit)
        host.path('/etc/machine-id').write_text('1'*32+'\n')
        p.update(old_run_id=archive.planner.RUN,report_sha256=digest(report),terminal_evidence_sha256=digest(terminal),endpoint_evidence_sha256=digest(endpoint))
        p['endpoint'].update(binary_sha256=archive.planner.ENDPOINT_BINARY,unit_sha256=digest(unit))
        with patch.object(archive,'checked_parent'):stateproof=host.authenticated_state(transition/'old-state',key)
        phase=dict(version=1,phase='archived',old_run_id=archive.planner.RUN,original_run_passed=False,report_sha256=digest(report),terminal_evidence_sha256=digest(terminal),endpoint_evidence_sha256=digest(endpoint),journal_sha256=stateproof['journal_sha256'],sequence=141,archive_identity_preserved=True,original_credential_preserved=True,endpoint_stopped=True,new_run_id=None,credential_generated=False)
        files={'phase.json':json_bytes(phase),'plan.json':json_bytes(p),'baseline.json':json_bytes(dict(machine_id='1'*32,state=stateproof)),'failed-report.json':report,'terminal.json':terminal,'endpoint.json':endpoint,'old.service':unit,'old.credential':key}
        for name,value in files.items():(transition/name).write_bytes(value);(transition/name).chmod(0o600)
        return host,digest(report),digest(unit)

    def environment(self,reportsha,unitsha):
        stack=ExitStack()
        for module,name,value in ((fresh.planner,'REPORT_SHA',reportsha),(fresh.planner,'ENDPOINT_UNIT',unitsha)):
            stack.enter_context(patch.object(module,name,value))
        stack.enter_context(patch.object(archive,'checked_parent'))
        stack.enter_context(patch.object(fresh,'protected_package_path'))
        stack.enter_context(patch.object(fresh,'preflight_root_directory'))
        stack.enter_context(patch.object(fresh,'ensure_root_directory',side_effect=lambda p,mode:p.mkdir(parents=True,mode=mode)))
        stack.enter_context(patch.object(fresh,'read_file',side_effect=lambda p,limit,uid=None:read_file(p,limit,os.geteuid())))
        stack.enter_context(patch.object(fresh.os,'chown'))
        return stack

    def test_prepare_then_reviewed_activation_preserves_archive(self):
        with tempfile.TemporaryDirectory() as d:
            host,r,u=self.fixture(Path(d));archive_before=(host.transition()/'old-state/state.json').read_bytes()
            with self.environment(r,u):
                prepared=host.prepare('1'*32)
                self.assertEqual(host.calls,[]);self.assertFalse(host.active)
                self.assertNotEqual(prepared['new_run_id'],archive.planner.RUN)
                self.assertEqual((host.transition()/'fresh/credential').stat().st_mode&0o777,0o400)
                result=host.activate('1'*32,prepared['new_run_id'],prepared['new_unit_sha256'])
                self.assertEqual(result['sequence'],0);self.assertTrue(result['archive_preserved'])
                self.assertEqual(host.calls,['daemon-reload','start'])
                self.assertEqual((host.transition()/'old-state/state.json').read_bytes(),archive_before)
                with self.assertRaises(RuntimeError):host.activate('1'*32,prepared['new_run_id'],prepared['new_unit_sha256'])
                self.assertEqual(host.calls,['daemon-reload','start'])
                self.assertNotIn('credential_sha256',json.dumps(result))

    def test_no_random_identity_before_durable_verified_archive(self):
        for fault in ('phase','journal','key','report','machine','live_state','active','existing_fresh','writable_parent'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d:
                host,r,u=self.fixture(Path(d));transition=host.transition()
                if fault=='phase':(transition/'phase.json').write_bytes(json_bytes(dict(phase='stopped')))
                if fault=='journal':(transition/'old-state/state.json').write_bytes(b'{}')
                if fault=='key':(transition/'old.credential').write_bytes(b'e'*64)
                if fault=='report':(transition/'failed-report.json').write_bytes(b'changed')
                if fault=='machine':host.path('/etc/machine-id').write_text('2'*32)
                if fault=='live_state':host.path(STATE).mkdir()
                if fault=='active':host.active=True
                if fault=='writable_parent':host.path(STATE).parent.chmod(0o700)
                if fault=='existing_fresh':(transition/'fresh').mkdir()
                with self.environment(r,u),patch.object(fresh.secrets,'token_hex') as random,self.assertRaises((RuntimeError,ValueError)):
                    host.prepare('1'*32)
                random.assert_not_called();self.assertEqual(host.calls,[])

    def test_wrong_review_or_changed_private_inputs_do_not_start(self):
        for fault in ('unit_review','run_review','key','unit','phase','archive'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d:
                host,r,u=self.fixture(Path(d))
                with self.environment(r,u):
                    p=host.prepare('1'*32);run=p['new_run_id'];unit=p['new_unit_sha256'];directory=host.transition()/'fresh'
                    if fault=='unit_review':unit='0'*64
                    if fault=='run_review':run='0'*32
                    if fault=='key':
                        (directory/'credential').chmod(0o600);(directory/'credential').write_bytes(b'e'*64)
                    if fault=='unit':
                        (directory/'new.service').chmod(0o600);(directory/'new.service').write_bytes(b'changed unit')
                    if fault=='phase':(directory/'phase.json').write_bytes(json_bytes(dict(phase='configured')))
                    if fault=='archive':(host.transition()/'old-state/state.json').write_bytes(b'{}')
                    with self.assertRaises(RuntimeError):host.activate('1'*32,run,unit)
                    self.assertEqual(host.calls,[])

    def test_nonzero_startup_never_credits_ready_or_retries(self):
        with tempfile.TemporaryDirectory() as d:
            host,r,u=self.fixture(Path(d));host.nonzero=True
            with self.environment(r,u):
                p=host.prepare('1'*32)
                with patch.object(fresh.time,'monotonic',side_effect=[0,21]),self.assertRaises(RuntimeError):host.activate('1'*32,p['new_run_id'],p['new_unit_sha256'])
                self.assertEqual(host.calls,['daemon-reload','start'])
                self.assertEqual(json.loads((host.transition()/'fresh/phase.json').read_bytes())['phase'],'configured')
                with self.assertRaises(RuntimeError):host.activate('1'*32,p['new_run_id'],p['new_unit_sha256'])
                self.assertEqual(host.calls,['daemon-reload','start'])

    def test_start_failure_is_not_retryable_and_preserves_original(self):
        with tempfile.TemporaryDirectory() as d:
            host,r,u=self.fixture(Path(d));host.fail_start=True
            with self.environment(r,u):
                p=host.prepare('1'*32)
                with self.assertRaises(RuntimeError):host.activate('1'*32,p['new_run_id'],p['new_unit_sha256'])
                with self.assertRaises(RuntimeError):host.activate('1'*32,p['new_run_id'],p['new_unit_sha256'])
                self.assertEqual(host.calls,['daemon-reload','start'])
                self.assertTrue((host.transition()/'old-state/state.json').exists())
                self.assertTrue((host.transition()/'old.credential').exists())
                self.assertEqual(json.loads((host.transition()/'fresh/phase.json').read_bytes())['phase'],'configured')

if __name__=='__main__':unittest.main()
