import signal
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from publication_import_abort_fixture import make_callback, observe, directory, check_release, record


class Runtime:
    def __init__(self):
        self.suspended=False
        self.events=[]
    def peers(self):return ('helper','gateway')
    def configs(self):return ('config',)
    def node(self):return {'pid':12,'start_time':'30','restarts':0}
    def open_pid(self,pid):self.events.append('open');return 99
    def send(self,fd,sig):
        self.events.append(sig)
        self.suspended=sig==signal.SIGSTOP
    def stopped(self,pid):return self.suspended
    def close_pid(self,fd):self.events.append('close')


class ImportAbortTests(unittest.TestCase):
    def exercise(self, bad_replay=False, bad_frozen=False, bad_source=False, drift=None):
        runtime=Runtime();calls=[];sql=[]
        operation,machine,publication='1'*32,'2'*32,'3'*32
        origin=dict(publication_id=publication, publication_manifest_sha256='e'*64)
        source=dict(origin, publication_manifest_sha256='f'*64) if bad_source else origin
        when = '2026-12-01T10:00:00.000000001Z'
        abort = dict(spec=dict(source=source, restore=dict(operation_id=operation, command_sha256='e'*64)),
                     abort_operation_id='4'*32, requested_at=when)
        command = dict(operation_id=operation, machine_id=machine, publication_restore=origin)
        proof={'operation_id':operation,'prepared':False,'command_sha256':'e'*64}
        def request(path,body):
            calls.append(path)
            if len(calls)<=2:
                self.assertTrue(runtime.suspended)
                result = dict(state='requested', abort=abort, command=command)
                if len(calls) == 2 and drift:
                    result[drift] = 'released' if drift == 'state' else dict(command, machine_id='9'*32)
                return 202, dict(abort=result, replayed=len(calls)==2 and not bad_replay)
            self.assertFalse(runtime.suspended)
            return 202,{'replayed':True,'abort':{'state':'released','command':command,'abort':abort,'drained_at':when,'released_at':when,'receipt':{'abort':abort,'version':1,'removed_at':when}}}
        def wait(fn,message,seconds):self.assertTrue(fn());return True
        with tempfile.TemporaryDirectory() as tmp:
            callback=make_callback(work=tmp,workspace=tmp,gateway_pid=20,expected_node_sha256='a'*64,request=request,wait=wait,state=lambda expected,m:expected=='deleted' and m==machine,sql=sql.append,runtime=runtime)
            values=[proof,{'different':True} if bad_frozen else proof]
            with patch('publication_import_abort_fixture.observe',side_effect=values):
                if bad_replay or bad_frozen or bad_source or drift:
                    with self.assertRaises(RuntimeError):callback(expected_origin=origin,admitted={'id':machine,'operation_id':operation},published={'id':publication,'project_id':'project'},expected={'sha256':'a'*64},progress={})
                else:
                    result=callback(expected_origin=origin,admitted={'id':machine,'operation_id':operation},published={'id':publication,'project_id':'project'},expected={'sha256':'a'*64},progress={})
                    self.assertTrue(result['never_booted'])
                    self.assertTrue(result['import_reference_released'])
                    self.assertEqual(len(sql),2)
                    self.assertEqual(len(calls),3)
        self.assertEqual(runtime.events,['open',signal.SIGSTOP,signal.SIGCONT,'close'])
        self.assertFalse(runtime.suspended)
        if bad_frozen:self.assertEqual(calls,[])
        if bad_source:self.assertEqual(len(calls),1)
    def test_changed_frozen_replay_resumes_process(self):
        for drift in ('state', 'command'):
            self.exercise(drift=drift)

    def test_changed_release_digest_resumes_exact_process(self):self.exercise(bad_source=True)
    def test_observe_freeze_request_resume_terminal(self):self.exercise()
    def test_lost_replay_identity_resumes_exact_process(self):self.exercise(bad_replay=True)
    def test_changed_frozen_boundary_prevents_abort(self):self.exercise(bad_frozen=True)
    def test_release_timing_and_version(self):
        when = '2026-12-01T10:00:00.000000001Z'
        earlier = '2026-12-01T10:00:00Z'
        abort = dict(requested_at=when)
        receipt = dict(version=1, abort=abort, removed_at=when)
        result = dict(state='released', abort=abort, receipt=receipt, drained_at=when,
                      released_at='2026-12-01T11:00:00.000000001+01:00')
        check_release(result, abort)
        for change in (dict(receipt=dict(receipt, version=True)), dict(drained_at=earlier),
                       dict(receipt=dict(receipt, removed_at=earlier)), dict(released_at=earlier),
                       dict(released_at=None), dict(superseded_at=when)):
            with self.assertRaises(RuntimeError):
                check_release(dict(result, **change), abort)

    def test_nonblocking_record_open(self):
        import os
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp).resolve()/'record'
            os.mkfifo(path)
            original = os.open
            def checked(name, flags, **kwargs):
                if name == path.name:
                    self.assertTrue(flags & os.O_NONBLOCK)
                return original(name, flags, **kwargs)
            with patch('os.open', checked), self.assertRaises(RuntimeError):
                record(path)

    def test_directory_rejects_parent_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);(root/'real').mkdir();(root/'link').symlink_to(root/'real',target_is_directory=True)
            with self.assertRaises(OSError):directory(root/'link')
    def test_observer_rechecks_markers_after_chunk_read(self):
        operation='1'*32;expected={'bytes':8,'sha256':'a'*64,'nonzero':True}
        records=[{'owner':operation,'operation_id':operation,'command_sha256':'a'*64,'runtime_uid':200000}, {'spec':{'restore':{'operation_id':operation,'command_sha256':'a'*64},'source':{'publication_id':'3'*32}}}, {'command_sha256':'a'*64,'root':{}}]
        with patch('publication_import_abort_fixture.record',side_effect=records), patch('publication_import_abort_fixture.chunk',return_value=expected), patch.object(Path,'lstat',side_effect=[FileNotFoundError(),FileNotFoundError(),FileNotFoundError(),object()]):
            with self.assertRaises(RuntimeError):observe('/owned',operation,{'publication_id':'3'*32},expected)
    def test_observer_rejects_wrong_command_binding(self):
        operation='1'*32
        records=[{'owner':operation,'operation_id':operation,'command_sha256':'a'*64}, {'spec':{'restore':{'operation_id':operation,'command_sha256':'b'*64},'source':{'publication_id':'3'*32}}}, {'command_sha256':'a'*64}]
        with patch('publication_import_abort_fixture.record',side_effect=records):
            with self.assertRaises(RuntimeError):observe('/owned',operation,{'publication_id':'3'*32},{})

if __name__=='__main__':unittest.main()
