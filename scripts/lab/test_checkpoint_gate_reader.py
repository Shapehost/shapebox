"""Real pipe/selector MI framing and bounded sanitized failure contracts."""
import io
import json
import os
import selectors
import tempfile
import threading
import time
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock,patch

import checkpoint_gate_observer as gate


class ReaderTests(unittest.TestCase):
    def pipe(self,poll=None):
        read,write=os.pipe();stream=os.fdopen(read,'rb',buffering=0)
        observer=gate.HardwareBoundary.__new__(gate.HardwareBoundary)
        observer.gdb=SimpleNamespace(stdout=stream,stdin=io.BytesIO(),poll=Mock(return_value=poll))
        observer.selector=selectors.DefaultSelector();observer.selector.register(stream,selectors.EVENT_READ)
        observer.buffer=b'';observer.total=0;observer.token=0;observer.events=[]
        observer.diagnostic={};observer.started=time.monotonic();observer.stage='wait_boundary'
        self.addCleanup(stream.close);self.addCleanup(observer.selector.close)
        self.addCleanup(lambda:os.close(write) if write>=0 else None)
        return observer,write

    def test_fragmented_real_pipe_handles_delayed_matching_token_without_leak(self):
        observer,write=self.pipe()
        secret='DO-NOT-PUBLISH-FRAME-CONTENT'
        parts=[b'~"'+secret.encode()+b'"\n=thread-created,id="7"\n',b'1^do',b'ne\n']
        def writer():
            for part in parts:os.write(write,part);time.sleep(.005)
        thread=threading.Thread(target=writer);thread.start()
        try:answer=observer.mi('-gdb-set pagination off')
        finally:thread.join(timeout=1)
        self.assertFalse(thread.is_alive());self.assertEqual(answer,'1^done')
        snapshot=observer.snapshot();self.assertEqual(snapshot['command_token'],1)
        self.assertEqual(snapshot['event_counts']['stream'],1);self.assertEqual(snapshot['event_counts']['notify'],1)
        self.assertEqual(snapshot['event_counts']['result'],1);self.assertEqual(snapshot['lines'],3)
        self.assertNotIn(secret,json.dumps(snapshot));self.assertLessEqual(snapshot['elapsed_ms'],1000)

    def test_deadline_and_process_exit_are_distinct_and_bounded(self):
        for status,kind in ((None,'deadline'),(7,'debugger_exit')):
            observer,write=self.pipe(status)
            with self.assertRaisesRegex(RuntimeError,'GDB observation deadline or exit'):
                observer.line(time.monotonic()-1)
            failure=observer.diagnostic['failure']
            self.assertEqual(failure['kind'],kind);self.assertEqual(failure['gdb_exit_status'],status)
            self.assertEqual(failure['stage'],'wait_boundary');self.assertEqual(failure['bytes'],0)

    def test_partial_line_timeout_records_counts_without_raw_content(self):
        observer,write=self.pipe();os.write(write,b'~"private uncompleted record')
        with self.assertRaises(RuntimeError):observer.line(time.monotonic()+.02)
        failure=observer.diagnostic['failure'];self.assertEqual(failure['kind'],'deadline')
        self.assertGreater(failure['bytes'],0);self.assertEqual(failure['lines'],0)
        self.assertNotIn('private',json.dumps(observer.diagnostic))

    def test_command_refusal_does_not_capture_mi_error_payload(self):
        observer,write=self.pipe();os.write(write,b'1^error,msg="SECRET-FRAME"\n')
        with self.assertRaisesRegex(RuntimeError,'GDB command refused'):observer.mi('-target-attach 123')
        self.assertEqual(observer.diagnostic['failure']['stage'],'attach')
        self.assertEqual(observer.diagnostic['failure']['kind'],'command_refused')
        self.assertNotIn('SECRET',json.dumps(observer.diagnostic))

    def test_cleanup_does_not_replace_first_failure_stage(self):
        observer,write=self.pipe()
        with self.assertRaises(RuntimeError):observer.line(time.monotonic()-1)
        original=dict(observer.diagnostic['failure'])
        observer.stage='detach';observer.record_failure('debugger_exit',9)
        self.assertEqual(observer.diagnostic['failure'],original)

    def test_primary_error_survives_detach_and_publish_failure(self):
        for publish_failure in (False,True):
            with self.subTest(publish_failure=publish_failure),tempfile.TemporaryDirectory() as directory:
                progress={}
                with patch.object(gate.os,'geteuid',return_value=0):
                    observer=gate.ClosedGateObserver(work=directory,pool_root=directory,helper_pid=22,helper_binary='/unused',helper_sha256='b'*64,symbol_resolver='/unused',symbol_resolver_sha256='c'*64,progress=progress)
                primary=RuntimeError('primary boundary error')
                class Debugger:
                    detached=False
                    def __init__(self,**kw):self.diagnostic=kw['diagnostic']
                    def reached(self,**kw):
                        self.diagnostic['failure']=dict(stage='wait_boundary',kind='deadline')
                        raise primary
                    def close(self):raise ValueError('secondary detach error')
                publisher=gate.publish
                def maybe_publish(path,value):
                    if publish_failure:raise OSError('secondary publish error')
                    publisher(path,value)
                with patch.object(gate,'HardwareBoundary',Debugger),patch.object(gate,'publish',side_effect=maybe_publish):
                    with self.assertRaises(RuntimeError) as caught:
                        observer.resume(cycle=0,suspended={'suspend_receipt':{'manifest':{'source':{'disk_owner_operation_id':'a'*32}}}},before={'pid':22},control='/run/agents-cloud-network-'+'a'*32,call=lambda:{})
                self.assertIs(caught.exception,primary)
                self.assertFalse(progress['helper_detached']);self.assertFalse(progress['completed'])
                self.assertEqual(progress['debugger_diagnostic']['failure']['stage'],'wait_boundary')
                self.assertEqual(progress['debugger_diagnostic']['detach_error_kind'],'value_error')
                self.assertEqual(progress['debugger_diagnostic'].get('release_publish_failed',False),publish_failure)

    def test_actual_constructor_preserves_primary_when_close_raises(self):
        primary=RuntimeError('pin failed');diagnostic={}
        with patch.object(gate,'process_identity',return_value={'pid':22}),patch.object(gate.os,'pidfd_open',return_value=71,create=True),patch.object(gate,'pin_binary',side_effect=primary),patch.object(gate.HardwareBoundary,'close',side_effect=OSError('cleanup failed')):
            with self.assertRaises(RuntimeError) as caught:
                gate.HardwareBoundary(pid=22,binary='/unused',digest='a'*64,resolver='/unused',resolver_digest='b'*64,diagnostic=diagnostic)
        self.assertIs(caught.exception,primary)
        self.assertEqual(diagnostic['failure']['stage'],'pin_executable')
        self.assertEqual(diagnostic['detach_error_kind'],'os_error')
        self.assertNotIn('cleanup failed',json.dumps(diagnostic))

    def test_constructor_failure_retains_cleanup_outcome(self):
        with tempfile.TemporaryDirectory() as directory:
            progress={}
            with patch.object(gate.os,'geteuid',return_value=0):
                observer=gate.ClosedGateObserver(work=directory,pool_root=directory,helper_pid=22,helper_binary='/unused',helper_sha256='b'*64,symbol_resolver='/unused',symbol_resolver_sha256='c'*64,progress=progress)
            primary=RuntimeError('constructor error')
            class Debugger:
                def __init__(self,**kw):
                    kw['diagnostic'].update(failure=dict(stage='attach',kind='deadline'),detached=True)
                    raise primary
            call=Mock()
            with patch.object(gate,'HardwareBoundary',Debugger),self.assertRaises(RuntimeError) as caught:
                observer.resume(cycle=0,suspended={'suspend_receipt':{'manifest':{'source':{'disk_owner_operation_id':'a'*32}}}},before={'pid':22},control='/run/agents-cloud-network-'+'a'*32,call=call)
            self.assertIs(caught.exception,primary);call.assert_not_called()
            receipt=json.loads((Path(directory)/'checkpoint-gate-observer/released.json').read_bytes())
            self.assertTrue(receipt['helper_detached']);self.assertFalse(receipt['completed'])

if __name__=='__main__':unittest.main()
