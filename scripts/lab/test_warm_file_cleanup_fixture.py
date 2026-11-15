import os
import subprocess
import tempfile
from pathlib import Path
import io
import json
import unittest
from unittest.mock import Mock
from warm_file_cleanup_fixture import PARTIAL_SHA, parse_stage, WarmFileCycles, validate_closure, WRITER_SCRIPT, STAGE_SCRIPT
from test_checkpoint_ack_fixture import ArgumentTests

class WarmFixtureTests(unittest.TestCase):
    def test_parser_accepts_isolated_mode_but_rejects_mixed_modes(self):
        parser=ArgumentTests()
        flags=['--checkpoint-file-io','--managed-checkpoint','--runtime-install-policy','--linux-product-candidate=/unused','--snapshot-initrd=/unused/initrd']
        with self.assertRaisesRegex(RuntimeError,'Wrong host or user'):parser.invoke(flags)
        for extra in ['--idle-wake','--preview-idle','--checkpoint-resume-ack','--file-stream','--preview-helper']:
            with self.subTest(extra=extra), self.assertRaises(SystemExit):parser.invoke(flags+[extra])
        with self.assertRaises(SystemExit):parser.invoke(['--checkpoint-file-io'])

    def stage_output(self, size=65536, inode=9, allocated_inode=9, digest=PARTIAL_SHA):
        command={'transfer_id':'a'*32}
        return '\n'.join([f'7 {inode} {size} 1 600 0',digest+'  payload',json.dumps({'command':command,'identity':{'device':7,'inode':allocated_inode}}),json.dumps({'command':command})])

    def test_stage_requires_actual_exact_bytes_and_owned_inode(self):
        self.assertEqual(parse_stage(self.stage_output(),'a'*32)['inode'],9)
        for kw in ({'size':0},{'size':65537},{'allocated_inode':10},{'digest':'0'*64}):
            with self.subTest(kw=kw),self.assertRaises(RuntimeError):parse_stage(self.stage_output(**kw),'a'*32)

    def test_inactive_bridge_prevents_stream_and_suspend(self):
        strategy=WarmFileCycles.__new__(WarmFileCycles)
        strategy.mid='a'*32;strategy.peer='b'*32
        strategy.execute=Mock(return_value='inactive')
        strategy.start=Mock();cli=Mock()
        with self.assertRaisesRegex(RuntimeError,'bridge inactive'):strategy.suspend(0,cli,{})
        strategy.start.assert_not_called();cli.assert_not_called()

    def test_expiry_or_client_timeout_is_not_suspend_proof(self):
        event={'remote':True,'terminal_status_received':False,'transfer_id':'a'*32,'closed_at':'1970-01-01T00:00:15Z','client_timeout':False,'opened_at':'1970-01-01T00:00:01Z','elapsed_ms':14000}
        validate_closure(event,'a'*32,10,20,event['opened_at'])
        for change in ({'closed_at':'1970-01-01T00:00:20Z'},{'closed_at':'1970-01-01T00:00:09Z'},{'client_timeout':True},{'remote':False},{'opened_at':'other'},{'elapsed_ms':180000}):
            with self.subTest(change=change),self.assertRaises(RuntimeError):validate_closure(dict(event,**change),'a'*32,10,20,event['opened_at'])

    def test_failed_fsync_never_publishes_writer_ack(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/'run').mkdir();(root/'data').mkdir();(root/'bin').mkdir()
            fake=root/'bin'/'sync';fake.write_text('#!/bin/sh\nexit 23\n');fake.chmod(0o700)
            script=WRITER_SCRIPT.replace('/run/',str(root/'run')+'/').replace('/data/',str(root/'data')+'/')
            result=subprocess.run(['/bin/sh','-c',script],env=dict(os.environ,PATH=str(root/'bin')+':/usr/bin:/bin'),capture_output=True,timeout=3)
            self.assertEqual(result.returncode,23)
            self.assertEqual((root/'data'/'warm-io.log').read_text(),'1\n')
            self.assertFalse((root/'run'/'warm-io.ack').exists())
            self.assertFalse((root/'run'/'warm-io.next').exists())

    def test_stage_failure_preserves_only_fixed_diagnostic(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);stage=root/'.agents-cloud-file-stream'/('a'*32)
            stage.mkdir(parents=True);(stage/'payload').write_bytes(b'A'*65536)
            (stage/'prepared.json').write_text('PRIVATE-CONTENT-MUST-NOT-BE-PRINTED')
            binaries=root/'bin';binaries.mkdir()
            fake=binaries/'stat';fake.write_text('#!/bin/sh\nprintf 65536\n');fake.chmod(0o700)
            script=STAGE_SCRIPT.replace('/data/',str(root)+'/')
            result=subprocess.run(['/bin/sh','-c',script,'sh','a'*32,'target'],env=dict(os.environ,PATH=str(binaries)+':/usr/bin:/bin'),capture_output=True,timeout=3)
            self.assertNotEqual(result.returncode,0)
            self.assertEqual(result.stdout,b'')
            self.assertEqual(result.stderr,b'warm_stage:unexpected_terminal_record\n')

    def test_stage_requests_scoped_diagnostic_preservation(self):
        strategy=WarmFileCycles.__new__(WarmFileCycles)
        strategy.execute=Mock(return_value=self.stage_output())
        strategy.stage({'id':'a'*32,'input':{'name':'target'}})
        self.assertTrue(strategy.execute.call_args.kwargs['package_diagnostics'])

    def test_changed_stage_refuses_release(self):
        strategy=WarmFileCycles.__new__(WarmFileCycles)
        strategy.before={'pid':5,'start_ticks':7,'boot':'boot','ack':3}
        strategy.writer=Mock(return_value=dict(strategy.before,ack=4,disk_sequence=4))
        strategy.original={'id':'a'*32};strategy.stage_before={'inode':8}
        strategy.stage=Mock(return_value={'inode':9});strategy.request=Mock()
        with self.assertRaisesRegex(RuntimeError,'ownership changed'):strategy.after_resume(1,{})
        strategy.request.assert_not_called()

if __name__=='__main__':unittest.main()
