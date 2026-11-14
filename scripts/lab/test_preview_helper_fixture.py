import datetime
import io
import json
import os
import subprocess
import sys
import time
import unittest
from preview_helper_fixture import validate_closed,line,runtime

class PreviewFixtureTests(unittest.TestCase):
    def test_closed_requires_exact_bound_early_close(self):
        opened={'stage':'opened','mode':'hold','request_sha256':'a'*64,'expires_at':'2026-11-14T12:00:30Z','observed_at':'2026-11-14T12:00:00Z'}
        closed=dict(opened,stage='closed',observed_at='2026-11-14T12:00:03Z',bytes=12,closed_before_expiry=True)
        validate_closed(opened,closed)
        for change in ({'request_sha256':'b'*64},{'expires_at':'2026-11-14T12:00:31Z'},{'observed_at':opened['expires_at']},{'observed_at':'2026-11-14T11:59:59Z'},{'bytes':0},{'closed_before_expiry':False}):
            with self.subTest(change=change),self.assertRaises(RuntimeError):validate_closed(opened,dict(closed,**change))
    def test_metadata_reader_bounds_and_partial_deadline(self):
        for code,success in [('print("{}",flush=True)',True),('import sys;sys.stdout.write("x"*4097);sys.stdout.flush()',False),('import sys,time;sys.stdout.write("{");sys.stdout.flush();time.sleep(5)',False)]:
            p=subprocess.Popen([sys.executable,'-c',code],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,bufsize=0)
            try:
                if success:self.assertEqual(line(p,time.monotonic()+1),{})
                else:
                    with self.assertRaises(RuntimeError):line(p,time.monotonic()+0.15)
            finally:
                if p.poll() is None:p.terminate()
                p.wait(timeout=2);p.stdout.close()
if __name__=='__main__':unittest.main()
