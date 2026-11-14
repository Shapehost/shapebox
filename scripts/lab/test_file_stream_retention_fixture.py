import unittest
from file_stream_retention_fixture import validate_observation, validate_clock
class RetentionTests(unittest.TestCase):
 def test_clock_requires_natural_monotonic_elapsed(self):
  validate_clock(1600,1590,100,1500)
  for observed,previous,elapsed in ((1600,100,10),(99,100,1),(200,201,100),(100,100,-1)):
   with self.subTest(observed=observed,elapsed=elapsed),self.assertRaises(RuntimeError):
    validate_clock(observed,previous,100,elapsed)
 def test_physical_and_durable_proofs_both_required(self):
  r={'id':'owned','command':{'transfer_id':'owned'},'descriptor':{'size':100,'command_sha256':'hash'}}
  v={'version':1,'transfer_id':'owned','command_sha256':'hash','observed_at':'2026-11-14T00:00:00Z','payload':{'present':True,'size':100,'inode':2}}
  v['prepared']={'command':r['command'],'descriptor':r['descriptor']}
  validate_observation(v,r,False)
  with self.assertRaises(RuntimeError):validate_observation(v,r,True)
  v['payload']={'present':False}
  with self.assertRaises(RuntimeError):validate_observation(v,r,True)
  v['released']={'command':r['command'],'descriptor':r['descriptor'],'receipt':{'state':'released','transfer_id':'owned','command_sha256':'hash'}}
  validate_observation(v,r,True)
  v['released']['receipt']['transfer_id']='foreign'
  with self.assertRaises(RuntimeError):validate_observation(v,r,True)
 def test_foreign_observation_rejected(self):
  with self.assertRaises(RuntimeError):validate_observation({'version':1,'transfer_id':'foreign'},{'id':'owned','descriptor':{}},False)

import os
import signal
import select
import subprocess
import sys
import time
from pathlib import Path
from file_stream_retention_fixture import WATCHDOG_CODE

@unittest.skipUnless(hasattr(os,'pidfd_open') and hasattr(signal,'pidfd_send_signal'),'Linux pidfd required')
class WatchdogTests(unittest.TestCase):
 def test_owned_child_resumes_on_eof_and_timeout(self):
  for reason in ('eof','timeout'):
   with self.subTest(reason=reason):
    child=subprocess.Popen([sys.executable,'-c','import time;time.sleep(30)'])
    fd=os.pidfd_open(child.pid);r,w=os.pipe();rr,rw=os.pipe()
    watcher=subprocess.Popen([sys.executable,'-c',WATCHDOG_CODE,str(fd),str(r),'1',str(rw)],pass_fds=(fd,r,rw))
    os.close(r);os.close(rw)
    try:
     self.assertTrue(select.select([rr],[],[],3)[0]);self.assertEqual(os.read(rr,5),b'ready')
     signal.pidfd_send_signal(fd,signal.SIGSTOP)
     stop=time.monotonic()+.5
     while time.monotonic()<stop:
      if '\nState:\tT' in Path(f'/proc/{child.pid}/status').read_text():break
      time.sleep(.01)
     else:self.fail('owned child did not stop')
     if reason=='eof':os.close(w);w=None
     watcher.wait(timeout=3)
     self.assertEqual(watcher.returncode,0)
     stop=time.monotonic()+1
     while time.monotonic()<stop:
      if '\nState:\tT' not in Path(f'/proc/{child.pid}/status').read_text():break
      time.sleep(.01)
     else:self.fail('watchdog failed to resume owned child')
    finally:
     signal.pidfd_send_signal(fd,signal.SIGCONT)
     if w is not None:os.close(w)
     os.close(rr);os.close(fd)
     child.terminate();child.wait(timeout=3)
     if watcher.poll() is None:watcher.terminate();watcher.wait(timeout=3)

if __name__=='__main__':unittest.main()
