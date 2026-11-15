
import os,pathlib,sys,json,subprocess,time,signal
sys.path.insert(0,str(pathlib.Path.cwd()))
from checkpoint_gate_observer import HardwareBoundary
root=pathlib.Path.cwd();pins=json.loads((root/'pins.json').read_text());results=[]
class Boundary(HardwareBoundary):
 def line(self,deadline):
  value=super().line(deadline)
  with (root/'gdb-mi.log').open('a') as f:f.write(value+'\n')
  return value
class Injected(Exception):pass
def alarm(signum,frame):raise TimeoutError('Disposable debugger deadline')
signal.signal(signal.SIGALRM,alarm);signal.signal(signal.SIGTERM,alarm)
for case in ['normal','injected-exception']:
 directory=root/case;directory.mkdir(mode=0o700)
 env=dict(os.environ,AGENTS_CLOUD_GATE_SMOKE_DIR=str(directory));boundary=None
 with (directory/'target.log').open('w') as log:
  target=subprocess.Popen([str(root/'gate-disposable.test'),'-test.run=^TestCheckpointGateDisposableDebuggerBoundary$','-test.v','-test.timeout=60s'],env=env,stdout=log,stderr=subprocess.STDOUT)
  signal.alarm(35)
  try:
   limit=time.monotonic()+8
   while not (directory/'ready.json').exists():
    assert target.poll() is None and time.monotonic()<limit
    time.sleep(.03)
   assert json.loads((directory/'ready.json').read_text())['pid']==target.pid
   try:
    boundary=Boundary(pid=target.pid,binary=str(root/'gate-disposable.test'),digest=pins['gate-disposable.test'],resolver=str(root/'lab-network-gate-symbol'),resolver_digest=pins['lab-network-gate-symbol'])
    fd=os.open(directory/'arm.json',os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600);os.write(fd,b'{}');os.close(fd)
    boundary.reached(timeout=8);time.sleep(.2)
    if case=='injected-exception':raise Injected()
   except Injected:pass
   finally:
    if boundary is not None:boundary.close()
   fd=os.open(directory/'exit.json',os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600);os.write(fd,b'{}');os.close(fd)
   assert target.wait(timeout=8)==0 and boundary.detached
   done=json.loads((directory/'done.json').read_text());assert done=={'no_runtime_created':True,'resumed':True}
   results.append({'case':case,'passed':True,'target_pid':target.pid,'entry':boundary.entry,'detached':boundary.detached,'target_exit':target.returncode})
  finally:
   signal.alarm(0)
   if target.poll() is None:
    target.kill();target.wait(timeout=5)
(root/'result.json').write_text(json.dumps({'passed':True,'scope':'disposable process only; no service attachment','cases':results},indent=2)+'\n')
print(json.dumps({'passed':True,'cases':results}))
