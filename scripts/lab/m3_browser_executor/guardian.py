#!/usr/bin/env python3
"""Own exactly one named/labelled container; survive runner process-group SIGKILL."""
import json,os,select,subprocess,sys,time
from pathlib import Path
fd,name,token,receipt,docker,lifecycle=sys.argv[1:];fd=int(fd)
def run(args):return subprocess.run([docker,*args],capture_output=True,text=True,timeout=10)
spec=json.loads(Path(lifecycle).read_bytes())
create_uncertain=False
try:created=subprocess.run(spec['argv'],capture_output=True,text=True,timeout=15)
except subprocess.TimeoutExpired:
 create_uncertain=True;created=subprocess.CompletedProcess(spec['argv'],1)
if created.returncode==0:
 out=os.open(spec['ready'],os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
 with os.fdopen(out,'w') as f:json.dump({'created':True},f)
reason='lifetime';deadline=time.monotonic()+3650 if created.returncode==0 else time.monotonic()

while time.monotonic()<deadline:
 ready,_,_=select.select([fd],[],[],max(0,min(1,deadline-time.monotonic())))
 if ready and os.read(fd,1)==b'':reason='owner_pipe_closed';break
os.close(fd)
# Inspect the exact generated name and random label before any removal.
removed=False;absent=False;error=create_uncertain;stage="inspect"
try:
 r=run(['inspect','--type','container',name])
 if r.returncode==0:
  data=json.loads(r.stdout);assert len(data)==1 and data[0]['Name']=='/'+name and data[0]['Config']['Labels']['agents-cloud.m3.executor']==token
  stage='remove';r=run(['rm','-f',name]);removed=r.returncode==0
  # --rm can win after inspection; only an explicit not-found result is benign.
  assert removed or 'No such container' in r.stderr or 'is already in progress' in r.stderr
 stage='verify_absence';until=time.monotonic()+5
 while True:
  r=run(['inspect','--type','container',name]);absent=r.returncode!=0 and 'No such' in r.stderr
  if absent:break
  assert r.returncode==0
  remaining=json.loads(r.stdout);assert len(remaining)==1 and remaining[0]['Name']=='/'+name and remaining[0]['Config']['Labels']['agents-cloud.m3.executor']==token
  if time.monotonic()>=until:break
  time.sleep(.1)
except Exception:error=True
raw=json.dumps(dict(version=1,container_name=name,reason=reason,removed=removed,container_absent=absent,error=error,error_stage=stage if error or not absent else None))+'\n'
out=os.open(receipt,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
with os.fdopen(out,'w') as f:f.write(raw);f.flush();os.fsync(f.fileno())
