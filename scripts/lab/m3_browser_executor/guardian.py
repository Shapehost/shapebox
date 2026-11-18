#!/usr/bin/env python3
"""Own exactly one named/labelled container; survive runner process-group SIGKILL."""
import json,os,re,select,subprocess,sys,time
from pathlib import Path
fd,name,token,receipt,docker,lifecycle=sys.argv[1:];fd=int(fd)
def run(args):return subprocess.run([docker,*args],capture_output=True,text=True,timeout=10)
def exact_error(result, message, inspect=False):
 allowed=('', '\n', '[]', '[]\n') if inspect else ('', '\n')
 return result.returncode==1 and result.stdout in allowed and result.stderr in (message,message+'\n')
def missing_container(result, inspect=False):
 return any(exact_error(result,prefix+name,inspect) for prefix in ('Error response from daemon: No such container: ','Error: No such object: '))
def owned_id(raw):
 values=json.loads(raw)
 assert len(values)==1 and values[0]['Name']=='/'+name and values[0]['Config']['Labels']['agents-cloud.m3.executor']==token
 identity=values[0]['Id'];assert re.fullmatch('[0-9a-f]{64}',identity)
 return identity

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
  identity=owned_id(r.stdout)
  stage='remove';r=run(['rm','-f',name]);removed=r.returncode==0
  # --rm can win after inspection; only an explicit not-found result is benign.
  # Pending removal names the inspected ID (older daemons) or the exact owned random
  # name (Docker 29.x); both are bound by owned_id above and absence is verified below.
  assert removed or missing_container(r) or any(exact_error(r,'Error response from daemon: removal of container '+subject+' is already in progress') for subject in (identity,name))
 else:
  assert missing_container(r,inspect=True)
 stage='verify_absence';until=time.monotonic()+5
 while True:
  r=run(['inspect','--type','container',name]);absent=missing_container(r,inspect=True)
  if absent:break
  assert r.returncode==0
  owned_id(r.stdout)
  if time.monotonic()>=until:break
  time.sleep(.1)
except Exception:error=True
raw=json.dumps(dict(version=1,container_name=name,reason=reason,removed=removed,container_absent=absent,error=error,error_stage=stage if error or not absent else None))+'\n'
out=os.open(receipt,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
with os.fdopen(out,'w') as f:f.write(raw);f.flush();os.fsync(f.fileno())
