#!/usr/bin/env python3
"""Own exactly one named/labelled container; survive runner process-group SIGKILL."""
import json,os,re,select,subprocess,sys,time
from pathlib import Path
fd,name,token,receipt,docker,lifecycle=sys.argv[1:];fd=int(fd)
def run(args):return subprocess.run([docker,*args],capture_output=True,text=True,timeout=10)
def require(ok):
 if not ok:raise ValueError('unconfirmed container identity or cleanup')
def exact_error(result, message, inspect=False, codes=(1,)):
 allowed=('', '\n', '[]', '[]\n') if inspect else ('', '\n')
 return result.returncode in codes and result.stdout in allowed and result.stderr in (message,message+'\n')
def missing_container(result, inspect=False, subject=None, codes=(1,)):
 subject=name if subject is None else subject
 return any(exact_error(result,prefix+subject,inspect,codes) for prefix in ('Error response from daemon: No such container: ','Error: No such object: '))
def absent_as(subject):
 r=run(['inspect','--type','container',subject])
 if missing_container(r,inspect=True,subject=subject):return True
 require(r.returncode==0)
 owned_id(r.stdout);return False
def owned_id(raw):
 values=json.loads(raw)
 require(len(values)==1 and values[0]['Name']=='/'+name and values[0]['Config']['Labels']['agents-cloud.m3.executor']==token)
 identity=values[0]['Id'];require(re.fullmatch('[0-9a-f]{64}',identity))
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
removed=False;absent=False;error=create_uncertain;stage="inspect";identity=None
try:
 r=run(['inspect','--type','container',name])
 if r.returncode==0:
  identity=owned_id(r.stdout)
  # Auto-removal can free the name for a different container between calls.
  stage='remove';r=run(['rm','-f',identity])
  # --rm can win after inspection; only an explicit not-found result is benign.
  # Docker 29.x CLI exits 0 for a forced remove of a missing container, so that exact
  # diagnostic is not reported as our removal.
  gone=missing_container(r,subject=identity,codes=(0,1))
  removed=r.returncode==0 and not r.stderr and r.stdout in (identity,identity+'\n')
  # Pending removal names the inspected ID (older daemons) or the exact owned random
  # name (Docker 29.x); both are bound by owned_id above. Absence of both the name and
  # the inspected ID is verified below.
  require(removed or gone or any(exact_error(r,'Error response from daemon: removal of container '+subject+' is already in progress') for subject in (identity,name)))
 else:
  require(missing_container(r,inspect=True))
 stage='verify_absence';until=time.monotonic()+5
 while True:
  absent=absent_as(name) and (identity is None or absent_as(identity))
  if absent or time.monotonic()>=until:break
  time.sleep(.1)
except Exception:error=True
raw=json.dumps(dict(version=1,container_name=name,reason=reason,removed=removed,container_absent=absent,error=error,error_stage=stage if error or not absent else None))+'\n'
out=os.open(receipt,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
with os.fdopen(out,'w') as f:f.write(raw);f.flush();os.fsync(f.fileno())
