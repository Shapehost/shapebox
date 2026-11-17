#!/Library/Developer/CommandLineTools/usr/bin/python3
"""Private operator adapter; no sessions or credentials in process arguments."""
import hashlib,json,os,selectors,signal,stat,subprocess,sys,time,uuid
from pathlib import Path
BASE=Path(__file__).resolve().parent
IMAGE='sha256:75e9e26c80354094356df1fb7495b87f50e2d5c62faeb9604b0d4e5174906fbf'
DOCKER='/Users/cristian/.local/bin/docker'
def require(v):
 if not v:raise ValueError('executor admission refused')
def private(path,directory=False):
 p=Path(path);require(not any(c in str(p) for c in ',\n\r'));require(p.is_absolute() and p==p.resolve());s=p.lstat();require(s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)==(0o700 if directory else 0o600));require(stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode) and s.st_nlink==1);return p

def main():
 require(sys.argv[1:]==['--serve'] and os.getuid()==501);private(BASE,True)
 config_raw=private(BASE/'config.json').read_bytes();require(len(config_raw)<=65536)
 cfg=json.loads(config_raw);require(set(cfg)=={'version','origin','port','ca_file','profiles','work_dir','pins'})
 require(cfg['version']==1 and type(cfg['port']) is int and 1024<=cfg['port']<=65535 and cfg['origin']=='https://127.0.0.1:'+str(cfg['port']))
 ca=private(cfg['ca_file']);private(ca.parent,True);work=private(cfg['work_dir'],True)
 require(type(cfg['profiles']) is list and len(cfg['profiles'])==3 and len(set(cfg['profiles']))==3)
 paths=[private(p,True) for p in cfg['profiles']]
 for p in paths:private(p/'session.json')
 require(set(cfg['pins'])=={'entry.mjs','guardian.py','persistent_workflow_browser.mjs','snapshot_recovery_browser.mjs'})
 for name,h in cfg['pins'].items():require(hashlib.sha256((BASE/name).read_bytes()).hexdigest()==h)
 # No overlapping mounts, broad home paths or symlink aliases.
 mounts=[ca,*paths,work];require(all(p!=Path.home() and p!=Path('/') and p!=BASE and p not in BASE.parents and BASE not in p.parents for p in mounts))
 require(all(a!=b and a not in b.parents and b not in a.parents for i,a in enumerate(mounts) for b in mounts[i+1:]))
 name='ac-m3-executor-'+uuid.uuid4().hex;token=uuid.uuid4().hex
 control=BASE/('control-'+uuid.uuid4().hex);control.mkdir(mode=0o700)
 receipt=control/(name+'-cleanup.json');rfd,wfd=os.pipe()
 argv=[DOCKER,'create','--name',name,'--label','agents-cloud.m3.executor='+token,'--rm','-i','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--memory','768m','--pids-limit','128','--cpus','2','--tmpfs','/tmp:rw,nosuid,nodev,size=256m','--tmpfs','/home/browser-test:rw,nosuid,nodev,uid=501,gid=501,mode=0700,size=32m','--shm-size','128m','--env','AGENTS_CLOUD_PLAYWRIGHT_MODULE=/opt/browser-deps/node_modules/playwright/index.mjs']
 for p,target in [(BASE/n,'/executor/'+n) for n in ['entry.mjs','persistent_workflow_browser.mjs','snapshot_recovery_browser.mjs','config.json']]+[(ca,str(ca)),*[(p,str(p)) for p in paths]]:argv+=['--mount','type=bind,src='+str(p)+',dst='+str(target)+',readonly']
 argv+=['--mount','type=bind,src='+str(work)+',dst='+str(work),IMAGE,'timeout','3600s','node','/executor/entry.mjs']
 lifecycle=control/(name+'-launch.json');ready=control/(name+'-ready.json')
 fd=os.open(lifecycle,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
 with os.fdopen(fd,'w') as f:json.dump({'argv':argv,'ready':str(ready)},f)
 guardian=subprocess.Popen([sys.executable,str(BASE/'guardian.py'),str(rfd),name,token,str(receipt),DOCKER,str(lifecycle)],pass_fds=(rfd,),start_new_session=True,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);os.close(rfd)
 child=None;code=1
 try:
  end=time.monotonic()+20
  while not ready.exists():
   require(guardian.poll() is None and time.monotonic()<end);time.sleep(.05)
  require(json.loads(private(ready).read_bytes())['created'])
  child=subprocess.Popen([DOCKER,'start','-ai',name],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
  selector=selectors.DefaultSelector();selector.register(sys.stdin.buffer,selectors.EVENT_READ,'in');selector.register(child.stdout,selectors.EVENT_READ,'out');selector.register(child.stderr,selectors.EVENT_READ,'err')
  totals={'out':0,'err':0};deadline=time.monotonic()+3610;pending=bytearray()
  while selector.get_map():
   require(time.monotonic()<deadline)
   for key,_ in selector.select(.25):
    data=os.read(key.fd,4096)
    if not data:
     selector.unregister(key.fileobj)
     if key.data=='in':child.stdin.close()
     continue
    if key.data=='in':
     pending.extend(data);require(len(pending)<=4096)
     if b'\n' in pending:
      require(pending[-1:]==b'\n' and pending.count(b'\n')==1);child.stdin.write(pending);child.stdin.flush();pending.clear()
    else:
     totals[key.data]+=len(data);require(totals[key.data]<=(40960 if key.data=='out' else 8192));stream=sys.stdout.buffer if key.data=='out' else sys.stderr.buffer;stream.write(data);stream.flush()
   if child.poll() is not None:
    try:selector.unregister(sys.stdin.buffer)
    except KeyError:pass
  require(not pending);code=child.wait(timeout=5)
 finally:
  if child is not None and child.poll() is None:child.kill();child.wait(timeout=5)
  os.close(wfd)
  require(guardian.wait(timeout=25)==0)
  cleanup=json.loads(private(receipt).read_bytes())
  require(set(cleanup)=={'version','container_name','reason','removed','container_absent','error','error_stage'})
  require(type(cleanup['version']) is int and cleanup['version']==1 and cleanup['container_name']==name and cleanup['reason'] in ('owner_pipe_closed','lifetime'))
  require(type(cleanup['removed']) is bool and cleanup['container_absent'] is True and cleanup['error'] is False and cleanup['error_stage'] is None)
 return code
if __name__=='__main__':
 try:sys.exit(main())
 except Exception:sys.stderr.write('Scoped browser executor refused or failed; inspect owned cleanup receipt.\n');sys.exit(1)
