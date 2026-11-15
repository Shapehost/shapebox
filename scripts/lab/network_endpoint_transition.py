#!/usr/bin/env python3
"""Root-executed endpoint transition. Authoring/preparation performs no SSH calls."""
import argparse
import fcntl
import sys
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import stat
import subprocess
import time

SERVICE='agents-cloud-network-endpoint.service'
OLD_RUN='94cf35256bf5e87090b838980685c281'
EXPECTED_SOURCE='a0c6b500a5eac350545a9ffa82179af7d36b6567'
UNIT='/etc/systemd/system/'+SERVICE
STATE='/var/lib/ac-net-fixture/state'
OLD_BINARY='/usr/local/bin/lab-network-endpoint'
OLD_CREDENTIAL='/etc/ac-net-fixture/credential'
TRANSITIONS='/var/lib/agents-cloud-endpoint-transitions'

def check(ok):
    if not ok:raise RuntimeError('Endpoint transition precondition failed')

def digest(data):return hashlib.sha256(data).hexdigest()

def read_file(path,limit,uid=None):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        before=os.fstat(fd)
        check(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and 0<before.st_size<=limit and not before.st_mode&0o022 and (uid is None or before.st_uid==uid))
        with os.fdopen(fd,'rb',closefd=False) as stream:data=stream.read(limit+1)
        after=os.fstat(fd)
        check(len(data)==before.st_size and (before.st_ino,before.st_size,before.st_mtime_ns)==(after.st_ino,after.st_size,after.st_mtime_ns))
        return data
    finally:os.close(fd)

def read_credential(path,uid):
    st=Path(path).lstat();check(stat.S_IMODE(st.st_mode) in (0o400,0o600) and st.st_uid==uid)
    value=read_file(path,65,uid);check(re.fullmatch(b'[0-9a-f]{64}\n?',value) is not None);return value

def document(path,uid=None):return json.loads(read_file(path,65536,uid))

def sync_directory(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)

def write_new(path,data,mode=0o600):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
    os.fchmod(fd,mode)
    with os.fdopen(fd,'wb') as stream:stream.write(data);stream.flush();os.fsync(stream.fileno())
    sync_directory(Path(path).parent)

def atomic(path,data,mode=0o600):
    temporary=Path(str(path)+'.pending');write_new(temporary,data,mode);os.replace(temporary,path);sync_directory(Path(path).parent)

def json_bytes(value):return (json.dumps(value,sort_keys=True,separators=(',',':'))+'\n').encode()

def preflight_root_directory(path,mode):
    current=Path(path)
    while not current.exists():
        check(not current.is_symlink());current=current.parent
    for ancestor in (current,*current.parents):
        st=ancestor.lstat();check(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022)
    if Path(path).exists():check(stat.S_IMODE(Path(path).lstat().st_mode)==mode)

def ensure_root_directory(path,mode):
    preflight_root_directory(path,mode)
    missing=[];current=Path(path)
    while not current.exists():missing.append(current);current=current.parent
    for ancestor in (current,*current.parents):
        st=ancestor.lstat();check(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022)
    for directory in reversed(missing):directory.mkdir(mode=mode if directory==Path(path) else 0o755);os.chmod(directory,mode if directory==Path(path) else 0o755);sync_directory(directory.parent)
    st=Path(path).lstat();check(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and stat.S_IMODE(st.st_mode)==mode)

def make_unit(old,run,binary,credential):
    check(re.fullmatch('[0-9a-f]{32}',run) is not None and run!=OLD_RUN)
    lines=old.decode().splitlines();check(sum(line.startswith('ExecStart=') for line in lines)==1)
    command=f'ExecStart={binary} --listen 0.0.0.0:80 --state-dir {STATE} --credential-file {credential} --run-id {run} --max-sequence 200000 --payload-bytes 32768 --concurrency 8'
    return ('\n'.join(command if line.startswith('ExecStart=') else line for line in lines)+'\n').encode()

def protected_package_path(path,uid):
    path=Path(path);check(path.is_absolute() and path==path.resolve())
    for directory in (path,*path.parents):
        st=directory.lstat();check(stat.S_ISDIR(st.st_mode) and st.st_uid in (0,uid) and not st.st_mode&0o022)
    check(path.lstat().st_uid==uid and not path.lstat().st_mode&0o077)

def pinned_input(directory,p,name,key,limit):
    protected_package_path(directory,os.geteuid())
    data=read_credential(directory/name,os.geteuid()) if name=='credential' else read_file(directory/name,limit,os.geteuid())
    check(digest(data)==p[key]);return data

def executing_driver_matches(source,code):
    return compile(source,code.co_filename,'exec',dont_inherit=True,optimize=sys.flags.optimize)==code

def process_executable(pid,path):
    fd=os.open('/proc/'+str(pid)+'/exe',os.O_RDONLY|os.O_CLOEXEC)
    try:
        before=os.fstat(fd);target=Path(path).lstat()
        check(stat.S_ISREG(before.st_mode) and before.st_uid==0 and before.st_nlink==1 and stat.S_IMODE(before.st_mode)==0o755 and 0<before.st_size<=64<<20 and (before.st_dev,before.st_ino)==(target.st_dev,target.st_ino))
        h=hashlib.sha256();remaining=before.st_size
        while remaining:
            part=os.read(fd,min(1<<20,remaining));check(bool(part));h.update(part);remaining-=len(part)
        after=os.fstat(fd);again=Path(path).lstat()
        check((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns)==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns) and (again.st_dev,again.st_ino)==(before.st_dev,before.st_ino))
        return h.hexdigest()
    finally:os.close(fd)

def validate_package(directory):
    directory=Path(directory);protected_package_path(directory,os.geteuid())
    p=document(directory/'plan.json',os.geteuid())
    check(p['version']==1 and p['source_commit']==EXPECTED_SOURCE and p['old_run_id']==OLD_RUN and re.fullmatch('[0-9a-f]{32}',p['new_run_id']) and p['new_run_id']!=OLD_RUN and p['max_sequence']==200000 and p['payload_bytes']==32768)
    for name,key,limit in [('network_endpoint_transition.py','driver_sha256',65536),('lab-network-endpoint','binary_sha256',64<<20),('new.service','new_unit_sha256',16384),('credential','new_credential_sha256',65)]:check(digest(read_file(directory/name,limit,os.geteuid()))==p[key])
    key=read_credential(directory/'credential',os.geteuid());check(re.fullmatch(b'[0-9a-f]{64}\n?',key) is not None)
    check(p['binary_path']=='/usr/local/lib/ac-net-fixture/releases/'+p['binary_sha256']+'/lab-network-endpoint')
    check(p['credential_path']=='/etc/agents-cloud-network-witness/runs/'+p['new_run_id']+'/credential')
    return p

class Host:
    def __init__(self,root=Path('/'),uid=None,gid=None):
        self.root=Path(root)
        account=pwd.getpwnam('ac-net-fixture') if uid is None else None
        self.uid=account.pw_uid if uid is None else uid;self.gid=account.pw_gid if gid is None else gid
    def path(self,value):return self.root/value.lstrip('/')
    def command(self,*args):
        done=subprocess.run(args,capture_output=True,timeout=30)
        check(done.returncode==0 and len(done.stdout)<=65536 and len(done.stderr)<=65536)
        return done.stdout.decode()
    def control(self,action):self.command('systemctl',action,SERVICE) if action!='daemon-reload' else self.command('systemctl',action)
    def runtime(self):
        text=self.command('systemctl','show',SERVICE,'--property=MainPID,ActiveState,User,Group,FragmentPath,DropInPaths')
        values=dict(line.split('=',1) for line in text.splitlines() if '=' in line)
        check(values.get('FragmentPath')==UNIT and values.get('DropInPaths')=='' and values.get('User')=='ac-net-fixture' and values.get('Group')=='ac-net-fixture')
        pid=int(values['MainPID']);active=values['ActiveState']=='active'
        result=dict(active=active,pid=pid)
        if pid:
            start=Path('/proc/'+str(pid)+'/stat').read_text().rsplit(')',1)[1].split()[19]
            uid_line=next(line for line in Path('/proc/'+str(pid)+'/status').read_text().splitlines() if line.startswith('Uid:'))
            check(all(int(value)==self.uid for value in uid_line.split()[1:]))
            gid_line=next(line for line in Path('/proc/'+str(pid)+'/status').read_text().splitlines() if line.startswith('Gid:'))
            check(all(int(value)==self.gid for value in gid_line.split()[1:]))
            binary=os.readlink('/proc/'+str(pid)+'/exe');check(binary in (OLD_BINARY,) or re.fullmatch('/usr/local/lib/ac-net-fixture/releases/[0-9a-f]{64}/lab-network-endpoint',binary))
            result.update(binary_path=binary,binary_sha256=process_executable(pid,self.path(binary)),start_ticks=start)
            check(Path('/proc/'+str(pid)+'/stat').read_text().rsplit(')',1)[1].split()[19]==start)
        return result
    def state(self,path=None,allow_empty=False):
        path=self.path(STATE) if path is None else Path(path);st=path.lstat();check(stat.S_ISDIR(st.st_mode) and st.st_uid==self.uid and stat.S_IMODE(st.st_mode)==0o700)
        names=[]
        with os.scandir(path) as entries:
            for entry in entries:
                names.append(entry.name);check(len(names)<=2)
        names.sort()
        if allow_empty and not names:return None
        check(names==['owner.lock','state.json']);raw=read_file(path/'state.json',4096,self.uid);value=json.loads(raw);lock=(path/'owner.lock').lstat()
        check(stat.S_ISREG(lock.st_mode) and lock.st_uid==self.uid and lock.st_nlink==1 and stat.S_IMODE(lock.st_mode)==0o600 and (value['lock_device'],value['lock_inode'])==(lock.st_dev,lock.st_ino))
        check(value['version']==1 and value['payload_bytes']==32768 and value['sequence']==0)
        return dict(run_id=value['run_id'],sequence=value['sequence'],max_sequence=value['max_sequence'],journal_sha256=digest(raw),lock_device=lock.st_dev,lock_inode=lock.st_ino,state_device=st.st_dev,state_inode=st.st_ino)
    def inspect(self,p):
        check(not self.path(UNIT+'.pending').exists())
        check(stat.S_IMODE(self.path(OLD_BINARY).lstat().st_mode)==0o755 and stat.S_IMODE(self.path(UNIT).lstat().st_mode)==0o644 and stat.S_IMODE(self.path(OLD_CREDENTIAL).lstat().st_mode)==0o600)
        check(digest(read_file(self.path(OLD_BINARY),64<<20,0))==p['old_binary_sha256'])
        check(digest(read_credential(self.path(OLD_CREDENTIAL),self.uid))==p['old_credential_sha256'])
        check(digest(read_file(self.path(UNIT),16384,0))==p['old_unit_sha256'])
        runtime=self.runtime();check(runtime['active'] and runtime['binary_path']==OLD_BINARY and runtime['binary_sha256']==p['old_binary_sha256'])
        state=self.state();check(state['run_id']==p['old_run_id'] and state['max_sequence']==100000)
        machine=read_file(self.path('/etc/machine-id'),128,0).decode().strip();check(re.fullmatch('[0-9a-f]{32}',machine))
        return dict(version=1,machine_id=machine,plan_sha256=digest(json_bytes(p)),runtime=runtime,state=state)
    def ready(self,p,new):
        until=time.monotonic()+20
        while True:
            try:
                runtime=self.runtime();state=self.state()
                check(digest(read_file(self.path(UNIT),16384,0))==p['new_unit_sha256' if new else 'old_unit_sha256'])
                check(digest(read_credential(self.path(p['credential_path'] if new else OLD_CREDENTIAL),self.uid))==p['new_credential_sha256' if new else 'old_credential_sha256'])
                check(runtime['active'] and runtime['binary_path']==(p['binary_path'] if new else OLD_BINARY) and runtime['binary_sha256']==p['binary_sha256' if new else 'old_binary_sha256'])
                check(state['run_id']==p['new_run_id' if new else 'old_run_id'] and state['max_sequence']==(200000 if new else 100000))
                return dict(runtime=runtime,state=state)
            except (RuntimeError,FileNotFoundError):
                if time.monotonic()>=until:raise
                time.sleep(.2)
    def phase(self,transition,value):atomic(transition/'phase.json',json_bytes(value))
    def apply(self,directory,p,baseline,expected_machine):
        check(baseline['machine_id']==expected_machine and self.inspect(p)==baseline)
        old_unit=read_file(self.path(UNIT),16384,0);check(digest(old_unit)==p['old_unit_sha256'])
        new_unit=make_unit(old_unit,p['new_run_id'],p['binary_path'],p['credential_path'])
        check(digest(new_unit)==p['new_unit_sha256'] and pinned_input(directory,p,'new.service','new_unit_sha256',16384)==new_unit)
        preflight_root_directory(self.path(p['binary_path']).parent,0o755)
        preflight_root_directory(self.path(p['credential_path']).parent,0o750)
        preflight_root_directory(self.path(TRANSITIONS),0o700)
        check(not os.path.lexists(self.path(p['credential_path'])))
        if os.path.lexists(self.path(p['binary_path'])):check(digest(read_file(self.path(p['binary_path']),64<<20,0))==p['binary_sha256'] and stat.S_IMODE(self.path(p['binary_path']).lstat().st_mode)==0o755)
        transition=self.path(TRANSITIONS)/p['new_run_id'];ensure_root_directory(transition.parent,0o700);check(transition.parent.lstat().st_uid==0 and stat.S_IMODE(transition.parent.lstat().st_mode)==0o700)
        transition.mkdir(mode=0o700);sync_directory(transition.parent)
        check(transition.stat().st_dev==self.path(STATE).stat().st_dev)
        write_new(transition/'baseline.json',json_bytes(baseline));write_new(transition/'plan.json',json_bytes(p));write_new(transition/'old.service',read_file(self.path(UNIT),16384,0))
        self.phase(transition,dict(phase='prepared'))
        self.control('stop');runtime=self.runtime();check(not runtime['active'] and runtime['pid']==0)
        check(self.state()==baseline['state']);self.phase(transition,dict(phase='stopped'))
        os.rename(self.path(STATE),transition/'old-state');sync_directory(self.path(STATE).parent);sync_directory(transition)
        self.phase(transition,dict(phase='archived'))
        binary=self.path(p['binary_path']);ensure_root_directory(binary.parent,0o755)
        if binary.exists():check(digest(read_file(binary,64<<20,0))==p['binary_sha256'] and stat.S_IMODE(binary.lstat().st_mode)==0o755)
        else:write_new(binary,pinned_input(directory,p,'lab-network-endpoint','binary_sha256',64<<20),0o755)
        credential=self.path(p['credential_path']);ensure_root_directory(credential.parent,0o750);os.chown(credential.parent,0,self.gid);write_new(credential,pinned_input(directory,p,'credential','new_credential_sha256',65));os.chown(credential,self.uid,self.gid)
        fd=os.open(credential,os.O_RDONLY|os.O_NOFOLLOW);os.fsync(fd);os.close(fd);sync_directory(credential.parent)
        temporary_state=self.path(STATE+'.new-'+p['new_run_id']);temporary_state.mkdir(mode=0o700);os.chown(temporary_state,self.uid,self.gid);sync_directory(temporary_state)
        os.rename(temporary_state,self.path(STATE));sync_directory(self.path(STATE).parent)
        check(pinned_input(directory,p,'new.service','new_unit_sha256',16384)==new_unit);atomic(self.path(UNIT),new_unit,0o644);self.phase(transition,dict(phase='configured'))
        self.control('daemon-reload');self.control('start');proof=self.ready(p,True)
        check(self.state(transition/'old-state')==baseline['state']);check(digest(read_credential(self.path(OLD_CREDENTIAL),self.uid))==p['old_credential_sha256'])
        self.phase(transition,dict(phase='active',**proof));return transition
    def rollback(self,directory,p,expected_machine):
        transition=self.path(TRANSITIONS)/p['new_run_id'];baseline=document(transition/'baseline.json',0)
        check(baseline['machine_id']==expected_machine==read_file(self.path('/etc/machine-id'),128,0).decode().strip())
        check(document(transition/'plan.json',0)==p)
        check(digest(read_file(self.path(UNIT),16384,0)) in (p['old_unit_sha256'],p['new_unit_sha256']))
        check(digest(read_file(self.path(OLD_BINARY),64<<20,0))==p['old_binary_sha256'] and digest(read_credential(self.path(OLD_CREDENTIAL),self.uid))==p['old_credential_sha256'])
        if self.path(STATE).exists():
            state=self.state(allow_empty=True)
            if state is not None:check(state['run_id'] in (p['old_run_id'],p['new_run_id']))
        self.control('stop');check(self.runtime()['pid']==0)
        if (transition/'old-state').exists():
            check(self.state(transition/'old-state')==baseline['state'])
            if self.path(STATE).exists():
                state=self.state(allow_empty=True)
                if state is not None:check(state['run_id']==p['new_run_id'])
                os.rename(self.path(STATE),transition/'new-state-sequence-zero');sync_directory(transition)
            os.rename(transition/'old-state',self.path(STATE));sync_directory(transition);sync_directory(self.path(STATE).parent)
        check(self.state()==baseline['state'])
        old=read_file(transition/'old.service',16384,0);check(digest(old)==p['old_unit_sha256']);atomic(self.path(UNIT),old,0o644)
        self.control('daemon-reload');self.control('start');proof=self.ready(p,False)
        self.phase(transition,dict(phase='rolled_back',**proof));return transition

def transition_summary(action,p,result):
    return dict(action=action,transition=str(result),new_run_id=p['new_run_id'],active_run_id=p['new_run_id' if action=='apply' else 'old_run_id'],max_sequence=200000 if action=='apply' else 100000)

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('action',choices=('inspect','apply','rollback'));parser.add_argument('--package',required=True);parser.add_argument('--baseline');parser.add_argument('--expected-machine-id');parser.add_argument('--confirm-no-active-client',action='store_true');args=parser.parse_args()
    check(os.geteuid()==0 and sys.platform=='linux')
    lock=os.open('/run/lock/ac-net-fixture-transition.lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
    st=os.fstat(lock);check(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and stat.S_IMODE(st.st_mode)==0o600);fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    directory=Path(args.package);check(directory.is_absolute() and (args.baseline is None or Path(args.baseline).is_absolute()));p=validate_package(directory);check(Path(__file__).resolve()==(directory/'network_endpoint_transition.py').resolve())
    driver=pinned_input(directory,p,'network_endpoint_transition.py','driver_sha256',65536);check(executing_driver_matches(driver,sys._getframe().f_back.f_code));host=Host()
    if args.action=='inspect':
        check(args.baseline is not None);write_new(Path(args.baseline),json_bytes(host.inspect(p)));print(json.dumps(dict(inspected=True,baseline=args.baseline,new_run_id=p['new_run_id'])));return
    check(args.confirm_no_active_client and args.expected_machine_id and re.fullmatch('[0-9a-f]{32}',args.expected_machine_id))
    if args.action=='apply':check(args.baseline is not None);result=host.apply(directory,p,document(Path(args.baseline),0),args.expected_machine_id)
    else:result=host.rollback(directory,p,args.expected_machine_id)
    print(json.dumps(transition_summary(args.action,p,result)))
if __name__=='__main__':
    try:main()
    except Exception as error:
        print(json.dumps(dict(completed=False,error_type=type(error).__name__)))
        raise SystemExit(1)
