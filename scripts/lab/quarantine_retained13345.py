#!/usr/bin/env python3
"""Exact same-boot execution quarantine; never stop/start/reboot or release data."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
from datetime import datetime,timezone

from network_endpoint_rotation import strict
from plan_failed_network_witness_retirement import private_input
from network_endpoint_transition import json_bytes,write_new,sync_directory

VM='7d884427-4524-4109-a73b-fc847229a72d'
BOOT='b0a6125a-cb90-4700-a5a9-fcc03f5e1243'
RUN='service-split-13345ca8d8d1'
ROOT='/var/lib/agents-cloud/runs/managed-'+RUN+'/runtime'
SOURCE=ROOT+'/fleet/f9fb3de5bbc09ede98c8de9de5b10976'
BASELINE='/var/lib/agents-cloud/recovery-backup-13345-88cv3v8k/pre-disposal-source-inventory.json'
BASELINE_SHA='29da318930d41eebc8917f45da69294cc1fac910b46d79bc505eb98d5f561b44'
DUMP='/var/lib/agents-cloud/recovery-backup-13345-88cv3v8k/post-disposal-database.dump'
DUMP_SHA='881ae1626aa6b34da4aef1f3ee23bb1f32cd30d82aee78aca700d5684521b63b'
UNITS=('agents-cloud-node.service','agents-cloud-helper.service')
RECOVERY=('ac13345-recovery-helper-993ae7a04f.service','ac13345-retirement-cp-520f80a573.service')
UNIT_HASHES=('8a4c67568d6efbee53d843ad43715e0f0e27443fcc0928cd806a2f286ca7f636','53aec0c182cbfd6f074eedfbc3f80f826213fd96c4e44552682cb2b869a6c249')
PATHS=('/etc/agents-cloud-services','/opt/agents-cloud-services',*('/etc/systemd/system/'+x for x in UNITS))
DIRECTORIES=((64769,87215,0o700),(64769,42327,0o755))
JOURNAL='/var/lib/agents-cloud/recovery-backup-13345-88cv3v8k/execution-quarantine'
ORIGINAL_PROCESSES={69093:4123994,69183:4128754}
RESUME_COMMAND='cfc20535719ea1aabedb7747c74c44e3a979f85f8b004b84cb5a7e6b5d0f7a82'
RETIREMENT_RECEIPT='32fcb4f69ebe07f2e06fe3ceea08380a31ecb4bea08192ffd31438b432122d5f'
OPERATIONS=('f9fb3de5bbc09ede98c8de9de5b10976','fd3f5439b630ad7b2e89a032f336a38b','5d170a95714ccae24b6d384354903f36')

JAIL_REL='persistent-disks/f9fb3de5bbc09ede98c8de9de5b10976/jails/firecracker/f9fb3de5bbc09ede98c8de9de5b10976/root/'
SPECIALS={JAIL_REL+k:v for k,v in {
 'api.socket':(stat.S_IFSOCK|0o700,31011380,0,0),
 'vsock.sock':(stat.S_IFSOCK|0o700,31011381,0,0),
 'dev/kvm':(stat.S_IFCHR|0o600,117548354,10,232),
 'dev/urandom':(stat.S_IFCHR|0o600,117548355,1,9),
 'dev/userfaultfd':(stat.S_IFCHR|0o600,117548356,10,257),
 'dev/net/tun':(stat.S_IFCHR|0o600,137423280,10,200),
}.items()}

def special_identity(relative,st,bound_paths):
    check(relative in SPECIALS)
    mode,inode,major,minor=SPECIALS[relative]
    check((st.st_dev,st.st_ino,st.st_uid,st.st_gid,st.st_mode)==(64784,inode,200000,200000,mode))
    check(os.major(st.st_rdev)==major and os.minor(st.st_rdev)==minor)
    check(not stat.S_ISSOCK(mode) or SOURCE+'/'+relative not in bound_paths)
    return dict(device=st.st_dev,inode=st.st_ino,uid=st.st_uid,gid=st.st_gid,mode=st.st_mode,major=major,minor=minor)

def unix_bindings(raw):
    check(len(raw)<=1<<20)
    lines=raw.decode().splitlines();check(lines and lines[0].startswith('Num'))
    paths=set()
    for line in lines[1:]:
        fields=line.split(maxsplit=7);check(len(fields) in (7,8))
        if len(fields)==8:paths.add(fields[7])
    return paths


def check(v):
    if not v:raise RuntimeError('Retained13345 quarantine evidence rejected')

def sha(raw):return hashlib.sha256(raw).hexdigest()

def identity(path):
    s=path.lstat();check(not stat.S_ISLNK(s.st_mode))
    return dict(device=s.st_dev,inode=s.st_ino,mode=stat.S_IMODE(s.st_mode),uid=s.st_uid,gid=s.st_gid,bytes=s.st_size)

def file_hash(path,bound):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        s=os.fstat(fd);check(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and 0<=s.st_size<=bound)
        h=hashlib.sha256();total=0
        with os.fdopen(fd,'rb',closefd=False) as f:
            for b in iter(lambda:f.read(4<<20),b''):total+=len(b);check(total<=bound);h.update(b)
        a=os.fstat(fd);check((s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)==(a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns) and total==s.st_size)
        return h.hexdigest()
    finally:os.close(fd)

class Host:
    def __init__(self,root=Path('/')):self.root=Path(root)
    def path(self,p):return self.root/p.lstrip('/')
    def command(self,*args):
        p=subprocess.run(args,capture_output=True,timeout=15)
        check(p.returncode==0 and len(p.stdout)<=65536 and len(p.stderr)<=8192)
        return p.stdout.decode()
    def target(self):
        check(os.geteuid()==0 and sys.platform=='linux')
        check(self.command('hostname').strip()=='agents-cloud-m0-01')
        check(self.path('/sys/class/dmi/id/product_uuid').read_text().strip().lower()==VM)
        check(self.path('/proc/sys/kernel/random/boot_id').read_text().strip()==BOOT)
    def parents(self,p):
        check(p.is_absolute() and p==Path(os.path.abspath(p)))
        for parent in p.parents:
            if parent==self.root.parent:break
            s=parent.lstat();check(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022)
    def units(self,masked=False):
        result={}
        for name in (*UNITS,*RECOVERY):
            fields=('Id','MainPID','ControlGroup','TriggeredBy','LoadState','ActiveState','FragmentPath','DropInPaths','UnitFileState')
            raw=self.command('systemctl','show',name,'--property='+','.join(fields));v=dict(line.split('=',1) for line in raw.splitlines())
            check(set(v)==set(fields) and v['Id']==name and v['MainPID']=='0' and v['ActiveState']=='inactive' and not any(v[k] for k in ('ControlGroup','TriggeredBy','DropInPaths')))
            if name in RECOVERY:check(v['LoadState']=='not-found' and v['FragmentPath']=='' and v['UnitFileState']=='')
            elif masked:
                expected='/etc/systemd/system/'+name;path=self.path(expected)
                check(v['LoadState']=='masked' and v['UnitFileState']=='masked' and v['FragmentPath'] in ('/dev/null',expected))
                check(stat.S_ISLNK(path.lstat().st_mode) and os.readlink(path)=='/dev/null')
            else:check(v['LoadState']=='loaded' and v['UnitFileState']=='disabled' and v['FragmentPath']=='/etc/systemd/system/'+name)
            result[name]=v
        # No activation aliases or enablement links may silently restore access.
        for top in ('/etc/systemd/system','/run/systemd/system'):
            root=self.path(top)
            if not root.exists():continue
            count=0
            for directory,dirs,files in os.walk(root,followlinks=False):
                for name in (*dirs,*files):
                    count+=1;check(count<=8192);p=Path(directory)/name
                    if p.is_symlink() and p.name in UNITS:
                        check(masked and str(p.relative_to(self.root))=='etc/systemd/system/'+p.name and os.readlink(p)=='/dev/null')
                    elif p.is_symlink():check(not any(u in os.readlink(p) for u in UNITS))
        return result
    def absent(self):
        for pid,ticks in ORIGINAL_PROCESSES.items():
            try:raw=self.path('/proc/'+str(pid)+'/stat').read_text()
            except FileNotFoundError:continue
            check(len(raw)<=4096 and ')' in raw)
            fields=raw.rsplit(')',1)[1].split();check(len(fields)>19 and fields[19].isdigit() and int(fields[19])!=ticks)
        count=0
        for p in self.path('/proc').iterdir():
            if not p.name.isdigit():continue
            count+=1;check(count<=16384)
            try:exe=os.readlink(p/'exe')
            except FileNotFoundError:continue
            # This original dedicated lab must have no execution process capable
            # of using the retained lineage. Do not kill any process on refusal.
            name=Path(exe).name.removesuffix(' (deleted)')
            prefixes=('firecracker','jailer','node-agent','control-plane','privileged-helper','vmctl')
            check(not exe.startswith('/opt/agents-cloud-services/') and not any(name==x or name.startswith(x+'-') for x in prefixes))
        for op in OPERATIONS:check(not os.path.lexists(self.path('/run/netns/ac-persistent-'+op)))
        count=0
        for directory,dirs,files in os.walk(self.path('/sys/fs/cgroup'),followlinks=False):
            count+=1;check(count<=16384)
            if any(op in Path(directory).name for op in OPERATIONS):
                p=Path(directory)/'cgroup.events';check(p.is_file() and 'populated 0' in p.read_text().splitlines())
    def sources(self):
        baseline=self.path(BASELINE);raw=private_input(baseline,65536);check(sha(raw)==BASELINE_SHA)
        rows=strict(raw);check(type(rows) is dict and len(rows)==15)
        with self.path('/proc/net/unix').open('rb') as f:bound_paths=unix_bindings(f.read((1<<20)+1))
        actual={};specials={};total=0;visited=0
        for top in ('checkpoint-artifacts','persistent-disks'):
            for p in self.path(SOURCE+'/'+top).rglob('*'):
                visited+=1;check(visited<=128 and not p.is_symlink())
                if p.is_dir():continue
                key=str(p.relative_to(self.path(SOURCE)));st=p.lstat()
                if not stat.S_ISREG(st.st_mode):
                    specials[key]=special_identity(key,st,bound_paths);continue
                check(key not in SPECIALS)
                s=identity(p);total+=s['bytes'];check(total<=32<<30)
                actual[key]=dict(device=s['device'],inode=s['inode'],bytes=s['bytes'],sha256=file_hash(p,16<<30))
        check(set(specials)==set(SPECIALS))
        check(actual==rows and file_hash(self.path(DUMP),2<<20)==DUMP_SHA)
        retired_path=self.path(SOURCE+'/persistent-checkpoints/'+OPERATIONS[2]+'.resume-retired.json')
        check(file_hash(retired_path,65536)=='4114b3a0b921e4e30d9db7733e977acfdf355887b74f7c732d82ed3d8fca2600')
        ownership=strict(private_input(self.path(SOURCE+'/checkpoint-artifacts/c27d13fa378facb5ab4788df4e27bc27.ownership.json'),65536))
        check(ownership.get('phase')=='resume_retryable' and ownership.get('version')==2 and ownership.get('revision')==3)
        retired=ownership.get('retired_attempts',[]);check(len(retired)==1)
        check(retired[0]['resume']['operation_id']==OPERATIONS[2] and retired[0]['resume']['command_sha256']==RESUME_COMMAND and retired[0]['receipt_sha256']==RETIREMENT_RECEIPT)
        check(ownership['source_exit']['runtime']['pid']==69093 and ownership['source_exit']['runtime']['start_ticks']==ORIGINAL_PROCESSES[69093])
        return dict(baseline_sha256=BASELINE_SHA,files=rows,specials=specials,database_dump_sha256=DUMP_SHA)
    def tree(self,path):
        self.parents(path);s=identity(path);check(s['uid']==0 and not s['mode']&0o022)
        rows={};total=0
        import itertools
        for p in itertools.chain((path,),path.rglob('*') if path.is_dir() else ()):
            check(len(rows)<1024);info=identity(p);check(info['uid']==0 and not info['mode']&0o022)
            if p.is_file():total+=info['bytes'];check(total<=256<<20);info['sha256']=file_hash(p,128<<20)
            else:check(p.is_dir())
            rows['.' if p==path else str(p.relative_to(path))]=info
        return rows
    def snapshot(self):
        self.target();units=self.units();self.absent();sources=self.sources();trees={p:self.tree(self.path(p)) for p in PATHS}
        for p,(device,inode,mode) in zip(PATHS,DIRECTORIES):
            s=trees[p]['.'];check((s['device'],s['inode'],s['mode'])==(device,inode,mode))
        for p,digest in zip(PATHS[2:],UNIT_HASHES):check(trees[p]['.']['sha256']==digest)
        return dict(version=1,scope='retained13345_same_boot_execution_quarantine',vm_uuid=VM,boot_id=BOOT,run_id=RUN,units=units,sources=sources,trees=trees)
    def archive_path(self,path):return self.path(str(Path(path).parent/'.ac13345-execution-quarantine'/Path(path).name))
    def event(self,journal,value):
        # Exclusive numbered durable steps preserve failures instead of overwriting.
        count=len(list(journal.glob('step-*.json')))
        write_new(journal/('step-%02d.json'%count),json_bytes(value),0o600);sync_directory(journal)
    def postconditions(self,plan):
        self.target();self.units(masked=True);self.absent();check(self.sources()==plan['sources'])
        for p in PATHS:
            check(self.tree(self.archive_path(p))==plan['trees'][p])
            if p in PATHS[:2]:check(not os.path.lexists(self.path(p)))
        groups={}
        for p in PATHS:groups.setdefault(self.archive_path(p).parent,set()).add(Path(p).name)
        for parent,names in groups.items():
            s=parent.lstat();check(stat.S_ISDIR(s.st_mode) and s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o700)
            check({p.name for p in parent.iterdir()}==names)
    def verify(self,plan):
        # Read-only reconciliation of the exact interrupted seven-step journal.
        # No event(), service reload, lock creation, rename or mask operation.
        journal=self.path(JOURNAL);self.parents(journal)
        s=journal.lstat();check(stat.S_ISDIR(s.st_mode) and s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o700)
        before=self.tree(journal)
        check(set(before)=={'.','manifest.json',*('step-%02d.json'%i for i in range(7))})
        check(strict(private_input(journal/'manifest.json',1<<20))==plan)
        expected=[dict(phase='prepared')]
        expected.extend(dict(phase='preserved',original=p,archive=str(self.archive_path(p).relative_to(self.root))) for p in PATHS)
        expected.extend(dict(phase='masked',unit=u) for u in UNITS)
        for i,value in enumerate(expected):check(strict(private_input(journal/('step-%02d.json'%i),65536))==value)
        self.postconditions(plan)
        check(self.tree(journal)==before)
        return dict(verified=True,scope='retained13345_quarantine_postconditions_only',original_apply_completed=False,journal_unchanged=True,manifest_sha256=sha(json_bytes(plan)),boot_id=BOOT,vm_uuid=VM,source_files_preserved=True,specials_preserved=True,archives_preserved=True,installation_unbound=True,services_masked=True,no_mutation_performed=True)
    def apply(self,plan):
        check(self.snapshot()==plan)
        journal=self.path(JOURNAL);self.parents(journal)
        check(not os.path.lexists(journal))
        for p in PATHS:check(not os.path.lexists(self.archive_path(p).parent))
        journal.mkdir(mode=0o700);sync_directory(journal.parent)
        write_new(journal/'manifest.json',json_bytes(plan),0o600);self.event(journal,dict(phase='prepared'))
        for original in PATHS:
            source=self.path(original);destination=self.archive_path(original)
            if not destination.parent.exists():destination.parent.mkdir(mode=0o700);sync_directory(destination.parent.parent)
            check(destination.parent.stat().st_dev==source.lstat().st_dev and not os.path.lexists(destination))
            check(self.tree(source)==plan['trees'][original]);os.rename(source,destination);sync_directory(source.parent);sync_directory(destination.parent)
            check(self.tree(destination)==plan['trees'][original]);self.event(journal,dict(phase='preserved',original=original,archive=str(destination.relative_to(self.root))))
        for unit in UNITS:
            p=self.path('/etc/systemd/system/'+unit);check(not os.path.lexists(p));os.symlink('/dev/null',p);sync_directory(p.parent)
            self.event(journal,dict(phase='masked',unit=unit))
        self.command('systemctl','daemon-reload');self.postconditions(plan)
        result=dict(completed=True,scope=plan['scope'],boot_id=BOOT,vm_uuid=VM,source_files_preserved=True,database_dump_preserved=True,installation_unbound=True,services_masked=True,storage_release_performed=False,checkpoint_resume_performed=False)
        self.event(journal,dict(phase='quarantined',**result));return result

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('action',choices=('inspect','apply','verify'));parser.add_argument('--manifest',type=Path,required=True);parser.add_argument('--expected-manifest-sha256');args=parser.parse_args()
    host=Host();host.target();check(args.manifest.is_absolute());host.parents(args.manifest)
    if args.action=='inspect':
        check(args.expected_manifest_sha256 is None);raw=json_bytes(host.snapshot());write_new(args.manifest,raw,0o600);sync_directory(args.manifest.parent)
        print(json.dumps(dict(inspected=True,execution_allowed=False,manifest_sha256=sha(raw))));return
    raw=private_input(args.manifest,1<<20)
    check(args.expected_manifest_sha256 is not None and sha(raw)==args.expected_manifest_sha256)
    s=identity(args.manifest);check(s['uid']==0 and s['mode']==0o600);plan=strict(raw)
    fd=os.open('/run/lock/ac13345-execution-quarantine.lock',(os.O_RDONLY if args.action=='verify' else os.O_CREAT|os.O_RDWR)|os.O_NOFOLLOW,0o600)
    try:
        s=os.fstat(fd);check(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600);fcntl.flock(fd,(fcntl.LOCK_SH if args.action=='verify' else fcntl.LOCK_EX)|fcntl.LOCK_NB)
        print(json.dumps(host.verify(plan) if args.action=='verify' else host.apply(plan)))
    finally:os.close(fd)

if __name__=='__main__':
    try:main()
    except Exception:
        print('{"completed":false,"automatic_retry":false,"error":"retained13345_quarantine_refused"}')
        raise SystemExit(1)
