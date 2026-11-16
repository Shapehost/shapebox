#!/usr/bin/env python3
"""Archive only the stopped e604 lab installation after completed network rollback.
Never reruns the fixture, network recovery, database cleanup, or runtime cleanup.
"""
import argparse
import ctypes
import errno
import fcntl
import grp
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import socket
import stat
import subprocess

RUN='service-split-e604b665fb5a'
UNITS=('agents-cloud-node.service','agents-cloud-helper.service','agents-cloud-network.service')
WORK='/opt/agents-cloud-lab/'+RUN
RUNTIME='/var/lib/agents-cloud/runs/managed-'+RUN
REPORT='/var/lib/agents-cloud/reports/'+RUN
CONFIG='/etc/agents-cloud-services'
DATA='/var/lib/agents-cloud'
ANCHORS=('/etc/.agents-cloud-recovery-e604','/opt/.agents-cloud-recovery-e604','/var/lib/.agents-cloud-recovery-e604',DATA+'/.recovery-e604')
FIXED=((CONFIG,ANCHORS[0]+'/configuration'),('/opt/agents-cloud-services',ANCHORS[1]+'/installation'),(DATA+'/service-agent',ANCHORS[3]+'/service-agent'),('/var/lib/agents-cloud-node',ANCHORS[2]+'/node-mount-target'),(DATA+'/service-install',ANCHORS[3]+'/service-install'),(DATA+'/service-network',ANCHORS[3]+'/service-network'))
FIXED=tuple(('/etc/systemd/system/'+u,ANCHORS[0]+'/'+u) for u in UNITS)+FIXED

def require(ok,message):
    if not ok:raise RuntimeError(message)

def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':')).encode()
def sha(raw):return hashlib.sha256(raw).hexdigest()
def command(*args):
    p=subprocess.run(args,capture_output=True,timeout=30)
    require(p.returncode==0,'Scoped command failed: '+Path(args[0]).name)
    require(len(p.stdout)<=1<<20,'Command output exceeds bound')
    return p.stdout.decode()

def no_symlink_parents(path):
    for p in (path,*path.parents):
        if p.exists() or p.is_symlink():require(not p.is_symlink(),'Symlink path refused')

def record(path):
    no_symlink_parents(path);s=path.lstat();mode=stat.S_IMODE(s.st_mode)
    require(stat.S_ISDIR(s.st_mode) or stat.S_ISREG(s.st_mode),'Special file refused')
    r=dict(device=s.st_dev,inode=s.st_ino,uid=s.st_uid,gid=s.st_gid,mode=mode,kind='directory' if stat.S_ISDIR(s.st_mode) else 'file')
    if r['kind']=='file':
        require(s.st_nlink==1 and s.st_size<=512<<20,'File ownership/size bound failed')
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as f:
            before=os.fstat(f.fileno());require((before.st_dev,before.st_ino)==(s.st_dev,s.st_ino),'File replacement')
            h=hashlib.sha256()
            for block in iter(lambda:f.read(1<<20),b''):h.update(block)
            after=os.fstat(f.fileno());require((before.st_size,before.st_mtime_ns,before.st_ctime_ns)==(after.st_size,after.st_mtime_ns,after.st_ctime_ns),'File changed')
        r.update(size=s.st_size,sha256=h.hexdigest())
    return r

def inventory(path):
    out={'.':record(path)}
    if path.is_dir():
        for root,dirs,files in os.walk(path,followlinks=False):
            require(len(out)+len(dirs)+len(files)<=8192,'Installation inventory exceeds bound')
            for name in sorted(dirs+files):
                p=Path(root)/name;out[str(p.relative_to(path))]=record(p)
    return out

def private_json(path,owner_uid=0):
    r=record(path);require(r['kind']=='file' and r['uid']==owner_uid and r['mode']==0o600 and r['size']<=1<<20,'Unprotected recovery input')
    return json.loads(path.read_bytes())

def write_new(path,value):
    raw=canonical(value)+b'\n';fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
    sync(path.parent)

def sync(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)

def rename_no_replace(source,target):
    libc=ctypes.CDLL(None,use_errno=True)
    rename=libc.renameat2;rename.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint];rename.restype=ctypes.c_int
    if rename(-100,os.fsencode(source),-100,os.fsencode(target),1)!=0:raise OSError(ctypes.get_errno(),'Exclusive archive rename refused')
    sync(source.parent);sync(target.parent)

def service_state(unit):
    fields=dict(line.split('=',1) for line in command('systemctl','show',unit,'--property=LoadState,ActiveState,SubState,MainPID,FragmentPath,DropInPaths').splitlines() if '=' in line)
    require(fields.get('MainPID')=='0' and fields.get('ActiveState') in ('inactive','failed'),'Service not stopped')
    require(fields.get('DropInPaths')=='' and fields.get('FragmentPath','') in ('','/etc/systemd/system/'+unit),'Foreign unit override')
    return fields

def process_guard():
    for p in Path('/proc').iterdir():
        if not p.name.isdigit() or int(p.name)==os.getpid():continue
        try:
            status=(p/'status').read_text();uids=next(line.split()[1:] for line in status.splitlines() if line.startswith('Uid:'))
            require('61002' not in uids,'Lab service account still has a process')
            raw=(p/'cmdline').read_bytes()
            require(RUN.encode() not in raw and b'/opt/agents-cloud-services/' not in raw and b'/var/lib/agents-cloud-node' not in raw,'Owned installation process remains')
            exe=os.readlink(p/'exe')
            require(not Path(exe).name.startswith(('firecracker','jailer')),'VMM process remains')
        except (FileNotFoundError,ProcessLookupError):continue
    netns=Path('/run/netns')
    require(not netns.exists() or not any(p.name.startswith('ac') for p in netns.iterdir()),'Managed network namespace remains')
    cgroup=Path('/sys/fs/cgroup/system.slice/agents-cloud-helper.service')
    if cgroup.exists():
        require(not (cgroup/'cgroup.procs').read_text().strip(),'Helper cgroup populated')
        require(not any(p.is_dir() for p in cgroup.iterdir()),'Helper child cgroup remains')

def account_snapshot():
    u=pwd.getpwnam('agents-cloud');g=grp.getgrnam('agents-cloud')
    require(u.pw_uid==61002 and u.pw_gid==61002 and u.pw_dir=='/nonexistent' and u.pw_shell=='/usr/sbin/nologin' and g.gr_gid==61002 and not g.gr_mem,'Unexpected lab account')
    require(pwd.getpwuid(61002).pw_name=='agents-cloud' and grp.getgrgid(61002).gr_name=='agents-cloud','Lab numeric identity differs')
    return dict(uid=u.pw_uid,gid=u.pw_gid,home=u.pw_dir,shell=u.pw_shell,group_members=g.gr_mem)

def verified_source(boot_id,plan_file_sha):
    require(os.geteuid()==0 and socket.gethostname()=='agents-cloud-m0-01','Wrong host or user')
    require(Path('/proc/sys/kernel/random/boot_id').read_text().strip()==boot_id,'Boot changed')
    plan_path=Path(WORK)/'apply-plan.json';require(record(plan_path)['sha256']==plan_file_sha,'Apply plan file pin changed')
    plan=private_json(plan_path);digest=plan.get('plan_sha256');require(isinstance(digest,str) and re.fullmatch('[0-9a-f]{64}',digest),'Invalid plan digest')
    require(plan['config']['smoke_profile_file']==RUNTIME+'/profile.json' and plan['smoke_profile']['path']==RUNTIME+'/profile.json','Foreign profile')
    profile=private_json(Path(CONFIG)/'smoke-profile.json');require(profile.get('workspace')==RUNTIME+'/runtime','Foreign runtime workspace')
    done=private_json(Path(DATA)/'service-install/complete.json');intent=private_json(Path(DATA)/'service-install/intent.json')
    require(done.get('plan_sha256')==digest and intent.get('plan_sha256')==digest and intent.get('uid')==61002 and intent.get('gid')==61002,'Installation plan binding differs')
    expected={p for p,_ in FIXED[:3]}|{CONFIG+'/'+n for n in ('node.json','ticket','server-ca.pem','node-ca.pem','preflight.json','helper.json','network.json','smoke-profile.json','runtime-trust.json')}|{'/opt/agents-cloud-services/releases/'+plan['agent']['sha256']+'/node-agent'}
    require({f['path'] for f in done['files']}==expected and len(done['files'])==len(expected),'Unexpected generated installation files')
    require(done['state']['path']==DATA+'/service-agent' and done['mount_target']['path']=='/var/lib/agents-cloud-node','Foreign installed state path')
    for f in done['files']+[done['state'],done['mount_target']]:
        r=record(Path(f['path']));require(all(r[k]==f[k] for k in ('device','inode','uid','gid','mode')),'Installed inode or ownership drift')
        if f.get('sha256'):require(r.get('sha256')==f['sha256'],'Installed content drift')
    for unit,key in zip(UNITS,('node_unit','helper_unit',None)):
        text=plan[key] if key else plan['forwarding']['unit'];require(Path('/etc/systemd/system',unit).read_text()==text,'Generated unit bytes differ');service_state(unit)
    net=private_json(Path(CONFIG)/'network.json');require(net.get('plan_sha256')==digest and net.get('data_dir')==DATA,'Network configuration binding differs')
    journals=Path(DATA)/'service-network'/boot_id;require({p.name for p in journals.iterdir()}=={'intent.json','complete.json','rollback.json','rolled-back.json'},'Completed rollback journal missing')
    network_intent=private_json(journals/'intent.json');rollback=private_json(journals/'rollback.json');rolled=private_json(journals/'rolled-back.json')
    config_sha=record(Path(CONFIG)/'network.json')['sha256'];require(network_intent.get('config_sha256')==config_sha and rollback.get('config_sha256')==config_sha and rolled=={'version':1},'Rollback receipt binding differs')
    original=private_json(Path(WORK)/'forwarding-fixture-original.json')
    from managed_forwarding_reboot import observe
    require(network_intent['before']==original and observe(original)==original and original['boot_id']==boot_id,'Forwarding baseline not restored')
    process_guard()
    return plan,original

def link_record(path):
    no_symlink_parents(path.parent);s=path.lstat();require(stat.S_ISLNK(s.st_mode) and s.st_uid==0,'Unexpected enablement link')
    target=os.readlink(path);require(target=='/etc/systemd/system/'+path.name.removesuffix('.enable-link'),'Foreign enablement target')
    return {'.':dict(kind='symlink',device=s.st_dev,inode=s.st_ino,uid=s.st_uid,gid=s.st_gid,mode=stat.S_IMODE(s.st_mode),target=target)}

def allowed_links():return tuple(('/etc/systemd/system/multi-user.target.wants/'+u,ANCHORS[0]+'/'+u+'.enable-link') for u in UNITS[:2])
def snapshot(path,link=False):return link_record(path) if link else inventory(path)

def preserved():
    paths=[Path(WORK)/'apply-plan.json',Path(WORK)/'forwarding-fixture-original.json',Path(REPORT)/'result.json',Path(RUNTIME)/'profile.json']
    return {str(p):record(p) for p in paths}

def assert_no_mounts(paths):
    rows=Path('/proc/self/mountinfo').read_text().splitlines()
    for row in rows:
        fields=row.split();require(len(fields)>=6,'Invalid mount inventory');mount=fields[4]
        for escaped,plain in [('\\040',' '),('\\011','\t'),('\\134','\\')]:mount=mount.replace(escaped,plain)
        require(not any(mount==p or mount.startswith(p+'/') for p in paths),'Mounted installation path remains')

def create_plan(boot_id,plan_file_sha):
    plan,baseline=verified_source(boot_id,plan_file_sha)
    links=[]
    expected_links={s:t for s,t in allowed_links()}
    for p in Path('/etc/systemd/system').rglob('*'):
        if p.is_symlink() and Path(os.readlink(p)).name in UNITS:
            require(str(p) in expected_links,'Unexpected unit enablement/alias link')
            links.append((str(p),expected_links[str(p)]))
    entries=[]
    for source,target in sorted(links)+list(FIXED):
        p=Path(source);require(p.exists() or p.is_symlink(),'Required owned path missing')
        require(not Path(target).exists() and not Path(target).is_symlink(),'Archive target already exists')
        link=source in expected_links;entries.append(dict(source=source,target=target,link=link,inventory=snapshot(p,link)))
    assert_no_mounts([e['source'] for e in entries])
    for anchor in ANCHORS:require(not Path(anchor).exists() and not Path(anchor).is_symlink(),'Existing recovery anchor')
    return dict(version=1,run_id=RUN,boot_id=boot_id,plan_file_sha256=plan_file_sha,plan_sha256=plan['plan_sha256'],forwarding_baseline=baseline,entries=entries,preserved=preserved(),account=account_snapshot(),scope='archive installation only; retain schema, work, report, runtime and older runs')

def validate_manifest(value):
    require(set(value)=={'version','run_id','boot_id','plan_file_sha256','plan_sha256','forwarding_baseline','entries','preserved','account','scope'} and value['version']==1 and value['run_id']==RUN,'Invalid recovery manifest')
    pairs=[(e['source'],e['target']) for e in value['entries']];required=set(FIXED);allowed=required|set(allowed_links())
    require(required<=set(pairs)<=allowed and len(pairs)==len(set(pairs)),'Recovery path allowlist differs')
    require(all(type(e['link']) is bool and e['link']==(e['source'] in {s for s,t in allowed_links()}) for e in value['entries']),'Unexpected link entry')
    require(set(value['preserved'])=={WORK+'/apply-plan.json',WORK+'/forwarding-fixture-original.json',REPORT+'/result.json',RUNTIME+'/profile.json'},'Preservation inventory differs')
    require(all(re.fullmatch('[0-9a-f]{64}',value[k]) for k in ('plan_file_sha256','plan_sha256')),'Invalid manifest pin')

def apply_archives(value,manifest_sha,*,rename=rename_no_replace,guard=None,owner_uid=0):
    """Resumes only entries with a prior manifest-bound intent and identical inode tree."""
    validate_manifest(value)
    if guard:guard()
    for anchor in ANCHORS:
        path=Path(anchor);no_symlink_parents(path)
        if not path.exists():path.mkdir(mode=0o700);write_new(path/'owner.json',{'run_id':RUN,'manifest_sha256':manifest_sha})
        info=path.lstat();require(stat.S_ISDIR(info.st_mode) and info.st_uid==owner_uid and stat.S_IMODE(info.st_mode)==0o700,'Unsafe archive anchor')
        require(private_json(path/'owner.json',owner_uid)=={'run_id':RUN,'manifest_sha256':manifest_sha},'Foreign archive anchor')
    journal=Path(ANCHORS[3])
    for index,entry in enumerate(value['entries']):
        if guard:guard()
        source,target=Path(entry['source']),Path(entry['target']);intent=journal/('move-%02d-intent.json'%index);done=journal/('move-%02d-done.json'%index)
        binding=dict(manifest_sha256=manifest_sha,source=str(source),target=str(target),inventory_sha256=sha(canonical(entry['inventory'])))
        if intent.exists():require(private_json(intent,owner_uid)==binding,'Archive intent differs')
        else:
            require(source.exists() or source.is_symlink(),'Unrecorded missing source')
            require(not target.exists() and not target.is_symlink(),'Unrecorded archive target')
            require(snapshot(source,entry['link'])==entry['inventory'],'Archive source changed')
            write_new(intent,binding)
        if source.exists() or source.is_symlink():
            require(not target.exists() and not target.is_symlink(),'Both archive source and target exist')
            require(snapshot(source,entry['link'])==entry['inventory'],'Archive source changed')
            require(source.lstat().st_dev==target.parent.stat().st_dev,'Cross-device archive refused')
            rename(source,target)
        require(snapshot(target,entry['link'])==entry['inventory'],'Archived inode tree differs')
        if done.exists():require(private_json(done,owner_uid)==binding,'Archive completion differs')
        else:write_new(done,binding)
    return journal

def apply(value,manifest_sha):
    def guard():
        require(os.geteuid()==0 and socket.gethostname()=='agents-cloud-m0-01','Wrong host or user')
        require(Path('/proc/sys/kernel/random/boot_id').read_text().strip()==value['boot_id'],'Boot changed')
        from managed_forwarding_reboot import observe
        require(observe(value['forwarding_baseline'])==value['forwarding_baseline'],'Forwarding baseline drift')
        require(preserved()==value['preserved'],'Preserved evidence changed')
        for u in UNITS:service_state(u)
        process_guard();assert_no_mounts([e['source'] for e in value['entries']])
    journal=apply_archives(value,manifest_sha,guard=guard)
    command('systemctl','daemon-reload')
    for unit in UNITS:
        s=service_state(unit);require(s.get('LoadState')=='not-found' and s.get('FragmentPath')=='','Archived unit remains loaded')
    intent=journal/'account-removal-intent.json';binding={'manifest_sha256':manifest_sha,'account':value['account']}
    if not intent.exists():require(account_snapshot()==value['account'],'Account changed');write_new(intent,binding)
    else:require(private_json(intent)==binding,'Account recovery intent differs')
    guard()
    try:pwd.getpwnam('agents-cloud')
    except KeyError:pass
    else:require(account_snapshot()==value['account'],'Account changed');command('userdel','agents-cloud')
    try:g=grp.getgrnam('agents-cloud')
    except KeyError:pass
    else:
        require(g.gr_gid==61002 and not g.gr_mem,'Group changed');command('groupdel','agents-cloud')
    for lookup,key in ((pwd.getpwnam,'agents-cloud'),(pwd.getpwuid,61002),(grp.getgrnam,'agents-cloud'),(grp.getgrgid,61002)):
        try:lookup(key)
        except KeyError:continue
        raise RuntimeError('Lab account remains')
    guard()
    result={'version':1,'run_id':RUN,'manifest_sha256':manifest_sha,'installation_archived':True,'account_removed':True,'schema_actions':'none','work_report_runtime_preserved':True,'original_run_passed':False,'runtime_acceptance':False}
    target=journal/'complete.json'
    if target.exists():require(private_json(target)==result,'Recovery receipt differs')
    else:write_new(target,result)
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('mode',choices=('plan','apply'));parser.add_argument('--boot-id');parser.add_argument('--plan-file-sha256');parser.add_argument('--manifest-sha256');args=parser.parse_args()
    manifest=Path(WORK)/'e604-archive-plan.json';lock=Path(WORK)/'e604-archive.lock'
    require(os.geteuid()==0 and socket.gethostname()=='agents-cloud-m0-01','Wrong host or user')
    no_symlink_parents(lock);fd=os.open(lock,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        info=os.fstat(fd);require(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_uid==0 and stat.S_IMODE(info.st_mode)==0o600,'Unsafe recovery lock');fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if args.mode=='plan':
            require(args.boot_id and args.plan_file_sha256 and not args.manifest_sha256,'Plan requires exact boot and apply-plan file pins')
            value=create_plan(args.boot_id,args.plan_file_sha256);write_new(manifest,value);print(json.dumps({'run_id':RUN,'manifest_sha256':record(manifest)['sha256'],'entries':len(value['entries']),'applied':False}))
        else:
            require(args.manifest_sha256 and not args.boot_id and not args.plan_file_sha256,'Apply requires exact manifest pin')
            require(record(manifest)['sha256']==args.manifest_sha256,'Recovery manifest changed');value=private_json(manifest);print(json.dumps(apply(value,args.manifest_sha256)))
    finally:os.close(fd)

if __name__=='__main__':main()
