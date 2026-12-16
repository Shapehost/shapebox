"""Opt-in fixed-lab node OOM probe. No production fault switches or limit changes."""
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import resource
import select
import signal
import stat
import subprocess
import sys
import time

UNIT = 'shapebox-node.service'
CG = '/system.slice/'+UNIT
LEAF = '/sys/fs/cgroup'+CG
UUID = '7d884427-4524-4109-a73b-fc847229a72d'
LIMIT = 256 << 20
CEILING = 384 << 20
DEADLINE = 8
STAGE = "preflight"
CLEANUP = {"pressure_child_reaped":False,"surviving_node_resumed":False}


def check(ok, message):
    if not ok:
        raise RuntimeError(message)


def read(path, maximum=65536):
    fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        b = bytearray()
        while len(b) <= maximum:
            chunk = os.read(fd, maximum + 1 - len(b))
            if not chunk:
                break
            b.extend(chunk)
        check(len(b) <= maximum, 'Oversized observation')
        return b.decode()
    finally:
        os.close(fd)


def protected_directory(path):
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in Path(path).parts[1:]:
            new = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd); fd = new
            s = os.fstat(fd)
            check(s.st_uid == 0 and s.st_mode & 0o022 == 0, 'Untrusted directory')
        s = os.fstat(fd)
        return [s.st_dev, s.st_ino]
    finally:
        os.close(fd)


def host_guard():
    check(os.geteuid() == 0 and platform.node() == 'agents-cloud-m0-01', 'Wrong lab host/user')
    check(read('/sys/class/dmi/id/product_uuid').strip().lower() == UUID, 'Wrong lab UUID')
    check(hasattr(os, 'pidfd_open') and hasattr(signal, 'pidfd_send_signal'), 'pidfd unavailable')
    check(read('/proc/self/cgroup').strip() != '0::'+CG, 'Supervisor must remain outside node cgroup')
    check_mounts(read('/proc/self/mountinfo'))


def check_mounts(raw):
    required = {'/proc': 'proc', '/sys/fs/cgroup': 'cgroup2'}
    seen = set()
    for line in raw.removesuffix('\n').split('\n'):
        fields = line.split(' ')
        check('-' in fields and '' not in fields, 'Invalid mount inventory')
        sep = fields.index('-')
        check(sep >= 6 and len(fields) >= sep + 4 and fields[4].startswith('/'),
              'Invalid mount inventory')
        target = fields[4]
        if target in required:
            check(target not in seen and fields[sep + 1] == required[target],
                  'Ambiguous or unexpected system mount')
            seen.add(target)
    check(seen == required.keys(), 'Trusted procfs and unified cgroup mounts required')


def properties(with_policy=False):
    names = ('MainPID','FragmentPath','DropInPaths','ActiveState','SubState','Restart','RestartUSec','MemoryMax','MemorySwapMax','ControlGroup','OOMPolicy')
    b = subprocess.check_output(['systemctl','show',UNIT,'--no-pager','--property='+','.join(names)], timeout=3)
    check(len(b) <= 8192, 'Oversized unit observation')
    pairs = [line.split('=',1) for line in b.decode().splitlines()]
    check(all(len(p)==2 for p in pairs) and len(pairs)==len(names), 'Invalid unit observation')
    d = dict(pairs)
    check(set(d)==set(names), 'Duplicate/unknown unit property')
    expected = dict(FragmentPath='/etc/systemd/system/'+UNIT,DropInPaths='',ActiveState='active',SubState='running',Restart='on-failure',RestartUSec='10s',MemoryMax=str(LIMIT),MemorySwapMax='0',ControlGroup=CG)
    check(all(d[k]==v for k,v in expected.items()), 'Owned node policy differs')
    check(d['OOMPolicy'] in ('continue','stop','kill'),'Unsupported OOM policy')
    return d if with_policy else int(d['MainPID'])


def process(pid, executable):
    check(pid>0, 'Invalid node PID')
    base='/proc/'+str(pid)
    fields=read(base+'/stat').rsplit(') ',1)[1].split()
    status=dict(line.split(':',1) for line in read(base+'/status').splitlines() if ':' in line)
    check(all(status[k].split()==['61002']*4 for k in ('Uid','Gid')), 'Node credentials differ')
    check(all(int(status[k],16)==0 for k in ('CapInh','CapPrm','CapEff','CapBnd','CapAmb')), 'Node capabilities differ')
    check(read(base+'/cgroup').strip()=='0::'+CG, 'Node membership differs')
    check(os.path.samefile(base+'/exe',executable), 'Node executable differs')
    return {'pid':pid,'start_ticks':fields[19],'state':fields[0]}


def events():
    d=dict(line.split() for line in read(LEAF+'/memory.events.local',4096).splitlines())
    check('oom_kill' in d and all(v.isdecimal() for v in d.values()), 'Invalid OOM counters')
    return {k:int(v) for k,v in d.items()}


def journal(cursor=None):
    args=['journalctl','-k','-b','--no-pager','-o','json','-n','256' if cursor else '1']
    if cursor:args+=['--after-cursor='+cursor]
    b=subprocess.check_output(args,timeout=3)
    check(len(b)<=1048576,'Oversized kernel evidence')
    return [json.loads(line) for line in b.decode().splitlines() if line]


def attribute(records,pid):
    scoped=None;killed=None
    for r in records:
        m=r.get('MESSAGE','')
        check(isinstance(m,str),'Invalid kernel message')
        fields={'constraint':'CONSTRAINT_MEMCG','oom_memcg':CG,'task_memcg':CG,'pid':str(pid),'uid':'61002','task':'node-agent'}
        if 'oom-kill:' in m and all(re.search(r'(?:^|[, :])'+k+'='+re.escape(v)+r'(?:,|$)',m) for k,v in fields.items()):
            scoped={'kind':'oom-kill',**fields,'cursor':r.get('__CURSOR'),'monotonic_timestamp':r.get('__MONOTONIC_TIMESTAMP')}
        if re.search(r'Memory cgroup out of memory: Killed process '+str(pid)+r' \(node-agent\)',m):
            killed={'kind':'memcg-killed-process','pid':pid,'comm':'node-agent','cursor':r.get('__CURSOR'),'monotonic_timestamp':r.get('__MONOTONIC_TIMESTAMP')}
    check(scoped and killed,'Inconclusive: exact kernel OOM victim attribution absent')
    return {'kernel_memcg_pid_attributed':True,'kernel_killed_node_attributed':True,'kernel_records':[scoped,killed]}


def headroom():
    values=[line.split() for line in read('/proc/meminfo').splitlines() if line.startswith('MemAvailable:')]
    check(len(values)==1 and len(values[0])==3 and values[0][2]=='kB' and values[0][1].isdecimal(),'Invalid host headroom')
    available=int(values[0][1])*1024
    check(available>=1<<30,'Insufficient host headroom')
    return available


def kill_child(pid,fd):
    try:
        if fd is not None:signal.pidfd_send_signal(fd,signal.SIGKILL)
        else:os.kill(pid,signal.SIGKILL) # Unreaped direct child cannot have its PID reused.
    except ProcessLookupError:pass
    reap_child(pid)


def sample_events(fd,identity):
    st=os.fstat(fd)
    check([st.st_dev,st.st_ino]==identity,'Original event descriptor changed')
    b=os.pread(fd,4097,0);check(len(b)<=4096,'Oversized OOM counters')
    pairs=[line.split() for line in b.decode().splitlines()]
    check(all(len(p)==2 and p[1].isdecimal() for p in pairs),'Invalid OOM counters')
    d=dict(pairs);check(len(d)==len(pairs) and 'oom_kill' in d,'Missing/duplicate OOM counter')
    return {k:int(v) for k,v in d.items()}


def wait_victim(victim,eventfd,eventidentity,baseline):
    end=time.monotonic()+DEADLINE;proof=None
    while time.monotonic()<end:
        try:observed=sample_events(eventfd,eventidentity)
        except OSError:
            check(proof is not None,'Inconclusive: original cgroup vanished before counter proof')
        else:
            delta=observed['oom_kill']-baseline['oom_kill']
            check(delta in (0,1),'Unexpected OOM victim count')
            if delta==1:proof=observed
        if select.select([victim],[],[],.005)[0]:
            if proof is None:
                observed=sample_events(eventfd,eventidentity)
                check(observed['oom_kill']==baseline['oom_kill']+1,'Victim exited without original OOM counter proof')
                proof=observed
            return proof
    raise RuntimeError('Inconclusive: node survived bounded pressure')


def pressure_child(gate,ready):
    # Child has a second independent deadline if its supervisor unexpectedly dies.
    signal.signal(signal.SIGALRM,signal.SIG_DFL);signal.alarm(DEADLINE)
    resource.setrlimit(resource.RLIMIT_AS,(512<<20,512<<20))
    Path('/proc/self/oom_score_adj').write_text('-1000')
    Path(LEAF+'/cgroup.procs').write_text(str(os.getpid()))
    os.write(ready,b'R');os.close(ready)
    check(os.read(gate,1)==b'G','Pressure authorization absent');os.close(gate)
    blocks=[]
    for _ in range(CEILING//(1<<20)):
        block=bytearray(1<<20)
        for i in range(0,len(block),4096):block[i]=1
        blocks.append(block)
    signal.pause()


def reap_child(pid):
    deadline=time.monotonic()+1
    while True:
        got,_=os.waitpid(pid,os.WNOHANG)
        if got==pid:return
        check(time.monotonic()<deadline,'Pressure child could not be reaped within deadline')
        time.sleep(.005)


def supervise(expected):
    global STAGE
    host_guard();headroom()
    check(expected.get('node_oom_score_adj')!='-1000','Node cannot be an OOM victim')
    check(set(expected)=={'pid','start_ticks','state','executable','cgroup_identity','oom_policy','oom_group','node_oom_score_adj'},'Invalid pressure identity')
    check(re.fullmatch(r'/opt/shapebox-services/releases/[0-9a-f]{64}/node-agent',expected['executable']),'Unexpected executable path')
    check(read(LEAF+'/memory.max').strip()==str(LIMIT) and read(LEAF+'/memory.swap.max').strip()=='0','Effective limits differ')
    check(protected_directory(LEAF)==expected['cgroup_identity'],'Node cgroup replaced')
    props=properties(True)
    check(int(props['MainPID'])==expected['pid'] and props['OOMPolicy']==expected['oom_policy'],'Node unit changed before pressure')
    now=process(expected['pid'],expected['executable'])
    check(now['start_ticks']==expected['start_ticks'],'Node process identity changed')
    check(set(read(LEAF+'/cgroup.procs').split())=={str(now['pid'])},'Foreign node cgroup members')
    victim=os.pidfd_open(now['pid']);gate_r,gate_w=os.pipe();ready_r,ready_w=os.pipe()
    eventfd=os.open(LEAF+'/memory.events.local',os.O_RDONLY|os.O_NOFOLLOW)
    eventstat=os.fstat(eventfd);eventidentity=[eventstat.st_dev,eventstat.st_ino]
    baseline=sample_events(eventfd,eventidentity)
    child=None;child_fd=None;result=None
    def timeout(signum,frame):raise RuntimeError('Supervisor deadline exceeded')
    signal.signal(signal.SIGALRM,timeout);signal.alarm(10)
    try:
        STAGE='suspend'
        check(process(now['pid'],expected['executable'])['start_ticks']==expected['start_ticks'],'Node changed after pidfd acquisition')
        signal.pidfd_send_signal(victim,signal.SIGSTOP)
        stop_deadline=time.monotonic()+2
        while process(now['pid'],expected['executable'])['state']!='T':
            check(time.monotonic()<stop_deadline,'Node suspension deadline');time.sleep(.01)
        STAGE='child_admission'
        child=os.fork()
        if child==0:
            try:
                os.close(gate_w);os.close(ready_r);pressure_child(gate_r,ready_w)
            finally:os._exit(1)
        os.close(gate_r);os.close(ready_w)
        child_fd=os.pidfd_open(child)
        check(select.select([ready_r],[],[],2)[0] and os.read(ready_r,1)==b'R','Pressure child failed admission')
        check(set(read(LEAF+'/cgroup.procs').split())=={str(now['pid']),str(child)},'Foreign members appeared')
        check(read('/proc/'+str(child)+'/oom_score_adj').strip()=='-1000' and read('/proc/'+str(child)+'/cgroup').strip()=='0::'+CG,'Pressure child boundary differs')
        check(read('/proc/self/cgroup').strip()!='0::'+CG,'Supervisor moved into node cgroup')
        check(protected_directory(LEAF)==expected['cgroup_identity'],'Node cgroup changed')
        check(read(LEAF+'/memory.oom.group').strip()==expected['oom_group'] and read('/proc/'+str(now['pid'])+'/oom_score_adj').strip()==expected['node_oom_score_adj'],'OOM policy changed')
        STAGE='pressure';started=time.monotonic();os.write(gate_w,b'G')
        after=wait_victim(victim,eventfd,eventidentity,baseline)
        STAGE='cleanup';kill_child(child,child_fd);child=None;CLEANUP['pressure_child_reaped']=True
        elapsed=time.monotonic()-started
        check(elapsed<DEADLINE+1,'Pressure cleanup deadline exceeded')
        result={'completed':True,'node_pidfd_exited':True,'pressure_child_reaped':True,'pressure_elapsed_seconds':elapsed,'allocation_ceiling_bytes':CEILING,'events_before':baseline,'events_after':after,'event_descriptor_identity':eventidentity,'original_cgroup_identity':expected['cgroup_identity']}
    finally:
        signal.alarm(0)
        # Remove pressure before resuming a surviving node, even if cleanup fails.
        try:
            if child is not None:kill_child(child,child_fd);CLEANUP['pressure_child_reaped']=True
        finally:
            try:
                signal.pidfd_send_signal(victim,signal.SIGCONT);CLEANUP['surviving_node_resumed']=True
            except ProcessLookupError:pass
            finally:
                for fd in (victim,child_fd,gate_w,ready_r,eventfd):
                    if fd is not None:os.close(fd)
    return result


def failure_record(workdir,evidence):
    fd=os.open(str(Path(workdir)/'node-oom-failure.json'),os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'w') as f:json.dump(evidence,f);f.flush();os.fsync(f.fileno())


def induce_node_oom(expected_executable, workdir, *, expected_identity=None):
    global STAGE
    host_guard();available=headroom()
    workdir=Path(workdir)
    check(workdir.is_absolute() and workdir.stat().st_mode & 0o077 == 0,'Private work directory required')
    protected_directory(workdir)
    executable=str(expected_executable)
    check(re.fullmatch(r'/opt/shapebox-services/releases/[0-9a-f]{64}/node-agent',executable),'Unexpected executable path')
    protected_directory(Path(executable).parent)
    check(hashlib.sha256(Path(executable).read_bytes()).hexdigest()==Path(executable).parent.name,'Installed executable hash differs')
    props=properties(True);pid=int(props['MainPID']);before=process(pid,executable);cg=protected_directory(LEAF)
    validate_expected_identity(expected_identity,pid,before['start_ticks'],cg)
    oom_group=read(LEAF+'/memory.oom.group').strip();score=read('/proc/'+str(pid)+'/oom_score_adj').strip()
    check(oom_group in ('0','1') and re.fullmatch(r'-?[0-9]{1,4}',score) and -999<=int(score)<=1000,'Invalid OOM settings')
    check(read(LEAF+'/memory.max').strip()==str(LIMIT) and read(LEAF+'/memory.swap.max').strip()=='0','Effective limits differ')
    check(set(read(LEAF+'/cgroup.procs').split())=={str(pid)},'Foreign members present')
    records=journal();check(records and records[-1].get('__CURSOR'),'Kernel journal cursor unavailable')
    cursor=records[-1]['__CURSOR'];fd=os.pidfd_open(pid)
    try:
        check(process(pid,executable)['start_ticks']==before['start_ticks'],'Node changed before suspension')
        request={**before,'executable':executable,'cgroup_identity':cg,'oom_policy':props['OOMPolicy'],'oom_group':oom_group,'node_oom_score_adj':score}
        STAGE='supervisor'
        child=subprocess.run([sys.executable,str(Path(__file__).resolve()),'--supervise'],input=json.dumps(request),text=True,capture_output=True,timeout=20,start_new_session=True)
        check(len(child.stdout)<=65536,'Oversized supervisor evidence')
        evidence=json.loads(child.stdout)
        if child.returncode!=0:
            failure_record(workdir,evidence)
            raise RuntimeError('Pressure supervisor failed; sanitized receipt retained')
        check(evidence['original_cgroup_identity']==cg and evidence['events_after']['oom_kill']==evidence['events_before']['oom_kill']+1,'Original counter proof mismatch')
        STAGE='attribution';deadline=time.monotonic()+3
        while True:
            try:attribution=attribute(journal(cursor),pid);break
            except RuntimeError:
                if time.monotonic()>=deadline:raise
                time.sleep(.05)
        return {'old_pid':pid,'old_start_ticks':before['start_ticks'],'cgroup_identity':cg,'oom_policy':props['OOMPolicy'],'oom_group':oom_group,'node_oom_score_adj':score,'mem_available_before':available,**evidence,**attribution,'scope':'forced SIGSTOP and protected stress child; replacement/work recovery verified separately'}
    except BaseException as e:
        if not (workdir/'node-oom-failure.json').exists():failure_record(workdir,{'completed':False,'stage':STAGE,'error_class':type(e).__name__ if type(e).__name__ in ('RuntimeError','TimeoutExpired','OSError','ValueError') else 'ProbeError'})
        raise
    finally:
        os.close(fd)


def validate_expected_identity(expected,pid,start_ticks,cgroup_identity):
    if expected is None:return
    check(isinstance(expected,dict) and set(expected)=={'pid','start_ticks','cgroup_identity'} and expected=={'pid':pid,'start_ticks':start_ticks,'cgroup_identity':cgroup_identity},'Frozen publication victim identity changed')


if __name__=='__main__':
    try:
        check(sys.argv[1:]==['--supervise'],'Unsupported lab mode')
        raw=sys.stdin.read(4097);check(len(raw)<=4096,'Oversized supervisor input')
        print(json.dumps(supervise(json.loads(raw))))
    except BaseException as e:
        print(json.dumps({'completed':False,'stage':STAGE,'error_class':type(e).__name__ if type(e).__name__ in ('RuntimeError','OSError','ValueError') else 'ProbeError','cleanup':CLEANUP}))
        sys.exit(1)
