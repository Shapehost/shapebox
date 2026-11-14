"""Natural guest retention under an exactly frozen owned node; no clock changes."""
import datetime
import hashlib
import sys
import json
import os
from pathlib import Path
import secrets
import select
import signal
import subprocess
import time
from file_stream_fixture import check
from file_stream_fault_fixture import database_reader, terminal

RETENTION_SECONDS = 15 * 60

WATCHDOG_CODE="""import os,select,signal,sys
fd=int(sys.argv[1]);control=int(sys.argv[2]);timeout=float(sys.argv[3]);ready=int(sys.argv[4])
os.write(ready,b'ready');os.close(ready)
try: select.select([control],[],[],timeout)
finally:
 try: signal.pidfd_send_signal(fd,signal.SIGCONT)
 except ProcessLookupError: pass
"""

def instant(value):
    return datetime.datetime.fromisoformat(value.replace('Z','+00:00')).timestamp()

def validate_clock(observed, previous, baseline, elapsed):
    # Observer exec and scheduling are bounded; clock steps are not retention proof.
    check(observed >= previous and elapsed >= 0 and abs((observed-baseline)-elapsed) <= 45,
          'Guest clock diverged from natural elapsed time')


def validate_observation(value, record, released):
    check(value.get('version')==1 and value.get('transfer_id')==record['id'] and value.get('command_sha256')==record['descriptor']['command_sha256'],'Retention observer identity differs')
    check(isinstance(value.get('payload'),dict),'Missing physical payload observation')
    if released:
        check(value['payload'].get('present') is False,'Retained payload still present')
        check(value.get('released',{}).get('command')==record['command'] and value['released'].get('descriptor')==record['descriptor'],'Release journal binding differs')
        receipt=value.get('released',{}).get('receipt',{})
        check(receipt.get('state')=='released' and receipt.get('transfer_id')==record['id'] and receipt.get('command_sha256')==record['descriptor']['command_sha256'],'Missing exact durable release')
    else:
        check(value.get('prepared',{}).get('command')==record['command'] and value['prepared'].get('descriptor')==record['descriptor'],'Prepared journal binding differs')
        check(value['payload'].get('present') is True and value['payload'].get('size')==record['descriptor']['size'] and value['payload'].get('inode',0)>0,'Prepared physical spool missing')
    return instant(value['observed_at'])

def run(*, work, observer, request, execute, progress, parent_deadline, node_pid, expected_node_sha256, project_id, machine_id, source_name=None, **unused):
    # Caller supplies the installed service PID after verifying service ownership.
    check(isinstance(node_pid,int) and node_pid>1,'Invalid owned node PID')
    check(parent_deadline-time.monotonic()>26*60,'Retention fixture needs natural 25-minute window')
    project,machine=project_id,machine_id
    name='retention-'+secrets.token_hex(8)
    execute(['/bin/sh','-c','umask 077; dd if=/dev/zero of="$1" bs=65536 count=16 status=none','sh','/data/workspace/'+name])
    base='/v1/projects/'+project+'/machines/'+machine+'/file-transfers'
    code,admitted=request(base,{'key':secrets.token_hex(16),'action':'get','name':name,'max_bytes':1<<20})
    check(code==202,'Retention admission failed')
    identifier=admitted['transfer']['id']
    code,record=request(base+'/'+identifier+'/prepare',{})
    check(code==200 and record['phase']=='prepared' and record['descriptor']['size']==1<<20,'Retention GET spool not prepared')
    evidence=Path(work)/'retention-observer-input.json'
    fd=os.open(evidence,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'w') as f:
        json.dump({'command':record['command'],'descriptor':record['descriptor']},f);f.flush();os.fsync(f.fileno())
    read=database_reader(work)
    def observe():
        p=subprocess.run([str(observer),'--input',str(evidence),'--key-file',str(Path(work)/'execution-key.pem')],capture_output=True,timeout=40)
        check(p.returncode==0 and len(p.stdout)<=32768,'Retention observer failed')
        return json.loads(p.stdout)
    before=observe();guest_now=validate_observation(before,record,False)
    baseline_monotonic=time.monotonic();previous_guest=guest_now
    expiry=instant(record['command']['expires_at']);target=expiry+RETENTION_SECONDS
    check(guest_now<expiry,'Prepared command already expired')
    def identity():
        raw=Path('/proc/'+str(node_pid)+'/stat').read_text();return raw[raw.rfind(')')+2:].split()[19]
    start=identity()
    status=Path('/proc/'+str(node_pid)+'/status').read_text()
    check(next(x for x in status.splitlines() if x.startswith('Uid:')).split()[1:]==['61002']*4,'Owned node UID differs')
    executable=os.readlink('/proc/'+str(node_pid)+'/exe')
    check(executable=='/opt/agents-cloud-services/releases/'+expected_node_sha256+'/node-agent','Owned node executable path differs')
    check(hashlib.sha256(Path('/proc/'+str(node_pid)+'/exe').read_bytes()).hexdigest()==expected_node_sha256,'Owned node executable differs')
    pidfd=os.pidfd_open(node_pid)
    watchdog_read,watchdog_write=os.pipe()
    ready_read,ready_write=os.pipe()

    try:
        watchdog=subprocess.Popen([sys.executable,'-c',WATCHDOG_CODE,str(pidfd),str(watchdog_read),str(max(1,parent_deadline-time.monotonic()-30)),str(ready_write)],pass_fds=(pidfd,watchdog_read,ready_write),stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    except BaseException:
        for fd in (pidfd,watchdog_read,watchdog_write,ready_read,ready_write):os.close(fd)
        raise
    os.close(watchdog_read)
    os.close(ready_write)
    stopped=False
    progress.update(completed=False,stage='natural_retention',transfer_id=identifier,expires_at=record['command']['expires_at'],retention_seconds=RETENTION_SECONDS)
    try:
        check(select.select([ready_read],[],[],5)[0] and os.read(ready_read,5)==b'ready' and watchdog.poll() is None,'Resume watchdog unavailable')
        check(identity()==start,'Owned node identity changed')
        signal.pidfd_send_signal(pidfd,signal.SIGSTOP);stopped=True
        for _ in range(100):
            if '\nState:\tT' in Path('/proc/'+str(node_pid)+'/status').read_text():break
            time.sleep(.01)
        else:raise RuntimeError('Owned node did not stop')
        # All cleanup observations bypass the frozen node and use signed read-only exec.
        retained=None;after=None
        while time.monotonic()<parent_deadline-90:
            check(watchdog.poll() is None,'Resume watchdog exited during hold')
            value=observe();now=instant(value['observed_at'])
            validate_clock(now,previous_guest,guest_now,time.monotonic()-baseline_monotonic)
            previous_guest=now
            check(identity()==start and '\nState:\tT' in Path('/proc/'+str(node_pid)+'/status').read_text(),'Frozen node identity changed or resumed')
            if now<target:
                validate_observation(value,record,False)
                check(value['payload']==before['payload'],'Retained payload identity changed')
                if now>=expiry:retained=value
            elif value['payload'].get('present') is False:
                validate_observation(value,record,True)
                check(time.monotonic()-baseline_monotonic >= target-guest_now-2,'Natural retention interval did not elapse')
                after=value;break
            check(now<target+90,'Natural sweep deadline exceeded')
            time.sleep(min(15,max(1,target-now)))
        check(retained is not None and after is not None,'Natural retention boundary not proven')
        row=read(identifier)
        check(row['body']['phase']!='released','CP released through supposedly frozen node')
        progress.update(before=before,retained_after_expiry=retained,after_sweep=after,physical_retained_after_expiry=True,physical_removed_after_retention=True,durable_guest_release=True,cp_hold_before_resume=row['body']['phase'])
    finally:
        try:
            if stopped:signal.pidfd_send_signal(pidfd,signal.SIGCONT)
        finally:
            os.close(ready_read)
            os.close(watchdog_write)
            try:watchdog.wait(timeout=5)
            finally:os.close(pidfd)
    deadline=min(parent_deadline,time.monotonic()+60)
    while time.monotonic()<deadline:
        row=read(identifier)['body']
        if row['phase']=='released':
            terminal(row,identifier,'released')
            check(row['receipt']==after['released']['receipt'],'CP and guest release receipts differ')
            break
        time.sleep(.5)
    else:raise RuntimeError('CP release did not reconcile after resume')
    # Same guest staging slot must now admit a fresh prepared spool.
    key=secrets.token_hex(16)
    deadline=min(parent_deadline,time.monotonic()+120)
    while time.monotonic()<deadline:
        code,new=request(base,{'key':key,'action':'get','name':name,'max_bytes':1<<20})
        if code==202:break
        check(code in (409,503),'Fresh admission rejected unexpectedly')
        time.sleep(2)
    else:raise RuntimeError('Released staging capacity not reusable')
    code,prepared=request(base+'/'+new['transfer']['id']+'/prepare',{})
    check(code==200 and prepared['phase']=='prepared','Guest staging capacity not reusable')
    code,closed=request(base+'/'+new['transfer']['id']+'/release',{})
    check(code==200 and closed['phase']=='released','Fresh spool cleanup failed')
    progress.update(completed=True,stage='complete',node_resumed=True,cp_release_reconciled=True,staging_reused=True)
