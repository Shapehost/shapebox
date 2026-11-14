"""Bounded signed-helper preview proof; no public routes or domain qualification."""
import datetime
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import selectors
import stat
import subprocess
import time
from guest_exec_fixture import _start_hash, _json

def check(ok,message):
    if not ok: raise RuntimeError(message)

def instant(value):
    return datetime.datetime.fromisoformat(value.replace('Z','+00:00')).timestamp()

def read_command(machine):
    operation=machine['current_operation_id']
    check(re.fullmatch('[0-9a-f]{32}',operation) is not None,'Invalid preview operation')
    path=Path('/var/lib/agents-cloud/service-agent/command-inbox')/(operation+'.command.json')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno())
        check(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_size<=65536,'Invalid preview command file')
        raw=f.read(65537)
    check(len(raw)<=65536,'Oversized preview command')
    command=json.loads(raw)
    check(command['machine_id']==machine['id'] and command['operation_id']==operation and command['generation']==machine['generation'],'Preview command owner differs')
    return command

def runtime(command,project):
    return dict(project_id=project,machine_id=command['machine_id'],assignment_id=command['assignment_id'],start_operation_id=command['operation_id'],start_command_sha256=_start_hash(command),node_id=command['node_id'],node_generation_sha256=command['node_generation_sha256'],machine_generation=command['generation'],assignment_epoch=command['assignment_epoch'])

def line(process,deadline):
    result=bytearray()
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout,selectors.EVENT_READ)
        while time.monotonic()<deadline:
            if not selector.select(max(0,deadline-time.monotonic())): break
            byte=os.read(process.stdout.fileno(),1)
            check(byte,'Preview proof ended without metadata')
            if byte==b'\n': return json.loads(result)
            result.extend(byte)
            check(len(result)<=4096,'Oversized preview proof metadata')
    raise RuntimeError('Preview proof metadata deadline')

def validate_closed(opened,closed):
    check(opened.get('stage')=='opened' and closed.get('stage')=='closed' and opened.get('mode')==closed.get('mode')=='hold','Preview hold stages differ')
    check(closed.get('request_sha256')==opened.get('request_sha256') and closed.get('expires_at')==opened.get('expires_at'),'Preview hold identity differs')
    check(closed.get('closed_before_expiry') is True and 0<closed.get('bytes',0)<=65536 and instant(opened['observed_at'])<=instant(closed['observed_at'])<instant(opened['expires_at']),'Preview stop not earlier than lease expiry')

def wait_poll_window(sql,node_id,deadline,clock=time.monotonic,sleep=time.sleep):
    check(re.fullmatch('[0-9a-f]{32}',node_id) is not None,'Invalid preview node identity')
    end=min(deadline-40,clock()+75)
    while clock()<end:
        raw=sql("SELECT EXTRACT(EPOCH FROM(clock_timestamp()-last_heartbeat_at)) FROM nodes WHERE id='"+node_id+"'")
        try: age=float(raw.strip())
        except (ValueError,AttributeError):raise RuntimeError('Invalid preview heartbeat observation')
        check(math.isfinite(age) and age>=0,'Invalid preview heartbeat age')
        if 15<=age<=22:return age
        sleep(min(0.5,max(0,end-clock())))
    raise RuntimeError('Preview heartbeat synchronization deadline')

class Proof:
    def __init__(self,work,helper,project,execute,progress,deadline):
        self.work=Path(work);self.helper=helper;self.project=project;self.execute=execute;self.progress=progress;self.deadline=deadline;self.hold=None;self.opened=None;self.diagnostics=None;self.sql=None
    def input(self,value):
        check(time.monotonic()<self.deadline-40,'Preview fixture deadline')
        path=self.work/('preview-input-'+secrets.token_hex(8)+'.json')
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'w') as f:json.dump(value,f);f.flush();os.fsync(f.fileno())
        return path
    def args(self,value):
        return [str(self.helper),'--input',str(self.input(value)),'--key-file',str(self.work/'execution-key.pem')]
    def call(self,value):
        p=subprocess.run(self.args(value),capture_output=True,timeout=40)
        check(p.returncode==0 and len(p.stdout)<=16384 and len(p.stderr)<=16384,'Preview helper proof failed')
        return json.loads(p.stdout)
    def fresh(self,identity):
        return dict(identity,attachment_id=secrets.token_hex(16))
    def start(self,machine):
        mid=machine['id'];marker='preview-'+secrets.token_hex(12);unit='ac-preview-'+secrets.token_hex(8)
        script='set -eu; [ "$(systemctl show "$1" -p LoadState --value)" = not-found ]; systemd-run --quiet --collect --unit="$1" --property=RuntimeMaxSec=1200 --property=KillMode=control-group --property=MemoryMax=64M --property=TasksMax=32 --property=NoNewPrivileges=yes /usr/local/bin/preview-http-fixture --marker "$2"; for n in $(seq 1 10); do if response=$(/usr/bin/busybox wget -T 1 -q -O - http://127.0.0.1:8080/); then [ "$response" = "$2" ]; exit 0; fi; sleep 1; done; exit 1'
        self.execute(['/bin/sh','-c',script,'sh',unit,marker],machine_id=mid,timeout=30000)
        d=dict(version=1,**runtime(read_command(machine),self.project),port=8080,protocol='http-v1',route_id=secrets.token_hex(16),challenge_id=secrets.token_hex(16))
        observed=self.call({'mode':'discover','discovery':d})
        check(observed.get('version')==1 and observed.get('discovery')==d and observed.get('request_sha256')==hashlib.sha256(_json(d)).hexdigest(),'Preview discovery binding differs')
        boot=self.execute(['/bin/cat','/proc/sys/kernel/random/boot_id'],machine_id=mid).strip()
        check(observed.get('guest_boot_id')==boot and re.fullmatch('[0-9a-f]{32}',observed.get('agent_epoch','')),'Preview actual epoch missing')
        identity={k:v for k,v in d.items() if k not in ('version','challenge_id')}
        identity.update(guest_boot_id=boot,agent_epoch=observed['agent_epoch'],attachment_id=secrets.token_hex(16))
        return identity,marker
    def http(self,identity,marker):
        out=self.call({'mode':'http','identity':self.fresh(identity)})
        check(out.get('status')==200 and out.get('bytes')==len(marker)+1 and out.get('sha256')==hashlib.sha256((marker+'\n').encode()).hexdigest(),'Preview HTTP marker differs')
        return out
    def before_stop(self):
        check(self.hold is None,'Preview hold already active')
        self.progress['hold_heartbeat_age_seconds']=wait_poll_window(self.sql,self.first['node_id'],self.deadline)
        diagnostic_path=self.work/('preview-hold-diagnostic-'+secrets.token_hex(8)+'.jsonl')
        self.diagnostics=os.fdopen(os.open(diagnostic_path,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600),'w+b')
        self.hold=subprocess.Popen(self.args({'mode':'hold','identity':self.fresh(self.first)}),stdout=subprocess.PIPE,stderr=self.diagnostics,bufsize=0,start_new_session=True)
        try:
            self.opened=line(self.hold,min(self.deadline,time.monotonic()+10))
            check(self.opened.get('stage')=='opened' and instant(self.opened['expires_at'])-time.time()>10,'Preview hold not active')
            self.progress['hold_opened']=self.opened
        except BaseException:self.cleanup();raise
    def after_stop(self):
        check(self.hold is not None,'Missing preview hold')
        try:
            closed=line(self.hold,min(self.deadline,time.monotonic()+10));validate_closed(self.opened,closed)
            tail,_=self.hold.communicate(timeout=5)
            check(self.hold.returncode==0 and not tail,'Preview hold failed after close')
            self.progress.update(stop_drained_before_expiry=True,hold_closed=closed)
        except BaseException:
            self.progress['hold_failure']='closed_metadata_unavailable_or_invalid'
            raise
        finally:self.cleanup()
    def cleanup(self):
        if self.hold is not None:
            p=self.hold
            try:
                if p.poll() is None:
                    # Only this newly created helper process group, including its peer child.
                    import signal
                    os.killpg(p.pid,signal.SIGTERM)
                p.wait(timeout=5)
            finally:
                if p.poll() is None:
                    import signal
                    os.killpg(p.pid,signal.SIGKILL);p.wait(timeout=5)
                if p.stdout:p.stdout.close()
                self.progress['hold_exit_code']=p.returncode
                self.hold=None
                if self.diagnostics:
                    self.diagnostics.seek(0);raw=self.diagnostics.read(4097);self.diagnostics.close();self.diagnostics=None
                    allowed={'hold_read_timeout','hold_empty','hold_after_expiry','hold_byte_limit','hold_event_invalid','hold_child_exit','proof_failed'}
                    records=[]
                    if len(raw)<=4096:
                        for item in raw.splitlines():
                            try: record=json.loads(item)
                            except (ValueError,UnicodeError):continue
                            if isinstance(record,dict) and record.get('code') in allowed and set(record)<= {'code','observed_at','expires_at','bytes'}:records.append(record)
                    self.progress['hold_diagnostics']=records
    def __call__(self,second):
        current,marker=self.start(second)
        check(current['guest_boot_id']!=self.first['guest_boot_id'] and current['agent_epoch']!=self.first['agent_epoch'],'Cold preview epochs unchanged')
        self.http(current,marker)
        stale=self.call({'mode':'reject-stale','identity':self.fresh(self.first)})
        check(stale.get('rejected') is True and stale.get('status') in (403,409),'Old preview incarnation accepted')
        self.http(self.peer,self.peer_marker)
        self.progress.update(cold_current_http=True,old_incarnation_denied=True,peer_preserved=True,completed=True,stage='complete')

def run(*,work,vmctl,project_id,machines,execute,progress,parent_deadline,**unused):
    check(len(machines)==2,'Exactly two owned preview machines required')
    helper=(Path(vmctl).parent/'preview-helper-client').resolve(strict=True)
    check(helper.parent.parent==Path('/opt/agents-cloud-lab-observers') and re.fullmatch('[0-9a-f]{64}',helper.parent.name) and helper.name=='preview-helper-client','Unexpected installed preview proof binary')
    check(hashlib.sha256(helper.read_bytes()).hexdigest()==helper.parent.name,'Preview proof binary hash mismatch')
    proof=Proof(work,helper,project_id,execute,progress,parent_deadline)
    proof.sql=unused.get("sql")
    try:
        proof.first,marker=proof.start(machines[0]);proof.peer,proof.peer_marker=proof.start(machines[1])
        proof.http(proof.first,marker);proof.http(proof.peer,proof.peer_marker)
        for mode in ('reject-port','reject-epoch','reject-start'):
            out=proof.call({'mode':mode,'identity':proof.fresh(proof.first)})
            check(out.get('rejected') is True and out.get('status') in (403,409),'Preview negative accepted')
        lease=proof.call({'mode':'lease','identity':proof.fresh(proof.first)})
        check(lease.get('data_after_initial_expiry') is True and lease.get('closed_after_renewed_expiry') is True,'Preview lease failed')
        proof.http(proof.peer,proof.peer_marker)
        progress.update(initial_http=True,negatives=['port','epoch','start'],lease=lease,stage='awaiting_stop',scope='signed_helper_guest_loopback_only')
        return proof
    except BaseException:proof.cleanup();raise
