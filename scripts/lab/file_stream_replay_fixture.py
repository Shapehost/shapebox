"""Actual immutable GET spool replay across source mutation and client loss."""
import hashlib
import json
import selectors
import secrets
import subprocess
import time
from pathlib import Path
from file_stream_fixture import check, records, profile_request
from file_stream_fault_fixture import database_reader, terminal

SIZE=2*1024*1024

def verify_read(value, identifier, descriptor, expected):
    check(value.get('stage')=='streamed' and value.get('transfer_id')==identifier and value.get('bytes')==SIZE and value.get('sha256')==expected,'Replay bytes differ')
    status=value.get('status',{})
    check(status.get('state')=='streamed' and status.get('descriptor')==descriptor,'Replay descriptor differs')
    proof=status.get('receipt',{})
    check(proof.get('state')=='streamed' and proof.get('transfer_id')==identifier and proof.get('command_sha256')==descriptor['command_sha256'],'Replay receipt differs')
    digest=hashlib.sha256(json.dumps({k:descriptor[k] for k in ('version','transfer_id','command_sha256','size','content_sha256')},separators=(',',':')).encode()).hexdigest()
    check(proof.get('descriptor_sha256')==digest,'Replay receipt hash differs')


def run(*,work,vmctl,helper,origin,ca_file,project_id,machine_id,password,execute,request,progress,parent_deadline,**unused):
    private=Path(work)/'file-stream-replay-private';private.mkdir(mode=0o700)
    state=private/'user-state'
    login=subprocess.run([str(vmctl),'user','login','--origin',origin,'--ca-file',str(ca_file),'--state-dir',str(state),'--email','node-lab@example.test','--password-stdin'],input=(password+'\n').encode(),capture_output=True,timeout=20)
    check(login.returncode==0,'Replay session login failed')
    api=profile_request(state,origin,ca_file);read=database_reader(work)
    flags=['--origin',origin,'--ca-file',str(ca_file),'--state-dir',str(state),'--project',project_id,'--machine',machine_id]
    name='replay-'+secrets.token_hex(8);path='/data/workspace/'+name
    a=hashlib.sha256(b'A'*SIZE).hexdigest();b=hashlib.sha256(b'B'*SIZE).hexdigest()
    def source(letter):
        execute(['/bin/sh','-c','umask 077; head -c 2097152 /dev/zero | tr "\\000" "$2" > "$1"','sh',path,letter])
        out=execute(['/usr/bin/sha256sum',path]).split()
        check(out and out[0]==(a if letter=='A' else b),'Guest source mutation hash differs')
    def call(mode,*extra):
        remaining=min(180,int(parent_deadline-time.monotonic()));check(remaining>0,'Replay deadline')
        p=subprocess.run([str(helper),'--mode',mode,*flags,*map(str,extra)],capture_output=True,timeout=remaining)
        check(p.returncode==0,'Replay helper failed: '+mode)
        output=records(p.stdout)
        check(len(output)==(2 if mode=='prepare' else 1),'Replay metadata count differs')
        if mode=='prepare':check(output[0].get('stage')=='admitted' and output[-1].get('stage')=='prepared' and output[0]['transfer']['id']==output[-1]['transfer']['id'],'Prepare admission changed')
        return output[-1]
    source('A')
    prepared=call('prepare','--request',secrets.token_hex(16),'--name',name)['transfer']
    identifier=prepared['id'];descriptor=prepared['descriptor'];command=prepared['command']
    check(prepared['phase']=='prepared' and descriptor['size']==SIZE and descriptor['content_sha256']==a,'GET did not capture source A')
    def spool():
        return execute(['/bin/sh','-c','stat -c "%d:%i:%s" "$1/payload"; sha256sum "$1/prepared.json"','sh','/data/.agents-cloud-file-stream/'+identifier]).strip()
    before=spool();source('B')
    progress.update(completed=False,stage='partial_read',transfer_id=identifier,descriptor=descriptor)
    p=subprocess.Popen([str(helper),'--mode','partial',*flags,'--transfer-id',identifier],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0)
    try:
        deadline=min(parent_deadline,time.monotonic()+30);line=bytearray()
        with selectors.DefaultSelector() as selector:
            selector.register(p.stdout,selectors.EVENT_READ)
            while len(line)<=32768:
                check(selector.select(max(0,deadline-time.monotonic())),'Partial replay metadata deadline')
                byte=p.stdout.read(1);check(byte,'Partial client ended before observation')
                if byte==b'\n':break
                line.extend(byte)
        partial=json.loads(line)
        check(partial.get('stage')=='partial' and partial.get('transfer_id')==identifier and 0<partial.get('bytes',0)<SIZE and p.poll() is None,'Partial read boundary missing')
        p.terminate();p.communicate(timeout=10)
        check(p.returncode!=0,'Partial helper unexpectedly succeeded')
    finally:
        if p.poll() is None:p.kill();p.communicate(timeout=5)
    def wait_detached(identifier):
        deadline=min(parent_deadline,time.monotonic()+35)
        while time.monotonic()<deadline:
            row=read(identifier)
            check(row['project']==project_id and row['machine']==machine_id,'Replay ownership differs')
            if row.get('attachment_active') is False:return row['body']
            time.sleep(.2)
        raise RuntimeError('Prior attachment did not close')
    row=wait_detached(identifier)
    check(row['phase']=='prepared' and row['descriptor']==descriptor and row['command']==command and not row.get('receipt'),'Partial read changed prepared identity')
    check(spool()==before,'Partial read changed immutable spool')
    base='/v1/projects/'+project_id+'/machines/'+machine_id+'/file-transfers'
    code,_=api(base,{'key':secrets.token_hex(16),'action':'get','name':name,'max_bytes':SIZE})
    check(code==409,'Held spool admitted second transfer')
    for _ in range(2):
        value=call('read','--transfer-id',identifier)
        wait_detached(identifier)
        verify_read(value,identifier,descriptor,a)
        check(value['status'].get('command')==command,'Replay command identity differs')
        check(spool()==before,'Full replay changed spool identity')
        check(execute(['/usr/bin/sha256sum',path]).split()[0]==b,'Replay modified live source')
    released=call('release','--transfer-id',identifier)['transfer'];terminal(released,identifier,'released')
    check(execute(['/bin/sh','-c','test ! -e "$1" && printf absent','sh','/data/.agents-cloud-file-stream/'+identifier+'/payload']).strip()=='absent','Released spool remains')
    fresh=call('prepare','--request',secrets.token_hex(16),'--name',name)['transfer']
    check(fresh['id']!=identifier and fresh['descriptor']['content_sha256']==b,'Fresh GET did not capture B')
    new_read=call('read','--transfer-id',fresh['id'])
    verify_read(new_read,fresh['id'],fresh['descriptor'],b)
    check(new_read['status'].get('command')==fresh['command'],'Fresh read command differs')
    wait_detached(fresh['id'])
    terminal(call('release','--transfer-id',fresh['id'])['transfer'],fresh['id'],'released')
    check(request('/v1/session')[0]==200,'Original control session lost')
    progress.update(completed=True,stage='complete',partial_bytes=partial['bytes'],source_mutation_verified=True,spool_identity_preserved=True,full_replays=2,held_capacity_denied=True,release_verified=True,new_spool_captured_mutation=True)
