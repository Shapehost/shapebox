"""Authenticated malformed upload qualification; local close is not rejection proof."""
import hashlib
from pathlib import Path
import secrets
import subprocess
import time
from file_stream_fixture import check, records, profile_request
from file_stream_fault_fixture import database_reader, terminal

CASES=('wrongdigest','truncated','missingterminal')

def verify_unverified(record, identifier, command, descriptor):
    check(record.get('id')==identifier and record.get('phase')=='allocated' and record.get('command')==command and record.get('descriptor')==descriptor and not record.get('receipt'),'Malformed upload acquired verified state')

def verify_release(record, identifier, command):
    terminal(record,identifier,'released')
    check(record.get('command')==command and not record.get('descriptor') and not record['receipt'].get('descriptor_sha256'),'Malformed upload release claimed verified descriptor')

def run(*,work,vmctl,helper,origin,ca_file,project_id,machine_id,password,execute,request,progress,parent_deadline,**unused):
    private=Path(work)/'file-stream-integrity-private';private.mkdir(mode=0o700)
    state=private/'user-state'
    login=subprocess.run([str(vmctl),'user','login','--origin',origin,'--ca-file',str(ca_file),'--state-dir',str(state),'--email','node-lab@example.test','--password-stdin'],input=(password+'\n').encode(),capture_output=True,timeout=20)
    check(login.returncode==0,'Integrity profile login failed')
    api=profile_request(state,origin,ca_file);read=database_reader(work)
    flags=['--origin',origin,'--ca-file',str(ca_file),'--state-dir',str(state),'--project',project_id,'--machine',machine_id]
    base='/v1/projects/'+project_id+'/machines/'+machine_id+'/file-transfers'
    progress.update(completed=False,stage='malformed_uploads',cases={})
    for case in CASES:
        check(parent_deadline-time.monotonic()>90,'Integrity deadline too short')
        name='integrity-'+secrets.token_hex(8)
        p=subprocess.run([str(helper),'--case',case,*flags,'--request',secrets.token_hex(16),'--name',name],capture_output=True,timeout=75)
        check(p.returncode==0,'Integrity helper failed')
        events=records(p.stdout)
        check(len(events)==3 and events[0].get('stage')=='admitted' and events[1].get('stage')=='sent' and events[1].get('case')==case,'Missing exact injection metadata')
        outcome=events[2]
        expected_outcome='peer_closed' if case=='wrongdigest' else 'local_disconnect'
        check(outcome.get('stage')==expected_outcome and outcome.get('case')==case,'Injection completion differs')
        if case=='wrongdigest':check(outcome.get('application_status_received') is False,'Unexpected status for corrupt stream')
        record=events[1]['transfer'];identifier=record['id'];command=record['command'];descriptor=record['descriptor']
        check(events[0]['transfer']['id']==identifier and outcome.get('transfer_id')==identifier,'Injection identity changed')
        verify_unverified(record,identifier,command,descriptor)
        # Cleanup may still be joining a disconnected stream; observe its exact
        # attachment expiry rather than assuming process exit drained the guest.
        deadline=min(parent_deadline,time.monotonic()+40)
        while time.monotonic()<deadline:
            row=read(identifier)
            check(row['project']==project_id and row['machine']==machine_id,'Foreign integrity transfer')
            if row.get('attachment_active') is False:break
            time.sleep(.2)
        else:raise RuntimeError('Malformed upload attachment did not drain')
        code,current=api(base+'/'+identifier)
        check(code==200,'Issuer cannot inspect malformed upload')
        verify_unverified(current,identifier,command,descriptor)
        code,_=api(base+'/'+identifier+'/commit',{})
        check(code==409,'Malformed upload received Commit authority')
        absent=execute(['/bin/sh','-c','test ! -e "$1" && test ! -e "$2/prepared.json" && test ! -e "$2/committed.json" && printf absent','sh','/data/workspace/'+name,'/data/.agents-cloud-file-stream/'+identifier]).strip()
        check(absent=='absent','Malformed upload produced verified guest state')
        code,released=api(base+'/'+identifier+'/release',{})
        check(code==200,'Malformed upload Release failed')
        verify_release(released,identifier,command)
        check(execute(['/bin/sh','-c','test ! -e "$1" && test ! -e "$2" && printf absent','sh','/data/workspace/'+name,'/data/.agents-cloud-file-stream/'+identifier+'/payload']).strip()=='absent','Malformed payload remained after Release')
        progress['cases'][case]={'transfer_id':identifier,'wire_outcome':expected_outcome,'unverified_cp':True,'commit_denied':True,'guest_verified_state_absent':True,'exact_release':True,'payload_and_destination_absent':True}
    source=private/'valid.bin';source.write_bytes(b'valid-after-integrity'*8192);source.chmod(0o600)
    digest=hashlib.sha256(source.read_bytes()).hexdigest();name='valid-'+secrets.token_hex(8)
    p=subprocess.run([str(vmctl),'user','file-upload',*flags,'--request',secrets.token_hex(16),'--name',name,'--input',str(source)],capture_output=True,timeout=90)
    check(p.returncode==0,'Capacity reuse upload failed')
    values=records(p.stdout);check(values,'Missing capacity reuse receipt');completed=values[-1]
    terminal(completed,completed['id'],'committed')
    check(completed['descriptor']['content_sha256']==digest and execute(['/usr/bin/sha256sum','/data/workspace/'+name]).split()[0]==digest,'Capacity reuse bytes differ')
    check(request('/v1/session')[0]==200,'Original control session affected')
    progress.update(completed=True,stage='complete',valid_transfer_reused_capacity=True,control_session_preserved=True)
