"""Bounded guest shutdown acceptance: forced negative, clean-state positive.

No explicit sync in pattern writes does not prove pages remained dirty. Evidence
is the bound host stop proof plus readback, not application transaction safety.
"""
import hashlib
import json
from pathlib import Path
import re
import secrets
import stat

SIZE=8*1024*1024
FILES=(('/graceful-root-pattern','R'),('/data/graceful-data-pattern','D'))
HEX32=re.compile('[0-9a-f]{32}\\Z')
HEX64=re.compile('[0-9a-f]{64}\\Z')


def check(value,message):
    if not value:raise RuntimeError(message)


def private_record(path,uid,*,object_pairs_hook=None):
    metadata=path.lstat()
    check(stat.S_ISREG(metadata.st_mode) and stat.S_IMODE(metadata.st_mode)==0o600 and metadata.st_uid==uid and metadata.st_nlink==1 and 0<metadata.st_size<=65536,'Unsafe shutdown fixture journal')
    return json.loads(path.read_bytes(),object_pairs_hook=object_pairs_hook)


def validate_proof(status,started,stop_id,boot,positive,prepared):
    for key in ('operation_id','command_sha256','profile_sha256','started_at'):
        check(status.get(key)==started.get(key),'Stopped owner binding differs: '+key)
    check(status.get('state')=='stopped' and status.get('guest_boot_id')==boot and status.get('evidence',{}).get('cleanup_verified') is True,'Host cleanup evidence missing')
    proof=status.get('shutdown') or {}
    expected={'version':1,'stop_operation_id':stop_id,'start_operation_id':started['operation_id'],'start_command_sha256':started['command_sha256'],'guest_boot_id':boot,'guest_accepted':True,'guest_drained':True,'guest_synced':True,'process_exited':True}
    check(all(proof.get(k)==v for k,v in expected.items()),'Shutdown identity/ACK proof differs')
    check(HEX32.fullmatch(proof.get('agent_epoch','')) is not None,'Shutdown epoch missing')
    request={'version':1,'stop_operation_id':stop_id,'start_operation_id':started['operation_id'],'start_command_sha256':started['command_sha256'],'guest_boot_id':boot,'agent_epoch':proof['agent_epoch']}
    check(proof.get('request_sha256')==hashlib.sha256(json.dumps(request,separators=(',',':')).encode()).hexdigest(),'Shutdown request digest differs')
    if not positive:
        check(proof.get('outcome')=='forced_termination' and proof.get('forced') is True and proof.get('root_filesystem') is None and proof.get('data_filesystem') is None,'Forced negative acquired clean-state evidence')
    else:
        check(proof.get('outcome')=='guest_shutdown_observed' and proof.get('forced') is False and proof.get('exit_code')==0,'Guest poweroff was not observed')
        for field,size in (('root_filesystem','root_size'),('data_filesystem','data_size')):
            fs=proof.get(field) or {}
            check(fs.get('version')==1 and fs.get('scope')=='ext4_superblock_clean_v1' and fs.get('block_size')==4096 and fs.get('filesystem_bytes')==prepared[size],'Filesystem size/scope differs')
            check(HEX32.fullmatch(fs.get('uuid','')) is not None and fs['uuid']!='0'*32 and HEX64.fullmatch(fs.get('superblock_sha256','')) is not None,'Filesystem identity/checksum proof missing')
            check(all(fs.get(k) is True for k in ('cleanly_unmounted','checksum_verified','orphans_absent','errors_absent')),'Incomplete filesystem clean-state evidence')
    return proof


class GracefulShutdownFixture:
    def __init__(self,*,execute,request,wait,state,roots,state_directory,node_id,endpoint,progress):
        self.execute,self.request,self.wait,self.state=execute,request,wait,state
        self.roots,self.state_directory=Path(roots),Path(state_directory)
        self.node_id,self.endpoint,self.progress=node_id,endpoint,progress
        progress.update(completed=False,stage='negative_setup',scope='guest_shutdown_and_ext4_superblock',application_consistency=False,pages_proven_dirty=False)

    def records(self,machine):
        owner,operation=machine['operation_id'],machine['current_operation_id']
        check(HEX32.fullmatch(owner) and HEX32.fullmatch(operation),'Invalid owned operation')
        root=self.roots/owner
        started=private_record(root/'persistent'/(operation+'.started.json'),0)
        prepared=private_record(root/'persistent-ownership'/(operation+'.prepared.json'),0)
        return root,started,prepared

    def stop(self,machine,boot,positive):
        root,started,prepared=self.records(machine)
        key=secrets.token_hex(16)
        attempt={'machine_id':machine['id'],'request_key':key,'positive':positive}
        self.progress.setdefault('stop_attempts',[]).append(attempt)
        code,body=self.request(self.endpoint+'/'+machine['id']+'/stop',{'key':key})
        attempt['http_status']=code
        check(code==202,'Shutdown Stop request rejected')
        stop_id=body.get('stop',{}).get('operation_id','')
        check(HEX32.fullmatch(stop_id),'Stop request identity missing')
        attempt['stop_operation_id']=stop_id
        self.wait(lambda:self.state('stopped',machine['id']),'Shutdown did not stop owned guest')
        def complete():
            try:record=private_record(self.state_directory/'runtime-stops'/(started['operation_id']+'.json'),61002)
            except FileNotFoundError:return None
            completion=record.get('completion')
            if not completion:return None
            expected={'operation_id':stop_id,'create_operation_id':started['operation_id'],'machine_id':machine['id'],'node_id':self.node_id,'command_sha256':started['command_sha256'],'observed_state':'stopped','compute_released':True,'reservations_held':True}
            check(record.get('version')==1 and record.get('operation_id')==started['operation_id'] and record.get('stop_operation_id')==stop_id and all(completion.get(k)==v for k,v in expected.items()),'Durable Stop completion binding differs')
            return record
        completed=self.wait(complete,'Shutdown Stop completion did not become durable')
        status=private_record(root/'persistent'/(started['operation_id']+'.stopped.json'),0)
        check(completed.get('status')==status,'Node completion differs from host terminal receipt')
        # Preserve the observed proof before asserting, including false-proof failures.
        attempt['status']=status
        proof=validate_proof(status,started,stop_id,boot,positive,prepared)
        self.progress['positive' if positive else 'forced_negative']={'machine_generation':machine['generation'],'proof':proof,'stop_completed':True,'prepared':prepared}
        return status

    def negative(self,machine,boot):
        raw=self.execute(['/bin/sh','-c',"set -eu; test -f /usr/bin/systemctl; test ! -L /usr/bin/systemctl; test \"$(stat -c '%a %u %g' /usr/bin/systemctl)\" = '755 0 0'; sha256sum /usr/bin/systemctl"])
        digest=raw.split()[0];check(HEX64.fullmatch(digest),'Systemctl digest missing')
        self.progress['systemctl_sha256']=digest
        self.execute(['/bin/sh','-c',"set -eu; chmod 000 /usr/bin/systemctl; test ! -x /usr/bin/systemctl; test \"$(stat -c '%a %u %g' /usr/bin/systemctl)\" = '0 0 0'; test \"$(sha256sum /usr/bin/systemctl | cut -d' ' -f1)\" = \"$1\"",'sh',digest])
        self.progress['stage']='forced_negative_stop'
        self.stop(machine,boot,False)
        key=secrets.token_hex(16)
        code,body=self.request(self.endpoint+'/'+machine['id']+'/start',{'key':key})
        self.progress['negative_restart']={'request_key':key,'http_status':code,'response':body}
        check(code==202,'Negative fixture explicit cold start rejected')
        fresh=self.wait(lambda:self.state('running',machine['id']),'Negative fixture guest did not cold start')
        check(fresh['generation']==machine['generation']+1,'Negative restart generation differs')
        new_boot=self.execute(['/bin/cat','/proc/sys/kernel/random/boot_id']).strip()
        check(new_boot and new_boot!=boot,'Negative restart reused old boot')
        self.execute(['/bin/sh','-c',"set -eu; test -f /usr/bin/systemctl; test ! -L /usr/bin/systemctl; test \"$(stat -c '%a %u %g' /usr/bin/systemctl)\" = '0 0 0'; test \"$(sha256sum /usr/bin/systemctl | cut -d' ' -f1)\" = \"$1\"; chmod 0755 /usr/bin/systemctl; test \"$(stat -c '%a %u %g' /usr/bin/systemctl)\" = '755 0 0'; test -x /usr/bin/systemctl",'sh',digest])
        self.progress.update(systemctl_mode_restored=True,systemctl_content_unchanged=True,negative_new_boot=True,stage='pattern_writes')
        return fresh,new_boot

    def prepare_writes(self):
        expected=[]
        for path,pattern in FILES:
            digest=hashlib.sha256(pattern.encode()*SIZE).hexdigest()
            output=self.execute(['/bin/sh','-c',"set -eu; set -C; test ! -e \"$1\"; /usr/bin/busybox head -c 8388608 /dev/zero | /usr/bin/busybox tr '\\000' \"$2\" >\"$1\"; test \"$(stat -c %s \"$1\")\" = 8388608; sha256sum \"$1\"",'sh',path,pattern])
            check(output.split()[0]==digest,'Initial pattern digest differs')
            expected.append({'path':path,'bytes':SIZE,'sha256':digest})
        self.progress.update(patterns=expected,no_explicit_sync_in_write_commands=True,stage='positive_stop')

    def verify_readback(self):
        for record in self.progress['patterns']:
            output=self.execute(['/bin/sh','-c','set -eu; stat -c %s "$1"; sha256sum "$1"','sh',record['path']]).split()
            check(len(output)==3 and output[0]==str(record['bytes']) and output[1]==record['sha256'] and output[2]==record['path'],'Cold-start pattern readback differs')
        self.progress.update(completed=True,stage='readback_verified',root_data_pattern_readback=True)
