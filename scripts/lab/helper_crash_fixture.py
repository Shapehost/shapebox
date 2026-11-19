"""Opt-in exact owned-helper death and explicit recovery; no runtime adoption."""
import hashlib
import json
import os
import re
from pathlib import Path
import secrets
import select
import signal
import stat
import subprocess
import time

UNIT='agents-cloud-helper.service'
CONFIG=Path('/etc/agents-cloud-services/helper.json')
NODE='agents-cloud-node.service'


def check(value,message):
    if not value:raise RuntimeError(message)


def oneshot_node_unit(unit, command):
    """Lab oneshot copy of the node unit that runs `command` once instead of `run`.

    The node unit counts exit 77 (revoked `run`) as success and never restarts on
    it (#472). A oneshot copy must not inherit that: systemd would report a
    command that exits 77 as `Finished`/`Result=success` and, after garbage
    collection, `ExecMainStatus=0`. The product already exits 1 for every
    command but `run`; dropping both lines is the second guard."""
    kept = [line for line in unit.split('\n')
            if not line.lstrip().startswith(('SuccessExitStatus=', 'RestartPreventExitStatus='))]
    converted = '\n'.join(kept).replace('Type=simple', 'Type=oneshot').replace(
        ' run --ensure-enrolled ', ' ' + command + ' ').replace('Restart=on-failure', 'Restart=no')
    check(' ' + command + ' ' in converted and 'Type=oneshot' in converted and 'Restart=no' in converted,
        'Oneshot node unit conversion failed')
    return converted


def process_identity(raw):
    first,rest=raw.split(' ',1)
    check(rest.startswith('(') and ') ' in rest,'Invalid process identity')
    fields=rest.rsplit(') ',1)[1].split()
    check(len(fields)>=20,'Incomplete process identity')
    pid,ticks=int(first),int(fields[19])
    check(pid>1 and ticks>0,'Invalid process identity')
    return {'pid':pid,'start_ticks':ticks}


def alive(identity):
    try:return process_identity(Path('/proc/'+str(identity['pid'])+'/stat').read_text())==identity
    except FileNotFoundError:return False


def inspect_unit():
    keys=('MainPID','FragmentPath','DropInPaths','ActiveState','SubState','Restart','RestartUSec','NRestarts','ExecMainCode','ExecMainStatus','KillMode')
    raw=subprocess.check_output(['systemctl','show',UNIT,*['--property='+key for key in keys]],text=True,timeout=5)
    return dict(line.split('=',1) for line in raw.splitlines() if '=' in line)


def verify_owned(state,expected_executable):
    check(state['FragmentPath']=='/etc/systemd/system/'+UNIT and not state['DropInPaths'],'Helper unit differs')
    check(state['ActiveState']=='active' and state['SubState']=='running','Helper not running')
    check(state['Restart']=='on-failure' and state['RestartUSec']=='10s' and state['KillMode']=='control-group','Helper lifecycle policy differs')
    pid=int(state['MainPID']);check(pid>1,'Helper PID absent')
    proc=Path('/proc')/str(pid)
    check((proc/'exe').resolve()==Path(expected_executable).resolve(),'Helper executable differs')
    status=dict(line.split(':',1) for line in (proc/'status').read_text().splitlines() if ':' in line)
    check(set(status['Uid'].split())=={'0'},'Helper is not root')
    identity=process_identity((proc/'stat').read_text());check(identity['pid']==pid,'Helper PID binding differs')
    return identity


def receipt_valid(receipt,proof,recovery_id):
    prepared=proof['prepared']
    check(receipt.get('version')==1 and receipt.get('scope')=='persistent_linux_recovery','Recovery schema differs')
    for key,value in {'operation_id':prepared['operation_id'],'command_sha256':prepared['command_sha256'],'profile_sha256':prepared['profile_sha256'],'prepared_sha256':proof['prepared_sha256'],'recovery_id':recovery_id,'cause':'helper_owner_lost','cleanup_verified':True,'disks_preserved':True}.items():
        check(receipt.get(key)==value,'Recovery receipt binding differs: '+key)
    state=receipt.get('status',{})
    check(state.get('state')=='stopped' and state.get('operation_id')==prepared['operation_id'] and state.get('command_sha256')==prepared['command_sha256'] and state.get('evidence',{}).get('cleanup_verified') is True,'Recovery stopped proof differs')


def verify_disks(workspace,proof):
    prepared=proof['prepared'];operation=prepared['operation_id']
    # The fixture supplies initial owner IDs; both guests are on their first start.
    jail=Path(workspace)/'fleet'/operation/'persistent-disks'/operation/'jails'/'firecracker'/operation/'root'
    for name,seal,size in (('root.ext4','root_disk','root_size'),('data.ext4','data_disk','data_size')):
        current=(jail/name).lstat()
        check(stat.S_ISREG(current.st_mode) and current.st_nlink==1 and stat.S_IMODE(current.st_mode)==0o600 and current.st_uid==prepared['runtime_uid'] and current.st_gid==prepared['runtime_gid'],'Retained disk metadata differs')
        check({'device':current.st_dev,'inode':current.st_ino}==prepared[seal] and current.st_size==prepared[size],'Retained disk identity differs')


def recover(*,workspace,proofs,expected_executable,gateway_pid,vmctl,progress,parent_deadline):
    check(len(proofs)==2 and len({p['prepared']['operation_id'] for p in proofs})==2,'Expected two distinct initial owners')
    check(parent_deadline-time.monotonic()>180,'Insufficient helper recovery budget')
    check(hasattr(os,'pidfd_open') and hasattr(signal,'pidfd_send_signal'),'pidfd signaling unavailable')
    node_state=subprocess.run(['systemctl','is-active',NODE],capture_output=True,text=True,timeout=5)
    check(node_state.returncode==3 and node_state.stdout.strip()=='inactive','Node must be stopped before helper crash')
    before=inspect_unit();old=verify_owned(before,expected_executable)
    check(all(p['prepared']['helper']==old for p in proofs),'Ownership helper differs')
    runtimes=[p['launched']['process'] for p in proofs]
    check(all(alive(identity) for identity in runtimes),'Expected live owned runtimes before crash')
    gateway=process_identity(Path('/proc/'+str(gateway_pid)+'/stat').read_text())
    protected=[CONFIG,Path('/etc/systemd/system')/UNIT,Path('/etc/agents-cloud-services/node.json')]
    hashes=[hashlib.sha256(path.read_bytes()).hexdigest() for path in protected]
    recovery_ids=[secrets.token_hex(16) for _ in proofs]
    progress.update(completed=False,stage='live_owner_denial',old_helper=old,old_runtime_identities=runtimes,recovery_ids=recovery_ids,restarts_before=int(before['NRestarts']))
    def cli(proof,recovery_id,command_sha=None):
        prepared=proof['prepared']
        check(parent_deadline-time.monotonic()>37,'Helper recovery deadline exhausted')
        result=subprocess.run([str(vmctl),'node','runtime-recover','--helper-config',str(CONFIG),'--operation',prepared['operation_id'],'--command-sha',command_sha or prepared['command_sha256'],'--recovery-id',recovery_id],capture_output=True,timeout=35)
        if result.returncode!=0:
            progress.setdefault('cli_refusals',[]).append({'operation_id':prepared['operation_id'],'exit_code':result.returncode,'stderr':result.stderr[:4096].decode(errors='replace'),'stdout':result.stdout[:4096].decode(errors='replace')})
        return result
    check(cli(proofs[0],recovery_ids[0]).returncode!=0,'Live owner recovery unexpectedly succeeded')
    progress['stage']='killing_owned_helper'
    descriptor=os.pidfd_open(old['pid'])
    try:
        check(verify_owned(inspect_unit(),expected_executable)==old and not select.select([descriptor],[],[],0)[0],'Helper changed before signal')
        signal.pidfd_send_signal(descriptor,signal.SIGKILL)
        check(bool(select.select([descriptor],[],[],5)[0]),'Owned helper death not observed')
    finally:os.close(descriptor)
    end=min(parent_deadline,time.monotonic()+5)
    while time.monotonic()<end:
        killed=inspect_unit()
        if killed['ExecMainCode']=='2' and killed['ExecMainStatus']=='9':break
        time.sleep(.05)
    else:raise RuntimeError('Systemd helper SIGKILL proof missing')
    progress.update(stage='awaiting_replacement',old_exec_main_code=2,old_exec_main_status=9)
    end=min(parent_deadline,time.monotonic()+45)
    while time.monotonic()<end:
        after=inspect_unit()
        try:new=verify_owned(after,expected_executable)
        except (RuntimeError,FileNotFoundError,ProcessLookupError):pass
        else:
            if new!=old and new['pid']!=old['pid'] and Path('/run/agents-cloud-helper/recovery.sock').is_socket():break
        time.sleep(.1)
    else:raise RuntimeError('Owned helper replacement/recovery socket unavailable')
    check(int(after['NRestarts'])==int(before['NRestarts'])+1,'Unexpected helper restart count')
    check(not alive(old) and all(not alive(identity) for identity in runtimes),'Old helper/runtime identity remains live; refusing recovery')
    check(alive(gateway),'Gateway changed during helper crash')
    check([hashlib.sha256(path.read_bytes()).hexdigest() for path in protected]==hashes,'Protected helper/node configuration changed')
    progress.update(stage='explicit_recovery',new_helper=new,restarts_after=int(after['NRestarts']),old_runtimes_dead=True,gateway_preserved=True,same_config=True,live_owner_denied=True)
    progress['recoveries']=[]
    for proof,recovery_id in zip(proofs,recovery_ids):
        verify_disks(workspace,proof)
        bad='0'*64 if proof['prepared']['command_sha256']!='0'*64 else '1'*64
        check(cli(proof,recovery_id,bad).returncode!=0,'Wrong command hash recovery accepted')
        result=cli(proof,recovery_id);check(result.returncode==0,'Explicit owned runtime recovery refused; retained state requires inspection')
        receipt=json.loads(result.stdout);receipt_valid(receipt,proof,recovery_id)
        replay=cli(proof,recovery_id);check(replay.returncode==0,'Exact recovery replay refused')
        check(json.loads(replay.stdout)==receipt,'Exact recovery replay changed receipt')
        verify_disks(workspace,proof)
        progress['recoveries'].append({'receipt':receipt,'exact_replay':True,'wrong_hash_denied':True,'disk_seals_preserved':True})
    progress.update(stage='resources_recovered',resources_recovered=True)
    return progress


def requalify(*,command,identity_path,wait,request,progress):
    unit=Path('/etc/systemd/system')/NODE
    identity=json.loads(identity_path.read_text())
    node_id=identity['node_id']
    prior=identity.get('qualification',{})
    original=unit.read_text()
    replacement=oneshot_node_unit(original,'qualification-recover')
    check(replacement!=original and ' qualification-recover ' in replacement,'Qualification recovery unit transformation failed')
    command('systemctl','stop',NODE)
    try:
        unit.write_text(replacement);command('systemctl','daemon-reload')
        command('systemctl','reset-failed',NODE,check=False)
        command('systemctl','start',NODE)
    finally:
        command('systemctl','stop',NODE,check=False);unit.write_text(original);command('systemctl','daemon-reload')
    check(not json.loads(identity_path.read_text()).get('qualification'),'Old qualification was not cleared')
    command('systemctl','start',NODE)
    def accepted():
        q=json.loads(identity_path.read_text()).get('qualification',{})
        if not q.get('accepted'):return None
        code,nodes=request('/v1/nodes')
        return q if code==200 and ready_node(nodes,node_id,q) else None
    qualification=wait(accepted,'Fresh qualification after helper crash failed',seconds=150)
    check(qualification['key']!=prior.get('key'),'Helper crash reused qualification challenge identity')
    progress.update(fresh_qualification=True,pre_recovery_qualification_generation=prior.get('generation'),new_qualification_generation=qualification['generation'],delegated_generation_changed=qualification['generation']!=progress['original_candidate_generation'])
    return qualification


def ready_node(listing,node_id,qualification):
    matching=[node for node in listing.get('nodes',[]) if node.get('id')==node_id]
    if len(matching)!=1:return False
    node=matching[0];caps=node.get('capabilities') or {}
    generation=qualification.get('generation')
    shape=qualification.get('receipt',{}).get('host_generation',{}).get('runtime_profile_sha256')
    return bool(generation and shape and node.get('state')=='Ready' and node.get('readiness_scope')=='linux_microvm' and node.get('linux_smoke_current') is True and node.get('artifact_policy_approved') is True and caps.get('host_generation_sha256')==generation and caps.get('runtime_profiles_generation_sha256')==generation and isinstance(caps.get('runtime_profiles'),list) and shape in caps['runtime_profiles'])


def stop_completions(state_directory,machines,proofs,node_id):
    completions=[]
    for machine,proof in zip(machines,proofs):
        operation=machine['current_operation_id'];prepared=proof['prepared']
        check(re.fullmatch('[0-9a-f]{32}',operation) is not None and operation==prepared['operation_id'],'Stop operation binding invalid')
        path=Path(state_directory)/'runtime-stops'/(operation+'.json')
        try:metadata=path.lstat()
        except FileNotFoundError:return None
        check(stat.S_ISREG(metadata.st_mode) and metadata.st_uid==61002 and stat.S_IMODE(metadata.st_mode)==0o600 and metadata.st_nlink==1 and 0<metadata.st_size<=65536,'Unsafe stop completion journal')
        record=json.loads(path.read_bytes());completion=record.get('completion')
        if not completion:return None
        check(record.get('version')==1 and record.get('operation_id')==operation and record.get('command_sha256')==prepared['command_sha256'],'Stop journal identity differs')
        check(re.fullmatch('[0-9a-f]{32}',record.get('stop_operation_id','')) is not None,'Stop identity invalid')
        expected={'operation_id':record['stop_operation_id'],'create_operation_id':operation,'machine_id':machine['id'],'node_id':node_id,'command_sha256':prepared['command_sha256'],'observed_state':'stopped','compute_released':True,'reservations_held':True}
        check(all(completion.get(key)==value for key,value in expected.items()) and bool(completion.get('completed_at')),'Stop server acknowledgement differs')
        completions.append(completion)
    return completions if len(completions)==2 else None


def start_capture(request,path,machine_id,progress):
    key=secrets.token_hex(16)
    attempt={'machine_id':machine_id,'request_key':key}
    progress.setdefault('cold_start_attempts',[]).append(attempt)
    code,body=request(path,{'key':key})
    encoded=json.dumps(body,separators=(',',':'))
    attempt.update(http_status=code,response=body if len(encoded)<=8192 else encoded[:8192],response_truncated=len(encoded)>8192)
    check(code==202,'Explicit recovered cold start rejected; inspect retained response')
