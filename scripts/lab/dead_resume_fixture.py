"""Exact owned-helper loss after a completed warm resume; no synthetic Stop."""
import hashlib
import os
from pathlib import Path
import secrets
import select
import signal
import subprocess

from checkpoint_ack_fixture import read_private, process_identity
from managed_checkpoint_fixture import check, exited, owned_id


def validate_boundary(current, checkpoint, durable):
    command=checkpoint.get('resume_command') or {}
    receipt=checkpoint.get('resume_receipt') or {}
    runtime=receipt.get('runtime') or {}
    check(checkpoint.get('state')=='running' and command.get('version')==5 and command.get('action')=='machine.resume', 'Completed warm resume required')
    check(current.get('current_operation_id')==command.get('operation_id')==runtime.get('operation_id') and current.get('generation')==command.get('generation'), 'Current resume incarnation differs')
    check(receipt==durable and receipt.get('command')==command.get('checkpoint_resume'), 'Protected resume receipt differs from CP')
    return runtime


def validate_inbox(command, receipt, expected, digest):
    check(command==expected and command.get('version')==5,'Durable resume command differs')
    check(receipt.get('operation_id')==command['operation_id'] and receipt.get('assignment_id')==command['assignment_id'] and receipt.get('node_id')==command['node_id'] and receipt.get('command_sha256')==digest and receipt.get('scope')=='assignment_received' and receipt.get('executed') is False and bool(receipt.get('received_at')), 'Durable assignment receipt differs')


def unit_state(unit="agents-cloud-helper.service"):
    keys=('MainPID','FragmentPath','DropInPaths','ActiveState','SubState','Restart','RestartUSec','NRestarts','KillMode')
    raw=subprocess.check_output(['systemctl','show',unit,*['--property='+k for k in keys]],text=True,timeout=5)
    return dict(line.split('=',1) for line in raw.splitlines() if '=' in line)


def validate_unit(row, expected_unit, expected_sha, unit="agents-cloud-helper.service"):
    check(row['FragmentPath']=='/etc/systemd/system/'+unit and not row['DropInPaths'], 'Helper unit is not exact owned installation')
    check(Path(row['FragmentPath']).read_text()==expected_unit, 'Helper unit changed')
    check(row['ActiveState']=='active' and row['SubState']=='running' and row['Restart']=='on-failure' and row['RestartUSec']=='10s' and row['KillMode']=='control-group', 'Unexpected helper restart policy')
    pid=int(row['MainPID']);check(pid>1,'Helper not running')
    status=dict(line.split(':',1) for line in (Path('/proc')/str(pid)/'status').read_text().splitlines() if ':' in line)
    check(set(status['Uid'].split())==({'0'} if unit=='agents-cloud-helper.service' else {'61002'}),'Service UID differs')
    executable=Path('/proc')/str(pid)/'exe'
    check(hashlib.sha256(executable.read_bytes()).hexdigest()==expected_sha,'Helper binary changed')
    return process_identity(pid)


def interrupt(*, work, workspace, current, checkpoint, request, wait, state, endpoint, sql, progress):
    mid=owned_id(current['id']);op=owned_id(current['current_operation_id'])
    durable=read_private(Path(workspace)/'persistent-checkpoints'/(op+'.resumed.json'))
    runtime=validate_boundary(current,checkpoint,durable)
    check(not (Path(workspace)/'persistent-shutdown').exists(),'Unexpected shutdown intent before helper fault')
    plan=read_private(Path(work)/'apply-plan.json')
    before_state=unit_state();helper=validate_unit(before_state,plan['helper_unit'],plan['agent']['sha256'])
    vmm=process_identity(runtime['pid']);check(vmm['start_ticks']==runtime['start_ticks'],'Current VMM incarnation differs')
    node_pid=int(subprocess.check_output(['systemctl','show','agents-cloud-node.service','--property=MainPID','--value'],text=True,timeout=5))
    node=validate_unit(unit_state('agents-cloud-node.service'),plan['node_unit'],plan['agent']['sha256'],'agents-cloud-node.service')
    inbox=Path('/var/lib/agents-cloud/service-agent/command-inbox')
    command_path=inbox/(op+'.command.json');receipt_path=inbox/(op+'.receipt.json')
    command_before=read_private(command_path,uid=61002);receipt_before=read_private(receipt_path,uid=61002)
    validate_inbox(command_before,receipt_before,checkpoint['resume_command'],runtime['command_sha256'])
    check(hasattr(os,'pidfd_open') and hasattr(signal,'pidfd_send_signal'),'Exact process signaling unavailable')
    progress.update(completed=False,stage='killing_owned_helper',helper_before=helper,vmm_before=vmm,node_before=node,resume_receipt=durable,peer_policy='verified then normally stopped and deleted before helper loss')
    fd=os.pidfd_open(helper['pid'])
    try:
        check(validate_unit(unit_state(),plan['helper_unit'],plan['agent']['sha256'])==helper,'Helper incarnation changed before signal')
        signal.pidfd_send_signal(fd,signal.SIGKILL)
        check(bool(select.select([fd],[],[],5)[0]),'Owned helper did not exit')
    finally:os.close(fd)
    wait(lambda: exited(runtime),'Owned resumed VMM did not exit with helper',seconds=30)
    def restarted():
        row=unit_state()
        if row['ActiveState']!='active' or row['SubState']!='running' or int(row['MainPID'])<=1:return None
        identity=validate_unit(row,plan['helper_unit'],plan['agent']['sha256'])
        return (identity,row) if identity!=helper else None
    after,after_state=wait(restarted,'Owned helper did not restart',seconds=60)
    check(int(after_state['NRestarts'])==int(before_state['NRestarts'])+1,'Unexpected helper restart count')
    def node_restarted():
        row=unit_state('agents-cloud-node.service')
        if row['ActiveState']!='active' or row['SubState']!='running' or int(row['MainPID'])<=1:return None
        identity=validate_unit(row,plan['node_unit'],plan['agent']['sha256'],'agents-cloud-node.service')
        return identity if identity!=node else None
    node_after=wait(node_restarted,'Dependent node did not restart',seconds=60)
    check(exited(node),'Original dependent node remains alive')
    check(read_private(command_path,uid=61002)==command_before and read_private(receipt_path,uid=61002)==receipt_before,'Node restart changed durable resume inbox')
    recovered=wait(lambda: state('recovery_required'),'Normal node did not classify dead resume',seconds=120)
    check(recovered['current_operation_id']==op and recovered['generation']==current['generation'] and recovered['desired_state']=='running','Recovery changed runtime generation or desired intent')
    for action in ('stop','suspend','resume','start'):
        check(request(endpoint+'/'+mid+'/'+action,{'key':secrets.token_hex(16)})[0]==409,'Recovery allowed lifecycle action: '+action)
    sql("DO $$ BEGIN IF NOT EXISTS(SELECT 1 FROM machine_reservations WHERE machine_id='"+mid+"' AND released_at IS NULL AND compute_released_at IS NULL) OR NOT EXISTS(SELECT 1 FROM machine_checkpoint_reservations c JOIN machine_checkpoints m ON m.id=c.checkpoint_id WHERE m.machine_id='"+mid+"' AND c.released_at IS NULL) OR EXISTS(SELECT 1 FROM file_transfers WHERE machine_id='"+mid+"' AND body->>'phase' NOT IN ('released','canceled')) THEN RAISE EXCEPTION 'dead resume holds or clean fixture mismatch'; END IF; END $$")
    check(not (Path(workspace)/'persistent-shutdown').exists(),'Recovery synthesized graceful shutdown')
    check(not (Path(workspace)/'persistent-checkpoints'/(op+'.resume-exited.json')).exists(),'Read-only recovery probe published exit')
    check(exited(runtime),'Recovery restarted original VMM')
    progress.update(stage='recovery_required',helper_after=after,node_after=node_after,node_restarted=True,durable_node_journal_preserved=True,original_vmm_exited=True,holds_retained=True,no_graceful_stop=True,no_cold_fallback=True,machine=recovered)
