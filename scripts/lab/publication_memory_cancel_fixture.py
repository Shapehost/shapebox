"""Cancel and drain an upload after exact frozen-node memcg OOM; lab only."""
from pathlib import Path
from datetime import datetime
import json
import os
import re
import signal
from publication_crash_fixture import HEX32,HEX64,check,wait_for
from publication_cancel_fixture import Runtime as CancelRuntime
from publication_memory_fixture import PublicationRuntime

class Runtime(CancelRuntime):
    configs = PublicationRuntime.configs
    cgroup_identity = PublicationRuntime.cgroup_identity
    def cleanup_record(self,publication,observed_hash):
        fd=os.open('/',os.O_RDONLY|os.O_DIRECTORY)
        try:
            for part in self.work.parts[1:]:
                new=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
                os.close(fd);fd=new
                st=os.fstat(fd)
                check(st.st_uid==0 and st.st_mode & 0o022==0,'Unsafe cleanup record directory')
            before=os.fstat(fd)
            result=super().cleanup_record(publication,observed_hash)
            after=os.stat(self.work,follow_symlinks=False)
            check((before.st_dev,before.st_ino)==(after.st_dev,after.st_ino),'Cleanup record directory changed')
            os.fsync(fd)
            return result
        finally:os.close(fd)

def make_callback(*, work, workspace, gateway_pid, observer_binary, request, sql, wait,
                  expected_node_sha256, progress=None, runtime=None, recover_node=None):
    check(HEX64.fullmatch(expected_node_sha256 or ''), 'Invalid owned node digest')
    progress = {} if progress is None else progress
    runtime = runtime or Runtime(work, workspace, Path('/opt/agents-cloud-services/releases')/expected_node_sha256/'node-agent', gateway_pid, observer_binary)

    if recover_node is None:
        from node_memory_recovery import recover
        from node_memory_pressure import induce_node_oom
        def recover_node(expected,attempt):
            return recover(work=work,expected_node_exe=Path('/opt/agents-cloud-services/releases')/expected_node_sha256/'node-agent',gateway_pid=gateway_pid,progress=attempt,induce=lambda exe,directory:induce_node_oom(exe,directory,expected_identity=expected))

    def cancel(publication):
        check(all(HEX32.fullmatch(publication.get(k,'')) for k in ('id','snapshot_id','operation_id')) and publication.get('state') == 'pending' and publication.get('publication_format') is None, 'Invalid cancellation source')
        check(not progress.get('attempted'), 'Cancellation already attempted')
        progress.update(attempted=True, completed=False, stage='observing_chunk')
        peers, configs = runtime.peers(), runtime.configs()
        observed = runtime.observe(publication)
        old = runtime.node()
        cg = runtime.cgroup_identity()
        descriptor = runtime.open_pid(old['pid'])
        suspended = False
        path = '/v1/projects/'+publication['project_id']+'/publications/'+publication['id']
        key = 'cancel-live-'+publication['id']
        try:
            check(runtime.node() == old, 'Owned node changed before cancellation')
            runtime.send(descriptor, signal.SIGSTOP)
            suspended = True
            wait_for(lambda: runtime.stopped(old['pid']), 'Owned node did not suspend', 5)
            frozen = runtime.confirm_observation(publication)
            journal=runtime.journal(publication);command=journal.get('command',{});digest=journal.get('command_sha256','');prepared=journal.get('prepared',{})
            expected={'publication_id':publication['id'],'project_id':publication['project_id'],'snapshot_id':publication['snapshot_id'],'operation_id':publication['operation_id'],'snapshot_manifest_sha256':publication['source_manifest_sha256'],'source':publication['source'],'backend_id':publication['backend']['id'],'backend_scope':publication['backend']['scope'],'backend_config_sha256':publication['backend']['config_sha256']}
            check(command.get('version')==1 and command.get('publication_format') is None and prepared.get('state')=='prepared' and prepared.get('command')==command and prepared.get('command_sha256')==digest and not prepared.get('decision') and HEX64.fullmatch(digest) and all(command.get(k)==v for k,v in expected.items()) and not any(journal.get(k) for k in ('result','completion','released','cancellation','cancel_completion','cancel_released')),'Frozen cancellation journal differs or upload boundary missed')
            check(runtime.cgroup_identity()==cg,'Frozen cgroup changed')
            code, reply = request(path+'/cancel', {'key': key})
            current = reply.get('publication', {})
            check(code == 202 and current.get('id') == publication['id'] and current.get('state') == 'canceling' and current.get('remote_cleanup_required') is True and HEX32.fullmatch(current.get('cancel_operation_id', '')), 'Dispatched cancel intent rejected')
            cancel_op = current['cancel_operation_id']
            code, replay = request(path+'/cancel', {'key': key})
            check(code == 202 and replay.get('replayed') is True and replay.get('publication', {}).get('cancel_operation_id') == cancel_op, 'Cancellation replay changed identity')
            sql("DO $$ BEGIN IF NOT EXISTS(SELECT 1 FROM snapshot_publications p JOIN snapshot_publication_reservations r ON r.publication_id=p.id JOIN snapshot_transfer_references f ON f.publication_id=p.id WHERE p.id='"+publication['id']+"' AND p.state='canceling' AND p.cancel_operation_id='"+cancel_op+"' AND p.dispatch_started_at IS NOT NULL AND r.remote_released_at IS NULL AND r.staging_released_at IS NULL AND f.released_at IS NULL) THEN RAISE EXCEPTION 'Canceling holds missing'; END IF; END $$;")
            check(request('/v1/projects/'+publication['project_id']+'/snapshots/'+publication['snapshot_id']+'/delete', {'key': 'cancel-fence-'+publication['id']})[0] == 409, 'Cancellation released deletion fence before drainage')
            progress.update(stage='inducing_oom', cancellation_operation_id=cancel_op, deletion_fenced=True, holds_retained_before_drain=True,command_sha256=digest)
            pressure=recover_node({'pid':old['pid'],'start_ticks':old['start_time'],'cgroup_identity':cg},progress.setdefault('node_recovery',{}))
            check(pressure.get('completed') is True and pressure.get('old_pid')==old['pid'] and pressure.get('old_start_time')==old['start_time'],'OOM recovery victim differs')
            check(runtime.exited(descriptor),'Original node did not exit')
            check(runtime.peers()==peers and runtime.configs()==configs,'OOM changed peers or installed configuration')
            after=runtime.journal(publication)
            check(after.get('command')==command and after.get('command_sha256')==digest and after.get('prepared')==prepared,'Recovery changed immutable cancellation journal')
            progress.update(stage='awaiting_cancel_release',old_pid=old['pid'],new_pid=pressure['new_pid'])
        finally:
            try:
                if suspended:
                    try:runtime.send(descriptor, signal.SIGCONT)
                    except ProcessLookupError:pass
            finally:
                runtime.close_pid(descriptor)
        def released():
            code, value = request(path)
            check(code == 200 and value.get('id') == publication['id'] and value.get('cancel_operation_id') == cancel_op, 'Cancellation state identity differs')
            return value if value.get('state') == 'canceled_dispatched' else None
        result = wait(released, 'Canceled publication did not drain and release', seconds=180)
        check(result.get('remote_cleanup_required') is True and runtime.peers() == peers and runtime.configs() == configs, 'Cancellation changed peers/configuration or lost cleanup debt')
        sql("DO $$ BEGIN IF NOT EXISTS(SELECT 1 FROM snapshot_publications p JOIN snapshot_publication_reservations r ON r.publication_id=p.id JOIN snapshot_transfer_references f ON f.publication_id=p.id JOIN operations o ON o.id=p.operation_id JOIN operations c ON c.id=p.cancel_operation_id WHERE p.id='"+publication['id']+"' AND p.state='canceled_dispatched' AND r.remote_released_at IS NULL AND r.staging_released_at IS NOT NULL AND f.released_at IS NOT NULL AND o.status='canceled' AND c.status='succeeded') THEN RAISE EXCEPTION 'Canceled publication accounting differs'; END IF; END $$;")
        replacement=runtime.node()
        check(replacement['pid']==pressure['new_pid'] and replacement['start_time']==pressure['new_start_time'] and replacement['restarts']==old['restarts']+1,'Unexpected additional node restart during cancellation drainage')
        terminal=wait_for(lambda:terminal_journal(runtime,publication),'Canceled publication durable release acknowledgement absent',15)
        verify_terminal(terminal,command,digest,prepared,cancel_op)
        cancellation_sql=json.dumps(terminal['cancellation'],sort_keys=True,separators=(',',':')).replace("'","''")
        drained_at=terminal['cancel_completion']['drained_at']
        released_at=terminal['cancel_released']['released_at']
        sql("DO $$ BEGIN IF NOT EXISTS(SELECT 1 FROM snapshot_publication_cancellations c JOIN snapshot_publication_dispatch d USING(publication_id) WHERE c.publication_id='"+publication['id']+"' AND c.cancel_operation_id='"+cancel_op+"' AND d.command_sha256='"+digest+"' AND d.result IS NULL AND d.completion IS NULL AND d.release_receipt IS NULL AND d.released_completion IS NULL AND c.cancellation='"+cancellation_sql+"'::jsonb AND c.drained_completion->>'drained_at'='"+drained_at+"' AND c.released_completion->>'drained_at'='"+drained_at+"' AND c.released_completion->>'released_at'='"+released_at+"' AND c.remote_cleanup_required AND c.release_receipt->'decision'->>'command_sha256'='"+digest+"' AND c.release_receipt->'decision'->>'outcome'='canceled') THEN RAISE EXCEPTION 'OOM cancellation receipt identity differs'; END IF; END $$;")
        code, replay = request(path+'/cancel', {'key': key})
        check(code == 202 and replay.get('replayed') is True and replay.get('publication', {}).get('state') == 'canceled_dispatched', 'Terminal cancellation replay differs')
        cleanup = runtime.cleanup_record(result, observed['chunk_sha256'])
        progress.update(completed=True, stage='released_with_remote_debt', publication=result,
                        observation=observed, frozen_observation=frozen, cleanup=cleanup,
                        helper_gateway_preserved=True,automatic_node_restart=True,same_cancellation_recovered=True,terminal_journal_verified=True, source_reference_released=True,
                        staging_released=True, remote_charge_retained=True)
        return dict(progress)
    return cancel

def terminal_journal(runtime,publication):
    j=runtime.journal(publication)
    return j if all(j.get(k) for k in ('cancellation','drained','cancel_completion','cancel_helper_released','cancel_released')) else None

def verify_terminal(j,command,digest,prepared,cancel_op):
    check(j.get('command')==command and j.get('command_sha256')==digest and j.get('prepared')==prepared and not any(j.get(k) for k in ('result','completion','helper_released','released')),'Terminal cancellation journal identity differs')
    check(j.get('drained') is True,'Cancellation local drain missing')
    cancellation=j['cancellation']
    check(cancellation.get('command')==command and cancellation.get('cancel_operation_id')==cancel_op and cancellation.get('requested_at'),'Terminal cancellation operation differs')
    decision={'version':1,'publication_id':command['publication_id'],'operation_id':command['operation_id'],'command_sha256':digest,'outcome':'canceled'}
    for key,state in (('cancel_completion','drained'),('cancel_released','released')):
        v=j[key]
        check(v.get('cancellation')==cancellation and v.get('decision')==decision and v.get('state')==state and v.get('drained_at'),'Cancellation completion differs')
    requested=parse_time(cancellation['requested_at'])
    drained=parse_time(j['cancel_completion']['drained_at'])
    released=parse_time(j['cancel_released'].get('released_at'))
    check(j['cancel_released']['drained_at']==j['cancel_completion']['drained_at'] and requested<=drained<=released,'Cancellation receipt times differ or regress')
    helper=j['cancel_helper_released']
    check(helper.get('version')==1 and helper.get('command')==command and helper.get('command_sha256')==digest and helper.get('state')=='released' and helper.get('decision')==decision,'Canceled helper release differs')

def parse_time(value):
    check(isinstance(value,str) and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z",value),'Invalid cancellation receipt time')
    try:
        whole,_,fraction=value[:-1].partition('.')
        return datetime.fromisoformat(whole+'+00:00'),int(fraction.ljust(9,'0') or '0')
    except ValueError:raise RuntimeError('Invalid cancellation receipt time') from None
