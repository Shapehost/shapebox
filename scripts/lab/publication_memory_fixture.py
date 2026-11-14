"""Fresh-install publication resume after attributed OOM at a frozen chunk boundary."""
import hashlib
from pathlib import Path
import signal

from publication_crash_fixture import Runtime,HEX32,HEX64,check,wait_for
from runtime_install_fixture import installed_configuration_hashes,publication_credential_identity


class PublicationRuntime(Runtime):
    def configs(self):
        return (installed_configuration_hashes(),publication_credential_identity(),hashlib.sha256((self.work/'server.json').read_bytes()).hexdigest())
    def cgroup_identity(self):
        from node_memory_pressure import protected_directory,LEAF
        return protected_directory(LEAF)


def make_callback(*,work,workspace,gateway_pid,observer_binary,request,sql,expected_node_sha256,progress,runtime=None,recover_node=None):
    check(HEX64.fullmatch(expected_node_sha256 or ''),'Invalid node executable digest')
    executable=Path('/opt/agents-cloud-services/releases')/expected_node_sha256/'node-agent'
    runtime=runtime or PublicationRuntime(work,workspace,executable,gateway_pid,observer_binary)
    if recover_node is None:
        from node_memory_recovery import recover
        from node_memory_pressure import induce_node_oom
        def recover_node(expected,attempt):
            return recover(work=work,expected_node_exe=executable,gateway_pid=gateway_pid,progress=attempt,induce=lambda exe,directory:induce_node_oom(exe,directory,expected_identity=expected))
    def interrupt(publication):
        check(all(HEX32.fullmatch(publication.get(k,'')) for k in ('id','snapshot_id','operation_id')) and publication.get('state')=='pending','Invalid pending publication')
        check(not progress.get('attempted'),'Publication memory pressure already attempted')
        progress.update(attempted=True,completed=False,recovery_completed=False,stage='observing_chunk')
        configs,peers=runtime.configs(),runtime.peers()
        observed=runtime.observe(publication)
        old=runtime.node();cg=runtime.cgroup_identity();fd=runtime.open_pid(old['pid']);suspended=False
        try:
            check(runtime.node()==old,'Node changed before freeze')
            runtime.send(fd,signal.SIGSTOP);suspended=True
            wait_for(lambda:runtime.stopped(old['pid']),'Node did not freeze',5)
            frozen=runtime.confirm_observation(publication)
            journal=runtime.journal(publication);command=journal.get('command',{});digest=journal.get('command_sha256','')
            expected={'publication_id':publication['id'],'project_id':publication['project_id'],'snapshot_id':publication['snapshot_id'],'operation_id':publication['operation_id'],'snapshot_manifest_sha256':publication['source_manifest_sha256'],'source':publication['source'],'backend_id':publication['backend']['id'],'backend_scope':publication['backend']['scope'],'backend_config_sha256':publication['backend']['config_sha256']}
            prepared=journal.get('prepared',{})
            check(prepared.get('state')=='prepared' and prepared.get('command')==command and prepared.get('command_sha256')==digest and not prepared.get('decision') and not journal.get('result') and HEX64.fullmatch(digest) and all(command.get(k)==v for k,v in expected.items()),'Frozen publication journal differs or boundary missed')
            check(runtime.cgroup_identity()==cg,'Frozen cgroup changed')
            path='/v1/projects/'+publication['project_id']+'/publications/'+publication['id']
            code,current=request(path)
            check(code==200 and current.get('id')==publication['id'] and current.get('state')=='pending','Publication no longer pending')
            sql("DO $$ BEGIN IF NOT EXISTS(SELECT 1 FROM snapshot_publications p JOIN snapshot_publication_reservations r ON r.publication_id=p.id JOIN snapshot_transfer_references f ON f.publication_id=p.id WHERE p.id='"+publication['id']+"' AND p.state='pending' AND p.dispatch_started_at IS NOT NULL AND r.remote_released_at IS NULL AND r.staging_released_at IS NULL AND f.released_at IS NULL) THEN RAISE EXCEPTION 'OOM publication holds absent'; END IF; END $$;")
            check(request('/v1/projects/'+publication['project_id']+'/snapshots/'+publication['snapshot_id']+'/delete',{'key':'oom-fence-'+publication['id']})[0]==409,'Publication deletion fence absent')
            progress.update(stage='inducing_oom',command_sha256=digest,chunk_observation=observed,frozen_chunk_observation=frozen,holds_retained_before_oom=True,deletion_fenced=True)
            pressure=recover_node({'pid':old['pid'],'start_ticks':old['start_time'],'cgroup_identity':cg},progress.setdefault('node_recovery',{}))
            check(pressure.get('completed') is True and pressure.get('old_pid')==old['pid'] and pressure.get('old_start_time')==old['start_time'],'OOM recovery victim differs')
            check(runtime.exited(fd),'Original node did not exit')
            check(runtime.peers()==peers and runtime.configs()==configs,'OOM changed peers or installed configuration')
            after=runtime.journal(publication)
            check(after.get('command')==command and after.get('command_sha256')==digest and after.get('prepared')==journal['prepared'],'Recovery changed immutable publication journal')
            progress.update(completed=True,stage='restarted_awaiting_publication',old_pid=old['pid'],new_pid=pressure['new_pid'],command=command,prepared=journal['prepared'],publication_id=publication['id'],operation_id=publication['operation_id'])
            return dict(progress)
        finally:
            try:
                if suspended:
                    try:runtime.send(fd,signal.SIGCONT)
                    except ProcessLookupError:pass
            finally:
                runtime.close_pid(fd)
    def finalize(publication):
        check(progress.get('completed') and publication.get('id')==progress['publication_id'] and publication.get('operation_id')==progress['operation_id'] and publication.get('state')=='released','Publication terminal identity differs')
        journal=wait_for(lambda: terminal_journal(runtime,publication),'Publication terminal journal acknowledgement absent',15)
        check(journal.get('command')==progress['command'] and journal.get('command_sha256')==progress['command_sha256'] and journal.get('prepared')==progress['prepared'],'Terminal publication journal changed')
        check(all(journal.get(k) for k in ('result','completion','helper_released','released')),'Publication lacks durable result/release acknowledgments')
        result=journal['result'];check(result.get('command')==progress['command'] and HEX64.fullmatch(result.get('manifest_sha256','')),'Terminal publication result differs')
        expected_decision={'version':1,'publication_id':publication['id'],'operation_id':publication['operation_id'],'command_sha256':progress['command_sha256'],'outcome':'verified','manifest_sha256':result['manifest_sha256']}
        check(all(journal[k].get('decision')==expected_decision for k in ('completion','helper_released','released')) and journal['released'].get('state')=='released' and journal['helper_released'].get('state')=='released','Terminal manifest/release decision differs')
        sql("DO $$ BEGIN IF NOT EXISTS(SELECT 1 FROM snapshot_publications p JOIN snapshot_publication_dispatch d ON d.publication_id=p.id JOIN snapshot_publication_reservations r ON r.publication_id=p.id JOIN snapshot_transfer_references f ON f.publication_id=p.id WHERE p.id='"+publication['id']+"' AND p.state='released' AND d.command_sha256='"+progress['command_sha256']+"' AND d.result->>'manifest_sha256'='"+result['manifest_sha256']+"' AND d.release_receipt->'decision'->>'manifest_sha256'='"+result['manifest_sha256']+"' AND d.released_completion IS NOT NULL AND r.remote_released_at IS NULL AND r.staging_released_at IS NOT NULL AND f.released_at IS NOT NULL) THEN RAISE EXCEPTION 'OOM publication terminal identity/accounting differs'; END IF; END $$;")
        progress.update(recovery_completed=True,stage='publication_released',manifest_sha256=result['manifest_sha256'],same_publication_resumed=True,source_and_staging_released=True,remote_charge_retained=True)
        return dict(progress)
    interrupt.finalize=finalize
    return interrupt


def terminal_journal(runtime,publication):
    journal=runtime.journal(publication)
    return journal if all(journal.get(k) for k in ('result','completion','helper_released','released')) else None
