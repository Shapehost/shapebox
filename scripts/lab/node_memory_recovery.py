"""Recovery assertions around the exact lab node OOM primitive."""
import hashlib
import json
from pathlib import Path
from publication_crash_fixture import Runtime, check, wait_for
from runtime_install_fixture import installed_configuration_hashes


def recover(*, work, expected_node_exe, gateway_pid, progress, induce=None):
    if induce is None:
        from node_memory_pressure import induce_node_oom
        induce = induce_node_oom
    check(not progress.get('attempted'), 'Node memory pressure already attempted')
    progress.update(attempted=True,completed=False,stage='preflight')
    runtime=Runtime(work,work,expected_node_exe,gateway_pid,'/bin/false')
    old=runtime.node()
    peers=runtime.peers()
    configs=installed_configuration_hashes()
    server_hash=hashlib.sha256((Path(work)/'server.json').read_bytes()).hexdigest()
    identity_path=Path('/var/lib/agents-cloud/service-agent/identity.json')
    identity=json.loads(identity_path.read_text())
    check(identity.get('node_id') and identity.get('sequence',0)>0,'Node has no established heartbeat identity')
    progress.update(stage='inducing_node_oom',old_pid=old['pid'],old_start_time=old['start_time'],restarts_before=old['restarts'])
    try:
        pressure=induce(expected_node_exe,Path(work))
    except BaseException:
        receipt=Path(work)/'node-oom-failure.json'
        if receipt.is_file() and receipt.stat().st_size<=65536:
            progress['pressure_failure']=json.loads(receipt.read_text())
        raise
    progress['pressure']=pressure
    check(all(pressure.get(k) is True for k in ('completed','node_pidfd_exited','pressure_child_reaped','kernel_memcg_pid_attributed','kernel_killed_node_attributed')),'Pressure result lacks exact OOM proof')
    check(pressure['old_pid']==old['pid'] and pressure['old_start_ticks']==old['start_time'],'Pressure targeted a changed node')
    progress['stage']='awaiting_automatic_restart'
    new=runtime.replacement(old)
    check(new['restarts']==old['restarts']+1,'Unexpected node restart count')
    check(runtime.peers()==peers,'Memory pressure changed helper or gateway')
    check(installed_configuration_hashes()==configs and hashlib.sha256((Path(work)/'server.json').read_bytes()).hexdigest()==server_hash,'Memory pressure changed configuration')
    def identity_recovered():
        current=json.loads(identity_path.read_text())
        check(all(current.get(k)==identity.get(k) for k in ('node_id','key_pem','csr_pem','certificate_pem')),'Node identity changed after OOM')
        return current.get('sequence',0)>identity['sequence']
    wait_for(identity_recovered,'Node heartbeat did not advance after OOM',45)
    leaf=Path('/sys/fs/cgroup/system.slice/agents-cloud-node.service')
    check((leaf/'memory.max').read_text().strip()==str(256<<20) and (leaf/'memory.swap.max').read_text().strip()=='0','Replacement node memory policy differs')
    progress.update(completed=True,stage='replacement_ready',new_pid=new['pid'],new_start_time=new['start_time'],restarts_after=new['restarts'],automatic_restart=True,identity_preserved=True,heartbeat_advanced=True,helper_gateway_preserved=True,configuration_unchanged=True,publication_recovery_qualified=False,compressed_v2_qualified=False)
    return dict(progress)
