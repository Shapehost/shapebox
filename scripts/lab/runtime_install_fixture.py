"""Read-only assertions for the fresh, installer-owned candidate runtime mode."""
import hashlib
import json
from pathlib import Path

CONFIG = Path('/etc/shapebox-services')

def runtime_contract(trust_file,paired_snapshots=False,managed_checkpoint=False,idle_wake=False,android_cycles=None):
    if android_cycles is not None:
        from android_managed_fixture import runtime_contract as android_contract
        return android_contract(trust_file,android_cycles)
    return {'trust_file':trust_file,'capacity':{'uid_base':200000,'gid_base':200000,'vcpus':2,'memory_mib':3072,'disk_mib':37248 if idle_wake else 45056 if managed_checkpoint else 21504 if paired_snapshots else 12288},'qualification_reserve':{'vcpus':1,'memory_mib':1536,'disk_mib':6144}}

def validate_installed_runtime(node_id, node, helper, trust,paired_snapshots=False,publication=False,resource_policy=None,managed_checkpoint=False,idle_wake=False,android_cycles=None):
    contract=runtime_contract(str(CONFIG/'runtime-trust.json'),paired_snapshots,managed_checkpoint,idle_wake)
    if android_cycles is not None:
        from android_managed_fixture import runtime_contract as android_contract
        contract=android_contract(str(CONFIG/'runtime-trust.json'),android_cycles)
    expected={'runtime_trust_file':contract['trust_file'],'runtime_capacity':contract['capacity'],'qualification_reserve':contract['qualification_reserve']}
    if any(helper.get(k)!=v for k,v in expected.items()):
        raise RuntimeError('Installed helper runtime contract differs')
    if helper.get('resource_policy')!=resource_policy:
        raise RuntimeError('Installed helper resource envelope policy differs')
    if node.get('expected_node_id')!=node_id or trust.get('node_id')!=node_id:
        raise RuntimeError('Installed runtime node identity differs')
    if not all(node.get(k) is True for k in ('auto_qualification','runtime_reconciliation','lifecycle_reconciliation','exec_reconciliation')) or node.get('helper_socket')!='/run/shapebox-helper/helper.sock':
        raise RuntimeError('Installed node runtime modes differ')

    if managed_checkpoint:
        credentials = '/run/credentials/shapebox-node.service/'
        expected_node = dict(state_directory='/var/lib/shapebox-node',
                             ticket_file=credentials + 'ticket',
                             server_ca_file=credentials + 'server-ca.pem',
                             node_ca_file=credentials + 'node-ca.pem')
        expected_helper = dict(socket_path=node['helper_socket'],
                               smoke_profile_file=str(CONFIG / 'smoke-profile.json'),
                               preflight_config_file=str(CONFIG / 'preflight.json'))
        for config, paths in ((node, expected_node), (helper, expected_helper)):
            if any(config.get(k) != v for k, v in paths.items()):
                raise RuntimeError('Installed checkpoint service paths differ')

    if idle_wake and node.get('terminal_relay') is not True:
        raise RuntimeError('Installed idle terminal relay is disabled')
    if publication and (node.get('publication_reconciliation') is not True or node.get('publication_backend_file')!='/run/credentials/shapebox-node.service/publication-backend.json'):
        raise RuntimeError('Installed publication configuration differs')

def verify_installed_runtime(node_id,paired_snapshots=False,publication=False,resource_policy=None,expected_preview_ports=None,managed_checkpoint=False,idle_wake=False,android_cycles=None):
    validate_installed_runtime(node_id,*(json.loads((CONFIG/name).read_text()) for name in ('node.json','helper.json','runtime-trust.json')),paired_snapshots=paired_snapshots,publication=publication,resource_policy=resource_policy,managed_checkpoint=managed_checkpoint,idle_wake=idle_wake,android_cycles=android_cycles)

    profile=json.loads((CONFIG/'smoke-profile.json').read_text())
    if managed_checkpoint and profile.get('cgroup_root') != '/sys/fs/cgroup/system.slice/shapebox-helper.service':
        raise RuntimeError('Installed checkpoint cgroup differs')
    if profile.get('preview_ports') != expected_preview_ports:
        raise RuntimeError('Installed preview ports differ')


def installed_configuration_hashes():
    paths=[CONFIG/name for name in ('node.json','helper.json','runtime-trust.json','preflight.json','smoke-profile.json')]
    if (CONFIG/'publication-backend.json').exists():paths.append(CONFIG/'publication-backend.json')
    paths.extend(Path('/etc/systemd/system')/name for name in ('shapebox-node.service','shapebox-helper.service'))
    return {str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}

def publication_credential_identity():
    path=CONFIG/'publication-credentials.json'
    info=path.lstat()
    import stat
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_gid!=0 or stat.S_IMODE(info.st_mode)!=0o600 or info.st_nlink!=1:
        raise RuntimeError('Installed publication credential protections differ')
    return {'device':info.st_dev,'inode':info.st_ino,'uid':info.st_uid,'gid':info.st_gid,'mode':'0600','content_hash_recorded':False}


def verify_final_runtime_replay(unit_pid, apply, initial_pid, *, pressure_pid=None, paired_snapshots=False,resource_envelope=False):
    """Fence replay against its immediate input process after deliberate pauses."""
    before=unit_pid()
    if type(before) is not int or before<=0:
        raise RuntimeError('Runtime node unavailable before final replay')
    # Paired snapshot/publication admission tests deliberately stop/start the node.
    # Normal and pressure-only modes retain their original stronger identity check.
    expected=before if paired_snapshots or resource_envelope else pressure_pid if pressure_pid is not None else initial_pid
    if before!=expected:
        raise RuntimeError('Runtime node changed unexpectedly before final replay')
    apply()
    if unit_pid()!=expected:
        raise RuntimeError('Runtime final replay replaced node')
    return expected
