"""Read-only assertions for the fresh, installer-owned candidate runtime mode."""
import hashlib
import json
from pathlib import Path

CONFIG = Path('/etc/agents-cloud-services')

def runtime_contract(trust_file):
    return {'trust_file':trust_file,'capacity':{'uid_base':200000,'gid_base':200000,'vcpus':2,'memory_mib':3072,'disk_mib':12288},'qualification_reserve':{'vcpus':1,'memory_mib':1536,'disk_mib':6144}}

def validate_installed_runtime(node_id, node, helper, trust):
    contract=runtime_contract(str(CONFIG/'runtime-trust.json'))
    expected={'runtime_trust_file':contract['trust_file'],'runtime_capacity':contract['capacity'],'qualification_reserve':contract['qualification_reserve']}
    if any(helper.get(k)!=v for k,v in expected.items()):
        raise RuntimeError('Installed helper runtime contract differs')
    if node.get('expected_node_id')!=node_id or trust.get('node_id')!=node_id:
        raise RuntimeError('Installed runtime node identity differs')
    if not all(node.get(k) is True for k in ('auto_qualification','runtime_reconciliation','lifecycle_reconciliation','exec_reconciliation')) or node.get('helper_socket')!='/run/agents-cloud-helper/helper.sock':
        raise RuntimeError('Installed node runtime modes differ')

def verify_installed_runtime(node_id):
    validate_installed_runtime(node_id,*(json.loads((CONFIG/name).read_text()) for name in ('node.json','helper.json','runtime-trust.json')))

def installed_configuration_hashes():
    paths=[CONFIG/name for name in ('node.json','helper.json','runtime-trust.json','preflight.json','smoke-profile.json')]
    paths.extend(Path('/etc/systemd/system')/name for name in ('agents-cloud-node.service','agents-cloud-helper.service'))
    return {str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}
