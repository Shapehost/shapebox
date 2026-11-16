"""Fresh observed capture only: no signing, acceptance, restart or backfill."""
import json
from pathlib import Path
from checkpoint_network_config import check,verify_root_executable
from persistent_user_workflow import process

NAME='qualification-provenance-observer'

def verify_binary(config,binary_directory):
    pin=config.get('qualification_observer')
    check(type(pin) is dict and set(pin)=={'path','binary_sha256'},'Fresh network qualification observer pin required')
    check(pin['path']==str(Path(binary_directory)/NAME),'Qualification observer must be in reviewed binary bundle')
    verify_root_executable(pin['path'],pin['binary_sha256'])
    return pin

def validate_observation(value,node_id,qualification,configuration):
    check(type(value) is dict and set(value)=={'version','scope','node_id','provenance_sha256','root_to_lane_binding_sha256','capture','accepted','authority'},'Unexpected provenance observation')
    check(value['version']==1 and value['scope']=='fresh_qualification_provenance_observation' and value['authority'] is False and value['node_id']==node_id,'Observation is not bound non-authority evidence')
    import re
    check(all(isinstance(value[k],str) and re.fullmatch('[0-9a-f]{64}',value[k]) for k in ('provenance_sha256','root_to_lane_binding_sha256')),'Missing Go provenance digests')
    capture=value['capture']
    check(value['accepted']==qualification['accepted'] and capture['receipt']==qualification['receipt'] and capture['lane']==qualification['receipt']['host_generation'],'Capture differs from accepted qualification')
    for generation in (capture['root'],capture['lane']):
        envelope=generation.get('resource_envelope',{})
        check(envelope.get('policy')==configuration['resource_policy'] and envelope.get('fleet')==configuration['runtime']['capacity'] and envelope.get('qualification_reserve')==configuration['runtime']['qualification_reserve'],'Fresh capture resource envelope differs from installed policy')
    return value

def observe(*,work,workspace,node_id,qualification,configuration,network_config,binary_directory):
    check(configuration.get('resource_envelope') is True,'Fresh provenance requires helper resource envelope')
    pin=verify_binary(network_config,binary_directory)
    expected=dict(node_id=node_id,**{k:qualification[k] for k in ('generation','challenge','accepted','receipt')})
    path=Path(work)/'qualification-provenance-expected.json'
    with path.open('x') as f:
        import os
        os.fchmod(f.fileno(),0o600);json.dump(expected,f);f.flush();os.fsync(f.fileno())
    code,raw,_=process([pin['path'],'--workspace',str(workspace),'--expected',str(path)],None,30)
    check(code==0 and len(raw)<=128<<10,'Fresh qualification capture observation failed')
    value=validate_observation(json.loads(raw),node_id,qualification,configuration)
    verify_binary(network_config,binary_directory)
    return value
