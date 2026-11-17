#!/usr/bin/env python3
"""Failed d03 terminal evidence adapter. Supplied observations are not attestation."""
import sys
import re
from datetime import datetime, timezone
import plan_failed_network_witness_retirement as legacy
from plan_failed_network_witness_retirement import require, digest, hexvalue, fresh
from network_endpoint_rotation import strict

RUN='d03ddde7a37f4c9e528131d0dde59bf1'
REPORT='service-split-3577d3e36f91'
REPORT_SHA='8a17711d05e584f9b3afd36340e6ab7ea3d2c7f64310fe2cdfce12f841f31d4a'
VM='cb9d447f-5fc1-4e42-9358-4db0d7925d83'
BOOT='d7a1d856-0f6c-4926-9782-064907e41b68'
MACHINE='049e085666244635bd3195e5bf230590'
ENDPOINT_BINARY=legacy.ENDPOINT_BINARY
ENDPOINT_UNIT='6c5be20401a151f0a0a74cd0026cdd5b886a8409f30b3b699b89ce19a510eaf9'
MIN_SEQUENCE=8249
SCOPE='failed_d03_witness_retirement'
PINS=dict(resume_operation_id='b06461c93e1c8b27d5e69da2dc46b7c3',checkpoint_id='2e508772ddd7aca23775e6485bb725ac',start_operation_id='57a8ea4e208c50ef49133fb5d66a1c73',peer_original_operation_id='5a393fc9b4f83e409cb76a8d6f4d8746',peer_command_sha256='64b5978f02251d7d20c733cc9a20271b45054f0a2e90e6cd4065984085b9ad4e')
ABSENCE={'controller_exited','all_owned_lineages_absent','owned_cgroups_absent','owned_namespaces_absent','services_absent','install_paths_absent','account_absent','forwarding_removed','parent_baseline_preserved'}

def receipt_time(value):
    # Go marshals nanoseconds; the operator's Python 3.9 accepts only microseconds.
    require(type(value) is str)
    match=re.fullmatch(r'(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})',value)
    require(match is not None)
    base,fraction,zone=match.groups()
    fraction=(fraction or '').ljust(9,'0')
    parsed=datetime.fromisoformat(base+'.'+fraction[:6]+zone.replace('Z','+00:00'))
    return parsed,int(fraction[6:])

def validate_terminal(report_raw,t,now):
    require(type(report_raw) is bytes and 0<len(report_raw)<=32<<20 and digest(report_raw)==REPORT_SHA)
    report=strict(report_raw)
    require(report['id']==REPORT and report['passed'] is False and report['cleanup_verified'] is False and report['retained_for_recovery'] is True)
    require(report['linux_product_candidate']['checkpoint_network']['run_id']==RUN)
    require(type(t) is dict and set(t)=={'version','scope','run_id','report_sha256','vm_uuid','vm_boot_id','observed_at','typed_receipts','receipt_input_sha256','validator_sha256','cp_acceptance','absence'})
    require(type(t['version']) is int and t['version']==1 and t['scope']==SCOPE and t['run_id']==RUN and t['report_sha256']==REPORT_SHA and t['vm_uuid']==VM and t['vm_boot_id']==BOOT)
    fresh(t['observed_at'],now)
    require(hexvalue(t['receipt_input_sha256'],64) and hexvalue(t['validator_sha256'],64))
    r=t['typed_receipts']
    hashes={'cleanup_sha256','recovery_sha256','disposal_sha256','peer_delete_sha256'}
    ids={'cleanup_operation_id','peer_delete_operation_id'}
    require(type(r) is dict and set(r)=={'version','scope',*PINS,*hashes,*ids,'cleanup_completed_at','peer_deleted_at'})
    require(type(r['version']) is int and r['version']==1 and r['scope']=='failed_d03_typed_receipts' and all(r[k]==v for k,v in PINS.items()))
    require(all(hexvalue(r[k],64) for k in hashes) and all(hexvalue(r[k],32) for k in ids))
    for key in ('cleanup_completed_at','peer_deleted_at'):
        require(receipt_time(r[key])<=receipt_time(t['observed_at']))
    cp=t['cp_acceptance']
    require(type(cp) is dict and set(cp)=={'observation_sha256','cleanup_operation_id','cleanup_sha256','peer_delete_operation_id','peer_delete_sha256','primary_deleted','peer_deleted','remaining_machine_holds','remaining_checkpoint_holds'})
    require(hexvalue(cp['observation_sha256'],64) and all(cp[k]==r[k] for k in ids|{'cleanup_sha256','peer_delete_sha256'}))
    require(cp['primary_deleted'] is True and cp['peer_deleted'] is True)
    require(all(type(cp[k]) is int and cp[k]==0 for k in ('remaining_machine_holds','remaining_checkpoint_holds')))
    a=t['absence'];require(type(a) is dict and set(a)==ABSENCE|{'observation_sha256','installation_plan_sha256','controller_qga_pid'})
    require(all(a[k] is True for k in ABSENCE) and hexvalue(a['observation_sha256'],64) and a['installation_plan_sha256']==report['plan_sha256'])
    require(type(a['controller_qga_pid']) is int and a['controller_qga_pid']==4268)

def plan(report_raw,terminal_raw,endpoint_raw,now=None):
    now=now or datetime.now(timezone.utc)
    require(type(terminal_raw) is bytes and 0<len(terminal_raw)<=65536 and type(endpoint_raw) is bytes and 0<len(endpoint_raw)<=65536)
    t,e=map(strict,(terminal_raw,endpoint_raw));validate_terminal(report_raw,t,now)
    legacy.validate_endpoint(e,sys.modules[__name__],now);require(e['machine_id']==MACHINE)
    return dict(version=1,scope=SCOPE,execution_allowed=False,original_run_passed=False,requested_cycles=100,recorded_cycles=12,old_run_id=RUN,new_run_id=None,credential_generated=False,report_sha256=REPORT_SHA,terminal_evidence_sha256=digest(terminal_raw),endpoint_evidence_sha256=digest(endpoint_raw),created_at=now.isoformat(),endpoint=e,archive='/var/lib/agents-cloud-endpoint-transitions/failed-'+RUN,requires_separate_execution_review=True)

if __name__=='__main__':legacy.main(sys.modules[__name__])
