#!/usr/bin/env python3
"""Local-only failed-e604 retirement plan. No endpoint access or apply mode."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

from network_endpoint_rotation import strict
from network_endpoint_transition import json_bytes, write_new, protected_package_path

RUN='5ad656aafa6c8b5a0960ae1d41f24a7a'
REPORT='service-split-e604b665fb5a'
REPORT_SHA='a8f0a4adb5462b062096cc59b7f13b3ae1c254287370d931dbbe1fcfddc19bc0'
VM='7d884427-4524-4109-a73b-fc847229a72d'
ENDPOINT_BINARY='a1a5ae8eee3c0b1e9ea2d351286f1f1751ecd7b8587a35033a6c6c8ad3140ade'

ENDPOINT_UNIT='5affb636218d082b0ebf08bbe680af6053028e44599a5ea16dcfdfab399c9c44'

def require(value):
    if not value: raise ValueError('Failed-witness planning evidence rejected')


def digest(raw): return hashlib.sha256(raw).hexdigest()
def hexvalue(value,size): return type(value) is str and re.fullmatch('[0-9a-f]{'+str(size)+'}',value) is not None

def fresh(value,now):
    require(type(value) is str and len(value)<=40)
    try: parsed=datetime.fromisoformat(value.replace('Z','+00:00'))
    except ValueError: raise ValueError('Invalid observation time') from None
    require(parsed.tzinfo is not None and -30 <= (now-parsed).total_seconds() <= 300)


QGA=65615
MIN_SEQUENCE=141
EXTRA_TERMINAL_FIELDS=set()

def plan(report_raw,terminal_raw,endpoint_raw,now=None,*,profile=None):
    profile=profile or sys.modules[__name__]
    RUN,REPORT,REPORT_SHA,VM,ENDPOINT_BINARY,ENDPOINT_UNIT=(getattr(profile,k) for k in ("RUN","REPORT","REPORT_SHA","VM","ENDPOINT_BINARY","ENDPOINT_UNIT"))
    now=now or datetime.now(timezone.utc)
    require(type(report_raw) is bytes and 0<len(report_raw)<=32<<20 and digest(report_raw)==REPORT_SHA)
    require(type(terminal_raw) is bytes and 0<len(terminal_raw)<=65536 and type(endpoint_raw) is bytes and 0<len(endpoint_raw)<=65536)
    report,terminal,endpoint=map(strict,(report_raw,terminal_raw,endpoint_raw))
    require(type(report) is dict and report.get('id')==REPORT and report.get('passed') is False)
    product=report['linux_product_candidate'];require(product['checkpoint_network']['run_id']==RUN)
    require(type(terminal) is dict and set(terminal)=={'version','scope','report_sha256','run_id','vm_uuid','vm_boot_id','observed_at','controller_qga_pid','controller_exited','installation_plan_sha256','retired_runtime_root','services','checkpoints_quarantined_or_absent','owners'} | profile.EXTRA_TERMINAL_FIELDS)
    require(type(terminal['version']) is int and terminal['version']==1 and terminal['scope']=='failed_network_clients_terminal')
    require(terminal['report_sha256']==REPORT_SHA and terminal['run_id']==RUN and terminal['vm_uuid']==VM)
    require(type(terminal['controller_qga_pid']) is int and terminal['controller_qga_pid']==profile.QGA and terminal['controller_exited'] is True and terminal['checkpoints_quarantined_or_absent'] is True)
    require(hexvalue(terminal['installation_plan_sha256'],64) and terminal['installation_plan_sha256']==report['plan_sha256'])
    require(terminal['retired_runtime_root']=='/var/lib/agents-cloud/runs/managed-'+REPORT+'/runtime')
    require(type(terminal['services']) is list and len(terminal['services'])==2)
    services=set()
    for service in terminal['services']:
        require(type(service) is dict and set(service)=={'name','retired_installation_unbound','retired_processes_absent'})
        require(service['name'] in ('agents-cloud-node.service','agents-cloud-helper.service') and service['name'] not in services)
        require(service['retired_processes_absent'] is True)
        if profile.EXTRA_TERMINAL_FIELDS: profile.validate_service(terminal,service)
        else: require(service['retired_installation_unbound'] is True)
        services.add(service['name'])
    if profile.EXTRA_TERMINAL_FIELDS: profile.validate_terminal(report,terminal)
    fresh(terminal['observed_at'],now)
    expected={}
    for owner in product['runtime_ownership']:
        op=owner['operation_id'];require(hexvalue(op,32) and op not in expected)
        launched=owner['launched'];require(launched['operation_id']==op and terminal['vm_boot_id']==owner['prepared']['boot_id'])
        expected[op]=launched['process']
    require(len(expected)==2 and type(terminal['owners']) is list and len(terminal['owners'])==2)
    seen=set()
    for owner in terminal['owners']:
        require(type(owner) is dict and set(owner)=={'operation_id','pid','start_ticks','exact_vmm_absent','owned_cgroup_empty','client_contained_in_vmm'})
        op=owner['operation_id'];require(op in expected and op not in seen);seen.add(op)
        require(type(owner['pid']) is int and type(owner['start_ticks']) is int and owner['pid']>0 and owner['start_ticks']>0)
        require(expected[op]==dict(pid=owner['pid'],start_ticks=owner['start_ticks']))
        require(all(owner[k] is True for k in ('exact_vmm_absent','owned_cgroup_empty','client_contained_in_vmm')))
    validate_endpoint(endpoint,profile,now)
    return dict(version=1,scope='failed_witness_retirement_plan_only',execution_allowed=False,
                original_run_passed=False,old_run_id=RUN,new_run_id=None,credential_generated=False,
                report_sha256=REPORT_SHA,terminal_evidence_sha256=digest(terminal_raw),endpoint_evidence_sha256=digest(endpoint_raw),
                created_at=now.isoformat(),endpoint=endpoint,
                archive='/var/lib/agents-cloud-endpoint-transitions/failed-'+RUN,
                state='/var/lib/ac-net-fixture/state',
                steps=['root_reverify_live_identity_and_exact_terminal_proof','acquire_existing_transition_lock_and_exclusive_private_intent','stop_exact_owned_service_once_and_reverify_unchanged_journal','same_filesystem_rename_entire_state_preserving_lock_identity','privately_preserve_original_credential_and_verify_archive','fsync_archived_phase_before_generating_any_fresh_id_or_key','review_new_unit_then_start_once_and_verify_sequence_zero'],
                requires_separate_execution_review=True,scope_limit='validates supplied protected observations; does not independently observe a host or authorize mutation')


def validate_endpoint(endpoint,profile,now):
    RUN,ENDPOINT_BINARY,ENDPOINT_UNIT=(getattr(profile,k) for k in ("RUN","ENDPOINT_BINARY","ENDPOINT_UNIT"))
    require(type(endpoint) is dict and set(endpoint)=={'version','scope','observed_at','run_id','machine_id','binary_sha256','unit_sha256','journal_sha256','sequence','payload_bytes','max_sequence','journal_authenticated','lock_binding_verified','state_entries','service_active','service_pid','service_start_ticks','credential_path'})
    require(type(endpoint['version']) is int and endpoint['version']==1 and endpoint['scope']==getattr(profile,'ENDPOINT_OBSERVATION_SCOPE','failed_endpoint_readonly_observation'))
    fresh(endpoint['observed_at'],now)
    require(endpoint['run_id']==RUN and hexvalue(endpoint['machine_id'],32) and endpoint['binary_sha256']==ENDPOINT_BINARY)
    require(endpoint['unit_sha256']==ENDPOINT_UNIT and hexvalue(endpoint['journal_sha256'],64))
    require(type(endpoint['sequence']) is int and profile.MIN_SEQUENCE<=endpoint['sequence']<=200000 and type(endpoint['payload_bytes']) is int and endpoint['payload_bytes']==32768 and type(endpoint['max_sequence']) is int and endpoint['max_sequence']==200000)
    require(endpoint['journal_authenticated'] is True and endpoint['lock_binding_verified'] is True and endpoint['state_entries']==['owner.lock','state.json'])
    require(endpoint['service_active'] is True and type(endpoint['service_pid']) is int and endpoint['service_pid']>0 and type(endpoint['service_start_ticks']) is int and endpoint['service_start_ticks']>0)
    require(endpoint['credential_path']=='/etc/agents-cloud-network-witness/runs/'+RUN+'/credential')

def private_input(path,bound):
    require(path.is_absolute())
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        before=os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_uid==os.geteuid() and stat.S_IMODE(before.st_mode) in (0o400,0o600) and before.st_nlink==1)
        if not 0<before.st_size<=bound: raise RuntimeError('Planning input exceeds bound')
        with os.fdopen(fd,'rb',closefd=False) as stream: raw=stream.read(bound+1)
        after=os.fstat(fd)
        fields=('st_dev','st_ino','st_mode','st_uid','st_nlink','st_size','st_mtime_ns','st_ctime_ns')
        require(len(raw)==before.st_size and all(getattr(before,k)==getattr(after,k) for k in fields))
        return raw
    finally: os.close(fd)


def main(profile=None):
    profile=profile or sys.modules[__name__]
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('report','terminal-evidence','endpoint-observation','output'):parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args()
    require(args.output.is_absolute());protected_package_path(args.output.parent,os.geteuid())
    result=profile.plan(private_input(args.report,32<<20),private_input(args.terminal_evidence,65536),private_input(args.endpoint_observation,65536))
    raw=json_bytes(result);write_new(args.output,raw,0o400)
    print(json.dumps(dict(prepared_only=True,execution_allowed=False,old_run_id=profile.RUN,new_run_id=None,plan_sha256=digest(raw))))

if __name__=='__main__':
    try:main()
    except Exception:
        print(json.dumps(dict(prepared_only=False,execution_allowed=False,error='planning_evidence_rejected')))
        raise SystemExit(1)
