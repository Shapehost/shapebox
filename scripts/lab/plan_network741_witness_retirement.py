#!/usr/bin/env python3
"""Strict 741 failure profile. Planning never observes or mutates a host."""
import sys
from datetime import datetime,timezone
import plan_failed_network_witness_retirement as legacy
from plan_failed_network_witness_retirement import require,hexvalue,private_input,digest

RUN='741cc689bc222f651edf76e8d7c9d2c7'
REPORT='service-split-13345ca8d8d1'
REPORT_SHA='a68531c97b1b5d26fc3c6d01afc2bd1edb16cb56e89838d0e6096da6b0cc7fcb'
VM=legacy.VM
QGA=68666
MIN_SEQUENCE=310
ENDPOINT_BINARY=legacy.ENDPOINT_BINARY
ENDPOINT_UNIT='3eef7c8263ef190ed2403467da70583b08f275f02c94efa218525d57a817e114'
CHECKPOINT='c27d13fa378facb5ab4788df4e27bc27'
MANIFEST='281663405e434f2064ad9e1ba90690308a8d5ec647533ab0b5fc859ebe38d8ec'
RESUME='5d170a95714ccae24b6d384354903f36'
RESUME_COMMAND='cfc20535719ea1aabedb7747c74c44e3a979f85f8b004b84cb5a7e6b5d0f7a82'
EXTRA_TERMINAL_FIELDS={'retained_source_containment','partial_resume','recovery_services_stopped','recovery_observation_sha256'}

def validate_terminal(report,t):
    # Retirement/disposal alone leaves this checkpoint resume_retryable. Require
    # a separate fresh operator containment observation; never synthesize it.
    c=t['retained_source_containment']
    require(type(c) is dict)
    fields={'checkpoint_id','manifest_sha256','mechanism','restart_unavailable','source_files_preserved','holds_preserved','observation_sha256'}
    if c.get('mechanism')=='offline_isolated_vm': fields.add('offline_domain')
    require(set(c)==fields)
    require(c['checkpoint_id']==CHECKPOINT and c['manifest_sha256']==MANIFEST)
    require(c['mechanism'] in ('offline_isolated_vm','quarantined_installation'))
    if c['mechanism']=='offline_isolated_vm': validate_offline(c['offline_domain'])
    require(all(c[k] is True for k in ('restart_unavailable','source_files_preserved','holds_preserved')) and hexvalue(c['observation_sha256'],64))
    r=t['partial_resume']
    require(type(r) is dict and set(r)=={'operation_id','command_sha256','exact_process_lineage_absent','owned_cgroup_empty','namespace_absent','retired_receipt_sha256'})
    require(r['operation_id']==RESUME and r['command_sha256']==RESUME_COMMAND)
    require(all(r[k] is True for k in ('exact_process_lineage_absent','owned_cgroup_empty','namespace_absent')) and hexvalue(r['retired_receipt_sha256'],64))
    require(t['recovery_services_stopped'] is True and hexvalue(t['recovery_observation_sha256'],64))
    require(report.get('retained_for_recovery') is True and report.get('cleanup_verified') is False)

def validate_offline(d):
    require(type(d) is dict and set(d)=={'name','uuid','state','autostart','managed_save_absent','parent_qemu_pid','parent_qemu_start_ticks','exact_parent_qemu_lineage_absent','observation_sha256'})
    require(d['name']=='agents-cloud-m0-01' and d['uuid']==VM and d['state']=='shut off' and d['autostart'] is False)
    require(d['managed_save_absent'] is True and d['exact_parent_qemu_lineage_absent'] is True and hexvalue(d['observation_sha256'],64))
    require(type(d['parent_qemu_pid']) is int and d['parent_qemu_pid']>0 and type(d['parent_qemu_start_ticks']) is int and d['parent_qemu_start_ticks']>0)

def validate_service(t,service):
    require(type(service['retired_installation_unbound']) is bool)
    c=t.get('retained_source_containment',{})
    if c.get('mechanism')=='offline_isolated_vm': validate_offline(c.get('offline_domain'))
    else: require(service['retired_installation_unbound'] is True)


def continuing_containment(report_raw,archived_raw,current_raw):
    report,archived,current=map(legacy.strict,(report_raw,archived_raw,current_raw))
    require(digest(report_raw)==REPORT_SHA and type(current) is dict and set(current)==set(archived))
    mutable={'observed_at','retained_source_containment','partial_resume','recovery_observation_sha256'}
    require({k:v for k,v in current.items() if k not in mutable}=={k:v for k,v in archived.items() if k not in mutable})
    legacy.fresh(current['observed_at'],datetime.now(timezone.utc))
    validate_terminal(report,current)


def plan(report_raw,terminal_raw,endpoint_raw,now=None):
    return legacy.plan(report_raw,terminal_raw,endpoint_raw,now,profile=sys.modules[__name__])

if __name__=='__main__':
    try:legacy.main(sys.modules[__name__])
    except Exception:
        print('{"prepared_only":false,"execution_allowed":false,"error":"planning_evidence_rejected"}')
        raise SystemExit(1)
