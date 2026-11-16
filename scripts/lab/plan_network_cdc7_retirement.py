#!/usr/bin/env python3
"""Exact consumed-cdc7 retirement: guest cleanup passed, external acceptance failed."""
import json
import sys
from pathlib import Path
from datetime import datetime, timezone
import plan_failed_network_witness_retirement as legacy
from plan_failed_network_witness_retirement import require, private_input, digest, fresh
from network_endpoint_rotation import strict
from checkpoint_network_terminal import typed_cleanup

RUN='cdc7ad8a8cb103a578760c6c00bf1eb1'
REPORT='service-split-29de5b6cc6e2'
REPORT_SHA='f50f4c11e164a10ea0e985ab18741342d17131c7fc793f7f1fa9fa77eaa5ee60'
VM='cb9d447f-5fc1-4e42-9358-4db0d7925d83'
BOOT='123d124c-5f90-4a2d-929c-c228b9716ad2'
QGA=10164
MIN_SEQUENCE=1265
ENDPOINT_BINARY=legacy.ENDPOINT_BINARY
ENDPOINT_UNIT='5db0365b3b44e669f01f84c2ff88c53fc05b466e5111d080ee5524d17d424dcf'
SCOPE='unaccepted_external_witness_retirement'
ENDPOINT_OBSERVATION_SCOPE='unaccepted_endpoint_readonly_observation'
EXTRA_TERMINAL_FIELDS={'current_absence'}
OUTCOME=dict(guest_report_passed=True,cleanup_verified=True,external_acceptance_completed=False)

def pins():
    return strict(Path(__file__).with_name('network_cdc7_retirement_pins.json').read_bytes())['artifact_sha256']

def cleanup(report_raw):
    require(digest(report_raw)==REPORT_SHA)
    result=typed_cleanup(report_raw,report_id=REPORT,count=2,observed_cycles=2)
    require(result['run_id']==RUN)
    return result

def validate_terminal(report_raw,t,now):
    result=cleanup(report_raw)
    require(type(t) is dict and set(t)=={'version','scope','run_id','report_sha256','vm_uuid','vm_boot_id','observed_at','artifact_sha256','typed_cleanup','current_absence',*OUTCOME})
    require(type(t['version']) is int and t['version']==1 and t['scope']==SCOPE)
    require(all(type(t[k]) is bool and t[k] is v for k,v in OUTCOME.items()))
    require(t['run_id']==RUN and t['report_sha256']==REPORT_SHA and t['vm_uuid']==VM and t['vm_boot_id']==BOOT)
    require(t['artifact_sha256']==pins() and t['typed_cleanup']==result)
    fresh(t['observed_at'],now)
    a=t['current_absence']
    expected={'source_bound_collector_sha256','observation_sha256','launcher_pid_absent','all_owned_lineages_absent','owned_cgroups_absent','owned_namespaces_absent','services_absent','install_paths_absent','account_absent'}
    require(type(a) is dict and set(a)==expected)
    require(a['source_bound_collector_sha256']==digest(Path(__file__).with_name('collect_network_cdc7_terminal.py').read_bytes()))
    require(legacy.hexvalue(a['observation_sha256'],64))
    require(all(a[k] is True for k in expected-{'source_bound_collector_sha256','observation_sha256'}))

def continuing_containment(report_raw,archived_raw,current_raw):
    old,current=map(strict,(archived_raw,current_raw))
    validate_terminal(report_raw,current,datetime.now(timezone.utc))
    require({k:v for k,v in old.items() if k not in ('observed_at','current_absence')}=={k:v for k,v in current.items() if k not in ('observed_at','current_absence')})

def plan(report_raw,terminal_raw,endpoint_raw,now=None):
    now=now or datetime.now(timezone.utc)
    require(len(terminal_raw)<=65536 and len(endpoint_raw)<=65536)
    terminal,endpoint=map(strict,(terminal_raw,endpoint_raw))
    validate_terminal(report_raw,terminal,now)
    legacy.validate_endpoint(endpoint,sys.modules[__name__],now)
    return dict(version=1,scope=SCOPE,execution_allowed=False,**OUTCOME,old_run_id=RUN,new_run_id=None,credential_generated=False,
        report_sha256=REPORT_SHA,terminal_evidence_sha256=digest(terminal_raw),endpoint_evidence_sha256=digest(endpoint_raw),
        created_at=now.isoformat(),endpoint=endpoint,archive='/var/lib/agents-cloud-endpoint-transitions/unaccepted-'+RUN,
        requires_separate_execution_review=True)

if __name__=='__main__':legacy.main(sys.modules[__name__])
