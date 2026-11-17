"""Validate the actual archived-failure fresh deployment before completed rotation.

All evidence is protected operator-exported data, not remote attestation. The
runtime driver still rechecks the live machine, unit, credential and journal.
"""
import os
from pathlib import Path
import re

from network_endpoint_rotation import strict
from network_endpoint_transition import read_file,digest,make_unit,protected_package_path
from plan_failed_network_witness_retirement import RUN,REPORT_SHA,ENDPOINT_BINARY,ENDPOINT_UNIT

SOURCE_COMMIT='f6c5556e8e85e5aad477861cd894cae6632af200'
SOURCE_PINS={'activate_fresh_failed_witness.py': 'a7b0092143ef32a84d9070e75cd60bf7c70f28a46e0aac1fe631900366fbd561', 'archive_failed_network_witness.py': 'a2f28f7dc14d6be41b9f68f69b1d4060a42a6f186fcfeae8ca8ad79414c6c7c2', 'checkpoint_network_terminal.py': '3965bc4b3a0c3876c197fc940e0e6ad27cfc9a129bddb47fb5e7080c3e797914', 'network_endpoint_rotation.py': 'b09470239bc4907ebad74ce9f5873ed0f8719b96443279ef8b521ab2dfcce601', 'network_endpoint_transition.py': '4d2cf47551bad51b51055df8b6ae200f2173413977919ab48e347f026dc07040', 'plan_failed_network_witness_retirement.py': '4a5773a8968f9ffa4eda05103e868b07e177aea7b150372c62c74add85c9a2bb'}


def require(value):
    if not value:raise ValueError('Fresh deployment evidence incomplete')


def adapt(prior,old,unit,archive,source_manifest,verification,baseline,terminal,*,profile="e604",reviewed_source_commit=None):
    import plan_failed_network_witness_retirement as selected
    source_commit,source_pins=SOURCE_COMMIT,SOURCE_PINS
    require(profile in ("e604","741","cdc7","7d0"))
    if profile in ("741","cdc7","7d0"):
        if profile=="741": import plan_network741_witness_retirement as selected
        elif profile=="cdc7": import plan_network_cdc7_retirement as selected
        else:
            from network_incomplete_profile import load
            selected=load(profile)
        require(type(reviewed_source_commit) is str and re.fullmatch("[0-9a-f]{40}",reviewed_source_commit) is not None)
        source_commit=reviewed_source_commit
        names=(*SOURCE_PINS,"plan_network741_witness_retirement.py")
        if profile in ("cdc7","7d0"): names=(*names,"plan_network_cdc7_retirement.py","collect_network_cdc7_terminal.py","collect_network741_terminal.py","retire_unaccepted_network_witness.py","network_cdc7_retirement_pins.json")
        if profile=="7d0": names=(*names,"network_incomplete_profile.py","network_incomplete_profiles.json","collect_incomplete_witness.py","incomplete_witness_host.py")
        source_pins={name:digest(read_file(Path(__file__).with_name(name),65536,os.geteuid())) for name in names}
    else: require(reviewed_source_commit is None)
    RUN,REPORT_SHA,ENDPOINT_BINARY,ENDPOINT_UNIT=((globals()[k] if profile=="e604" else getattr(selected,k)) for k in ("RUN","REPORT_SHA","ENDPOINT_BINARY","ENDPOINT_UNIT"))
    outcome=dict(scope=selected.SCOPE,**selected.OUTCOME) if profile in ("cdc7","7d0") else dict(original_run_passed=False)
    scope="fresh_after_unaccepted_external_witness_archive" if profile in ("cdc7","7d0") else "fresh_after_failed_witness_archive"
    require(archive is not None and source_manifest is not None and verification is not None)
    require(all(Path(path).is_absolute() for path in (prior,archive,source_manifest,verification)))
    uid=os.geteuid();archive=Path(archive);protected_package_path(archive,uid)
    require(Path(prior)==archive/'fresh')
    def raw(name,limit=65536):return read_file(archive/name,limit,uid)
    require(type(old) is dict and set(old)=={'version','scope','old_run_id','new_run_id','machine_id','archive_receipt_sha256','new_unit_sha256','new_credential_sha256'})
    require(type(old['version']) is int and old['version']==1 and old['scope']==scope and old['old_run_id']==RUN)
    require(terminal['requested_cycles']==2 and terminal['run_id']==old['new_run_id'] and old['new_run_id']!=RUN)
    require(old['machine_id']==baseline['machine_id'] and re.fullmatch('[0-9a-f]{32}',old['machine_id']) is not None)
    source=strict(read_file(source_manifest,65536,uid))
    require(type(source) is dict and set(source)=={'source_commit','implementation_sha256'} and source['source_commit']==source_commit and source['implementation_sha256']==source_pins)
    archived_raw=raw('phase.json');archived=strict(archived_raw)
    require(digest(archived_raw)==old['archive_receipt_sha256'])
    require(type(archived) is dict and set(archived)=={'version','phase','old_run_id','report_sha256','terminal_evidence_sha256','endpoint_evidence_sha256','journal_sha256','sequence','archive_identity_preserved','original_credential_preserved','endpoint_stopped','new_run_id','credential_generated'} | set(outcome))
    require(type(archived['version']) is int and archived['version']==1 and archived['phase']=='archived' and archived['old_run_id']==RUN and archived['report_sha256']==REPORT_SHA)
    require(all(type(archived[k]) is type(v) and archived[k]==v for k,v in outcome.items()) and archived['new_run_id'] is None and archived['credential_generated'] is False)
    require(all(archived[k] is True for k in ('archive_identity_preserved','original_credential_preserved','endpoint_stopped')))
    require(type(archived['sequence']) is int and selected.MIN_SEQUENCE<=archived['sequence']<=200000 and re.fullmatch('[0-9a-f]{64}',archived['journal_sha256']) is not None)
    require(digest(raw('guest-report.json' if profile in ('cdc7','7d0') else 'failed-report.json',32<<20))==REPORT_SHA)
    plan=strict(raw('plan.json'));base=strict(raw('baseline.json'))
    if profile=='7d0':
        require(plan['profile_sha256']==selected.sha256 and all(type(plan[k]) is type(v) and plan[k]==v for k,v in selected.OUTCOME.items()))
    require(plan['old_run_id']==RUN and plan['report_sha256']==REPORT_SHA and plan['endpoint']['machine_id']==old['machine_id']==base['machine_id'])
    require(plan['endpoint']['binary_sha256']==ENDPOINT_BINARY and plan['endpoint']['unit_sha256']==ENDPOINT_UNIT)
    require(base['state']['journal_sha256']==archived['journal_sha256'] and base['state']['sequence']==archived['sequence'])
    for filename,field in (('terminal.json','terminal_evidence_sha256'),('endpoint.json','endpoint_evidence_sha256')):
        require(digest(raw(filename))==archived[field]==plan[field])
    oldunit=raw('old.service',16384);require(digest(oldunit)==ENDPOINT_UNIT)
    binary='/usr/local/lib/ac-net-fixture/releases/'+ENDPOINT_BINARY+'/lab-network-endpoint'
    credential='/etc/agents-cloud-network-witness/runs/'+old['new_run_id']+'/credential'
    require(unit==make_unit(oldunit,old['new_run_id'],binary,credential) and digest(unit)==old['new_unit_sha256'])
    active=strict(raw('fresh/phase.json'))
    expected=dict(version=1,phase='active',old_run_id=RUN,new_run_id=old['new_run_id'],sequence=0,archive_receipt_sha256=digest(archived_raw),new_unit_sha256=digest(unit),**outcome,archive_preserved=True)
    require(active==expected and type(active['version']) is int and type(active['sequence']) is int and all(type(active[k]) is type(v) and active[k]==v for k,v in outcome.items()) and active['archive_preserved'] is True)
    proof=strict(read_file(verification,65536,uid))
    require(type(proof) is dict and set(proof)=={'receipt','observed_state','runtime','archive_preserved'} and proof['receipt']==active and proof['archive_preserved'] is True)
    observed=proof['observed_state'];runtime=proof['runtime']
    require(observed['run_id']==old['new_run_id'] and type(observed['sequence']) is int and observed['sequence']==0)
    require(runtime['active'] is True and type(runtime['pid']) is int and runtime['pid']>0 and str(runtime['start_ticks']).isdigit() and int(runtime['start_ticks'])>0)
    require(runtime['binary_path']==binary and runtime['binary_sha256']==ENDPOINT_BINARY)
    require(re.fullmatch('[0-9a-f]{64}',old['new_credential_sha256']) is not None)
    return dict(old,binary_path=binary,binary_sha256=ENDPOINT_BINARY,credential_path=credential)
