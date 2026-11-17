#!/usr/bin/env python3
"""Local-only rotation package preparation; never contacts endpoint or lab."""
import argparse
import os
from pathlib import Path
import secrets
import re

from checkpoint_network_terminal import terminal_client
from network_endpoint_rotation import strict,validate_plan
from network_endpoint_transition import read_file,json_bytes,digest,write_new,make_unit,protected_package_path


def prepare(prior,controller,baseline_path,output,*,failed_archive=None,deployment_source_manifest=None,deployment_verification=None,failed_witness_profile="e604",reviewed_source_commit=None):
    uid=os.geteuid();protected_package_path(prior,uid);protected_package_path(controller,uid)
    old=strict(read_file(prior/'plan.json',65536,uid))
    # Accept only the reviewed fresh-v1 deployment or a previous completed v2
    # rotation package. This keeps arbitrary binary paths out of the new plan.
    if old.get('version') not in (1,2):raise ValueError('Unknown deployment plan')
    unit=read_file(prior/'new.service',16384,uid)
    if digest(unit)!=old['new_unit_sha256']:raise ValueError('Deployment unit pin mismatch')
    report=read_file(controller/'lab-result.json',32<<20,uid)
    acceptance_raw=read_file(controller/'acceptance.json',1<<20,uid)
    acceptance=strict(acceptance_raw)
    terminal=terminal_client(report,acceptance);terminal_raw=json_bytes(terminal)
    if terminal['run_id']!=old['new_run_id']:raise ValueError('Completed client belongs to another deployment')
    if 'terminal_client_sha256' in acceptance:
        terminal_raw=read_file(controller/'terminal-client.json',65536,uid)
        if digest(terminal_raw)!=acceptance['terminal_client_sha256'] or strict(terminal_raw)!=terminal:raise ValueError('Terminal receipt differs')
    baseline=strict(read_file(baseline_path,65536,uid))
    if old.get('scope') in ('fresh_after_failed_witness_archive','fresh_after_unaccepted_external_witness_archive'):
        from completed_rotation_fresh_adapter import adapt
        old=adapt(prior,old,unit,failed_archive,deployment_source_manifest,deployment_verification,baseline,terminal,profile=failed_witness_profile,reviewed_source_commit=reviewed_source_commit)
    elif failed_witness_profile!="e604" or reviewed_source_commit is not None or any(v is not None for v in (failed_archive,deployment_source_manifest,deployment_verification)):
        raise ValueError('Failed archive inputs require exact fresh deployment scope')
    # Validate all prior metadata before generating any next identity, including
    # the legacy package path. Incomplete plans must not consume randomness.
    for name in ('binary_sha256','new_credential_sha256','new_unit_sha256'):
        if not isinstance(old.get(name),str) or re.fullmatch('[0-9a-f]{64}',old[name]) is None:raise ValueError('Prior deployment pin missing')
    if old.get('binary_path')!='/usr/local/lib/ac-net-fixture/releases/'+old['binary_sha256']+'/lab-network-endpoint' or old.get('credential_path')!='/etc/agents-cloud-network-witness/runs/'+old['new_run_id']+'/credential':raise ValueError('Prior deployment paths differ')
    if not isinstance(baseline.get('machine_id'),str) or re.fullmatch('[0-9a-f]{32}',baseline['machine_id']) is None:raise ValueError('Machine identity missing')
    if unit!=make_unit(unit,old['new_run_id'],old['binary_path'],old['credential_path']):raise ValueError('Prior unit command differs')
    run=secrets.token_hex(16);key=(secrets.token_hex(32)+'\n').encode()
    credential='/etc/agents-cloud-network-witness/runs/'+run+'/credential'
    next_unit=make_unit(unit,run,old['binary_path'],credential)
    p=dict(version=2,scope='completed_network_run_rotation',machine_id=baseline['machine_id'],old_run_id=old['new_run_id'],new_run_id=run,
           binary_path=old['binary_path'],binary_sha256=old['binary_sha256'],old_credential_path=old['credential_path'],credential_path=credential,
           old_credential_sha256=old['new_credential_sha256'],new_credential_sha256=digest(key),old_unit_sha256=digest(unit),new_unit_sha256=digest(next_unit),
           report_sha256=digest(report),acceptance_sha256=digest(acceptance_raw),terminal_sha256=digest(terminal_raw),implementation_sha256={})
    files={'lab-result.json':report,'acceptance.json':acceptance_raw,'terminal-client.json':terminal_raw,'credential':key,'new.service':next_unit,'deployment-baseline.json':json_bytes(baseline)}
    for name in ('network_endpoint_rotation.py','network_endpoint_transition.py','checkpoint_network_terminal.py'):
        value=read_file(Path(__file__).with_name(name),65536,uid)
        p['implementation_sha256'][name]=digest(value);files[name]=value
    validate_plan(p)
    output.mkdir(mode=0o700)
    for name,data in files.items():write_new(output/name,data,0o400)
    write_new(output/'plan.json',json_bytes(p),0o400)
    return dict(package=str(output),plan_sha256=digest(json_bytes(p)),old_run_id=p['old_run_id'],new_run_id=run)


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--prior-package',type=Path,required=True);p.add_argument('--controller-directory',type=Path,required=True);p.add_argument('--deployment-baseline',type=Path,required=True);p.add_argument('--output',type=Path,required=True);p.add_argument('--failed-archive',type=Path);p.add_argument('--deployment-source-manifest',type=Path);p.add_argument('--deployment-verification',type=Path);p.add_argument("--failed-witness-profile",choices=("e604","741","cdc7","7d0"),default="e604");p.add_argument("--reviewed-source-commit");a=p.parse_args()
    if not all(path.is_absolute() for path in (a.prior_package,a.controller_directory,a.deployment_baseline,a.output)):raise ValueError('Absolute protected paths required')
    print(__import__('json').dumps(prepare(a.prior_package,a.controller_directory,a.deployment_baseline,a.output,failed_archive=a.failed_archive,deployment_source_manifest=a.deployment_source_manifest,deployment_verification=a.deployment_verification,failed_witness_profile=a.failed_witness_profile,reviewed_source_commit=a.reviewed_source_commit)))
if __name__=='__main__':main()
