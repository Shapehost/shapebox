#!/usr/bin/env python3
"""Prepare a protected endpoint package locally; never connect or deploy."""
import argparse
import json
import os
from pathlib import Path
import re
import secrets
import subprocess

from network_endpoint_transition import EXPECTED_SOURCE,OLD_RUN,check,read_file,digest,json_bytes,make_unit,write_new,read_credential,sync_directory


def prepare(*,build,prior,output,driver,driver_commit):
    build,prior,output,driver=map(Path,(build,prior,output,driver));uid=os.geteuid()
    receipt=json.loads(read_file(build/'build-receipt.json',65536,uid));old=json.loads(read_file(prior/'deployment.json',65536,uid))
    check(receipt['source_commit']==EXPECTED_SOURCE and set(receipt['binary_sha256'])=={'control-plane','node-agent','vmctl','guest-agent','lab-network-io','lab-network-gate-symbol','lab-network-endpoint'})
    check(old['ready_run_id']==OLD_RUN and re.fullmatch('[0-9a-f]{40}',driver_commit))
    for name,expected in receipt['binary_sha256'].items():check(digest(read_file(build/'bin'/name,64<<20,uid))==expected)
    binary=read_file(build/'bin'/'lab-network-endpoint',64<<20,uid);check(digest(binary)==receipt['binary_sha256']['lab-network-endpoint'] and binary[:5]==b'\x7fELF\x02' and binary[18:20]==b'\x3e\x00')
    old_unit=read_file(prior/'agents-cloud-network-endpoint.service',16384,uid);check(digest(old_unit)==old['unit_sha256'])
    old_credential=read_credential(prior/'endpoint.credential',uid);check(re.fullmatch(b'[0-9a-f]{64}\n?',old_credential))
    run=secrets.token_hex(16);credential=(secrets.token_hex(32)+'\n').encode();binary_path='/usr/local/lib/ac-net-fixture/releases/'+digest(binary)+'/lab-network-endpoint';credential_path='/etc/agents-cloud-network-witness/runs/'+run+'/credential'
    unit=make_unit(old_unit,run,binary_path,credential_path);driver_bytes=read_file(driver,65536,uid)
    plan=dict(version=1,source_commit=EXPECTED_SOURCE,source_archive_sha256=receipt['source_archive_sha256'],source_manifest_sha256=receipt['source_manifest_sha256'],driver_source_commit=driver_commit,driver_sha256=digest(driver_bytes),server_id=176202380,ssh_alias='agents-cloud-network-test',host_fingerprint='SHA256:FtyXl8F44POykr5V7y5MNCxqgXlpTb667qcfYoc5BEA',old_run_id=OLD_RUN,new_run_id=run,old_binary_sha256=old['binary_sha256'],old_unit_sha256=digest(old_unit),old_credential_sha256=digest(old_credential),binary_sha256=digest(binary),new_unit_sha256=digest(unit),new_credential_sha256=digest(credential),binary_path=binary_path,credential_path=credential_path,max_sequence=200000,payload_bytes=32768,concurrency=8,scope='local preparation only')
    output.mkdir(mode=0o700);sync_directory(output.parent)
    for name,data in [('plan.json',json_bytes(plan)),('build-receipt.json',json_bytes(receipt)),('lab-network-endpoint',binary),('credential',credential),('new.service',unit),('network_endpoint_transition.py',driver_bytes)]:write_new(output/name,data)
    for path in output.iterdir():os.chmod(path,0o400)
    os.chmod(output,0o500)
    return dict(package=str(output),plan_sha256=digest(json_bytes(plan)),new_run_id=run,source_commit=EXPECTED_SOURCE,binary_sha256=digest(binary),scope='local preparation only; no remote execution')

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--build-directory',required=True);p.add_argument('--prior-state-pointer',required=True);p.add_argument('--output-directory',required=True);p.add_argument('--driver-source-commit',required=True);a=p.parse_args()
    driver=Path(__file__).with_name('network_endpoint_transition.py');repo=driver.parent.parent.parent
    committed=subprocess.check_output(['git','show',a.driver_source_commit+':scripts/lab/network_endpoint_transition.py'],cwd=repo)
    check(committed==read_file(driver,65536,os.geteuid()))
    prior=read_file(Path(a.prior_state_pointer),4096,os.geteuid()).decode().strip()
    check(Path(prior).is_absolute() and Path(a.output_directory).is_absolute())
    print(json.dumps(prepare(build=a.build_directory,prior=prior,output=a.output_directory,driver=driver,driver_commit=a.driver_source_commit),sort_keys=True))
if __name__=='__main__':
    try:main()
    except Exception as error:
        print(json.dumps(dict(completed=False,error_type=type(error).__name__)))
        raise SystemExit(1)
