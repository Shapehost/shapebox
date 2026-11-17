#!/usr/bin/env python3
"""Assemble supplied protected evidence; does not inspect hosts or release holds."""
import argparse
from datetime import datetime,timezone
import os
from pathlib import Path
import stat
import subprocess
import plan_network_d03_retirement as profile
from plan_failed_network_witness_retirement import private_input,require,digest
from network_endpoint_rotation import strict
from network_endpoint_transition import json_bytes,write_new,protected_package_path

def receipt_proof(binary,expected,raw):
    require(binary.is_absolute() and binary==binary.resolve())
    protected_package_path(binary.parent,os.geteuid())
    before=binary.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_uid==os.geteuid() and not before.st_mode&0o022 and before.st_nlink==1 and before.st_mode&0o100)
    require(0<before.st_size<=64<<20 and digest(binary.read_bytes())==expected)
    completed=subprocess.run([str(binary)],input=raw,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30,check=False)
    after=binary.lstat()
    require(all(getattr(before,k)==getattr(after,k) for k in ('st_dev','st_ino','st_mode','st_size','st_mtime_ns','st_ctime_ns')))
    require(completed.returncode==0 and len(completed.stdout)<=65536)
    return strict(completed.stdout)

def assemble(report,receipts,observation,binary,binary_sha,now=None):
    now=now or datetime.now(timezone.utc)
    o=strict(observation)
    require(type(o) is dict and set(o)=={'observed_at','vm_uuid','vm_boot_id','cp_acceptance','absence'})
    proof=receipt_proof(binary,binary_sha,receipts)
    t=dict(version=1,scope=profile.SCOPE,run_id=profile.RUN,report_sha256=profile.REPORT_SHA,typed_receipts=proof,receipt_input_sha256=digest(receipts),validator_sha256=binary_sha,**o)
    profile.validate_terminal(report,t,now)
    return t

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('report','receipts','observation','validator','output'):parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--validator-sha256',required=True);a=parser.parse_args()
    require(a.output.is_absolute());protected_package_path(a.output.parent,os.geteuid())
    value=assemble(private_input(a.report,32<<20),private_input(a.receipts,1<<20),private_input(a.observation,65536),a.validator,a.validator_sha256)
    raw=json_bytes(value);write_new(a.output,raw,0o400)
    print('{"assembled":true,"execution_allowed":false,"terminal_sha256":"'+digest(raw)+'"}')
if __name__=='__main__':main()
