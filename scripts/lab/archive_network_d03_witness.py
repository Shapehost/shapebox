#!/usr/bin/env python3
"""Exact d03 archive only; no restart, fresh identity, retry or rollback."""
import argparse
import fcntl
import os
from pathlib import Path
import stat
import sys
import plan_network_d03_retirement as profile
from archive_failed_network_witness import FailedArchiveHost
from network_endpoint_transition import TRANSITIONS,STATE,check,read_file,read_credential,digest,protected_package_path,json_bytes
from network_endpoint_rotation import strict
from plan_failed_network_witness_retirement import private_input

def history_pins():
    return strict(Path(__file__).with_name('network_d03_history_pins.json').read_bytes())

def validate_history(entries,documents,pins):
    check(set(entries)=={x['name'] for x in pins} and len(pins)==7)
    for pin in pins:
        name=pin['name'];info=entries[name]
        check(info==dict(device=pin['device'],inode=pin['inode'],mode=0o700,directory=True))
        check(set(documents[name])==set(pin['files']))
        for filename,meta in pin['files'].items():
            raw=documents[name][filename];check(len(raw)==meta['size'] and digest(raw)==meta['sha256'])
    current=documents['rotation-'+profile.RUN]
    phase,plan,base=(strict(current[k+'.json']) for k in ('phase','plan','baseline'))
    check(phase['phase']=='active' and phase['state']['run_id']==profile.RUN and phase['state']['sequence']==0)
    check(plan['new_run_id']==profile.RUN and plan['machine_id']==profile.MACHINE and plan['new_unit_sha256']==profile.ENDPOINT_UNIT)
    check(base['state']['sequence']==1045 and base['state']['run_id']==plan['old_run_id'])
    return phase,plan,base

def nested_pins():
    return strict(Path(__file__).with_name('network_d03_nested_pins.json').read_bytes())

def validate_nested(observed,pins):
    check(set(observed)=={p['path'] for p in pins} and len(pins)==4)
    for pin in pins:
        value=observed[pin['path']]
        check(value['device']==pin['device'] and value['inode']==pin['inode'])
        check(set(value['files'])==set(pin['files']))
        for name,expected in pin['files'].items():check(value['files'][name]==expected)

class D03Host(FailedArchiveHost):
    planner=profile
    def no_pending_transition(self,parent):
        check(parent==self.path(TRANSITIONS));protected_package_path(parent,os.geteuid())
        pins=history_pins();names=list(parent.iterdir());check(len(names)==len(pins))
        entries={};documents={}
        for path in names:
            protected_package_path(path,os.geteuid());s=path.lstat()
            entries[path.name]=dict(device=s.st_dev,inode=s.st_ino,mode=stat.S_IMODE(s.st_mode),directory=stat.S_ISDIR(s.st_mode))
            documents[path.name]={n:read_file(path/n,65536,os.geteuid()) for n in ('phase.json','plan.json','baseline.json')}
        phase,plan,base=validate_history(entries,documents,pins)
        nested={}
        for directory in names:
            path=directory/'fresh'
            if not os.path.lexists(path):continue
            protected_package_path(path,os.geteuid());info=path.lstat()
            fields={}
            for filename in ('phase.json','plan.json'):
                raw=read_file(path/filename,65536,os.geteuid());item=(path/filename).lstat()
                fields[filename]=dict(sha256=digest(raw),size=len(raw),device=item.st_dev,inode=item.st_ino)
            nested[str(path.relative_to(parent))]=dict(device=info.st_dev,inode=info.st_ino,files=fields)
        validate_nested(nested,nested_pins())
        rotation=parent/('rotation-'+profile.RUN)
        oldkey=read_credential(self.path(plan['old_credential_path']),self.uid)
        check(digest(oldkey)==plan['old_credential_sha256'])
        check(self.state_for(rotation/'old-state',oldkey)==base['state'])
        key=read_credential(self.path(self.credential),self.uid)
        current=self.state_for(self.path(STATE),key)
        # Current journal inode may change on each atomic commit; the directory
        # and ownership lock must be the exact zero-sequence activation lineage.
        for k in ('directory_device','directory_inode','lock_device','lock_inode'):
            check(current[k]==phase['state'][k])
        check(current['run_id']==profile.RUN and current['sequence']>=profile.MIN_SEQUENCE)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for n in ('report','terminal-evidence','endpoint-observation'):parser.add_argument('--'+n,type=Path,required=True)
    parser.add_argument('--expected-machine-id',required=True);parser.add_argument('--expected-unit-sha256',required=True)
    a=parser.parse_args();check(os.geteuid()==0 and sys.platform=='linux')
    inputs=(private_input(a.report,32<<20),private_input(a.terminal_evidence,65536),private_input(a.endpoint_observation,65536))
    p=profile.plan(*inputs);check(a.expected_machine_id==profile.MACHINE and a.expected_unit_sha256==profile.ENDPOINT_UNIT)
    fd=os.open('/run/lock/ac-net-fixture-transition.lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
    try:
        s=os.fstat(fd);check(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600)
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        print(json_bytes(D03Host().archive(p,*inputs)).decode(),end='')
    finally:os.close(fd)
if __name__=='__main__':
    try:main()
    except Exception:
        print('{"archived":false,"automatic_retry":false,"error":"d03_archive_rejected"}')
        raise SystemExit(1)
