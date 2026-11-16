#!/usr/bin/env python3
"""Prepare after durable failed-run archival; activate only an explicitly reviewed unit."""
import argparse
import fcntl
import os
from pathlib import Path
import re
import secrets
import stat
import sys
import time

from archive_failed_network_witness import FailedArchiveHost, BINARY, CREDENTIAL
import plan_failed_network_witness_retirement as planner
from network_endpoint_rotation import strict
from network_endpoint_transition import (STATE, UNIT, TRANSITIONS, check, digest,
    read_file, read_credential, write_new, json_bytes, sync_directory, atomic,
    protected_package_path, preflight_root_directory, ensure_root_directory, make_unit)


def destination(run):return '/etc/agents-cloud-network-witness/runs/'+run+'/credential'


class FreshHost(FailedArchiveHost):
    def transition(self):return self.path(TRANSITIONS)/self.transition_name()

    def fresh_scope(self): return 'fresh_after_failed_witness_archive'

    def private(self,path,limit):return self.planner.private_input(Path(path),limit)

    def archive_proof(self,expected_machine):
        transition=self.transition();protected_package_path(transition,os.geteuid())
        raw=self.private(transition/'phase.json',65536);phase=strict(raw)
        required={'version','phase','old_run_id','report_sha256','terminal_evidence_sha256','endpoint_evidence_sha256','journal_sha256','sequence','archive_identity_preserved','original_credential_preserved','endpoint_stopped','new_run_id','credential_generated'}
        required |= set(self.outcome())
        check(type(phase) is dict and set(phase)==required and type(phase['version']) is int and phase['version']==1)
        check(phase['phase']=='archived' and phase['old_run_id']==self.planner.RUN and all(type(phase[k]) is type(v) and phase[k]==v for k,v in self.outcome().items()) and phase['report_sha256']==self.planner.REPORT_SHA)
        check(all(phase[k] is True for k in ('archive_identity_preserved','original_credential_preserved','endpoint_stopped')) and phase['new_run_id'] is None and phase['credential_generated'] is False)
        p=strict(self.private(transition/'plan.json',65536));baseline=strict(self.private(transition/'baseline.json',65536))
        check(p['old_run_id']==self.planner.RUN and p['report_sha256']==self.planner.REPORT_SHA and p['endpoint']['machine_id']==expected_machine==baseline['machine_id'])
        check(p['endpoint']['binary_sha256']==self.planner.ENDPOINT_BINARY and p['endpoint']['unit_sha256']==self.planner.ENDPOINT_UNIT)
        check(digest(self.private(transition/self.report_name(),32<<20))==self.planner.REPORT_SHA)
        for filename,field in (('terminal.json','terminal_evidence_sha256'),('endpoint.json','endpoint_evidence_sha256')):
            check(digest(self.private(transition/filename,65536))==phase[field]==p[field])
        check(read_file(self.path('/etc/machine-id'),128,0).decode().strip()==expected_machine)
        key=read_credential(transition/'old.credential',os.geteuid())
        check(key==read_credential(self.path(self.credential),self.uid))
        state=self.authenticated_state(transition/'old-state',key)
        check(state==baseline['state'] and state['journal_sha256']==phase['journal_sha256'] and state['sequence']==phase['sequence'])
        unit=self.private(transition/'old.service',16384)
        check(digest(unit)==self.planner.ENDPOINT_UNIT and make_unit(unit,self.planner.RUN,self.binary,self.credential)==unit)
        if self.planner.EXTRA_TERMINAL_FIELDS:
            check(isinstance(getattr(self,'containment_raw',None),bytes))
            self.planner.continuing_containment(self.private(transition/self.report_name(),32<<20),self.private(transition/'terminal.json',65536),self.containment_raw)
        return dict(receipt_sha256=digest(raw),plan=p,unit=unit,key=key,state=state)

    def protected_active_parent(self):
        parent=self.service_parent()
        check(parent['uid']==os.geteuid() and parent['gid']==self.gid and parent['mode']==0o750)

    def prepare(self,expected_machine):
        proof=self.archive_proof(expected_machine)
        self.protected_active_parent()
        self.stopped();check(self.unit_and_binary(proof['plan'])==proof['unit'])
        check(not os.path.lexists(self.path(STATE)))
        fresh=self.transition()/'fresh'
        check(not os.path.lexists(fresh))
        fresh.mkdir(mode=0o700);sync_directory(fresh.parent)
        if self.planner.EXTRA_TERMINAL_FIELDS: write_new(fresh/'prepare-containment.json',self.containment_raw,0o400)
        # The exclusive durable directory makes interrupted attempts non-repeatable.
        # No random identity is generated before archive_proof and this boundary.
        run=secrets.token_hex(16);key=secrets.token_hex(32).encode()+b'\n'
        check(run!=self.planner.RUN and key.strip()!=proof['key'].strip())
        check(not os.path.lexists(self.path(destination(run)).parent))
        unit=make_unit(proof['unit'],run,self.binary,destination(run))
        p=dict(version=1,scope=self.fresh_scope(),old_run_id=self.planner.RUN,new_run_id=run,
               machine_id=expected_machine,archive_receipt_sha256=proof['receipt_sha256'],
               new_unit_sha256=digest(unit),new_credential_sha256=digest(key))
        write_new(fresh/'credential',key,0o400);write_new(fresh/'new.service',unit,0o400)
        write_new(fresh/'plan.json',json_bytes(p),0o400)
        write_new(fresh/'phase.json',json_bytes(dict(phase='prepared')))
        return dict(prepared=True,old_run_id=self.planner.RUN,new_run_id=run,new_unit_sha256=p['new_unit_sha256'],archive_receipt_sha256=proof['receipt_sha256'],active=False)

    def fresh_inputs(self,expected_machine,expected_run,expected_unit):
        proof=self.archive_proof(expected_machine);fresh=self.transition()/'fresh'
        protected_package_path(fresh,os.geteuid())
        p=strict(self.private(fresh/'plan.json',65536))
        check(type(p) is dict and set(p)=={'version','scope','old_run_id','new_run_id','machine_id','archive_receipt_sha256','new_unit_sha256','new_credential_sha256'})
        check(type(p['version']) is int and p['version']==1 and p['scope']==self.fresh_scope() and p['old_run_id']==self.planner.RUN)
        check(type(expected_run) is str and re.fullmatch('[0-9a-f]{32}',expected_run) is not None and p['new_run_id']==expected_run!=self.planner.RUN)
        check(p['machine_id']==expected_machine and p['archive_receipt_sha256']==proof['receipt_sha256'])
        key=read_credential(fresh/'credential',os.geteuid());unit=self.private(fresh/'new.service',16384)
        check(digest(key)==p['new_credential_sha256'] and key.strip()!=proof['key'].strip())
        check(digest(unit)==p['new_unit_sha256']==expected_unit and unit==make_unit(proof['unit'],expected_run,self.binary,destination(expected_run)))
        check(strict(self.private(fresh/'phase.json',65536))==dict(phase='prepared'))
        return proof,p,key,unit

    def activate(self,expected_machine,expected_run,expected_unit):
        proof,p,key,unit=self.fresh_inputs(expected_machine,expected_run,expected_unit)
        self.protected_active_parent()
        self.stopped();check(self.unit_and_binary(proof['plan'])==proof['unit'])
        check(not os.path.lexists(self.path(STATE)))
        credential=self.path(destination(expected_run));check(not os.path.lexists(credential.parent))
        preflight_root_directory(credential.parent,0o750)
        fresh=self.transition()/'fresh'
        if self.planner.EXTRA_TERMINAL_FIELDS: write_new(fresh/'activate-containment.json',self.containment_raw,0o400)
        # Once activating is durable no further invocation can retry startup.
        atomic(fresh/'phase.json',json_bytes(dict(phase='activating')))
        ensure_root_directory(credential.parent,0o750);os.chown(credential.parent,0,self.gid)
        write_new(credential,key);os.chown(credential,self.uid,self.gid)
        fd=os.open(credential,os.O_RDONLY|os.O_NOFOLLOW)
        try:os.fsync(fd)
        finally:os.close(fd)
        sync_directory(credential.parent)
        self.path(STATE).mkdir(mode=0o700);os.chown(self.path(STATE),self.uid,self.gid)
        sync_directory(self.path(STATE));sync_directory(self.path(STATE).parent)
        check(read_credential(credential,self.uid)==key)
        atomic(self.path(UNIT),unit,0o644)
        atomic(fresh/'phase.json',json_bytes(dict(phase='configured')))
        self.control('daemon-reload');self.control('start')
        deadline=time.monotonic()+20
        while True:
            try:
                runtime=self.runtime();state=self.state_for(self.path(STATE),key)
                check(runtime['active'] and runtime['pid']>0 and runtime['binary_path']==self.binary and runtime['binary_sha256']==self.planner.ENDPOINT_BINARY)
                self.cgroup_identity()
                check(state['run_id']==expected_run and state['sequence']==0)
                check(digest(read_file(self.path(UNIT),16384,0))==expected_unit and read_credential(credential,self.uid)==key)
                check(self.archive_proof(expected_machine)['receipt_sha256']==proof['receipt_sha256'])
                break
            except (RuntimeError,FileNotFoundError):
                if time.monotonic()>=deadline:raise
                time.sleep(.2)
        receipt=dict(version=1,phase='active',old_run_id=self.planner.RUN,new_run_id=expected_run,
                     sequence=0,archive_receipt_sha256=proof['receipt_sha256'],new_unit_sha256=expected_unit,
                     **self.outcome(),archive_preserved=True)
        atomic(fresh/'phase.json',json_bytes(receipt))
        return receipt


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('prepare','activate'))
    parser.add_argument('--expected-machine-id',required=True)
    parser.add_argument('--expected-new-run-id')
    parser.add_argument('--expected-new-unit-sha256')
    parser.add_argument('--terminal-evidence',type=Path)
    parser.add_argument('--profile',choices=('e604','741'),default='e604')
    args=parser.parse_args()
    selected=planner
    if args.profile=='741':
        import plan_network741_witness_retirement as selected
    check((args.profile=='741')==(args.terminal_evidence is not None))
    check(os.geteuid()==0 and sys.platform=='linux')
    check(re.fullmatch('[0-9a-f]{32}',args.expected_machine_id) is not None)
    if args.action=='activate':check(args.expected_new_run_id is not None and args.expected_new_unit_sha256 is not None)
    else:check(args.expected_new_run_id is None and args.expected_new_unit_sha256 is None)
    lock=os.open('/run/lock/ac-net-fixture-transition.lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
    try:
        info=os.fstat(lock);check(stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o600)
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        host=FreshHost();host.planner=selected
        if args.terminal_evidence: host.containment_raw=selected.private_input(args.terminal_evidence,65536)
        result=host.prepare(args.expected_machine_id) if args.action=='prepare' else host.activate(args.expected_machine_id,args.expected_new_run_id,args.expected_new_unit_sha256)
        print(json_bytes(result).decode(),end='')
    finally:os.close(lock)

if __name__=='__main__':
    try:main()
    except Exception:
        print('{"completed":false,"automatic_retry":false,"error":"fresh_witness_transition_rejected"}')
        raise SystemExit(1)
