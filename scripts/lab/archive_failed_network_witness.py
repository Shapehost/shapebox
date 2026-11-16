#!/usr/bin/env python3
"""Archive one consumed failed witness. No fresh identity, restart, retry or rollback."""
import argparse
import fcntl
import hashlib
import os
from pathlib import Path
import stat
import sys

import plan_failed_network_witness_retirement as planner
from network_endpoint_rotation import RotationHost, authenticated_journal, strict
from network_endpoint_transition import (STATE, UNIT, TRANSITIONS, SERVICE, check,
    read_file, read_credential, write_new, json_bytes, digest, sync_directory,
    protected_package_path, preflight_root_directory, ensure_root_directory, make_unit)

BINARY='/usr/local/lib/ac-net-fixture/releases/'+planner.ENDPOINT_BINARY+'/lab-network-endpoint'
CREDENTIAL='/etc/agents-cloud-network-witness/runs/'+planner.RUN+'/credential'
CGROUP='/system.slice/'+SERVICE


def payload_hash(run,sequence,direction):
    value=b''.join(hashlib.sha256(f'agents-cloud-lab-network-payload-v1\n{run}\n{sequence}\n{direction}\n32768\n{i}\n'.encode()).digest() for i in range(1024))
    return digest(value)


def bounded_pseudo(path,limit):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        check(stat.S_ISREG(os.fstat(fd).st_mode))
        with os.fdopen(fd,'rb',closefd=False) as stream:raw=stream.read(limit+1)
        check(len(raw)<=limit)
        return raw
    finally:os.close(fd)


def checked_parent(path):
    # Existing directory ancestors must be canonical, root-owned and not writable
    # by another principal. The final service-owned directory/file is checked by
    # the authenticated state reader.
    path=Path(path)
    check(path.is_absolute() and path==path.resolve())
    for item in (path,*path.parents):
        info=item.lstat()
        check(stat.S_ISDIR(info.st_mode) and info.st_uid==0 and not info.st_mode&0o022)


class FailedArchiveHost(RotationHost):
    planner=planner
    @property
    def binary(self): return "/usr/local/lib/ac-net-fixture/releases/"+self.planner.ENDPOINT_BINARY+"/lab-network-endpoint"
    @property
    def credential(self): return "/etc/agents-cloud-network-witness/runs/"+self.planner.RUN+"/credential"

    def unit_and_binary(self,p):
        check(read_file(self.path('/etc/machine-id'),128,0).decode().strip()==p['endpoint']['machine_id'])
        for path in (self.path(UNIT),self.path(self.binary),self.path(self.credential)):
            checked_parent(path.parent)
        unit=read_file(self.path(UNIT),16384,0)
        check(stat.S_IMODE(self.path(UNIT).lstat().st_mode)==0o644)
        check(digest(unit)==p['endpoint']['unit_sha256'])
        check(make_unit(unit,self.planner.RUN,self.binary,self.credential)==unit)
        info=self.path(self.binary).lstat()
        check(stat.S_IMODE(info.st_mode)==0o755 and digest(read_file(self.path(self.binary),64<<20,0))==self.planner.ENDPOINT_BINARY)
        check(not os.path.lexists(self.path(UNIT+'.pending')))
        return unit

    def service_parent(self):
        path=self.path(STATE).parent
        checked_parent(path.parent)
        check(path==path.resolve())
        info=path.lstat()
        check(stat.S_ISDIR(info.st_mode) and info.st_gid==self.gid)
        check((info.st_uid,stat.S_IMODE(info.st_mode)) in ((self.uid,0o700),(os.geteuid(),0o750)))
        return dict(device=info.st_dev,inode=info.st_ino,uid=info.st_uid,gid=info.st_gid,mode=stat.S_IMODE(info.st_mode))

    def harden_service_parent(self,expected):
        path=self.path(STATE).parent
        check(self.service_parent()==expected)
        fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            info=os.fstat(fd)
            check((info.st_dev,info.st_ino,info.st_uid,info.st_gid,stat.S_IMODE(info.st_mode))==(expected['device'],expected['inode'],expected['uid'],expected['gid'],expected['mode']))
            # Only this fixed parent is changed. Child state/journal and key
            # ownership stay intact; no chmod/chown recursion is permitted.
            os.fchown(fd,os.geteuid(),self.gid);os.fchmod(fd,0o750);os.fsync(fd)
            after=os.fstat(fd);visible=path.lstat()
            check((after.st_dev,after.st_ino)==(expected['device'],expected['inode'])==(visible.st_dev,visible.st_ino))
            check(after.st_uid==os.geteuid() and after.st_gid==self.gid and stat.S_IMODE(after.st_mode)==0o750)
        finally:os.close(fd)
        sync_directory(path.parent)
        checked_parent(path)

    def authenticated_state(self,path,key):
        if Path(path)==self.path(STATE):self.service_parent()
        else:checked_parent(Path(path).parent)
        result=self.state_for(path,key)
        raw=read_file(Path(path)/'state.json',4096,self.uid)
        value=authenticated_journal(raw,key)
        check(digest(raw)==result['journal_sha256'] and value['run_id']==self.planner.RUN and self.planner.MIN_SEQUENCE<=value['sequence']<=200000)
        check(value['payload_sha256']==payload_hash(self.planner.RUN,value['sequence'],'request'))
        check(value['response_sha256']==payload_hash(self.planner.RUN,value['sequence'],'response'))
        return result

    def cgroup_identity(self):
        value=self.command('systemctl','show',SERVICE,'--property=ControlGroup','--value').strip()
        check(value==CGROUP)
        return value

    def stopped(self):
        runtime=self.runtime()
        check(not runtime['active'] and runtime['pid']==0)
        # systemd may remove an empty stopped cgroup. An existing subtree must
        # report populated=0, including descendants; direct cgroup.procs alone
        # would not establish that condition.
        path=self.path('/sys/fs/cgroup'+CGROUP)
        if os.path.lexists(path):
            check(path.is_dir() and not path.is_symlink())
            raw=bounded_pseudo(path/'cgroup.events',4096)
            values=dict(line.split() for line in raw.decode().splitlines())
            check(values.get('populated')=='0')
        for name in ('tcp','tcp6'):
            raw=bounded_pseudo(self.path('/proc/net/'+name),1<<20)
            rows=raw.decode().splitlines()[1:]
            for line in rows:
                fields=line.split();check(len(fields)>=4)
                check(not(fields[3]=='0A' and fields[1].rsplit(':',1)[1]=='0050'))
        return runtime

    def historical_fresh_chain(self,path):
        # Only the original e604 archive with its exact active 741 child is
        # acceptable. An arbitrary archived or partially activated intent is not.
        from activate_fresh_failed_witness import FreshHost
        historical=FreshHost(self.root,self.uid,self.gid);historical.planner=planner
        check(path==historical.transition())
        machine=read_file(self.path('/etc/machine-id'),128,0).decode().strip()
        proof=historical.archive_proof(machine)
        child=path/'fresh';protected_package_path(child,os.geteuid())
        p=strict(read_file(child/'plan.json',65536,os.geteuid()))
        check(set(p)=={'version','scope','old_run_id','new_run_id','machine_id','archive_receipt_sha256','new_unit_sha256','new_credential_sha256'})
        check(type(p['version']) is int and p['version']==1 and p['scope']=='fresh_after_failed_witness_archive')
        check(p['old_run_id']==planner.RUN and p['new_run_id']==self.planner.RUN and p['machine_id']==machine and p['archive_receipt_sha256']==proof['receipt_sha256'])
        unit=read_file(child/'new.service',16384,os.geteuid())
        check(digest(unit)==p['new_unit_sha256']==self.planner.ENDPOINT_UNIT and unit==make_unit(proof['unit'],self.planner.RUN,self.binary,self.credential))
        key=read_credential(child/'credential',os.geteuid())
        check(digest(key)==p['new_credential_sha256'] and key==read_credential(self.path(self.credential),self.uid))
        expected=dict(version=1,phase='active',old_run_id=planner.RUN,new_run_id=self.planner.RUN,sequence=0,archive_receipt_sha256=proof['receipt_sha256'],new_unit_sha256=self.planner.ENDPOINT_UNIT,original_run_passed=False,archive_preserved=True)
        check(strict(read_file(child/'phase.json',65536,os.geteuid()))==expected)

    def no_pending_transition(self,parent):
        needs_history=bool(self.planner.EXTRA_TERMINAL_FIELDS);history=False
        if not os.path.lexists(parent):
            check(not needs_history);return
        protected_package_path(parent,os.geteuid())
        count=0
        with os.scandir(parent) as entries:
            for entry in entries:
                count+=1;check(count<=64)
                path=Path(entry.path);protected_package_path(path,os.geteuid())
                phase=strict(read_file(path/'phase.json',65536,os.geteuid()))
                if needs_history and path.name=='failed-'+planner.RUN:
                    self.historical_fresh_chain(path);history=True
                else: check(type(phase) is dict and phase.get('phase') in ('active','rolled_back'))
        check(not needs_history or history)

    def transition_name(self): return "failed-"+self.planner.RUN

    def outcome(self): return dict(original_run_passed=False)

    def report_name(self): return "failed-report.json"

    def archive(self,p,report_raw,terminal_raw,endpoint_raw):
        # Re-evaluate freshness immediately before touching the service. The
        # receipts are operator assertions: this endpoint cannot observe lab KVM.
        current=self.planner.plan(report_raw,terminal_raw,endpoint_raw)
        check({k:v for k,v in current.items() if k!='created_at'}=={k:v for k,v in p.items() if k!='created_at'})
        unit=self.unit_and_binary(p)
        key=read_credential(self.path(self.credential),self.uid)
        runtime=self.runtime();endpoint=p['endpoint']
        check(runtime['active'] and runtime['pid']==endpoint['service_pid'] and int(runtime['start_ticks'])==endpoint['service_start_ticks'])
        check(runtime['binary_path']==self.binary and runtime['binary_sha256']==self.planner.ENDPOINT_BINARY)
        self.cgroup_identity()
        parent=self.service_parent()
        state=self.authenticated_state(self.path(STATE),key)
        check(state['journal_sha256']==endpoint['journal_sha256'] and state['sequence']==endpoint['sequence'])
        transition=self.path(TRANSITIONS)/self.transition_name()
        check(not os.path.lexists(transition))
        self.no_pending_transition(transition.parent)
        preflight_root_directory(transition.parent,0o700)
        ensure_root_directory(transition.parent,0o700)
        check(transition.parent.stat().st_dev==self.path(STATE).stat().st_dev)
        transition.mkdir(mode=0o700);sync_directory(transition.parent)
        baseline=dict(state=state,runtime=runtime,machine_id=endpoint['machine_id'],original_service_parent=parent)
        for name,raw in (('plan.json',json_bytes(p)),('baseline.json',json_bytes(baseline)),('old.service',unit),(self.report_name(),report_raw),('terminal.json',terminal_raw),('endpoint.json',endpoint_raw)):
            write_new(transition/name,raw)
        self.phase(transition,dict(phase='prepared',old_run_id=self.planner.RUN))
        self.control('stop')
        self.stopped()
        # Hold the actual Go journal ownership lock through archival. A writer
        # outside the verified service cgroup must also fail this nonblocking lock.
        owner_lock=os.open(self.path(STATE)/'owner.lock',os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK)
        try:
            lock_info=os.fstat(owner_lock)
            check(stat.S_ISREG(lock_info.st_mode) and lock_info.st_uid==self.uid and lock_info.st_gid==self.gid and lock_info.st_nlink==1 and stat.S_IMODE(lock_info.st_mode)==0o600)
            check((lock_info.st_dev,lock_info.st_ino)==(state['lock_device'],state['lock_inode']))
            fcntl.flock(owner_lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            check(self.unit_and_binary(p)==unit)
            stopped_key=read_credential(self.path(self.credential),self.uid)
            check(stopped_key==key and self.authenticated_state(self.path(STATE),stopped_key)==state)
            self.phase(transition,dict(phase='stopped',old_run_id=self.planner.RUN))
            self.harden_service_parent(parent)
            check(self.authenticated_state(self.path(STATE),key)==state and read_credential(self.path(self.credential),self.uid)==key)
            self.phase(transition,dict(phase='parent_hardened',old_run_id=self.planner.RUN,original_service_parent=parent))
            os.rename(self.path(STATE),transition/'old-state')
            sync_directory(self.path(STATE).parent);sync_directory(transition)
            write_new(transition/'old.credential',key)
            check(read_credential(transition/'old.credential',os.geteuid())==key)
            check(read_credential(self.path(self.credential),self.uid)==key)
            check(self.authenticated_state(transition/'old-state',key)==state)
            check(not os.path.lexists(self.path(STATE)))
            self.stopped()
            # This phase is the durable authorization boundary for a future,
            # separately reviewed fresh-identity preparation operation.
            receipt=dict(version=1,phase='archived',old_run_id=self.planner.RUN,
                **self.outcome(),report_sha256=self.planner.REPORT_SHA,
                terminal_evidence_sha256=digest(terminal_raw),endpoint_evidence_sha256=digest(endpoint_raw),
                journal_sha256=state['journal_sha256'],sequence=state['sequence'],
                archive_identity_preserved=True,original_credential_preserved=True,
                endpoint_stopped=True,new_run_id=None,credential_generated=False)
            self.phase(transition,receipt)
            return receipt
        finally:os.close(owner_lock)



def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('report','terminal-evidence','endpoint-observation'):parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--expected-machine-id',required=True)
    parser.add_argument('--expected-unit-sha256',required=True)
    parser.add_argument('--profile',choices=('e604','741'),default='e604')
    args=parser.parse_args()
    selected=planner
    if args.profile=='741':
        import plan_network741_witness_retirement as selected
    check(os.geteuid()==0 and sys.platform=='linux')
    inputs=(planner.private_input(args.report,32<<20),planner.private_input(args.terminal_evidence,65536),planner.private_input(args.endpoint_observation,65536))
    # archive() re-evaluates freshness immediately before service mutation.
    p=selected.plan(*inputs)
    check(p['endpoint']['machine_id']==args.expected_machine_id and p['endpoint']['unit_sha256']==args.expected_unit_sha256)
    lock=os.open('/run/lock/ac-net-fixture-transition.lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
    try:
        info=os.fstat(lock);check(stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o600)
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        host=FailedArchiveHost();host.planner=selected
        result=host.archive(p,*inputs)
        print(json_bytes(result).decode(),end='')
    finally:os.close(lock)

if __name__=='__main__':
    try:main()
    except Exception:
        print('{"archived":false,"automatic_retry":false,"error":"failed_witness_archive_rejected"}')
        raise SystemExit(1)
