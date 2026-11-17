#!/usr/bin/env python3
"""Scoped cdc7 archive/prepare/activate using existing locked journal primitives."""
import argparse
import fcntl
import os
from pathlib import Path
import stat
import sys
import plan_network_cdc7_retirement as profile
import plan_network741_witness_retirement as prior
from activate_fresh_failed_witness import FreshHost
from archive_failed_network_witness import FailedArchiveHost
from network_endpoint_rotation import strict
from network_endpoint_transition import (TRANSITIONS,check,read_file,read_credential,digest,
    protected_package_path,json_bytes,make_unit)


def legacy_pins():
    return strict(Path(__file__).with_name('network_cdc7_retirement_pins.json').read_bytes())['legacy_history_sha256']


def legacy_documents(run,raw,machine,expected_phase):
    from network_endpoint_transition import OLD_RUN
    phase,plan,baseline=(strict(raw[name+'.json']) for name in ('phase','plan','baseline'))
    check(phase['phase']==expected_phase)
    check(plan['version']==1 and plan['new_run_id']==run and plan['old_run_id']==OLD_RUN)
    check(baseline['version']==1 and baseline['machine_id']==machine and baseline['plan_sha256']==digest(json_bytes(plan)))
    check(digest(raw['old.service'])==plan['old_unit_sha256'])
    check(baseline['state']['run_id']==OLD_RUN and baseline['state']['sequence']==0 and baseline['state']['max_sequence']==100000)
    if expected_phase=='active':
        check(phase['state']['run_id']==run and phase['state']['sequence']==0 and phase['state']['max_sequence']==200000)
    else:check(expected_phase=='rolled_back' and phase['state']==baseline['state'])
    return phase,baseline


class UnacceptedHost(FreshHost):
    planner=profile
    def transition_name(self):return 'unaccepted-'+self.planner.RUN
    def outcome(self):return dict(scope=profile.SCOPE,**profile.OUTCOME)
    def report_name(self):return 'guest-report.json'
    def fresh_scope(self):return 'fresh_after_unaccepted_external_witness_archive'

    def prior_chain(self):
        # Historical immutable deployment proof only; no claim of fresh lab01
        # containment and no observation or mutation of that VM.
        directory=self.path(TRANSITIONS)/('failed-'+prior.RUN)
        protected_package_path(directory,os.geteuid())
        pins=strict(Path(__file__).with_name('network_cdc7_retirement_pins.json').read_bytes())['prior_sha256']
        names={'archive-phase.json':'phase.json','fresh-phase.json':'fresh/phase.json','new.service':'fresh/new.service'}
        raw={k:read_file(directory/v,65536,os.geteuid()) for k,v in names.items()}
        check(all(digest(raw[k])==pins[k] for k in names))
        phase=strict(raw['archive-phase.json']);active=strict(raw['fresh-phase.json'])
        check(active['new_run_id']==profile.RUN and active['old_run_id']==prior.RUN and active['archive_receipt_sha256']==digest(raw['archive-phase.json']))
        check(active['new_unit_sha256']==profile.ENDPOINT_UNIT and digest(raw['new.service'])==profile.ENDPOINT_UNIT)
        host=FailedArchiveHost(self.root,self.uid,self.gid);host.planner=prior
        key=read_credential(directory/'old.credential',os.geteuid())
        check(key==read_credential(self.path(host.credential),self.uid))
        state=host.authenticated_state(directory/'old-state',key)
        check(state['journal_sha256']==phase['journal_sha256'] and state['sequence']==phase['sequence']==310)
        for filename,field in (('failed-report.json','report_sha256'),('terminal.json','terminal_evidence_sha256'),('endpoint.json','endpoint_evidence_sha256')):
            check(digest(read_file(directory/filename,32<<20,os.geteuid()))==phase[field])
        fresh=strict(read_file(directory/'fresh/plan.json',65536,os.geteuid()))
        check(fresh['old_run_id']==prior.RUN and fresh['new_run_id']==profile.RUN and fresh['archive_receipt_sha256']==digest(raw['archive-phase.json']))
        check(fresh['machine_id']==read_file(self.path('/etc/machine-id'),128,0).decode().strip())
        credential=read_credential(directory/'fresh/credential',os.geteuid())
        check(digest(credential)==fresh['new_credential_sha256'] and credential==read_credential(self.path(self.credential),self.uid))
        check(fresh['new_unit_sha256']==profile.ENDPOINT_UNIT)
        # Validate e604 -> 741 using its existing historical reader as well.
        host.historical_fresh_chain(self.path(TRANSITIONS)/('failed-'+__import__('plan_failed_network_witness_retirement').RUN))

    def legacy_history(self,parent):
        from network_endpoint_transition import Host,OLD_RUN
        pins=legacy_pins()
        active=__import__('plan_failed_network_witness_retirement').RUN
        rolled='68a7787ae9a77155f9b1de5a9e41810f'
        check(set(pins)=={active,rolled})
        observed={}
        machine=read_file(self.path('/etc/machine-id'),128,0).decode().strip()
        for run in (active,rolled):
            directory=parent/run;protected_package_path(directory,os.geteuid())
            check(set(pins[run])=={'phase.json','plan.json','baseline.json','old.service'})
            expected=set(pins[run]) | ({'old-state'} if run==active else set())
            entries=list(directory.iterdir());check(len(entries)==len(expected) and {p.name for p in entries}==expected)
            raw={name:read_file(directory/name,65536,os.geteuid()) for name in pins[run]}
            check(all(digest(raw[name])==pin for name,pin in pins[run].items()))
            phase,baseline=legacy_documents(run,raw,machine,'active' if run==active else 'rolled_back')
            if run==active:
                # Original zero-sequence reader remains narrowly scoped to the
                # exact pinned legacy archive, never the consumed current run.
                check(Host.state(self,directory/'old-state')==baseline['state'])
            observed[run]=(phase,baseline)
        check(observed[active][1]['state']==observed[rolled][1]['state'])
        # The later consumed e604 archive must be the very state/lock that was
        # created by the successful original deployment, not another lineage.
        failed=parent/('failed-'+active)
        key=read_credential(failed/'old.credential',os.geteuid())
        current=self.state_for(failed/'old-state',key)
        old=observed[active][0]['state']
        check(current['run_id']==active)
        check((current['directory_device'],current['directory_inode'],current['lock_device'],current['lock_inode'])==
              (old['state_device'],old['state_inode'],old['lock_device'],old['lock_inode']))
        return {active,rolled}

    def no_pending_transition(self,parent):
        self.prior_chain()
        legacy=self.legacy_history(parent)
        entries=list(parent.iterdir());check(len(entries)<=64)
        allowed={'failed-'+prior.RUN,'failed-'+__import__('plan_failed_network_witness_retirement').RUN} | legacy
        check({p.name for p in entries}==allowed)

    def archive_proof(self,expected_machine):
        self.prior_chain()
        self.legacy_history(self.path(TRANSITIONS))
        proof=super().archive_proof(expected_machine)
        p=proof['plan'];check(p['scope']==profile.SCOPE)
        check(all(type(p[k]) is bool and p[k] is v for k,v in profile.OUTCOME.items()))
        return proof


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=('archive','prepare','activate'))
    p.add_argument('--profile',choices=('cdc7','7d0'),default='cdc7')
    p.add_argument('--report',type=Path);p.add_argument('--endpoint-observation',type=Path)
    p.add_argument('--terminal-evidence',type=Path,required=True)
    p.add_argument('--expected-machine-id',required=True)
    p.add_argument('--expected-new-run-id');p.add_argument('--expected-new-unit-sha256')
    a=p.parse_args();check(os.geteuid()==0 and sys.platform=='linux')
    check(profile.legacy.hexvalue(a.expected_machine_id,32))
    if a.action=='archive':check(a.report is not None and a.endpoint_observation is not None)
    else:check(a.report is None and a.endpoint_observation is None)
    if a.action=='activate':check(profile.legacy.hexvalue(a.expected_new_run_id,32) and profile.legacy.hexvalue(a.expected_new_unit_sha256,64))
    else:check(a.expected_new_run_id is None and a.expected_new_unit_sha256 is None)
    fd=os.open('/run/lock/ac-net-fixture-transition.lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
    try:
        info=os.fstat(fd);check(stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o600)
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if a.profile=='cdc7':host=UnacceptedHost()
        else:
            from incomplete_witness_host import ProfileHost
            host=ProfileHost(profile_name=a.profile)
        selected=host.planner
        terminal=selected.private_input(a.terminal_evidence,65536);host.containment_raw=terminal
        if a.action=='archive':
            report=selected.private_input(a.report,32<<20);endpoint=selected.private_input(a.endpoint_observation,65536)
            plan=selected.plan(report,terminal,endpoint);check(plan['endpoint']['machine_id']==a.expected_machine_id)
            result=host.archive(plan,report,terminal,endpoint)
        elif a.action=='prepare':result=host.prepare(a.expected_machine_id)
        else:result=host.activate(a.expected_machine_id,a.expected_new_run_id,a.expected_new_unit_sha256)
        print(json_bytes(result).decode())
    finally:os.close(fd)

if __name__=='__main__':main()
