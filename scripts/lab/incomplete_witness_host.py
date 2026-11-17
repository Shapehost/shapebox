"""Profile-backed unaccepted retirement; shared archive/activation engine unchanged."""
import os
from pathlib import Path
from activate_fresh_failed_witness import FreshHost
from retire_unaccepted_network_witness import UnacceptedHost
import plan_network_cdc7_retirement as cdc7
from network_incomplete_profile import load
from network_endpoint_transition import TRANSITIONS,check,read_file,read_credential,digest,protected_package_path,make_unit
from network_endpoint_rotation import strict


def predecessor_documents(selected,raw,machine):
    """Pure validation of exact exported bytes, also used by live history reader."""
    prior=selected.data['predecessor'];pins=prior['files_sha256']
    check(set(raw)==set(pins) and all(digest(raw[n])==h for n,h in pins.items()))
    phase,plan,baseline=(strict(raw[n+'.json']) for n in ('phase','plan','baseline'))
    fresh,active=strict(raw['fresh/plan.json']),strict(raw['fresh/phase.json'])
    outcome=dict(scope=cdc7.SCOPE,**cdc7.OUTCOME)
    check(phase['version']==1 and phase['phase']=='archived' and phase['old_run_id']==cdc7.RUN and phase['report_sha256']==cdc7.REPORT_SHA)
    check(all(type(phase[k]) is type(v) and phase[k]==v for k,v in outcome.items()))
    check(all(phase[k] is True for k in ('archive_identity_preserved','original_credential_preserved','endpoint_stopped')))
    check(phase['new_run_id'] is None and phase['credential_generated'] is False and phase['sequence']==1265)
    check(plan['old_run_id']==cdc7.RUN and plan['report_sha256']==cdc7.REPORT_SHA and plan['endpoint']['machine_id']==baseline['machine_id']==machine)
    check(plan['endpoint']['unit_sha256']==digest(raw['old.service'])==cdc7.ENDPOINT_UNIT and plan['endpoint']['binary_sha256']==cdc7.ENDPOINT_BINARY)
    check(baseline['state']['sequence']==phase['sequence'] and baseline['state']['journal_sha256']==phase['journal_sha256'])
    check(phase['terminal_evidence_sha256']==plan['terminal_evidence_sha256'] and phase['endpoint_evidence_sha256']==plan['endpoint_evidence_sha256'])
    check(fresh['version']==1 and fresh['scope']=='fresh_after_unaccepted_external_witness_archive' and fresh['old_run_id']==cdc7.RUN and fresh['new_run_id']==selected.RUN and fresh['machine_id']==machine)
    check(fresh['archive_receipt_sha256']==digest(raw['phase.json'])==prior['archive_phase_sha256'])
    check(fresh['new_unit_sha256']==digest(raw['fresh/new.service'])==selected.ENDPOINT_UNIT==prior['new_unit_sha256'])
    expected=dict(version=1,phase='active',old_run_id=cdc7.RUN,new_run_id=selected.RUN,sequence=0,archive_receipt_sha256=digest(raw['phase.json']),new_unit_sha256=selected.ENDPOINT_UNIT,**outcome,archive_preserved=True)
    check(active==expected and digest(raw['fresh/phase.json'])==prior['fresh_phase_sha256'])
    binary='/usr/local/lib/ac-net-fixture/releases/'+selected.ENDPOINT_BINARY+'/lab-network-endpoint'
    credential='/etc/agents-cloud-network-witness/runs/'+selected.RUN+'/credential'
    check(make_unit(raw['old.service'],selected.RUN,binary,credential)==raw['fresh/new.service'])
    return phase,plan,baseline,fresh


class ProfileHost(FreshHost):
    def __init__(self,*args,profile_name='7d0',**kwargs):
        super().__init__(*args,**kwargs);self.planner=load(profile_name)
    def transition_name(self):return 'unaccepted-'+self.planner.RUN
    def outcome(self):return dict(scope=self.planner.SCOPE,**self.planner.OUTCOME)
    def report_name(self):return 'guest-report.json'
    def fresh_scope(self):return 'fresh_after_unaccepted_external_witness_archive'
    def history(self):
        # Reuse the exact legacy chain reader without requiring aged terminal
        # evidence to masquerade as a fresh lab01/cdc7 observation.
        prior=UnacceptedHost(self.root,self.uid,self.gid)
        prior.prior_chain();parent=self.path(TRANSITIONS)
        allowed=prior.legacy_history(parent)
        allowed|={'failed-'+__import__('plan_network741_witness_retirement').RUN,'failed-'+__import__('plan_failed_network_witness_retirement').RUN}
        directory=parent/prior.transition_name();protected_package_path(directory,os.geteuid())
        check({p.name for p in directory.iterdir()}=={'phase.json','plan.json','baseline.json','old.service','guest-report.json','terminal.json','endpoint.json','old.credential','old-state','fresh'})
        protected_package_path(directory/'fresh',os.geteuid())
        check({p.name for p in (directory/'fresh').iterdir()}=={'phase.json','plan.json','new.service','credential','prepare-containment.json','activate-containment.json'})
        pins=self.planner.data['predecessor']['files_sha256']
        raw={n:read_file(directory/n,65536,os.geteuid()) for n in pins}
        machine=read_file(self.path('/etc/machine-id'),128,0).decode().strip()
        phase,plan,baseline,fresh=predecessor_documents(self.planner,raw,machine)
        for filename,field in (('guest-report.json','report_sha256'),('terminal.json','terminal_evidence_sha256'),('endpoint.json','endpoint_evidence_sha256')):
            check(digest(read_file(directory/filename,32<<20,os.geteuid()))==phase[field])
        key=read_credential(directory/'old.credential',os.geteuid())
        check(key==read_credential(self.path(prior.credential),self.uid))
        check(prior.authenticated_state(directory/'old-state',key)==baseline['state'])
        key=read_credential(directory/'fresh/credential',os.geteuid())
        check(digest(key)==fresh['new_credential_sha256'] and key==read_credential(self.path(self.credential),self.uid))
        allowed.add(directory.name)
        return allowed
    def no_pending_transition(self,parent):
        check(parent==self.path(TRANSITIONS));allowed=self.history()
        entries=list(parent.iterdir());check(len(entries)<=64 and {p.name for p in entries}==allowed)
    def archive_proof(self,expected_machine):
        allowed=self.history()|{self.transition_name()}
        check({p.name for p in self.path(TRANSITIONS).iterdir()}==allowed)
        proof=super().archive_proof(expected_machine)
        check(proof['plan']['scope']==self.planner.SCOPE and proof['plan']['profile_sha256']==self.planner.sha256)
        check(all(type(proof['plan'][k]) is type(v) and proof['plan'][k]==v for k,v in self.planner.OUTCOME.items()))
        return proof
