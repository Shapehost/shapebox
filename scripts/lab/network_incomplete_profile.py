"""Reviewed immutable retirement profiles; never caller-supplied configuration."""
from dataclasses import dataclass
from datetime import datetime,timezone
from pathlib import Path
from types import MappingProxyType
import os,pwd
import re
import stat
import plan_failed_network_witness_retirement as legacy
from checkpoint_network_terminal import typed_cleanup
from network_endpoint_rotation import strict
from network_endpoint_transition import digest,json_bytes,protected_package_path

require=legacy.require
ABSENCE=('launcher_pid_absent','all_owned_lineages_absent','owned_cgroups_absent','owned_namespaces_absent','services_absent','install_paths_absent','account_absent')
SCOPE='unaccepted_external_witness_retirement'
EMPTY=digest(b'')


def freeze(value):
    if isinstance(value,dict):return MappingProxyType({k:freeze(v) for k,v in value.items()})
    if isinstance(value,list):return tuple(freeze(v) for v in value)
    return value


def file_bytes(path,size,pin,*,original=False):
    """Exact reviewed size/hash, including explicitly pinned empty logs only."""
    require(path.is_absolute() and type(size) is int and 0<=size<=32<<20)
    if size==0:require(path.suffix=='.log' and pin==EMPTY)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        before=os.fstat(fd)
        mode=stat.S_IMODE(before.st_mode)
        # Original outputs include0644 under their protected0700 parent. Read
        # them without changing historical metadata; staged copies stay private.
        safe_mode=(bool(mode&0o400) and not mode&0o133) if original else mode in (0o400,0o600)
        require(stat.S_ISREG(before.st_mode) and before.st_uid==os.geteuid() and safe_mode and before.st_nlink==1 and before.st_size==size)
        with os.fdopen(fd,'rb',closefd=False) as f:raw=f.read(size+1)
        after=os.fstat(fd)
        require(all(getattr(before,k)==getattr(after,k) for k in ('st_dev','st_ino','st_size','st_uid','st_mode','st_nlink','st_mtime_ns','st_ctime_ns')))
        require(len(raw)==size and digest(raw)==pin)
        return raw
    finally:os.close(fd)


@dataclass(frozen=True)
class Profile:
    data:object
    sha256:str
    SCOPE=SCOPE
    ENDPOINT_BINARY=legacy.ENDPOINT_BINARY
    ENDPOINT_OBSERVATION_SCOPE='unaccepted_endpoint_readonly_observation'
    EXTRA_TERMINAL_FIELDS=frozenset({'current_absence','operator_terminal'})
    private_input=staticmethod(legacy.private_input)
    @property
    def RUN(self):return self.data['run_id']
    @property
    def REPORT(self):return self.data['report_id']
    @property
    def REPORT_SHA(self):return self.data['report_sha256']
    @property
    def VM(self):return self.data['vm_uuid']
    @property
    def BOOT(self):return self.data['vm_boot_id']
    @property
    def QGA(self):return self.data['qga_pid']
    @property
    def MIN_SEQUENCE(self):return self.data['minimum_sequence']
    @property
    def ENDPOINT_UNIT(self):return self.data['endpoint_unit_sha256']
    @property
    def OUTCOME(self):return dict(guest_report_passed=True,cleanup_verified=True,external_acceptance_completed=False,controller_outcome=self.data['controller_outcome'])
    def pins(self):return {a['name']:a['sha256'] for a in self.data['artifacts']}
    def original_path(self):
        """The original evidence directory, under the invoking account's home.

        The home comes from the password database, never $HOME from the
        environment. data and sha256 keep the registry form ($HOME/...), so the
        profile digest is the same for every account: operator evidence written
        on the Mac is checked by root in the guest and on the lab host.
        """
        home=Path(pwd.getpwuid(os.geteuid()).pw_dir);rel=self.data['original_directory']
        require(home.is_absolute() and '..' not in home.parts and type(rel) is str and rel.startswith('$HOME/'))
        return home/rel[6:]
    def cleanup(self,raw):
        require(digest(raw)==self.REPORT_SHA)
        value=typed_cleanup(raw,report_id=self.REPORT,count=2,observed_cycles=2)
        require(value['run_id']==self.RUN)
        return value
    def artifacts(self,directory,*,original=False):
        protected_package_path(directory,os.geteuid())
        if original:require(directory==self.original_path())
        else:require({p.name for p in directory.iterdir()}==set(self.pins()))
        values={}
        for a in self.data['artifacts']:
            path=directory/(a['original'] if original else a['name'])
            protected_package_path(path.parent,os.geteuid())
            values[a['name']]=file_bytes(path,a['bytes'],a['sha256'],original=original)
        self.cleanup(values['report.json'])
        require(strict(values['launcher-terminal.json'])==dict(exited=True,exitcode=0,signal=None,out_truncated=False,err_truncated=False))
        handle=strict(values['launcher-handle.json'])
        require(handle['pid']==self.QGA and handle['vm']=='agents-cloud-m0-02' and handle['uuid']==self.VM)
        require(strict(values['controller-run-process.json'])==dict(pid=self.data['runner_pid'],completed=False))
        summary=strict(values['controller-run-stdout.log'].strip())
        require(summary==dict(id=self.REPORT,passed=True,cleanup_verified=True,checkpoint_network_cycles=2))
        if original:self.missing(directory)
        return values
    def missing(self,directory):
        require(directory==self.original_path())
        for name in self.data['absent']:
            path=directory/name;protected_package_path(path.parent,os.geteuid());require(not os.path.lexists(path))
    def validate_operator(self,t,now):
        require(type(t) is dict and set(t)=={'version','scope','profile_sha256','run_id','observed_at','original_artifact_sha256','original_absent','process_observation','collector_sha256'})
        require(type(t['version']) is int and t['version']==1 and t['scope']=='incomplete_controller_terminal_observation' and t['profile_sha256']==self.sha256 and t['run_id']==self.RUN)
        legacy.fresh(t['observed_at'],now)
        require(t['original_artifact_sha256']==self.pins() and t['original_absent']==list(self.data['absent']))
        require(t['collector_sha256']==digest(Path(__file__).with_name('collect_incomplete_witness.py').read_bytes()))
        p=t['process_observation']
        require(type(p) is dict and set(p)=={'platform','boot_session','runner_pid','runner_pid_absent','matching_processes_absent','snapshots','identity_basis'})
        require(p['platform']=='darwin' and type(p['boot_session']) is str and re.fullmatch('[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}',p['boot_session']) is not None and type(p['runner_pid']) is int and p['runner_pid']==self.data['runner_pid'])
        require(p['runner_pid_absent'] is True and p['matching_processes_absent'] is True and p['identity_basis']=='original_pid_plus_full_command_inventory_no_original_start_time')
        require(type(p['snapshots']) is list and len(p['snapshots'])==2)
        for r in p['snapshots']:
            require(type(r) is dict and set(r)=={'sha256','count'} and legacy.hexvalue(r['sha256'],64) and type(r['count']) is int and 1<=r['count']<=16384)
    def validate_terminal(self,raw,t,now):
        value=self.cleanup(raw)
        require(type(t) is dict and set(t)=={'version','scope','profile_sha256','run_id','report_sha256','vm_uuid','vm_boot_id','observed_at','artifact_sha256','typed_cleanup','current_absence','operator_terminal',*self.OUTCOME})
        require(type(t['version']) is int and t['version']==2 and t['scope']==self.SCOPE and t['profile_sha256']==self.sha256)
        require(all(type(t[k]) is type(v) and t[k]==v for k,v in self.OUTCOME.items()))
        require(t['run_id']==self.RUN and t['report_sha256']==self.REPORT_SHA and t['vm_uuid']==self.VM and t['vm_boot_id']==self.BOOT)
        require(t['artifact_sha256']==self.pins() and t['typed_cleanup']==value)
        legacy.fresh(t['observed_at'],now);self.validate_operator(t['operator_terminal'],now)
        a=t['current_absence'];require(type(a) is dict and set(a)=={*ABSENCE,'source_bound_collector_sha256','observation_sha256','observer_sha256'})
        require(all(a[k] is True for k in ABSENCE) and legacy.hexvalue(a['observation_sha256'],64))
        require(a['source_bound_collector_sha256']==digest(Path(__file__).with_name('collect_incomplete_witness.py').read_bytes()))
        require(a['observer_sha256']==digest(Path(__file__).with_name('collect_network_cdc7_terminal.py').read_bytes()))
    def continuing_containment(self,raw,old_raw,new_raw):
        old,new=map(strict,(old_raw,new_raw));self.validate_terminal(raw,new,datetime.now(timezone.utc))
        mutable=('observed_at','current_absence','operator_terminal')
        require({k:v for k,v in old.items() if k not in mutable}=={k:v for k,v in new.items() if k not in mutable})
    def plan(self,raw,terminal_raw,endpoint_raw,now=None):
        now=now or datetime.now(timezone.utc);require(len(terminal_raw)<=65536 and len(endpoint_raw)<=65536)
        t,e=map(strict,(terminal_raw,endpoint_raw));self.validate_terminal(raw,t,now);legacy.validate_endpoint(e,self,now)
        return dict(version=2,scope=self.SCOPE,profile_sha256=self.sha256,execution_allowed=False,**self.OUTCOME,old_run_id=self.RUN,new_run_id=None,credential_generated=False,report_sha256=self.REPORT_SHA,terminal_evidence_sha256=digest(terminal_raw),endpoint_evidence_sha256=digest(endpoint_raw),created_at=now.isoformat(),endpoint=e,archive='/var/lib/agents-cloud-endpoint-transitions/unaccepted-'+self.RUN,requires_separate_execution_review=True)


def load(name):
    require(name=='7d0')  # Reviewed registry, never a path or caller-defined profile.
    value=strict(Path(__file__).with_name('network_incomplete_profiles.json').read_bytes())
    require(set(value)=={'7d0'})
    p=value[name]
    require(type(p) is dict and set(p)=={'version','name','run_id','report_id','report_sha256','vm_uuid','vm_boot_id','qga_pid','runner_pid','minimum_sequence','endpoint_unit_sha256','controller_outcome','original_directory','artifacts','absent','predecessor'})
    require(type(p['version']) is int and p['version']==1)
    require(legacy.hexvalue(p['run_id'],32) and legacy.hexvalue(p['report_sha256'],64) and legacy.hexvalue(p['endpoint_unit_sha256'],64))
    require(re.fullmatch('service-split-[0-9a-f]{12}',p['report_id']) is not None)
    require(all(type(p[k]) is int and p[k]>0 for k in ('qga_pid','runner_pid','minimum_sequence')))
    # The registry form only: no account's home enters the profile or its digest (Profile.original_path resolves it).
    rel=p['original_directory'];require(type(rel) is str and re.fullmatch(r'\$HOME(/[A-Za-z0-9._-]+)+',rel) is not None and '..' not in Path(rel).parts)
    require(0<p['minimum_sequence']<=200000)
    require(p['absent']==['controller/acceptance.json','controller/failure.json','controller/clocks-after.json','controller/clock-error.json','controller/clock-final-error.json','controller-exit.json'])
    require(p['name']==name and p['controller_outcome']=='incomplete_no_final_receipt')
    require(len(p['artifacts'])==16 and len({a['name'] for a in p['artifacts']})==16)
    for a in p['artifacts']:
        require(set(a)=={'name','original','bytes','sha256'} and Path(a['name']).name==a['name'] and not Path(a['original']).is_absolute() and '..' not in Path(a['original']).parts)
    require(next(a['sha256'] for a in p['artifacts'] if a['name']=='report.json')==p['report_sha256'])
    return Profile(freeze(p),digest(json_bytes(p)))


if __name__=='__main__':
    legacy.main(load('7d0'))
