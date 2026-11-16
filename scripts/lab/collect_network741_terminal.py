#!/usr/bin/env python3
"""Read-only, exact same-boot741 terminal collector; writes only new evidence files."""
import sys
sys.dont_write_bytecode=True

import argparse
from datetime import datetime,timezone
import fcntl
import os
from pathlib import Path
import stat
import subprocess
import time
import types
import urllib.parse

import plan_network741_witness_retirement as profile
from plan_failed_network_witness_retirement import private_input,require,digest
from network_endpoint_rotation import strict
from network_endpoint_transition import json_bytes,write_new,protected_package_path,sync_directory

VERIFIER='/opt/agents-cloud-lab/quarantine-a44013c-20261116/quarantine_verify_f708611.py'
VERIFIER_SHA='84c53b9831252655f9826f3a098f8c7fce82aacffa876fb654f8a463540d79ef'
MANIFEST_SHA='564eb8907e6e8f10732b6d773baa3cb404eeeea8f89909a49aa9d3bf498da583'
BASELINE='/var/lib/agents-cloud/recovery-backup-13345-88cv3v8k/pre-quarantine-control-plane.json'
BASELINE_SHA='3f40ebabb02f7139b1a76ebeb5b41d8b022b6e26b70c7d7f16805041b52cf71b'
LAUNCHER_SHA='8712a65e48f64a59a6ffbabcce1939f1e9c3206af213195a841b10f731d24e47'
HANDLE_SHA='652548491aeff51197918dbd2e1d568faa0b76b59fcb66b1a3491ab8206ecfb8'
DB='/opt/agents-cloud-lab/service-split-13345ca8d8d1/database.url'
SQL="""SELECT json_build_object(
'checkpoint',(SELECT json_build_object('id',id,'state',state) FROM machine_checkpoints WHERE id='c27d13fa378facb5ab4788df4e27bc27'),
'checkpoint_reservation',(SELECT json_build_object('disk_mib',disk_mib,'released_at',released_at) FROM machine_checkpoint_reservations WHERE checkpoint_id='c27d13fa378facb5ab4788df4e27bc27'),
'machine_reservations',(SELECT json_agg(json_build_object('machine_id',machine_id,'disk_mib',disk_mib,'compute_released_at',compute_released_at,'released_at',released_at) ORDER BY machine_id) FROM machine_reservations WHERE machine_id IN ('6726b1272d2ddd573d118eb9d694025c','2667fd40e6312c57380c7496e5be1cc0')),
'operations',(SELECT json_agg(json_build_object('id',id,'status',status) ORDER BY id) FROM operations WHERE id IN ('bea9a33c161d237f3b074075e306cdde','b5905750504dce07b44696f970e1f74b')),
'node_generation',(SELECT reported_generation FROM nodes WHERE id='0b38d2d218d95f0aa2280c13c2e2f7a3'));
"""

def pinned(path,sha,bound):
    protected_package_path(path.parent,os.geteuid())
    raw=private_input(path,bound);require(digest(raw)==sha);return raw

def load_verifier():
    path=Path(VERIFIER);protected_package_path(path.parent,os.geteuid())
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        before=os.fstat(fd);require(stat.S_ISREG(before.st_mode) and before.st_uid==0 and before.st_nlink==1 and not before.st_mode&0o022 and 0<before.st_size<=1<<20)
        with os.fdopen(fd,'rb',closefd=False) as stream:raw=stream.read((1<<20)+1)
        after=os.fstat(fd);require(len(raw)==before.st_size and all(getattr(before,k)==getattr(after,k) for k in ('st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns')) and digest(raw)==VERIFIER_SHA)
    finally:os.close(fd)
    module=types.ModuleType('reviewed_741_quarantine_verifier')
    exec(compile(raw,str(path),'exec'),module.__dict__)
    return module

def read_bounded(path,bound):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        with os.fdopen(fd,'rb',closefd=False) as f:raw=f.read(bound+1)
        require(len(raw)<=bound);return raw.decode()
    finally:os.close(fd)

def process_ticks(raw,pid):
    require(len(raw)<=4096 and raw.startswith(str(pid)+' (') and ')' in raw)
    fields=raw.rsplit(')',1)[1].split();require(len(fields)>19 and fields[19].isdigit())
    return int(fields[19])

class Observer:
    def __init__(self,verifier):self.q=verifier;self.host=verifier.Host()
    def cp(self):
        path=Path(DB);self.host.parents(path)
        u=urllib.parse.urlparse(private_input(path,16384).decode().strip())
        require(u.scheme in ('postgres','postgresql') and u.hostname in ('127.0.0.1','localhost') and u.username and u.password and not u.fragment)
        require(urllib.parse.parse_qs(u.query,strict_parsing=True,keep_blank_values=True)=={'search_path':['node_smoke_642d7318df07'],'sslmode':['disable']})
        env={k:v for k,v in os.environ.items() if not k.startswith('PG')};env.update(PGSSLMODE='disable',PGHOST=u.hostname,PGPORT=str(u.port or 5432),PGUSER=urllib.parse.unquote(u.username),PGPASSWORD=urllib.parse.unquote(u.password),PGDATABASE=u.path.lstrip('/'),PGOPTIONS='-c default_transaction_read_only=on -c statement_timeout=10000 -c search_path=node_smoke_642d7318df07',PGCONNECT_TIMEOUT='5')
        result=subprocess.run(['psql','-X','-q','-A','-t','-v','ON_ERROR_STOP=1','-c',SQL],env=env,capture_output=True,timeout=15)
        require(result.returncode==0 and 0<len(result.stdout)<=65536 and len(result.stderr)<=8192)
        return strict(result.stdout)
    def processes(self,owners):
        q=self.q;rows=[];uids={o['prepared']['runtime_uid'] for o in owners}
        expected={o['launched']['process']['pid']:o['launched']['process']['start_ticks'] for o in owners}
        for owner in owners:
            helper=owner['prepared']['helper'];expected[helper['pid']]=helper['start_ticks']
        for pid,ticks in sorted(expected.items()):
            try:actual=process_ticks(read_bounded(self.host.path('/proc')/str(pid)/'stat',4096),pid)
            except FileNotFoundError:actual=None
            require(actual!=ticks);rows.append(dict(pid=pid,expected_start_ticks=ticks,observed_start_ticks=actual,exact_lineage_absent=True))
        scanned=[]
        for path in self.host.path('/proc').iterdir():
            if not path.name.isdigit():continue
            require(len(scanned)<16384)
            try:
                status=read_bounded(path/'status',16384)
                uidline=[x for x in status.splitlines() if x.startswith('Uid:')];require(len(uidline)==1)
                values=[int(x) for x in uidline[0].split()[1:]];require(len(values)==4 and not uids.intersection(values))
                try:exe=os.readlink(path/'exe')
                except FileNotFoundError:exe=''
            except FileNotFoundError:continue
            name=Path(exe).name.removesuffix(' (deleted)')
            require(not exe.startswith('/opt/agents-cloud-services/') and not any(name==x or name.startswith(x+'-') for x in ('firecracker','jailer','node-agent','control-plane','privileged-helper','vmctl')))
            scanned.append(dict(pid=int(path.name),uids=values,executable=exe))
        require(scanned)
        return dict(exact_lineages=rows,runtime_uids=sorted(uids),scanned_processes=len(scanned),inventory_sha256=digest(json_bytes(sorted(scanned,key=lambda r:r['pid']))),owned_processes_absent=True)
    def resources(self,owners):
        q=self.q;operations=[o['operation_id'] for o in owners]+[profile.RESUME]
        expected={o['operation_id']:o['prepared']['cgroup'] for o in owners}
        groups={op:[] for op in operations};count=0
        root=self.host.path('/sys/fs/cgroup');st=root.lstat()
        require(stat.S_ISDIR(st.st_mode) and all(p['device']==st.st_dev for p in expected.values()))
        read_bounded(root/'cgroup.controllers',4096)
        for directory,dirs,files in os.walk(root,followlinks=False):
            count+=1;require(count<=16384)
            path=Path(directory)
            require(not any((path/d).is_symlink() for d in dirs))
            st=path.lstat();require(stat.S_ISDIR(st.st_mode))
            matches=[op for op in operations if op in str(path) or (op in expected and dict(device=st.st_dev,inode=st.st_ino)==expected[op])]
            for op in matches:
                st=path.lstat();require(stat.S_ISDIR(st.st_mode))
                events=read_bounded(path/'cgroup.events',4096);procs=read_bounded(path/'cgroup.procs',65536)
                require('populated 0' in events.splitlines() and not procs.strip())
                if op in path.name and op in expected:require(dict(device=st.st_dev,inode=st.st_ino)==expected[op])
                groups[op].append(dict(path=str(path),device=st.st_dev,inode=st.st_ino,events=events,procs=procs))
        namespaces={}
        for op in operations:
            path='/run/netns/ac-persistent-'+op;require(not os.path.lexists(self.host.path(path)));namespaces[op]=dict(path=path,absent=True)
        return dict(cgroup_scan_directories=count,groups=groups,namespaces=namespaces)
    def ownership(self,owners):
        result=[]
        for owner in owners:
            directory=self.host.path(self.q.ROOT+'/fleet/'+owner['operation_id']+'/persistent-ownership')
            self.host.parents(directory/'placeholder')
            hashes={}
            for kind in ('prepared','launched'):
                raw=private_input(directory/(owner['operation_id']+'.'+kind+'.json'),16384)
                require(strict(raw)==owner[kind]);hashes[kind+'_file_sha256']=digest(raw)
            result.append(dict(operation_id=owner['operation_id'],**hashes))
        return result
    def retirement(self):
        q=self.q
        for suffix in ('.prepared.json','.launched.json'):
            require(not os.path.lexists(Path(q.SOURCE)/'persistent-ownership'/(profile.RESUME+suffix)))
        path=Path(q.SOURCE+'/persistent-checkpoints/'+profile.RESUME+'.resume-retired.json')
        raw=private_input(path,65536);require(digest(raw)=='4114b3a0b921e4e30d9db7733e977acfdf355887b74f7c732d82ed3d8fca2600')
        owner=strict(private_input(Path(q.SOURCE+'/checkpoint-artifacts/'+profile.CHECKPOINT+'.ownership.json'),65536))
        require(owner['phase']=='resume_retryable' and owner['version']==2 and owner['revision']==3 and len(owner['retired_attempts'])==1)
        attempt=owner['retired_attempts'][0]
        require(attempt['resume']['operation_id']==profile.RESUME and attempt['resume']['command_sha256']==profile.RESUME_COMMAND and attempt['receipt_sha256']==q.RETIREMENT_RECEIPT)
        return dict(receipt_file_sha256=digest(raw),retired_receipt_sha256=attempt['receipt_sha256'],ownership=owner)


def collect(observer,report_raw,launcher_raw,handle_raw,baseline_raw,manifest_raw,clock=time.monotonic):
    began=clock();started=datetime.now(timezone.utc);q=observer.q;host=observer.host
    require(digest(report_raw)==profile.REPORT_SHA and digest(launcher_raw)==LAUNCHER_SHA and digest(handle_raw)==HANDLE_SHA and digest(baseline_raw)==BASELINE_SHA and digest(manifest_raw)==MANIFEST_SHA)
    report,launcher,handle,baseline,manifest=map(strict,(report_raw,launcher_raw,handle_raw,baseline_raw,manifest_raw))
    require(report['id']==profile.REPORT and report['passed'] is False and report['retained_for_recovery'] is True and report['cleanup_verified'] is False)
    require(report['linux_product_candidate']['checkpoint_network']['run_id']==profile.RUN)
    require(launcher==dict(guest_error_type='RuntimeError',exited=True,exitcode=1,signal=None,out_truncated=False,err_truncated=False))
    require(handle['pid']==profile.QGA and handle['vm']=='agents-cloud-m0-01' and handle['uuid']==profile.VM)
    owners=report['linux_product_candidate']['runtime_ownership']
    require(len(owners)==2 and {o['operation_id'] for o in owners}==set(q.OPERATIONS[:2]))
    for o in owners:
        require(o['prepared']['boot_id']==q.BOOT and o['launched']['operation_id']==o['operation_id'] and o['prepared']['operation_id']==o['operation_id'])
        require(o['launched']['process']['start_ticks']==q.ORIGINAL_PROCESSES[o['launched']['process']['pid']])
    host.target();quarantine=host.verify(manifest)
    require(quarantine['verified'] is True and quarantine['manifest_sha256']==MANIFEST_SHA and quarantine['no_mutation_performed'] is True)
    cp=observer.cp();require(cp==baseline)
    ownership=observer.ownership(owners);processes=observer.processes(owners);resources=observer.resources(owners);retirement=observer.retirement();units=host.units(masked=True)
    host.target();processes_after=observer.processes(owners);resources_after=observer.resources(owners)
    require(resources_after==resources and observer.ownership(owners)==ownership and observer.cp()==baseline and host.units(masked=True)==units and clock()-began<=300)
    observed=started.isoformat()
    details=dict(version=1,scope='network741_readonly_terminal_observation',observed_at=observed,completed_at=datetime.now(timezone.utc).isoformat(),vm_uuid=q.VM,boot_id=q.BOOT,report_sha256=profile.REPORT_SHA,launcher_terminal_sha256=LAUNCHER_SHA,launcher_handle_sha256=HANDLE_SHA,launcher_terminal=launcher,launcher_handle=handle,quarantine=quarantine,quarantine_manifest_sha256=MANIFEST_SHA,control_plane_baseline_sha256=BASELINE_SHA,control_plane=cp,ownership_files=ownership,original_ownership=owners,processes_before=processes,processes_after=processes_after,resources=resources,retirement=retirement,units=units,no_runtime_mutation=True)
    observation_sha=digest(json_bytes(details))
    terminal=dict(version=1,scope='failed_network_clients_terminal',report_sha256=profile.REPORT_SHA,run_id=profile.RUN,vm_uuid=q.VM,vm_boot_id=q.BOOT,observed_at=observed,controller_qga_pid=profile.QGA,controller_exited=True,installation_plan_sha256=report['plan_sha256'],retired_runtime_root=q.ROOT,services=[dict(name=name,retired_installation_unbound=True,retired_processes_absent=True) for name in q.UNITS],checkpoints_quarantined_or_absent=True,owners=[dict(operation_id=o['operation_id'],pid=o['launched']['process']['pid'],start_ticks=o['launched']['process']['start_ticks'],exact_vmm_absent=True,owned_cgroup_empty=True,client_contained_in_vmm=True) for o in owners],retained_source_containment=dict(checkpoint_id=profile.CHECKPOINT,manifest_sha256=profile.MANIFEST,mechanism='quarantined_installation',restart_unavailable=True,source_files_preserved=True,holds_preserved=True,observation_sha256=observation_sha),partial_resume=dict(operation_id=profile.RESUME,command_sha256=profile.RESUME_COMMAND,exact_process_lineage_absent=True,owned_cgroup_empty=True,namespace_absent=True,retired_receipt_sha256=retirement['retired_receipt_sha256']),recovery_services_stopped=True,recovery_observation_sha256=observation_sha)
    profile.validate_terminal(report,terminal)
    return terminal,details


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('report','launcher-terminal','launcher-handle','output','observation-output'):parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args();require(os.geteuid()==0 and sys.platform=='linux')
    require(args.output!=args.observation_output)
    for p in (args.output,args.observation_output):protected_package_path(p.parent,0);require(not os.path.lexists(p))
    q=load_verifier();host=Observer(q);host.host.target()
    inputs=[pinned(args.report,profile.REPORT_SHA,32<<20),pinned(args.launcher_terminal,LAUNCHER_SHA,65536),pinned(args.launcher_handle,HANDLE_SHA,65536),pinned(Path(BASELINE),BASELINE_SHA,65536),pinned(Path(q.JOURNAL)/'manifest.json',MANIFEST_SHA,1<<20)]
    fd=os.open('/run/lock/ac13345-execution-quarantine.lock',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        st=os.fstat(fd);require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and stat.S_IMODE(st.st_mode)==0o600)
        fcntl.flock(fd,fcntl.LOCK_SH|fcntl.LOCK_NB)
        terminal,details=collect(host,*inputs)
        write_new(args.observation_output,json_bytes(details),0o400);sync_directory(args.observation_output.parent)
        write_new(args.output,json_bytes(terminal),0o400);sync_directory(args.output.parent)
        print(json_bytes(dict(collected=True,terminal_sha256=digest(json_bytes(terminal)),observation_sha256=digest(json_bytes(details)),runtime_mutation=False)).decode().strip())
    finally:os.close(fd)

if __name__=='__main__':
    try:main()
    except Exception:
        print('{"collected":false,"runtime_mutation":false,"error":"network741_terminal_observation_refused"}')
        raise SystemExit(1)
