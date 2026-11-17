#!/usr/bin/env python3
"""Read-only same-boot cdc7 collector; exclusive evidence output only."""
import sys
sys.dont_write_bytecode=True
import argparse
from datetime import datetime, timezone
import os
from pathlib import Path
import pwd
import stat
import subprocess
import plan_network_cdc7_retirement as profile
from network_endpoint_rotation import strict
from network_endpoint_transition import json_bytes,write_new,protected_package_path,sync_directory
from plan_failed_network_witness_retirement import require,private_input,digest
from collect_network741_terminal import read_bounded,process_ticks


EMPTY_SHA256='e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'


def artifact_input(path,pin):
    # Only this historically pinned log may be empty. All structured evidence
    # continues through the unchanged nonempty private_input reader.
    if path.name!='run-stderr.log' or pin!=EMPTY_SHA256:
        return private_input(path,32<<20)
    require(path.is_absolute())
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        before=os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_uid==os.geteuid() and
                stat.S_IMODE(before.st_mode) in (0o400,0o600) and before.st_nlink==1 and before.st_size==0)
        raw=os.read(fd,1)
        after=os.fstat(fd)
        fields=('st_dev','st_ino','st_mode','st_uid','st_nlink','st_size','st_mtime_ns','st_ctime_ns')
        require(raw==b'' and all(getattr(before,k)==getattr(after,k) for k in fields))
        return raw
    finally:os.close(fd)


def artifacts(directory):
    protected_package_path(directory,os.geteuid())
    expected=profile.pins()
    require(set(p.name for p in directory.iterdir())==set(expected))
    values={}
    for name,pin in expected.items():
        raw=artifact_input(directory/name,pin)
        require(digest(raw)==pin);values[name]=raw
    report=values['report.json'];profile.cleanup(report)
    require(strict(values['failure.json'])==dict(completed=False,error_type='ValueError',command_pid=67316,command_running=False))
    require(strict(values['launcher-terminal.json'])==dict(exited=True,exitcode=0,signal=None,out_truncated=False,err_truncated=False))
    handle=strict(values['launcher-handle.json'])
    require(handle['pid']==profile.QGA and handle['vm']=='agents-cloud-m0-02' and handle['uuid']==profile.VM)
    return report


def owned(report, selected=profile):
    product=report['linux_product_candidate'];owners=product['runtime_ownership']
    operations=set();lineages=set();groups=set();namespaces=set()
    for o in owners:
        require(o['prepared']['boot_id']==selected.BOOT)
        operations.add(o['operation_id'])
        for proc in (o['launched']['process'],o['prepared']['helper']):lineages.add((proc['pid'],proc['start_ticks']))
        groups.add(tuple(o['prepared']['cgroup'][k] for k in ('device','inode')))
        namespaces.add(tuple(o['prepared']['namespace'][k] for k in ('device','inode')))
    for cycle in product['managed_checkpoint']['cycles']:
        r=cycle['resume_runtime'];require(r['host_boot_id']==selected.BOOT)
        operations.add(r['operation_id']);lineages.add((r['pid'],r['start_ticks']))
        groups.add((r['cgroup_device'],r['cgroup_inode']))
    return operations,lineages,groups,namespaces


class Observer:
    def __init__(self,root=Path('/'),selected=profile):self.root=root;self.profile=selected
    def path(self,p):return self.root/p.lstrip('/')
    def observe(self,report):
        require(read_bounded(self.path('/sys/class/dmi/id/product_uuid'),128).strip().lower()==self.profile.VM)
        require(read_bounded(self.path('/etc/hostname'),128).strip()=='agents-cloud-m0-02')
        require(read_bounded(self.path('/proc/sys/kernel/random/boot_id'),128).strip()==self.profile.BOOT)
        require(not os.path.lexists(self.path('/proc/'+str(self.profile.QGA))))
        operations,lineages,groups,namespaces=owned(report,self.profile)
        for pid,ticks in lineages:
            try:actual=process_ticks(read_bounded(self.path('/proc/'+str(pid)+'/stat'),4096),pid)
            except FileNotFoundError:continue
            require(actual!=ticks)
        processes=[]
        for path in self.path('/proc').iterdir():
            if not path.name.isdigit():continue
            require(len(processes)<16384)
            try:
                status=read_bounded(path/'status',16384)
                uid=[x for x in status.splitlines() if x.startswith('Uid:')]
                require(len(uid)==1);uids=list(map(int,uid[0].split()[1:]));require(len(uids)==4)
                require(not {61002,200000,200001}.intersection(uids))
                try:exe=os.readlink(path/'exe')
                except FileNotFoundError:exe=''
            except FileNotFoundError:continue
            name=Path(exe).name.removesuffix(' (deleted)')
            require(not exe.startswith('/opt/agents-cloud-services/') and not any(name==x or name.startswith(x+'-') for x in ('firecracker','jailer','node-agent','control-plane','privileged-helper','vmctl')))
            processes.append((int(path.name),uids,exe))
        require(processes)
        count=0
        for directory,dirs,files in os.walk(self.path('/sys/fs/cgroup'),followlinks=False):
            count+=1;require(count<=16384)
            path=Path(directory);require(not any((path/d).is_symlink() for d in dirs));info=path.lstat()
            require((info.st_dev,info.st_ino) not in groups and not any(op in str(path) for op in operations))
        require(count>0)
        net=self.path('/run/netns')
        if net.exists():
            entries=list(net.iterdir());require(len(entries)<=1024)
            for path in entries:
                info=path.lstat();require(not stat.S_ISLNK(info.st_mode))
                require((info.st_dev,info.st_ino) not in namespaces and not any(op in path.name for op in operations))
        paths=['/opt/agents-cloud-services','/etc/agents-cloud-services','/var/lib/agents-cloud/service-agent','/var/lib/agents-cloud/service-install','/var/lib/agents-cloud/runs/managed-'+self.profile.REPORT,'/opt/agents-cloud-lab/'+self.profile.REPORT]
        require(all(not os.path.lexists(self.path(p)) for p in paths))
        try:pwd.getpwuid(61002)
        except KeyError:pass
        else:raise ValueError('Owned account remains')
        units={}
        for unit in ('agents-cloud-node.service','agents-cloud-helper.service'):
            r=subprocess.run(['systemctl','show',unit,'--property=LoadState,ActiveState,MainPID'],capture_output=True,timeout=10)
            require(r.returncode==0 and len(r.stdout)<=4096 and len(r.stderr)<=4096)
            value=dict(line.split('=',1) for line in r.stdout.decode().splitlines())
            require(value==dict(LoadState='not-found',ActiveState='inactive',MainPID='0'));units[unit]=value
        require(read_bounded(self.path('/proc/sys/kernel/random/boot_id'),128).strip()==self.profile.BOOT)
        return dict(lineages=sorted(lineages),operations=sorted(operations),process_inventory_sha256=digest(json_bytes(sorted(processes))),scanned_processes=len(processes),scanned_cgroups=count,absent_paths=paths,units=units)


def collect(directory,observer):
    raw=artifacts(directory);details=observer.observe(strict(raw))
    flags={k:True for k in ('launcher_pid_absent','all_owned_lineages_absent','owned_cgroups_absent','owned_namespaces_absent','services_absent','install_paths_absent','account_absent')}
    flags.update(source_bound_collector_sha256=digest(Path(__file__).read_bytes()),observation_sha256=digest(json_bytes(details)))
    terminal=dict(version=1,scope=profile.SCOPE,**profile.OUTCOME,run_id=profile.RUN,report_sha256=profile.REPORT_SHA,vm_uuid=profile.VM,vm_boot_id=profile.BOOT,observed_at=datetime.now(timezone.utc).isoformat(),artifact_sha256=profile.pins(),typed_cleanup=profile.cleanup(raw),current_absence=flags)
    profile.validate_terminal(raw,terminal,datetime.now(timezone.utc))
    return terminal,details


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('artifacts','output','observation-output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();require(os.geteuid()==0 and sys.platform=='linux' and a.output!=a.observation_output)
    for path in (a.output,a.observation_output):protected_package_path(path.parent,0);require(not os.path.lexists(path))
    terminal,details=collect(a.artifacts,Observer())
    for path,value in ((a.observation_output,details),(a.output,terminal)):
        write_new(path,json_bytes(value),0o400);sync_directory(path.parent)
    print(json_bytes(dict(collected=True,runtime_mutation=False,terminal_sha256=digest(json_bytes(terminal)))).decode())

if __name__=='__main__':main()
