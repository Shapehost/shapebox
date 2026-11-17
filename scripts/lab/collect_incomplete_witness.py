#!/usr/bin/env python3
"""Fresh local controller absence or same-boot guest absence; no runtime mutation."""
import sys
sys.dont_write_bytecode=True
import argparse
from datetime import datetime,timezone
import os
from pathlib import Path
import re
import subprocess
from collect_network_cdc7_terminal import Observer
from network_incomplete_profile import load,require,ABSENCE
from network_endpoint_transition import digest,json_bytes,write_new,sync_directory,protected_package_path
from network_endpoint_rotation import strict


def command_snapshot(raw,profile,own_pid):
    require(type(raw) is bytes and 0<len(raw)<=8<<20)
    rows=[]
    # ps -ww includes complete commands; the original runner lacks recorded start
    # ticks, so a reused PID is conservatively refused, not guessed to be unrelated.
    markers=(profile.RUN,profile.data['original_directory'],
             'checkpoint_network_witness_controller.py','checkpoint_network_two_cycle_launcher.py')
    for line in raw.decode('utf-8',errors='strict').splitlines():
        fields=line.strip().split(None,2);require(len(fields)==3 and fields[0].isdigit() and fields[1].isdigit())
        pid,ppid=int(fields[0]),int(fields[1]);require(pid>0 and ppid>=0)
        require(pid!=profile.data['runner_pid'])
        if pid!=own_pid:require(not any(marker in fields[2] for marker in markers))
        rows.append((pid,ppid,fields[2]))
    require(1<=len(rows)<=16384 and len({r[0] for r in rows})==len(rows))
    return dict(sha256=digest(raw),count=len(rows))


def local_observation(profile,output):
    require(sys.platform=='darwin')
    original=Path(profile.data['original_directory']);values=profile.artifacts(original,original=True)
    boot=subprocess.check_output(['/usr/sbin/sysctl','-n','kern.bootsessionuuid'],timeout=10).decode().strip()
    require(re.fullmatch('[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}',boot) is not None)
    snapshots=[]
    for _ in range(2):
        raw=subprocess.check_output(['/bin/ps','-Aww','-o','pid=,ppid=,command='],timeout=10)
        snapshots.append(command_snapshot(raw,profile,os.getpid()))
    require(subprocess.check_output(['/usr/sbin/sysctl','-n','kern.bootsessionuuid'],timeout=10).decode().strip()==boot)
    profile.artifacts(original,original=True)  # Re-read pins and all missing outputs.
    terminal=dict(version=1,scope='incomplete_controller_terminal_observation',profile_sha256=profile.sha256,run_id=profile.RUN,
        observed_at=datetime.now(timezone.utc).isoformat(),original_artifact_sha256=profile.pins(),original_absent=list(profile.data['absent']),
        collector_sha256=digest(Path(__file__).read_bytes()),process_observation=dict(platform='darwin',boot_session=boot,runner_pid=profile.data['runner_pid'],runner_pid_absent=True,matching_processes_absent=True,snapshots=snapshots,identity_basis='original_pid_plus_full_command_inventory_no_original_start_time'))
    profile.validate_operator(terminal,datetime.now(timezone.utc))
    # New package only. Original directories never gain fabricated failure/acceptance.
    output.mkdir(mode=0o700);artifacts=output/'artifacts';artifacts.mkdir(mode=0o700)
    for name,raw in values.items():write_new(artifacts/name,raw,0o400)
    write_new(output/'operator-terminal.json',json_bytes(terminal),0o400);sync_directory(output)
    return terminal


def guest_observation(profile,directory,operator_raw):
    require(sys.platform=='linux' and os.geteuid()==0)
    operator=strict(operator_raw);profile.validate_operator(operator,datetime.now(timezone.utc))
    values=profile.artifacts(directory);raw=values['report.json']
    details=Observer(selected=profile).observe(strict(raw))
    flags={k:True for k in ABSENCE}
    flags.update(source_bound_collector_sha256=digest(Path(__file__).read_bytes()),observer_sha256=digest(Path(__file__).with_name('collect_network_cdc7_terminal.py').read_bytes()),observation_sha256=digest(json_bytes(details)))
    terminal=dict(version=2,scope=profile.SCOPE,profile_sha256=profile.sha256,**profile.OUTCOME,run_id=profile.RUN,report_sha256=profile.REPORT_SHA,vm_uuid=profile.VM,vm_boot_id=profile.BOOT,observed_at=datetime.now(timezone.utc).isoformat(),artifact_sha256=profile.pins(),typed_cleanup=profile.cleanup(raw),current_absence=flags,operator_terminal=operator)
    profile.validate_terminal(raw,terminal,datetime.now(timezone.utc))
    return terminal,details


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('location',choices=('operator','guest'));p.add_argument('--profile',choices=('7d0',),required=True);p.add_argument('--output',type=Path,required=True)
    p.add_argument('--artifacts',type=Path);p.add_argument('--operator-terminal',type=Path);p.add_argument('--observation-output',type=Path)
    a=p.parse_args();profile=load(a.profile)
    protected_package_path(a.output.parent,os.geteuid());require(not os.path.lexists(a.output))
    if a.location=='operator':
        require(a.artifacts is None and a.operator_terminal is None and a.observation_output is None)
        t=local_observation(profile,a.output)
    else:
        require(a.artifacts is not None and a.operator_terminal is not None and a.observation_output is not None and a.output!=a.observation_output)
        protected_package_path(a.observation_output.parent,os.geteuid());require(not os.path.lexists(a.observation_output))
        t,details=guest_observation(profile,a.artifacts,profile.private_input(a.operator_terminal,65536))
        write_new(a.observation_output,json_bytes(details),0o400);write_new(a.output,json_bytes(t),0o400)
    print(json_bytes(dict(collected=True,runtime_mutation=False,location=a.location,terminal_sha256=digest(json_bytes(t)))).decode())

if __name__=='__main__':main()
