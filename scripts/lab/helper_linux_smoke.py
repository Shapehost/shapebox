#!/usr/bin/env python3
"""Validate the Go helper-owned jailed lifecycle only in the isolated M0 VM."""
import hashlib,json,os,secrets,shutil,socket,subprocess,time
from pathlib import Path
from local_helper_smoke import drop,require
from boot_smoke import BUSYBOX_SHA,PINS
BASE=Path('/var/lib/agents-cloud')
RUNTIME=Path('/opt/agents-cloud-lab/release-v1.16.0-x86_64')
BIN=Path('/opt/agents-cloud-lab/local-helper-bin/node-agent')
GUEST=Path('/opt/agents-cloud-lab/local-helper-bin/guest-agent')
def digest(p):
    with open(p,'rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def main():
    require(os.geteuid()==0 and socket.gethostname()=='agents-cloud-m0-01','Wrong lab target')
    require(shutil.disk_usage(BASE).free>4*1024**3,'Insufficient lab space')
    require(digest('/usr/bin/busybox')==BUSYBOX_SHA,'BusyBox pin mismatch')
    ident='helper-linux-'+secrets.token_hex(6)
    work=BASE/'runs'/ident; work.mkdir(mode=0o700)
    public=Path('/opt')/ident;public.mkdir(mode=0o750);os.chown(public,0,65534)
    report=BASE/'reports'/ident;report.mkdir(mode=0o700)
    cg=Path('/sys/fs/cgroup/agents-cloud-helper-smoke')
    result={'id':ident,'passed':False,'ready':False,'harness_sha256':digest(__file__),'binary_sha256':digest(BIN),'guest_agent_sha256':digest(GUEST)}
    process=None;log=None;owned_cg=False;started=time.monotonic()
    try:
        require(not cg.exists(),'Reserved cgroup already exists; inspect owner')
        cg.mkdir();owned_cg=True
        (cg/'cgroup.subtree_control').write_text('+cpu +memory +pids')
        binary=public/'node-agent';shutil.copyfile(BIN,binary);binary.chmod(0o555)
        tree=work/'tree'
        for name in ['bin','dev','proc','sys','data','etc']:(tree/name).mkdir(parents=True)
        shutil.copyfile('/usr/bin/busybox',tree/'bin/busybox');(tree/'bin/busybox').chmod(0o755)
        for name in ['sh','mount','sleep']:(tree/'bin'/name).symlink_to('busybox')
        shutil.copyfile(GUEST,tree/'bin/guest-agent');(tree/'bin/guest-agent').chmod(0o755)
        (tree/'init').write_text('#!/bin/sh\nset -eu\nexport PATH=/bin\nmount -t proc proc /proc\nmount -t sysfs sysfs /sys\nmount /dev/vdb /data\n/bin/guest-agent --port=1024 &\nsleep 300\n');(tree/'init').chmod(0o755)
        for name,size in [('root.ext4',64),('data.ext4',32)]:
            target=work/name
            with target.open('wb') as f:f.truncate(size*1024**2)
            args=['mkfs.ext4','-q','-F']+(['-d',str(tree)] if name=='root.ext4' else [])+[str(target)]
            subprocess.run(args,check=True,timeout=30,capture_output=True)
        workspace=work/'runtime';workspace.mkdir(mode=0o700)
        def artifact(p):return {'path':str(p),'sha256':digest(p)}
        for name in PINS:
            shutil.copyfile(RUNTIME/name,work/name);(work/name).chmod(0o555)
        profile={'version':1,'workspace':str(workspace),'uid':61001,'gid':61001,'firecracker':artifact(work/'firecracker-v1.16.0-x86_64'),'jailer':artifact(work/'jailer-v1.16.0-x86_64'),'kernel':artifact(BASE/'artifacts/vmlinux-6.1.155'),'rootfs':artifact(work/'root.ext4'),'data_disk':artifact(work/'data.ext4')}
        require(profile['firecracker']['sha256']==PINS['firecracker-v1.16.0-x86_64'] and profile['jailer']['sha256']==PINS['jailer-v1.16.0-x86_64'],'Runtime pins mismatch')
        require(profile['kernel']['sha256']=='e20e46d0c36c55c0d1014eb20576171b3f3d922260d9f792017aeff53af3d4f2','Kernel pin mismatch')
        def save(path,value):path.write_text(json.dumps(value));path.chmod(0o600)
        save(work/'profile.json',profile)
        save(work/'preflight.json',{'data_dir':str(BASE),'artifacts':[dict(kind='node-agent',**artifact(binary))],'min_memory_bytes':1024**3,'min_disk_bytes':4*1024**3})
        endpoint=public/'helper.sock'
        save(work/'helper.json',{'socket_path':str(endpoint),'allowed_uid':65534,'socket_gid':65534,'preflight_config_file':str(work/'preflight.json'),'smoke_profile_file':str(work/'profile.json')})
        log=(report/'helper.log').open('wb');process=subprocess.Popen([str(binary),'helper','--config',str(work/'helper.json')],stdout=log,stderr=log)
        deadline=time.monotonic()+15
        while not endpoint.exists():
            require(process.poll() is None and time.monotonic()<deadline,'Helper startup failed');time.sleep(.05)
        operation=secrets.token_hex(16)
        def smoke(op):return subprocess.run([str(binary),'smoke','--helper-socket',str(endpoint),'--operation-id',op],capture_output=True,timeout=130,preexec_fn=drop(65534))
        first=smoke(operation)
        result['first_exit']=first.returncode
        if first.stdout:result['first']=json.loads(first.stdout)
        require(first.returncode==0,'Go jailed smoke failed; inspect receipt/journal')
        replay=smoke(operation);require(replay.returncode==0 and json.loads(replay.stdout)==result['first'],'Replay receipt changed')
        result['exact_receipt_replay']=True
        require(not list((workspace/'runs').iterdir()) and not list(cg.glob('*/cgroup.procs')),'Runtime resources remain')
        # Cancel the helper while a second real jailed operation is active.
        canceled=secrets.token_hex(16)
        client=subprocess.Popen([str(binary),'smoke','--helper-socket',str(endpoint),'--operation-id',canceled],stdout=subprocess.PIPE,stderr=subprocess.PIPE,preexec_fn=drop(65534))
        deadline=time.monotonic()+15
        while not (cg/canceled/'cgroup.procs').exists():
            require(client.poll() is None and time.monotonic()<deadline,'No active jailed operation for cancellation');time.sleep(.01)
        process.terminate();require(process.wait(timeout=35)==0,'Active helper shutdown failed')
        client.communicate(timeout=10)
        canceled_receipt=json.loads((workspace/'operations'/(canceled+'.receipt.json')).read_text())
        require(not canceled_receipt['success'] and canceled_receipt['evidence']['cleanup_verified'],'Canceled runtime not durably cleaned')
        process=subprocess.Popen([str(binary),'helper','--config',str(work/'helper.json')],stdout=log,stderr=log)
        deadline=time.monotonic()+15
        while not endpoint.exists():
            require(process.poll() is None and time.monotonic()<deadline,'Helper restart failed');time.sleep(.05)
        failed_replay=smoke(canceled)
        require(failed_replay.returncode!=0 and json.loads(failed_replay.stdout)['receipt']==canceled_receipt,'Clean failed receipt replay changed')
        result['active_shutdown_cleanup_verified']=True
        result['clean_failed_receipt_replay']=canceled_receipt
        # A durable unfinished operation must prevent a fresh launch.
        pending=secrets.token_hex(16)
        receipt=result['first']['receipt']
        save(workspace/'operations'/(pending+'.intent.json'),{'operation_id':pending,'profile_sha256':receipt['profile_sha256'],'started_at':receipt['started_at']})
        process.terminate();require(process.wait(timeout=35)==0,'Helper graceful shutdown failed')
        process=subprocess.Popen([str(binary),'helper','--config',str(work/'helper.json')],stdout=log,stderr=log)
        deadline=time.monotonic()+15
        while not endpoint.exists():
            require(process.poll() is None and time.monotonic()<deadline,'Helper restart failed');time.sleep(.05)
        result['helper_restarted_before_recovery_check']=True
        blocked=smoke(secrets.token_hex(16));require(blocked.returncode!=0 and not list((workspace/'runs').iterdir()),'Incomplete intent did not block launch')
        result['unfinished_intent_blocks_launch']=True
        result['profile']=profile;result['passed']=True
    except Exception as error:result['error']=str(error)
    finally:
        if process is not None:
            process.terminate()
            try:process.wait(timeout=35)
            except subprocess.TimeoutExpired:process.kill();process.wait(timeout=5)
        if log:log.close()
        # Preserve journals for every attempt; never delete an uncertain runtime.
        runtime=work/'runtime'
        if (runtime/'operations').exists():shutil.copytree(runtime/'operations',report/'operations')
        clean=not (runtime/'runs').exists() or not list((runtime/'runs').iterdir())
        if owned_cg:
            try:cg.rmdir()
            except OSError:clean=False
        if clean:shutil.rmtree(work);shutil.rmtree(public)
        result['cleanup_verified']=clean;result['elapsed_seconds']=round(time.monotonic()-started,6)
        save_report=report/'result.json';save_report.write_text(json.dumps(result,indent=2)+'\n');save_report.chmod(0o600)
        print(json.dumps(result,indent=2))
    return 0 if result['passed'] and result['cleanup_verified'] else 1
if __name__=='__main__':raise SystemExit(main())
