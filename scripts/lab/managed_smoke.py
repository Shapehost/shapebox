"""Owned runtime fixture for the installed-helper lab test; never a host installer."""
import hashlib,json,os,secrets,shutil,subprocess,time
from pathlib import Path
from boot_smoke import BUSYBOX_SHA,PINS,RUNTIME
from local_helper_smoke import require

def digest(path):
    with open(path,'rb') as stream:return hashlib.file_digest(stream,'sha256').hexdigest()

class ManagedSmoke:
    def __init__(self,ident,guest):
        self.root=Path('/var/lib/agents-cloud/runs')/('managed-'+ident)
        self.cgroup=Path('/sys/fs/cgroup/agents-cloud-helper-smoke')
        self.owned=False;self.cg_owned=False
        self.guest=guest
    def prepare(self):
        require(not self.root.exists() and not self.cgroup.exists(),'Runtime fixture already exists')
        require(shutil.disk_usage(self.root.parent).free>4*1024**3,'Insufficient runtime space')
        require(digest('/usr/bin/busybox')==BUSYBOX_SHA,'BusyBox pin mismatch')
        self.root.mkdir(mode=0o700);self.owned=True
        self.cgroup.mkdir();self.cg_owned=True
        (self.cgroup/'cgroup.subtree_control').write_text('+cpu +memory +pids')
        tree=self.root/'tree'
        for name in ['bin','dev','proc','sys','data','etc']:(tree/name).mkdir(parents=True)
        shutil.copyfile('/usr/bin/busybox',tree/'bin/busybox');(tree/'bin/busybox').chmod(0o755)
        for name in ['sh','mount','sleep']:(tree/'bin'/name).symlink_to('busybox')
        shutil.copyfile(self.guest,tree/'bin/guest-agent');(tree/'bin/guest-agent').chmod(0o755)
        (tree/'init').write_text('#!/bin/sh\nset -eu\nexport PATH=/bin\nmount -t proc proc /proc\nmount -t sysfs sysfs /sys\nmount /dev/vdb /data\n/bin/guest-agent --port=1024 &\nsleep 300\n');(tree/'init').chmod(0o755)
        for name,size in [('root.ext4',64),('data.ext4',32)]:
            with (self.root/name).open('wb') as stream:stream.truncate(size*1024**2)
            args=['mkfs.ext4','-q','-F']+(['-d',str(tree)] if name=='root.ext4' else [])+[str(self.root/name)]
            subprocess.run(args,check=True,timeout=30,capture_output=True)
        for name,pin in PINS.items():
            require(digest(RUNTIME/name)==pin,'Runtime pin mismatch')
            shutil.copyfile(RUNTIME/name,self.root/name);(self.root/name).chmod(0o555)
        workspace=self.root/'runtime';workspace.mkdir(mode=0o700)
        def artifact(path):return {'path':str(path),'sha256':digest(path)}
        kernel=Path('/var/lib/agents-cloud/artifacts/vmlinux-6.1.155')
        require(digest(kernel)=='e20e46d0c36c55c0d1014eb20576171b3f3d922260d9f792017aeff53af3d4f2','Kernel pin mismatch')
        self.profile={'version':1,'workspace':str(workspace),'uid':61001,'gid':61001,'firecracker':artifact(self.root/'firecracker-v1.16.0-x86_64'),'jailer':artifact(self.root/'jailer-v1.16.0-x86_64'),'kernel':artifact(kernel),'rootfs':artifact(self.root/'root.ext4'),'data_disk':artifact(self.root/'data.ext4')}
        path=self.root/'profile.json';path.write_text(json.dumps(self.profile));path.chmod(0o600)
        return str(path)
    def verify(self,binary,as_agent,command):
        endpoint='/run/agents-cloud-helper/helper.sock'
        operation=secrets.token_hex(16)
        first=as_agent(str(binary),'smoke','--helper-socket',endpoint,'--operation-id',operation)
        require(first.returncode==0,'Managed helper smoke failed')
        receipt=json.loads(first.stdout)
        require(receipt['receipt']['success'] and receipt['receipt']['evidence']['cleanup_verified'] and not receipt['ready'],'Managed smoke did not clean or overstated readiness')
        replay=as_agent(str(binary),'smoke','--helper-socket',endpoint,'--operation-id',operation)
        require(replay.returncode==0 and json.loads(replay.stdout)==receipt,'Managed receipt replay changed')
        canceled=secrets.token_hex(16)
        def drop():os.setgroups([61002]);os.setgid(61002);os.setuid(61002)
        client=subprocess.Popen([str(binary),'smoke','--helper-socket',endpoint,'--operation-id',canceled],stdout=subprocess.PIPE,stderr=subprocess.PIPE,preexec_fn=drop,env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C"})
        try:
            deadline=time.monotonic()+15
            while not (self.cgroup/canceled/'cgroup.procs').exists():
                require(client.poll() is None and time.monotonic()<deadline,'No active runtime for service-stop test');time.sleep(.01)
            command('systemctl','stop','agents-cloud-helper.service')
            client.communicate(timeout=10)
        finally:
            if client.poll() is None:client.terminate();client.communicate(timeout=5)
        canceled_receipt=json.loads((self.root/'runtime/operations'/(canceled+'.receipt.json')).read_text())
        require(not canceled_receipt['success'] and canceled_receipt['evidence']['cleanup_verified'],'Service stop lost runtime cleanup')
        command('systemctl','start','agents-cloud-helper.service')
        deadline=time.monotonic()+10
        while not Path(endpoint).exists():require(time.monotonic()<deadline,'Helper restart socket missing');time.sleep(.05)
        failed=as_agent(str(binary),'smoke','--helper-socket',endpoint,'--operation-id',canceled)
        require(failed.returncode!=0 and json.loads(failed.stdout)['receipt']==canceled_receipt,'Failed receipt not replayed after service restart')
        return {'success':receipt,'canceled':canceled_receipt,'service_stop_cleanup_verified':True,'restart_replay_verified':True,'profile':self.profile,'guest_agent_sha256':digest(self.guest),'fixture_sha256':digest(__file__)}
    def cleanup(self,report):
        if not self.owned:return
        operations=self.root/'runtime/operations'
        if operations.exists():shutil.copytree(operations,report/'runtime-operations')
        runs=self.root/'runtime/runs'
        require(not runs.exists() or not list(runs.iterdir()),'Runtime ownership unresolved; retaining fixture')
        if self.cg_owned:self.cgroup.rmdir()
        shutil.rmtree(self.root)
