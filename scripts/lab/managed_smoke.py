"""Owned runtime fixture for the installed-helper lab test; never a host installer."""
import hashlib,json,os,secrets,shutil,stat,subprocess,time
from pathlib import Path
from boot_smoke import BUSYBOX_SHA,PINS,RUNTIME
from local_helper_smoke import require

def digest(path):
    with open(path,'rb') as stream:return hashlib.file_digest(stream,'sha256').hexdigest()

def network_state():
    def query(*args):return json.loads(subprocess.check_output(args,text=True,timeout=10))
    def normalize(value):
        if isinstance(value,dict):return {k:normalize(v) for k,v in value.items() if k not in ['metainfo','packets','bytes','handle','expires']}
        if isinstance(value,list):return [normalize(v) for v in value if not(isinstance(v,dict) and 'metainfo' in v)]
        return value
    links=query('ip','-j','address','show')
    return {'interfaces':[{'ifindex':l['ifindex'],'ifname':l['ifname'],'address':l.get('address'),'addresses':[{k:a.get(k) for k in ['family','local','prefixlen']} for a in l.get('addr_info',[])]} for l in links],
            'routes':normalize(query('ip','-j','route','show','table','all')),
            'firewall':normalize(query('nft','-j','list','ruleset')),
            'forwarding':Path('/proc/sys/net/ipv4/ip_forward').read_text().strip()}

class ManagedSmoke:
    def __init__(self,ident,guest,restricted_network=False):
        self.restricted_network=restricted_network
        self.evidence={}
        self.network_before=network_state() if restricted_network else None
        self.root=Path('/var/lib/agents-cloud/runs')/('managed-'+ident)
        self.cgroup_root=Path('/sys/fs/cgroup/system.slice/shapebox-helper.service')
        self.cgroup=self.cgroup_root/'smoke'
        self.owned=False;self.cg_owned=False
        self.guest=guest
    def root_identity(self):
        info = self.root.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0 and
                stat.S_IMODE(info.st_mode) == 0o700 and self.root.resolve(strict=True) == self.root,
                'Unsafe managed runtime root')
        return info.st_dev, info.st_ino

    def prepare(self):
        require(not self.root.exists(),'Runtime fixture already exists')
        require(shutil.disk_usage(self.root.parent).free>4*1024**3,'Insufficient runtime space')
        require(digest('/usr/bin/busybox')==BUSYBOX_SHA,'BusyBox pin mismatch')
        self.root.mkdir(mode=0o700)
        self.created_identity = self.root_identity()
        self.owned=True
        tree=self.root/'tree'
        for name in ['bin','dev','proc','sys','data','etc']:(tree/name).mkdir(parents=True)
        shutil.copyfile('/usr/bin/busybox',tree/'bin/busybox');(tree/'bin/busybox').chmod(0o755)
        for name in ['sh','mount','sleep']:(tree/'bin'/name).symlink_to('busybox')
        shutil.copyfile(self.guest,tree/'bin/guest-agent');(tree/'bin/guest-agent').chmod(0o755)
        (tree/'init').write_text('#!/bin/sh\nset -eu\nexport PATH=/bin\nmount -t proc proc /proc\nmount -t sysfs sysfs /sys\nmount /dev/vdb /data\nexec /bin/busybox init\n');(tree/'init').chmod(0o755)
        # A real PID 1 reaps orphaned probe children and never exits on a timer.
        # Run the agent once so a crash remains observable rather than auto-restarted.
        (tree/'etc'/'inittab').write_text('::once:/bin/guest-agent --port=1024\n')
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
        self.profile={'version':1,'cgroup_root':str(self.cgroup_root),'workspace':str(workspace),'uid':61001,'gid':61001,'firecracker':artifact(self.root/'firecracker-v1.16.0-x86_64'),'jailer':artifact(self.root/'jailer-v1.16.0-x86_64'),'kernel':artifact(kernel),'rootfs':artifact(self.root/'root.ext4'),'data_disk':artifact(self.root/'data.ext4')}
        if self.restricted_network:self.profile['restricted_network']=True
        path=self.root/'profile.json';path.write_text(json.dumps(self.profile));path.chmod(0o600)
        return str(path)
    def verify(self,binary,as_agent,command,inspect=False):
        endpoint='/run/shapebox-helper/helper.sock'
        operation=secrets.token_hex(16)
        first=as_agent(str(binary),'smoke','--helper-socket',endpoint,'--operation-id',operation)
        if first.stdout:self.evidence['first']=json.loads(first.stdout)
        require(first.returncode==0,'Managed helper smoke failed')
        receipt=json.loads(first.stdout)
        require(receipt['receipt']['success'] and receipt['receipt']['evidence']['cleanup_verified'] and not receipt['ready'],'Managed smoke did not clean or overstated readiness')
        bound=receipt['receipt']
        generation=bound.get('host_generation',{})
        require(bound['version']==2 and generation.get('version')==1 and generation.get('boot_id')==Path('/proc/sys/kernel/random/boot_id').read_text().strip(),'Smoke generation not bound to current lab boot')
        require(generation.get('helper_sha256')==digest(binary) and generation.get('profile_sha256')==bound['profile_sha256'],'Smoke generation binary/profile mismatch')
        require(len(generation.get('preflight_policy_sha256',''))==64,'Missing bound preflight policy')
        storage=bound['evidence'].get('storage',{})
        require(storage.get('mode')=='xfs_reflink_v1' and storage.get('probe_bytes')==1048576 and all(storage.get(k) for k in ['clone_verified','independent_writes','reopened_verified','root_image_cloned','data_image_cloned','source_images_unchanged']),'Storage qualification incomplete')
        require(bound['evidence'].get('cgroup_limits')=={'memory.max':'805306368','cpu.max':'100000 100000','pids.max':'64'},'Missing effective resource limits')
        if self.restricted_network:
            network=receipt['receipt']['evidence'].get('network',{})
            require(network.get('mode')=='restricted_ipv4_egress' and all(network.get(k) for k in ['dns','http','tcp_443','private_denied','metadata_denied','gateway_denied','other_port_denied','spoofed_ip_denied','spoofed_mac_denied','ipv6_denied']),'Network qualification incomplete')
        replay=as_agent(str(binary),'smoke','--helper-socket',endpoint,'--operation-id',operation)
        require(replay.returncode==0 and json.loads(replay.stdout)==receipt,'Managed receipt replay changed')
        canceled=secrets.token_hex(16)
        def drop():os.setgroups([61002]);os.setgid(61002);os.setuid(61002)
        client=subprocess.Popen([str(binary),'smoke','--helper-socket',endpoint,'--operation-id',canceled],stdout=subprocess.PIPE,stderr=subprocess.PIPE,preexec_fn=drop,env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C"})
        try:
            deadline=time.monotonic()+15
            while not (self.cgroup/canceled/'cgroup.procs').exists():
                require(client.poll() is None and time.monotonic()<deadline,'No active runtime for service-stop test');time.sleep(.01)
            command('systemctl','stop','shapebox-helper.service')
            client.communicate(timeout=10)
        finally:
            if client.poll() is None:client.terminate();client.communicate(timeout=5)
        canceled_receipt=json.loads((self.root/'runtime/operations'/(canceled+'.receipt.json')).read_text())
        require(not canceled_receipt['success'] and canceled_receipt['evidence']['cleanup_verified'],'Service stop lost runtime cleanup')
        command('systemctl','start','shapebox-helper.service')
        deadline=time.monotonic()+10
        while not Path(endpoint).exists():require(time.monotonic()<deadline,'Helper restart socket missing');time.sleep(.05)
        # A restarted systemd service has a new delegated cgroup identity. Run
        # must reject the old smoke generation; historical retrieval uses the
        # separate read-only inspect endpoint, never a new execution attempt.
        delegated=self.cgroup_root.stat()
        prior_generation=canceled_receipt['host_generation']
        require((delegated.st_dev,delegated.st_ino)!=(prior_generation['cgroup_device'],prior_generation['cgroup_inode']),'Delegated service restart did not change generation identity')
        journal=self.root/'runtime/operations'
        restart_journal={p.name:digest(p) for p in journal.iterdir()}
        failed=as_agent(str(binary),'smoke','--helper-socket',endpoint,'--operation-id',canceled)
        require(failed.returncode!=0 and not failed.stdout.strip() and b'helper probe rejected' in failed.stderr,'Stale-generation smoke run returned execution evidence')
        historical=as_agent(str(binary),'smoke-inspect','--helper-socket',endpoint,'--operation-id',canceled)
        require(historical.returncode==0,'Historical canceled receipt inspection failed')
        require(json.loads(historical.stdout)['receipt']==canceled_receipt,'Historical canceled receipt changed after delegated restart')
        require({p.name:digest(p) for p in journal.iterdir()}==restart_journal,'Stale run or historical lookup changed journal')
        require(not (self.cgroup/canceled).exists(),'Stale smoke run recreated runtime cgroup')
        inspection={}
        if inspect:
            journal=self.root/'runtime/operations'
            def journal_hashes():return {p.name:digest(p) for p in journal.iterdir()}
            before=journal_hashes()
            def lookup(op):return as_agent(str(binary),'smoke-inspect','--helper-socket',endpoint,'--operation-id',op)
            observed=lookup(operation)
            require(observed.returncode==0 and json.loads(observed.stdout)['receipt']==bound,'Historical success lookup mismatch')
            observed=lookup(canceled)
            require(observed.returncode==0 and json.loads(observed.stdout)['receipt']==canceled_receipt,'Historical failure lookup mismatch')
            missing=secrets.token_hex(16)
            observed=lookup(missing)
            require(observed.returncode==0 and not json.loads(observed.stdout)['found'],'Missing history was not explicit')
            root=Path(self.profile['rootfs']['path'])
            with root.open('r+b') as stream:
                original=stream.read(1);stream.seek(0);stream.write(bytes([original[0]^255]));stream.flush();os.fsync(stream.fileno())
            try:
                command('systemctl','restart','shapebox-helper.service')
                observed=lookup(operation)
                require(observed.returncode==0 and json.loads(observed.stdout)['receipt']==bound,'Artifact drift blocked historical inspection')
                attempted=as_agent(str(binary),'smoke','--helper-socket',endpoint,'--operation-id',missing)
                require(attempted.returncode!=0,'Drifted artifact allowed runtime launch')
            finally:
                with root.open('r+b') as stream:stream.write(original);stream.flush();os.fsync(stream.fileno())
            require(journal_hashes()==before,'Inspection or rejected launch modified journal')
            marker=journal/'inspection-unknown'
            marker.write_text('owned malformed journal fixture');marker.chmod(0o600)
            try:require(lookup(operation).returncode!=0,'Unknown journal entry did not block inspection')
            finally:marker.unlink()
            require(journal_hashes()==before,'Inspection changed historical evidence')
            inspection={'success_and_failed_receipts_exact':True,'missing_did_not_allocate':True,'artifact_drift_restart_lookup':True,'drifted_launch_denied':True,'malformed_journal_denied':True,'journal_unchanged':True}
        return {'inspection':inspection,'success':receipt,'canceled':canceled_receipt,'service_stop_cleanup_verified':True,'restart_replay_verified':True,'restart_replay_scope':'historical_inspection_only','stale_generation_run_denied':True,'restart_journal_unchanged':True,'profile':self.profile,'guest_agent_sha256':digest(self.guest),'fixture_sha256':digest(__file__)}
    def cleanup(self,report):
        if not self.owned:return
        require(self.root_identity() == self.created_identity, 'Managed runtime root replaced')
        operations=self.root/'runtime/operations'
        if operations.exists():
            require(operations.is_dir() and operations.resolve(strict=True) == operations,
                    'Unsafe runtime operation directory')
            shutil.copytree(operations,report/'runtime-operations',symlinks=True)
        for runs in (self.root/'runtime/runs',self.root/'runtime/qualification/runs'):
            require(not runs.is_symlink() and (not runs.exists() or not list(runs.iterdir())),'Runtime ownership unresolved; retaining fixture')
        if self.cgroup.exists():require(not any(p.is_dir() for p in self.cgroup.iterdir()),'Delegated smoke child remains; retaining fixture')
        if self.network_before is not None:
            require(network_state()==self.network_before,"Lab networking changed after runtime cleanup; retaining fixture")
        require(self.root_identity() == self.created_identity, 'Managed runtime root replaced')
        shutil.rmtree(self.root)
        if self.network_before is not None:
            return {"network_preserved":True,"baseline_sha256":hashlib.sha256(json.dumps(self.network_before,sort_keys=True).encode()).hexdigest()}
        return {"network_preserved":None}
