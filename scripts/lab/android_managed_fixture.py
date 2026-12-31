"""Managed Android candidate preparation and app workload; no second container."""
import base64
import hashlib
import json
from pathlib import Path
import re
import secrets
import time
from android_managed_contract import validate_input_paths, measure_local, local_headroom, resources, bind_profile, admit
from android_persistent_acceptance import candidate_profile_digest, validate_candidate, private_read, unique_object, KERNEL_SHA


UPLOAD_CREATE_SCRIPT='set -C; umask 077; : > "$1"'


def installed_apk(execute, adb, expected):
    # Package-manager lookup binds the inspected bytes to the fixed application.
    # ADB's install progress text varies; a successful command alone is not proof.
    raw=execute(adb+['shell','pm','path','com.agentscloud.counter']).strip()
    if not re.fullmatch(r'package:/data/app/(?:~~[A-Za-z0-9_+=-]+/)?com\.agentscloud\.counter-[A-Za-z0-9_+=-]+/base\.apk',raw):
        raise ValueError('Ambiguous installed counter package')
    path=raw[len('package:'):]
    observed=execute(adb+['shell','sha256sum',path]).strip()
    if observed != expected+'  '+path:
        raise ValueError('Installed counter APK differs')
    return path


def load(path,binary_directory):
    value=json.loads(private_read(Path(path),16384),object_pairs_hook=unique_object)
    if not isinstance(value,dict) or set(value)!={'candidate','apk','apk_sha256','kernel','snapshot_initrd','initrd_sha256','cycles','source_commit','binary_sha256'}:
        raise ValueError('Unexpected Android managed config')
    resources(value['cycles'])
    if not isinstance(value['source_commit'],str) or not re.fullmatch('[0-9a-f]{40}',value['source_commit']):raise ValueError('Invalid source provenance')
    pins=value['binary_sha256']
    if not isinstance(pins,dict) or set(pins)!={'control-plane','node-agent','guest-agent','vmctl'}:raise ValueError('Four exact binary pins required')
    for name,pin in pins.items():
        if not isinstance(pin,str) or not re.fullmatch('[0-9a-f]{64}',pin):raise ValueError('Invalid binary pin')
        if hashlib.sha256(private_read(Path(binary_directory)/name,128*1024**2)).hexdigest()!=pin:raise ValueError('Binary differs from selected source bundle')
    validate_input_paths(value['candidate'], value['apk'], value['kernel'], value['snapshot_initrd'])
    if not isinstance(value['apk_sha256'],str) or not re.fullmatch('[0-9a-f]{64}',value['apk_sha256']):raise ValueError('Invalid APK pin')
    if not isinstance(value['initrd_sha256'],str) or not re.fullmatch('[0-9a-f]{64}',value['initrd_sha256']):raise ValueError('Invalid initrd pin')
    if hashlib.sha256(private_read(Path(value['snapshot_initrd']),64*1024**2)).hexdigest()!=value['initrd_sha256']:raise ValueError('Initrd differs')
    raw=private_read(Path(value['apk']),1024**2)
    if hashlib.sha256(raw).hexdigest()!=value['apk_sha256']:raise ValueError('APK pin mismatch')
    # The harness loads this before creating its fixture or reserving a VM.
    preflight(Path('/var/lib/agents-cloud/runs'), value['cycles'])
    return value


def runtime_contract(trust,cycles):
    r=resources(cycles)
    return dict(trust_file=trust,capacity=dict(uid_base=200000,gid_base=200000,**r['runtime_capacity']),
                qualification_reserve=r['qualification_reserve'])


def preflight(workspace, cycles):
    """Check local capacity only. Physical backing needs separate host evidence."""
    r = resources(cycles)
    observed = measure_local(workspace)
    admit(dict(runtime_capacity=r['runtime_capacity'], project_quota=r['project_quota'],
               qualification_reserve=r['qualification_reserve'], historical_collection=True,
               exec_retirement=True, **observed), cycles)
    return observed


def prepare(fixture,config):
    candidate=Path(config['candidate']);r=resources(config['cycles'])
    # Recheck on the actual workspace after the base fixture consumed space.
    preflight(Path(fixture.profile['workspace']), config['cycles'])
    agent_sha=hashlib.sha256(Path(fixture.guest).read_bytes()).hexdigest()
    rows=validate_candidate(candidate,agent_sha)
    if 'busybox' not in rows:raise ValueError('Managed Android requires pinned BusyBox candidate')
    if hashlib.sha256(private_read(Path(config['kernel']),64*1024**2)).hexdigest()!=KERNEL_SHA:raise ValueError('Android kernel pin mismatch')
    if any(Path(fixture.profile['workspace']).iterdir()):raise ValueError('Android workspace must be fresh')
    # Hashing the 12 GiB disk pair can outlast the initial capacity reading.
    observed = preflight(Path(fixture.profile['workspace']), config['cycles'])
    fixture.profile=bind_profile(fixture.profile,kernel_path=config['kernel'],kernel_sha256=KERNEL_SHA,
        root_path=str(candidate/'root.ext4'),root_sha256=rows['root.ext4'],data_path=str(candidate/'data.ext4'),
        data_sha256=rows['data.ext4'],guest_profile_sha256=candidate_profile_digest(candidate, rows['android-profile.json']))
    (fixture.root/'profile.json').write_text(json.dumps(fixture.profile))
    return dict(directory=str(candidate),manifest_sha256=hashlib.sha256((candidate/'SHA256SUMS').read_bytes()).hexdigest(),
                root_sha256=rows['root.ext4'],data_sha256=rows['data.ext4'],shape=r['shape'],shape_sha256=r['shape_sha256'],android_resources=r,
                resource_observation=observed, resource_headroom=local_headroom(observed, r))


class AndroidCycles:
    collect_historical=True
    def __init__(self,*,disk,execute,config,sample,progress):
        from android_counter_collector import WarmCounter
        self.disk=disk;self.execute=execute;self.config=config;self.cycles=disk.cycles
        self.progress=progress;self.run_id=secrets.token_hex(16)
        self.counter=WarmCounter(lambda:sample(self.run_id))
        self.sample_ready=sample.ready
        self.input_probe=sample.input_probe
        progress.update(completed=False,requested_cycles=self.cycles,cycles=[],run_id=self.run_id,disk=disk.progress)

    def start(self):
        self.sample_ready()
        raw=private_read(Path(self.config['apk']),1024**2)
        if hashlib.sha256(raw).hexdigest()!=self.config['apk_sha256']:raise ValueError('APK changed before install')
        path='/run/agents-cloud-counter-'+self.run_id+'.apk'
        self.execute(['/bin/sh','-c',UPLOAD_CREATE_SCRIPT,'sh',path])
        for offset in range(0,len(raw),2048):
            self.execute(['/bin/sh','-c','printf %s "$2" | base64 -d >> "$1"','sh',path,base64.b64encode(raw[offset:offset+2048]).decode()])
        observed=self.execute(['/usr/bin/sha256sum',path]).split()[0]
        if observed!=self.config['apk_sha256']:raise ValueError('Uploaded APK differs')
        adb=['/usr/bin/adb','-s','127.0.0.1:5555']
        self.execute(adb+['install','--no-streaming',path],timeout=30000)
        installed=installed_apk(self.execute,adb,observed)
        # One launch only; no clear, force-stop or fallback restart.
        self.execute(adb+['shell','am','start','-W','-n','com.agentscloud.counter/.MainActivity','--es','run_id',self.run_id])
        self.execute(['/bin/sleep','2'])
        self.progress['installed_apk_sha256']=observed
        self.progress['installed_apk_path']=installed
        self.progress['initial']=self.counter.sample()

    def suspend(self,cycle,cli,current):
        if cycle==0:self.start()
        self.counter.before_suspend()
        return self.disk.suspend(cycle,cli,current)

    def resume(self,cycle,cli,suspended):return self.disk.resume(cycle,cli,suspended)

    def after_resume(self,cycle,current):
        self.disk.after_resume(cycle,current)
        after=self.counter.after_resume()
        interaction=self.input_probe(after,cycle+1)
        self.progress['cycles'].append(dict(cycle=cycle+1,app=after,input_response=interaction,machine_generation=current['generation']))
        self.progress.update(verified_cycles=self.counter.completed_cycles,completed=self.counter.completed_cycles==self.cycles)


def sampler(*,workspace,state,execute,progress):
    """Private read-only vsock operations fenced by durable live runtime ownership."""
    from types import SimpleNamespace
    from runtime_ownership_fixture import verify, read_record
    from android_persistent_acceptance import PersistentRuntime, readiness_binding, counter_observation
    binding=None
    def current_runtime():
        nonlocal binding
        machine=state('running')
        if machine is None:raise RuntimeError('Android machine is not running')
        owner,op=machine['operation_id'],machine['current_operation_id']
        if any(not re.fullmatch('[0-9a-f]{32}',v) for v in (owner,op)):raise RuntimeError('Foreign runtime operation')
        root=Path(workspace)/'fleet'/owner
        try:started,_=read_record(root/'persistent'/(op+'.started.json'))
        except FileNotFoundError:
            resumed=json.loads(private_read(root/'persistent-checkpoints'/(op+'.resumed.json'),65536),object_pairs_hook=unique_object)
            if resumed.get('runtime',{}).get('operation_id')!=op:raise RuntimeError('Foreign resume receipt')
            started=resumed['status']
        proof=verify(workspace,machine,started)
        runtime=object.__new__(PersistentRuntime)
        runtime.proc=SimpleNamespace(pid=proof['launched']['process']['pid'])
        runtime.alive=lambda:verify(workspace,machine,started)
        # All execs continue through authorized control-plane execution and retention.
        runtime.command=lambda *argv:dict(exit_code=0,stdout=execute(list(argv)),timed_out=False)
        ready=runtime.request(dict(version=1,id=secrets.token_hex(16),op='ready'))
        container=execute(['/bin/sh','-c',"value=$(/usr/bin/timeout 8 /usr/bin/docker inspect --type container --format '{{.Id}}' agents-cloud-android); rc=$?; if test $rc -eq 0; then printf '%s' \"$value\"; elif test $rc -eq 1 -o $rc -eq 124; then exit 0; else exit $rc; fi"]).strip()
        if not container:return None
        observed=readiness_binding(ready,container)
        if binding is None:binding=observed;progress['binding']=binding
        elif binding!=observed:raise RuntimeError('Warm Android runtime lost boot/epoch/container/profile')
        return runtime
    def ready():
        end=time.monotonic()+1000
        while time.monotonic()<end:
            runtime=current_runtime()
            if runtime is not None:
                from android_persistent_acceptance import validate_observation
                response=runtime.request(dict(version=1,id=secrets.token_hex(16),op='android_observe',android=binding))
                if not response.get('error') and validate_observation(response.get('android'),binding):return
            time.sleep(2)
        raise TimeoutError('Initial product Android readiness deadline exceeded')
    def sample(run_id):
        runtime=current_runtime()
        if runtime is None:raise RuntimeError('Android container lost after initial readiness')
        return counter_observation(runtime,binding,run_id)
    def interact(identity,sequence):
        from android_counter_collector import input_probe
        runtime=current_runtime()
        if runtime is None:raise RuntimeError('Android container lost before input')
        before=counter_observation(runtime,binding,identity['run_id'])
        if any(before[k]!=identity[k] for k in ('run_id','boot_id','pid','start_ticks','canary')):
            raise RuntimeError('Android input target differs from resumed app')
        proof=input_probe(runtime.command,identity=identity,expected_sequence=sequence)
        after=counter_observation(runtime,binding,identity['run_id'])
        if any(after[k]!=identity[k] for k in ('run_id','boot_id','pid','start_ticks','canary')):
            raise RuntimeError('Android input replaced resumed app')
        return proof
    sample.input_probe=interact
    sample.ready=ready
    return sample
