"""One fresh, qualification-bound Linux candidate; no historical workspace adoption."""
import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import secrets
import shutil
import stat
import subprocess
import time

SHAPE = dict(version=1,vcpus=1,memory_mib=1024,overhead_mib=512,disk_mib=3072,snapshot_mib=3072,pids_max=64)
SHAPE_SHA = hashlib.sha256(json.dumps(SHAPE,separators=(',',':')).encode()).hexdigest()

def check(value, message):
    if not value: raise RuntimeError(message)

def digest(path):
    with open(path,'rb') as stream: return hashlib.file_digest(stream,'sha256').hexdigest()

def prepare(fixture, directory):
    check(shutil.disk_usage('/var/lib/agents-cloud').free>=24*1024**3,'Candidate acceptance requires 24 GiB free')
    candidate=Path(directory)
    check(candidate.is_absolute() and candidate.parent==Path('/var/lib/agents-cloud/linux-images') and candidate.name.startswith('candidate-') and not candidate.is_symlink(),'Invalid candidate directory')
    check(candidate.stat().st_uid==0 and candidate.stat().st_mode&0o777==0o700,'Candidate directory is not private root owned')
    manifest=json.loads((candidate/'build-manifest.json').read_text())
    check(manifest['root_bytes']==2147483648 and manifest['data_bytes']==1073741824 and manifest['qualified'] is False,'Unexpected candidate manifest')
    check('snapshot.ubuntu.com/ubuntu/20261111T000000Z'==manifest['snapshot_url'].removeprefix('https://'),'Unpinned package snapshot')
    rows={line.split()[1].lstrip('*'):line.split()[0] for line in (candidate/'SHA256SUMS').read_text().splitlines()}
    for name in ('root.ext4','data.ext4','ubuntu-SHA256SUMS','ubuntu-SHA256SUMS.gpg','guest-agent','base.tar.gz'):
        p=candidate/name
        check(p.is_file() and not p.is_symlink() and digest(p)==rows[name],'Candidate digest mismatch: '+name)
    check(digest(candidate/'guest-agent')==digest(fixture.guest),'Candidate guest-agent differs from tested binary')
    check(rows['base.tar.gz']=='e77b6f10c2590cef872b33ee9f635a0e3fd1f57fb074c0e52b5c7f56147a0c86','Unexpected Ubuntu Base input')
    # Revalidate distribution signatures, rather than trusting a prior log alone.
    keyrings=[]
    for name in ('ubuntu-archive-keyring.gpg','ubuntu-cloudimage-keyring.gpg','ubuntu-cdimage-keyring.gpg'):
        key=Path('/usr/share/keyrings')/name
        if key.is_file() and not key.is_symlink():
            check(key.stat().st_uid==0 and key.stat().st_mode&0o022==0,'Writable distribution keyring')
            keyrings.extend(['--keyring',str(key)])
    check(keyrings,'Trusted distribution keyring absent')
    verified=subprocess.run(['gpgv',*keyrings,str(candidate/'ubuntu-SHA256SUMS.gpg'),str(candidate/'ubuntu-SHA256SUMS')],capture_output=True,timeout=10)
    check(verified.returncode==0,'Base signature revalidation failed')
    signed=[line.split() for line in (candidate/'ubuntu-SHA256SUMS').read_text().splitlines()]
    check(any(len(row)==2 and row[0]==rows['base.tar.gz'] and row[1].lstrip('*')=='ubuntu-base-24.04.5-base-amd64.tar.gz' for row in signed),'Signed base filename/checksum mismatch')
    keyring='/usr/share/keyrings/ubuntu-archive-keyring.gpg' 
    for metadata in sorted((candidate/'apt-metadata').glob('*_InRelease')):
        done=subprocess.run(['gpgv','--keyring',keyring,str(metadata)],capture_output=True,timeout=10)
        check(done.returncode==0,'Snapshot metadata signature failed')
    check(len(list((candidate/'apt-metadata').glob('*_InRelease')))==3,'Signed snapshot suites missing')
    check(digest(candidate/'apt-inputs.sha256')==rows['apt-inputs.sha256'],'Snapshot input manifest changed')
    for line in (candidate/'apt-inputs.sha256').read_text().splitlines():
        sha,name=line.split(maxsplit=1);relative=Path(name.lstrip('*'))
        check(not relative.is_absolute() and '..' not in relative.parts and relative.parts[0] in ('apt-metadata','package-archives'),'Unexpected snapshot input path')
        check(digest(candidate/relative)==sha,'Snapshot package input changed')
    check('[GNUPG:] VALIDSIG ' in (candidate/'ubuntu-signature-status.txt').read_text(),'Candidate base signature receipt absent')
    check(not any(Path(fixture.profile['workspace']).iterdir()),'Candidate workspace is not fresh')
    fixture.profile.update(runtime_profile=SHAPE,runtime_profile_sha256=SHAPE_SHA)
    fixture.profile['rootfs']={'path':str(candidate/'root.ext4'),'sha256':rows['root.ext4']}
    fixture.profile['data_disk']={'path':str(candidate/'data.ext4'),'sha256':rows['data.ext4']}
    (fixture.root/'profile.json').write_text(json.dumps(fixture.profile))
    return {'directory':str(candidate),'manifest_sha256':digest(candidate/'build-manifest.json'),'root_sha256':rows['root.ext4'],'data_sha256':rows['data.ext4'],'shape':SHAPE,'shape_sha256':SHAPE_SHA}

def prepare_publication_backend(destination, state_directory, work):
    """Prepare private installer inputs, optionally also populating the legacy node bind."""
    source=Path('/opt/agents-cloud-lab/secrets/local-object-store.env')
    fd=os.open(source,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        metadata=os.fstat(fd)
        check(stat.S_ISREG(metadata.st_mode) and metadata.st_uid==0 and metadata.st_mode & 0o077==0 and metadata.st_size<=16384,'Unsafe local storage credential file')
        raw=os.read(fd,16385).decode()
    finally:os.close(fd)
    values={}
    for line in raw.splitlines():
        key,separator,value=line.partition('=')
        check(separator and key in ('AWS_ACCESS_KEY_ID','AWS_SECRET_ACCESS_KEY','S3_BUCKET') and key not in values,'Invalid local storage credential format')
        values[key]=value
    check(values.get('S3_BUCKET')==destination['bucket'] and values.get('AWS_ACCESS_KEY_ID') and values.get('AWS_SECRET_ACCESS_KEY'),'Local storage credential binding missing')
    if state_directory is not None:
        check(state_directory.is_dir() and not state_directory.is_symlink() and state_directory.stat().st_uid==61002,'Unexpected node private state directory')
    records={'publication-credentials.json':{'access_key_id':values['AWS_ACCESS_KEY_ID'],'secret_access_key':values['AWS_SECRET_ACCESS_KEY']},
             'publication-backend.json':{'destination':destination,'credentials_file':'/var/lib/shapebox-node/publication-credentials.json'}}
    if state_directory is not None:
        for name,value in records.items():
            fd=os.open(state_directory/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            try:
                os.fchown(fd,61002,61002)
                with os.fdopen(fd,'w',closefd=False) as stream:
                    json.dump(value,stream,separators=(',',':'));stream.flush();os.fsync(fd)
            finally:os.close(fd)
    # The verifier runs as root after source deletion, outside the node bind.
    records['publication-backend.json']['credentials_file']=str(work/'publication-credentials.json')
    for name,value in records.items():
        fd=os.open(work/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'w') as stream:
            json.dump(value,stream,separators=(',',':'));stream.flush();os.fsync(stream.fileno())
    return '/var/lib/shapebox-node/publication-backend.json' if state_directory is not None else str(work/'publication-backend.json')


def preview_callback_method(callback, name):
    """Optional owned preview lifecycle hooks; errors remain acceptance failures."""
    method = getattr(callback, name, None)
    if method is not None:
        method()


def checkpoint_lifecycle_admission(request, *, deadline, progress):
    # Only an explicit rollback permits retry. Guest exec uses its own
    # single invocation and never passes through the lifecycle CLI adapter.
    from checkpoint_retirement_admission import request_adapter, retry_cli
    evidence = progress.setdefault('retirement_admission', {})

    def admission_retry(invoke, action):
        return retry_cli(invoke, action=action, deadline=deadline-65, progress=evidence)

    return request_adapter(request, deadline=deadline-15, progress=evidence), admission_retry


def install_candidate_package(execute, peer_id, progress, deadline):
    # Keep each signed index update within the existing 30s guest exec bound.
    # Preserve other suites' lists; do not alter the image's configured sources.
    # TST-013: each index refresh and the archive download is its own bounded,
    # retried fetch; the install itself never fetches and is never retried.
    from guest_package_fetch import download_argv, fetch_with_retries, index_update_argv, install_argv
    # LNX-15: only dpkg-query status 1 with no matching record means absent.
    # Fail on missing tools, database errors and partial results on either guest.
    # Append the status inside the substitution so the shell preserves
    # trailing newlines in the package record.
    absent=['/bin/sh','-c','record=$(dpkg-query -W hello; printf ":%s" "$?"); test "$record" = ":1"']
    execute(absent)
    package_fetches=progress.setdefault('package_fetches',[])
    def package_fetch(argv):
        return lambda:execute(argv,package_diagnostics=True,completed_result=True)
    package_retry_budget=lambda:deadline-time.monotonic()>180
    for suite in ('noble','noble-updates','noble-security'):
        # The fixture installs hello from main; unrelated universe indexes are
        # unnecessary and can exceed the bounded guest command deadline.
        for component in ('main',):
            source='deb [arch=amd64 signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg check-valid-until=no] https://snapshot.ubuntu.com/ubuntu/20261111T000000Z/ '+suite+' '+component
            fetch_with_retries(package_fetch(index_update_argv(source)),'index '+suite+'/'+component,record=package_fetches,may_retry=package_retry_budget)
    fetch_with_retries(package_fetch(download_argv('hello')),'archive hello',record=package_fetches,may_retry=package_retry_budget)
    package=execute(install_argv('hello'),package_diagnostics=True).strip()
    execute(absent,machine_id=peer_id)
    progress.update(package='hello',package_version=package,package_installed=True,peer_package_unchanged=True,stage='package_execution')
    return package

def run(*, android_config=None, checkpoint_network_config=None, work, fixture, provenance, request, command, vmctl, origin, password, ca_file, sql, progress, preview_gateway=False,preview_base_origin=None,preview_helper=False,file_stream=False,file_stream_faults=False,file_stream_retention=False,file_stream_replay=False,file_stream_integrity=False,retention_node_pid=None,retention_node_sha256=None,browser_file_stream=False, guest_files_api=False, guest_pty=False, terminal_relay=False, browser_terminal=False, terminal_gateway_crash=False, restart_gateway=None, terminal_node_crash=False, restart_node=None, terminal_guest_crash=False, host_process_identity=None, helper_crash_recovery=False, recover_helper=None, graceful_shutdown=False, paired_snapshots=False, publication_destination=None, publication_worker_crash=False, publication_gateway_pid=None, publication_cancellation=False, publication_managed_restore=False, publication_import_abort=False, after_initial_helper_restart=None,preinstalled_runtime=False,node_memory_pressure=None,publication_memory_pressure=False,publication_memory_cancel=False,qualification_provenance_config=None,resource_envelope_config=None,resource_envelope_gateway_pid=None,managed_checkpoint=False,checkpoint_ack_loss=None,idle_wake=False,preview_idle=False,checkpoint_file_io=False,checkpoint_dead_resume=False,checkpoint_prelaunch_refusal=False,checkpoint_cold_recovery=False,checkpoint_cold_disposal=False,checkpoint_cold_contained_recovery=False,checkpoint_cold_launch_recovery=False,checkpoint_cold_lifecycle=False,checkpoint_integrity_recovery=None,checkpoint_io_reliability=False,checkpoint_io_cycles=None):
    check((qualification_provenance_config is not None)==(checkpoint_network_config is not None) and (qualification_provenance_config is None or (preinstalled_runtime and resource_envelope_config is None)), 'Fresh network provenance requires separate preinstalled non-fault envelope')
    shape = provenance['shape']
    shape_sha = provenance['shape_sha256']
    android_resources = provenance.get('android_resources')
    check((android_config is None) == (android_resources is None), 'Android provenance/config mismatch')
    if android_config is not None:
        check(managed_checkpoint and checkpoint_io_reliability and preinstalled_runtime and checkpoint_network_config is None, 'Android requires isolated managed runtime')
    check(resource_envelope_config is None or (preinstalled_runtime and not any((paired_snapshots,publication_destination is not None,node_memory_pressure is not None,publication_memory_pressure,publication_memory_cancel))),'Resource envelope requires isolated fresh runtime mode')
    check(not publication_memory_cancel or (preinstalled_runtime and publication_destination is not None and paired_snapshots and not any((publication_worker_crash,publication_cancellation,publication_memory_pressure,publication_managed_restore,publication_import_abort,node_memory_pressure is not None))),'Publication cancellation OOM requires isolated fresh publication mode')
    check(not publication_memory_pressure or (preinstalled_runtime and publication_destination is not None and paired_snapshots and not any((publication_worker_crash,publication_cancellation,publication_managed_restore,publication_import_abort,node_memory_pressure is not None))),'Publication OOM requires isolated fresh publication mode')
    check(node_memory_pressure is None or (preinstalled_runtime and callable(node_memory_pressure)),'Memory pressure requires preinstalled runtime')
    progress.update(provenance=provenance, completed=False, stage="configuration")
    check(sum((managed_checkpoint,preview_gateway,preview_helper,browser_file_stream,file_stream,guest_files_api,guest_pty,terminal_relay,browser_terminal,terminal_gateway_crash,terminal_node_crash,terminal_guest_crash,helper_crash_recovery,graceful_shutdown,paired_snapshots))<=1,'File API, helper PTY, terminal relay, browser terminal, gateway crash, node crash, guest crash and helper recovery modes are mutually exclusive')
    check(publication_destination is None or paired_snapshots,'Publication requires paired snapshots')
    check(not publication_import_abort or (publication_managed_restore and isinstance(publication_gateway_pid,int) and publication_gateway_pid>0),'Import abort requires managed restore and owned gateway')
    check(not publication_managed_restore or (paired_snapshots and publication_destination is not None and not publication_worker_crash and not publication_cancellation),'Managed restore requires paired publication and excludes crash/cancellation')
    check(not (publication_worker_crash and publication_cancellation),'Publication crash and cancellation conflict')
    check(not (publication_worker_crash or publication_cancellation) or (publication_destination is not None and isinstance(publication_gateway_pid,int) and publication_gateway_pid>0),'Publication crash requires owned gateway and local backend')
    if guest_pty:progress['guest_pty']={'completed':False,'stage':'awaiting_guests'}
    if checkpoint_io_reliability:
        check(managed_checkpoint and not any((checkpoint_file_io,preview_idle,idle_wake,checkpoint_ack_loss,checkpoint_dead_resume,checkpoint_prelaunch_refusal,checkpoint_cold_recovery,checkpoint_cold_disposal,checkpoint_cold_launch_recovery,checkpoint_cold_contained_recovery,checkpoint_cold_lifecycle,checkpoint_integrity_recovery)), 'Reliability mode conflicts with another checkpoint scenario')
        check(checkpoint_io_cycles is None or type(checkpoint_io_cycles) is int and 2<=checkpoint_io_cycles<=100, 'Invalid reliability cycle count')
    else:
        check(checkpoint_io_cycles is None, 'Reliability cycle count requires reliability mode')
    check(checkpoint_network_config is None or (managed_checkpoint and checkpoint_io_reliability), 'Network checkpoint requires sustained managed I/O mode')
    reliability_cycles=100 if checkpoint_io_cycles is None else checkpoint_io_cycles
    deadline=time.monotonic()+(1800+360*reliability_cycles if checkpoint_io_reliability else 2400 if managed_checkpoint else 2400 if preview_gateway else 3600 if file_stream_retention else 4800 if publication_managed_restore else 3600 if publication_worker_crash or publication_cancellation or publication_memory_pressure or publication_memory_cancel else 2400 if paired_snapshots else 1800 if helper_crash_recovery or graceful_shutdown else 3600 if browser_file_stream else 2400 if browser_terminal else 1500 if preview_helper or file_stream or guest_files_api or guest_pty or terminal_relay or terminal_gateway_crash or terminal_node_crash or terminal_guest_crash else 900)
    if checkpoint_network_config is not None or android_config is not None:
        from checkpoint_network_cycle_count import run_budgets
        deadline=time.monotonic()+run_budgets(reliability_cycles)['fixture']
    admission_retry = None
    if checkpoint_io_reliability:
        request, admission_retry = checkpoint_lifecycle_admission(request, deadline=deadline, progress=progress)
    def wait(fn,message,seconds=150):
        end=min(deadline,time.monotonic()+seconds)
        while time.monotonic()<end:
            value=fn()
            if value:return value
            time.sleep(.5)
        raise RuntimeError(message)
    identity_path=Path('/var/lib/agents-cloud/service-agent/identity.json')
    identity=json.loads(identity_path.read_text())
    node_id=identity['node_id']
    if preinstalled_runtime:
        check(not any((guest_files_api,guest_pty,terminal_relay,browser_terminal,terminal_gateway_crash,terminal_node_crash,terminal_guest_crash,helper_crash_recovery,graceful_shutdown,after_initial_helper_restart is not None)),'Preinstalled runtime mode excludes mutation fixtures')
        from runtime_install_fixture import verify_installed_runtime
        verify_installed_runtime(node_id,paired_snapshots=paired_snapshots,publication=publication_destination is not None,resource_policy=(resource_envelope_config or qualification_provenance_config)['resource_policy'] if (resource_envelope_config or qualification_provenance_config) else None,expected_preview_ports=[8080] if preview_helper or preview_gateway or preview_idle else None,managed_checkpoint=managed_checkpoint,idle_wake=idle_wake,android_cycles=android_config['cycles'] if android_config else None)
        progress['preinstalled_runtime_verified']=True
    else:
        check(not identity.get('qualification'),'Candidate adopted prior qualification')
        command('systemctl','stop','shapebox-node.service')
        pub=subprocess.check_output(['openssl','pkey','-in',str(work/'execution-key.pem'),'-pubout','-outform','DER'],timeout=10)
        check(len(pub)==44,'Unexpected execution key')
        trust=work/'candidate-trust.json';trust.write_text(json.dumps({'node_id':node_id,'public_key':base64.urlsafe_b64encode(pub[-32:]).decode().rstrip('=')}));trust.chmod(0o600)
        cfgpath=Path('/etc/shapebox-services/helper.json');cfg=json.loads(cfgpath.read_text())
        cfg.update(runtime_trust_file=str(trust),runtime_capacity={'uid_base':200000,'gid_base':200000,'vcpus':2,'memory_mib':3072,'disk_mib':21504 if paired_snapshots else 12288},qualification_reserve={'vcpus':1,'memory_mib':1536,'disk_mib':6144})
        cfgpath.write_text(json.dumps(cfg));cfgpath.chmod(0o600)
        command('systemctl','restart','shapebox-helper.service')
        # Baseline belongs to the replacement helper, before node qualification starts.
        if after_initial_helper_restart is not None:after_initial_helper_restart()
        npath=Path('/etc/shapebox-services/node.json');ncfg=json.loads(npath.read_text());ncfg.update(auto_qualification=True,helper_socket='/run/shapebox-helper/helper.sock',lifecycle_reconciliation=True,runtime_reconciliation=True,exec_reconciliation=True)
        if publication_destination is not None:
            ncfg.update(publication_reconciliation=True,publication_backend_file=prepare_publication_backend(publication_destination,identity_path.parent,work))
        if guest_files_api:ncfg['file_reconciliation']=True
        if terminal_relay or browser_terminal or terminal_gateway_crash or terminal_node_crash or terminal_guest_crash:ncfg['terminal_relay']=True
        npath.write_text(json.dumps(ncfg));npath.chmod(0o600)
        command('systemctl','start','shapebox-node.service')
    def qualified():
        value=json.loads(identity_path.read_text()).get('qualification',{})
        return value if value.get('accepted') else None
    qualification=wait(qualified,'Candidate qualification failed')
    progress.update(stage='qualification_validation', qualification=qualification)
    generation=qualification['receipt']['host_generation']
    check(generation['runtime_profile']==shape and generation['runtime_profile_sha256']==shape_sha,'Qualification did not bind candidate shape')
    check(generation['artifacts']['rootfs']==provenance['root_sha256'] and generation['artifacts']['data_disk']==provenance['data_sha256'],'Qualification artifact mismatch')
    if paired_snapshots or managed_checkpoint:check(generation['artifacts'].get('initrd')==provenance['initrd']['sha256'],'Qualification initrd mismatch')
    if qualification_provenance_config is not None:
        from qualification_provenance_fixture import observe
        progress['qualification_provenance']=observe(work=work,workspace=fixture.profile['workspace'],node_id=node_id,qualification=qualification,configuration=qualification_provenance_config,network_config=checkpoint_network_config,binary_directory=vmctl.parent)
    progress.update(qualification_validated=True,stage='artifact_approval')
    status,policy=request('/v1/node-artifact-policies',{'pool':'lab','key':secrets.token_hex(16),'artifacts':generation['artifacts']});check(status==200,'Candidate artifact approval failed')
    status,projects=request('/v1/projects');check(status==200 and len(projects['projects'])==1,'Project unavailable');project=projects['projects'][0]['id']
    check(request('/v1/node-capacities/'+node_id,dict(android_resources['runtime_capacity'],maintenance=False) if android_resources else {'vcpus':2,'memory_mib':3072,'disk_mib':37248 if idle_wake else 45056 if managed_checkpoint else 12288,'maintenance':False})[0]==204,'Candidate capacity failed')
    resource_probe=None
    if resource_envelope_config is not None:
        from resource_envelope_fixture import LabRuntime,verify_capacity_and_restart,verify_drift_cleanup
        node_sha=digest(vmctl.parent/'node-agent')
        resource_probe=LabRuntime(work,Path('/opt/shapebox-services/releases')/node_sha/'node-agent',resource_envelope_gateway_pid)
        def assert_capacity(ceiling,pin):
            check(len(pin)==64 and all(c in '0123456789abcdef' for c in pin),'Invalid policy pin')
            check(len(node_id)==32 and all(c in '0123456789abcdef' for c in node_id),'Invalid envelope node')
            check(all(type(ceiling[k]) is int and ceiling[k]>0 for k in ('vcpus','memory_mib','disk_mib')),'Invalid envelope ceiling')
            sql("DO $$ BEGIN IF NOT EXISTS(SELECT 1 FROM node_capacities WHERE node_id='"+node_id+"' AND resource_policy_sha256='"+pin+"' AND vcpus="+str(ceiling['vcpus'])+" AND memory_mib="+str(ceiling['memory_mib'])+" AND disk_mib="+str(ceiling['disk_mib'])+" AND maintenance=false) THEN RAISE EXCEPTION 'resource capacity differs'; END IF; END $$")
        resource_baseline=verify_capacity_and_restart(config=resource_envelope_config,node_id=node_id,executable_sha256=node_sha,qualification=qualification,observe=resource_probe.observe,restart=resource_probe.restart,request=request,assert_capacity=assert_capacity,progress=progress.setdefault('resource_envelope',{}).setdefault('capacity_restart',{}))
    check(request('/v1/project-quotas/'+project,dict(android_resources['project_quota'],pool='lab') if android_resources else {'pool':'lab','machines':3 if idle_wake else 2,'vcpus':3 if idle_wake else 2,'memory_mib':4608 if idle_wake else 3072,'disk_mib':37248 if idle_wake else 45056 if managed_checkpoint else 12288})[0]==204,'Candidate quota failed')
    spec=dict(name='ubuntu-candidate',pool='lab',artifact_policy_id=policy['id'],network_mode='' if managed_checkpoint and checkpoint_network_config is None else 'restricted_ipv4_egress',runtime_profile=shape,runtime_profile_sha256=shape_sha,**{k:shape[k] for k in ('vcpus','memory_mib','overhead_mib','disk_mib','snapshot_mib')})
    status,template=request('/v1/machine-templates',{'key':secrets.token_hex(16),'spec':spec});check(status==200,'Candidate template failed')
    endpoint='/v1/projects/'+project+'/machines'
    badshape=dict(shape);badshape['pids_max']=128
    badspec=dict(spec,runtime_profile=badshape,runtime_profile_sha256=hashlib.sha256(json.dumps(badshape,separators=(',',':')).encode()).hexdigest(),name='unqualified-shape')
    code,bad=request('/v1/machine-templates',{'key':secrets.token_hex(16),'spec':badspec});check(code==200,'Candidate negative template registration failed')
    check(request(endpoint,{'key':secrets.token_hex(16),'template_id':bad['template']['id']})[0]==409,'Unqualified shape admitted')
    wrong_artifacts=dict(generation['artifacts'],rootfs='0'*64)
    code,wrongpolicy=request('/v1/node-artifact-policies',{'pool':'lab','key':secrets.token_hex(16),'artifacts':wrong_artifacts});check(code==200,'Negative artifact policy registration failed')
    code,bad=request('/v1/machine-templates',{'key':secrets.token_hex(16),'spec':dict(spec,name='unqualified-artifacts',artifact_policy_id=wrongpolicy['id'])});check(code==200,'Artifact negative template registration failed')
    check(request(endpoint,{'key':secrets.token_hex(16),'template_id':bad['template']['id']})[0]==409,'Unqualified artifacts admitted')
    sql("DO $$ BEGIN IF EXISTS(SELECT 1 FROM machine_reservations) THEN RAISE EXCEPTION 'negative admission allocated reservation'; END IF; END $$")
    progress.update(unqualified_shape_and_artifacts_denied=True,negative_admission_reserved_nothing=True,stage='admission')
    status,created=request(endpoint,{'key':secrets.token_hex(16),'template_id':template['template']['id']});check(status==202,'Candidate admission failed');mid=created['machine']['id']
    progress.update(machine_id=mid,machine_ids=[mid],stage='peer_admission')
    status,peer_created=request(endpoint,{'key':secrets.token_hex(16),'template_id':template['template']['id']})
    check(status==202,'Peer candidate admission failed');peer_id=peer_created['machine']['id']
    check(peer_id!=mid,'Duplicate candidate machine identity')
    progress['machine_ids'].append(peer_id)
    check(request(endpoint,{'key':secrets.token_hex(16),'template_id':template['template']['id']})[0]==409,'Third candidate overcommitted capacity')
    progress.update(third_admission_denied=True,stage='await_running')
    def state(expected, machine_id=mid):
        code,listing=request(endpoint)
        item=next((v for v in listing.get('machines',[]) if v['id']==machine_id),None)
        return item if code==200 and item and item.get('observed_state')==expected else None
    first=wait(lambda:state('running'),'Candidate did not run')
    peer_first=wait(lambda:state('running',peer_id),'Peer candidate did not run')
    progress.update(first_generation=first['generation'],peer_generation=peer_first['generation'],machine_running=True,two_guests_running=True,stage='guest_isolation')
    state_dir=work/'candidate-user-state'
    common=['--origin',origin,'--ca-file',str(ca_file),'--state-dir',str(state_dir)]
    login=subprocess.run([str(vmctl),'user','login',*common,'--email','node-lab@example.test','--password-stdin'],input=(password+'\n').encode(),capture_output=True,timeout=20)
    check(login.returncode==0,'Candidate CLI login failed')
    if guest_files_api:
        from guest_file_api_fixture import run as run_guest_file_api
        progress['guest_files_api']={}
        progress['stage']='guest_file_api_transfers'
        verify_guest_files_restart=run_guest_file_api(work=work,vmctl=vmctl,origin=origin,ca_file=ca_file,admin_state_dir=state_dir,project_id=project,machines=[first,peer_first],request=request,sql=sql,password=password,progress=progress['guest_files_api'],parent_deadline=deadline)
    if browser_terminal:
        from terminal_browser_fixture import hold as hold_terminal_browser
        progress['browser_terminal']={}
        hold_terminal_browser(work=work,origin=origin,password=password,project_id=project,machine_id=mid,progress=progress['browser_terminal'],parent_deadline=deadline,sql=sql)
    if terminal_relay:
        from terminal_relay_fixture import run as run_terminal_relay
        progress['terminal_relay']={}
        verify_terminal_restart=run_terminal_relay(work=work,origin=origin,ca_file=ca_file,password=password,project_id=project,machine_id=mid,progress=progress['terminal_relay'],parent_deadline=deadline,sql=sql)
        fixture.terminal_relay_cleanup=verify_terminal_restart.cleanup
    if guest_pty:
        from guest_pty_fixture import run as run_guest_pty
        inbox=Path('/var/lib/agents-cloud/service-agent/command-inbox')
        def pty_start_command(machine):
            operation=machine['current_operation_id']
            check(len(operation)==32 and all(c in '0123456789abcdef' for c in operation),'Invalid PTY start identity')
            return json.loads((inbox/(operation+'.command.json')).read_text())
        def agent_pty_request(socket,path,body,timeout):
            check(socket=='/run/shapebox-helper/helper.sock' and path in ('/v1/linux-runtime/pty','/v1/linux-runtime/pty-discovery') and isinstance(body,bytes) and len(body)<=65536,'Invalid PTY fixture transport')
            check(isinstance(timeout,(int,float)) and 0<timeout<=30,'Invalid PTY transport timeout')
            remaining=deadline-time.monotonic()
            check(remaining>2,'Candidate deadline exceeded before PTY request')
            timeout=min(timeout,remaining-2)
            def demote_pty():
                os.setgroups([61002]);os.setgid(61002);os.setuid(61002)
            response=subprocess.run(['/usr/bin/curl','--silent','--show-error','--max-time',str(timeout),'--unix-socket',socket,'-H','Content-Type: application/json','--data-binary','@-','--write-out','\n%{http_code}','http://localhost'+path],input=body,capture_output=True,timeout=timeout+2,preexec_fn=demote_pty,env={'PATH':'/usr/bin:/bin','LANG':'C'})
            check(response.returncode==0,'Private PTY helper transport failed')
            payload,code=response.stdout.rsplit(b'\n',1)
            return int(code),payload
        progress['stage']='guest_pty_sessions'
        check(deadline-time.monotonic()>=180,'Insufficient remaining PTY fixture budget')
        verify_guest_pty_restart=run_guest_pty(work=work,agent_request=agent_pty_request,project_id=project,start_commands=[pty_start_command(first),pty_start_command(peer_first)],progress=progress['guest_pty'],timeout_seconds=180)
    exec_ids=[]
    progress['exec_ids']=exec_ids
    progress['exec_attempts']=[]
    helper_exec_budget=None
    def execute(argv, timeout=30000, machine_id=mid, package_diagnostics=False, allow_owner_loss=False, completed_result=False):
        check(deadline-time.monotonic()>125,'Candidate fixture deadline exhausted')
        payload={'argv':argv,'env':['DEBIAN_FRONTEND=noninteractive'],'cwd':'/','timeout_ms':timeout,'max_output_bytes':16384}
        budget_before=helper_exec_budget.before(machine_id) if helper_exec_budget is not None else None
        check(deadline-time.monotonic()>125,'Candidate fixture deadline exhausted after capacity wait')
        if checkpoint_io_reliability:
            from checkpoint_exec_budget import request_name
            request_key=request_name()
        else:request_key='candidate-'+secrets.token_hex(8)
        attempt={'sequence':len(progress['exec_attempts'])+1,'request_key':request_key,'machine_id':machine_id}
        progress['exec_attempts'].append(attempt)
        done=subprocess.run([str(vmctl),'user','exec',*common,'--project',project,'--machine',machine_id,'--command-stdin','--request',request_key,'--wait=true','--interval','1s','--timeout','120s'],input=json.dumps(payload).encode(),capture_output=True,timeout=125)
        attempt['cli_exit_code']=done.returncode
        if done.returncode != 0:
            from cli_failure_evidence import record
            attempt['cli_failure'] = record(work, attempt['sequence'], done)
        check(done.returncode==0,'Candidate CLI exec failed; no automatic retry')
        row=json.loads(done.stdout);r=row.get('result') or {}
        attempt.update(exec_id=row.get('id'),status=row.get('status'),exit_code=r.get('exit_code'),timed_out=r.get('timed_out'),truncated=r.get('truncated'))
        if package_diagnostics:
            attempt['package_stdout']=base64.b64decode(r.get('stdout',''),validate=True).decode(errors='replace')
            attempt['package_stderr']=base64.b64decode(r.get('stderr',''),validate=True).decode(errors='replace')
        if allow_owner_loss:
            check(row.get('machine_id')==machine_id and (row.get('status')=='unknown' or (row.get('status')=='completed' and r.get('exit_code')==0 and not r.get('timed_out'))),'Owner-loss command rejected or failed; never retry')
            return row
        if completed_result:
            # Package fetches only: a definite completed failure is returned for the
            # caller's bounded retry policy; unknown or truncated results still stop.
            check(row.get('machine_id')==machine_id and row.get('status')=='completed' and type(r.get('exit_code')) is int and not r.get('truncated'),'Package fetch incomplete or unknown; no automatic retry')
            if helper_exec_budget is not None:helper_exec_budget.after(machine_id,budget_before)
            ok=r.get('exit_code')==0 and not r.get('timed_out')
            if ok:exec_ids.append(row['id'])
            return {'exit_code':r.get('exit_code'),'timed_out':bool(r.get('timed_out')),'stdout':base64.b64decode(r.get('stdout',''),validate=True).decode(errors='replace'),'stderr':base64.b64decode(r.get('stderr',''),validate=True).decode(errors='replace')}
        check(row.get('machine_id')==machine_id and row.get('status')=='completed' and r.get('exit_code')==0 and not r.get('timed_out') and not r.get('truncated'),'Candidate command incomplete or unknown; no automatic retry')
        if helper_exec_budget is not None:helper_exec_budget.after(machine_id,budget_before)
        exec_ids.append(row['id']);return base64.b64decode(r.get('stdout',''),validate=True).decode()
    before_boot=execute(['/bin/cat','/proc/sys/kernel/random/boot_id']).strip()
    peer_boot=execute(['/bin/cat','/proc/sys/kernel/random/boot_id'],machine_id=peer_id).strip()
    check(before_boot and peer_boot and before_boot!=peer_boot,'Candidates share guest boot identity')
    # Validate public results against each owned helper started receipt, including
    # distinct jailer UIDs. These receipts do not expose a GuestIP field.
    roots=Path(fixture.profile['workspace'])/'fleet'
    started=[]
    for machine,boot in ((first,before_boot),(peer_first,peer_boot)):
        record=json.loads((roots/machine['operation_id']/'persistent'/(machine['current_operation_id']+'.started.json')).read_text())
        check(record['guest_boot_id']==boot and record['runtime_profile']==shape and record['runtime_profile_sha256']==shape_sha,'Candidate started receipt identity mismatch')
        started.append(record)
    check(started[0]['evidence']['runtime_uid']!=started[1]['evidence']['runtime_uid'],'Candidates share jailer UID')
    from runtime_ownership_fixture import verify as verify_runtime_ownership
    progress['runtime_ownership']=[verify_runtime_ownership(fixture.profile['workspace'],machine,record) for machine,record in zip((first,peer_first),started)]
    progress.update(distinct_boot_ids=True,distinct_runtime_uids=True,stage='peer_marker_isolation')
    marker,peer_marker=secrets.token_hex(16),secrets.token_hex(16)
    write_markers=['/bin/sh','-c','set -eu; printf %s "$1" >/candidate-root-marker; printf %s "$1" >/data/candidate-data-marker; sync','sh']
    execute(write_markers+[marker])
    execute(write_markers+[peer_marker],machine_id=peer_id)
    read_markers=['/bin/cat','/candidate-root-marker','/data/candidate-data-marker']
    check(execute(read_markers)==marker*2,'First guest marker isolation failed')
    check(execute(read_markers,machine_id=peer_id)==peer_marker*2,'Peer guest marker isolation failed')
    if managed_checkpoint:
        from managed_checkpoint_fixture import run as run_managed_checkpoint
        progress['managed_checkpoint']={}
        cycle_strategy=None
        if idle_wake:
            from idle_wake_fixture import IdleCycles, prove_terminal, prove_application_activity
            terminal_key=secrets.token_hex(16)
            def terminal_wake():
                return request(endpoint+'/'+mid+'/terminals',{'key':terminal_key,'open_spec':{'rows':24,'cols':80,'idle_timeout_ms':60000,'max_lifetime_ms':3600000}})
            cycle_strategy=IdleCycles(request=request,wait=wait,state=state,sql=sql,endpoint=endpoint,machine=mid,template_id=template['template']['id'],progress=progress.setdefault('idle_wake',{}),terminal_wake=terminal_wake,activity_proof=lambda stale:prove_application_activity(stale=stale,execute=execute,request=request,vmctl=vmctl,common=common,project=project,machine=first),terminal_proof=lambda machine:prove_terminal(binary=Path(vmctl).parent/'idle-terminal-client',origin=origin,ca_file=ca_file,password=password,project=project,machine=machine))
        if checkpoint_io_reliability:
            if checkpoint_network_config is None and android_config is None:
                from checkpoint_exec_retirement_budget import DiskHelperExecBudget
                helper_exec_budget=DiskHelperExecBudget(roots,first,peer_first,reliability_cycles,
                    progress.setdefault('helper_exec_budget',{}),deadline=deadline-125)
            else:
                from checkpoint_exec_retirement_budget import RetiringHelperExecBudget
                from checkpoint_exec_capacity import make_capacity_probe
                capacity_probe=make_capacity_probe(sql=sql,project=project,node=node_id,machines={mid,peer_id},cli_directory=state_dir,
                    node_directory=Path('/var/lib/agents-cloud/service-agent/guest-execs'),progress=progress.setdefault('exec_capacity',{}))
                helper_exec_budget=RetiringHelperExecBudget(roots,first,peer_first,progress.setdefault('helper_exec_budget',{}),
                    deadline=deadline-125,capacity_probe=capacity_probe)
            from checkpoint_io_reliability_fixture import CheckpointIOCycles
            cycle_strategy=CheckpointIOCycles(cycles=reliability_cycles,execute=execute,progress=progress.setdefault('checkpoint_io_reliability',{}))
            cycle_strategy.progress['helper_exec_budget']=progress['helper_exec_budget']
            cycle_strategy.progress_path=work/'checkpoint-io-progress.json'
            if checkpoint_network_config is not None:
                from checkpoint_network_fixture import NetworkCheckpointCycles
                from checkpoint_network_peer import verify as verify_checkpoint_peer
                def checkpoint_peer_check(cycle, phase, current):
                    observed=verify_checkpoint_peer(workspace=fixture.profile["workspace"], machines=[current,peer_first], execute=execute)
                    return dict(cycle=cycle+1,phase=phase,**observed)
                from checkpoint_network_config import construct_gate_observer
                gate_observer=None
                if checkpoint_network_config.get('closed_gate') is not None:
                    gate_observer=construct_gate_observer(checkpoint_network_config,work=work,pool_root=fixture.profile['workspace'],
                        progress=progress.setdefault('checkpoint_closed_gate',{}))
                disk_strategy=cycle_strategy
                cycle_strategy=NetworkCheckpointCycles(disk_cycles=disk_strategy,execute=execute,vmctl=vmctl,common=common,project=project,machine=mid,
                    binary=Path(vmctl).parent/'lab-network-io',credential_file=checkpoint_network_config['credential_file'],
                    endpoint=checkpoint_network_config['endpoint'],run_id=checkpoint_network_config['run_id'],progress=progress.setdefault('checkpoint_network',{}),peer_check=checkpoint_peer_check,gate_observer=gate_observer)
                cycle_strategy.collect_historical=disk_strategy.collect_historical
                cycle_strategy.progress_path=work/'checkpoint-network-progress.json'
                cycle_strategy.progress['disk_workload']=disk_strategy.progress

        if android_config is not None:
            from android_managed_fixture import AndroidCycles, sampler
            android_progress=progress.setdefault('android_managed',{})
            cycle_strategy=AndroidCycles(disk=cycle_strategy,execute=execute,config=android_config,
                sample=sampler(workspace=fixture.profile['workspace'],state=state,execute=execute,progress=android_progress),progress=android_progress)
            cycle_strategy.progress_path=work/'android-checkpoint-progress.json'
        if checkpoint_file_io:
            from warm_file_cleanup_fixture import WarmFileCycles
            cycle_strategy=WarmFileCycles(work=work,binary=Path(vmctl).parent/'warm-file-client',vmctl=vmctl,origin=origin,ca_file=ca_file,password=password,project=project,first=first,peer=peer_first,execute=execute,sql=sql,progress=progress.setdefault('warm_file_cleanup',{}))
        if preview_idle:
            from preview_idle_fixture import PreviewIdleCycle
            cycle_strategy=PreviewIdleCycle(work=work,origin=origin,password=password,project=project,first=first,peer=peer_first,execute=execute,request=request,wait=wait,state=state,sql=sql,endpoint=endpoint,progress=progress.setdefault('preview_idle',{}),parent_deadline=deadline,preview_base_origin=preview_base_origin)
        try:
            if checkpoint_prelaunch_refusal:
                cold = None
                if checkpoint_cold_recovery:
                    from cold_recovery_fixture import ColdRecovery
                    if checkpoint_integrity_recovery:
                        from checkpoint_integrity_fixture import IntegrityRecovery
                        cold = IntegrityRecovery(progress.setdefault('checkpoint_integrity_recovery', {}), command, work, checkpoint_integrity_recovery)
                    elif checkpoint_cold_lifecycle:
                        from cold_lifecycle_fixture import ColdLifecycle
                        cold = ColdLifecycle(progress.setdefault('cold_lifecycle', {}), command, work)
                    elif checkpoint_cold_contained_recovery:
                        from cold_contained_recovery_fixture import ColdContainedRecovery
                        cold = ColdContainedRecovery(progress.setdefault('cold_contained_recovery', {}), command, work)
                    elif checkpoint_cold_launch_recovery:
                        from cold_launch_recovery_fixture import ColdLaunchRecovery
                        cold = ColdLaunchRecovery(progress.setdefault('cold_launch_recovery', {}), command, work)
                    elif checkpoint_cold_disposal:
                        from cold_disposal_fixture import ColdDisposal
                        cold = ColdDisposal(progress.setdefault('cold_disposal', {}), command, work)
                    else:
                        cold = ColdRecovery(progress.setdefault('cold_recovery', {}), command, work)
                from prelaunch_refusal_fixture import run as run_prelaunch
                run_prelaunch(work=work,execute=execute,request=request,wait=wait,state=state,roots=roots,endpoint=endpoint,project=project,first=first,peer=peer_first,vmctl=vmctl,common=common,sql=sql,progress=progress.setdefault('prelaunch_refusal',{}),cold_recovery=cold,fault_factory=getattr(cold, 'fault_factory', None))
            else:
                run_managed_checkpoint(admission_retry=admission_retry,execute=execute,cycle_strategy=cycle_strategy,request=request,wait=wait,state=state,roots=roots,endpoint=endpoint,project=project,first=first,peer=peer_first,vmctl=vmctl,common=common,sql=sql,progress=progress['managed_checkpoint'],ack_loss=checkpoint_ack_loss,dead_resume={'work':work,'progress':progress.setdefault('dead_resume_recovery',{})} if checkpoint_dead_resume else None)
        finally:
            if (preview_idle or checkpoint_file_io) and cycle_strategy is not None:
                cycle_strategy.cleanup()

        if checkpoint_file_io:
            check(progress['warm_file_cleanup'].get('file_cleanup_completed') is True,'Warm cleanup proof incomplete')
            progress['warm_file_cleanup']['completed']=True
        if idle_wake:
            from idle_wake_fixture import MaxRuntimeCycle
            fresh=[]
            for _ in range(2):
                code, admitted=request(endpoint,{'key':secrets.token_hex(16),'template_id':template['template']['id']})
                check(code==202,'Fresh max-runtime pair admission failed')
                fresh_id=admitted['machine']['id']
                progress['machine_ids'].append(fresh_id)
                fresh.append(wait(lambda machine_id=fresh_id:state('running',machine_id),'Fresh max-runtime guest did not run'))
            for machine in fresh:
                execute(write_markers+[secrets.token_hex(16)],machine_id=machine['id'])
            def fresh_execute(argv, machine_id=fresh[0]['id'], **kwargs):
                return execute(argv,machine_id=machine_id,**kwargs)
            def fresh_state(expected,machine_id=fresh[0]['id']):
                return state(expected,machine_id)
            max_key=secrets.token_hex(16)
            def max_terminal_wake():
                return request(endpoint+'/'+fresh[0]['id']+'/terminals',{'key':max_key,'open_spec':{'rows':24,'cols':80,'idle_timeout_ms':60000,'max_lifetime_ms':3600000}})
            max_strategy=MaxRuntimeCycle(request=request,wait=wait,state=fresh_state,sql=sql,endpoint=endpoint,machine=fresh[0]['id'],template_id=template['template']['id'],progress=progress['idle_wake'].setdefault('max_runtime',{}),terminal_wake=max_terminal_wake)
            run_managed_checkpoint(execute=fresh_execute,request=request,wait=wait,state=fresh_state,roots=roots,endpoint=endpoint,project=project,first=fresh[0],peer=fresh[1],vmctl=vmctl,common=common,sql=sql,progress=progress.setdefault('max_runtime_checkpoint',{}),cycle_strategy=max_strategy)
            progress['idle_wake']['max_runtime']['completed']=True
        check(digest(fixture.profile['rootfs']['path'])==provenance['root_sha256'] and digest(fixture.profile['data_disk']['path'])==provenance['data_sha256'],'Checkpoint candidate source changed')
        progress.update(completed=True,stage='complete',source_images_unchanged=True,reservations_released=True,deleted=True)
        if idle_wake:
            progress['idle_wake']['completed']=True
        if preview_idle:
            progress['preview_idle']['completed']=True
        return progress
    progress.update(root_data_peer_isolation=True,markers_written=True,stage='peer_network_isolation')
    # Obtain each target's address through the authenticated exec path, validate
    # the fixed private pool, and require local ping success before peer denial.
    addresses=[]
    for machine_id in (mid,peer_id):
        interfaces=json.loads(execute(['/usr/sbin/ip','-j','-4','addr','show','dev','eth0'],machine_id=machine_id))
        found=[item['local'] for interface in interfaces for item in interface.get('addr_info',[]) if item.get('family')=='inet']
        check(len(found)==1 and ipaddress.ip_address(found[0]) in ipaddress.ip_network('10.252.0.0/24'),'Unexpected guest network identity')
        addresses.append(found[0])
    check(addresses[0]!=addresses[1],'Candidates share guest IPv4 address')
    for index,machine_id in enumerate((mid,peer_id)):
        execute(['/usr/bin/busybox','ping','-c','1','-W','1',addresses[index]],timeout=5000,machine_id=machine_id)
        execute(['/bin/sh','-c','set -eu; if /usr/bin/busybox ping -c 1 -W 1 "$1" >/dev/null 2>&1; then exit 1; fi','sh',addresses[1-index]],timeout=5000,machine_id=machine_id)
    progress.update(distinct_boot_ids=True,distinct_runtime_uids=True,root_data_peer_isolation=True,bidirectional_peer_ping_denied=True,markers_written=True,stage='package_installation')
    def verify_peer(milestone):
        check(state('running',peer_id) is not None,'Peer left running state')
        check(execute(['/bin/cat','/proc/sys/kernel/random/boot_id'],machine_id=peer_id).strip()==peer_boot,'Peer rebooted during first guest lifecycle')
        check(execute(read_markers,machine_id=peer_id)==peer_marker*2,'Peer markers changed during first guest lifecycle')
        progress.setdefault('peer_preserved_after',[]).append(milestone)
    if preview_helper:
        from preview_helper_fixture import run as run_preview_helper
        progress['preview_helper']={}
        verify_preview_cold=run_preview_helper(work=work,vmctl=vmctl,origin=origin,ca_file=ca_file,password=password,project_id=project,machines=[first,peer_first],execute=execute,request=request,sql=sql,progress=progress['preview_helper'],parent_deadline=deadline)
    verify_gateway_cold=None
    try:
        if preview_gateway:
            from preview_gateway_fixture import run as run_preview_gateway
            progress['preview_gateway']={}
            verify_gateway_cold=run_preview_gateway(work=work,vmctl=vmctl,origin=origin,password=password,project_id=project,machines=[first,peer_first],execute=execute,sql=sql,progress=progress['preview_gateway'],parent_deadline=deadline,preview_base_origin=preview_base_origin)
        if browser_file_stream:
            from file_stream_browser_fixture import run as run_file_browser
            progress['browser_file_stream']={}
            verify_file_browser_restart=run_file_browser(work=work,origin=origin,password=password,project_id=project,machines=[first,peer_first],execute=execute,sql=sql,progress=progress['browser_file_stream'],parent_deadline=deadline)
        if file_stream:
            from file_stream_fixture import run as run_file_stream
            progress['file_stream']={}
            verify_file_stream_restart=run_file_stream(work=work,vmctl=vmctl,origin=origin,ca_file=ca_file,admin_state_dir=state_dir,project_id=project,machines=[first,peer_first],request=request,execute=execute,sql=sql,password=password,progress=progress['file_stream'],parent_deadline=deadline,faults=file_stream_faults,retention=file_stream_retention,replay=file_stream_replay,integrity=file_stream_integrity,retention_node_pid=retention_node_pid,retention_node_sha256=retention_node_sha256)
        if node_memory_pressure is not None:
            progress['stage']='node_memory_pressure'
            progress['node_memory_pressure']=node_memory_pressure()
            check(state('running') is not None and state('running',peer_id) is not None,'Guest state changed after node OOM')
            for index,(machine,record) in enumerate(zip((first,peer_first),started)):
                check(verify_runtime_ownership(fixture.profile['workspace'],machine,record)==progress['runtime_ownership'][index],'Guest process or owned resources changed during node OOM')
            check(execute(['/bin/cat','/proc/sys/kernel/random/boot_id']).strip()==before_boot and execute(read_markers)==marker*2,'First guest boot/data changed during node OOM')
            verify_peer('node_memory_pressure')
            progress['node_memory_pressure'].update(guest_processes_preserved=True,guest_boots_and_data_preserved=True)
            progress['stage']='package_installation'
        if terminal_gateway_crash or terminal_node_crash:
            restart=restart_node if terminal_node_crash else restart_gateway
            crash_name='node_crash' if terminal_node_crash else 'gateway_crash'
            check(callable(restart),'Owned process restart callback missing')
            from terminal_relay_fixture import run as run_terminal_relay
            def checked_process_restart():
                receipt=restart()
                probe=['/bin/cat','/proc/sys/kernel/random/boot_id','/candidate-root-marker','/data/candidate-data-marker']
                check(state('running') is not None and state('running',peer_id) is not None,'Guest left running state during relay crash')
                check(execute(probe)==before_boot+'\n'+marker*2,'First guest boot or data changed during relay crash')
                check(execute(probe,machine_id=peer_id)==peer_boot+'\n'+peer_marker*2,'Peer boot or data changed during relay crash')
                progress.setdefault('peer_preserved_after',[]).append(crash_name)
                receipt.update(guest_boots_preserved=True,peer_data_preserved=True)
                return receipt
            progress_key='terminal_'+crash_name
            progress['stage']=progress_key
            progress[progress_key]={}
            verify_terminal_restart=run_terminal_relay(work=work,origin=origin,ca_file=ca_file,password=password,project_id=project,machine_id=mid,progress=progress[progress_key],parent_deadline=deadline,sql=sql,gateway_crash=terminal_gateway_crash,restart_gateway=checked_process_restart if terminal_gateway_crash else None,node_crash=terminal_node_crash,restart_node=checked_process_restart if terminal_node_crash else None)
            fixture.terminal_relay_cleanup=verify_terminal_restart.cleanup
            progress['stage']='package_installation'
        if terminal_guest_crash:
            from guest_agent_crash_fixture import restart as restart_guest_agent
            from terminal_relay_fixture import run as run_terminal_relay
            check(callable(host_process_identity),'Host identity observer absent')
            def checked_guest_restart(probe_path):
                host_before=host_process_identity()
                receipt=restart_guest_agent(execute,probe_path,digest(fixture.guest))
                probe=['/bin/cat','/proc/sys/kernel/random/boot_id','/candidate-root-marker','/data/candidate-data-marker']
                check(execute(probe)==before_boot+'\n'+marker*2,'Guest boot or data changed during agent crash')
                check(execute(probe,machine_id=peer_id)==peer_boot+'\n'+peer_marker*2,'Peer boot or data changed during agent crash')
                check(host_process_identity()==host_before,'Host process changed during guest agent crash')
                progress.setdefault('peer_preserved_after',[]).append('guest_agent_crash')
                receipt.update(guest_boots_preserved=True,peer_data_preserved=True,host_processes_preserved=True)
                return receipt
            progress['stage']='terminal_guest_crash'
            progress['terminal_guest_crash']={}
            verify_terminal_restart=run_terminal_relay(work=work,origin=origin,ca_file=ca_file,password=password,project_id=project,machine_id=mid,progress=progress['terminal_guest_crash'],parent_deadline=deadline,sql=sql,guest_crash=True,restart_guest=checked_guest_restart)
            fixture.terminal_relay_cleanup=verify_terminal_restart.cleanup
            progress['stage']='package_installation'
        package=install_candidate_package(execute,peer_id,progress,deadline)
        execute(['/bin/sh','-c','set -eu; hello >/dev/null; sync'])
        if helper_crash_recovery:
            check(callable(recover_helper),'Owned helper crash callback missing')
            progress.update(stage='helper_crash_recovery',helper_crash_recovery={'completed':False,'stage':'stop_intents'})
            recovery=progress['helper_crash_recovery']
            recovery['original_candidate_generation']=progress['qualification']['generation']
            recovery['original_machine_generations']=[machine['node_generation_sha256'] for machine in (first,peer_first)]
            check(all(value==recovery['original_candidate_generation'] for value in recovery['original_machine_generations']),'Initial candidate generation binding differs')
            command('systemctl','stop','shapebox-node.service')
            for machine_id in (mid,peer_id):
                check(request(endpoint+'/'+machine_id+'/stop',{'key':secrets.token_hex(16)})[0]==202,'Pre-crash stop intent rejected')
            recovery['stop_intents_submitted']=True
            recover_helper(progress['runtime_ownership'][:2],recovery,deadline)
            # Root recovery changes only host ownership. Existing CP Stop intents
            # must still reconcile normally; no database-state edits substitute.
            sql("DO $$ BEGIN IF (SELECT count(*) FROM machine_reservations WHERE released_at IS NULL) <> 2 THEN RAISE EXCEPTION 'recovery released machine reservation'; END IF; END $$")
            command('systemctl','start','shapebox-node.service')
            stopped_first=wait(lambda:state('stopped'),'Recovered first stop did not reconcile')
            stopped_peer=wait(lambda:state('stopped',peer_id),'Recovered peer stop did not reconcile')
            check(stopped_first['generation']==first['generation'] and stopped_peer['generation']==peer_first['generation'],'Recovery changed machine generation before explicit start')
            from helper_crash_fixture import requalify, stop_completions, start_capture
            completions=wait(lambda:stop_completions(identity_path.parent,(first,peer_first),progress['runtime_ownership'][:2],node_id),'Recovered Stop server acknowledgements did not become durable')
            for completion in completions:
                stop_id=completion['operation_id'];create_id=completion['create_operation_id']
                sql("DO $$ BEGIN IF NOT EXISTS(SELECT 1 FROM machine_stops s JOIN machine_reservations r ON r.machine_id=s.machine_id JOIN operations o ON o.id=s.operation_id WHERE s.operation_id='"+stop_id+"' AND s.create_operation_id='"+create_id+"' AND s.completed_at IS NOT NULL AND o.status='succeeded' AND r.compute_released_at IS NOT NULL AND r.released_at IS NULL) THEN RAISE EXCEPTION 'stop authority incomplete'; END IF; END $$")
            recovery.update(stop_intents_completed=True,stop_completions=completions)
            qualification=requalify(command=command,identity_path=identity_path,wait=wait,request=request,progress=recovery)
            generation=qualification['receipt']['host_generation']
            check(generation['runtime_profile_sha256']==shape_sha and generation['artifacts']['rootfs']==provenance['root_sha256'] and generation['artifacts']['data_disk']==provenance['data_sha256'],'Recovered qualification changed candidate artifact tuple')
            for machine_id in (mid,peer_id):
                start_capture(request,endpoint+'/'+machine_id+'/start',machine_id,recovery)
            recovered_first=wait(lambda:state('running'),'Recovered first guest did not cold start')
            recovered_peer=wait(lambda:state('running',peer_id),'Recovered peer did not cold start')
            check(recovered_first['generation']==first['generation']+1 and recovered_peer['generation']==peer_first['generation']+1,'Recovered explicit start generation differs')
            recovered_boot=execute(['/bin/cat','/proc/sys/kernel/random/boot_id']).strip()
            recovered_peer_boot=execute(['/bin/cat','/proc/sys/kernel/random/boot_id'],machine_id=peer_id).strip()
            check(recovered_boot!=before_boot and recovered_peer_boot!=peer_boot and recovered_boot!=recovered_peer_boot,'Helper-loss recovery adopted an old guest boot')
            check(execute(read_markers)==marker*2 and execute(read_markers,machine_id=peer_id)==peer_marker*2,'Helper-loss recovery changed retained markers')
            check(execute(['/bin/sh','-c',"set -eu; hello >/dev/null; dpkg-query -W -f='${Version}' hello"]).strip()==package,'Helper-loss recovery lost installed package')
            recovery.update(completed=True,stage='cold_starts_verified',explicit_cold_starts=True,old_boots_not_adopted=True,root_data_preserved=True,peer_data_preserved=True,package_preserved=True,retained_reservations=True,initial_generations=[first['generation'],peer_first['generation']],recovered_generations=[recovered_first['generation'],recovered_peer['generation']])
            first,peer_first=recovered_first,recovered_peer
            before_boot,peer_boot=recovered_boot,recovered_peer_boot
            for machine in (first,peer_first):
                record=json.loads((roots/machine['operation_id']/'persistent'/(machine['current_operation_id']+'.started.json')).read_text())
                progress['runtime_ownership'].append(verify_runtime_ownership(fixture.profile['workspace'],machine,record))
        if paired_snapshots:
            from paired_snapshot_fixture import run as run_paired_snapshots
            progress['paired_snapshots']={}
            publication=None
            verify_after_delete=None
            if publication_destination is not None:
                from publication_fixture import run as run_publication
                interruption=None
                cancellation=None
                if publication_worker_crash:
                    from publication_crash_fixture import make_callback
                    interruption=make_callback(work=work,workspace=Path(fixture.profile['workspace']),request=request,sql=sql,gateway_pid=publication_gateway_pid,expected_node_sha256=digest(vmctl.parent/'node-agent'),observer_binary=vmctl.parent/'lab-publication-observe',progress=progress['paired_snapshots'].setdefault('worker_crash',{}))
                if publication_memory_pressure:
                    from publication_memory_fixture import make_callback
                    interruption=make_callback(work=work,workspace=Path(fixture.profile['workspace']),request=request,sql=sql,gateway_pid=publication_gateway_pid,expected_node_sha256=digest(vmctl.parent/'node-agent'),observer_binary=vmctl.parent/'lab-publication-observe',progress=progress['paired_snapshots'].setdefault('worker_memory_pressure',{}))
                if publication_cancellation:
                    from publication_cancel_fixture import make_callback
                    cancellation=make_callback(work=work,workspace=Path(fixture.profile['workspace']),request=request,sql=sql,wait=wait,gateway_pid=publication_gateway_pid,expected_node_sha256=digest(vmctl.parent/'node-agent'),observer_binary=vmctl.parent/'lab-publication-observe',progress=progress['paired_snapshots'].setdefault('worker_cancellation',{}))
                if publication_memory_cancel:
                    from publication_memory_cancel_fixture import make_callback
                    cancellation=make_callback(work=work,workspace=Path(fixture.profile['workspace']),request=request,sql=sql,wait=wait,gateway_pid=publication_gateway_pid,expected_node_sha256=digest(vmctl.parent/'node-agent'),observer_binary=vmctl.parent/'lab-publication-observe',progress=progress['paired_snapshots'].setdefault('worker_memory_cancellation',{}))
                def publication(**kwargs):
                    published=run_publication(**kwargs,interrupt_upload=interruption,cancel_upload=cancellation,timeout_seconds=1800 if publication_worker_crash or publication_managed_restore or publication_memory_pressure else 600)
                    if publication_memory_pressure:interruption.finalize(published)
                    return published
                def verify_after_delete(published):
                    if publication_cancellation or publication_memory_cancel:
                        record=work/'publication-cancel-cleanup.json'
                        completed=subprocess.run([str(vmctl.parent/'lab-publication-cancel-cleanup'),'--record',str(record)],capture_output=True,text=True,timeout=1000)
                        check(completed.returncode==0,'Canceled publication exact-key cleanup failed')
                        evidence=json.loads(completed.stdout)
                        check(evidence.get('completed') and evidence.get('cleanup_completed') and evidence.get('publication_id')==published['id'] and evidence.get('remote_reconstruction_verified') is False,'Canceled cleanup evidence mismatch')
                        sql("DO $$ BEGIN UPDATE snapshot_publication_reservations SET remote_released_at=clock_timestamp() WHERE publication_id='"+published['id']+"' AND remote_released_at IS NULL AND staging_released_at IS NOT NULL; IF NOT FOUND THEN RAISE EXCEPTION 'Canceled fixture remote charge release mismatch'; END IF; END $$;")
                        evidence['remote_charge_released_by_disposable_fixture']=True
                        progress['paired_snapshots']['publication'].update(remote_charge_retained=False,remote_charge_released_by_disposable_fixture=True)
                        return evidence
                    record=work/'publication-verification.json'
                    fd=os.open(record,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
                    with os.fdopen(fd,'w') as stream:
                        json.dump({'backend_file':str(work/'publication-backend.json'),'publication':published},stream);stream.flush();os.fsync(stream.fileno())
                    progress['paired_snapshots']['publication']['verification_record']=str(record)
                    completed=subprocess.run([str(vmctl.parent/'lab-publication-verify'),'--record',str(record),'--cleanup'],capture_output=True,text=True,timeout=1000)
                    check(completed.returncode==0,'Publication reconstruction or exact-key cleanup failed')
                    evidence=json.loads(completed.stdout)
                    check(evidence.get('completed') and evidence.get('cleanup_completed') and evidence.get('publication_id')==published['id'],'Publication reconstruction evidence mismatch')
                    # This disposable fixture owns one publication in a unique prefix.
                    # Exact object absence was verified; this is not a product GC API.
                    check(len(published['id'])==32 and all(c in '0123456789abcdef' for c in published['id']),'Invalid cleanup publication ID')
                    sql("DO $$ BEGIN UPDATE snapshot_publication_reservations SET remote_released_at=clock_timestamp() WHERE publication_id='"+published['id']+"' AND remote_released_at IS NULL AND staging_released_at IS NOT NULL; IF NOT FOUND THEN RAISE EXCEPTION 'Fixture remote charge release mismatch'; END IF; END $$;")
                    evidence['remote_charge_released_by_disposable_fixture']=True
                    progress['paired_snapshots']['publication'].update(remote_charge_retained=False,remote_charge_released_by_disposable_fixture=True)
                    return evidence
            abort_import=None
            if publication_import_abort:
                from publication_import_abort_fixture import make_callback
                abort_import=make_callback(work=work,workspace=Path(fixture.profile['workspace']),gateway_pid=publication_gateway_pid,expected_node_sha256=digest(vmctl.parent/'node-agent'),request=request,wait=wait,state=state,sql=sql)
            run_paired_snapshots(execute=execute,request=request,wait=wait,state=state,roots=roots,state_directory=identity_path.parent,node_id=node_id,endpoint=endpoint,project=project,first=first,peer_id=peer_id,verify_peer=verify_peer,sql=sql,command=command,progress=progress['paired_snapshots'],initrd_sha=provenance['initrd']['sha256'],publication=publication,verify_published_after_delete=verify_after_delete,managed_publication_restore=publication_managed_restore,abort_import=abort_import)
            if publication_destination is not None:
                progress['paired_snapshots'].update(all_reservations_released=True,publication_remote_charge_retained=False,disposable_remote_objects_deleted=True)
            check(digest(fixture.profile['rootfs']['path'])==provenance['root_sha256'] and digest(fixture.profile['data_disk']['path'])==provenance['data_sha256'],'Candidate source changed')
            progress.update(completed=True,stage='complete',source_images_unchanged=True,reservations_released=True,local_machine_snapshot_reservations_released=True,publication_remote_charge_retained=False,deleted=True)
            return progress
        graceful=None
        if graceful_shutdown:
            from graceful_shutdown_fixture import GracefulShutdownFixture
            progress['graceful_shutdown']={}
            graceful=GracefulShutdownFixture(execute=execute,request=request,wait=wait,state=state,roots=roots,state_directory=identity_path.parent,node_id=node_id,endpoint=endpoint,progress=progress['graceful_shutdown'])
            first,before_boot=graceful.negative(first,before_boot)
            verify_peer('forced_negative_cold_restart')
            recovered_record=json.loads((roots/first['operation_id']/'persistent'/(first['current_operation_id']+'.started.json')).read_text())
            progress['runtime_ownership'].append(verify_runtime_ownership(fixture.profile['workspace'],first,recovered_record))
            graceful.prepare_writes()
        progress.update(markers_written=True,stage='cold_restart')
        if preview_helper:
            preview_callback_method(verify_preview_cold,'before_stop')
        if graceful is not None:
            graceful.stop(first,before_boot,True)
        else:
            check(request(endpoint+'/'+mid+'/stop',{'key':secrets.token_hex(16)})[0]==202,'Candidate stop rejected');wait(lambda:state('stopped'),'Candidate did not stop')
        if preview_helper:
            preview_callback_method(verify_preview_cold,'after_stop')
        verify_peer('first_stop')
        check(request(endpoint+'/'+mid+'/start',{'key':secrets.token_hex(16)})[0]==202,'Candidate restart rejected');second=wait(lambda:state('running'),'Candidate did not restart')
        check(second['generation']==first['generation']+1,'Cold restart generation unchanged')
        after_boot=execute(['/bin/cat','/proc/sys/kernel/random/boot_id']).strip();check(after_boot!=before_boot,'Cold restart reused boot')
        second_record=json.loads((roots/second['operation_id']/'persistent'/(second['current_operation_id']+'.started.json')).read_text())
        progress['runtime_ownership'].append(verify_runtime_ownership(fixture.profile['workspace'],second,second_record))
        check(execute(['/bin/cat','/candidate-root-marker','/data/candidate-data-marker'])==marker*2,'Cold restart lost markers')
        check(execute(['/bin/sh','-c',"set -eu; hello >/dev/null; dpkg-query -W -f='${Version}' hello"]).strip()==package,'Installed package lost')
        verify_peer('first_cold_restart')
        if graceful is not None:
            graceful.verify_readback()
        if preview_gateway:
            verify_gateway_cold(second)
        if preview_helper:
            verify_preview_cold(second)
        if browser_file_stream:
            verify_file_browser_restart(second)
        if file_stream:
            progress['stage']='file_stream_cold_restart'
            verify_file_stream_restart(second)
        if guest_files_api:
            progress['stage']='guest_file_api_cold_restart'
            verify_guest_files_restart(second)
        if terminal_relay or terminal_gateway_crash or terminal_node_crash or terminal_guest_crash:
            progress['stage']='terminal_relay_cold_restart'
            verify_terminal_restart(second)
        if guest_pty:
            progress['stage']='guest_pty_cold_restart'
            check(deadline-time.monotonic()>=60,'Insufficient remaining PTY cold-restart budget')
            verify_guest_pty_restart(pty_start_command(second))
        progress.update(second_generation=second['generation'],boot_changed=True,root_data_preserved=True,package_preserved=True,stage='first_deletion')
        check(request(endpoint+'/'+mid+'/delete',{'key':secrets.token_hex(16)})[0]==202,'Running deletion rejected');wait(lambda:state('deleted'),'Candidate did not delete')
        verify_peer('first_deletion')
        progress.update(first_deleted=True,stage='peer_deletion')
        def delete_peer():
            check(request(endpoint+'/'+peer_id+'/delete',{'key':secrets.token_hex(16)})[0]==202,'Peer deletion rejected')
            wait(lambda:state('deleted',peer_id),'Peer candidate did not delete')
            sql("DO $$ BEGIN IF EXISTS(SELECT 1 FROM machine_reservations WHERE released_at IS NULL) THEN RAISE EXCEPTION 'candidate reservation retained'; END IF; END $$")
            return {'completed':True,'reservations_released':True}
        if resource_probe is not None:
            check(request(endpoint+'/'+peer_id+'/stop',{'key':secrets.token_hex(16)})[0]==202,'Envelope peer stop rejected')
            wait(lambda:state('stopped',peer_id),'Envelope peer did not stop')
            verify_drift_cleanup(baseline=resource_baseline,scoped_drift=resource_probe.scoped_drift,observe_denied=resource_probe.observe_denied,historical_cleanup=delete_peer,observe=resource_probe.observe,progress=progress['resource_envelope'].setdefault('drift_cleanup',{}))
        else:
            check(request(endpoint+'/'+peer_id+'/delete',{'key':secrets.token_hex(16)})[0]==202,'Peer running deletion rejected')
            wait(lambda:state('deleted',peer_id),'Peer candidate did not delete')
        progress.update(peer_deleted=True,stage='reservation_and_source_checks')
        sql("DO $$ BEGIN IF EXISTS(SELECT 1 FROM machine_reservations WHERE released_at IS NULL) THEN RAISE EXCEPTION 'candidate reservation retained'; END IF; END $$")
        check(digest(fixture.profile['rootfs']['path'])==provenance['root_sha256'] and digest(fixture.profile['data_disk']['path'])==provenance['data_sha256'],'Candidate source changed')
        progress.update({'provenance':provenance,'qualification':qualification,'machine_id':mid,'first_generation':first['generation'],'second_generation':second['generation'],'boot_changed':True,'root_data_preserved':True,'package':'hello','package_version':package,'exec_ids':exec_ids,'deleted':True,'source_images_unchanged':True,'unqualified_shape_and_artifacts_denied':True,'reservations_released':True,'completed':True,'stage':'complete'})
        return progress
    finally:
        if verify_gateway_cold is not None:
            preview_callback_method(verify_gateway_cold,'cleanup')
        if preview_helper:
            preview_callback_method(verify_preview_cold,'cleanup')
