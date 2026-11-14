"""Fresh desktop candidate acceptance; browser proof is an explicit external receipt."""
from contextlib import contextmanager
import ipaddress
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import stat
import subprocess
import time
from urllib.parse import urlsplit
from linux_product_fixture import check,digest
from browser_machine_fixture import _read_private,_write_private,_route,_Relay

SHAPE=dict(version=1,vcpus=2,memory_mib=2048,overhead_mib=512,disk_mib=6144,snapshot_mib=6144,pids_max=256)
SHAPE_SHA=hashlib.sha256(json.dumps(SHAPE,separators=(',',':')).encode()).hexdigest()
BROWSER_CHECKS=frozenset(('desktop_rendered','control_input','viewer_rendered','viewer_input_refused','renewed_over_40_seconds','firefox_launched','console_clean','disconnect_closed','revocation_closed'))

def browser_checks(phase):
    check(phase in ('initial','cold_restart'),'Invalid browser phase')
    return BROWSER_CHECKS | ({'lifecycle_stream_closed','stale_generation_refused'} if phase=='cold_restart' else {'reconnected_stream_active'})

def forwarding_preflight():
    """Refuse adoption before any fixture provisioning or network mutation."""
    from managed_forwarding_reboot import DATA,UNIT_ROOT,UNITS,run
    paths=(DATA/'service-network',UNIT_ROOT/UNITS[2])
    check(not any(p.exists() or p.is_symlink() for p in paths),'Existing forwarding ownership must not be adopted')
    state=run('systemctl','show',UNITS[2],'--property=LoadState','--value',check=False)
    check(state.stdout.strip()==b'not-found','Existing forwarding service must not be adopted')


def configure_forwarding(config):
    config['managed_ipv4_forwarding']=True


def record_forwarding(plan,work):
    from managed_forwarding_reboot import private
    before=plan['forwarding']['before']
    check(isinstance(before,dict) and before.get('values',{}).get('ip_forward') in (0,1),'Missing forwarding baseline')
    private(work/'forwarding-fixture-original.json',before)


def cleanup_forwarding(context):
    # Propagate failure: caller retains configuration and recovery journals.
    from managed_forwarding_reboot import before_cleanup
    before_cleanup(context)


def runtime_contract(trust):
    return {'trust_file':trust,'capacity':{'uid_base':200000,'gid_base':200000,'vcpus':2,'memory_mib':2560,'disk_mib':12288},'qualification_reserve':{'vcpus':2,'memory_mib':2560,'disk_mib':12288}}

def disk_preflight():
    # Match runtime admission: full fleet plus qualification disk reservations,
    # including each shape's snapshot budget and the fixed 768MiB free floor.
    budget_mib=SHAPE['disk_mib']+SHAPE['snapshot_mib']
    required=(2*budget_mib+768)<<20
    fs=os.statvfs('/var/lib/agents-cloud')
    available=fs.f_bavail*fs.f_frsize
    check(available>=required,'Desktop acceptance needs full fleet and qualification disk budgets plus 768MiB free')
    return {'available_bytes':available,'required_bytes':required,'fleet_disk_mib':budget_mib,'qualification_disk_mib':budget_mib,'free_floor_mib':768,'measurement':'statvfs_bavail_times_frsize'}


def prepare(fixture,directory):
    candidate=Path(directory)
    check(candidate.is_absolute() and candidate.parent==Path('/var/lib/agents-cloud/desktop-images') and candidate.name.startswith('candidate-') and not candidate.is_symlink(),'Invalid desktop candidate path')
    info=candidate.stat();check(info.st_uid==0 and stat.S_IMODE(info.st_mode)==0o700,'Desktop candidate protections differ')
    disk=disk_preflight()
    manifest=json.loads((candidate/'build-manifest.json').read_text())
    check(manifest.get('root_bytes')==4<<30 and manifest.get('data_bytes')==1<<30 and manifest.get('qualified') is False and manifest.get('template')=='linux-desktop' and manifest.get('desktop_policy')=='rfb3.8-raw-v1' and manifest.get('firefox_version')=='160.0','Desktop manifest differs')
    check(manifest['snapshot_url']=='https://snapshot.ubuntu.com/ubuntu/20261111T000000Z','Desktop snapshot differs')
    rows={line.split(maxsplit=1)[1].lstrip('*'):line.split(maxsplit=1)[0] for line in (candidate/'SHA256SUMS').read_text().splitlines()}
    for name,sha in rows.items():
        relative=Path(name);check(not relative.is_absolute() and '..' not in relative.parts,'Unsafe candidate manifest path')
        path=candidate/relative;check(path.is_file() and not path.is_symlink() and digest(path)==sha,'Desktop input changed: '+name)
    check(rows.get('root.ext4') and rows.get('data.ext4') and rows.get('guest-agent')==digest(fixture.guest),'Desktop guest binary differs')
    check(rows.get('firefox-KEY')=='b0c538f0f145fa902ac55455d92d4e9a627c2c6865d79c81b280bcb55d75b798' and rows.get('firefox-SHA512SUMS')=='8ed08e26b7925dac723701b458ac8dab2983711f6104828a8fbd22be543445bf','Firefox signed inputs differ')
    with (candidate/'firefox.tar.xz').open('rb') as stream:
        check(hashlib.file_digest(stream,'sha512').hexdigest()=='e9c7ed0d4abc6eb3648c2c5652bd325e690423ef49414ef201eac59c0932ea8ec52260cf652510b2c98971c7e7eb36e6be8101d87cae17c6dd28ed763bac32a6','Firefox archive differs')
    check(rows.get('base.tar.gz')=='e77b6f10c2590cef872b33ee9f635a0e3fd1f57fb074c0e52b5c7f56147a0c86','Base input differs')
    keyrings=[]
    for name in ('ubuntu-archive-keyring.gpg','ubuntu-cloudimage-keyring.gpg','ubuntu-cdimage-keyring.gpg'):
        key=Path('/usr/share/keyrings')/name
        if key.is_file() and not key.is_symlink():
            st=key.stat();check(st.st_uid==0 and st.st_mode&0o022==0,'Unsafe signing keyring');keyrings+=['--keyring',str(key)]
    check(keyrings,'No distribution signing keys')
    subprocess.run(['gpgv',*keyrings,str(candidate/'ubuntu-SHA256SUMS.gpg'),str(candidate/'ubuntu-SHA256SUMS')],check=True,capture_output=True,timeout=10)
    metadata=list((candidate/'apt-metadata').glob('*_InRelease'));check(len(metadata)==3,'Snapshot suites missing')
    for path in metadata:subprocess.run(['gpgv','--keyring','/usr/share/keyrings/ubuntu-archive-keyring.gpg',str(path)],check=True,capture_output=True,timeout=10)
    for line in (candidate/'apt-inputs.sha256').read_text().splitlines():
        sha,name=line.split(maxsplit=1);relative=Path(name.lstrip('*'));check(not relative.is_absolute() and '..' not in relative.parts and relative.parts[0] in ('apt-metadata','package-archives'),'Unsafe apt input');check(digest(candidate/relative)==sha,'Apt input changed')
    check(not any(Path(fixture.profile['workspace']).iterdir()),'Desktop workspace not fresh')
    fixture.profile.update(runtime_profile=SHAPE,runtime_profile_sha256=SHAPE_SHA,rootfs={'path':str(candidate/'root.ext4'),'sha256':rows['root.ext4']},data_disk={'path':str(candidate/'data.ext4'),'sha256':rows['data.ext4']})
    (fixture.root/'profile.json').write_text(json.dumps(fixture.profile))
    return {'disk_preflight':disk,'directory':str(candidate),'manifest_sha256':digest(candidate/'build-manifest.json'),'root_sha256':rows['root.ext4'],'data_sha256':rows['data.ext4'],'shape':SHAPE,'shape_sha256':SHAPE_SHA,'firefox_version':'160.0'}

@contextmanager
def browser_relay(origin,progress):
    parsed=urlsplit(origin)
    check(parsed.scheme=='https' and parsed.hostname in ('127.0.0.1','localhost') and parsed.port and not parsed.username and not parsed.password and parsed.path in ('','/') and not parsed.query and not parsed.fragment,'Desktop browser requires loopback TLS')
    source,gateway=_route()
    relay=_Relay(source,gateway,('127.0.0.1',parsed.port),idle_seconds=90,max_bytes=256<<20,lifetime_seconds=1200)
    progress['relay_closed']=False
    try:
        yield {'relay_ip':source,'relay_port':relay.port}
    finally:
        try:
            relay.close()
            progress['relay_closed']=True
        except BaseException:
            progress['completed']=False
            raise

def browser_hold(work,origin,password,project,machine,phase,progress,deadline,relay=None):
    parsed=urlsplit(origin);check(parsed.scheme=='https' and parsed.hostname in ('127.0.0.1','localhost') and parsed.port and not parsed.username and not parsed.query and not parsed.fragment,'Desktop browser requires loopback TLS')
    info=work.lstat();check(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode)==0o700 and info.st_uid==os.geteuid(),'Unsafe browser workdir')
    check(isinstance(relay,dict) and set(relay)=={'relay_ip','relay_port'} and type(relay['relay_port']) is int and 0<relay['relay_port']<=65535 and not ipaddress.IPv4Address(relay['relay_ip']).is_loopback,'Desktop parent relay missing')
    required=browser_checks(phase)
    token=secrets.token_hex(16);connection=work/'desktop-browser-connection.json';done=work/('desktop-browser-'+phase+'-done.json')
    check(not connection.exists() and not done.exists(),'Desktop browser files already exist')
    _write_private(connection,{'origin':origin,'email':'node-lab@example.test','password':password,'project_id':project,'machine_id':machine,'phase':phase,'receipt_id':token,'viewer_email':'desktop-viewer@example.test','required_checks':sorted(required),'completion_file':str(done),'tunnel_required':True,**relay})
    progress.update(stage='awaiting_browser_'+phase,browser_receipt_pending=True)
    hold_end=min(deadline,time.monotonic()+1200)
    try:
        while time.monotonic()<hold_end:
            receipt=_read_private(done)
            if receipt is not None:
                check(set(receipt)=={'project_id','machine_id','phase','receipt_id','checks'} and receipt['project_id']==project and receipt['machine_id']==machine and receipt['phase']==phase and receipt['receipt_id']==token and isinstance(receipt['checks'],dict) and set(receipt['checks'])==required and all(v is True for v in receipt['checks'].values()),'Invalid desktop browser receipt')
                progress.setdefault('browser',{})[phase]={'checks':receipt['checks'],'receipt_id':token};progress['browser_receipt_pending']=False;return
            time.sleep(.25)
        raise RuntimeError('Desktop browser receipt timed out')
    finally:
        connection.unlink(missing_ok=True);done.unlink(missing_ok=True)

def run(*,work,fixture,provenance,request,command,vmctl,origin,password,ca_file,sql,progress,**unused):
    deadline=time.monotonic()+3000;identity_path=Path('/var/lib/agents-cloud/service-agent/identity.json')
    def wait(fn,message,seconds=180):
        end=min(deadline,time.monotonic()+seconds)
        while time.monotonic()<end:
            value=fn()
            if value:return value
            time.sleep(.5)
        raise RuntimeError(message)
    def qualified():
        value=json.loads(identity_path.read_text()).get('qualification',{});return value if value.get('accepted') else None
    qualification=wait(qualified,'Desktop qualification failed');generation=qualification['receipt']['host_generation']
    check(generation['runtime_profile']==SHAPE and generation['runtime_profile_sha256']==SHAPE_SHA,'Desktop qualified shape differs')
    check(generation['artifacts']['rootfs']==provenance['root_sha256'] and generation['artifacts']['data_disk']==provenance['data_sha256'],'Desktop qualified artifacts differ')
    node=json.loads(identity_path.read_text())['node_id'];code,projects=request('/v1/projects');check(code==200 and len(projects['projects'])==1,'Desktop project unavailable');project=projects['projects'][0]['id']
    code,policy=request('/v1/node-artifact-policies',{'pool':'lab','key':secrets.token_hex(16),'artifacts':generation['artifacts']});check(code==200,'Desktop artifact approval failed')
    check(request('/v1/node-capacities/'+node,{'vcpus':2,'memory_mib':2560,'disk_mib':12288,'maintenance':False})[0]==204,'Desktop capacity rejected')
    check(request('/v1/project-quotas/'+project,{'pool':'lab','machines':1,'vcpus':2,'memory_mib':2560,'disk_mib':12288})[0]==204,'Desktop quota rejected')
    spec=dict(name='linux-desktop',pool='lab',artifact_policy_id=policy['id'],network_mode='restricted_ipv4_egress',runtime_profile=SHAPE,runtime_profile_sha256=SHAPE_SHA,**{k:SHAPE[k] for k in ('vcpus','memory_mib','overhead_mib','disk_mib','snapshot_mib')})
    code,template=request('/v1/machine-templates',{'key':secrets.token_hex(16),'spec':spec});check(code==200,'Desktop template rejected');endpoint='/v1/projects/'+project+'/machines'
    code,created=request(endpoint,{'key':secrets.token_hex(16),'template_id':template['template']['id']});check(code==202,'Desktop machine rejected');mid=created['machine']['id'];progress.update(machine_ids=[mid],machine_id=mid,qualification=qualification,stage='await_running')
    def state(expected):
        code,listing=request(endpoint);machine=next((v for v in listing.get('machines',[]) if v['id']==mid),None);return machine if code==200 and machine and machine.get('observed_state')==expected else None
    first=wait(lambda:state('running'),'Desktop machine not running');state_dir=work/'desktop-cli-state';common=['--origin',origin,'--ca-file',str(ca_file),'--state-dir',str(state_dir)]
    login=subprocess.run([str(vmctl),'user','login',*common,'--email','node-lab@example.test','--password-stdin'],input=(password+'\n').encode(),capture_output=True,timeout=20);check(login.returncode==0,'Desktop CLI login failed')
    def execute(argv):
        payload={'argv':argv,'env':[],'cwd':'/','timeout_ms':30000,'max_output_bytes':16384};done=subprocess.run([str(vmctl),'user','exec',*common,'--project',project,'--machine',mid,'--command-stdin','--request','desktop-'+secrets.token_hex(8),'--wait=true','--interval','1s','--timeout','120s'],input=json.dumps(payload).encode(),capture_output=True,timeout=125);check(done.returncode==0,'Desktop guestexec failed');row=json.loads(done.stdout);r=row.get('result') or {};check(row.get('status')=='completed' and r.get('exit_code')==0 and not r.get('timed_out') and not r.get('truncated'),'Desktop guestexec incomplete');return base64.b64decode(r.get('stdout',''),validate=True).decode()
    check(execute(['/opt/firefox/firefox','--version']).strip()=='Mozilla Firefox 160.0','Desktop browser version differs')
    marker=secrets.token_hex(16);execute(['/bin/sh','-c',"set -eu; systemctl is-active --quiet guest-desktop.service; printf '%s' '"+marker+"' > /data/home/desktop/acceptance-marker; chown 1000:1000 /data/home/desktop/acceptance-marker; chmod 600 /data/home/desktop/acceptance-marker"])
    viewer=secrets.token_hex(16);sql("INSERT INTO auth_users(id,email,password_hash) SELECT '"+viewer+"','desktop-viewer@example.test',password_hash FROM auth_users WHERE email='node-lab@example.test'; INSERT INTO project_memberships(project_id,user_id,role) VALUES('"+project+"','"+viewer+"','viewer')")
    with browser_relay(origin,progress) as relay:
        browser_hold(work,origin,password,project,mid,'initial',progress,deadline,relay)
        # Browser driver launches Firefox normally. Require a real nonroot content
        # process with seccomp filtering; do not infer sandboxing from command flags.
        sandbox=execute(['/bin/sh','-c',"set -eu; found=0; for p in /proc/[0-9]*; do test -r \"$p/cmdline\" || continue; tr '\\000' ' ' < \"$p/cmdline\" | grep -q -- '-contentproc' || continue; grep -q '^Uid:[[:space:]]*1000[[:space:]]' \"$p/status\" || continue; grep -q '^Seccomp:[[:space:]]*2$' \"$p/status\" || continue; found=1; done; test \"$found\" = 1; printf 'nonroot-content-seccomp2\\n'"])
        check(sandbox.strip()=='nonroot-content-seccomp2','Browser sandbox evidence missing');progress['browser_sandbox']='nonroot_content_process_seccomp2'
        check(request(endpoint+'/'+mid+'/stop',{'key':secrets.token_hex(16)})[0]==202,'Desktop stop rejected');wait(lambda:state('stopped'),'Desktop did not stop')
        check(request(endpoint+'/'+mid+'/start',{'key':secrets.token_hex(16)})[0]==202,'Desktop restart rejected');second=wait(lambda:state('running'),'Desktop did not restart');check(second['generation']>first['generation'],'Desktop incarnation unchanged')
        check(execute(['/bin/cat','/data/home/desktop/acceptance-marker'])==marker,'Desktop home marker lost')
        browser_hold(work,origin,password,project,mid,'cold_restart',progress,deadline,relay)
        check(request(endpoint+'/'+mid+'/delete',{'key':secrets.token_hex(16)})[0]==202,'Desktop deletion rejected');wait(lambda:state('deleted'),'Desktop not deleted')
        sql("DO $$ BEGIN IF EXISTS(SELECT 1 FROM machine_reservations WHERE released_at IS NULL) THEN RAISE EXCEPTION 'desktop reservation retained'; END IF; END $$")
        check(digest(fixture.profile['rootfs']['path'])==provenance['root_sha256'] and digest(fixture.profile['data_disk']['path'])==provenance['data_sha256'],'Desktop source mutated')
        progress.update(completed=True,stage='complete',home_persisted=True,reservations_released=True,source_images_unchanged=True,first_generation=first['generation'],second_generation=second['generation'])
        return progress
