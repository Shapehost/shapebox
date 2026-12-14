"""One qualified Android API machine; distinct from managed checkpoint acceptance."""
import hashlib
import json
from pathlib import Path
import re
import secrets
import time
from android_managed_contract import measure_local, local_headroom, SHAPE, SHAPE_SHA, MIB, bind_profile
from android_persistent_acceptance import validate_candidate, private_read, unique_object, KERNEL_SHA, TEXT_IME_SHA


def resources():
    slot=dict(vcpus=2,memory_mib=6144,disk_mib=24576)
    return dict(shape=dict(SHAPE),shape_sha256=SHAPE_SHA,runtime_capacity=dict(slot),
                qualification_reserve=dict(slot),project_quota=dict(machines=1,**slot),
                required_available_memory_bytes=14848*MIB,required_free_bytes=77824*MIB,required_vcpus=4)


def admit(observed):
    expected=resources()
    for key in ('runtime_capacity','qualification_reserve','project_quota'):
        values = observed.get(key)
        if not isinstance(values, dict) or values != expected[key] or any(type(v) is not int for v in values.values()):
            raise ValueError('Single Android '+key+' differs')
    for key,minimum in [('available_memory_bytes',expected['required_available_memory_bytes']),('free_bytes',expected['required_free_bytes']),('vcpus',expected['required_vcpus'])]:
        if type(observed.get(key)) is not int or observed[key]<minimum:raise ValueError('Insufficient single Android '+key)
    return expected


def runtime_contract(trust_file):
    r=resources()
    return dict(trust_file=trust_file,capacity=dict(uid_base=200000,gid_base=200000,**r['runtime_capacity']),qualification_reserve=r['qualification_reserve'])


def load(path,binary_directory):
    value=json.loads(private_read(Path(path),16384),object_pairs_hook=unique_object)
    if not isinstance(value,dict) or set(value)!={'candidate','apk','apk_sha256','kernel','source_commit','binary_sha256'}:raise ValueError('Unexpected Android API config')
    if not isinstance(value['source_commit'],str) or not re.fullmatch('[0-9a-f]{40}',value['source_commit']):raise ValueError('Invalid source pin')
    pins=value['binary_sha256']
    if not isinstance(pins,dict) or set(pins)!={'control-plane','node-agent','guest-agent','vmctl'}:raise ValueError('Four binary pins required')
    for name,pin in pins.items():
        if not isinstance(pin,str) or not re.fullmatch('[0-9a-f]{64}',pin) or hashlib.sha256(private_read(Path(binary_directory)/name,128<<20)).hexdigest()!=pin:raise ValueError('Binary pin mismatch')
    for name in ('candidate','apk','kernel'):
        p=Path(value[name])
        if not p.is_absolute() or str(p)!=value[name] or '..' in p.parts:raise ValueError('Noncanonical Android input')
    if not isinstance(value['apk_sha256'],str) or not re.fullmatch('[0-9a-f]{64}',value['apk_sha256']) or hashlib.sha256(private_read(Path(value['apk']),64<<20)).hexdigest()!=value['apk_sha256']:raise ValueError('APK pin mismatch')
    return dict(value,api_only=True)


def preflight(workspace=Path('/var/lib/agents-cloud/runs')):
    r = resources()
    observed = dict(runtime_capacity=r['runtime_capacity'], project_quota=r['project_quota'],
                    qualification_reserve=r['qualification_reserve'], **measure_local(workspace))
    admit(observed)
    return observed


def prepare(fixture,config):
    candidate=Path(config['candidate']);r=resources();preflight(Path(fixture.profile['workspace']))
    rows=validate_candidate(candidate,hashlib.sha256(Path(fixture.guest).read_bytes()).hexdigest())
    if 'busybox' not in rows or hashlib.sha256(private_read(Path(config['kernel']),64<<20)).hexdigest()!=KERNEL_SHA:raise ValueError('Android artifact pin mismatch')
    if any(Path(fixture.profile['workspace']).iterdir()):raise ValueError('Android workspace must be fresh')
    # Hashing the 12 GiB disk pair can outlast the initial capacity reading.
    observed = preflight(Path(fixture.profile['workspace']))
    fixture.profile=bind_profile(fixture.profile,kernel_path=config['kernel'],kernel_sha256=KERNEL_SHA,root_path=str(candidate/'root.ext4'),root_sha256=rows['root.ext4'],data_path=str(candidate/'data.ext4'),data_sha256=rows['data.ext4'],guest_profile_sha256=rows['android-profile.json'])
    (fixture.root/'profile.json').write_text(json.dumps(fixture.profile))
    return dict(directory=str(candidate),manifest_sha256=hashlib.sha256((candidate/'SHA256SUMS').read_bytes()).hexdigest(),root_sha256=rows['root.ext4'],data_sha256=rows['data.ext4'],shape=r['shape'],shape_sha256=r['shape_sha256'],android_api_resources=r,
                resource_observation=observed, resource_headroom=local_headroom(observed, r))

BROWSER_CHECKS=frozenset(('ordinary_session','describe_v2','upload_committed','installed_package_hash','package_list','package_launch','native_frame','native_png','tap_swipe_home_back','viewer_control_denied','cross_project_denied','foreign_session_denied','revocation_invalidates_export','console_clean'))

# Version two deliberately cannot credit the earlier APK/viewer-only checklist.
BROWSER_CHECKS |= frozenset(('bounded_logcat','managed_ime_installed_pin','literal_unicode_percent_visible',
    'text_replay_no_duplicate','managed_ime_default_selected','managed_ime_no_focus_refused','orientation_landscape','orientation_portrait','orientation_pointer_mapping',
    'stale_orientation_input_denied','rotation_invalidates_export','orientation_viewer_denied',
    'uninstall_completed','uninstall_absent_after_refresh','protected_helper_install_uninstall_denied'))
BROWSER_OPERATIONS=('describe','install','list','launch','logcat','text','orientation_landscape','orientation_portrait','uninstall','list_after_uninstall')
TEXT_PROBE='Literal %s 100% 中文 😀'
PLAN_GAPS=('authorized_private_session_scoped_raw_adb','scrcpy_transport_or_explicit_measured_alternative',
           'native_apk_fork_persistence_resume_and_100_cycles')

def _hex(value,size):return isinstance(value,str) and re.fullmatch('[0-9a-f]{'+str(size)+'}',value) is not None

def _expanded_browser_proofs(value):
    proofs=value['product_proofs'];ids=value['operation_ids'];binding=value['binding']
    if not isinstance(proofs,dict) or set(proofs)!={'results','logcat','text','orientation','uninstall'}:raise ValueError('Missing expanded product proofs')
    results=proofs['results'];required=set(BROWSER_OPERATIONS)-{'describe','install','list','launch'}
    if not isinstance(results,dict) or set(results)!=required:raise ValueError('Missing product operation results')
    for name,result in results.items():
        action='orientation' if name.startswith('orientation_') else 'list' if name=='list_after_uninstall' else name
        if not isinstance(result,dict) or set(result)!={'operation_id','action','status','binding','exit_code','timed_out','canceled','truncated'} or result['operation_id']!=ids[name] or result['action']!=action or result['status']!='completed' or type(result['exit_code']) is not int or result['exit_code']!=0 or any(result[k] is not False for k in ('timed_out','canceled','truncated')) or result['binding']!=binding:raise ValueError('Unconfirmed or foreign product result')
    log=proofs['logcat']
    if not isinstance(log,dict) or set(log)!={'bytes','sha256','truncated'} or type(log['bytes']) is not int or not 0<=log['bytes']<=1024 or not _hex(log['sha256'],64) or log['truncated'] is not False:raise ValueError('Invalid bounded log evidence')
    text=proofs['text'];expected=hashlib.sha256(TEXT_PROBE.encode()).hexdigest()
    if not isinstance(text,dict) or set(text)!={'helper_sha256','focused_package','submitted_sha256','observed_sha256','display_epoch','replay_operation_id','observed_occurrences'} or text['helper_sha256']!=TEXT_IME_SHA or text['submitted_sha256']!=expected or text['observed_sha256']!=expected or not _hex(text['display_epoch'],32) or text['replay_operation_id']!=ids['text'] or type(text['observed_occurrences']) is not int or text['observed_occurrences']!=1 or not isinstance(text['focused_package'],str) or not re.fullmatch(r'[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+',text['focused_package']) or len(text['focused_package'])>255:raise ValueError('Literal focused-app IME evidence missing')
    rotation=proofs['orientation']
    if not isinstance(rotation,dict) or set(rotation)!={'initial_epoch','landscape','portrait'} or not _hex(rotation['initial_epoch'],32) or text['display_epoch']!=rotation['initial_epoch']:raise ValueError('Missing initial display epoch')
    epochs={rotation['initial_epoch']}
    for name,width,height in [('landscape',1280,720),('portrait',720,1280)]:
        frame=rotation[name]
        if not isinstance(frame,dict) or set(frame)!={'epoch','ready','width','height','sha256','desktop_session_id'} or not _hex(frame['epoch'],32) or frame['epoch'] in epochs or frame['ready'] is not True or type(frame['width']) is not int or type(frame['height']) is not int or frame['width']!=width or frame['height']!=height or not _hex(frame['sha256'],64) or not _hex(frame['desktop_session_id'],32):raise ValueError('Unconfirmed native orientation frame')
        epochs.add(frame['epoch'])
    if rotation['landscape']['desktop_session_id']==rotation['portrait']['desktop_session_id']:raise ValueError('Rotation reused desktop session')
    uninstall=proofs['uninstall']
    if not isinstance(uninstall,dict) or set(uninstall)!={'package','absent','list_operation_id'} or uninstall['package']!=value['package'] or uninstall['absent'] is not True or uninstall['list_operation_id']!=ids['list_after_uninstall']:raise ValueError('Exact package removal evidence missing')


def validate_browser_receipt(value,*,token,project,machine,apk_sha256):
    expected={'receipt_id','project_id','machine_id','checks','operation_ids','transfer_id','package','installed_sha256','binding','screenshot','version','product_proofs'}
    if not isinstance(value,dict) or set(value)!=expected:raise ValueError('Unexpected Android browser receipt')
    if type(value['version']) is not int or value['version']!=2:raise ValueError('Expanded browser receipt version required')
    if value['receipt_id']!=token or value['project_id']!=project or value['machine_id']!=machine:raise ValueError('Foreign Android browser receipt')
    checks=value['checks']
    if not isinstance(checks,dict) or set(checks)!=BROWSER_CHECKS or not all(v is True for v in checks.values()):raise ValueError('Incomplete Android browser checks')
    ids=value['operation_ids']
    if not isinstance(ids,dict) or set(ids)!=set(BROWSER_OPERATIONS) or any(not isinstance(v,str) or not re.fullmatch('[0-9a-f]{32}',v) for v in ids.values()) or len(set(ids.values()))!=len(BROWSER_OPERATIONS):raise ValueError('Invalid Android operation identities')
    if not isinstance(value['transfer_id'],str) or not re.fullmatch('[0-9a-f]{32}',value['transfer_id']):raise ValueError('Invalid upload identity')
    if value['installed_sha256']!=apk_sha256 or not isinstance(value['package'],str) or not re.fullmatch(r'[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+',value['package']) or len(value['package'])>255:raise ValueError('Installed package proof missing')
    b=value['binding']
    if not isinstance(b,dict) or set(b)!={'version','guest_boot_id','agent_epoch','profile_sha256','container_id','container_epoch'} or b['version']!=2:raise ValueError('Missing v2 binding')
    patterns={'guest_boot_id':r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}','agent_epoch':'[0-9a-f]{32}','profile_sha256':'[0-9a-f]{64}','container_id':'[0-9a-f]{64}','container_epoch':'[0-9a-f]{64}'}
    if any(not isinstance(b[k],str) or not re.fullmatch(pattern,b[k]) for k,pattern in patterns.items()):raise ValueError('Invalid v2 binding')
    from android_persistent_acceptance import PROFILE,canonical
    if b['profile_sha256']!=hashlib.sha256(canonical(PROFILE)).hexdigest():raise ValueError('Foreign Android profile')
    shot=value['screenshot']
    if not isinstance(shot,dict) or set(shot)!={'width','height','sha256'} or shot['width']!=720 or shot['height']!=1280 or not isinstance(shot['sha256'],str) or not re.fullmatch('[0-9a-f]{64}',shot['sha256']):raise ValueError('Native screenshot proof missing')
    _expanded_browser_proofs(value)
    return value


def provision_test_identities(request,project):
    """Real admin APIs provision extra identities; never seed authorization rows."""
    result={}
    for role in ('operator','viewer','foreign_owner'):
        email='android-'+role.replace('_','-')+'-'+secrets.token_hex(6)+'@example.test'
        password=secrets.token_urlsafe(32)
        code,receipt=request('/v1/admin/users',{'key':secrets.token_hex(16),'spec':{'email':email},'password':password})
        user=receipt.get('user_id','')
        if code!=200 or not isinstance(user,str) or not re.fullmatch('[0-9a-f]{32}',user):raise ValueError('Android test user provisioning unconfirmed; do not retry with another key')
        result[role]={'email':email,'password':password,'user_id':user}
    for role in ('operator','viewer'):
        code,membership=request('/v1/admin/projects/'+project+'/members/'+result[role]['user_id'],{'key':secrets.token_hex(16),'spec':{'role':role}})
        if code!=200 or membership.get('project_id')!=project or membership.get('user_id')!=result[role]['user_id'] or membership.get('role')!=role:raise ValueError('Android membership unconfirmed')
    code,foreign=request('/v1/admin/projects',{'key':secrets.token_hex(16),'spec':{'name':'Android isolated foreign project','owner_id':result['foreign_owner']['user_id']}})
    foreign_project=foreign.get('project_id','')
    if code!=200 or not isinstance(foreign_project,str) or not re.fullmatch('[0-9a-f]{32}',foreign_project) or foreign_project==project or foreign.get('user_id')!=result['foreign_owner']['user_id']:raise ValueError('Android foreign project unconfirmed')
    result['foreign_owner']['project_id']=foreign_project
    return result


def browser_hold(work,origin,password,project,machine,config,progress,deadline,relay,test_identities):
    from browser_machine_fixture import _read_private,_write_private
    token=secrets.token_hex(16);connection=work/'android-api-browser-connection.json';done=work/'android-api-browser-done.json'
    if connection.exists() or done.exists():raise ValueError('Existing Android browser handoff')
    _write_private(connection,dict(origin=origin,email=test_identities['operator']['email'],password=test_identities['operator']['password'],project_id=project,machine_id=machine,receipt_id=token,required_checks=sorted(BROWSER_CHECKS),receipt_version=2,required_operations=list(BROWSER_OPERATIONS),text_probe=TEXT_PROBE,text_ime_sha256=TEXT_IME_SHA,open_plan_gaps=list(PLAN_GAPS),completion_file=str(done),apk_path=config['apk'],apk_sha256=config['apk_sha256'],tunnel_required=True,test_identities=test_identities,**relay))
    progress.update(stage='awaiting_android_browser',browser_receipt_pending=True)
    try:
        while time.monotonic()<min(deadline,progress['browser_deadline']):
            receipt=_read_private(done)
            if receipt is not None:
                progress['browser']=validate_browser_receipt(receipt,token=token,project=project,machine=machine,apk_sha256=config['apk_sha256']);progress['browser_receipt_pending']=False;return
            time.sleep(.25)
        raise RuntimeError('Android ordinary API/browser receipt timed out')
    finally:
        connection.unlink(missing_ok=True);done.unlink(missing_ok=True)


def validate_installed(node,helper,trust,node_id,policy):
    expected=runtime_contract('/etc/agents-cloud-services/runtime-trust.json')
    if any(helper.get(k)!=v for k,v in {'runtime_trust_file':expected['trust_file'],'runtime_capacity':expected['capacity'],'qualification_reserve':expected['qualification_reserve'],'resource_policy':policy}.items()):raise ValueError('Installed single Android helper contract differs')
    if node.get('expected_node_id')!=node_id or trust.get('node_id')!=node_id or node.get('helper_socket')!='/run/agents-cloud-helper/helper.sock':raise ValueError('Installed single Android identity differs')
    if not all(node.get(k) is True for k in ('auto_qualification','runtime_reconciliation','lifecycle_reconciliation','exec_reconciliation','desktop_relay','file_stream_relay')):raise ValueError('Installed single Android modes differ')
    if policy.get('host',{}).get('runtime_budget_bytes')!=12<<30:raise ValueError('Single Android host budget differs')


def run(*,android_config,android_api_policy,work,fixture,provenance,request,origin,password,sql,progress,**unused):
    from linux_product_fixture import check,digest
    from desktop_fixture import browser_relay
    deadline=time.monotonic()+3600;identity_path=Path('/var/lib/agents-cloud/service-agent/identity.json');r=resources()
    progress.update(completed=False,stage='qualification',scope='one real API-provisioned Android machine; no snapshots or managed cycles',authentication_scope='isolated bootstrap API administrator; ordinary operator/viewer/foreign owner through admin APIs; browser acceptance pending')
    def wait(fn,message,seconds=1000):
        end=min(deadline,time.monotonic()+seconds)
        while time.monotonic()<end:
            value=fn()
            if value:return value
            time.sleep(.5)
        raise RuntimeError(message)
    identity=json.loads(identity_path.read_text());node=identity['node_id'];base=Path('/etc/agents-cloud-services')
    validate_installed(*(json.loads((base/n).read_text()) for n in ('node.json','helper.json','runtime-trust.json')),node,android_api_policy)
    def qualified():
        q=json.loads(identity_path.read_text()).get('qualification',{});return q if q.get('accepted') else None
    qualification=wait(qualified,'Single Android qualification failed');generation=qualification['receipt']['host_generation']
    check(generation['runtime_profile']==SHAPE and generation['runtime_profile_sha256']==SHAPE_SHA,'Android qualified shape differs')
    check(generation['artifacts']['rootfs']==provenance['root_sha256'] and generation['artifacts']['data_disk']==provenance['data_sha256'],'Android qualified artifacts differ')
    from resource_envelope_fixture import policy_digest
    envelope=generation.get('resource_envelope',{})
    contract=runtime_contract('/etc/agents-cloud-services/runtime-trust.json')
    check(envelope.get('version')==1 and envelope.get('policy')==android_api_policy and envelope.get('fleet')==contract['capacity'] and envelope.get('qualification_reserve')==contract['qualification_reserve'] and envelope.get('node_executable_sha256')==android_config['binary_sha256']['node-agent'],'Qualified Android resource envelope differs')
    code,projects=request('/v1/projects');check(code==200 and len(projects['projects'])==1,'Android test project unavailable');project=projects['projects'][0]['id']
    test_identities=provision_test_identities(request,project)
    progress['test_identity_provisioning']={role:{k:v for k,v in account.items() if k!='password'} for role,account in test_identities.items()}
    code,policy=request('/v1/node-artifact-policies',{'pool':'lab','key':secrets.token_hex(16),'artifacts':generation['artifacts']});check(code==200,'Android artifact approval failed')
    check(request('/v1/node-capacities/'+node,dict(r['runtime_capacity'],maintenance=False,resource_policy_sha256=policy_digest(android_api_policy)))[0]==204,'Android capacity rejected')
    check(request('/v1/project-quotas/'+project,dict(r['project_quota'],pool='lab'))[0]==204,'Android quota rejected')
    spec=dict(name='android-api-candidate',pool='lab',artifact_policy_id=policy['id'],network_mode='',runtime_profile=SHAPE,runtime_profile_sha256=SHAPE_SHA,**{k:SHAPE[k] for k in ('vcpus','memory_mib','overhead_mib','disk_mib','snapshot_mib')})
    code,template=request('/v1/machine-templates',{'key':secrets.token_hex(16),'spec':spec});check(code==200,'Android template rejected');endpoint='/v1/projects/'+project+'/machines'
    code,created=request(endpoint,{'key':secrets.token_hex(16),'template_id':template['template']['id']});check(code==202,'Android machine admission failed');mid=created['machine']['id']
    progress.update(machine_id=mid,machine_ids=[mid],qualification=qualification,stage='await_running')
    check(request(endpoint,{'key':secrets.token_hex(16),'template_id':template['template']['id']})[0]==409,'Second Android machine exceeded one-slot budget')
    def state(expected):
        code,listing=request(endpoint);m=next((v for v in listing.get('machines',[]) if v['id']==mid),None);return m if code==200 and m and m.get('observed_state')==expected else None
    first=wait(lambda:state('running'),'Android API machine did not run');progress['first_generation']=first['generation']
    with browser_relay(origin,progress) as relay:
        progress['browser_deadline']=time.monotonic()+1200
        browser_hold(work,origin,password,project,mid,android_config,progress,deadline,relay,test_identities)
    check(request(endpoint+'/'+mid+'/delete',{'key':secrets.token_hex(16)})[0]==202,'Android API deletion rejected');wait(lambda:state('deleted'),'Android API machine not deleted')
    sql("DO $$ BEGIN IF EXISTS(SELECT 1 FROM machine_reservations WHERE released_at IS NULL) THEN RAISE EXCEPTION 'Android API reservation retained'; END IF; END $$")
    check(digest(fixture.profile['rootfs']['path'])==provenance['root_sha256'] and digest(fixture.profile['data_disk']['path'])==provenance['data_sha256'],'Android source image mutated')
    progress.update(completed=True,stage='complete',reservations_released=True,source_images_unchanged=True,second_admission_denied=True)
    return progress
