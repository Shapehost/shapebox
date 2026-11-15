"""One qualified Android API machine; distinct from managed checkpoint acceptance."""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import time
from android_managed_contract import SHAPE, SHAPE_SHA, MIB, bind_profile
from android_persistent_acceptance import validate_candidate, private_read, unique_object, KERNEL_SHA


def resources():
    slot=dict(vcpus=2,memory_mib=6144,disk_mib=24576)
    return dict(shape=dict(SHAPE),shape_sha256=SHAPE_SHA,runtime_capacity=dict(slot),
                qualification_reserve=dict(slot),project_quota=dict(machines=1,**slot),
                required_available_memory_bytes=14848*MIB,required_free_bytes=77824*MIB,required_vcpus=4)


def admit(observed):
    expected=resources()
    for key in ('runtime_capacity','qualification_reserve','project_quota'):
        if observed.get(key)!=expected[key]:raise ValueError('Single Android '+key+' differs')
    for key,minimum in [('available_memory_bytes',expected['required_available_memory_bytes']),('free_bytes',expected['required_free_bytes']),('vcpus',4)]:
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


def prepare(fixture,config):
    candidate=Path(config['candidate']);r=resources()
    memory={line.split(':')[0]:int(line.split()[1])*1024 for line in Path('/proc/meminfo').read_text().splitlines()}
    observed=dict(runtime_capacity=r['runtime_capacity'],project_quota=r['project_quota'],qualification_reserve=r['qualification_reserve'],free_bytes=shutil.disk_usage('/var/lib/agents-cloud').free,available_memory_bytes=memory['MemAvailable'],vcpus=len(os.sched_getaffinity(0)))
    admit(observed)
    rows=validate_candidate(candidate,hashlib.sha256(Path(fixture.guest).read_bytes()).hexdigest())
    if 'busybox' not in rows or hashlib.sha256(private_read(Path(config['kernel']),64<<20)).hexdigest()!=KERNEL_SHA:raise ValueError('Android artifact pin mismatch')
    if any(Path(fixture.profile['workspace']).iterdir()):raise ValueError('Android workspace must be fresh')
    fixture.profile=bind_profile(fixture.profile,kernel_path=config['kernel'],kernel_sha256=KERNEL_SHA,root_path=str(candidate/'root.ext4'),root_sha256=rows['root.ext4'],data_path=str(candidate/'data.ext4'),data_sha256=rows['data.ext4'],guest_profile_sha256=rows['android-profile.json'])
    (fixture.root/'profile.json').write_text(json.dumps(fixture.profile))
    return dict(directory=str(candidate),manifest_sha256=hashlib.sha256((candidate/'SHA256SUMS').read_bytes()).hexdigest(),root_sha256=rows['root.ext4'],data_sha256=rows['data.ext4'],shape=r['shape'],shape_sha256=r['shape_sha256'],android_api_resources=r,resource_observation=observed)
