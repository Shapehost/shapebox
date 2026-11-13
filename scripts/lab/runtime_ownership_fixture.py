"""Read-only validation of durable launch provenance against a live owned guest."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat


def check(value, message):
    if not value:
        raise RuntimeError(message)


def object_identity(path):
    value = os.stat(path)
    return {'device': value.st_dev, 'inode': value.st_ino}


def process_identity(raw):
    pid = int(raw.split(' ', 1)[0])
    ticks = int(raw.rsplit(') ', 1)[1].split()[19])
    check(pid > 0 and ticks > 0, 'Invalid owned process identity')
    return {'pid': pid, 'start_ticks': ticks}


def read_record(path):
    value = path.lstat()
    check(stat.S_ISREG(value.st_mode) and value.st_uid == 0 and stat.S_IMODE(value.st_mode) == 0o600 and value.st_nlink == 1 and 0 < value.st_size <= 16384, 'Unsafe ownership record')
    raw = path.read_bytes()
    return json.loads(raw), hashlib.sha256(raw).hexdigest()


def verify(workspace, machine, expected):
    owner, operation = machine['operation_id'], machine['current_operation_id']
    check(all(re.fullmatch('[0-9a-f]{32}', value) for value in (owner, operation)), 'Invalid ownership fixture operation')
    root = Path(workspace) / 'fleet' / owner
    directory = root / 'persistent-ownership'
    metadata = directory.lstat()
    check(stat.S_ISDIR(metadata.st_mode) and metadata.st_uid == 0 and stat.S_IMODE(metadata.st_mode) == 0o700, 'Unsafe ownership directory')
    prepared, digest = read_record(directory / (operation + '.prepared.json'))
    launched, _ = read_record(directory / (operation + '.launched.json'))
    check(prepared['version'] == launched['version'] == 1 and prepared['scope'] == 'persistent_linux_ownership' and launched['scope'] == 'persistent_linux_launch', 'Ownership schema mismatch')
    check(prepared['operation_id'] == launched['operation_id'] == operation and launched['prepared_sha256'] == digest, 'Ownership record binding mismatch')
    check(prepared['command_sha256'] == expected['command_sha256'] and prepared['profile_sha256'] == expected['profile_sha256'] and prepared['runtime_profile_sha256'] == expected['runtime_profile_sha256'], 'Ownership command/profile mismatch')
    check(prepared['runtime_uid'] == expected['evidence']['runtime_uid'], 'Ownership runtime UID mismatch')
    check(prepared['boot_id'] == Path('/proc/sys/kernel/random/boot_id').read_text().strip(), 'Ownership host boot mismatch')
    work = root / 'persistent-disks' / operation
    jail = work / 'jails' / 'firecracker' / operation / 'root'
    cg = Path('/sys/fs/cgroup/system.slice/agents-cloud-helper.service/persistent') / operation
    namespace = Path('/run/netns') / ('ac-persistent-' + operation)
    for name, path in {'work': work, 'jail': jail, 'root_disk': jail/'root.ext4', 'data_disk': jail/'data.ext4', 'cgroup': cg, 'namespace': namespace}.items():
        check(prepared[name] == object_identity(path), 'Prepared resource identity changed: ' + name)
    check((jail/'root.ext4').stat().st_size == prepared['root_size'] and (jail/'data.ext4').stat().st_size == prepared['data_size'], 'Prepared disk sizes changed')
    for name, identity in [('helper', prepared['helper']), ('runtime', launched['process'])]:
        check(process_identity(Path('/proc/' + str(identity['pid']) + '/stat').read_text()) == identity, 'Process identity changed: ' + name)
    proc = Path('/proc') / str(launched['process']['pid'])
    check(object_identity(proc/'exe') == launched['executable'] == object_identity(jail/'firecracker'), 'Launched executable differs')
    check(object_identity(proc/'root') == prepared['jail'] and object_identity(proc/'ns/net') == prepared['namespace'], 'Launched process namespace or root differs')
    check(str(launched['process']['pid']) in (cg/'cgroup.procs').read_text().split(), 'Launched process absent from cgroup')
    check(prepared['network_mode'] == expected['network_mode'], 'Network mode mismatch')
    if prepared['network_mode'] == 'restricted_ipv4_egress':
        claim, claim_hash = read_record(Path(workspace)/'persistent-network'/(operation+'.active.json'))
        check(prepared['network_claim_sha256'] == claim_hash and claim['id'] == operation and claim['namespace'] == namespace.name, 'Network claim binding mismatch')
    else:
        check(not prepared.get('network_claim_sha256'), 'Isolated runtime has a network claim')
    return {'operation_id': operation, 'prepared': prepared, 'launched': launched, 'prepared_sha256': digest, 'prepared_resources_verified': True, 'launched_process_verified': True, 'network_claim_verified': True}
