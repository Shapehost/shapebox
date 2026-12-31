#!/usr/bin/env python3
"""Operator-only, single-use Android first boot on a separate offline KVM guest.

No provisioning, M0 admission, installed services, policy, promotion or restore.
Run with python3 -ISB and an independently verified launcher. See the disposable cold boot runbook.
"""
import argparse
import base64
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import runpy
import shutil
import signal
import socket
import stat
import subprocess
import sys
import time
import uuid

HERE = Path(__file__).resolve().parent
STAGE = Path('/root/shapebox-android-cold')
BASE = Path('/var/lib/agents-cloud')
HOST = 'shapebox-android-cold'
RUNTIME = Path('/opt/agents-cloud-lab/release-v1.16.0-x86_64')
KERNEL = BASE / 'artifacts/vmlinux-6.1.167-android-nft-candidate'
INITRD = BASE / 'artifacts/initrd'
LOCKS = ('checkpoint-cycles.lock', 'boot-smoke.lock')
SOURCES = {'android_disposable_cold.py', 'android_persistent_acceptance.py', 'android_smoke.py',
           'boot_smoke.py', 'checkpoint_smoke.py', 'lab_identity.py', 'network.py',
           'android_managed_contract.py'}
SCOPE = 'disposable Android normal first boot only'
INPUT_SCOPE = 'disposable Android normal first boot and input checks'
ARGS = 'console=ttyS0 reboot=k panic=1 pci=off psi=1 root=/dev/vda rw init=/init ac.boot=normal'
GIB = 1 << 30
PINS = {'record', 'bundle', 'manifest', 'receipt', 'agent', 'builder', 'kernel', 'bootstrap', 'initrd'}
LIMITS = {'memory.max': '6442450944', 'memory.swap.max': '0',
          'cpu.max': '200000 100000', 'pids.max': '2048'}
OLD = {'candidate-328cMHLe', 'candidate-HhKzHJPb', 'candidate-ONkUraMj'}
ENV = {'PATH': '/usr/sbin:/usr/bin', 'LC_ALL': 'C'}


def need(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(obj):
    return (json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()


def is_pin(value):
    return isinstance(value, str) and re.fullmatch('[a-f0-9]{64}', value) and value != '0'*64


def valid_uuid(value):
    return isinstance(value, str) and str(uuid.UUID(value)) == value and uuid.UUID(value).version == 4


def schema(plan):
    need(set(plan) == {'scope', 'qualified', 'host', 'smbios_uuid', 'builder_uuid', 'data_uuid',
                       'rev', 'day', 'candidate', 'pins', 'sources'}, 'plan fields')
    need(plan['scope'] in (SCOPE, INPUT_SCOPE) and plan['qualified'] is False and plan['host'] == HOST, 'scope')
    ids = [plan[k] for k in ('smbios_uuid', 'builder_uuid', 'data_uuid')]
    need(all(map(valid_uuid, ids)) and len(set(ids)) == 3, 'fresh identities required')
    need(re.fullmatch('[0-9a-f]{40}', plan['rev']) and plan['rev'] != '0'*40
         and re.fullmatch('20[0-9]{6}', plan['day']), 'revision/day')
    need(re.fullmatch('candidate-[A-Za-z0-9]{6,16}', plan['candidate'])
         and plan['candidate'] not in OLD, 'fresh candidate required')
    for key, names in [('pins', PINS), ('sources', SOURCES)]:
        need(set(plan[key]) == names and all(map(is_pin, plan[key].values())), 'pin inventory')
    return plan


def coordinator(a):
    # Trusted clean B.1 checkout only. Never transfer its repo or release to the smoke VM.
    def git(*args):
        return subprocess.check_output(['git', '--no-replace-objects', *args], cwd=HERE.parents[1],
                                       stdin=subprocess.DEVNULL, timeout=30)

    need(git('rev-parse', 'HEAD').decode().strip() == a.rev and
         not git('status', '--porcelain', '--untracked-files=normal'), 'clean reviewed HEAD required')
    sources = {}
    for name in sorted(SOURCES | {'build-guest-initramfs.py'}):
        raw = git('show', a.rev + ':scripts/lab/' + name)
        need(raw == (HERE / name).read_bytes(), 'source differs from reviewed HEAD')
        if name in SOURCES:
            sources[name] = sha(raw)
    sys.path.insert(0, str(HERE))
    import android_disposable_builder as b
    r = b.release
    cfg, record = r.checked_release(a.rev, a.day, a.tools, 'disposable-lab', a.record_sha256,
                                     linux_go=a.linux_go)
    _, agent, _ = r.agent_pins(record)
    bundle = b.check(Path(a.bundle), record, a.record_sha256, a.bundle_sha256)
    builder = bundle['builder_sha256']
    rows, manifest = b.check_candidate_manifest(Path(a.manifest), a.manifest_sha256, builder, agent)
    need(len(rows) == 14, 'managed manifest required')
    receipt = b.compare_receipt(Path(a.receipt), a.candidate, agent, rows, manifest)
    need(receipt == a.receipt_sha256, 'candidate receipt differs')
    binary = (cfg.release / 'guest-bootstrap').read_bytes()
    need(sha(binary) == record['guest_bootstrap_sha256'], 'bootstrap differs from B.1')
    expected = runpy.run_path(str(HERE / 'build-guest-initramfs.py'))['archive'](binary)
    need(sha(expected) == a.initrd_sha256, 'initrd must be built from this exact B.1 bootstrap')
    pins = dict(record=a.record_sha256, bundle=a.bundle_sha256, agent=agent, manifest=sha(manifest),
                receipt=receipt, builder=builder, kernel=r.KERNEL_SHA, bootstrap=sha(binary),
                initrd=a.initrd_sha256)
    plan = schema(dict(scope=INPUT_SCOPE if a.check_inputs else SCOPE, qualified=False,
                       host=HOST, smbios_uuid=str(uuid.uuid4()),
                       builder_uuid=bundle['smbios_uuid'], data_uuid=a.data_uuid, day=a.day,
                       rev=a.rev, candidate=a.candidate, pins=pins, sources=sources))
    need(plan['smbios_uuid'] not in b.lab_identity.LABS.values(), 'protected VM')
    return plan


def directory(path, mode=None):
    need(path.is_absolute() and path.resolve(strict=True) == path, 'unsafe directory')
    for p in (path, *path.parents):
        st = p.lstat()
        need(stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022,
             'unprotected directory')
    if mode is not None:
        need(stat.S_IMODE(path.stat().st_mode) == mode, 'directory mode')


def read(path, limit, mode=0o600):
    directory(path.parent)
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as f:
        st = os.fstat(fd)
        need(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and st.st_nlink == 1
             and stat.S_IMODE(st.st_mode) == mode and 0 < st.st_size <= limit, 'unsafe input')
        raw = f.read(limit + 1)
        after = path.lstat()
        need(os.path.samestat(st, after) and st.st_ctime_ns == after.st_ctime_ns
             and st.st_size == len(raw), 'changed input')
        return raw


def sync_directory(path):
    d = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(d)
    finally:
        os.close(d)


def save(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    sync_directory(path.parent)


def load_plan(pin):
    need(HERE == STAGE and is_pin(pin), 'fixed staging directory and independent plan pin required')
    directory(STAGE, 0o700)
    raw = read(STAGE / 'plan.json', 16384)
    need(sha(raw) == pin, 'plan pin')
    plan = schema(json.loads(raw))
    need(encode(plan) == raw, 'noncanonical plan')
    need({p.name for p in STAGE.iterdir()} == SOURCES | {'plan.json'}, 'unexpected script inventory')
    for name in SOURCES:
        need(sha(read(STAGE / name, 1 << 20)) == plan['sources'][name], 'script pin')
    return plan


def system(*args):
    return subprocess.check_output(args, timeout=10, env=ENV, text=True, stdin=subprocess.DEVNULL,
                                   stderr=subprocess.STDOUT).strip()


def guest_identity(plan, labs, hostname, product_uuid):
    need(HOST not in labs and hostname == HOST and product_uuid == plan['smbios_uuid']
         and product_uuid not in labs.values() and product_uuid != plan['builder_uuid'],
         'wrong guest or protected identity')


def isolation():
    need(os.path.samefile('/proc/self/ns/net', '/proc/1/ns/net'), 'wrong network namespace')
    need({p.name for p in Path('/sys/class/net').iterdir()} == {'lo'}, 'outer NIC present')
    for p in Path('/sys/bus/pci/devices').glob('*/class'):
        need(not p.read_text().startswith('0x02'), 'PCI network device present')
    for p in Path('/sys/bus/virtio/devices').glob('*/device'):
        need(int(p.read_text(), 0) not in (1, 3, 9, 19, 26), 'external transport present')
    need(not system('ss', '-H', '-ltn'), 'TCP listener present')


def host(plan, labs):
    need(os.geteuid() == 0 and platform.system() == 'Linux' and platform.machine() == 'x86_64',
         'root on x86-64 Linux required')
    guest_identity(plan, labs, socket.gethostname(), Path('/sys/class/dmi/id/product_uuid').read_text().strip())
    osinfo = platform.freedesktop_os_release()
    need(osinfo.get('ID') == 'ubuntu' and osinfo.get('VERSION_ID') == '24.04'
         and system('systemd-detect-virt', '--vm') == 'kvm', 'Ubuntu 24.04 KVM guest required')
    isolation()
    need({'cpu', 'memory', 'pids'} <= set(Path('/sys/fs/cgroup/cgroup.controllers').read_text().split()),
         'required cgroup v2 controllers missing')
    with open('/dev/kvm', 'rb+', buffering=0) as kvm:
        need(stat.S_ISCHR(os.fstat(kvm.fileno()).st_mode) and
             fcntl.ioctl(kvm, 0xAE00, 0) == 12, 'KVM API version')
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    need(valid_uuid(boot), 'missing boot identity')
    return boot


def require_jail_mount():
    # Firecracker's jailer creates /dev/kvm inside this mount. A nodev
    # volume can pass the outer VM's KVM probe but cannot start the VMM.
    flags = os.statvfs(BASE).f_flag
    need(not flags & (os.ST_NOEXEC | os.ST_RDONLY | os.ST_NODEV),
         'jail mount must allow writes, execution and device nodes')


def workspace(plan, second):
    directory(BASE, 0o700)
    require_jail_mount()
    for name in ('runs', 'reports', 'artifacts', 'android-images'):
        directory(BASE / name, 0o700)
    need(system('findmnt', '-rnR', '-o', 'TARGET', str(BASE)) == str(BASE)
         and BASE.stat().st_dev != BASE.parent.stat().st_dev
         and system('findmnt', '-rn', '-o', 'FSTYPE,UUID', '-T', str(BASE)).split() ==
         ['xfs', plan['data_uuid']]
         and re.search(r'\breflink=1\b', system('xfs_info', str(BASE))), 'dedicated executable XFS required')
    need({p.name for p in BASE.iterdir()} == {'artifacts', 'android-images', 'runs', 'reports', *LOCKS}
         and {p.name for p in (BASE/'artifacts').iterdir()} == {KERNEL.name, INITRD.name}
         and {p.name for p in (BASE/'android-images').iterdir()} == {plan['candidate']},
         'unexpected data volume contents')
    need(not any((BASE/'runs').iterdir()) and {p.name for p in (BASE/'reports').iterdir()} ==
         ({'admission.json'} if second else set()), 'used volume')
    need(not os.path.lexists('/sys/fs/cgroup/agents-cloud-m0'), 'prior harness cgroup')
    directory(Path('/run/netns'))
    need(not any(Path('/run/netns').iterdir()), 'prior namespaces')


def capacity(observed):
    need(set(observed) == {'available_memory_bytes', 'free_bytes', 'vcpus'}
         and all(type(value) is int for value in observed.values())
         and observed['available_memory_bytes'] >= 8*GIB and observed['free_bytes'] >= 16*GIB
         and observed['vcpus'] >= 2, 'insufficient cold boot capacity')
    return observed


def artifacts(plan, cold):
    pins = plan['pins']
    directory(RUNTIME)
    need({p.name for p in RUNTIME.iterdir()} == set(cold.PINS), 'unexpected runtime contents')
    for name, pin in cold.PINS.items():
        need(sha(read(RUNTIME / name, 64 << 20, 0o755)) == pin, 'runtime pin')
    need(cold.KERNEL == KERNEL and cold.BASE == BASE and cold.RUNTIME == RUNTIME
         and cold.UID == 61000 and pins['kernel'] == cold.KERNEL_SHA
         and sha(read(KERNEL, 64 << 20)) == pins['kernel']
         and sha(read(INITRD, 65 << 20)) == pins['initrd'], 'boot input pin')
    image = BASE / 'android-images' / plan['candidate']
    directory(image, 0o700)
    need(image.stat().st_dev == (BASE/'runs').stat().st_dev == BASE.stat().st_dev, 'cross-device workspace')
    rows, raw = cold.validate_candidate_manifest(image, pins['agent'])
    need(sha(raw) == pins['manifest'] and len(rows) == 14 and rows.get('busybox') == cold.BUSYBOX_SHA
         and rows['build-script.sh'] == pins['builder']
         and {p.name for p in image.iterdir()} == {'SHA256SUMS', *rows}, 'candidate differs from B.3a')
    return rows


def admission(plan, pin, boot, samples):
    need(len(samples) == 2, 'two capacity samples required')
    return dict(scope=plan['scope'], qualified=False, managed_cycles=0, plan_sha256=pin,
                smbios_uuid=plan['smbios_uuid'], boot_id=boot, data_uuid=plan['data_uuid'],
                capacity=[capacity(x) for x in samples])


def link(first, expected, plan, pin, boot, confirm):
    need(sha(first) == expected, 'first admission digest')
    need(first == encode(admission(plan, pin, boot, json.loads(first)['capacity'])), 'admission changed')
    prefix = 'android-cold-input:' if plan['scope'] == INPUT_SCOPE else 'android-cold:'
    need(confirm == prefix + plan['smbios_uuid'] + ':' + boot, 'explicit confirmation required')


def config():
    return {'boot-source': {'kernel_image_path': '/vmlinux', 'initrd_path': '/initrd', 'boot_args': ARGS},
            'machine-config': {'vcpu_count': 2, 'mem_size_mib': 4096},
            'drives': [{'drive_id': d, 'path_on_host': '/' + d + '.ext4',
                        'is_root_device': d == 'root', 'is_read_only': False} for d in ('root', 'data')],
            'vsock': {'guest_cid': 3, 'uds_path': '/vsock.sock'}}


def stage(rt, plan, rows, cold):
    image = BASE / 'android-images' / plan['candidate']
    need(not any(rt.jail.iterdir()), 'jail is not empty')
    for name in ('root.ext4', 'data.ext4'):
        dest = rt.jail / name
        cold.clone(image / name, dest, writable=True)
        need(not os.path.samefile(image / name, dest) and dest.stat().st_nlink == 1
             and cold.digest(dest) == rows[name], 'writable clone changed')
    for src, name, pin in ((KERNEL, 'vmlinux', 'kernel'), (INITRD, 'initrd', 'initrd')):
        dest = rt.jail / name
        shutil.copyfile(src, dest)
        need(cold.digest(dest) == plan['pins'][pin], 'staged boot input changed')
        dest.chmod(0o400)
        os.chown(dest, cold.UID, cold.UID)
    raw = cold.canonical(config())
    path = rt.jail / 'config.json'
    save(path, raw)
    path.chmod(0o400)
    os.chown(path, cold.UID, cold.UID)
    need(cold.digest(path) == sha(raw), 'launch configuration changed')
    return sha(raw)


def jail_proof(rt, cold):
    rt.alive()
    proc = Path('/proc') / str(rt.proc.pid)
    need(os.path.samefile(proc / 'root', rt.jail) and os.path.samefile(proc / 'ns/net', rt.namespace)
         and not os.path.samefile(proc / 'ns/net', '/proc/self/ns/net'), 'wrong jail or namespace')
    with (proc / 'exe').open('rb') as binary:
        need(hashlib.file_digest(binary, 'sha256').hexdigest() ==
             cold.PINS['firecracker-v1.16.0-x86_64'], 'wrong running executable')
    need((rt.cg/'cgroup.procs').read_text().split() == [str(rt.proc.pid)] and
         all((rt.cg / k).read_text().strip() == v for k, v in LIMITS.items()), 'wrong cgroup or limits')
    tasks = list((proc / 'task').iterdir())
    need(tasks, 'no VMM tasks')
    for task in tasks:
        fields = dict(line.split(':', 1) for line in (task/'status').read_text().splitlines() if ':' in line)
        need(fields['Uid'].split() == fields['Gid'].split() == ['61000'] * 4
             and fields['Seccomp'].strip() == '2' and int(fields['CapEff'], 16) == 0
             and int(fields['CapPrm'], 16) == 0, 'VMM confinement')
    links = json.loads(system('ip', '-n', rt.name, '-j', 'link', 'show'))
    need([item['ifname'] for item in links] == ['lo'], 'jailer NIC present')
    isolation()
    rt.alive()
    return {'vmm_threads': len(tasks), 'limits': LIMITS, 'network': 'isolated_no_nic'}


def startup(rt, cold, binding, include_epoch=False):
    # Use the same signed-release guest command and decoder as the installed
    # observer. Only the installed observer can attest managed ownership.
    first = rt.request({'version': 1, 'id': uuid.uuid4().hex, 'op': 'ready'})
    result = rt.command('/usr/local/bin/guest-agent', '--android-startup-observation')
    last = rt.request({'version': 1, 'id': uuid.uuid4().hex, 'op': 'ready'})
    observed, value = cold.decode_startup_observation(result, first, last)
    need(observed == binding and value['privileged'] is True, 'unexpected startup identity')
    sample = dict(observation_sha256=sha(encode(dict(binding=binding, observation=value))),
                  before_bytes=value['before_bytes'], after_bytes=value['after_bytes'])
    if include_epoch:
        sample['container_epoch'] = value['container_epoch']
    return sample


def ready_check(rt, cold, binding):
    ready = rt.request({'version': 1, 'id': uuid.uuid4().hex, 'op': 'ready'})
    need(cold.readiness_binding(ready, binding['container_id']) == binding, 'guest changed')
    response = rt.request({'version': 1, 'id': uuid.uuid4().hex, 'op': 'android_observe',
                           'android': binding})
    need(cold.validate_observation(response.get('android'), binding), 'readiness lost')


def display_probe(rt, cold, operation, body, binding, orientation=None):
    """One typed operation on fresh, unregistered disks. No retry on an uncertain reply."""
    reply = rt.request(dict(version=1, id=operation, op='android_action', android_action=body))
    need(set(reply) == {'version', 'id', 'exec'} and type(reply['version']) is int
         and reply['version'] == 1 and reply['id'] == operation, 'unexpected action envelope')
    execution = reply['exec']
    expected = dict(exit_code=1 if orientation is None else 0, timed_out=False, canceled=False, truncated=False)
    if orientation is None:
        need(encode(execution) == encode(expected), 'unconfirmed refusal')
        return
    need(type(execution) is dict and type(execution.get('stdout')) is str and len(execution['stdout']) <= 4096,
         'missing display result')
    encoded = execution['stdout']
    need(encode(execution) == encode(dict(expected, stdout=encoded)), 'unconfirmed display action')
    raw = base64.b64decode(encoded, validate=True)
    need(base64.b64encode(raw).decode() == encoded, 'noncanonical display result')
    result = json.loads(raw.decode('ascii'), object_pairs_hook=cold.unique_object)
    epoch = result['display']['epoch']
    need(type(epoch) is str and re.fullmatch('[a-f0-9]{32}', epoch), 'invalid display epoch')
    width, height = (720, 1280) if orientation == 'portrait' else (1280, 720)
    display = dict(epoch=epoch, orientation=orientation, width=width, height=height, ready=True)
    need(encode(result) == encode(dict(version=1, operation_id=operation, device_id=body['device_id'],
                                      action=body['action'], binding=binding, display=display)),
         'display action identity or geometry differs')
    return epoch


# Match one listening stream socket. Filter in the container so other
# socket names never enter the observer. This is not peer authentication.
IME_LISTENER = (r'^[0-9a-fA-F]+:[[:space:]]+[0-9a-fA-F]{8}[[:space:]]+00000000'
                r'[[:space:]]+00010000[[:space:]]+0001[[:space:]]+01[[:space:]]+'
                r'[1-9][0-9]*[[:space:]]+@agents-cloud-managed-text-v1$')


# Docker's recent event buffer can roll over. Retain only the outcome of
# one exact client start paired with its own later exit. The template runs
# in the guest so command lines never enter the observer.
CLIENT_EVENTS = ('{{if eq .Action "exec_start: /system/bin/app_process /system/bin '
                 'com.agentscloud.textime.Client UIDARG"}}S {{index .Actor.Attributes "execID"}}'
                 '{{else if eq .Action "exec_die"}}D {{index .Actor.Attributes "execID"}} '
                 '{{index .Actor.Attributes "exitCode"}}{{end}}')


def client_exit(events):
    if not events.endswith('\n') or len(events) > 8192:
        return 'unknown'
    launches, exits = [], {}
    for i, line in enumerate(events.split('\n')):
        if not line:
            continue
        start = re.fullmatch(r'S ([0-9a-f]{64})', line)
        if start:
            launches.append((i, start[1]))
            continue
        end = re.fullmatch(r'D ([0-9a-f]{64}) (0|[1-9][0-9]{0,2})', line)
        if not end or int(end[2]) > 255 or end[1] in exits:
            return 'unknown'
        exits[end[1]] = (i, int(end[2]))
    if len(launches) != 1:
        return 'unknown'
    index, key = launches[0]
    if not is_pin(key) or key not in exits or exits[key][0] <= index:
        return 'unknown'
    return 'zero' if exits[key][1] == 0 else 'nonzero'


def text_client_trace(rt, container, operation, result):
    def read(*args):
        reply = rt.command(*args, allow_failure=True)
        if (type(reply['exit_code']) is int and reply['exit_code'] == 0
                and reply['timed_out'] is False and reply['stderr'] == ''):
            return reply['stdout']
        return ''

    docker = ('/usr/bin/docker', 'exec', '--user', '0', container)
    package = 'com.agentscloud.textime'
    identity = read(*docker, '/system/bin/pm', 'list', 'packages', '-U', '--user', '0', package)
    match = re.fullmatch(r'package:com\.agentscloud\.textime uid:([1-9][0-9]{4,5})\n', identity)
    if not match or int(match[1]) > 199999:
        return
    uid = match[1]
    path = '/data/user/0/' + package + '/files/operations/' + operation
    marker = read(*docker, '/system/bin/toybox', 'stat', '-c', '%f:%u:%s:%h', path)
    if re.fullmatch('8[0-9a-f]{3}:' + uid + r':0:1\n', marker):
        result['marker'] = 'observed'

    # Relative --until 0s can truncate the current second and miss the exit.
    stamp = read('/usr/bin/date', '+%s.%N')
    if re.fullmatch(r'[1-9][0-9]{9}\.[0-9]{9}\n', stamp):
        events = read('/usr/bin/docker', 'events', '--since', '45s', '--until', stamp[:-1],
                      '--filter', 'type=container', '--filter', 'container=' + container,
                      '--filter', 'event=exec_start', '--filter', 'event=exec_die',
                      '--format', CLIENT_EVENTS.replace('UIDARG', uid))
        result['client_exit'] = client_exit(events)


def bound_input_sample(rt, cold, binding, epoch, operation, sample):
    """Bracket one read-only diagnostic with the original startup identity."""
    original = getattr(rt, 'deadline', 0)
    if (time.monotonic() >= original or not is_pin(binding.get('container_id'))
            or not is_pin(epoch) or type(operation) is not str or operation == '0'*32
            or not re.fullmatch('[0-9a-f]{32}', operation)):
        return {}
    try:
        rt.deadline = min(original, time.monotonic() + 12)
        before = startup(rt, cold, binding, include_epoch=True)
        if before['container_epoch'] != epoch:
            return {}
        result = sample(binding['container_id'])
        after = startup(rt, cold, binding, include_epoch=True)
        if time.monotonic() < rt.deadline and before == after:
            return result
    except Exception:
        # Keep the original action failure and never include raw diagnostics.
        pass
    finally:
        rt.deadline = original
    return {}


def failed_text_probe(rt, cold, binding, epoch, operation):
    unknown = dict(listener='unknown', marker='unknown', client_exit='unknown')

    def sample(container):
        result = unknown.copy()
        reply = rt.command('/usr/bin/docker', 'exec', '--user', '0', container,
                           '/system/bin/toybox', 'grep', '-E', '-c', IME_LISTENER,
                           '/proc/net/unix', allow_failure=True)
        if type(reply['exit_code']) is int and reply['timed_out'] is False and reply['stderr'] == '':
            result['listener'] = {(0, '1\n'): 'single_match', (1, '0\n'): 'no_match'}.get(
                (reply['exit_code'], reply['stdout']), 'unknown')
        text_client_trace(rt, container, operation, result)
        return result

    return bound_input_sample(rt, cold, binding, epoch, operation, sample) or unknown


def failed_orientation_probe(rt, cold, binding, epoch, operation):
    """Report only fixed WM states and one bound Android observation, never a new action."""
    def sample(container):
        def read(query):
            reply = rt.command('/usr/bin/docker', 'exec', '--user', '0', container,
                               '/system/bin/wm', query, allow_failure=True)
            out = reply['stdout']
            if (type(reply['exit_code']) is int and reply['exit_code'] == 0
                    and reply['timed_out'] is False and reply['stderr'] == ''
                    and type(out) is str and out.isascii() and len(out) <= 128):
                return out.strip()
            return ''

        rotations = {'lock ' + str(i): 'lock_' + str(i) for i in range(4)}
        rotations['free'] = 'free'
        flags = {'ignoreOrientationRequest ' + value + ' for displayId=0': value
                 for value in ('true', 'false')}
        result = dict(wm_user_rotation=rotations.get(read('user-rotation'), 'unknown'),
                      wm_ignore_orientation_request=flags.get(read('get-ignore-orientation-request'), 'unknown'))
        fixed = read('fixed-to-user-rotation')
        result['wm_fixed_rotation'] = fixed if fixed in ('enabled', 'disabled', 'default') else 'unknown'
        token = uuid.uuid4().hex
        reply = rt.request(dict(version=1, id=token, op='android_observe', android=binding))
        if encode(reply) == encode(dict(version=1, id=token, error='android_observation_unconfirmed')):
            return dict(result, rotation_observation='unconfirmed')
        value = reply['android']
        stage = cold.observation_stage(value, binding)
        # Normal startup requires portrait. This diagnostic can also see a rotated frame.
        expected = dict(version=1, binding=binding, image_id=cold.IMAGE_ID, stage=stage, ready=stage == 'ready')
        if stage == 'ready':
            width, height = value['width'], value['height']
            need(type(width) is int and type(height) is int, 'invalid geometry')
            expected.update(width=width, height=height)
            stage = {(720, 1280): 'portrait', (1280, 720): 'landscape'}[width, height]
        need(encode(reply) == encode(dict(version=1, id=token, android=expected)), 'invalid observation')
        return dict(result, rotation_observation=stage)

    return bound_input_sample(rt, cold, binding, epoch, operation, sample)


def check_inputs(rt, cold, ready, binding, container_epoch, result):
    # This ID is local to the offline probe. No control plane or managed machine is involved.
    need('android-actions-v2' in ready['capabilities'] and is_pin(container_epoch), 'missing action identity')
    device = uuid.uuid4().hex
    current = dict(binding, version=2, container_epoch=container_epoch)

    def send(phase, action, expected=None, **fields):
        result['phase'] = phase
        body = dict(version=1, device_id=device, action=action, **fields)
        if action != 'describe':
            body['binding'] = current
        probe = rt._cold_input = {'status': 'liveness'}
        operation = uuid.uuid4().hex
        start = time.monotonic()
        try:
            return display_probe(rt, cold, operation, body, current, expected)
        except Exception as error:
            if isinstance(error, TimeoutError):
                probe['status'] = 'timeout'
            probe['elapsed_ms'] = min(1320000, max(0, int((time.monotonic() - start)*1000)))
            if action == 'text' and probe['status'] == 'unconfirmed':
                probe.update(failed_text_probe(rt, cold, binding, container_epoch, operation))
            elif action == 'orientation' and probe['status'] == 'unconfirmed':
                probe.update(failed_orientation_probe(rt, cold, binding, container_epoch, operation))
            result['input_probe'] = probe
            raise
        finally:
            del rt._cold_input

    initial = send('describe portrait', 'describe', 'portrait')
    send('text without editor', 'text', text='acceptance', display_epoch=initial)
    landscape = send('rotate landscape', 'orientation', 'landscape', orientation='landscape', display_epoch=initial)
    need(landscape != initial, 'unchanged display epoch')
    send('stale rotation', 'orientation', orientation='portrait', display_epoch=initial)
    need(send('check landscape', 'describe', 'landscape') == landscape, 'stale rotation changed display')
    final = send('return to portrait', 'orientation', 'portrait', orientation='portrait', display_epoch=landscape)
    need(final not in (initial, landscape), 'reused display epoch')
    need(send('check portrait', 'describe', 'portrait') == final, 'changed final display')
    return dict(no_editor_refused=True, stale_epoch_refused=True,
                distinct_display_epochs=3, final_orientation='portrait')


STARTUP_STAGES = frozenset("""
    startup_identity startup_lock storage docker_info firewall_input firewall_forward
    image_list image_archive image_load image_inspect container_list container_create
    container_inspect_before container_image_profile container_start container_inspect_after
    adb_connect text_helper
""".split())


def failed_startup_stage(rt):
    """Best effort, only after an explicit service failure. Never retain the journal."""
    try:
        # Keep the existing transport deadline. Ask for two records to reject ambiguous exits.
        rt.alive()
        reply = rt.command('/usr/bin/journalctl', '--boot=0', '--no-pager', '--quiet',
                           '--lines=2', '--output=cat', '_SYSTEMD_UNIT=agents-cloud-android.service',
                           '_EXE=/usr/local/bin/guest-agent', allow_failure=True)
        if reply['exit_code'] == 0 and not reply['timed_out'] and not reply['stderr']:
            match = re.fullmatch(r'Android startup unconfirmed \(stage=([a-z_]+)\)\n', reply['stdout'])
            if match and match[1] in STARTUP_STAGES:
                return match[1]
    except Exception:
        # An absent journal or a transport failure cannot change the original failure.
        pass
    return 'unknown'


def exercise(rt, cold, result):
    result['phase'] = 'launch'
    launching = time.monotonic()
    ready = rt.launch()
    result['phase'] = 'jail'
    result['jail'] = jail_proof(rt, cold)
    result['phase'] = 'readiness'
    stages = []
    started = time.monotonic()
    probe = rt._cold_probe = {'counts': {}, 'started': started}
    try:
        binding = cold.observe(rt, ready, started + 1000, stages)
        need(stages and cold.validate_observation(stages[-1], binding), 'no ready evidence')
    except Exception:
        if probe['counts']:
            del probe['started']
            probe['launch_and_jail_ms'] = min(1320000, max(0, int((started - launching) * 1000)))
            probe['poll_ms'] = min(1320000, max(0, int((time.monotonic() - started) * 1000)))
            if probe['latest'] == 'service_exit_code':
                probe['startup_stage'] = failed_startup_stage(rt)
            result['readiness_probe'] = probe
        raise
    finally:
        del rt._cold_probe
        # Keep the stage transition sequence, never a guest-defined object.
        result['stages'] = [s['stage'] for s in stages if isinstance(s, dict) and
                            s.get('stage') in ('container', 'storage', 'android', 'binder', 'adb', 'display', 'ready')]
    result['phase'] = 'startup'
    inputs = result.get('scope') == INPUT_SCOPE
    before = startup(rt, cold, binding, inputs)
    result['phase'] = 'readiness recheck'
    ready_check(rt, cold, binding)
    result['phase'] = 'startup recheck'
    need(startup(rt, cold, binding, inputs) == before, 'startup changed')
    if inputs:
        result['inputs_checked'] = check_inputs(rt, cold, ready, binding, before.pop('container_epoch'), result)
        result['phase'] = 'input recheck'
        ready_check(rt, cold, binding)
        need(startup(rt, cold, binding) == before, 'startup changed after input')
    result['startup'] = before
    result['phase'] = 'jail recheck'
    result['jail_before_shutdown'] = jail_proof(rt, cold)
    result['phase'] = 'shutdown'
    ack = cold.shutdown(rt, binding, result['config_sha256'])
    need(all(ack.get(field) is True for field in ('accepted', 'drained', 'synced'))
         and rt.proc.returncode == 0, 'unclean VMM exit')
    result['shutdown'] = {field: ack[field] for field in ('accepted', 'drained', 'synced')}
    del result['phase']


def release(rt, work, passed):
    # No foreign or uncertain teardown. Retain the whole work tree on all failures.
    rt.stop()
    need(rt.proc is None or rt.proc.poll() is not None, 'VMM exit uncertain')
    if os.path.lexists(rt.cg):
        need(rt.proc is not None and not (rt.cg/'cgroup.procs').read_text().strip(),
             'cgroup ownership uncertain')
        rt.cg.rmdir()
    rt._remove_namespace()
    if os.path.lexists(rt.cg.parent):
        # Admission required an absent parent in this exclusively owned guest.
        need(rt.proc is not None, 'unconfirmed parent cgroup')
        rt.cg.parent.rmdir()  # refuses populated or non-empty groups
    need(not os.path.lexists(rt.cg.parent) and not os.path.lexists(rt.namespace), 'runtime resources remain')
    if passed:
        need(rt.work.parent == work and set(work.iterdir()) == {rt.work}
             and rt.work.resolve(strict=True) == rt.work, 'work ownership uncertain')
        shutil.rmtree(rt.work)
        work.rmdir()
        need(not os.path.lexists(work), 'work remains')


def nested_probe():
    with open('/dev/kvm', 'rb+', buffering=0) as kvm:
        os.close(fcntl.ioctl(kvm, 0xAE01, 0))


def bounded_runtime(cold, cancelled):
    # Defer interruption while Popen obtains the child handle. Requests and
    # shutdown have independent deadlines. Never interrupt owned teardown.
    class Bounded(cold.PersistentRuntime):
        def alive(self):
            need(not cancelled() and time.monotonic() < self.deadline, 'interrupted or timed out')
            super().alive()

    return Bounded


def smoke(plan, pin, receipt, first_pin, rows, cold):
    # The report directory is the durable, non-reusable attempt marker.
    ident = 'cold-' + uuid.uuid4().hex[:16]
    report, work = BASE / 'reports' / ident, BASE / 'runs' / ident
    report.mkdir(mode=0o700)
    sync_directory(report.parent)
    result = dict(scope=plan['scope'], qualified=False, managed_cycles=0, id=ident, passed=False,
                  cleanup_verified=False, stages=[], first_admission_sha256=first_pin,
                  second_admission=receipt, inputs=plan['pins'], runtime=cold.PINS)
    save(report/'intent.json', encode(result))
    rt = None
    phase, complete = 'prepare', False
    started = time.monotonic()
    interrupted = []

    def cancel(signum, _frame):
        if not interrupted:
            interrupted.append(signum)

    prior = {sig: signal.signal(sig, cancel) for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)}
    try:
        # Probe the nested API only after explicit, pinned second admission.
        nested_probe()
        work.mkdir(mode=0o700)
        rt = bounded_runtime(cold, lambda: bool(interrupted))(ident, work, report)
        need(not os.path.lexists(rt.namespace) and not os.path.lexists(rt.cg), 'runtime already exists')
        result['config_sha256'] = stage(rt, plan, rows, cold)
        phase = 'launch'
        isolation()
        cold.require_cold_capacity()
        need(not interrupted, 'interrupted before launch')
        rt.deadline = time.monotonic() + 1320
        exercise(rt, cold, result)
        phase = 'source recheck'
        need(load_plan(pin) == plan and artifacts(plan, cold) == rows, 'inputs changed')
        isolation()
        need(not interrupted, 'interrupted during run')
        complete = True
    except Exception as error:
        # Never publish a guest exception, free-form command stderr, journal or serial output.
        result.update(failed_phase=result.pop('phase', phase), failure_type=type(error).__name__)
    finally:
        try:
            if rt is not None:
                release(rt, work, complete)
                result['runtime_stopped'] = True
            result['cleanup_verified'] = complete and not os.path.lexists(work)
        except Exception as error:
            result['cleanup_error'] = type(error).__name__
        result['work_retained'] = os.path.lexists(work)
        if interrupted:
            result['interrupted'] = interrupted[0]
        result['passed'] = complete and not interrupted and result['cleanup_verified'] and 'cleanup_error' not in result
        result['elapsed_seconds'] = round(time.monotonic() - started, 3)
        try:
            save(report/'result.json', encode(result))
        finally:
            for sig, old in prior.items():
                signal.signal(sig, old)
    return dict(scope=plan['scope'], id=ident, passed=result['passed'], qualified=False, managed_cycles=0,
                result_sha256=sha(encode(result)), stages=result['stages'],
                cleanup_verified=result['cleanup_verified'], work_retained=result['work_retained'])


@contextlib.contextmanager
def locked():
    with contextlib.ExitStack() as stack:
        for name in LOCKS:
            path = BASE / name
            fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
            stack.callback(os.close, fd)
            st = os.fstat(fd)
            need(stat.S_ISREG(st.st_mode) and not st.st_size and st.st_uid == 0
                 and stat.S_IMODE(st.st_mode) == 0o600 and st.st_nlink == 1, 'unsafe lock')
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            need(os.path.samestat(st, path.lstat()), 'lock changed')
        yield


def guest(a):
    need(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode, 'use python3 -ISB')
    os.environ.clear()
    os.environ.update(ENV)
    os.umask(0o077)
    os.chdir('/')
    pin = a.plan_sha256
    plan = load_plan(pin)
    # No staged imports before verifying the complete, closed source inventory.
    sys.path.insert(0, str(STAGE))
    import lab_identity
    import android_persistent_acceptance as cold
    import android_managed_contract as contract
    run = a.action == 'run'
    boot = host(plan, lab_identity.LABS)
    workspace(plan, run)
    previous = BASE / 'reports/admission.json'
    if run:
        link(read(previous, 4096), a.admission_sha256, plan, pin, boot, a.confirm)
    samples = [capacity(contract.measure_local(BASE/'runs'))]
    with locked():
        rows = artifacts(plan, cold)
        need(load_plan(pin) == plan and host(plan, lab_identity.LABS) == boot, 'guest or plan changed')
        workspace(plan, run)
        samples.append(capacity(contract.measure_local(BASE/'runs')))
        receipt = admission(plan, pin, boot, samples)
        if not run:
            save(previous, encode(receipt))
            return dict(admission_sha256=sha(encode(receipt)), **receipt)
        link(read(previous, 4096), a.admission_sha256, plan, pin, boot, a.confirm)
        return smoke(plan, pin, receipt, a.admission_sha256, rows, cold)


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    actions = cli.add_subparsers(dest='action', required=True)
    prepare = actions.add_parser('plan', allow_abbrev=False)
    prepare.add_argument('--check-inputs', action='store_true',
                         help='also test text refusal and rotation on the disposable clones')
    for name in ('rev', 'day', 'tools', 'record-sha256', 'linux-go', 'bundle', 'bundle-sha256',
                 'manifest', 'manifest-sha256', 'candidate', 'receipt', 'receipt-sha256',
                 'initrd-sha256', 'data-uuid'):
        prepare.add_argument('--' + name, required=True)
    for action in ('admit', 'run'):
        cmd = actions.add_parser(action, allow_abbrev=False)
        cmd.add_argument('--plan-sha256', required=True)
        if action == 'run':
            cmd.add_argument('--admission-sha256', required=True)
            cmd.add_argument('--confirm', required=True)
    args = cli.parse_args(argv)
    try:
        outcome = coordinator(args) if args.action == 'plan' else guest(args)
    except Exception as error:
        print('Android cold smoke refused (' + type(error).__name__ + ')', file=sys.stderr)
        return 2
    sys.stdout.buffer.write(encode(outcome))
    return 2 if args.action == 'run' and outcome.get('passed') is not True else 0


if __name__ == '__main__':
    sys.exit(main())
