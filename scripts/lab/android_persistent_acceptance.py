#!/usr/bin/env python3
"""Owned persistent Android startup and cold disk reopen acceptance, not RAM restore."""
import argparse
from lab_identity import require_lab
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import stat
import struct
import time
import uuid

from android_smoke import AndroidRuntime, KERNEL, KERNEL_SHA, IMAGE_ID, IMAGE_BASE, FILES
from boot_smoke import BASE, RUNTIME, PINS, run
from checkpoint_smoke import UID, require, clone

BUSYBOX_SHA = 'dbac288c29ba568459550a2da9e7ae0ded6b1fc728ee9fad3044c44e62d6ac14'
TEXT_IME_SHA = 'c2b9ade73ba122ad427d5f6d8daa78a1b0f71f3af9707590de651e9b2fd00cd1'
PROFILE_FILES = {'android-text-ime.apk', 'android-profile.json', 'android-startup.service', 'android-adb.service', 'android-file-stream.service', 'android-desktop.service'}
GIB = 1024**3
GEOMETRY = {'root.ext4': 4*GIB, 'data.ext4': 8*GIB}
PROFILE = {'version': 1, 'image_id': IMAGE_ID, 'container': 'agents-cloud-android',
           'root_device': '/dev/vda', 'data_device': '/dev/vdb'}


class PersistentRuntime(AndroidRuntime):
    def request(self, request):
        action_probe = getattr(self, '_cold_input', None) if request.get('op') == 'android_action' else None
        self.alive()
        if type(action_probe) is dict:
            action_probe['status'] = 'transport'
        # A typed action may run for 30 seconds. Allow the same two seconds
        # of transport overhead as the managed host, without resending it.
        deadline = time.monotonic() + (32 if request.get('op') == 'android_action' else 20)
        deadline = min(deadline, getattr(self, 'deadline', deadline))

        def remaining():
            budget = deadline - time.monotonic()
            require(budget > 0, 'Guest transport deadline exceeded')
            return budget

        def receive(stream, size):
            value = b''
            while len(value) < size:
                stream.settimeout(remaining())
                part = stream.recv(size-len(value))
                require(bool(part), 'Incomplete guest frame')
                value += part
            return value
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
            stream.settimeout(remaining())
            stream.connect(f'/proc/{self.proc.pid}/root/vsock.sock')
            stream.settimeout(remaining())
            stream.sendall(b'CONNECT 1024\n')
            handshake = b''
            while not handshake.endswith(b'\n') and len(handshake) < 64:
                handshake += receive(stream, 1)
            require(handshake.startswith(b'OK ') and handshake.endswith(b'\n'), 'Vsock handshake rejected')
            raw = canonical(request)
            require(len(raw) <= 65536, 'Request frame too large')
            stream.settimeout(remaining())
            stream.sendall(struct.pack('!I', len(raw))+raw)
            size = struct.unpack('!I', receive(stream, 4))[0]
            require(0 < size <= 65536, 'Response frame too large')
            reply = json.loads(receive(stream, size), object_pairs_hook=unique_object)
            remaining()
        if type(action_probe) is dict:
            action_probe['status'] = 'invalid_reply'
        require(reply.get('version') == 1 and reply.get('id') == request['id'], 'Foreign response envelope')
        error = reply.get('error')
        if type(action_probe) is dict and type(reply['version']) is int:
            if set(reply) == {'version', 'id', 'error'} and type(error) is str:
                action_probe['status'] = {
                    'android_action_unconfirmed': 'unconfirmed',
                    'invalid_android_action': 'invalid_action',
                    'unsupported_android_action': 'unsupported',
                    'stale_incarnation': 'stale_identity',
                }.get(error, 'invalid_reply')
            elif set(reply) == {'version', 'id', 'exec'}:
                action_probe['status'] = 'execution_reply'
        if error == 'stale_incarnation' and request.get('op') == 'android_observe':
            _probe(self, 'observe', 'stale_identity')
        require(not error or (request['op'] == 'android_observe' and error == 'android_observation_unconfirmed'),
                'Guest operation rejected')
        return reply


def digest(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= 8*GIB, 'Invalid hash input')
        h = hashlib.sha256()
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            remaining = before.st_size
            while remaining:
                block = stream.read(min(1024*1024, remaining))
                require(bool(block), 'Truncated hash input')
                h.update(block); remaining -= len(block)
            require(not stream.read(1), 'Growing hash input')
        after = os.fstat(fd)
        require((before.st_size, before.st_mtime_ns, before.st_ino, before.st_dev) ==
                (after.st_size, after.st_mtime_ns, after.st_ino, after.st_dev), 'Hash input changed')
        return h.hexdigest()
    finally:
        os.close(fd)


def canonical(value):
    return json.dumps(value, separators=(',', ':'), ensure_ascii=False).encode()


def private_read(path, maximum):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022
                and info.st_nlink == 1 and 0 < info.st_size <= maximum, 'Untrusted candidate metadata')
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            raw = stream.read(maximum + 1)
        after = os.fstat(fd)
        require(len(raw) == info.st_size and (after.st_size, after.st_mtime_ns, after.st_ino) ==
                (info.st_size, info.st_mtime_ns, info.st_ino), 'Candidate metadata changed')
        return raw
    finally:
        os.close(fd)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'Duplicate JSON field')
        result[key] = value
    return result


def validate_manifest(raw):
    rows = {}
    for line in raw.decode('ascii').splitlines():
        match = re.fullmatch(r'([0-9a-f]{64})  ([A-Za-z0-9_.-]+)', line)
        require(match is not None, 'Invalid candidate checksum row')
        checksum, name = match.groups()
        require(name in FILES | PROFILE_FILES | {'busybox'} and name not in rows, 'Unexpected/duplicate candidate file')
        rows[name] = checksum
    require(set(rows) in (FILES | PROFILE_FILES, FILES | PROFILE_FILES | {'busybox'}), 'Persistent profile manifest required')
    require(rows['android-text-ime.apk'] == TEXT_IME_SHA, 'Unpinned managed text IME input')
    if 'busybox' in rows:
        require(rows['busybox'] == BUSYBOX_SHA, 'Unpinned managed BusyBox input')
    return rows


def validate_profile(raw):
    profile = json.loads(raw, object_pairs_hook=unique_object)
    # Python equality alone also accepts JSON true and 1.0 as version 1.
    require(profile == PROFILE and type(profile['version']) is int, 'Unexpected Android profile')


def candidate_profile_digest(path, expected):
    # The manifest covers the complete file, including the builder's newline.
    # Guest readiness binds the validated JSON in AndroidProfile field order.
    raw = private_read(path/'android-profile.json', 4096)
    require(hashlib.sha256(raw).hexdigest() == expected, 'Android profile checksum mismatch')
    validate_profile(raw)
    return hashlib.sha256(canonical(PROFILE)).hexdigest()


def validate_candidate(path, agent_sha):
    rows, _ = validate_candidate_manifest(path, agent_sha)
    return rows


def validate_candidate_manifest(path, agent_sha):
    """Return checked rows and the exact manifest bytes they came from."""
    require(path.parent == IMAGE_BASE and re.fullmatch(r'candidate-[A-Za-z0-9]+', path.name)
            and path.resolve() == path, 'Invalid candidate path')
    info = path.stat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
            'Candidate directory is not protected')
    manifest = private_read(path/'SHA256SUMS', 4096)
    rows = validate_manifest(manifest)
    require(rows['guest-agent'] == agent_sha, 'Guest agent pin mismatch')
    for name, expected in rows.items():
        file = path/name
        info = file.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022
                and info.st_nlink == 1, 'Untrusted candidate file')
        maximum = GEOMETRY.get(name, 1024**3 if name == 'base.tar.gz' else 64*1024**2)
        require(0 < info.st_size <= maximum, 'Candidate file size exceeds bound')
        require(digest(file) == expected, 'Candidate checksum mismatch: '+name)
    for name, size in GEOMETRY.items():
        require((path/name).stat().st_size == size, 'Unexpected disk geometry')
    candidate_profile_digest(path, rows['android-profile.json'])
    require(private_read(path/'SHA256SUMS', 4096) == manifest, 'Candidate manifest changed')
    return rows, manifest


def readiness_binding(ready, container):
    require('android-readiness-v1' in ready.get('capabilities', []) and
            'shutdown-v1' in ready.get('capabilities', []), 'Missing product Android capability')
    boot, epoch = ready.get('android_boot_id', ''), ready.get('pty_agent_epoch', '')
    require(re.fullmatch(r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}', boot) and
            re.fullmatch(r'[0-9a-f]{32}', epoch) and re.fullmatch(r'[0-9a-f]{64}', container),
            'Invalid Android incarnation identity')
    expected = hashlib.sha256(canonical(PROFILE)).hexdigest()
    require(ready.get('android_profile_sha256') == expected and ready.get('shutdown_boot_id') == boot,
            'Foreign profile or boot identity')
    return {'version': 1, 'guest_boot_id': boot, 'agent_epoch': epoch,
            'profile_sha256': expected, 'container_id': container}


def decode_startup_observation(result, first, last):
    """Validate the bounded guest response between two ready frames from the same agent."""
    raw = result['stdout']
    if (type(result['exit_code']) is not int or result['exit_code'] != 0
            or result['timed_out'] is not False or result['stderr'] != ''
            or not raw.isascii() or not 1 <= len(raw) <= 512):
        raise ValueError
    value = json.loads(raw, object_pairs_hook=unique_object)
    if (type(value) is not dict or set(value) != {'version', 'guest_boot_id', 'container_id', 'container_epoch',
                                                'privileged', 'before_bytes', 'after_bytes'}
            or raw != json.dumps(value, separators=(',', ':')) + '\n'
            or type(value['version']) is not int or value['version'] != 1
            or type(value['privileged']) is not bool
            or not re.fullmatch('[0-9a-f]{64}', value['container_epoch'])
            or any(type(value[k]) is not int or not 1 <= value[k] <= 65536 for k in ('before_bytes', 'after_bytes'))):
        raise ValueError
    container = value['container_id']
    binding = readiness_binding(first, container)
    if binding != readiness_binding(last, container) or binding['guest_boot_id'] != value['guest_boot_id']:
        raise ValueError
    return binding, value


def observation_stage(value, binding):
    require(isinstance(value, dict) and value.get('version') == 1 and value.get('binding') == binding
            and value.get('image_id') == IMAGE_ID, 'Foreign Android observation')
    stage = value.get('stage')
    require(stage in ('container', 'storage', 'android', 'binder', 'adb', 'display', 'ready'),
            'Invalid Android readiness stage')
    require(value.get('ready') is (stage == 'ready'), 'Inconsistent readiness stage')
    return stage


def validate_observation(value, binding):
    stage = observation_stage(value, binding)
    if stage == 'ready':
        require(value.get('width') == 720 and value.get('height') == 1280, 'Unexpected display geometry')
    return stage == 'ready'


def _probe(runtime, phase, status=None):
    """Only cold failures retain these fixed labels. Never retain guest strings or identifiers."""
    probe = getattr(runtime, '_cold_probe', None)
    if type(probe) is dict:
        # Count attempts before I/O, then outcomes. Interrupted calls remain unconfirmed.
        probe.update(phase=phase, latest=status or 'unconfirmed')
        counts, key = probe['counts'], status or phase
        counts[key] = min(65535, counts.get(key, 0) + 1)
        if phase == 'identity' and status is None and 'first_id_ms' not in probe:
            probe['first_id_ms'] = min(1320000, max(0, int((time.monotonic() - probe['started']) * 1000)))


def startup_active(runtime):
    _probe(runtime, 'service')
    state = runtime.command('/usr/bin/systemctl', 'show', 'agents-cloud-android.service',
                            '--property=ActiveState', '--property=Result')['stdout'].splitlines()
    active = 'ActiveState=active' in state
    valid = len(state) == 2 and 'Result=success' in state and (active or 'ActiveState=activating' in state)
    if valid:
        _probe(runtime, 'service', 'service_active' if active else 'service_activating')
    elif len(state) == 2 and 'ActiveState=failed' in state and any(s.startswith('Result=') for s in state):
        status = 'service_failed'
        if 'Result=timeout' in state:
            status = 'service_timeout'
        elif 'Result=exit-code' in state:
            status = 'service_exit_code'
        _probe(runtime, 'service', status)
    elif len(state) == 2 and 'ActiveState=inactive' in state and 'Result=success' in state:
        _probe(runtime, 'service', 'service_inactive')
    else:
        _probe(runtime, 'service', 'invalid_command_reply')
    require(valid, 'Product Android startup not successful')
    return active


def startup_observation(runtime, binding):
    """Return one polling stage and the guest sample safe to retain, if any."""
    # The display can be live while the oneshot installs the IME and rotates
    # the screen. Require a fresh portrait between two successful active reads.
    active = startup_active(runtime)
    _probe(runtime, 'observe')
    reply = runtime.request({'version': 1, 'id': uuid.uuid4().hex, 'op': 'android_observe',
                             'android': binding})
    if reply.get('error') == 'android_observation_unconfirmed':
        _probe(runtime, 'observe', 'agent_unconfirmed')
        return 'agent', None
    value = reply.get('android')
    if isinstance(value, dict) and 'binding' in value and value['binding'] != binding:
        _probe(runtime, 'observe', 'stale_identity')
    if not active and observation_stage(value, binding) == 'ready':
        require((value.get('width'), value.get('height')) in ((720, 1280), (1280, 720)),
                'Unexpected display geometry')
        _probe(runtime, 'observe', 'display_activating')
        return 'display', None
    if validate_observation(value, binding):
        require(startup_active(runtime), 'Product Android startup changed')
    return value['stage'], value


def observe(runtime, ready, deadline, evidence):
    last_stage = None
    pending = None
    while time.monotonic() < deadline:
        _probe(runtime, 'runtime')
        runtime.alive()
        _probe(runtime, 'inspect')
        container = runtime.command('/usr/bin/docker', 'inspect', '--type', 'container', '--format', '{{.Id}}',
                                    'agents-cloud-android', allow_failure=True, allow_timeout=True)
        # The guest control service can be ready before Docker's socket-activated
        # daemon. A bounded inspect timeout is startup evidence, not readiness.
        if container.get('timed_out'):
            _probe(runtime, 'inspect', 'inspect_timeout')
        elif container['exit_code'] != 0:
            error = container.get('stderr')
            missing = container['exit_code'] == 1 and isinstance(error, str) and error.strip() in (
                'Error: No such object: agents-cloud-android',
                'Error: No such container: agents-cloud-android',
                'Error response from daemon: No such container: agents-cloud-android')
            _probe(runtime, 'inspect', 'container_missing' if missing else 'inspect_error')
        else:
            raw = container.get('stdout')
            if not isinstance(raw, str) or not re.fullmatch('[0-9a-f]{64}', raw.strip()):
                _probe(runtime, 'inspect', 'invalid_command_reply')
            else:
                _probe(runtime, 'identity')
            binding = readiness_binding(ready, container['stdout'].strip())
            if pending is not None and binding != pending:
                _probe(runtime, 'identity', 'stale_identity')
            require(pending is None or binding == pending, 'Container changed during startup')
            pending = binding
            stage, value = startup_observation(runtime, binding)
            if value is not None:
                if stage == 'ready' and time.monotonic() >= deadline:
                    break
                if stage != last_stage:
                    require(len(evidence) < 64, 'Readiness stage transition bound exceeded')
                    evidence.append(value)
                    last_stage = stage
                if stage == 'ready':
                    return binding
        time.sleep(2)
    raise TimeoutError('Product Android readiness deadline exceeded')


def counter_observation(runtime, binding, run_id):
    """Sample an already running fixture app through the product-owned runtime.

    No app/container launch or reset is permitted here. The same exact typed
    readiness binding must pass both sides of the process/RAM/disk observation.
    """
    from android_counter_collector import collect
    def ready():
        runtime.alive()
        reply = runtime.request({'version': 1, 'id': uuid.uuid4().hex,
                                 'op': 'android_observe', 'android': binding})
        require(not reply.get('error') and validate_observation(reply.get('android'), binding),
                'Counter requires exact ready Android incarnation')
    ready()
    value = collect(runtime.command, run_id=run_id, guest_boot_id=binding['guest_boot_id'])
    ready()
    return value


def markers(runtime, token, write):
    require(re.fullmatch(r'[0-9a-f]{32}', token), 'Invalid fixture marker')
    root = '/var/lib/agents-cloud-android-acceptance-'+token
    android = '/data/local/tmp/agents-cloud-acceptance-'+token
    if write:
        runtime.command('/bin/sh', '-c', "umask 077; test ! -e "+root+" && printf '%s' "+token+" > "+root+" && sync")
        runtime.command('/usr/bin/adb', '-s', '127.0.0.1:5555', 'shell',
                        "umask 077; test ! -e "+android+" && printf '%s' "+token+" > "+android+" && sync")
    require(runtime.command('/bin/cat', root)['stdout'].strip() == token, 'Root marker mismatch')
    require(runtime.command('/usr/bin/adb', '-s', '127.0.0.1:5555', 'shell', 'cat', android)['stdout'].strip()
            == token, 'Android data marker mismatch')
    return {'root_marker_sha256': hashlib.sha256(token.encode()).hexdigest(),
            'android_marker_sha256': hashlib.sha256(token.encode()).hexdigest()}


def shutdown(runtime, binding, config_sha):
    q = {'version': 1, 'stop_operation_id': uuid.uuid4().hex, 'start_operation_id': uuid.uuid4().hex,
         'start_command_sha256': config_sha, 'guest_boot_id': binding['guest_boot_id'],
         'agent_epoch': binding['agent_epoch']}
    reply = runtime.request({'version': 1, 'id': q['stop_operation_id'], 'op': 'shutdown', 'shutdown': q})['shutdown']
    require(reply.get('version') == 1 and reply.get('request_sha256') == hashlib.sha256(canonical(q)).hexdigest()
            and all(reply.get(k) == q[k] for k in ('stop_operation_id', 'start_operation_id', 'guest_boot_id', 'agent_epoch'))
            and all(reply.get(k) is True for k in ('accepted', 'drained', 'synced')), 'Unconfirmed shutdown')
    runtime.proc.wait(timeout=120)
    require(runtime.proc.returncode == 0, 'VMM did not exit cleanly')
    runtime.stop()  # closes log and proves the owned cgroup has no process.
    return reply


def validate_cold(before, after):
    require(before['container_id'] == after['container_id'] and
            before['profile_sha256'] == after['profile_sha256'], 'Cold startup replaced container/profile')
    require(before['guest_boot_id'] != after['guest_boot_id'] and before['agent_epoch'] != after['agent_epoch'],
            'Cold reopen did not create a new guest incarnation')


def prepare_runtime(runtime, disks, move=False, expected=None):
    identities = {}
    for name in GEOMETRY:
        source = disks/name
        info = source.stat()
        if move:
            os.rename(source, runtime.jail/name)
            require((runtime.jail/name).stat().st_ino == info.st_ino and
                    (runtime.jail/name).stat().st_dev == info.st_dev, 'Cold reopen changed disk inode')
        else:
            clone(source, runtime.jail/name, writable=True)
            require(expected and digest(runtime.jail/name) == expected[name], 'Staged disk checksum mismatch')
        st = (runtime.jail/name).stat()
        identities[name] = {'device': st.st_dev, 'inode': st.st_ino, 'bytes': st.st_size}
    shutil.copyfile(KERNEL, runtime.jail/'vmlinux')
    require(digest(runtime.jail/'vmlinux') == KERNEL_SHA, 'Staged kernel hash mismatch')
    config = {'boot-source': {'kernel_image_path': '/vmlinux', 'boot_args': 'console=ttyS0 reboot=k panic=1 pci=off psi=1 root=/dev/vda rw init=/sbin/init'},
              'machine-config': {'vcpu_count': 2, 'mem_size_mib': 4096},
              'drives': [{'drive_id': 'root', 'path_on_host': '/root.ext4', 'is_root_device': True, 'is_read_only': False},
                         {'drive_id': 'data', 'path_on_host': '/data.ext4', 'is_root_device': False, 'is_read_only': False}],
              'vsock': {'guest_cid': 3, 'uds_path': '/vsock.sock'}}
    raw = canonical(config)
    (runtime.jail/'config.json').write_bytes(raw)
    for file in runtime.jail.iterdir():
        os.chown(file, UID, UID)
    return identities, hashlib.sha256(raw).hexdigest()


def require_cold_capacity():
    from android_managed_contract import measure_local

    observed = measure_local(BASE/'runs')
    require(observed['available_memory_bytes'] >= 8*GIB, 'Android requires 8 GiB available RAM')
    require(observed['free_bytes'] >= 16*GIB, 'Android requires 16 GiB free run space')
    require(observed['vcpus'] >= 2, 'Android requires two available CPUs')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image-dir', type=Path, required=True)
    parser.add_argument('--guest-agent-sha256', required=True)
    args = parser.parse_args()
    require(re.fullmatch(r'[0-9a-f]{64}', args.guest_agent_sha256), 'Explicit guest agent pin required')
    require_lab()
    require(run('findmnt', '-n', '-o', 'FSTYPE', '--target', str(BASE)).strip() == 'xfs', 'XFS required')
    require_cold_capacity()
    locks = []
    for name in ('checkpoint-cycles.lock', 'boot-smoke.lock'):
        lock = open(BASE/name, 'a'); fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB); locks.append(lock)
    for name, pin in PINS.items():
        require(digest(RUNTIME/name) == pin, 'Runtime pin mismatch')
    require(digest(KERNEL) == KERNEL_SHA, 'Kernel pin mismatch')
    images = validate_candidate(args.image_dir, args.guest_agent_sha256)
    require_cold_capacity()
    ident = 'android-persistent-'+uuid.uuid4().hex[:12]
    work, report = BASE/'runs'/ident, BASE/'reports'/ident
    work.mkdir(mode=0o700); report.mkdir(mode=0o700)
    result = {'id': ident, 'passed': False, 'images': images, 'harness_sha256': digest(Path(__file__)), 'scope': 'Product Android startup and same-disk cold reopen; no RAM restore or 100-cycle claim',
              'managed_checkpoint_minimum_projected_bytes': 3*(16*GIB+64*1024**2), 'stages': [[], []]}
    runtimes = []
    started = time.monotonic()
    def interrupted(signum, frame):
        raise RuntimeError('Interrupted Android acceptance')
    signal.signal(signal.SIGTERM, interrupted)
    try:
        for name in ('android_persistent_acceptance.py', 'android_smoke.py', 'checkpoint_smoke.py', 'boot_smoke.py',
                     'network.py', 'lab_identity.py', 'android_managed_contract.py'):
            shutil.copyfile(Path(__file__).with_name(name), report/name)
        first = PersistentRuntime(ident+'-a', work, report); runtimes.append(first)
        result['disks_before'], config_sha = prepare_runtime(first, args.image_dir, expected=images)
        binding = observe(first, first.launch(), time.monotonic()+1000, result['stages'][0])
        result['first_binding'] = binding
        token = uuid.uuid4().hex
        result['markers_before'] = markers(first, token, True)
        result['first_shutdown'] = shutdown(first, binding, config_sha)
        second = PersistentRuntime(ident+'-b', work, report); runtimes.append(second)
        result['disks_after'], config_sha = prepare_runtime(second, first.jail, move=True)
        require(result['disks_before'] == result['disks_after'], 'Cold disk identity changed')
        after = observe(second, second.launch(), time.monotonic()+500, result['stages'][1])
        result['second_binding'] = after
        validate_cold(binding, after)
        result['markers_after'] = markers(second, token, False)
        result['second_shutdown'] = shutdown(second, after, config_sha)
        require(validate_candidate(args.image_dir, args.guest_agent_sha256) == images, 'Source candidate changed')
        result['passed'] = True
    except BaseException as exc:
        result['error'] = str(exc)[:4096]
        for runtime in runtimes:
            if runtime.proc is not None and runtime.proc.poll() is None:
                try:
                    result.setdefault('diagnostics', []).append(runtime.command('/usr/bin/journalctl', '-b', '-u', 'agents-cloud-android.service', '-n', '25', '--no-pager', allow_failure=True))
                except BaseException:
                    result['diagnostics_incomplete'] = True
        raise
    finally:
        errors = []
        for runtime in reversed(runtimes):
            try:
                runtime.stop()
                if not result['passed']:
                    retained = report/'retained-disks'/runtime.name
                    retained.mkdir(parents=True, exist_ok=True, mode=0o700)
                    for name in GEOMETRY:
                        source = runtime.jail/name
                        if source.exists():
                            os.rename(source, retained/name)
                            os.chown(retained/name, 0, 0)
                            (retained/name).chmod(0o600)
                    result.setdefault('retained_failure_disks', []).append(str(retained))
                runtime.cleanup()
            except BaseException as exc: errors.append(str(exc)[:1024])
        if not errors:
            try: shutil.rmtree(work)
            except BaseException as exc: errors.append(str(exc)[:1024])
        result['cleanup_verified'] = not errors and not work.exists()
        result['elapsed_seconds'] = round(time.monotonic()-started, 6)
        if errors: result.update(passed=False, cleanup_errors=errors)
        with open(report/'result.json', 'x') as stream:
            json.dump(result, stream, indent=2); stream.write('\n'); stream.flush(); os.fsync(stream.fileno())
        print(json.dumps({'id': ident, 'passed': result['passed'], 'cleanup_verified': result['cleanup_verified'], 'report': str(report)}), flush=True)
        if errors: raise RuntimeError('Android cleanup incomplete; retained owned backing files')


if __name__ == '__main__':
    main()
