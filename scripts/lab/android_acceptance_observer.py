#!/usr/bin/env python3
"""Read-only node observer for cmd/android-acceptance.

Runs as root on the enrolled Android node. Each invocation prints exactly one
JSON object on standard output and never changes guest or host state: it reads
durable helper ownership records, verifies the live runtime against them
(runtime_ownership_fixture.verify), and sends fixed read-only argv over the
owned guest-agent vsock. It never launches, stops, installs or resets anything
and never contacts the control plane. Raw identifier values stay on the node;
only SHA-256 digests are printed.

Usage (all identities are the control plane's machine row fields):
  android_acceptance_observer.py --workspace DIR readiness|exposure|clock|identity|privilege|cpu \
      --machine ID --owner-operation OP --current-operation OP
  android_acceptance_observer.py --workspace DIR leaks --operation OP [--operation OP ...]
"""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
from types import SimpleNamespace
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))

OPERATION = re.compile(r'[0-9a-f]{32}')
MACHINE = re.compile(r'[A-Za-z0-9_-]{1,128}')
CONTAINER = 'agents-cloud-android'
HELPER_CGROUP_REL = '/system.slice/shapebox-helper.service/persistent'
HELPER_CGROUP = Path('/sys/fs/cgroup' + HELPER_CGROUP_REL)
RUNTIME_BINARIES = ('jailer', 'firecracker')
ADB_PORTS = (5555, 5037)
# Host container-runtime binaries. The Android container runs under the
# guest's Docker inside the microVM; none of these may run for it on the node.
CONTAINER_RUNTIMES = ('dockerd', 'docker', 'containerd', 'containerd-shim', 'containerd-shim-runc-v2',
                      'runc', 'docker-proxy', 'docker-init', 'ctr', 'nerdctl', 'podman', 'conmon', 'crun')
IMAGE_HEX = '639792975c26fa2920562c5b8dfbb808405f4a6ecce8fb65005e07b484d4d392'
STATUS_FIELDS = ('Uid', 'Gid', 'Seccomp', 'NoNewPrivs', 'CapEff', 'CapPrm', 'CapBnd')
MAX_THREADS = 512
MAX_LISTED = 64


def digest(value):
    value = value.strip()
    return hashlib.sha256(value.encode()).hexdigest() if value else ''


def runtime(workspace, owner, current):
    """Bind to the live owned runtime exactly as the managed sampler does."""
    from runtime_ownership_fixture import verify, read_record
    from android_persistent_acceptance import PersistentRuntime, private_read, unique_object
    machine = {'operation_id': owner, 'current_operation_id': current}
    root = Path(workspace) / 'fleet' / owner
    try:
        started, _ = read_record(root / 'persistent' / (current + '.started.json'))
    except FileNotFoundError:
        resumed = json.loads(private_read(root / 'persistent-checkpoints' / (current + '.resumed.json'), 65536),
                             object_pairs_hook=unique_object)
        if resumed.get('runtime', {}).get('operation_id') != current:
            raise RuntimeError('Foreign resume receipt')
        started = resumed['status']
    proof = verify(workspace, machine, started)
    rt = object.__new__(PersistentRuntime)
    rt.proc = SimpleNamespace(pid=proof['launched']['process']['pid'])
    rt.alive = lambda: verify(workspace, machine, started)
    return rt, proof


def out(rt, *argv, allow_failure=False):
    result = rt.command(*argv, allow_failure=allow_failure)
    return result['stdout'] if result['exit_code'] == 0 else ''


def container_id(rt):
    result = rt.command('/usr/bin/timeout', '8', '/usr/bin/docker', 'inspect', '--format', '{{.Id}}', CONTAINER,
                        allow_failure=True, allow_timeout=True)
    if result['timed_out'] or result['exit_code'] != 0:
        return ''
    return result['stdout'].strip()


def readiness(rt):
    """First incomplete typed stage; 'agent' while agent/container is unobservable."""
    from android_persistent_acceptance import readiness_binding, validate_observation
    try:
        ready = rt.request({'version': 1, 'id': uuid.uuid4().hex, 'op': 'ready'})
    except (OSError, RuntimeError, ValueError):
        return {'stage': 'agent', 'guest_boot_id': '', 'container_id': ''}
    container = container_id(rt)
    if not container:
        return {'stage': 'agent', 'guest_boot_id': ready.get('android_boot_id', ''), 'container_id': ''}
    binding = readiness_binding(ready, container)
    reply = rt.request({'version': 1, 'id': uuid.uuid4().hex, 'op': 'android_observe', 'android': binding})
    if reply.get('error') == 'android_observation_unconfirmed':
        return {'stage': 'agent', 'guest_boot_id': binding['guest_boot_id'], 'container_id': container}
    value = reply.get('android')
    validate_observation(value, binding)
    return {'stage': value['stage'], 'guest_boot_id': binding['guest_boot_id'], 'container_id': container}


def inspect_json(rt, template):
    raw = out(rt, '/usr/bin/docker', 'inspect', '--format', template, CONTAINER)
    return json.loads(raw) if raw.strip() else None


def host_listeners():
    result = subprocess.run(['ss', '-H', '-ltn'], check=True, capture_output=True, text=True, timeout=10)
    if result.stderr:
        raise RuntimeError('Incomplete host listener scan')
    return result.stdout


def guest_listeners(rt):
    # The runtime rejects failed, timed-out, canceled and truncated commands.
    # Even successful ss can warn about a partial dump.
    try:
        result = rt.command('/usr/bin/ss', '-H', '-ltn')
    except RuntimeError:
        raise RuntimeError('Incomplete guest listener scan') from None
    if result['stderr']:
        raise RuntimeError('Incomplete guest listener scan')
    adb_listeners(result['stdout'], source='guest')
    return result['stdout']


def exposure(rt, proof):
    try:
        publish_all = inspect_json(rt, '{{json .HostConfig.PublishAllPorts}}')
    except json.JSONDecodeError as exc:
        raise RuntimeError('Invalid PublishAllPorts observation') from exc
    if type(publish_all) is not bool:
        raise RuntimeError('Missing or non-boolean PublishAllPorts observation')
    listeners = host_listeners()
    adb_listeners(listeners)  # Reject incomplete host evidence before handing it to the driver.
    return {
        'guest_listeners': guest_listeners(rt),
        'container_ports': inspect_json(rt, '{{json .NetworkSettings.Ports}}') or {},
        'port_bindings': inspect_json(rt, '{{json .HostConfig.PortBindings}}') or {},
        'publish_all_ports': publish_all,
        'network_mode': inspect_json(rt, '{{json .HostConfig.NetworkMode}}') or '',
        'firewall_input_v4': out(rt, '/usr/sbin/iptables', '-S', 'INPUT'),
        'firewall_input_v6': out(rt, '/usr/sbin/ip6tables', '-S', 'INPUT'),
        'firewall_docker_user': out(rt, '/usr/sbin/iptables', '-S', 'DOCKER-USER'),
        'guest_interfaces': sorted(out(rt, '/usr/bin/ls', '/sys/class/net').split()),
        'runtime_network_mode': proof['prepared'].get('network_mode', ''),
        'host_listeners': listeners,
    }


def clock(rt):
    before = time.time_ns() // 1_000_000
    guest = int(out(rt, '/bin/busybox', 'date', '+%s').strip())
    after = time.time_ns() // 1_000_000
    return {'host_before_unix_ms': before, 'guest_unix_s': guest, 'host_after_unix_ms': after}


def android_data_inode(rt, container):
    """Check the live guest disks and bind, returning only the copied directory inode."""
    if not re.fullmatch('[0-9a-f]{64}', container):
        raise RuntimeError('Missing Android container for mount observation')
    raw = out(rt, '/usr/bin/docker', 'inspect', '--format', '{{json .Mounts}}', container)
    mounts = json.loads(raw)
    if not isinstance(mounts, list) or len(mounts) != 1 or not isinstance(mounts[0], dict):
        raise RuntimeError('Unexpected Android mount set')
    bind = mounts[0]
    if (bind.get('Type') != 'bind' or bind.get('Source') != '/data/android'
            or bind.get('Destination') != '/data' or bind.get('Propagation') != 'rprivate'
            or bind.get('RW') is not True):
        raise RuntimeError('Unexpected Android writable bind')
    # stat without -L also distinguishes a symlink from a directory or device.
    # Mirror androidruntime.StoragePaths on both the source and the running fork.
    paths = ('/data', '/data/android', '/data/runtime', '/data/runtime/docker',
             '/data/runtime/containerd', '/data/import')
    raw = out(rt, '/usr/bin/stat', '-c', '%f %r %d %i', '/dev/vda', '/dev/vdb', '/', *paths)
    rows = raw.splitlines()
    # Linux modes fit in 16 bits. Bound all fields before integer conversion.
    if len(rows) != 3 + len(paths) or any(not re.fullmatch(r'[0-9a-f]{4}(?: [0-9]{1,20}){3}', row) for row in rows):
        raise RuntimeError('Malformed Android disk observation')
    values = [(int(mode, 16), int(rdev), int(dev), int(ino)) for mode, rdev, dev, ino in
              (row.split() for row in rows)]
    root, data = values[0][1], values[1][1]
    if (not root or not data or root == data or not all(stat.S_ISBLK(row[0]) for row in values[:2])
            or not all(stat.S_ISDIR(row[0]) for row in values[2:])
            or [row[2] for row in values[2:]] != [root] + [data] * len(paths)
            or values[2][3] != 2 or values[3][3] != 2 or any(row[3] <= 2 for row in values[4:])
            or len({row[3] for row in values[3:]}) != len(paths)):
        raise RuntimeError('Android paths differ from the ext4 snapshot disks')
    inode = values[4][3]
    # Use the same explicit Toybox applet and UID as internal/androidtext.
    live = out(rt, '/usr/bin/docker', 'exec', '--user', '0', container,
               '/system/bin/toybox', 'stat', '-c', '%d %i', '/data')
    if live.strip() != f'{data} {inode}':
        raise RuntimeError('Container data differs from guest Android directory')
    return inode


def optional_identity_digest(rt, container=None):
    # A successful directory listing establishes absence. An unreadable
    # directory, a disappearing file or a partial read invalidates the sample.
    if container is None:
        directory = '/etc/ssh'
        prefix = ()
        listing = ('/usr/bin/ls', '-1A')
        pattern = r'ssh_host_.*_key[.]pub'
        shell = '/bin/sh'
        cat = '/usr/bin/cat'
    else:
        directory = '/data/misc/adb'
        prefix = ('/usr/bin/docker', 'exec', '--user', '0', container)
        listing = ('/system/bin/toybox', 'ls', '-1A')
        pattern = 'adb_keys'
        shell = '/system/bin/sh'
        cat = '/system/bin/cat'

    def checked(*argv):
        result = rt.command(*prefix, *argv, allow_failure=True)
        if result['exit_code'] != 0 or result['timed_out'] or result['stderr']:
            raise RuntimeError('Optional identity observation failed')
        return result['stdout']

    # Some images omit the whole optional directory. Walk up only after
    # a failed listing. If the unreadable entry exists, refuse the sample.
    path = Path(directory)
    missing = None
    while True:
        result = rt.command(*prefix, *listing, str(path).rstrip('/') + '/', allow_failure=True)
        if result['timed_out']:
            raise RuntimeError('Optional identity observation failed')
        if result['exit_code'] == 0:
            if result['stderr']:
                raise RuntimeError('Optional identity observation failed')
            entries = result['stdout'].splitlines()
            if missing is None:
                break
            if missing in entries:
                raise RuntimeError('Optional identity observation failed')
            return ''
        if path == path.parent:
            raise RuntimeError('Optional identity observation failed')
        missing = path.name
        path = path.parent
    values = []
    for name in sorted(entries):
        if not re.fullmatch(pattern, name):
            continue
        if not re.fullmatch(r'[a-zA-Z0-9_.-]+', name):
            raise RuntimeError('Unexpected identity file name')
        value = checked(shell, '-c', OPTIONAL_FILE_READ, 'identity', directory + '/' + name, cat)
        if not value.strip():
            raise RuntimeError('Empty identity file')
        values.append(value)
    return digest(''.join(values))


OPTIONAL_FILE_READ = 'test -f "$1" && test ! -L "$1" && "$2" "$1"'


def identity(rt):
    container = container_id(rt)
    inode = android_data_inode(rt, container)
    android = out(rt, '/usr/bin/docker', 'exec', container, '/system/bin/settings', 'get', 'secure', 'android_id',
                  allow_failure=True)
    # Settings prints "null" for a missing value. Two missing observations
    # must never count as a copied 64-bit hexadecimal identifier.
    if not re.fullmatch(r'[0-9a-fA-F]{1,16}', android.strip()):
        raise RuntimeError('Missing or invalid Android ID')
    machine = out(rt, '/usr/bin/cat', '/etc/machine-id')
    if not re.fullmatch(r'[0-9a-f]{32}\n?', machine) or machine.rstrip('\n') == '0' * 32:
        raise RuntimeError('Invalid OS machine ID')
    hostname = out(rt, '/usr/bin/cat', '/etc/hostname')
    if not re.fullmatch(r'[^\s]+\n?', hostname):
        raise RuntimeError('Invalid guest hostname')
    return {
        'android_data_inode': inode,
        'os_machine_id_sha256': digest(machine),
        'hostname_sha256': digest(hostname),
        'ssh_host_keys_sha256': optional_identity_digest(rt),
        'android_id_sha256': digest(android),
        'adb_keys_sha256': optional_identity_digest(rt, container),
        'container_id': container,
    }


def cpu(current, *, cgroups=HELPER_CGROUP, monotonic_ns=time.monotonic_ns):
    """Cumulative CPU of the runtime's helper cgroup (M6-04 graphics profile)."""
    group = cgroups / current
    with open(group / 'cpu.stat', 'rb') as f:
        raw = f.read(4097)
    if len(raw) > 4096:
        raise RuntimeError('cpu.stat exceeds bound')
    usage = None
    for line in raw.decode('ascii').splitlines():
        key, _, value = line.partition(' ')
        if key == 'usage_usec':
            if usage is not None or not value.isdigit():
                raise RuntimeError('cpu.stat usage_usec malformed')
            usage = int(value)
    if usage is None:
        raise RuntimeError('cpu.stat lacks usage_usec')
    return {'cgroup': HELPER_CGROUP_REL + '/' + current, 'usage_usec': usage, 'host_monotonic_ns': monotonic_ns()}


def listener_port(endpoint, *, peer=False):
    """Parse numeric ss endpoints, including device bindings and wildcard peers."""
    host, _, port = endpoint.rpartition(':')
    if host != '*':
        if host.startswith('['):
            match = re.fullmatch(r'\[([^\]]+)\](%[a-zA-Z0-9_.-]+)?', host)
            if not match:
                raise ValueError
            host = match[1] + (match[2] or '')
            family = ipaddress.IPv6Address
        else:
            family = ipaddress.IPv4Address
        address, marker, zone = host.partition('%')
        if marker and not re.fullmatch(r'[a-zA-Z0-9_.-]+', zone):
            raise ValueError
        family(address)
    if peer and port == '*':
        return None
    if not re.fullmatch(r'[0-9]+', port) or not 1 <= int(port) <= 65535:
        raise ValueError
    return int(port)


def adb_listeners(raw, *, source='host'):
    found = []
    if raw == '':
        return found
    for line in raw.removesuffix('\n').split('\n'):
        if not re.fullmatch(r'[ -~\t]+', line):
            raise RuntimeError(f'Invalid {source} listener observation')
        fields = line.split()
        try:
            if len(fields) != 5 or fields[0] != 'LISTEN' or not all(
                    re.fullmatch(r'[0-9]+', queue) for queue in fields[1:3]):
                raise ValueError
            port = listener_port(fields[3])
            listener_port(fields[4], peer=True)
        except ValueError:
            raise RuntimeError(f'Invalid {source} listener observation') from None
        if port in ADB_PORTS:
            found.append(fields[3])
    return found


def lineage(proc, pid):
    """PIDs of this process and its ancestors: the observer and the ssh/sudo/shell
    chain that started it carry the operation IDs in their own command lines."""
    seen = set()
    while pid > 0 and pid not in seen:
        seen.add(pid)
        try:
            stat = (proc / str(pid) / 'stat').read_text()
            pid = int(stat.rsplit(')', 1)[1].split()[1])
        except (OSError, ValueError, IndexError):
            break
    return {str(p) for p in seen}


def owned_process(name, argv, cgroup, operations):
    """The operation a runtime process belongs to, or None.

    A process is owned when it sits in the operation's helper cgroup, or when a
    runtime binary (jailer, firecracker) names the operation as a whole argument
    or path component. Any other process merely mentioning the ID (an operator's
    grep, this observer) is not a runtime process."""
    if cgroup.startswith(HELPER_CGROUP_REL + '/'):
        op = cgroup[len(HELPER_CGROUP_REL) + 1:].split('/', 1)[0]
        if op in operations:
            return op
    if name not in RUNTIME_BINARIES and (not argv or os.path.basename(argv[0]) not in RUNTIME_BINARIES):
        return None
    for arg in argv[1:]:
        for part in [arg, *arg.split('/'), *arg.split('=', 1)[1:]]:
            if part in operations:
                return part
    return None


def leaks(workspace, operations, *, proc=Path('/proc'), cgroups=HELPER_CGROUP, netns=Path('/run/netns'), listeners=None):
    """Node resources still owned by any of the given operations."""
    live, paths, groups, spaces = [], [], [], []
    ops = set(operations)
    exclude = lineage(proc, os.getpid())
    for entry in proc.iterdir():
        if not entry.name.isdigit() or entry.name in exclude:
            continue
        process = host_process(entry)
        if process is not None and owned_process(*process, ops):
            live.append(entry.name)
    fleet = Path(workspace) / 'fleet'
    owners = [p for p in fleet.iterdir()] if fleet.is_dir() else []
    for op in operations:
        for owner in owners:
            work = owner / 'persistent-disks' / op
            if work.exists():
                paths.append(str(work))
        if (cgroups / op).exists():
            groups.append(str(cgroups / op))
        if (netns / ('ac-persistent-' + op)).exists():
            spaces.append(str(netns / ('ac-persistent-' + op)))
    return {'live_processes': sorted(live), 'work_paths': sorted(paths), 'cgroups': sorted(groups),
            'namespaces': sorted(spaces), 'host_adb_listeners': adb_listeners(host_listeners() if listeners is None else listeners)}


def status_fields(raw):
    """The privilege fields of one /proc/<pid>/task/<tid>/status."""
    fields = {}
    for line in raw.splitlines():
        key, sep, value = line.partition(':')
        if sep and key in STATUS_FIELDS:
            fields[key] = value.split()
    return {'uid': fields.get('Uid', []), 'gid': fields.get('Gid', []),
            'seccomp': fields.get('Seccomp', [''])[0], 'no_new_privs': fields.get('NoNewPrivs', [''])[0],
            'cap_eff': fields.get('CapEff', [''])[0], 'cap_prm': fields.get('CapPrm', [''])[0]}


def executable(entry):
    return os.path.basename(os.readlink(entry / 'exe'))


def unified_cgroup(entry):
    paths = [line[3:] for line in (entry / 'cgroup').read_text().splitlines() if line.startswith('0::')]
    if len(paths) != 1 or not paths[0].startswith('/'):
        raise RuntimeError('Missing or ambiguous unified cgroup')
    return paths[0]


def host_process(entry):
    """Only a confirmed exit may remove an unreadable PID from the scan."""
    try:
        argv = [a.decode(errors='replace') for a in (entry / 'cmdline').read_bytes().split(b'\0') if a]
        cgroup = unified_cgroup(entry)
        try:
            name = executable(entry).removesuffix(' (deleted)')
        except FileNotFoundError:
            # Kernel threads and zombies have no executable link. An empty
            # command line alone cannot establish either condition.
            fields = {}
            for line in (entry / 'status').read_text().splitlines():
                key, _, value = line.partition(':')
                fields[key] = value.strip()
            if argv or not (fields.get('Kthread') == '1' or fields.get('State', '').split()[:1] == ['Z']):
                raise
            name = ''
        return name, argv, cgroup
    except (FileNotFoundError, ProcessLookupError):
        try:
            entry.stat()
        except (FileNotFoundError, ProcessLookupError):
            return None
        raise RuntimeError('Incomplete host process observation') from None
    except OSError:
        raise RuntimeError('Unreadable host process observation') from None


def vmm_tasks(vmm):
    # A prefix cannot establish the privilege state of every VMM thread.
    tasks = []
    with os.scandir(vmm / 'task') as entries:
        for entry in entries:
            if len(tasks) >= MAX_THREADS:
                raise RuntimeError('VMM thread count exceeds observation bound')
            tasks.append(entry.name)
    if not tasks:
        raise RuntimeError('Missing VMM thread evidence')
    return sorted(tasks, key=int)


def helper_members(path):
    # cgroup.procs reports one decimal PID per line. Bound the read as
    # well as the number of members before resolving any executables.
    limit = MAX_LISTED * 11
    with path.open('r', encoding='ascii') as stream:
        raw = stream.read(limit + 1)
    listed = raw.split()
    if len(raw) > limit or len(listed) > MAX_LISTED:
        raise RuntimeError('Too many helper cgroup members')
    return listed


def same_startup_owner(rt, proof, operation):
    if (proof.get('operation_id') != operation or proof.get('launched_process_verified') is not True
            or proof.get('prepared_resources_verified') is not True or rt.alive() != proof):
        raise RuntimeError('Startup runtime ownership changed')


def startup_observation(rt, proof, machine, owner, operation):
    """Use only the existing owned guest command transport. Never log the receipt."""
    from android_persistent_acceptance import readiness_binding, unique_object
    try:
        same_startup_owner(rt, proof, operation)
        first = rt.request({'version': 1, 'id': uuid.uuid4().hex, 'op': 'ready'})
        same_startup_owner(rt, proof, operation)
        result = rt.command('/usr/local/bin/guest-agent', '--android-startup-observation')
        same_startup_owner(rt, proof, operation)
        last = rt.request({'version': 1, 'id': uuid.uuid4().hex, 'op': 'ready'})
        same_startup_owner(rt, proof, operation)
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
        before, after = value['before_bytes'], value['after_bytes']
        parts = ('android-startup-v1', machine, owner, operation, binding['guest_boot_id'], binding['agent_epoch'],
                 binding['profile_sha256'], container, value['container_epoch'], str(before), str(after))
        digest = hashlib.sha256('\n'.join(parts).encode('ascii')).hexdigest()
        return container, value['privileged'], {'binding_sha256': digest, 'before_bytes': before, 'after_bytes': after}
    except (OSError, KeyError, TypeError, ValueError, RuntimeError, AttributeError):
        # The bounded transport can include command diagnostics in exceptions.
        raise RuntimeError('Android startup observation unconfirmed') from None


def privilege(rt, proof, owner, operation, *, machine, proc=Path('/proc'), cgroups=HELPER_CGROUP):
    """Raw evidence that the Android container's privilege stays inside the
    jailed microVM: the VMM's per-thread identity, seccomp and capabilities,
    the helper cgroup's members, host container-runtime processes, host
    processes naming the Android container, and the guest's own view of the
    privileged container. The verdict is computed by the driver."""
    pid = proof['launched']['process']['pid']
    vmm = proc / str(pid)
    tasks = vmm_tasks(vmm)
    try:
        threads = [status_fields((vmm / 'task' / tid / 'status').read_text()) for tid in tasks]
    except FileNotFoundError as exc:
        raise RuntimeError('VMM thread disappeared during observation') from exc
    if tasks != vmm_tasks(vmm):
        raise RuntimeError('VMM thread set changed during observation')
    members = []
    try:
        listed = helper_members(cgroups / operation / 'cgroup.procs')
    except OSError:
        listed = []
    for member in listed:
        members.append({'pid': int(member), 'exe': executable(proc / member)})
    container, privileged, startup = startup_observation(rt, proof, machine, owner, operation)
    needles = [n for n in (container, CONTAINER, IMAGE_HEX) if n]
    exclude = lineage(proc, os.getpid())
    runtimes, android = [], []
    for entry in proc.iterdir():
        if not entry.name.isdigit() or entry.name in exclude or entry.name == str(pid):
            continue
        process = host_process(entry)
        if process is None:
            continue
        name, argv, cgroup = process
        # The driver records these lists on failure. Keep command lines local.
        if name in CONTAINER_RUNTIMES or name.startswith('containerd-shim'):
            runtimes.append(entry.name)
        if any(n in a for n in needles for a in argv) or (container and container in cgroup):
            android.append(entry.name)
    body = {
        'owner_operation': owner,
        'current_operation': operation,
        'runtime_uid': proof['prepared']['runtime_uid'],
        'runtime_gid': proof['prepared']['runtime_gid'],
        'runtime_network_mode': proof['prepared'].get('network_mode', ''),
        'ownership_verified': bool(proof.get('launched_process_verified') and proof.get('prepared_resources_verified')),
        'vmm_pid': pid,
        'vmm_exe': executable(vmm),
        'vmm_cgroup': unified_cgroup(vmm),
        'vmm_threads': threads,
        'helper_cgroup_members': members,
        'host_container_runtimes': sorted(runtimes)[:MAX_LISTED],
        'host_android_processes': sorted(android)[:MAX_LISTED],
        'guest_container_id': container,
        'guest_container_privileged': privileged is True,
        'startup': startup,
    }
    same_startup_owner(rt, proof, operation)
    return body


def parse(argv):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument('--workspace', required=True)
    p.add_argument('verb', choices=('readiness', 'exposure', 'clock', 'identity', 'privilege', 'cpu', 'leaks'))
    p.add_argument('--machine')
    p.add_argument('--owner-operation')
    p.add_argument('--current-operation')
    p.add_argument('--operation', action='append', default=[])
    a = p.parse_args(argv)
    if not os.path.isabs(a.workspace) or os.path.normpath(a.workspace) != a.workspace:
        p.error('--workspace must be a clean absolute path')
    if a.verb == 'leaks':
        if a.machine or a.owner_operation or a.current_operation or not a.operation:
            p.error('leaks takes only --operation values')
        if not all(OPERATION.fullmatch(op) for op in a.operation):
            p.error('invalid operation identity')
    else:
        if a.operation or not (a.machine and MACHINE.fullmatch(a.machine)):
            p.error('--machine required')
        if not all(v and OPERATION.fullmatch(v) for v in (a.owner_operation, a.current_operation)):
            p.error('--owner-operation and --current-operation identities required')
    return a


def main(argv=None):
    a = parse(sys.argv[1:] if argv is None else argv)
    if os.geteuid() != 0:
        raise SystemExit('observer must run as root on the node')
    if a.verb == 'leaks':
        body = {'version': 1, 'verb': 'leaks', 'operations': a.operation, **leaks(a.workspace, a.operation)}
    else:
        rt, proof = runtime(a.workspace, a.owner_operation, a.current_operation)
        values = {'readiness': lambda: readiness(rt), 'exposure': lambda: exposure(rt, proof),
                  'clock': lambda: clock(rt), 'identity': lambda: identity(rt),
                  'privilege': lambda: privilege(rt, proof, a.owner_operation, a.current_operation, machine=a.machine),
                  'cpu': lambda: cpu(a.current_operation)}[a.verb]()
        body = {'version': 1, 'verb': a.verb, 'machine_id': a.machine, **values}
        if a.verb in ('readiness', 'exposure', 'clock', 'identity'):
            body.update(owner_operation=a.owner_operation, current_operation=a.current_operation)
    sys.stdout.write(json.dumps(body, separators=(',', ':')) + '\n')


if __name__ == '__main__':
    main()
