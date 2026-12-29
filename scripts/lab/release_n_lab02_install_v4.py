#!/usr/bin/env python3
"""Offline review of a fresh Shapebox lab02 installation. No host operations.

Run with Python 3.12 -I -B from a trusted checkout. Follow release-n-format4.md
for the protected TOOLS tree, independent build digest and trusted OpenSSL.
Use --fixture DIR (private, no concurrent writers) with approval.json,
observed.json and one file per artifact named by approval.json. See the test
fixture for the exact schema. Retain the SHA-256 of the reviewed approval bytes
independently of DIR. It binds the build digest, guest pins and same-boot target.
Never put a ticket, credentials or their hashes in the fixture.

The optional service-plan comparison also needs --plan-verifier, a separately
built and pinned copy of scripts/lab/release-plan-review. The observations are
synthetic inputs, not live host, image provenance or enrollment evidence.
For repeat review pass --replay-sha256 from the earlier dry run's stdout.
"""
import argparse
import base64
from datetime import datetime
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import stat
import subprocess
import sys
import tarfile
import uuid
import zlib

LAB = Path(__file__).resolve().parent
sys.path.insert(0, str(LAB))
import release_n_build as build  # noqa: E402
import android_managed_contract as android  # noqa: E402
from release_n_build import Refused, require  # noqa: E402

DATA = '/var/lib/shapebox'
# The existing lab02 XFS mount predates the rename. Never infer this choice
# from the observation or redirect production service binaries and units.
LAB_DATA = '/var/lib/agents-cloud'
INPUT = '/etc/shapebox-input'
CLI = '/opt/shapebox/bin/shapebox'
ARTIFACTS = {'firecracker', 'jailer', 'kernel', 'rootfs', 'data_disk'}
# hostruntime.artifactLimit applies this bound even without a desktop
# shape. The two disks have a separate, profile-dependent budget.
DISK_ROLES = {'rootfs', 'data_disk'}
MAX_NON_DISK_BYTES = 512 << 20
# Match validateProfile in internal/hostruntime/profile.go. Approval can select
# guest images, but cannot authorize different runtime executables.
RUNTIME_PINS = {
    'firecracker': '9b15fcdc63f95262c40c9eacfb510fca4353b567dd7624086f759982158efa61',
    'jailer': '86314fcb7754e21ab7c05704188985932c3688b2fe27976b1de4434373d8fc33',
}
IDENTITY = {'machine_id_hash', 'boot_id', 'filesystem_uuid', 'mount_id', 'data_device', 'data_inode'}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def private(path, directory=False):
    st = path.lstat()
    kind, mode = (stat.S_ISDIR, 0o700) if directory else (stat.S_ISREG, 0o600)
    require(kind(st.st_mode) and st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == mode,
            'unsafe owner, mode or type for ' + path.name)
    if not directory:
        require(st.st_nlink == 1 and st.st_size > 0, 'linked or empty ' + path.name)
    return st


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), 'duplicate JSON key')
    return obj


def service_integer(text):
    # Go rejects -0 for unsigned byte counts, which Python normalizes to 0.
    require(text != '-0', 'negative zero in services configuration')
    return int(text)


def document(path, pin=None):
    require(private(path).st_size <= 65536, 'oversize fixture document')
    raw = path.read_bytes()
    if pin is not None:
        require(digest(raw) == pin, 'approval differs from independent pin')
    return json.loads(raw.decode('utf-8'), object_pairs_hook=unique,
                      parse_int=service_integer if path.name == 'services.json' else int)


def fields(obj, names, label):
    require(isinstance(obj, dict) and obj.keys() == names, 'invalid fields for ' + label)


def check_target(target):
    fields(target, IDENTITY, 'approved device')
    require(isinstance(target['machine_id_hash'], str) and build.SHA_RE.fullmatch(target['machine_id_hash'])
            and isinstance(target['mount_id'], str) and re.fullmatch('[1-9][0-9]*', target['mount_id']),
            'invalid host or mount identity')
    for key in ('boot_id', 'filesystem_uuid'):
        require(isinstance(target[key], str), 'invalid ' + key)
        value = uuid.UUID(target[key])
        require(value.int and str(value) == target[key], 'invalid ' + key)
    for key in ('data_device', 'data_inode'):
        require(type(target[key]) is int and 0 < target[key] < 2**64, 'invalid ' + key)


def check_observation(approval, observed):
    target = approval['target']
    check_target(target)
    # The fixture projects installer.Snapshot and adds explicit file metadata.
    fields(observed, {'target', 'status', 'architecture', 'reboot_required', 'filesystem', 'data_dir',
                      'data_uid', 'data_mode', 'ticket_uid', 'ticket_mode', 'reserved_node_id',
                      'expected_node_id', 'trust_node_id', 'reflink_verified'}, 'observation')
    require(observed['status'] == 'PreflightPassed' and observed['reboot_required'] is False,
            'preflight blocked or reboot required')
    actual = observed['target']
    fields(actual, IDENTITY, 'observed device')
    require(observed['architecture'] == 'amd64' and observed['filesystem'] == 'xfs'
            and observed['data_dir'] == approval.get('data_dir', DATA) and actual == target
            and all(type(actual[k]) is type(target[k]) for k in IDENTITY), 'wrong host or data device')
    require(observed['reflink_verified'] is True, 'XFS reflink evidence missing')
    for name, mode in (('data', 0o700), ('ticket', 0o600)):
        uid, actual = observed[name + '_uid'], observed[name + '_mode']
        require(type(uid) is int and uid == 0 and type(actual) is int and actual == mode,
                'unsafe ' + name + ' permissions')
    node = approval['reserved_node_id']
    require(isinstance(node, str) and re.fullmatch('[0-9a-f]{32}', node)
            and node == observed['reserved_node_id'] == observed['expected_node_id'] == observed['trust_node_id'],
            'ticket reservation, node and runtime trust disagree')


def archive_options(parser):
    parser.add_argument('--android-archive', type=Path, help='external private gzip tar of all six Android artifacts')
    parser.add_argument('--android-archive-sha256', help='independently retained compressed digest')


def archive_identity(path):
    st = private(path)
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def archive_sizes(path, pin, pins):
    """Authenticate before decoding. Never extract files or trust member paths."""
    from android_persistent_acceptance import GEOMETRY
    geometry = {'rootfs': GEOMETRY['root.ext4'], 'data_disk': GEOMETRY['data.ext4']}
    before = archive_identity(path)
    require(before[2] <= sum(geometry.values()) + 5 * MAX_NON_DISK_BYTES, 'oversize Android archive')
    sizes = {}
    with path.open('rb') as raw:
        opened = os.fstat(raw.fileno())
        require(before[:2] == (opened.st_dev, opened.st_ino)
                and hashlib.file_digest(raw, 'sha256').hexdigest() == pin, 'Android archive digest mismatch')
        raw.seek(0)
        try:
            with gzip.GzipFile(fileobj=raw) as stream:
                # Bound extension records as well as payloads. tarfile in
                # streaming mode reads one record ahead and may skip padding.
                class Reader:
                    remaining = 1 << 20

                    def read(self, n):
                        require(0 < n <= self.remaining, 'excess Android archive metadata')
                        block = stream.read(n)
                        self.remaining -= len(block)
                        return block

                source = Reader()
                with tarfile.open(fileobj=source, mode='r|') as archive:
                    for member in archive:
                        name = member.name
                        require(name in pins and name not in sizes and member.type == tarfile.REGTYPE
                                and not member.linkname and member.sparse is None
                                and member.pax_headers.keys() <= {'mtime', 'size'}, 'unexpected Android archive member')
                        require(member.size == geometry[name] if name in geometry
                                else 0 < member.size <= MAX_NON_DISK_BYTES, 'wrong Android archive size')
                        source.remaining += member.size
                        with archive.extractfile(member) as payload:
                            require(hashlib.file_digest(payload, 'sha256').hexdigest() == pins[name],
                                    'Android archive member digest mismatch for ' + name)
                        sizes[name] = member.size
                        if sizes.keys() == pins.keys():
                            # Include tarfile's read-ahead bytes, padding and
                            # both end records. Reject any subsequent member.
                            trailer = archive.fileobj.read(65537)
                            require(1024 + (-member.size % 512) <= len(trailer) <= 65536
                                    and len(trailer) % 512 == -member.size % 512 and not any(trailer),
                                    'unexpected Android archive trailer')
                            break
                require(sizes.keys() == pins.keys(), 'incomplete Android archive')
        # Python 3.12 can report a truncated sparse extension as IndexError
        # while decoding a header, before the member type check runs.
        except (tarfile.TarError, EOFError, IndexError, zlib.error, gzip.BadGzipFile) as exc:
            raise Refused('invalid Android archive') from exc
    require(before == archive_identity(path), 'Android archive changed')
    return sizes


def check_artifacts(directory, approval, cfg, record, archive=None, archive_pin=None):
    require(approval['guest_agent_sha256'] == record['manifest_files']['bin/guest-agent'],
            'guest agent differs from the release')
    restore, pins = approval['restore'], approval['artifacts']
    require(type(restore) is bool, 'explicit restore choice required')
    fields(pins, ARTIFACTS | ({'initrd'} if restore else set()), 'candidate artifacts including restore initrd')
    if not restore:
        require(not os.path.lexists(directory / 'initrd'), 'unapproved initrd in non-restore fixture')
    for name, expected in RUNTIME_PINS.items():
        require(pins[name] == expected, 'v1.16.0 runtime pin mismatch for ' + name)
    sizes = {}
    if archive is not None:
        require(restore and 'android' in approval and archive.is_absolute()
                and not archive.resolve().is_relative_to(directory.resolve())
                and all(not os.path.lexists(directory / name) for name in DISK_ROLES),
                'external Android archive requires restore and absent loose disks')
        sizes = archive_sizes(archive, archive_pin, pins)
    for name, pin in pins.items():
        if archive is not None and name in DISK_ROLES:
            continue
        path = directory / name
        size = private(path).st_size
        sizes[name] = size
        require(name in DISK_ROLES or size <= MAX_NON_DISK_BYTES, 'artifact size outside bounds for ' + name)
        require(build.sha_file(path) == pin, 'candidate digest mismatch for ' + name)
    if restore:
        # Derive the entire immutable newc archive using the reviewed encoder.
        # Neither an unrelated initrd pin nor a claimed bootstrap hash suffices.
        encoder = runpy.run_path(str(LAB / 'build-guest-initramfs.py'))
        bootstrap = cfg.release / 'guest-bootstrap'
        require(private(bootstrap).st_size <= encoder['MAX_BINARY'], 'invalid guest bootstrap')
        binary = bootstrap.read_bytes()
        require(digest(binary) == record['guest_bootstrap_sha256']
                and digest(encoder['archive'](binary)) == pins['initrd'],
                'initrd does not match the release bootstrap')
    return sizes


def check_android_candidate(directory, approval):
    """Tie both verified disk files to the same B.3a build as the B.1 guest agent."""
    import android_persistent_acceptance as candidate

    def pinned(name, expected):
        path = directory / name
        require(private(path).st_size <= 4096, 'oversize Android metadata: ' + name)
        raw = path.read_bytes()
        require(digest(raw) == expected, 'Android candidate digest mismatch for ' + name)
        return raw

    request = approval['android']
    manifest = pinned('SHA256SUMS', request['candidate_manifest_sha256'])
    try:
        rows = candidate.validate_manifest(manifest)
        profile = pinned('android-profile.json', rows['android-profile.json'])
        candidate.validate_profile(profile)
    except RuntimeError as exc:
        raise Refused('invalid Android candidate metadata: ' + str(exc)) from exc

    require(rows.get('busybox') == candidate.BUSYBOX_SHA, 'managed Android requires pinned BusyBox')
    require(rows['guest-agent'] == approval['guest_agent_sha256'], 'candidate guest agent differs from release')
    for role, name in (('rootfs', 'root.ext4'), ('data_disk', 'data.ext4')):
        require(rows[name] == approval['artifacts'][role], 'Android candidate differs from staged ' + role)
    # The manifest covers the raw file. Readiness uses canonical JSON without the newline.
    require(request['guest_profile_sha256'] == digest(candidate.canonical(candidate.PROFILE)),
            'Android candidate differs from canonical guest profile')


def layout(record, approval, observed):
    data_dir = approval.get('data_dir', DATA)
    files = record['manifest_files']
    agent = files['bin/node-agent']
    unit = 'share/systemd/shapebox-control-plane.service'
    sysusers = 'share/sysusers.d/shapebox-control-plane.conf'
    # Project the verified manifest, including both backup units. These
    # are archive identities only, never instructions to enable a service.
    packaging = {path: pin for path, pin in files.items() if path.startswith('share/')}
    require(packaging == build.FORMAT4_UNIT_PINS and {unit, sysusers} <= packaging.keys(),
            'control-plane packaging differs from the reviewed release layout')
    return {
        'scope': 'offline-fresh-install-review', 'applicable': False,
        'record_sha256': approval['record_sha256'], 'rev': record['rev'], 'version': record['version'],
        'archive': record['archive_name'], 'archive_sha256': record['hashes']['archive'],
        'control_plane': {
            'account': 'shapebox-cp', 'sysusers': sysusers, 'unit': unit,
            'packaging_sha256': packaging,
            'binaries': {'/opt/shapebox/bin/' + name: files['bin/' + name]
                         for name in ('control-plane', 'control-plane-recovery', 'shapebox')},
            'upgrade_check': ['/opt/shapebox/bin/control-plane-recovery', 'upgrade-check',
                              '--config', '/etc/shapebox/control-plane.json'],
        },
        'node': {
            'account': 'shapebox', 'uid': 61002, 'gid': 61002, 'data_dir': data_dir,
            'units': ['shapebox-helper.service', 'shapebox-node.service'],
            'managed_forwarding_unit': 'shapebox-network.service',
            'artifact': {'kind': 'node-agent', 'path': '/opt/shapebox-input/node-agent', 'sha256': agent},
            'installed_agent': '/opt/shapebox-services/releases/' + agent + '/node-agent',
            'state_directory': data_dir + '/service-agent', 'bind_target': '/var/lib/shapebox-node',
            'ticket_file': INPUT + '/ticket', 'ticket_credential': '/run/credentials/shapebox-node.service/ticket',
            'expected_node_id': observed['expected_node_id'],
            'preflight': [CLI, 'node', 'install', '--preflight', '--config', INPUT + '/preflight.json'],
            'service_plan': [CLI, 'node', 'service-plan', '--config', INPUT + '/services.json',
                             '--output', '/root/service-plan.json'],
        },
        'restore': approval['restore'], 'guest_agent_sha256': approval['guest_agent_sha256'],
        'artifacts': {name: {'path': data_dir + '/inputs/' + name, 'sha256': pin}
                      for name, pin in approval['artifacts'].items()},
    }


def verified_agent_size(cfg, record):
    # The build record retains per-file digests but no per-file lengths.
    # Recover the length from the same manifest verified by check_release.
    path = cfg.release / 'build-a' / (cfg.base + build.SUFFIXES['manifest'])
    manifest = document(path, record['hashes']['manifest'])
    agent = next(entry for entry in manifest['files'] if entry['path'] == 'bin/node-agent')
    size = agent.get('size')
    require(type(size) is int and 0 < size <= (512 << 20), 'agent exceeds installer artifact bounds')
    return size


def staged_binaries(directory, cfg, record, agent_size):
    """Check optional release copies accepted by release_n_stage.py."""
    companion = cfg.release / 'build-a' / (cfg.base + build.SUFFIXES['companion'])
    bootstrap = cfg.release / 'guest-bootstrap'
    pins = {}
    for name, pin, size in (
            ('node-agent', record['manifest_files']['bin/node-agent'], agent_size),
            ('shapebox', record['hashes']['companion'], companion.stat().st_size),
            ('guest-bootstrap', record['guest_bootstrap_sha256'], bootstrap.stat().st_size)):
        path = directory / name
        try:
            info = private(path)
        except FileNotFoundError:
            continue
        require(info.st_size == size and build.sha_file(path) == pin,
                'staged binary differs from verified release: ' + name)
        pins[name] = pin
    return pins


def check_snapshot(directory, approval, observed, plan, agent_size):
    """Match the complete node install --preflight output to a pinned lab review."""
    policy = approval['preflight']
    fields(policy, {'snapshot_sha256', 'min_memory_bytes', 'min_disk_bytes'}, 'preflight policy')
    pin = policy['snapshot_sha256']
    require(isinstance(pin, str) and build.SHA_RE.fullmatch(pin), 'invalid snapshot pin')
    snapshot = document(directory / 'preflight-snapshot.json', pin)
    shared = {'data_dir', 'status', 'architecture', 'filesystem', 'reboot_required'}
    checks = {'cpu_virtualization', 'kvm_accessible', 'systemd', 'clock_synchronized'}
    fields(snapshot, IDENTITY | shared | checks | {
        'os_id', 'os_version', 'kernel', 'memory_total_bytes', 'memory_available_bytes',
        'disk_available_bytes', 'cgroup_controllers', 'artifacts', 'findings', 'observed_at',
    }, 'preflight snapshot')
    expected = {key: observed[key] for key in shared} | approval['target']
    require(all(type(snapshot[k]) is type(v) and snapshot[k] == v for k, v in expected.items()),
            'snapshot host mismatch')
    require(all(snapshot[k] is True for k in checks)
            and snapshot['os_id'] == 'ubuntu' and snapshot['os_version'] == '24.04'
            and isinstance(snapshot['kernel'], str) and snapshot['kernel'].strip(),
            'unsupported snapshot platform')
    stamp = snapshot['observed_at']
    require(isinstance(stamp, str) and re.fullmatch(
        r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z', stamp),
        'invalid snapshot time')
    datetime.fromisoformat(stamp)
    # installer.BuildPlan refuses time.Time.IsZero. Check all nine digits,
    # since datetime.fromisoformat truncates fractional seconds to micros.
    require(not re.fullmatch(r'0001-01-01T00:00:00(?:\.0+)?Z', stamp), 'zero snapshot time')
    controllers = snapshot['cgroup_controllers']
    require(isinstance(controllers, list) and all(isinstance(c, str) and c.split() == [c] for c in controllers)
            and controllers == sorted(set(controllers)) and {'memory', 'pids', 'cpu'} <= set(controllers),
            'incomplete cgroup controllers')
    for resource in ('memory', 'disk'):
        minimum = policy['min_' + resource + '_bytes']
        actual = snapshot[resource + '_available_bytes']
        require(type(minimum) is int and type(actual) is int and 0 < minimum <= actual < 2**64,
                'invalid or insufficient ' + resource)
    total = snapshot['memory_total_bytes']
    # Observe converts both /proc/meminfo fields from KiB to bytes.
    require(type(total) is int and snapshot['memory_available_bytes'] <= total < 2**64
            and total % 1024 == 0 and snapshot['memory_available_bytes'] % 1024 == 0,
            'invalid total memory or available memory')
    artifacts = snapshot['artifacts']
    require(isinstance(artifacts, list) and len(artifacts) == 1, 'expected one installed node input')
    agent = artifacts[0]
    fields(agent, {'kind', 'path', 'sha256', 'size_bytes'}, 'snapshot agent')
    require(type(agent['size_bytes']) is int
            and agent == dict(plan['node']['artifact'], size_bytes=agent_size),
            'wrong snapshot agent')
    # Match the two fixed observations in installer.Observe. Free-form
    # detail text could otherwise contradict the read-only probe's limits.
    expected_findings = [
        ('storage.reflink_unverified', 'Read-only inspection does not prove reflink or full-copy behavior'),
        ('qualification.pending', 'No VM boot, isolation, network, installation or Ready-state qualification performed'),
    ]
    findings = snapshot['findings']
    require(isinstance(findings, list) and len(findings) == len(expected_findings), 'unexpected snapshot findings')
    for finding, (code, detail) in zip(findings, expected_findings):
        require(finding == {'code': code, 'status': 'Observed', 'detail': detail},
                'contradictory snapshot finding')
    return {**policy, 'observed_at': stamp}, snapshot


SERVICE_INPUTS = {'preflight.json': 'preflight_sha256', 'node.json': 'node_sha256',
                  'runtime-trust.json': 'runtime_trust_sha256'}
OPTIONAL_SERVICE_INPUTS = {'services.json': 'services_sha256', 'smoke-profile.json': 'smoke_profile_sha256'}


# Fixed Linux shapes in runtimeprofile.Shape's Go marshal order. Only the
# independently pinned approval can select the G3 minimal shape.
DESKTOP_SHAPE = dict(version=1, vcpus=2, memory_mib=2048, overhead_mib=512,
                     disk_mib=6144, snapshot_mib=6144, pids_max=256)
MINIMAL_SHAPE = dict(version=1, vcpus=1, memory_mib=512, overhead_mib=512,
                     disk_mib=3072, snapshot_mib=512, pids_max=64)


def linux_shape(plan):
    return MINIMAL_SHAPE if plan.get('linux_profile') == 'minimal' else DESKTOP_SHAPE


def recovery_config(plan):
    data = plan['node']['data_dir']
    return dict(state_directory=data + '/recovery-registry', allowed_parents=[data + '/release-n-runtime'])


def smoke_profile(plan):
    parent = recovery_config(plan)['allowed_parents'][0] if 'recovery' in plan else plan['node']['data_dir']
    # This profile's 61001 is below the fleet UID/GID minimum of 65536.
    base = dict(version=1, uid=61001, gid=61001, restricted_network=True,
                workspace=parent + '/workspace',
                cgroup_root='/sys/fs/cgroup/system.slice/shapebox-helper.service',
                **plan['artifacts'])
    if 'android' not in plan:
        shape = linux_shape(plan)
        return dict(base, runtime_profile=shape,
                    runtime_profile_sha256=digest(json.dumps(shape, separators=(',', ':')).encode()))
    # Reuse the managed fixture's exact kernel, shape and canonical guest binding.
    return android.bind_profile(
        base, kernel_path=base['kernel']['path'], kernel_sha256=base['kernel']['sha256'],
        root_path=base['rootfs']['path'], root_sha256=base['rootfs']['sha256'],
        data_path=base['data_disk']['path'], data_sha256=base['data_disk']['sha256'],
        guest_profile_sha256=plan['android']['guest_profile_sha256'])


def check_smoke_profile(profile, plan, sizes):
    expected = smoke_profile(plan)
    require(isinstance(profile, dict), 'invalid smoke profile')
    if 'qualification_allow_probe_retry' in profile:
        retry = profile['qualification_allow_probe_retry']
        require(type(retry) is bool, 'invalid smoke probe retry flag')
        expected['qualification_allow_probe_retry'] = retry
    require(build.record_text(profile) == build.record_text(expected),
            'smoke profile differs from approved inputs')
    if 'android' in plan:
        # validateProfileArtifacts requires these exact lengths in addition to the shape.
        require(sizes['rootfs'] == 4 << 30 and sizes['data_disk'] == 8 << 30
                and all(size <= MAX_NON_DISK_BYTES for role, size in sizes.items() if role not in DISK_ROLES),
                'Android artifact size outside bounds')
        return
    if plan.get('linux_profile') == 'minimal':
        require(sizes['rootfs'] == 2 << 30 and sizes['data_disk'] == 1 << 30,
                'minimal disk pair differs')
        # Match minimal-capacity and hostruntime.qualificationArtifactsFit:
        # all artifacts, a second Firecracker copy and 160 + 17 MiB of metadata.
        required = sum(sizes.values()) + sizes['firecracker'] + (177 << 20)
        reserve = MINIMAL_SHAPE['disk_mib'] + MINIMAL_SHAPE['snapshot_mib']
        require(all(sizes[name] <= 128 << 20 for name in RUNTIME_PINS)
                and required <= reserve << 20, 'minimal qualification artifacts outside bounds')
        return
    # hostruntime.artifactLimit and validateDiskArtifactBudget. Even at these
    # maxima, the images, extra Firecracker copy and journal fit the 12 GiB reserve.
    require(sizes['rootfs'] + sizes['data_disk'] <= DESKTOP_SHAPE['disk_mib'] << 20
            and all(size <= MAX_NON_DISK_BYTES for role, size in sizes.items() if role not in DISK_ROLES),
            'desktop artifact size outside bounds')


def check_service_resources(runtime, policy, total, shape, managed):
    """Check fleet limits, reserve shape and Policy.Validate arithmetic."""
    fields(runtime, {'trust_file', 'capacity', 'qualification_reserve'}, 'service runtime')
    require(runtime['trust_file'] == INPUT + '/runtime-trust.json', 'wrong runtime trust path')
    capacity, reserve = runtime['capacity'], runtime['qualification_reserve']
    minimum = dict(vcpus=shape['vcpus'], memory_mib=shape['memory_mib'] + shape['overhead_mib'],
                   disk_mib=shape['disk_mib'] + shape['snapshot_mib'])
    if managed is not None:
        minimum = managed['qualification_reserve']
    require(build.record_text(reserve) == build.record_text(minimum), 'wrong qualification reserve')
    bounds = dict(uid_base=(65536, 1 << 30), gid_base=(65536, 1 << 30),
                  vcpus=(minimum['vcpus'], 16), memory_mib=(minimum['memory_mib'], 1 << 20),
                  disk_mib=(minimum['disk_mib'], 1 << 30))
    fields(capacity, bounds.keys(), 'fleet capacity')
    require(all(type(capacity[k]) is int and low <= capacity[k] <= high
                for k, (low, high) in bounds.items()), 'invalid fleet capacity')
    if managed is not None:
        require(all(capacity[k] == v for k, v in managed['runtime_capacity'].items()),
                'Android fleet capacity differs from contract')

    fields(policy, {'version', 'node', 'host'}, 'resource policy')
    node, host = policy['node'], policy['host']
    fields(node, {'memory_max_bytes', 'swap_max_bytes', 'transfer_slots'}, 'node allocation')
    fields(host, {'system_reserve_bytes', 'helper_reserve_bytes', 'node_reserve_bytes',
                  'runtime_budget_bytes'}, 'host allocation')
    require(type(policy['version']) is int and policy['version'] == 1
            and all(type(n) is int for n in node.values())
            and node['swap_max_bytes'] == 0 and node['transfer_slots'] == 1
            and all(type(n) is int and 0 < n < 1 << 63 for n in (*host.values(), total))
            and 0 < node['memory_max_bytes'] <= host['node_reserve_bytes']
            and sum(host.values()) <= total
            and ((capacity['memory_mib'] + reserve['memory_mib']) << 20) <= host['runtime_budget_bytes'],
            'invalid host or runtime memory budget')


def check_services(config, installer, plan, snapshot):
    required = {'installer', 'helper_preflight_file', 'smoke_profile_file', 'runtime', 'resource_policy'}
    optional = {'managed_ipv4_forwarding', 'resource_envelope', 'helper_memory_limit', 'resume_retirement_policy'}
    require(isinstance(config, dict), 'invalid services configuration')
    if 'recovery' in plan:
        required.add('reboot_recovery')
        require(config.get('reboot_recovery') == recovery_config(plan), 'unexpected recovery directories')
    fields(config, required | (config.keys() & optional), 'services configuration')
    require(build.record_text(config['installer']) == build.record_text(installer)
            and installer['enable_service'] is True, 'services require the boot-enabled preflight configuration')
    require(config['helper_preflight_file'] == INPUT + '/preflight.json'
            and config['smoke_profile_file'] == INPUT + '/smoke-profile.json', 'wrong service input path')
    for flag in ('managed_ipv4_forwarding', 'resource_envelope', 'helper_memory_limit'):
        require(type(config.get(flag, False)) is bool, 'invalid service flag')
    if config.get('managed_ipv4_forwarding'):
        require(snapshot['kernel'].startswith('6.8.') and len(snapshot['kernel'].encode()) <= 128,
                'unsupported forwarding kernel')
    if config.get('helper_memory_limit') or 'resume_retirement_policy' in config:
        require(config.get('resource_envelope') is True, 'service resource envelope required')
    if 'resume_retirement_policy' in config:
        node = plan['node']
        expected = dict(version=2, historical_helper_sha256=node['artifact']['sha256'],
                        historical_helper_path=node['installed_agent'], historical_provenance_sha256='',
                        contract='current-qualified-helper-before-start-v1')
        require(build.record_text(config['resume_retirement_policy']) == build.record_text(expected),
                'invalid helper retirement policy')
    managed = None
    if 'android' in plan:
        managed = android.resources(plan['android']['cycles'])
        # Bind the floors in the installer config too. The Go plan verifier
        # also enforces them on the newer service-plan observation.
        require(installer['min_memory_bytes'] >= managed['required_available_memory_bytes']
                and installer['min_disk_bytes'] >= managed['required_free_bytes'],
                'Android preflight floors below managed contract')
    check_service_resources(config['runtime'], config['resource_policy'], snapshot['memory_total_bytes'],
                            linux_shape(plan), managed)


def check_service_inputs(directory, approval, plan, snapshot, sizes):
    """Project the fresh colocated Linux node inputs, never a service plan."""
    require('preflight' in plan, 'service inputs require the complete preflight capture')
    policy = approval['service_inputs']
    require(isinstance(policy, dict), 'invalid service input pins')
    require('smoke_profile_sha256' not in policy or 'services_sha256' in policy,
            'smoke profile requires services pin')
    inputs = SERVICE_INPUTS | {name: key for name, key in OPTIONAL_SERVICE_INPUTS.items() if key in policy}
    keys = set(inputs.values()) | {'execution_public_key_sha256', 'enable_service'}
    if 'metrics_listen' in policy:
        # The unauthenticated OPS-10 listener needs approval independent of the node pin.
        require(policy['metrics_listen'] == '127.0.0.1:9465', 'invalid OPS-10 listener')
        keys.add('metrics_listen')
    fields(policy, keys, 'service input pins')
    require(type(policy['enable_service']) is bool, 'explicit service enablement required')
    docs = {}
    for name, key in inputs.items():
        path = directory / name
        require(private(path).st_size <= 16384, 'oversize service input')
        pin = policy[key]
        require(isinstance(pin, str) and build.SHA_RE.fullmatch(pin), 'invalid service input pin')
        docs[name] = document(path, pin)

    node = plan['node']
    expected = dict(enable_service=policy['enable_service'], data_dir=node['data_dir'],
                    node_config_file=INPUT + '/node.json', artifacts=[node['artifact']],
                    min_memory_bytes=plan['preflight']['min_memory_bytes'],
                    min_disk_bytes=plan['preflight']['min_disk_bytes'])
    # JSON equality in Python otherwise treats true, 1 and 1.0 as equal.
    require(build.record_text(docs['preflight.json']) == build.record_text(expected),
            'preflight configuration differs from review')

    cfg = docs['node.json']
    expected = dict(server_url='https://127.0.0.1:18443', server_ca_file=INPUT + '/server-ca.pem',
                    node_ca_file=INPUT + '/node-ca.pem', ticket_file=node['ticket_file'],
                    state_directory=node['state_directory'], expected_node_id=node['expected_node_id'],
                    helper_socket='/run/shapebox-helper/helper.sock', auto_qualification=True,
                    runtime_reconciliation=True, lifecycle_reconciliation=True, exec_reconciliation=True,
                    file_reconciliation=True, terminal_relay=True, desktop_relay=True, file_stream_relay=True)
    if 'metrics_listen' in policy:
        expected['metrics_listen'] = policy['metrics_listen']
    fields(cfg, expected.keys() | {'relay_project_percent'}, 'fresh node configuration')
    percent = cfg['relay_project_percent']
    require(type(percent) is int and 1 <= percent <= 100
            and all(type(cfg[k]) is type(v) and cfg[k] == v for k, v in expected.items()),
            'node identity, paths or reconciliation differ from review')

    trust = docs['runtime-trust.json']
    fields(trust, {'node_id', 'public_key'}, 'fresh runtime trust')
    key = trust['public_key']
    require(trust['node_id'] == node['expected_node_id'] and isinstance(key, str)
            and re.fullmatch('[A-Za-z0-9_-]{43}', key), 'invalid runtime trust identity or key')
    raw = base64.urlsafe_b64decode(key + '=')
    require(len(raw) == 32 and any(raw) and base64.urlsafe_b64encode(raw).decode() == key + '='
            and digest(raw) == policy['execution_public_key_sha256'], 'runtime public key differs from review')
    if 'services.json' in docs:
        check_services(docs['services.json'], docs['preflight.json'], plan, snapshot)
    if 'smoke-profile.json' in docs:
        check_smoke_profile(docs['smoke-profile.json'], plan, sizes)
    return dict(policy, relay_project_percent=percent), docs.get('services.json')


def check_service_plan(directory, policy, verifier, inputs, config, snapshot, recovery=None):
    require('smoke_profile_sha256' in inputs, 'service plan requires reviewed services and smoke profile')
    fields(policy, {'file_sha256', 'plan_sha256', 'server_ca_sha256', 'node_ca_sha256', 'verifier_sha256'},
           'service plan pins')
    require(all(isinstance(pin, str) and build.SHA_RE.fullmatch(pin) for pin in policy.values()),
            'invalid service plan pin')
    path = directory / 'service-plan.json'
    require(private(path).st_size <= 16384, 'oversize service plan')
    raw = path.read_bytes()
    require(digest(raw) == policy['file_sha256'], 'service plan file differs from review')
    require(verifier is not None and verifier.is_absolute(), 'absolute plan verifier required')
    require(not verifier.resolve().is_relative_to(directory.resolve()), 'verifier inside fixture')
    st = verifier.lstat()
    require(stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o700 and st.st_uid == os.geteuid()
            and st.st_nlink == 1 and build.sha_file(verifier) == policy['verifier_sha256'],
            'unsafe or changed plan verifier')
    # The verifier uses serviceinstall.ValidatePlan, never LoadPlan or BuildPlan.
    # It reads only this request, without resolving any embedded target paths.
    pins = {key: inputs[key] for key in (*SERVICE_INPUTS.values(), 'smoke_profile_sha256')}
    pins.update(server_ca_sha256=policy['server_ca_sha256'], node_ca_sha256=policy['node_ca_sha256'])
    request = dict(plan=base64.b64encode(raw).decode(), config=config, snapshot=snapshot, pins=pins)
    if recovery is not None:
        request['recovery'] = recovery
    result = subprocess.run([verifier], input=json.dumps(request, ensure_ascii=False).encode(),
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env={}, timeout=15)
    require(result.returncode == 0 and result.stdout == (policy['plan_sha256'] + '\n').encode(),
            'service plan differs from canonical Go plan or reviewed inputs')
    return policy


def fixture_metadata(directory):
    """Compare local evidence before and after review, never across replays."""
    def identity(info):
        # Exclude access time, which the review itself may change.
        return (info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode, info.st_nlink,
                info.st_size, info.st_mtime_ns, info.st_ctime_ns)

    names = ARTIFACTS | set(SERVICE_INPUTS) | set(OPTIONAL_SERVICE_INPUTS) | {
        'approval.json', 'observed.json', 'preflight-snapshot.json', 'service-plan.json',
        'initrd', 'node-agent', 'shapebox', 'guest-bootstrap', 'SHA256SUMS', 'android-profile.json',
    }
    evidence = {'.': identity(private(directory, directory=True))}
    # An interrupted macOS receiver can leave an unpublished temporary name.
    with os.scandir(directory) as entries:
        require(not any(entry.name.startswith('.incoming-') for entry in entries),
                'incomplete staging, preserve the directory and retry in a fresh one')
    # Use the same names as the reviewer even on case-insensitive filesystems.
    for name in sorted(names):
        try:
            evidence[name] = identity((directory / name).lstat())
        except FileNotFoundError:
            continue
    return evidence


def review(args, runner):
    directory = args.fixture
    before = fixture_metadata(directory)
    approval = document(directory / 'approval.json', args.approval_sha256)
    require(isinstance(approval, dict), 'invalid approval')
    if 'data_dir' in approval:
        require(approval['data_dir'] in (DATA, LAB_DATA), 'unsupported data directory')
    optional = {'data_dir', 'preflight', 'service_inputs', 'service_plan', 'recovery', 'android', 'linux_profile'}
    fields(approval, {'rev', 'day', 'key_mode', 'record_sha256', 'target', 'reserved_node_id', 'restore',
                      'guest_agent_sha256', 'artifacts'} | (approval.keys() & optional), 'approval')
    if 'linux_profile' in approval:
        require(approval['linux_profile'] == 'minimal' and 'android' not in approval,
                'invalid or conflicting Linux profile')
        inputs = approval.get('service_inputs')
        require(isinstance(inputs, dict) and {'services_sha256', 'smoke_profile_sha256'} <= inputs.keys(),
                'minimal profile requires pinned services and smoke profile')
    require(all(isinstance(approval[key], str) for key in ('rev', 'day', 'key_mode', 'record_sha256')),
            'invalid release parameters')
    observed = document(directory / 'observed.json')
    check_observation(approval, observed)
    cfg = build.Config(LAB.parents[1], approval['rev'], approval['day'], args.tools,
                       approval['key_mode'], openssl=args.openssl, linux_go=getattr(args, 'linux_go', None))
    private(cfg.release, directory=True)
    record = build.check_release(cfg, runner, approval['record_sha256'])
    # installer.hashArtifact bounds the node agent independently of whether
    # this review already includes a preflight observation.
    agent_size = verified_agent_size(cfg, record)
    copies = staged_binaries(directory, cfg, record, agent_size)
    archive = getattr(args, 'android_archive', None)
    pin = getattr(args, 'android_archive_sha256', None)
    require((archive is None) == (pin is None) and (pin is None or build.SHA_RE.fullmatch(pin)),
            'Android archive and independent digest required together')
    identity = archive_identity(archive) if archive is not None else None
    sizes = check_artifacts(directory, approval, cfg, record, archive, pin)
    plan = layout(record, approval, observed)
    if 'linux_profile' in approval:
        plan['linux_profile'] = approval['linux_profile']
    if archive is not None:
        plan['android_archive_sha256'] = pin
    if 'android' in approval:
        request = approval['android']
        fields(request, {'cycles', 'guest_profile_sha256', 'candidate_manifest_sha256'}, 'Android review')
        android.resources(request['cycles'])
        require(plan['restore'] and isinstance(approval.get('service_inputs'), dict)
                and 'smoke_profile_sha256' in approval['service_inputs'],
                'Android review requires restore and pinned service inputs including smoke profile')
        check_android_candidate(directory, approval)
        plan['android'] = request
    if copies:
        plan['staged_binaries_sha256'] = copies
    if 'recovery' in approval:
        require('service_plan' in approval, 'recovery requires a reviewed service plan')
        recovery = approval['recovery']
        fields(recovery, {'state_inode', 'parent_inode'}, 'recovery')
        require(all(type(n) is int and 0 < n < 2**64 for n in recovery.values())
                and len({approval['target']['data_inode'], *recovery.values()}) == 3,
                'invalid or overlapping recovery inodes')
        plan['recovery'] = recovery
    snapshot = config = None
    if 'preflight' in approval:
        plan['preflight'], snapshot = check_snapshot(directory, approval, observed, plan, agent_size)
    if 'service_inputs' in approval:
        plan['service_inputs'], config = check_service_inputs(directory, approval, plan, snapshot, sizes)
    else:
        require(not any(os.path.lexists(directory / name) for name in SERVICE_INPUTS),
                'unapproved service inputs')
    for name, key in OPTIONAL_SERVICE_INPUTS.items():
        if key not in plan.get('service_inputs', {}):
            require(not os.path.lexists(directory / name), 'unapproved ' + name)
    if 'preflight' not in approval:
        require(not os.path.lexists(directory / 'preflight-snapshot.json'), 'unapproved preflight snapshot')
    if 'service_plan' in approval:
        plan['service_plan'] = check_service_plan(directory, approval['service_plan'], args.plan_verifier,
                                                  plan.get('service_inputs', {}), config, snapshot,
                                                  plan.get('recovery'))
    else:
        require(args.plan_verifier is None and not os.path.lexists(directory / 'service-plan.json'),
                'unapproved service plan')
    plan['approval_sha256'] = args.approval_sha256
    plan['review_sha256'] = digest(build.record_text(plan).encode())
    if args.replay_sha256 is not None:
        require(args.replay_sha256 == plan['review_sha256'], 'review inputs changed on replay')
    if archive is not None:
        require(archive_identity(archive) == identity, 'Android archive changed during review')
    require(fixture_metadata(directory) == before, 'fixture changed during review')
    return plan


def main(argv=None, runner=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--fixture', type=Path, required=True)
    parser.add_argument('--approval-sha256', required=True, help='independently retained approval.json digest')
    parser.add_argument('--tools', required=True, help='absolute TOOLS directory from the build')
    parser.add_argument('--plan-verifier', type=Path, help='trusted offline Go service plan verifier')
    parser.add_argument('--openssl', help='absolute trusted OpenSSL executable for the selected host')
    parser.add_argument('--linux-go', help='absolute Go path selecting the Linux AMD64 B.1 verifier')
    parser.add_argument('--replay-sha256', help='prior review_sha256 for repeat review')
    archive_options(parser)
    args = parser.parse_args(argv)
    try:
        plan = review(args, runner or build.Runner())
    except (Refused, OSError, subprocess.TimeoutExpired) as exc:
        print(json.dumps({'refused': str(exc)}), file=sys.stderr)
        return 2
    except (ValueError, RecursionError):
        print(json.dumps({'refused': 'malformed fixture or release evidence'}), file=sys.stderr)
        return 2
    sys.stdout.write(build.record_text(plan))
    return 0


if __name__ == '__main__':
    sys.exit(main())
