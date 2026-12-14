#!/usr/bin/env python3
"""Lab02-only preparation of the release-N installation (install A, LW1; gap G-N1).

Derived from the reviewed G3 tool scripts/lab/m5_lab02_install.py (TOOL_SHA
a2f00b25...), which stays unchanged, as G3 left the M3 tool unchanged. Runs as
root on the exact lab02 VM through the UUID-pinned QGA path under Python 3.11 or
later (Ubuntu 24.04's python3.12; hashlib.file_digest). Each mutating subcommand
refuses existing state instead of adopting it, never prints secret material,
journals every host change before it happens (STATE/journal.jsonl) and writes a
root-only receipt under STATE. Runbook: docs/runbooks/release-n-lab02-install.md
(C.2, D, E) and docs/runbooks/release-n-lab02-install-tooling.md (this tool).

Subcommands, in order (as G3, plus upgrade-check):
  preflight      read-only observation of every path, account, port and size used here
  data-fs        lab-image shape only: the G3 loop-mounted lab XFS (refused with data-xfs)
  route-account  scoped SSH local-forwarding account for 127.0.0.1:18443 only
  cp-prepare     CP account, binaries (now also control-plane-recovery), PostgreSQL
                 role/database, server TLS, node issuer, execution key, configuration
                 and unit (not started)
  upgrade-check  read-only: the release's control-plane-recovery upgrade-check as the
                 CP account (D.3b before cp-start, D.3d after it), checked against the
                 pinned B.1 migration list
  cp-start       bootstrap token (applies migrations), then enable --now and health
  node-prepare   service account 61002 and protected node/service-install inputs
  gate           read-only: pins filled, shape recorded, node-prepare done and the
                 installed vmctl release N's (with --before apply, also plan-review);
                 node-plan.sh and node-apply.sh run it before their first vmctl call
  plan-review    read-only check of the written service plan
  apply-verify   read-only check of a service-apply result, complete.json and helper.json

What differs from G3 (release-N runbook C.2):
- every release, candidate and migration pin is release N's (B.1-B.3), filled by the
  C pin PR; G3's release A2 and every earlier candidate are refused;
- cp-prepare installs bin/control-plane-recovery (pinned, 0755) and upgrade-check
  runs it (S-6, S-7: as the CP account, which owns the database URL file);
- the three H-N2 install-shape answers the #766 review leaves to the coordinator are
  explicit flags, every one defaulting to G3's (M5) behaviour, because that review has
  not concluded:
    --enable-service        H-N2 (1): node and helper enabled at boot (default: not)
    --data-shape SHAPE      H-N2 (2): lab-image (default, G3's loop XFS, not persistent)
                            or data-xfs (the installer data_dir is lab02's data XFS
                            /var/lib/agents-cloud itself, the M3 shape, with a fixed
                            workspace; its mount must be persistent in /etc/fstab)
    --reboot-recovery       H-N2 (3): reboot_recovery in the service-install config
                            (pre-provisioned root:61002 0700 registry, one 0700 parent)
  The first mutating step records the shape in STATE/shape.json; every later step
  refuses other flags. --enable-service requires --data-shape data-xfs: an enabled
  helper on a reboot with an unmounted loop image would write to the root filesystem.
  H-N2 (4) (desktop template), the capacity re-derivation and the smoke-profile
  qualification_allow_probe_retry key are not implemented here (see the tooling page).

While any pin is `<pinned at merge>` or malformed, every mutating subcommand refuses
before any host change.
"""
import argparse
import base64
import grp
import hashlib
import hmac
import json
import os
import pwd
import re
import secrets
import shutil
import ssl
import stat
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

HOSTNAME = 'agents-cloud-m0-02'
UUID = 'cb9d447f-5fc1-4e42-9358-4db0d7925d83'
PORT = 18443
ORIGIN = 'https://127.0.0.1:%d' % PORT

CP_USER = 'agents-cloud-cp'
NODE_USER = 'agents-cloud'
NODE_UID = 61002
FWD_USER = 'ac-rn-forward'

ETC = Path('/etc/agents-cloud')
PRIV = ETC / 'private'
CP_BIN = Path('/opt/agents-cloud/bin')
CP_CONFIG = ETC / 'control-plane.json'
CP_UNIT = Path('/etc/systemd/system/agents-cloud-control-plane.service')
CA_DIR = Path('/var/lib/agents-cloud-release-n-ca')
STATE = Path('/var/lib/agents-cloud-release-n-install')
FWD_HOME = Path('/var/lib/agents-cloud-release-n-forward')
SSHD_FRAGMENT = Path('/etc/ssh/sshd_config.d/40-agents-cloud-release-n-forward.conf')
RUN_SSHD = Path('/run/sshd')
ROOT_UID = 0
INPUT = Path('/etc/agents-cloud-input')
INPUT_BIN = Path('/opt/agents-cloud-input')
SERVICES_ETC = Path('/etc/agents-cloud-services')
SERVICES_OPT = Path('/opt/agents-cloud-services')
# lab02's shared data filesystem (/dev/vdb XFS): the minimal candidate build, the kernel
# and, since M5-H11, the lab image.
SHARED = Path('/var/lib/agents-cloud')
SHARED_SOURCE = '/dev/vdb'   # the 16 November admission's data disk (survey #495; prepare_local_object_store.py binds it too)
LINUX_IMAGES = SHARED / 'linux-images'          # build-linux-rootfs.sh base directory
KERNEL = SHARED / 'artifacts' / 'vmlinux-6.1.155'
KERNEL_SHA = 'e20e46d0c36c55c0d1014eb20576171b3f3d922260d9f792017aeff53af3d4f2'
# The lab-owned filesystem, shared with the G4 fault pair (PR #483,
# scripts/lab/m5_lab02/fault-quota-*.sh): a fully allocated image, mounted
# rw,prjquota at DATA, which is also the installer data_dir. The workspace is
# DATA/workspace, exactly #483's WS. It cannot itself be the mount point:
# ValidateRuntimeWorkspace refuses a workspace equal to the data directory or on
# another mount than it.
# M5-H11 (decided 2026-11-20, no new host disk): the image lives on lab02's existing
# data XFS (SHARED, /dev/vdb), in a lab-named directory beside DATA and outside every
# product directory (service-*, linux-images, artifacts, desktop-images, m3-*, the
# .recovery-* anchors). data-fs creates and journals that directory; the root ext4
# under /opt/agents-cloud-lab cannot hold the 64 GiB image.
LAB_DIR = Path('/opt/agents-cloud-lab')
LAB_IMAGE_DIR = SHARED / 'lab-m5-workspace-fs'
LAB_IMAGE = LAB_IMAGE_DIR / 'workspace.xfs'
# mkfs.xfs refuses a label over 12 bytes (xfsprogs 6.6, lab02's Ubuntu 24.04), and it
# would do so only after the image is allocated; data-fs checks the length first.
FS_LABEL = 'ac-m5-ws'
XFS_LABEL_MAX = 12
# The name predates M5-H3 (minimal profile) and stays: #487's observe-qualification.sh
# and #483's fault pair accept exactly this path.
DATA = SHARED / 'm5-desktop-runtime'
RUNTIME = DATA
WORKSPACE = DATA / 'workspace'
LAB_LINUX_IMAGES = DATA / 'linux-images'
# The G4 fault's project ID: the install sets no project or quota, and it must be unused.
G4_PROJECT = 46104
MOUNTINFO = Path('/proc/self/mountinfo')
# Where the protected-ancestry walk stops (tests move it into their sandbox).
TRUST_ROOT = Path('/')
SYS_BLOCK = Path('/sys/block')
FIRECRACKER_DIR = Path('/opt/agents-cloud-lab/release-v1.16.0-x86_64')
FIRECRACKER_PINS = {
    'firecracker-v1.16.0-x86_64': '9b15fcdc63f95262c40c9eacfb510fca4353b567dd7624086f759982158efa61',
    'jailer-v1.16.0-x86_64': '86314fcb7754e21ab7c05704188985932c3688b2fe27976b1de4434373d8fc33',
}

PLACEHOLDER = '<pinned at merge>'
# Release N: the signed lab release of REV_N (H-N1), built by B.1 with the disposable
# lab key (scripts/lab/release_n_build.py), verified and extracted on lab02 by B.2.
# Filled by the C pin PR from B.1/B.2 (docs/runbooks/release-n-lab02-install-tooling.md).
RELEASE_VERSION = PLACEHOLDER          # v0.0.0-lab+m5.<REV8>
RELEASE_ARCHIVE_SHA = PLACEHOLDER
RELEASE_MANIFEST_SHA = PLACEHOLDER
RELEASE_COMPANION_SHA = PLACEHOLDER
RELEASE_KEY_ID = PLACEHOLDER           # sha256(SPKI DER) of the disposable key's public half
RELEASE_DIR_NAME = PLACEHOLDER         # B.2 stage (release-m3-<REV8>-<DAY>, fresh-cycle release-stage.sh)
RELEASE_PIN_NAMES = ('bin/control-plane', 'bin/control-plane-recovery', 'bin/vmctl', 'bin/node-agent',
                     'share/systemd/agents-cloud-control-plane.service', 'share/sysusers.d/agents-cloud-control-plane.conf')
RELEASE_PINS = {
    'bin/control-plane': PLACEHOLDER,
    'bin/control-plane-recovery': PLACEHOLDER,   # new: D.3a installs it, D.3b/D.3d run it
    'bin/vmctl': PLACEHOLDER,
    'bin/node-agent': PLACEHOLDER,
    # Unchanged from G3 (B.1 stops on any other unit or sysusers file).
    'share/systemd/agents-cloud-control-plane.service': '6178afe76a9017ea54b966648e57d1e02f9507173e3bfa128251def59ae8f696',
    'share/sysusers.d/agents-cloud-control-plane.conf': '648519acd4569dcfde2e61e528a42a86dcc79a403ded6265831bd3467e33663d',
}
GUEST_AGENT_SHA = PLACEHOLDER          # release N's bin/guest-agent (B.3, LAB-21 part)
# B.1's migration list (release_n_migrations.py list): count and list_sha256.
MIGRATION_COUNT = PLACEHOLDER
MIGRATION_LIST_SHA256 = PLACEHOLDER
# Minimal Linux candidate built from release N's guest agent (B.3, m5_lab02/minimal-*.sh).
CANDIDATE_NAME = PLACEHOLDER
CANDIDATE_PINS = {
    'root.ext4': PLACEHOLDER,
    'data.ext4': PLACEHOLDER,
    'build-manifest.json': PLACEHOLDER,
    'SHA256SUMS': PLACEHOLDER,
}
# Every M3 and M5 candidate (G3's own and the ones it refused): never release N's.
FORBIDDEN_CANDIDATES = ('candidate-aXSTmFd4', 'candidate-tdhzf2wX', 'candidate-bXdzgpYY', 'candidate-YtRcg9uJ',
                        'candidate-G8jvIrWf', 'candidate-qlJGLlkO', 'candidate-10iAnDk6', 'candidate-I8YA49M5')
# Every M5 release, all still on lab02: never release N. G3's A (REV_S), A2 (REV_S2),
# A3 (REV_S3, #623), A4 (REV_S4, #799), A5 (REV_S5, REV_S5 step 6b) and the H.1 targets
# B, B2, B3, B4, B5 (REV_T..REV_T5).
# test_release_n_install_pins checks this against every release dir the M5 runbook names.
FORBIDDEN_RELEASE_VERSIONS = ('v0.0.0-lab+m5.188b31a0', 'v0.0.0-lab+m5.49a1a075', 'v0.0.0-lab+m5.3cadf7d1',
                              'v0.0.0-lab+m5.1931f0d5', 'v0.0.0-lab+m5.209328d6', 'v0.0.0-lab+m5.da882443',
                              'v0.0.0-lab+m5.a10be53c', 'v0.0.0-lab+m5.a21b46a3', 'v0.0.0-lab+m5.98d28e2b',
                              'v0.0.0-lab+m5.5047af9b')
# build-linux-rootfs.sh --network-rebind manifest, every key but 'inputs' (whose hashes the
# pinned SHA256SUMS and manifest digest cover). An online build has no snapshot_acquisition;
# a preview build would add preview_ports. Checkpoints of a restricted_ipv4_egress machine
# need the guest's network-rebind-v1 capability (internal/machines/checkpoint_network.go).
CANDIDATE_MANIFEST = {
    'version': 1,
    'base_url': 'https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release/ubuntu-base-24.04.5-base-amd64.tar.gz',
    'snapshot_url': 'https://snapshot.ubuntu.com/ubuntu/20261111T000000Z', 'source_date_epoch': 1794355200,
    'root_bytes': 2 << 30, 'data_bytes': 1 << 30, 'qualified': False, 'reproducibility_verified': False,
    'network_rebind_profile': {'version': 1, 'capability': 'network-rebind-v1', 'interface': 'eth0', 'dns': '1.1.1.1',
                               'ipv6_disabled': True, 'initial_rebind_sequence': 0}}
# ---- install shape (H-N2 (1)-(3)); main() sets it from the flags ------------
DATA_SHAPES = ('lab-image', 'data-xfs')
M5_SHAPE = {'version': 1, 'enable_service': False, 'data_shape': 'lab-image', 'reboot_recovery': False}
INSTALL_SHAPE = dict(M5_SHAPE)
# data-xfs: the installer data_dir is SHARED itself (M3 shape); runtime files and the
# fixed fleet workspace below it. Lab-image keeps G3's DATA/WORKSPACE (set in apply_shape).
XFS_RUNTIME_NAME = 'release-n-runtime'
FSTAB = Path('/etc/fstab')
# H-N2 (3): the external recovery registry (root:61002 0700, empty, outside every
# retained root) and its one allowed parent, the fleet workspace's parent directory
# (RecoveryRootDescriptor.AllowedParent, internal/hostruntime/reboot_retirement.go).
RECOVERY_STATE = Path('/var/lib/agents-cloud-recovery-registry')
SSHD_CHECK_ADDRESSES = ('127.0.0.1', '192.168.122.1')
SMOKE_UID = 61001
HELPER_CGROUP = '/sys/fs/cgroup/system.slice/agents-cloud-helper.service'
HELPER_SOCKET = '/run/agents-cloud-helper/helper.sock'
# M5-H10, decided: 50 (the product default, written explicitly as in fresh-cycle H5).
RELAY_PROJECT_PERCENT = 50
RETIREMENT_CONTRACT = 'current-qualified-helper-before-start-v1'
# M5-H3 minimal profile at its floor (runbook "Minimal profile"): disk_mib is exactly the
# candidate's root+data (validateDiskArtifactBudget); snapshot_mib is the smallest round
# figure whose reserve (disk+snapshot) still holds qualificationArtifactsFit (checked on
# lab02 by qualification_fit()); memory_mib 512 is half the image's 1024 default, measured
# at D.7 (qualification boots this shape) and E.2a (guest meminfo/oom_kill) before E.4.
SHAPE = dict(version=1, vcpus=1, memory_mib=512, overhead_mib=512, disk_mib=3072, snapshot_mib=512, pids_max=64)
SHAPE_SHA = hashlib.sha256(json.dumps(SHAPE, separators=(',', ':')).encode()).hexdigest()

# ---- capacity for the whole chain ----------------------------------------
# One machine: its retained disk (disk + snapshot), its compute
# (memory + overhead), and one capture/copy unit (memory + disk + 64).
MACHINE_DISK_MIB = SHAPE['disk_mib'] + SHAPE['snapshot_mib']
MACHINE_MEMORY_MIB = SHAPE['memory_mib'] + SHAPE['overhead_mib']
COPY_MIB = SHAPE['memory_mib'] + SHAPE['disk_mib'] + 64
# Qualification reserve: exactly one machine of SHAPE (qualificationConfigurationFits).
QUALIFICATION_RESERVE = {'vcpus': SHAPE['vcpus'], 'memory_mib': MACHINE_MEMORY_MIB, 'disk_mib': MACHINE_DISK_MIB}
# Peak of chain_requirements() below; tests re-derive it step by step.
CHAIN_DISK_MIB = 25472
CAPACITY = {'uid_base': 200000, 'gid_base': 200000, 'vcpus': SHAPE['vcpus'], 'memory_mib': MACHINE_MEMORY_MIB, 'disk_mib': CHAIN_DISK_MIB}
# CP specifications for D.7 (node-capacity-set, project-quota-set, template-register). The
# CP refuses a node capacity above the helper's reported fleet limits
# (ResourceEnvelope.AllowsCapacity). The template gets artifact_policy_id from D.7's
# artifact-policy-register response.
CP_NODE_CAPACITY = {'vcpus': SHAPE['vcpus'], 'memory_mib': MACHINE_MEMORY_MIB, 'disk_mib': CHAIN_DISK_MIB, 'maintenance': False}
CP_PROJECT_QUOTA = {'pool': 'lab', 'machines': 1, 'vcpus': SHAPE['vcpus'], 'memory_mib': MACHINE_MEMORY_MIB, 'disk_mib': CHAIN_DISK_MIB}
CP_TEMPLATE = dict({'name': 'm5-linux-minimal', 'pool': 'lab', 'network_mode': 'restricted_ipv4_egress',
                    'runtime_profile': SHAPE, 'runtime_profile_sha256': SHAPE_SHA},
                   **{k: SHAPE[k] for k in ('vcpus', 'memory_mib', 'overhead_mib', 'disk_mib', 'snapshot_mib')})
# qualificationArtifactsFit (internal/hostruntime/qualification_lane.go): 160 MiB of lane
# journal/probe metadata plus qualificationProvenanceBudgetMiB (17), plus every artifact,
# Firecracker counted twice, must fit the reserve's disk_mib.
QUALIFICATION_FIXED_MIB = 160 + 17
MEMORY_POLICY = {'version': 1,
                 'node': {'memory_max_bytes': 256 << 20, 'swap_max_bytes': 0, 'transfer_slots': 1},
                 'host': {'system_reserve_bytes': 2 << 30, 'helper_reserve_bytes': 256 << 20,
                          'node_reserve_bytes': 256 << 20, 'runtime_budget_bytes': 6 << 30}}
# Lab filesystem size (all MiB). The helper's capacity check needs free space of
# at least every reservation plus the reserve plus 768 (fleet_linux.go), measured
# while the reserved bytes may already be on disk, so the filesystem holds both.
HELPER_FREE_FLOOR_MIB = 768
LAB_IMAGE_SIZES = {'root.ext4': 2 << 30, 'data.ext4': 1 << 30}  # the minimal manifest's root_bytes/data_bytes
LAB_IMAGE_FILES_MIB = sum(LAB_IMAGE_SIZES.values()) >> 20      # both copies on the lab filesystem
STATE_MARGIN_MIB = 1024                                     # journals, state, provenance
XFS_OVERHEAD_PERCENT = 3
# Left free on lab02's data XFS (SHARED) after the image: that filesystem also holds
# the source candidates, the kernel and the M3 recovery anchors, and later writes there
# (a candidate build, logs of other lab work) must not fill it.
HOST_FREE_FLOOR_MIB = 16384
LAB_TOOLS = ('mkfs.xfs', 'losetup', 'mount', 'xfs_quota', 'xfs_info', 'xfs_io')
TLS_DAYS = 90
SHA = re.compile(r'^[0-9a-f]{64}$')
NODE_ID = re.compile(r'^[0-9a-f]{32}$')
LOOP = re.compile(r'^/dev/loop[0-9]{1,3}$')
CP_PATHS = (ETC, CP_BIN.parent, CP_UNIT, CA_DIR)
NODE_PATHS = (INPUT, INPUT_BIN, WORKSPACE, RUNTIME / 'firecracker-v1.16.0-x86_64', RUNTIME / 'jailer-v1.16.0-x86_64',
              SERVICES_ETC, SERVICES_OPT,
              DATA / 'service-agent', DATA / 'service-install', DATA / 'service-network', Path('/var/lib/agents-cloud-node'),
              Path('/run/agents-cloud-helper'), Path('/etc/systemd/system/agents-cloud-node.service'),
              Path('/etc/systemd/system/agents-cloud-helper.service'), Path('/etc/systemd/system/agents-cloud-network.service'))
ROUTE_PATHS = (FWD_HOME, SSHD_FRAGMENT)
LAB_PATHS = (LAB_IMAGE_DIR, DATA)
# The two M5-specific proposed actions of internal/serviceinstall/plan.go actions().
ENVELOPE_ACTION = ('Opt in to fresh helper resource-envelope observations; bind policy, host total, initialized '
                   'fleet/reserve and fixed effective cgroup limits. No compressed-v2 readiness or automatic cap changes.')
FORBIDDEN_ACTION_PREFIXES = ('Enable retirement-only recovery', 'Install managed publication backend')


class Refused(Exception):
    pass


_journal = {'command': None}


def ensure_state():
    """Root-only receipt/journal directory, created once and journalled as its own first line."""
    if exists(STATE):
        info = os.lstat(STATE)
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700, 'state directory protections differ')
        return
    os.mkdir(STATE, 0o700)
    os.chmod(STATE, 0o700)
    journal('directory', STATE)


def journal(kind, target, **detail):
    """Append one intent line before a host change (no secret values)."""
    if _journal['command'] is None:
        return
    ensure_state()
    entry = dict(detail, time=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), command=_journal['command'], kind=kind, target=str(target))
    fd = os.open(STATE / 'journal.jsonl', os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, (json.dumps(entry, sort_keys=True) + '\n').encode())
        os.fsync(fd)
    finally:
        os.close(fd)


def require(condition, message):
    if not condition:
        raise Refused(message)


def digest(path):
    with open(path, 'rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def run(*args, input=None, user=None, check=True, timeout=60, sensitive=False):
    command = list(map(str, args))
    if user:
        command = ['runuser', '-u', user, '--'] + command
    result = subprocess.run(command, input=input, capture_output=True, timeout=timeout, text=isinstance(input, str) or input is None)
    if check and result.returncode != 0:
        name = command[0] if not user else command[4]
        detail = ''
        if not sensitive and isinstance(result.stderr, str) and result.stderr.strip():
            detail = ': ' + result.stderr.strip().splitlines()[-1][:200]
        raise Refused('%s failed with %d%s' % (name, result.returncode, detail))
    return result


def exists(path):
    return os.path.lexists(path)


def account(name):
    try:
        return pwd.getpwnam(name)
    except KeyError:
        return None


def uid_used(uid):
    try:
        pwd.getpwuid(uid)
        return True
    except KeyError:
        return False


def gid_used(gid):
    try:
        grp.getgrgid(gid)
        return True
    except KeyError:
        return False


def port_free(port):
    out = run('ss', '-ltnH').stdout
    return not any(line.split()[3].rsplit(':', 1)[-1] == str(port) for line in out.splitlines() if len(line.split()) > 3)


def boot_id():
    return Path('/proc/sys/kernel/random/boot_id').read_text().strip()


def check_host():
    require(os.geteuid() == 0, 'run as root')
    require(Path('/etc/hostname').read_text().strip() == HOSTNAME, 'unexpected hostname')
    require(Path('/sys/class/dmi/id/product_uuid').read_text().strip().lower() == UUID, 'unexpected VM UUID')
    require(not exists('/var/run/reboot-required'), 'host reports NeedsReboot; stop')


def write(path, data, mode, uid=0, gid=0):
    """Create one new file; refuse an existing path."""
    journal('file', path)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    fd = os.open(path, flags, mode)
    try:
        os.fchown(fd, uid, gid)
        os.fchmod(fd, mode)
        os.write(fd, data if isinstance(data, bytes) else data.encode())
        os.fsync(fd)
    finally:
        os.close(fd)


def mkdir(path, mode, uid=0, gid=0):
    journal('directory', path)
    os.mkdir(path, mode)
    os.chown(path, uid, gid)
    os.chmod(path, mode)


def copy_pinned(source, target, sha, mode):
    require(SHA.match(sha) and digest(source) == sha, 'pinned input differs: %s' % Path(source).name)
    write(target, Path(source).read_bytes(), mode)
    require(digest(target) == sha, 'copied input differs: %s' % Path(target).name)


def copy_streaming(source, target, sha, mode, chunk=8 << 20):
    """Copy a large pinned file in bounded memory; the written bytes must hash to the pin."""
    require(SHA.match(sha), 'invalid pin for ' + Path(source).name)
    journal('file', target)
    src = os.open(source, os.O_RDONLY | os.O_NOFOLLOW)
    out = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    h = hashlib.sha256()
    try:
        os.fchown(out, 0, 0)
        os.fchmod(out, mode)
        while True:
            block = os.read(src, chunk)
            if not block:
                break
            h.update(block)
            view = memoryview(block)
            while view:
                view = view[os.write(out, view):]
        os.fsync(out)
    finally:
        os.close(src)
        os.close(out)
    require(h.hexdigest() == sha, 'copied input differs: %s' % Path(target).name)
    require(digest(target) == sha, 'copied input differs on read-back: %s' % Path(target).name)


def receipt(name, value):
    ensure_state()
    value = dict(value, journal=str(STATE / 'journal.jsonl'))
    path = STATE / (name + '.json')
    write(path, json.dumps(value, indent=2, sort_keys=True) + '\n', 0o400)
    out = dict(value, receipt=str(path), receipt_sha256=digest(path))
    print(json.dumps(out, sort_keys=True))
    return out


def read_json(path, limit=1 << 20, mode=None):
    """A root-owned regular file (not a link) of bounded size, parsed as JSON."""
    info = os.lstat(path)
    require(stat.S_ISREG(info.st_mode) and info.st_uid == ROOT_UID and info.st_size <= limit, '%s must be a root regular file' % path)
    require(mode is None or stat.S_IMODE(info.st_mode) == mode, '%s protections differ' % path)
    try:
        return json.loads(Path(path).read_bytes())
    except ValueError:
        raise Refused('%s is not JSON' % path)


# ---- pins ------------------------------------------------------------------

def release_dir():
    return Path('/opt/agents-cloud-lab') / RELEASE_DIR_NAME / 'extracted'


def candidate_dir():
    return LINUX_IMAGES / CANDIDATE_NAME


def lab_candidate_dir():
    return LAB_LINUX_IMAGES / CANDIDATE_NAME


def helper_a():
    return RELEASE_PINS['bin/node-agent']


def missing_pins():
    """Names of the release/candidate/migration constants still unfilled or malformed."""
    missing = []
    version = re.fullmatch(r'v0\.0\.0-lab\+m5\.([0-9a-f]{8})', RELEASE_VERSION) if isinstance(RELEASE_VERSION, str) else None
    directory = re.fullmatch(r'release-m3-([0-9a-f]{8})-20[0-9]{6}', RELEASE_DIR_NAME) if isinstance(RELEASE_DIR_NAME, str) else None
    if not version or RELEASE_VERSION in FORBIDDEN_RELEASE_VERSIONS:
        missing.append('RELEASE_VERSION')
    if not directory or (version and directory.group(1) != version.group(1)):
        missing.append('RELEASE_DIR_NAME')
    for name, value in (('RELEASE_ARCHIVE_SHA', RELEASE_ARCHIVE_SHA), ('RELEASE_MANIFEST_SHA', RELEASE_MANIFEST_SHA),
                        ('RELEASE_COMPANION_SHA', RELEASE_COMPANION_SHA), ('RELEASE_KEY_ID', RELEASE_KEY_ID),
                        ('GUEST_AGENT_SHA', GUEST_AGENT_SHA), ('MIGRATION_LIST_SHA256', MIGRATION_LIST_SHA256)):
        if not (isinstance(value, str) and SHA.match(value)):
            missing.append(name)
    if not (type(MIGRATION_COUNT) is int and MIGRATION_COUNT >= 80):
        missing.append('MIGRATION_COUNT')
    for table, pins, keys in (('RELEASE_PINS', RELEASE_PINS, RELEASE_PIN_NAMES),
                              ('CANDIDATE_PINS', CANDIDATE_PINS, ('root.ext4', 'data.ext4', 'build-manifest.json', 'SHA256SUMS'))):
        if set(pins) != set(keys):
            missing.append(table)
        missing.extend('%s[%s]' % (table, k) for k in keys if not (isinstance(pins.get(k), str) and SHA.match(pins.get(k))))
    if not (isinstance(CANDIDATE_NAME, str) and re.fullmatch(r'candidate-[A-Za-z0-9]{6,16}', CANDIDATE_NAME)) or CANDIDATE_NAME in FORBIDDEN_CANDIDATES:
        missing.append('CANDIDATE_NAME')
    return missing


def require_pins():
    missing = missing_pins()
    require(not missing, 'pins not filled (%s): %s' % (PLACEHOLDER, ','.join(missing)))


# ---- install shape -----------------------------------------------------------

def shape_from(enable_service=False, data_shape='lab-image', reboot_recovery=False):
    require(data_shape in DATA_SHAPES, 'data shape must be one of ' + ' '.join(DATA_SHAPES))
    require(not enable_service or data_shape == 'data-xfs',
            '--enable-service requires --data-shape data-xfs (the lab image is not mounted after a reboot)')
    return {'version': 1, 'enable_service': bool(enable_service), 'data_shape': data_shape, 'reboot_recovery': bool(reboot_recovery)}


def apply_shape(shape):
    """Bind the module paths for one shape. lab-image keeps G3's paths exactly."""
    global INSTALL_SHAPE, DATA, RUNTIME, WORKSPACE, NODE_PATHS, LAB_PATHS
    INSTALL_SHAPE = dict(shape)
    if shape['data_shape'] == 'data-xfs':
        DATA = SHARED
        RUNTIME = SHARED / XFS_RUNTIME_NAME
        WORKSPACE = RUNTIME / 'workspace'
        LAB_PATHS = (RUNTIME,)
    else:
        DATA = SHARED / 'm5-desktop-runtime'
        RUNTIME = DATA
        WORKSPACE = DATA / 'workspace'
        LAB_PATHS = (LAB_IMAGE_DIR, DATA)
    NODE_PATHS = (INPUT, INPUT_BIN, WORKSPACE, RUNTIME / 'firecracker-v1.16.0-x86_64', RUNTIME / 'jailer-v1.16.0-x86_64',
                  SERVICES_ETC, SERVICES_OPT, DATA / 'service-agent', DATA / 'service-install', DATA / 'service-network',
                  Path('/var/lib/agents-cloud-node'), Path('/run/agents-cloud-helper'),
                  Path('/etc/systemd/system/agents-cloud-node.service'), Path('/etc/systemd/system/agents-cloud-helper.service'),
                  Path('/etc/systemd/system/agents-cloud-network.service')) + ((RECOVERY_STATE,) if shape['reboot_recovery'] else ())


def data_xfs():
    return INSTALL_SHAPE['data_shape'] == 'data-xfs'


def bind_shape(mutating):
    """The first mutating step records the shape; every later step must use the same flags."""
    path = STATE / 'shape.json'
    if exists(path):
        recorded = read_json(path, limit=4096, mode=0o400)
        require(recorded == INSTALL_SHAPE, 'install shape differs from the one recorded at %s: %s' % (path, json.dumps(recorded, sort_keys=True)))
        return
    require(mutating, 'no install shape recorded yet (no mutating step has run)')
    ensure_state()
    write(path, json.dumps(INSTALL_SHAPE, sort_keys=True) + '\n', 0o400)


def fstab_persistent(text=None):
    """H-N2 (2): one /etc/fstab entry mounts SHARED_SOURCE (or its UUID/LABEL) at SHARED as xfs at boot."""
    text = FSTAB.read_text() if text is None else text
    entries = []
    for line in text.splitlines():
        fields = line.split('#', 1)[0].split()
        if len(fields) >= 4 and unescape_mount(fields[1]) == str(SHARED):
            entries.append(fields)
    require(len(entries) == 1, '%s must have exactly one /etc/fstab entry (the data XFS mount is not persistent)' % SHARED)
    source, _, fstype, options = entries[0][:4]
    opts = options.split(',')
    require(fstype == 'xfs' and 'noauto' not in opts and 'ro' not in opts, '/etc/fstab entry for %s is not an xfs mount at boot' % SHARED)
    require(source == SHARED_SOURCE or source.startswith(('UUID=', 'LABEL=', 'PARTUUID=', '/dev/disk/by-')),
            '/etc/fstab entry for %s names an unexpected source' % SHARED)
    return {'source': source, 'fstype': fstype, 'options': opts}


# ---- capacity arithmetic -----------------------------------------------------

def chain_requirements(shape=None):
    """Disk each admission of E.4 -> F -> I.4 -> K.1 compares with its limit, for one
    machine of SHAPE, on the CP (node capacity and project quota) and on the helper
    (fleet limits). Returns (steps, peak); each step is (actor, step, checked, held_after).

    CP (internal/machines): suspend adds 3*copy (checkpoint.go), the first resume adds
    no disk (checkpoint_resume.go), resume disposal drops the checkpoint to 2*copy
    (checkpoint_resume_disposal.go), transition admission adds one copy
    (checkpoint_transition_admission.go); compute is released at suspend completion.
    Helper (internal/hostruntime): the retained owner counts disk+snapshot
    (fleet_resources.go), each suspend 2*copy (checkpoint_projection.go), an
    undisposed claimed or retired attempt one copy, a transition target copy one copy
    until collection, and every resume or transition launch first checks its own copy
    (fleet_checkpoint.go, checkpoint_transition_launch_linux.go).
    """
    s = shape or SHAPE
    machine = s['disk_mib'] + s['snapshot_mib']
    copy = s['memory_mib'] + s['disk_mib'] + 64
    steps = []
    # Control plane.
    held = machine
    steps.append(('cp', 'create', held, held))
    steps.append(('cp', 'E.4 suspend', held + 3 * copy, held + 3 * copy))
    held += 3 * copy
    steps.append(('cp', 'F.3 resume (first, no disk)', held, held))
    held -= copy
    steps.append(('cp', 'F.5 resume disposal', None, held))
    steps.append(('cp', 'I.4 transition admission', held + copy, held + copy))
    held += copy
    steps.append(('cp', 'K.1 successor suspend', held + 3 * copy, held + 3 * copy))
    held += 3 * copy
    steps.append(('cp', 'K.1 ordinary resume (no disk)', held, held))
    # Helper.
    held = machine
    steps.append(('helper', 'create', held, held))
    steps.append(('helper', 'E.4 suspend', held + 2 * copy, held + 2 * copy))
    held += 2 * copy
    steps.append(('helper', 'F.3 resume claim', held + copy, held + copy))
    held += copy
    steps.append(('helper', 'F.4 retirement', None, held))
    held -= copy
    steps.append(('helper', 'F.5 resume disposal', None, held))
    steps.append(('helper', 'I.5 transition launch', held + copy, held + copy))
    held += copy
    steps.append(('helper', 'K.1 successor suspend', held + 2 * copy, held + 2 * copy))
    held += 2 * copy
    steps.append(('helper', 'K.1 ordinary resume', held + copy, held + copy))
    held += copy
    peak = max(max(c for _, _, c, _ in steps if c is not None), max(h for _, _, _, h in steps))
    return steps, peak


def data_fs_need_mib(peak=None, reserve_disk=None):
    """Usable MiB the lab filesystem needs at the chain's peak: the helper's free-space
    check (all reservations + qualification reserve + 768, fleet_linux.go) on top of
    the bytes those reservations and a running qualification may already occupy, the
    two image copies and a state margin. checkpointSpace's doubled capture check
    (2*copy) is smaller than the first term at every suspend."""
    peak = CHAIN_DISK_MIB if peak is None else peak
    reserve = QUALIFICATION_RESERVE['disk_mib'] if reserve_disk is None else reserve_disk
    free_check = peak + reserve + HELPER_FREE_FLOOR_MIB
    occupied = peak + reserve + LAB_IMAGE_FILES_MIB + STATE_MARGIN_MIB
    return free_check + occupied


def qualification_fit():
    """(counted MiB, reserve MiB, fits) of the helper's qualificationArtifactsFit for the
    installed smoke profile: the fixed allowance, Firecracker twice, the jailer and the
    kernel as they are on this host, and the two images at their pinned sizes. The
    reserve's disk is disk_mib + snapshot_mib, so this is snapshot_mib's floor."""
    names = list(FIRECRACKER_PINS)
    sizes = [os.stat(FIRECRACKER_DIR / n).st_size for n in names if n.startswith('firecracker-')] * 2
    sizes += [os.stat(FIRECRACKER_DIR / n).st_size for n in names if n.startswith('jailer-')]
    sizes += [os.stat(KERNEL).st_size] + list(LAB_IMAGE_SIZES.values())
    counted = -(-((QUALIFICATION_FIXED_MIB << 20) + sum(sizes)) >> 20)
    reserve = QUALIFICATION_RESERVE['disk_mib']
    return counted, reserve, counted <= reserve


def lab_image_mib(need=None):
    need = data_fs_need_mib() if need is None else need
    gross = -(-need * 100 // (100 - XFS_OVERHEAD_PERCENT))
    return -(-gross // 1024) * 1024


def data_free_need_mib():
    """Free MiB the lab filesystem must report once the image copies are on it."""
    return data_fs_need_mib() - LAB_IMAGE_FILES_MIB


# ---- route account -------------------------------------------------------

def sshd_effective(user, addr='127.0.0.1'):
    out = run('sshd', '-T', '-C', 'user=%s,host=localhost,addr=%s,laddr=127.0.0.1,lport=22' % (user, addr)).stdout
    return sorted(line for line in out.splitlines() if line.strip())


def sshd_others():
    """Effective sshd settings of every other account, from loopback and the libvirt gateway."""
    names = sorted({entry.pw_name for entry in pwd.getpwall()} - {FWD_USER})
    require('root' in names, 'root account missing')
    return {'%s@%s' % (name, addr): sshd_effective(name, addr) for name in names for addr in SSHD_CHECK_ADDRESSES}


def authorized_key_line(public_key):
    parts = public_key.strip().split()
    require(len(parts) in (2, 3) and parts[0] == 'ssh-ed25519' and '\n' not in public_key.strip(), 'one ssh-ed25519 public key required')
    raw = base64.b64decode(parts[1], validate=True)
    require(len(raw) == 51 and raw[:4] == b'\x00\x00\x00\x0b' and raw[4:15] == b'ssh-ed25519', 'malformed ed25519 key')
    return 'restrict,port-forwarding,permitopen="127.0.0.1:%d",command="/usr/bin/false" ssh-ed25519 %s rn-forward\n' % (PORT, parts[1])


def sshd_fragment():
    return ('# agents-cloud release-N lab02 forwarding account: local forward to the CP origin only.\n'
            'Match User %s\n'
            '    AuthenticationMethods publickey\n'
            '    PasswordAuthentication no\n'
            '    KbdInteractiveAuthentication no\n'
            '    AllowTcpForwarding local\n'
            '    PermitOpen 127.0.0.1:%d\n'
            '    PermitListen none\n'
            '    AllowStreamLocalForwarding no\n'
            '    AllowAgentForwarding no\n'
            '    X11Forwarding no\n'
            '    PermitTunnel no\n'
            '    PermitTTY no\n'
            '    PermitUserRC no\n'
            '    ForceCommand /usr/bin/false\n') % (FWD_USER, PORT)


EXPECTED_FORWARD = {'allowtcpforwarding': 'local', 'permitopen': '127.0.0.1:%d' % PORT, 'permitlisten': 'none',
                    'permittty': 'no', 'x11forwarding': 'no', 'allowagentforwarding': 'no', 'permittunnel': 'no',
                    'permituserrc': 'no', 'forcecommand': '/usr/bin/false', 'passwordauthentication': 'no',
                    'kbdinteractiveauthentication': 'no', 'authenticationmethods': 'publickey',
                    'allowstreamlocalforwarding': 'no'}


def check_forward_effective(lines):
    values = dict(line.split(None, 1) for line in lines if ' ' in line)
    wrong = sorted(k for k, v in EXPECTED_FORWARD.items() if values.get(k) != v)
    require(not wrong, 'effective forwarding restrictions differ: ' + ','.join(wrong))


def route_account(args):
    check_host()
    require_pins()
    bind_shape(True)
    require(account(FWD_USER) is None and not any(exists(p) for p in ROUTE_PATHS), 'forwarding account or files already exist')
    require(SSHD_FRAGMENT.parent.is_dir(), 'sshd include directory missing')
    line = authorized_key_line(Path(args.public_key_file).read_text())
    run_dir_created = False
    if not exists(RUN_SSHD):
        # sshd -t/-T need the privilege-separation directory that ssh.service creates on
        # start. It is left in place (tmpfs, adopted by ssh.service's RuntimeDirectory).
        mkdir(RUN_SSHD, 0o755)
        run_dir_created = True
    run('sshd', '-t')
    before = sshd_others()
    journal('account', FWD_USER, group=FWD_USER)
    run('useradd', '--system', '--user-group', '--home-dir', FWD_HOME, '--no-create-home', '--shell', '/usr/sbin/nologin', FWD_USER)
    user = account(FWD_USER)
    require(user is not None and user.pw_uid < 1000, 'forwarding account not created as a system account')
    require(run('passwd', '--status', FWD_USER).stdout.split()[1] == 'L', 'forwarding account password not locked')
    mkdir(FWD_HOME, 0o755)
    mkdir(FWD_HOME / '.ssh', 0o755)
    write(FWD_HOME / '.ssh' / 'authorized_keys', line, 0o644)
    write(SSHD_FRAGMENT, sshd_fragment(), 0o644)
    try:
        run('sshd', '-t')
        after = sshd_others()
        changed = sorted(key for key in set(before) | set(after) if before.get(key) != after.get(key))
        require(not changed, 'fragment changed effective configuration for other users: ' + ','.join(changed[:5]))
        check_forward_effective(sshd_effective(FWD_USER))
    except BaseException:
        os.unlink(SSHD_FRAGMENT)  # owned by this invocation; the account and keys stay for review
        journal('removed', SSHD_FRAGMENT)
        raise
    active = run('systemctl', 'is-active', 'ssh.service', check=False).stdout.strip()
    if active == 'active':
        journal('reload', 'ssh.service')
        run('systemctl', 'reload', 'ssh.service')
    host_key = Path('/etc/ssh/ssh_host_ed25519_key.pub').read_text().split()
    return receipt('route-account', {
        'account': {'name': FWD_USER, 'uid': user.pw_uid, 'gid': user.pw_gid, 'home': str(FWD_HOME), 'shell': user.pw_shell},
        'authorized_key_sha256': hashlib.sha256(line.encode()).hexdigest(),
        'fragment': str(SSHD_FRAGMENT), 'fragment_sha256': digest(SSHD_FRAGMENT),
        'run_sshd_created': run_dir_created, 'ssh_service_was': active, 'reloaded': active == 'active',
        'other_user_effective_unchanged': True, 'other_user_checks': len(before), 'host_ed25519_public_key': ' '.join(host_key[:2]),
        'sshd_version': run('dpkg-query', '-W', '-f', '${Version}', 'openssh-server').stdout})


# ---- control plane -------------------------------------------------------

def scram_verifier(password, salt=None, iterations=4096):
    """PostgreSQL SCRAM-SHA-256 verifier, so the plaintext never reaches the server."""
    salt = salt or secrets.token_bytes(16)
    salted = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, iterations)
    client = hmac.new(salted, b'Client Key', 'sha256').digest()
    server = hmac.new(salted, b'Server Key', 'sha256').digest()
    b64 = lambda b: base64.b64encode(b).decode()
    return 'SCRAM-SHA-256$%d:%s$%s:%s' % (iterations, b64(salt), b64(hashlib.sha256(client).digest()), b64(server))


def control_plane_config():
    return {'listen': '127.0.0.1:%d' % PORT, 'external_origin': ORIGIN,
            'database_url_file': str(PRIV / 'database-url'),
            'tls_cert_file': str(PRIV / 'server.pem'), 'tls_key_file': str(PRIV / 'server-key.pem'),
            'node_ca_cert_file': str(PRIV / 'node-ca' / 'ca.pem'), 'node_ca_key_file': str(PRIV / 'node-ca' / 'ca-key.pem'),
            'execution_signing_key_file': str(PRIV / 'execution.key'), 'dev_loopback': False}


def server_tls():
    """Distinct server CA (root-only, off the CP account) and a 127.0.0.1 leaf."""
    mkdir(CA_DIR, 0o700)
    for name in ('ca-key.pem', 'ca.pem', 'server-key.pem', 'server.csr', 'server.pem'):
        journal('file', CA_DIR / name, creator='openssl')
    old = os.umask(0o077)
    try:
        run('openssl', 'req', '-x509', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
            '-keyout', CA_DIR / 'ca-key.pem', '-out', CA_DIR / 'ca.pem', '-days', TLS_DAYS,
            '-subj', '/CN=agents-cloud release-N lab02 server CA', '-addext', 'basicConstraints=critical,CA:TRUE',
            '-addext', 'keyUsage=critical,keyCertSign,cRLSign')
        run('openssl', 'req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
            '-keyout', CA_DIR / 'server-key.pem', '-out', CA_DIR / 'server.csr', '-subj', '/CN=127.0.0.1')
        write(CA_DIR / 'server.ext', 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n'
              'extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n', 0o600)
        run('openssl', 'x509', '-req', '-in', CA_DIR / 'server.csr', '-CA', CA_DIR / 'ca.pem', '-CAkey', CA_DIR / 'ca-key.pem',
            '-set_serial', '0x' + secrets.token_hex(16), '-days', TLS_DAYS, '-sha256', '-extfile', CA_DIR / 'server.ext',
            '-out', CA_DIR / 'server.pem')
    finally:
        os.umask(old)
    text = run('openssl', 'x509', '-in', CA_DIR / 'server.pem', '-noout', '-ext', 'subjectAltName,extendedKeyUsage').stdout
    require('IP Address:127.0.0.1' in text and 'TLS Web Server Authentication' in text, 'server certificate extensions differ')
    run('openssl', 'verify', '-CAfile', CA_DIR / 'ca.pem', CA_DIR / 'server.pem')


def check_release():
    release = release_dir()
    require(release.is_dir() and not release.is_symlink(), 'release directory missing')
    for name, sha in RELEASE_PINS.items():
        path = release / name
        require(path.is_file() and not path.is_symlink() and digest(path) == sha, 'release file differs: ' + name)
    check_release_identity()


def pem_key_id(path):
    """sha256 of the SubjectPublicKeyInfo DER in a one-key PEM file (the release key_id)."""
    lines = Path(path).read_text().strip().splitlines()
    require(len(lines) >= 3 and lines[0] == '-----BEGIN PUBLIC KEY-----' and lines[-1] == '-----END PUBLIC KEY-----'
            and not any(line.startswith('-----') for line in lines[1:-1]), 'trusted release key is not one PEM public key')
    return hashlib.sha256(base64.b64decode(''.join(lines[1:-1]), validate=True)).hexdigest()


def check_release_identity():
    """The C.2 stage beside extracted/ holds release N's signed manifest, companion and key (B.2).

    C.2 authenticated the archive against this manifest with the companion and extracted it;
    the extracted file pins must be the manifest's own entries for them."""
    stage, base = release_dir().parent, 'agents-cloud-%s-linux-amd64' % RELEASE_VERSION
    for path, sha in ((stage / 'dist' / (base + '.manifest.json'), RELEASE_MANIFEST_SHA),
                      (stage / 'dist' / (base + '.vmctl'), RELEASE_COMPANION_SHA)):
        require(path.is_file() and not path.is_symlink() and digest(path) == sha, 'release stage file differs: ' + path.name)
    key = stage / 'trust' / 'release-signing-test.pub.pem'
    require(key.is_file() and not key.is_symlink() and pem_key_id(key) == RELEASE_KEY_ID, 'trusted release key differs')
    manifest = read_json(stage / 'dist' / (base + '.manifest.json'))
    files = manifest.get('files') if isinstance(manifest, dict) else None
    require(isinstance(files, list) and all(isinstance(f, dict) for f in files), 'signed release manifest differs')
    entries = {f.get('path'): f.get('sha256') for f in files}
    require(len(entries) == len(files) and manifest.get('version') == RELEASE_VERSION and manifest.get('key_id') == RELEASE_KEY_ID
            and isinstance(manifest.get('archive'), dict) and manifest['archive'].get('sha256') == RELEASE_ARCHIVE_SHA
            and all(entries.get(name) == sha for name, sha in RELEASE_PINS.items())
            and entries.get('bin/guest-agent') == GUEST_AGENT_SHA, 'signed release manifest differs from the release pins')


def cp_prepare(args):
    check_host()
    require_pins()
    bind_shape(True)
    require(not any(exists(p) for p in CP_PATHS) and account(CP_USER) is None, 'control-plane paths or account already exist')
    require(port_free(PORT), 'CP port already in use')
    release, pins = release_dir(), RELEASE_PINS
    check_release()
    # Account: the shipped sysusers file (61003 is taken by the lab object store, so sysusers allocates).
    journal('account', CP_USER, group=CP_USER)
    run('systemd-sysusers', release / 'share/sysusers.d/agents-cloud-control-plane.conf')
    cp = account(CP_USER)
    require(cp is not None and cp.pw_dir == '/nonexistent' and cp.pw_shell == '/usr/sbin/nologin', 'CP account differs')
    require(not [g.gr_name for g in grp.getgrall() if CP_USER in g.gr_mem], 'CP account has supplementary groups')
    mkdir(CP_BIN.parent, 0o755)
    mkdir(CP_BIN, 0o755)
    copy_pinned(release / 'bin/control-plane', CP_BIN / 'control-plane', pins['bin/control-plane'], 0o755)
    copy_pinned(release / 'bin/vmctl', CP_BIN / 'vmctl', pins['bin/vmctl'], 0o755)
    copy_pinned(release / 'bin/control-plane-recovery', CP_BIN / 'control-plane-recovery', pins['bin/control-plane-recovery'], 0o755)
    mkdir(ETC, 0o750, 0, cp.pw_gid)
    mkdir(PRIV, 0o700, cp.pw_uid, cp.pw_gid)
    # PostgreSQL: fresh random role/database; verifier computed here, plaintext only in the 0600 URL file.
    role, database, password = 'ac_rn_' + secrets.token_hex(6), 'ac_rn_' + secrets.token_hex(6), secrets.token_urlsafe(32)
    existing = run('psql', '-XAtc', 'select rolname from pg_roles union all select datname from pg_database', user='postgres').stdout.split()
    require(role not in existing and database not in existing, 'random database identity collided')
    journal('postgres-role', role)
    journal('postgres-database', database)
    sql = ('\\set ON_ERROR_STOP on\n'
           'CREATE ROLE "%s" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD \'%s\';\n'
           'CREATE DATABASE "%s" OWNER "%s" TEMPLATE template0 ENCODING \'UTF8\';\n'
           'REVOKE ALL ON DATABASE "%s" FROM PUBLIC;\n') % (role, scram_verifier(password), database, role, database)
    run('psql', '-X', '-q', '-v', 'ON_ERROR_STOP=1', input=sql, user='postgres', sensitive=True)
    write(PRIV / 'database-url', 'postgres://%s:%s@127.0.0.1:5432/%s?sslmode=disable\n' % (role, password, database), 0o600, cp.pw_uid, cp.pw_gid)
    del password
    server_tls()
    write(PRIV / 'server.pem', (CA_DIR / 'server.pem').read_bytes(), 0o600, cp.pw_uid, cp.pw_gid)
    write(PRIV / 'server-key.pem', (CA_DIR / 'server-key.pem').read_bytes(), 0o600, cp.pw_uid, cp.pw_gid)
    journal('removed', CA_DIR / 'server-key.pem')
    os.unlink(CA_DIR / 'server-key.pem')  # the CP copy is the only leaf key
    write(ETC / 'server-ca.pem', (CA_DIR / 'ca.pem').read_bytes(), 0o644)
    journal('directory', PRIV / 'node-ca', creator='vmctl node-ca-init')
    run(CP_BIN / 'vmctl', 'node-ca-init', '--directory', PRIV / 'node-ca', user=CP_USER)
    journal('file', PRIV / 'execution.key', creator='vmctl execution-key-init')
    execution = json.loads(run(CP_BIN / 'vmctl', 'execution-key-init', '--key-file', PRIV / 'execution.key', user=CP_USER).stdout)
    require(re.fullmatch(r'[A-Za-z0-9_-]{43}', execution['public_key']) and SHA.match(execution['key_id']), 'execution key output differs')
    write(ETC / 'node-ca.pem', (PRIV / 'node-ca' / 'ca.pem').read_bytes(), 0o644)
    write(CP_CONFIG, json.dumps(control_plane_config(), indent=2) + '\n', 0o640, 0, cp.pw_gid)
    write(CP_UNIT, (release / 'share/systemd/agents-cloud-control-plane.service').read_bytes(), 0o644)
    require(digest(CP_UNIT) == pins['share/systemd/agents-cloud-control-plane.service'], 'installed unit differs')
    run('systemd-analyze', 'verify', CP_UNIT)
    return receipt('cp-prepare', {
        'account': {'name': CP_USER, 'uid': cp.pw_uid, 'gid': cp.pw_gid},
        'binaries': {str(CP_BIN / 'control-plane'): pins['bin/control-plane'], str(CP_BIN / 'vmctl'): pins['bin/vmctl'],
                     str(CP_BIN / 'control-plane-recovery'): pins['bin/control-plane-recovery']},
        'config': str(CP_CONFIG), 'config_sha256': digest(CP_CONFIG), 'unit': str(CP_UNIT), 'unit_sha256': digest(CP_UNIT),
        'release': {'version': RELEASE_VERSION, 'archive_sha256': RELEASE_ARCHIVE_SHA, 'dir': str(release)},
        'database': {'role': role, 'name': database, 'fresh_role_and_database': True, 'auth': 'scram-sha-256 loopback', 'plaintext_sent_to_server': False},
        'server_ca_sha256': digest(ETC / 'server-ca.pem'), 'server_cert_sha256': digest(PRIV / 'server.pem'),
        'server_ca_private_key': str(CA_DIR / 'ca-key.pem'), 'tls_days': TLS_DAYS,
        'node_ca_sha256': digest(ETC / 'node-ca.pem'), 'execution_public_key': execution['public_key'],
        'execution_key_id': execution['key_id'], 'started': False})


def health():
    context = ssl.create_default_context(cafile=str(ETC / 'server-ca.pem'))
    for _ in range(60):
        try:
            with urllib.request.urlopen(ORIGIN + '/healthz', context=context, timeout=5) as response:
                if response.status == 200:
                    return True
        except OSError:
            pass
        time.sleep(1)
    return False


def migration_list_sha256(items):
    """release_n_migrations.list_sha256: sha256 over "<version> <name> <sha256>\\n"."""
    return hashlib.sha256(''.join('%d %s %s\n' % (i['version'], i['name'], i['sha256']) for i in items).encode()).hexdigest()


def upgrade_check_argv():
    return [str(CP_BIN / 'control-plane-recovery'), 'upgrade-check', '--config', str(CP_CONFIG), '--timeout', '30s']


def fresh_slow_migrations(pending):
    # The QGA payload runs alone. Keep this inventory in lockstep with
    # release_n_migrations.check_report on the build host (LW1 D.3b).
    registry = [
        (80, 'operation_scan_indexes', 'control-plane',
         [('operations', 2_000_000), ('operation_transitions', 10_000_000)],
         ('operations_action_status', 'operations_created', 'operation_transitions_created')),
        (101, 'outbox_runtime_age', 'runtime-event-age-index-0101',
         [('outbox_events', 1_000_000)], ('outbox_runtime_age',)),
    ]
    expected = []
    for version, migration, anchor, tables, indexes in registry:
        if version > MIGRATION_COUNT:
            continue
        if version > len(pending) or pending[version-1]['name'] != migration:
            return None
        expected.append(dict(
            version=version, name=migration, prebuild_recommended=False,
            doc=f'docs/operator/upgrade.md#{anchor} (migration {version:04d})',
            advice=f'tables are below the threshold; migration {version:04d} is expected to fit its transaction ceiling',
            tables=[dict(name=name, estimated_rows=0, row_threshold=n, over_threshold=False) for name, n in tables],
            indexes=[dict(name=name, state='absent') for name in indexes]))
    return expected


def unique_object(pairs):
    value = {}
    for key, item in pairs:
        require(key not in value, 'duplicate JSON member')
        value[key] = item
    return value


def check_upgrade_report(report, phase):
    """D.3b (before-start) and D.3d (after-start) pass conditions; returns the differences."""
    wrong = []
    expect = lambda ok, name: ok or wrong.append(name)
    if not isinstance(report, dict):
        return ['report']
    expect(phase in ('before-start', 'after-start'), 'phase')
    expect(set(report) == {'schema', 'applied_version', 'embedded_version', 'pending_migrations',
                           'slow_migrations', 'prebuild_recommended'}
           and isinstance(report['schema'], str) and report['schema'], 'report fields')
    pending = report.get('pending_migrations')
    slow = report.get('slow_migrations')
    expect(type(report.get('embedded_version')) is int and report['embedded_version'] == MIGRATION_COUNT, 'embedded_version')
    expect(type(report.get('applied_version')) is int, 'applied_version')
    expect(report.get('prebuild_recommended') is False, 'prebuild_recommended')
    expect(isinstance(pending, list) and isinstance(slow, list), 'lists')
    if wrong:
        return wrong
    if phase == 'before-start':
        expect(report['applied_version'] == 0, 'applied_version')
        if not all(isinstance(p, dict) and set(p) == {'version', 'name', 'sha256'} and type(p['version']) is int
                   and isinstance(p['name'], str) and re.fullmatch(r'[a-z0-9_]+', p['name'])
                   and isinstance(p['sha256'], str) and SHA.fullmatch(p['sha256']) for p in pending):
            return wrong + ['pending_migrations entries']
        versions = [p['version'] for p in pending]
        expect(len(set(versions)) == len(versions), 'pending_migrations duplicate numbers')
        expect(versions == list(range(1, MIGRATION_COUNT + 1)), 'pending_migrations versions')
        expect(migration_list_sha256(pending) == MIGRATION_LIST_SHA256, 'pending_migrations list_sha256')
        # JSON preserves the distinctions False != 0 and 101.0 != 101.
        expect(json.dumps(slow, sort_keys=True) == json.dumps(fresh_slow_migrations(pending), sort_keys=True),
               'slow_migrations fresh')
    else:
        expect(report.get('applied_version') == MIGRATION_COUNT, 'applied_version')
        expect(pending == [] and slow == [], 'pending or slow migrations remain')
    return wrong


def upgrade_check(_args):
    """Read-only: the release's own upgrade-check against the installed database, as the CP account."""
    check_host()
    require_pins()
    bind_shape(False)
    cp = account(CP_USER)
    require(cp is not None and exists(STATE / 'cp-prepare.json'), 'cp-prepare has not completed')
    tool = CP_BIN / 'control-plane-recovery'
    require(tool.is_file() and not tool.is_symlink() and digest(tool) == RELEASE_PINS['bin/control-plane-recovery'],
            'installed control-plane-recovery differs from release N')
    phase = 'after-start' if exists(STATE / 'cp-start.json') else 'before-start'
    result = run(*upgrade_check_argv(), user=CP_USER, check=False, timeout=90)
    require(result.returncode == 0, 'upgrade-check refused (%s): stop' % (result.stderr.strip().splitlines() or ['no reason'])[-1][:200])
    try:
        report = json.loads(result.stdout, object_pairs_hook=unique_object)
    except (ValueError, RecursionError):
        raise Refused('upgrade-check output is not JSON')
    wrong = check_upgrade_report(report, phase)
    out = {'phase': phase, 'user': CP_USER, 'argv': upgrade_check_argv(), 'report': report,
           'upgrade_check': 'pass' if not wrong else 'stop', 'differences': wrong}
    print(json.dumps(out, sort_keys=True))
    require(not wrong, 'upgrade-check %s differs: %s' % (phase, ','.join(wrong)))
    return out


def cp_start(args):
    check_host()
    require_pins()
    bind_shape(True)
    cp = account(CP_USER)
    require(cp is not None and exists(CP_UNIT) and exists(STATE / 'cp-prepare.json'), 'cp-prepare has not completed')
    require(not exists(PRIV / 'bootstrap.token'), 'bootstrap token already issued; use the documented renewal instead')
    require(run('systemctl', 'is-active', 'agents-cloud-control-plane.service', check=False).stdout.strip() != 'active', 'CP already running')
    require(port_free(PORT), 'CP port already in use')
    journal('file', PRIV / 'bootstrap.token', creator='vmctl bootstrap', note='also applies migrations to the fresh database')
    run(CP_BIN / 'vmctl', 'bootstrap', '--config', CP_CONFIG, '--token-file', PRIV / 'bootstrap.token', '--ttl', args.ttl, user=CP_USER)
    run('systemctl', 'daemon-reload')
    journal('enable', 'agents-cloud-control-plane.service', link='/etc/systemd/system/multi-user.target.wants/agents-cloud-control-plane.service')
    journal('start', 'agents-cloud-control-plane.service')
    run('systemctl', 'enable', '--now', 'agents-cloud-control-plane.service')
    require(health(), 'CP health did not pass within 60 seconds')
    show = run('systemctl', 'show', 'agents-cloud-control-plane.service', '--property=MainPID,ActiveState,UnitFileState,User,NRestarts').stdout
    listeners = [line for line in run('ss', '-ltnpH').stdout.splitlines() if ':%d ' % PORT in line]
    require(len(listeners) == 1 and '127.0.0.1:%d' % PORT in listeners[0], 'CP must listen on loopback only')
    return receipt('cp-start', {'service': dict(line.split('=', 1) for line in show.splitlines() if '=' in line),
                                'listener': '127.0.0.1:%d' % PORT, 'health': True, 'bootstrap_token_file': str(PRIV / 'bootstrap.token'),
                                'bootstrap_ttl': args.ttl, 'migrations_applied_by': 'vmctl bootstrap'})


# ---- lab-owned data filesystem -------------------------------------------

def unescape_mount(text):
    return re.sub(r'\\([0-7]{3})', lambda m: chr(int(m.group(1), 8)), text)


def mounts_at(path, text=None):
    """Every /proc/self/mountinfo entry whose mount point is exactly path."""
    text = MOUNTINFO.read_text() if text is None else text
    found = []
    for line in text.splitlines():
        left, sep, right = line.partition(' - ')
        fields, tail = left.split(), right.split()
        require(sep and len(fields) >= 6 and len(tail) >= 3, 'malformed mountinfo')
        if unescape_mount(fields[4]) == str(path):
            found.append({'mount_id': fields[0], 'device': fields[2], 'mount_options': fields[5].split(','), 'fstype': tail[0],
                          'source': unescape_mount(tail[1]), 'super_options': tail[2].split(',')})
    return found


def protected_ancestors(path):
    """Every existing ancestor of path is a root-owned directory, not a link, not
    group- or other-writable: the installer's rootPath/safePath rule for data_dir
    (internal/serviceinstall/platform_linux.go, internal/installer/preflight.go),
    checked before the image exists instead of failing at the plan."""
    p = Path(path).parent
    while True:
        info = os.lstat(p)
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == ROOT_UID and not stat.S_IMODE(info.st_mode) & 0o022,
                '%s is not a protected root directory' % p)
        if p == TRUST_ROOT or p == p.parent:
            return
        p = p.parent


def shared_fs():
    """lab02's data XFS, where the lab image lives (M5-H11): exactly one rw XFS mount
    of SHARED_SOURCE at SHARED, and SHARED resolves to that mount's device (a mount
    over an ancestor would hide it, and statvfs would then measure another
    filesystem). Refuses anything else before any change, so the image never lands
    on the root filesystem."""
    mounts = mounts_at(SHARED)
    require(len(mounts) == 1, '%s must carry exactly one mount (lab02\'s data XFS)' % SHARED)
    mount = mounts[0]
    require(mount['fstype'] == 'xfs' and 'rw' in mount['mount_options'] and mount['source'] == SHARED_SOURCE,
            '%s is not lab02\'s data XFS (%s) mounted rw' % (SHARED, SHARED_SOURCE))
    try:
        info = os.stat(SHARED)
    except OSError:
        info = None
    require(info is not None and '%d:%d' % (os.major(info.st_dev), os.minor(info.st_dev)) == mount['device'],
            '%s does not resolve to its data XFS mount' % SHARED)
    return {'mount_point': str(SHARED), 'mount_id': mount['mount_id'], 'device': mount['device'],
            'source': mount['source'], 'fstype': mount['fstype']}


def fully_allocated(path, size):
    info = os.stat(path)
    return stat.S_ISREG(info.st_mode) and info.st_size == size and info.st_blocks * 512 >= size


def loop_name(device):
    require(LOOP.match(device or ''), 'unexpected loop device')
    return device.rsplit('/', 1)[1]


def data_fs_receipt():
    value = read_json(STATE / 'data-fs.json', mode=0o400)
    require(LOOP.match(value.get('loop_device', '')) and value.get('image') == str(LAB_IMAGE), 'data-fs receipt differs')
    return value


def verify_data_fs():
    """The installer data filesystem of the recorded shape."""
    return verify_data_xfs() if data_xfs() else verify_lab_image_fs()


def verify_data_xfs():
    """data-xfs (H-N2 (2)): DATA is lab02's data XFS itself, mounted at boot from /etc/fstab,
    with reflink (the helper clones with FICLONE) and protected ancestors; the boot may change."""
    shared = shared_fs()
    persistent = fstab_persistent()
    protected_ancestors(RUNTIME)
    require(re.search(r'\breflink=1\b', run('xfs_info', SHARED).stdout), 'data XFS lacks reflink')
    return {'data_shape': 'data-xfs', 'data_dir': str(DATA), 'mount_id': shared['mount_id'], 'device': shared['device'],
            'source': shared['source'], 'fstab': persistent, 'persistent': True}


def verify_lab_image_fs(device=None, expected_boot=None):
    """The lab filesystem as created by data-fs, on this boot: refuse anything else."""
    if device is None:
        created = data_fs_receipt()
        device, expected_boot = created['loop_device'], created['boot_id']
    require(expected_boot is None or boot_id() == expected_boot, 'boot changed since data-fs; the lab mount is not persistent: stop')
    name = loop_name(device)
    require(fully_allocated(LAB_IMAGE, lab_image_mib() << 20), 'lab image is not the fully allocated size')
    backing = (SYS_BLOCK / name / 'loop' / 'backing_file').read_text().strip()
    require(backing == str(LAB_IMAGE), 'loop device is not backed by the lab image')
    require((SYS_BLOCK / name / 'queue' / 'discard_max_bytes').read_text().strip() == '0', 'loop discard is not disabled')
    mounts = mounts_at(DATA)
    require(len(mounts) == 1, 'DATA must carry exactly one mount')
    mount = mounts[0]
    require(mount['fstype'] == 'xfs' and mount['source'] == device, 'DATA is not the lab XFS on its loop device')
    require('prjquota' in mount['super_options'] and 'rw' in mount['mount_options'], 'DATA is not mounted rw with enforced project quota')
    info = os.lstat(DATA)
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == ROOT_UID and stat.S_IMODE(info.st_mode) == 0o700, 'DATA must be root 0700')
    state = [line.strip() for line in run('xfs_quota', '-x', '-c', 'state -p', DATA).stdout.splitlines()]
    require('Accounting: ON' in state and 'Enforcement: ON' in state, 'project quota accounting/enforcement is not on')
    require(re.search(r'\breflink=1\b', run('xfs_info', DATA).stdout), 'lab XFS lacks reflink')
    projects = run('xfs_quota', '-x', '-c', 'report -p -b -i -N -n', DATA).stdout
    require(not re.search(r'^#%d\s' % G4_PROJECT, projects, re.M), 'project %d is in use on the lab filesystem' % G4_PROJECT)
    root = run('xfs_io', '-r', '-c', 'stat', DATA).stdout
    require(re.search(r'^fsxattr\.projid = 0$', root, re.M), 'the lab filesystem root carries a project ID')
    return {'loop_device': device, 'mount_id': mount['mount_id'], 'super_options': mount['super_options'],
            'image': str(LAB_IMAGE), 'image_bytes': lab_image_mib() << 20}


def allocate_image(path, size):
    journal('file', path, allocation='posix_fallocate', bytes=size)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.fchown(fd, 0, 0)
        os.fchmod(fd, 0o600)
        os.posix_fallocate(fd, 0, size)
        os.fsync(fd)
    finally:
        os.close(fd)
    require(fully_allocated(path, size), 'image is not fully allocated')


def candidate_pins(candidate=None):
    """Verify the pinned source candidate: exact image/manifest pins and every SHA256SUMS row."""
    candidate = Path(candidate or candidate_dir())
    require(candidate.parent == LINUX_IMAGES and candidate.name == CANDIDATE_NAME and candidate.name not in FORBIDDEN_CANDIDATES
            and not candidate.is_symlink(), 'invalid candidate path')
    info = candidate.stat()
    require(info.st_uid == ROOT_UID and stat.S_IMODE(info.st_mode) == 0o700, 'candidate protections differ')
    for name in ('build-manifest.json', 'SHA256SUMS'):
        require(digest(candidate / name) == CANDIDATE_PINS[name], 'candidate file differs: ' + name)
    manifest = json.loads((candidate / 'build-manifest.json').read_text())
    require(isinstance(manifest, dict) and isinstance(manifest.get('inputs'), dict)
            and {k: v for k, v in manifest.items() if k != 'inputs'} == CANDIDATE_MANIFEST,
            'minimal network-rebind manifest differs')
    rows = {}
    for line in (candidate / 'SHA256SUMS').read_text().splitlines():
        sha, name = line.split(maxsplit=1)
        name = name.lstrip('*')
        relative = Path(name)
        require(SHA.match(sha) and not relative.is_absolute() and '..' not in relative.parts and name not in rows, 'unsafe candidate checksum row')
        rows[name] = sha
    require(rows.get('guest-agent') == GUEST_AGENT_SHA, "candidate guest agent differs from release N's agent")
    for name in ('root.ext4', 'data.ext4'):
        require(rows.get(name) == CANDIDATE_PINS[name], 'candidate image pin differs: ' + name)
    for name, sha in rows.items():
        path = candidate / name
        require(path.is_file() and not path.is_symlink() and digest(path) == sha, 'candidate input changed: ' + name)
    return rows['root.ext4'], rows['data.ext4'], CANDIDATE_PINS['build-manifest.json']


def runtime_images():
    """(directory, root sha, data sha) the smoke profile and the helper use: the copies on
    the lab image (lab-image), or the pinned candidate itself on the data XFS (data-xfs)."""
    if data_xfs():
        root_sha, data_sha, _ = candidate_pins()
        return candidate_dir(), root_sha, data_sha
    root_sha, data_sha = lab_candidate_pins()
    return lab_candidate_dir(), root_sha, data_sha


def lab_candidate_pins():
    """The two image copies on the lab filesystem (what the helper clones)."""
    lab = lab_candidate_dir()
    for directory in (LAB_LINUX_IMAGES, lab):
        info = os.lstat(directory)
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == ROOT_UID and stat.S_IMODE(info.st_mode) == 0o700, 'lab image directory protections differ')
    require(sorted(os.listdir(lab)) == ['data.ext4', 'root.ext4'], 'lab image directory holds other files')
    for name, size in sorted(LAB_IMAGE_SIZES.items()):
        info = os.lstat(lab / name)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == ROOT_UID and stat.S_IMODE(info.st_mode) == 0o400 and info.st_nlink == 1
                and info.st_size == size and digest(lab / name) == CANDIDATE_PINS[name], 'lab image differs: ' + name)
    return CANDIDATE_PINS['root.ext4'], CANDIDATE_PINS['data.ext4']


def data_fs(_args):
    check_host()
    require_pins()
    require(not data_xfs(), 'data-fs belongs to the lab-image shape; data-xfs uses lab02\'s data XFS directly')
    bind_shape(True)
    require(not any(exists(p) for p in LAB_PATHS) and not mounts_at(DATA), 'lab filesystem paths or mount already exist')
    for name in LAB_TOOLS:
        require(shutil.which(name), 'missing tool: ' + name)
    require(re.fullmatch(r'[a-z0-9-]{1,%d}' % XFS_LABEL_MAX, FS_LABEL), 'filesystem label must be 1 to %d bytes' % XFS_LABEL_MAX)
    shared = shared_fs()
    protected_ancestors(LAB_IMAGE_DIR)   # starts at SHARED, the data XFS root
    protected_ancestors(DATA)
    size = lab_image_mib() << 20
    host = os.statvfs(SHARED)
    require(host.f_bavail * host.f_frsize >= size + (HOST_FREE_FLOOR_MIB << 20), 'the data XFS lacks the lab image plus its floor')
    root_sha, data_sha, manifest_sha = candidate_pins()
    start_boot = boot_id()
    mkdir(LAB_IMAGE_DIR, 0o700)
    require(os.stat(LAB_IMAGE_DIR).st_dev == os.stat(SHARED).st_dev, 'the image directory is not on the data XFS')
    allocate_image(LAB_IMAGE, size)
    journal('mkfs', LAB_IMAGE, label=FS_LABEL, options='-K -m reflink=1,crc=1')
    run('mkfs.xfs', '-q', '-K', '-m', 'reflink=1,crc=1', '-L', FS_LABEL, LAB_IMAGE, timeout=600)
    require(fully_allocated(LAB_IMAGE, size), 'image is not fully allocated after mkfs')
    journal('loop', LAB_IMAGE, note='losetup --find --show; device recorded in the next line')
    device = run('losetup', '--find', '--show', LAB_IMAGE).stdout.strip()
    journal('loop-device', device, backing=str(LAB_IMAGE))
    name = loop_name(device)
    discard = SYS_BLOCK / name / 'queue' / 'discard_max_bytes'
    journal('sysfs', discard, value='0', note='no trim may punch holes into the fully allocated image')
    discard.write_text('0\n')
    mkdir(DATA, 0o700)
    journal('mount', DATA, source=device, fstype='xfs', options='prjquota')
    run('mount', '-t', 'xfs', '-o', 'prjquota', device, DATA)
    journal('chmod', DATA, mode='0700', owner='0:0', note='root of the fresh filesystem')
    os.chown(DATA, 0, 0)
    os.chmod(DATA, 0o700)
    fs = verify_lab_image_fs(device, start_boot)
    free = os.statvfs(DATA)
    require(free.f_bavail * free.f_frsize >= data_fs_need_mib() << 20, 'lab filesystem is smaller than the chain needs')
    mkdir(LAB_LINUX_IMAGES, 0o700)
    mkdir(lab_candidate_dir(), 0o700)
    source = candidate_dir()
    copy_streaming(source / 'root.ext4', lab_candidate_dir() / 'root.ext4', root_sha, 0o400)
    copy_streaming(source / 'data.ext4', lab_candidate_dir() / 'data.ext4', data_sha, 0o400)
    lab_candidate_pins()
    after = os.statvfs(DATA)
    return receipt('data-fs', dict(fs, boot_id=start_boot, label=FS_LABEL, mkfs='-K -m reflink=1,crc=1', persistent=False,
                                   fstab_entry=False, discard_max_bytes=0, data_dir=str(DATA), workspace=str(WORKSPACE),
                                   project_quota='accounting and enforcement on; no project ID or limit set (G4 project %d unused)' % G4_PROJECT,
                                   source_candidate=str(source), candidate_manifest_sha256=manifest_sha,
                                   lab_images={str(lab_candidate_dir() / 'root.ext4'): root_sha, str(lab_candidate_dir() / 'data.ext4'): data_sha},
                                   need_mib=data_fs_need_mib(), free_bytes_after_images=after.f_bavail * after.f_frsize,
                                   image_filesystem=shared, data_xfs_free_bytes_before=host.f_bavail * host.f_frsize))


# ---- node inputs ---------------------------------------------------------

def move_ticket(source, target):
    """Copy the uploaded ticket into the protected inputs, verify it, then remove the
    upload so that only one copy exists before service-apply. Never read into output."""
    secret = Path(source).read_bytes()
    write(target, secret, 0o600)
    require(Path(target).read_bytes() == secret, 'ticket copy differs')
    del secret
    journal('removed', source)
    os.unlink(source)


def relay_project_percent():
    """M5-H10: an explicit share in the node client's range (0 would mean absent, i.e. the default)."""
    value = RELAY_PROJECT_PERCENT
    require(type(value) is int and 1 <= value <= 100, 'relay_project_percent must be an integer from 1 to 100')
    return value


def retirement_policy():
    """G2: version 2, naming release N's node-agent at its content-addressed release path."""
    sha = helper_a()
    require(SHA.match(sha or ''), 'release N node-agent pin missing')
    return {'version': 2, 'historical_helper_sha256': sha, 'historical_provenance_sha256': '',
            'historical_helper_path': '%s/releases/%s/node-agent' % (SERVICES_OPT, sha), 'contract': RETIREMENT_CONTRACT}


def retirement_action():
    """The plan's last proposed action (internal/serviceinstall/plan.go actions())."""
    r = retirement_policy()
    return ('Write version-2 checkpoint resume retirement policy into helper.json before the first helper start: '
            'historical_helper_sha256=' + r['historical_helper_sha256'] + ', historical_helper_path=' + r['historical_helper_path']
            + ', empty historical provenance, contract=' + r['contract'] + '; read back into the completion receipt and '
            're-verified on replay. Installation is not qualification or retirement admission.')


def node_config(reserved):
    return {'server_url': ORIGIN, 'server_ca_file': str(INPUT / 'server-ca.pem'), 'node_ca_file': str(INPUT / 'node-ca.pem'),
            'ticket_file': str(INPUT / 'ticket'), 'state_directory': str(DATA / 'service-agent'),
            'expected_node_id': reserved, 'helper_socket': HELPER_SOCKET, 'auto_qualification': True,
            'runtime_reconciliation': True, 'lifecycle_reconciliation': True, 'exec_reconciliation': True,
            'file_reconciliation': True, 'terminal_relay': True, 'desktop_relay': True, 'file_stream_relay': True,
            'relay_project_percent': relay_project_percent()}


def installer_config(node_agent_sha):
    return {'enable_service': INSTALL_SHAPE['enable_service'], 'data_dir': str(DATA),
            'artifacts': [{'kind': 'node-agent', 'path': str(INPUT_BIN / 'node-agent'), 'sha256': node_agent_sha}],
            'min_memory_bytes': 1 << 30, 'min_disk_bytes': 4 << 30, 'node_config_file': str(INPUT / 'node.json')}


def runtime_config():
    _, peak = chain_requirements()
    require(CAPACITY['disk_mib'] == peak == CHAIN_DISK_MIB, 'fleet capacity differs from the chain arithmetic')
    return {'trust_file': str(INPUT / 'runtime-trust.json'), 'capacity': dict(CAPACITY), 'qualification_reserve': dict(QUALIFICATION_RESERVE)}


def reboot_recovery_config():
    """H-N2 (3): serviceinstall.RebootRecoveryConfig (internal/serviceinstall/reboot_recovery.go)."""
    return {'state_directory': str(RECOVERY_STATE), 'allowed_parents': [str(RUNTIME)]}


def services_config(node_agent_sha):
    require(node_agent_sha == helper_a(), 'service install must pin release N node-agent')
    config = {'installer': installer_config(node_agent_sha), 'helper_preflight_file': str(INPUT / 'preflight.json'),
              'smoke_profile_file': str(INPUT / 'smoke-profile.json'), 'runtime': runtime_config(),
              'resource_envelope': True, 'resource_policy': json.loads(json.dumps(MEMORY_POLICY)), 'managed_ipv4_forwarding': True,
              'resume_retirement_policy': retirement_policy()}
    if INSTALL_SHAPE['reboot_recovery']:
        config['reboot_recovery'] = reboot_recovery_config()
    return config


def smoke_profile(root_sha, data_sha, images=None):
    artifact = lambda path, sha: {'path': str(path), 'sha256': sha}
    lab = Path(images) if images is not None else (candidate_dir() if data_xfs() else lab_candidate_dir())
    return {'version': 1, 'cgroup_root': HELPER_CGROUP, 'workspace': str(WORKSPACE), 'uid': SMOKE_UID, 'gid': SMOKE_UID,
            'firecracker': artifact(RUNTIME / 'firecracker-v1.16.0-x86_64', FIRECRACKER_PINS['firecracker-v1.16.0-x86_64']),
            'jailer': artifact(RUNTIME / 'jailer-v1.16.0-x86_64', FIRECRACKER_PINS['jailer-v1.16.0-x86_64']),
            'kernel': artifact(KERNEL, KERNEL_SHA), 'rootfs': artifact(lab / 'root.ext4', root_sha),
            'data_disk': artifact(lab / 'data.ext4', data_sha), 'restricted_network': True,
            'runtime_profile': SHAPE, 'runtime_profile_sha256': SHAPE_SHA}


def execution_public_key():
    out = run(CP_BIN / 'vmctl', 'execution-key-public', '--key-file', PRIV / 'execution.key', user=CP_USER).stdout
    return json.loads(out)['public_key']


def data_free_ok():
    fs = os.statvfs(DATA)
    floor = HOST_FREE_FLOOR_MIB if data_xfs() else 0   # the data XFS is shared with other lab files
    return fs.f_bavail * fs.f_frsize >= (data_free_need_mib() + floor) << 20


def node_prepare(args):
    check_host()
    require_pins()
    bind_shape(True)
    require(NODE_ID.match(args.reserved_node_id), 'reserved node ID must be 32 lowercase hex')
    config = node_config(args.reserved_node_id)
    node_agent_sha = helper_a()
    services = services_config(node_agent_sha)
    require(exists(STATE / 'cp-start.json'), 'control plane is not started')
    require(not any(exists(p) for p in NODE_PATHS), 'node installation paths already exist')
    require(account(NODE_USER) is None and not uid_used(NODE_UID) and not gid_used(NODE_UID), 'service identity 61002 already in use')
    require(run('systemctl', 'show', 'agents-cloud-network.service', '--property=LoadState', '--value', check=False).stdout.strip() == 'not-found', 'existing forwarding unit')
    fs = verify_data_fs()
    require(data_free_ok(), 'data filesystem lacks the chain disk budget')
    ticket = Path(args.ticket_file)
    info = ticket.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == ROOT_UID and stat.S_IMODE(info.st_mode) == 0o600 and info.st_size > 0, 'ticket file must be a root 0600 regular file')
    images, root_sha, data_sha = runtime_images()
    check_release()
    release = release_dir()
    for name, sha in FIRECRACKER_PINS.items():
        require(digest(FIRECRACKER_DIR / name) == sha, 'Firecracker pin differs')
    require(digest(KERNEL) == KERNEL_SHA, 'kernel pin differs')
    counted, reserve, fits = qualification_fit()
    require(fits, 'qualification artifacts (%d MiB) exceed the reserve disk (%d MiB)' % (counted, reserve))
    public_key = execution_public_key()
    journal('account', NODE_USER, uid=NODE_UID, group=NODE_USER, gid=NODE_UID)
    run('groupadd', '--system', '--gid', NODE_UID, NODE_USER)
    run('useradd', '--system', '--uid', NODE_UID, '--gid', NODE_UID, '--no-user-group', '--home-dir', '/nonexistent',
        '--no-create-home', '--shell', '/usr/sbin/nologin', NODE_USER)
    user = account(NODE_USER)
    require(user is not None and (user.pw_uid, user.pw_gid, user.pw_dir, user.pw_shell) == (NODE_UID, NODE_UID, '/nonexistent', '/usr/sbin/nologin'), 'service account differs')
    require(not [g.gr_name for g in grp.getgrall() if NODE_USER in g.gr_mem], 'service account has supplementary groups')
    if INSTALL_SHAPE['reboot_recovery']:
        mkdir(RECOVERY_STATE, 0o700, 0, NODE_UID)   # pre-provisioned, empty registry (buildRebootRecoveryPlan)
    mkdir(INPUT_BIN, 0o755)
    copy_pinned(release / 'bin/node-agent', INPUT_BIN / 'node-agent', node_agent_sha, 0o755)
    if data_xfs():
        mkdir(RUNTIME, 0o700)   # the recovery allowed parent; on the lab image RUNTIME is the mount root
    mkdir(WORKSPACE, 0o700)
    for name, sha in FIRECRACKER_PINS.items():
        copy_pinned(FIRECRACKER_DIR / name, RUNTIME / name, sha, 0o555)
    mkdir(INPUT, 0o700)
    write(INPUT / 'server-ca.pem', (ETC / 'server-ca.pem').read_bytes(), 0o644)
    write(INPUT / 'node-ca.pem', (ETC / 'node-ca.pem').read_bytes(), 0o644)
    move_ticket(ticket, INPUT / 'ticket')
    write(INPUT / 'node.json', json.dumps(config, indent=2) + '\n', 0o600)
    write(INPUT / 'preflight.json', json.dumps(installer_config(node_agent_sha), indent=2) + '\n', 0o600)
    write(INPUT / 'runtime-trust.json', json.dumps({'node_id': args.reserved_node_id, 'public_key': public_key}) + '\n', 0o600)
    write(INPUT / 'smoke-profile.json', json.dumps(smoke_profile(root_sha, data_sha, images), indent=2) + '\n', 0o600)
    write(INPUT / 'services.json', json.dumps(services, indent=2) + '\n', 0o600)
    written = json.loads((INPUT / 'services.json').read_text())
    names = ('node.json', 'preflight.json', 'runtime-trust.json', 'smoke-profile.json', 'services.json', 'server-ca.pem', 'node-ca.pem')
    steps, peak = chain_requirements()
    return receipt('node-prepare', {
        'account': {'name': NODE_USER, 'uid': NODE_UID, 'gid': NODE_UID}, 'reserved_node_id': args.reserved_node_id,
        'candidate': CANDIDATE_NAME, 'lab_images': str(images), 'root_sha256': root_sha, 'data_sha256': data_sha,
        'guest_agent_sha256': GUEST_AGENT_SHA, 'node_agent_sha256': node_agent_sha, 'shape_sha256': SHAPE_SHA,
        'relay_project_percent': json.loads((INPUT / 'node.json').read_text())['relay_project_percent'],
        'resource_envelope': written['resource_envelope'], 'resume_retirement_policy': written['resume_retirement_policy'],
        'capacity': written['runtime']['capacity'], 'qualification_reserve': written['runtime']['qualification_reserve'],
        'cp_node_capacity': CP_NODE_CAPACITY, 'cp_project_quota': CP_PROJECT_QUOTA, 'cp_template': CP_TEMPLATE,
        'qualification_fit_mib': {'counted': counted, 'reserve': reserve},
        'chain': [{'actor': a, 'step': s, 'checked_mib': c, 'held_after_mib': h} for a, s, c, h in steps], 'chain_peak_mib': peak,
        'data_dir': str(DATA), 'workspace': str(WORKSPACE), 'data_fs': fs,
        'data_fs_receipt_sha256': None if data_xfs() else digest(STATE / 'data-fs.json'),
        'install_shape': INSTALL_SHAPE, 'reboot_recovery': written.get('reboot_recovery'),
        'inputs': {name: digest(INPUT / name) for name in names}, 'ticket_copied': True, 'ticket_source_removed': str(ticket),
        'ticket_digest_recorded': False, 'enable_service': INSTALL_SHAPE['enable_service'],
        'next': 'vmctl node service-plan --config %s --output %s' % (INPUT / 'services.json', INPUT / 'service-plan.json')})


# ---- plan and apply checks (read-only) -------------------------------------

RECOVERY_ACTION_PREFIX = 'Enable retirement-only recovery'


def forbidden_action_prefixes():
    if INSTALL_SHAPE['reboot_recovery']:
        return tuple(p for p in FORBIDDEN_ACTION_PREFIXES if p != RECOVERY_ACTION_PREFIX)
    return FORBIDDEN_ACTION_PREFIXES


def boot_action():
    """The plan's start action names the boot enablement (internal/serviceinstall/plan.go actions())."""
    return 'Reload systemd, start helper then node; boot enablement=%s.' % ('true' if INSTALL_SHAPE['enable_service'] else 'false')


def actions_with(plan, prefix):
    return sum(1 for a in plan.get('proposed_actions') or [] if isinstance(a, str) and a.startswith(prefix))


def check_plan(plan, mount_id):
    """Every M5 requirement of the written service plan; returns the list of differences."""
    wrong = []
    config = plan.get('config') or {}
    installer = config.get('installer') or {}
    expect = lambda ok, name: ok or wrong.append(name)
    expect(config.get('resource_envelope') is True, 'resource_envelope')
    expect(config.get('resume_retirement_policy') == retirement_policy(), 'resume_retirement_policy')
    expect(config.get('resource_policy') == MEMORY_POLICY, 'resource_policy')
    expect(config.get('runtime') == runtime_config(), 'runtime')
    expect(config.get('managed_ipv4_forwarding') is True and plan.get('forwarding') is not None, 'forwarding')
    if INSTALL_SHAPE['reboot_recovery']:
        recovery = plan.get('reboot_recovery') or {}
        state = recovery.get('state') or {}
        parents = recovery.get('parents') or []
        expect(config.get('reboot_recovery') == reboot_recovery_config(), 'reboot_recovery')
        expect(state.get('path') == str(RECOVERY_STATE) and [p.get('path') for p in parents] == [str(RUNTIME)], 'reboot_recovery plan')
        expect(actions_with(plan, RECOVERY_ACTION_PREFIX) == 1, 'reboot_recovery action')
    else:
        expect('reboot_recovery' not in config and 'reboot_recovery' not in plan, 'reboot_recovery')
    expect('publication' not in config and 'publication' not in plan, 'publication')
    expect(installer.get('data_dir') == str(DATA), 'installer.data_dir')
    expect(installer.get('enable_service', False) is INSTALL_SHAPE['enable_service'], 'installer.enable_service')
    expect(actions_with(plan, boot_action()) == 1, 'boot enablement action')
    expect(plan.get('agent') == {'kind': 'node-agent', 'path': str(INPUT_BIN / 'node-agent'), 'sha256': helper_a()}, 'agent')
    expect(plan.get('automatic_qualification') is True, 'automatic_qualification')
    expect(isinstance(plan.get('runtime_trust'), dict) and isinstance(plan.get('smoke_profile'), dict), 'runtime_trust/smoke_profile pins')
    snapshot = plan.get('snapshot') or {}
    expect(snapshot.get('status') == 'PreflightPassed', 'snapshot.status')
    expect(snapshot.get('data_dir') == str(DATA) and snapshot.get('filesystem') == 'xfs' and snapshot.get('mount_id') == mount_id, 'snapshot data mount')
    actions = plan.get('proposed_actions') or []
    expect(len(actions) >= 2 and actions[-1] == retirement_action(), 'last proposed action')
    expect(len(actions) >= 2 and actions[-2] == ENVELOPE_ACTION, 'envelope action')
    expect(actions.count(ENVELOPE_ACTION) == 1 and actions.count(retirement_action()) == 1, 'action counts')
    expect(not [a for a in actions if a.startswith(forbidden_action_prefixes())], 'unexpected actions')
    expect(SHA.match(plan.get('plan_sha256') or '') is not None, 'plan_sha256')
    return wrong


def plan_review(_args):
    check_host()
    require_pins()
    bind_shape(False)
    fs = verify_data_fs()
    path = INPUT / 'service-plan.json'
    plan = read_json(path, limit=65536)
    wrong = check_plan(plan, fs['mount_id'])
    require(not wrong, 'service plan differs: ' + ','.join(wrong))
    out = {'plan_file': str(path), 'plan_file_sha256': digest(path), 'plan_sha256': plan['plan_sha256'],
           'resource_envelope': True, 'resume_retirement_policy': plan['config']['resume_retirement_policy'],
           'last_proposed_action': plan['proposed_actions'][-1], 'capacity': plan['config']['runtime']['capacity'],
           'qualification_reserve': plan['config']['runtime']['qualification_reserve'], 'data_mount_id': fs['mount_id'],
           'enable_service': INSTALL_SHAPE['enable_service'], 'install_shape': INSTALL_SHAPE,
           'reboot_recovery': plan['config'].get('reboot_recovery'), 'plan_review': 'pass'}
    print(json.dumps(out, sort_keys=True))
    return out


def apply_verify(args):
    check_host()
    require_pins()
    bind_shape(False)
    verify_data_fs()
    expected = retirement_policy()
    plan = read_json(INPUT / 'service-plan.json', limit=65536)
    result = read_json(args.result_file, mode=0o600)
    journal_dir = DATA / 'service-install'
    complete = read_json(journal_dir / 'complete.json', mode=0o600)
    helper = read_json(SERVICES_ETC / 'helper.json', mode=0o600)
    wrong = []
    expect = lambda ok, name: ok or wrong.append(name)
    expect(result.get('status') == 'SplitServicesRunning', 'result.status')
    expect(result.get('plan_sha256') == plan.get('plan_sha256'), 'result.plan_sha256')
    expect(result.get('replayed') is (args.attempt == 'replay'), 'result.replayed')
    expect(result.get('journal_path') == str(journal_dir), 'result.journal_path')
    expect(all((result.get(unit) or {}).get('active_state') == 'active' for unit in ('node', 'helper')), 'result services active')
    boot = 'enabled' if INSTALL_SHAPE['enable_service'] else 'disabled'
    expect(all((result.get(unit) or {}).get('unit_file_state') == boot for unit in ('node', 'helper')), 'result services ' + boot)
    if INSTALL_SHAPE['reboot_recovery']:
        recovery = helper.get('reboot_recovery') or {}
        info = os.lstat(RECOVERY_STATE)
        expect(recovery.get('state_directory') == str(RECOVERY_STATE) and recovery.get('allowed_parents') == [str(RUNTIME)]
               and recovery.get('state_directory_identity') == {'device': info.st_dev, 'inode': info.st_ino}, 'helper.reboot_recovery')
    else:
        expect('reboot_recovery' not in helper, 'helper.reboot_recovery')
    expect(result.get('resume_retirement_policy') == expected, 'result.resume_retirement_policy')
    expect(complete.get('plan_sha256') == plan.get('plan_sha256'), 'complete.plan_sha256')
    expect(complete.get('resume_retirement_policy') == expected, 'complete.resume_retirement_policy')
    expect(helper.get('resume_retirement_policy') == expected, 'helper.resume_retirement_policy')
    expect(helper.get('resource_policy') == MEMORY_POLICY, 'helper.resource_policy (envelope)')
    expect(helper.get('runtime_capacity') == CAPACITY and helper.get('qualification_reserve') == QUALIFICATION_RESERVE, 'helper capacity')
    installed = Path(expected['historical_helper_path'])
    expect(installed.is_file() and not installed.is_symlink() and digest(installed) == helper_a(), 'installed node-agent')
    # Replay recomputes helper.json from the plan with the installed vmctl: it must be release N's.
    expect(digest(CP_BIN / 'vmctl') == RELEASE_PINS['bin/vmctl'], 'installed vmctl is not release N')
    require(not wrong, 'service-apply %s differs: %s' % (args.attempt, ','.join(wrong)))
    out = {'attempt': args.attempt, 'apply_verify': 'pass', 'plan_sha256': plan['plan_sha256'], 'replayed': result['replayed'],
           'resume_retirement_policy': expected, 'complete_sha256': digest(journal_dir / 'complete.json'),
           'helper_json_sha256': digest(SERVICES_ETC / 'helper.json'), 'vmctl_sha256': RELEASE_PINS['bin/vmctl'],
           'install_shape': INSTALL_SHAPE, 'unit_file_state': boot}
    print(json.dumps(out, sort_keys=True))
    return out


def gate(args):
    """Read-only, run by node-plan.sh and node-apply.sh before their first vmctl call.

    plan-review and apply-verify check the pins only after vmctl has written the plan
    or applied it, and the payloads use G3's paths (/opt/agents-cloud/bin/vmctl,
    /etc/agents-cloud-input). Without this gate an M5 vmctl and plan left on lab02
    could be planned or applied under this tool while its pins are unfilled."""
    check_host()
    require_pins()
    bind_shape(False)
    require(exists(STATE / 'node-prepare.json'), 'node-prepare has not completed')
    vmctl = CP_BIN / 'vmctl'
    require(vmctl.is_file() and not vmctl.is_symlink() and digest(vmctl) == RELEASE_PINS['bin/vmctl'],
            'installed vmctl differs from release N')
    if args.before == 'apply':
        plan_review(args)
    out = {'gate': 'pass', 'before': args.before, 'install_shape': INSTALL_SHAPE, 'vmctl_sha256': RELEASE_PINS['bin/vmctl']}
    print(json.dumps(out, sort_keys=True))
    return out


# ---- preflight -----------------------------------------------------------

def preflight_fit():
    try:
        counted, reserve, fits = qualification_fit()
    except OSError:
        return None
    return {'counted': counted, 'reserve': reserve, 'fits': fits}


def preflight_persistence():
    try:
        return fstab_persistent()
    except (Refused, OSError) as error:
        return {'refused': str(error)}


def preflight(_args):
    check_host()
    image = lab_image_mib() << 20
    try:
        image_fs = shared_fs()
        stats = os.statvfs(SHARED)
        free = stats.f_bavail * stats.f_frsize
    except Refused as error:
        image_fs, free = {'refused': str(error)}, None
    out = {'boot_id': boot_id(), 'port_free': port_free(PORT), 'pins_missing': missing_pins(),
           'paths_present': sorted(str(p) for p in CP_PATHS + NODE_PATHS + ROUTE_PATHS + LAB_PATHS + (STATE, RECOVERY_STATE) if exists(p)),
           'data_mounts': mounts_at(DATA),
           'accounts_present': sorted(n for n in (CP_USER, NODE_USER, FWD_USER) if account(n)),
           'uid_gid_61002_used': uid_used(NODE_UID) or gid_used(NODE_UID),
           'run_gid_61002': sorted(str(p) for p in Path('/run').iterdir() if p.lstat().st_gid == NODE_UID),
           'ssh': run('systemctl', 'is-active', 'ssh.socket', 'ssh.service', check=False).stdout.split(),
           'postgresql': run('systemctl', 'is-active', 'postgresql@16-main.service', check=False).stdout.strip(),
           'lab_tools': {name: bool(shutil.which(name)) for name in LAB_TOOLS},
           'image_filesystem': image_fs, 'data_xfs_free_bytes': free, 'lab_image_path': str(LAB_IMAGE), 'lab_image_bytes': image,
           'host_free_floor_bytes': HOST_FREE_FLOOR_MIB << 20,
           'lab_image_fits': free is not None and free >= image + (HOST_FREE_FLOOR_MIB << 20),
           'install_shape': INSTALL_SHAPE, 'shape_recorded': exists(STATE / 'shape.json'),
           'data_xfs_persistence': preflight_persistence(), 'recovery_state_present': exists(RECOVERY_STATE),
           'data_xfs_need_bytes': (data_free_need_mib() + HOST_FREE_FLOOR_MIB) << 20,
           'data_xfs_fits': free is not None and free >= (data_free_need_mib() + HOST_FREE_FLOOR_MIB) << 20,
           'chain_peak_mib': chain_requirements()[1], 'data_fs_need_mib': data_fs_need_mib(),
           'shape_sha256': SHAPE_SHA, 'qualification_fit_mib': preflight_fit(),
           'state_present': exists(STATE),
           'mem_available_kib': int(next(l.split()[1] for l in Path('/proc/meminfo').read_text().splitlines() if l.startswith('MemAvailable:'))),
           'ip_forward': Path('/proc/sys/net/ipv4/ip_forward').read_text().strip()}
    print(json.dumps(out, sort_keys=True))
    return out


apply_shape(M5_SHAPE)   # module default: G3's paths (main() re-binds from the flags)
READ_ONLY = ('preflight', 'upgrade-check', 'plan-review', 'gate', 'apply-verify')
MIN_PYTHON = (3, 11)


def main(argv=None):
    if sys.version_info < MIN_PYTHON:
        # hashlib.file_digest: without it a step could fail after its first host change.
        print(json.dumps({'refused': 'Python %d.%d or later required (lab02: python3 = 3.12)' % MIN_PYTHON}), file=sys.stderr)
        return 2
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    # H-N2 (1)-(3); each default is G3's (M5) behaviour. Given before the subcommand.
    parser.add_argument('--enable-service', action='store_true', help='H-N2 (1): enable node and helper at boot')
    parser.add_argument('--data-shape', choices=DATA_SHAPES, default='lab-image', help='H-N2 (2)')
    parser.add_argument('--reboot-recovery', action='store_true', help='H-N2 (3): reboot_recovery in the service-install config')
    sub = parser.add_subparsers(dest='command', required=True)
    sub.add_parser('preflight').set_defaults(func=preflight)
    sub.add_parser('data-fs').set_defaults(func=data_fs)
    p = sub.add_parser('route-account')
    p.add_argument('--public-key-file', required=True)
    p.set_defaults(func=route_account)
    sub.add_parser('cp-prepare').set_defaults(func=cp_prepare)
    sub.add_parser('upgrade-check').set_defaults(func=upgrade_check)
    p = sub.add_parser('cp-start')
    p.add_argument('--ttl', default='15m', choices=('15m', '30m', '60m'))
    p.set_defaults(func=cp_start)
    p = sub.add_parser('node-prepare')
    for name in ('reserved-node-id', 'ticket-file'):
        p.add_argument('--' + name, required=True)
    p.set_defaults(func=node_prepare)
    sub.add_parser('plan-review').set_defaults(func=plan_review)
    p = sub.add_parser('gate')
    p.add_argument('--before', required=True, choices=('plan', 'apply'))
    p.set_defaults(func=gate)
    p = sub.add_parser('apply-verify')
    p.add_argument('--attempt', required=True, choices=('apply', 'replay'))
    p.add_argument('--result-file', required=True)
    p.set_defaults(func=apply_verify)
    args = parser.parse_args(argv)
    _journal['command'] = None if args.command in READ_ONLY else args.command
    try:
        apply_shape(shape_from(args.enable_service, args.data_shape, args.reboot_recovery))
        args.func(args)
    except Refused as error:
        print(json.dumps({'refused': str(error), 'command': args.command}), file=sys.stderr)
        return 2
    except Exception as error:  # uncertain partial state: no traceback, see the journal
        print(json.dumps({'failed': type(error).__name__, 'detail': str(error)[:300], 'command': args.command,
                          'journal': str(STATE / 'journal.jsonl')}), file=sys.stderr)
        return 3
    finally:
        _journal['command'] = None
    return 0


if __name__ == '__main__':
    sys.exit(main())
