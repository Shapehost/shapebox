#!/usr/bin/env python3
"""Read-only d03 absence evidence for failed-witness retirement. Grants no authority.

observe      Root on lab02. Writes one raw observation, exclusively and 0600.
             Its exact bytes are what absence.observation_sha256 binds.
operator     Operator machine. Compares a fresh parent observation with the
             pinned post-teardown baseline and checks the original operator
             supervisor/controller PIDs are absent.
observation  Local only. Re-derives the planner's exact absence object from the
             two retained observations, adds the CP acceptance, and writes the
             collector's observation.json.

No mode starts, stops or changes anything. Nothing reads or prints credential
bytes, a DSN, a ticket or a journal MAC. Account databases are read for names
and IDs only; no line content is retained.
"""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

sys.dont_write_bytecode = True  # the staged package must stay byte-identical to its manifest
import plan_network_d03_retirement as profile
from plan_network_d03_retirement import receipt_time
from plan_failed_network_witness_retirement import digest, hexvalue, private_input, require
from network_endpoint_rotation import strict
from network_endpoint_transition import json_bytes, write_new, protected_package_path

SCOPE = 'failed_d03_lab02_absence_observation'
OPERATOR_SCOPE = 'failed_d03_operator_parent_observation'
CP_SCOPE = 'failed_d03_cp_readonly_observation'
HOSTNAME = 'agents-cloud-m0-02'
INSTALLATION_PLAN_SHA256 = 'beec032c9904fa145dcdfff601106a72795b3f26582989ac5e13163dcd82b735'
CONTROLLER_QGA_PID = 4268
OPERATOR_PIDS = (48179, 48189)
HELPER_PID = 19789
VMM_PIDS = (4462, 17967)
PARENT_VM = '7d884427-4524-4109-a73b-fc847229a72d'

SERVICE_NAME = 'agents-cloud'
SERVICE_ID = 61002
RUNTIME_IDS = range(200000, 200100)

# The same fixed identities as internal/d03teardown/spec.go.
RUN_ID = 'service-split-3577d3e36f91'
STAGE = '/opt/agents-cloud-lab/recovery-a0432516-20261117'
UNIT_DIR = '/etc/systemd/system'
WANTS_DIR = UNIT_DIR + '/multi-user.target.wants'
NODE_UNIT = 'agents-cloud-node.service'
HELPER_UNIT = 'agents-cloud-helper.service'
NETWORK_UNIT = 'agents-cloud-network.service'
CP_UNIT = 'ac-d03-recovery-cp-a0432516.service'
UNITS = (NODE_UNIT, HELPER_UNIT, NETWORK_UNIT, CP_UNIT)
CONFIG_ROOT = '/etc/agents-cloud-services'
RELEASE_ROOT = '/opt/agents-cloud-services'
DATA_ROOT = '/var/lib/agents-cloud'
WORK_DIR = '/opt/agents-cloud-lab/' + RUN_ID
MOUNT_TARGET = '/var/lib/agents-cloud-node'
NODE_STATE = DATA_ROOT + '/service-agent'
INSTALL_JOURNAL = DATA_ROOT + '/service-install'
NETWORK_JOURNAL = DATA_ROOT + '/service-network'
MANAGED_RUN = DATA_ROOT + '/runs/managed-' + RUN_ID
HELPER_RUNTIME_DIR = '/run/agents-cloud-helper'
# All 13 teardown allowlist sources, in allowlist order.
SOURCES = (WANTS_DIR + '/' + NODE_UNIT, WANTS_DIR + '/' + HELPER_UNIT, UNIT_DIR + '/' + NODE_UNIT,
           UNIT_DIR + '/' + HELPER_UNIT, UNIT_DIR + '/' + NETWORK_UNIT, CONFIG_ROOT, RELEASE_ROOT,
           WORK_DIR, MOUNT_TARGET, NODE_STATE, INSTALL_JOURNAL, NETWORK_JOURNAL, MANAGED_RUN)
# Teardown archive anchors: root-only containers of the archived installation.
ANCHORS = ('/etc/.agents-cloud-recovery-d03d', '/opt/.agents-cloud-recovery-d03d',
           '/var/lib/.agents-cloud-recovery-d03d', DATA_ROOT + '/.recovery-d03d')
OWNED_CGROUPS = ('/system.slice/' + HELPER_UNIT, '/system.slice/' + NODE_UNIT, '/system.slice/' + NETWORK_UNIT,
                 '/system.slice/' + CP_UNIT, '/agents-cloud-m0', '/agents-cloud-helper-smoke', '/agents-cloud-helper-persistent')
OWNED_TEXT = (RELEASE_ROOT + '/', CONFIG_ROOT, NODE_STATE, INSTALL_JOURNAL, NETWORK_JOURNAL, MOUNT_TARGET, MANAGED_RUN, WORK_DIR, RUN_ID)
OWNED_EXE_NAMES = ('node-agent', 'vmctl', 'control-plane')
VMM_EXE_PREFIXES = ('firecracker', 'jailer')
EXE_ROOTS = (RELEASE_ROOT + '/', STAGE + '/bin/', WORK_DIR + '/')
UNIT_TREES = ('/etc/systemd', '/run/systemd', '/usr/lib/systemd', '/lib/systemd', '/usr/local/lib/systemd')
ACCOUNT_FILES = ('/etc/passwd', '/etc/group', '/etc/shadow', '/etc/gshadow', '/etc/subuid', '/etc/subgid')
REQUIRED_ACCOUNT_FILES = ACCOUNT_FILES[:4]  # a missing core database is doubt, not absence
NAMESPACES = ('mnt', 'pid', 'net', 'cgroup', 'user')
FORWARDING = ('/proc/sys/net/ipv4/ip_forward', '/proc/sys/net/ipv4/conf/all/forwarding',
              '/proc/sys/net/ipv4/conf/default/forwarding', '/proc/sys/net/ipv6/conf/all/forwarding')
LINKS = ['enp1s0', 'lo']
SCAN_PRUNE = ('/proc', '/sys')
NOT_FOUND = dict(LoadState='not-found', ActiveState='inactive', SubState='dead', MainPID='0', FragmentPath='', DropInPaths='')
SHOW = ','.join(sorted(NOT_FOUND))
MAX_SCAN = 5000000
MAX_LISTED = 256
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'}

DERIVED = ('controller_exited', 'all_owned_lineages_absent', 'owned_cgroups_absent', 'owned_namespaces_absent',
           'services_absent', 'install_paths_absent', 'account_absent', 'forwarding_removed')
RAW_FIELDS = {'version', 'scope', 'observed_at', 'completed_at', 'hostname', 'vm_uuid', 'vm_boot_id', 'processes', 'cgroups',
              'namespaces', 'services', 'install_paths', 'account', 'filesystem_61002', 'forwarding',
              'residual_dangling_gid_paths', 'derived'}
OPERATOR_FIELDS = {'version', 'scope', 'observed_at', 'parent_baseline_sha256', 'parent_observation_sha256',
                   'parent_observed_at', 'parent_baseline_preserved', 'operator_pids_absent'}
CP_ACCEPTANCE = {'observation_sha256', 'cleanup_operation_id', 'cleanup_sha256', 'peer_delete_operation_id', 'peer_delete_sha256',
                 'primary_deleted', 'peer_deleted', 'remaining_machine_holds', 'remaining_checkpoint_holds'}
assert set(DERIVED) | {'parent_baseline_preserved'} == profile.ABSENCE


def utc(value): return value.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')
def under(path, root): return path == root or path.startswith(root + '/')


class Host:
    """Read-only accessors. Tests substitute a temporary root and canned commands."""
    def __init__(self, root=Path('/')): self.root = Path(root)
    def path(self, value): return self.root / value.lstrip('/')
    def lexists(self, value): return os.path.lexists(self.path(value))
    def lstat(self, value): return os.lstat(self.path(value))
    def listdir(self, value): return sorted(os.listdir(self.path(value)))
    def readlink(self, value): return os.readlink(self.path(value))
    def self_pid(self): return os.getpid()

    def read(self, value, limit=1 << 20):
        fd = os.open(self.path(value), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, 'O_CLOEXEC', 0))
        try:
            require(stat.S_ISREG(os.fstat(fd).st_mode))
            chunks = []; size = 0
            while True:
                part = os.read(fd, 65536)
                if not part: break
                size += len(part); require(size <= limit); chunks.append(part)
            return b''.join(chunks)
        finally: os.close(fd)

    def command(self, *args):
        done = subprocess.run(list(args), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              timeout=60, env=ENV, check=False)
        require(done.returncode == 0 and len(done.stdout) <= 4 << 20)
        return done.stdout.decode()

    def resolves(self):
        import grp
        import pwd
        def found(lookup, key):
            try: lookup(key); return True
            except KeyError: return False
        return dict(user_name=found(pwd.getpwnam, SERVICE_NAME), user_id=found(pwd.getpwuid, SERVICE_ID),
                    group_name=found(grp.getgrnam, SERVICE_NAME), group_id=found(grp.getgrgid, SERVICE_ID))


def text(host, value, limit=4096): return host.read(value, limit).decode().strip()


def same_namespaces(host):
    """The observer must see the host as PID 1 does: a private mount, PID,
    network, cgroup or user namespace would hide paths, processes or cgroups."""
    for ns in NAMESPACES:
        require(host.readlink('/proc/self/ns/' + ns) == host.readlink('/proc/1/ns/' + ns))


def identity(host):
    return dict(hostname=text(host, '/proc/sys/kernel/hostname'), vm_uuid=text(host, '/sys/class/dmi/id/product_uuid').lower(),
                vm_boot_id=text(host, '/proc/sys/kernel/random/boot_id'))


def status_fields(raw):
    values = {}
    for line in raw.decode('utf-8', 'replace').splitlines():
        key, _, value = line.partition(':'); values[key] = value.split()
    return [int(x) for x in values['Uid']], [int(x) for x in values['Gid']], [int(x) for x in values.get('Groups', [])], int(values['PPid'][0])


def process_evidence(host):
    rows = {}
    for name in host.listdir('/proc'):
        if not name.isdigit(): continue
        base = '/proc/' + name
        try:
            uids, gids, groups, ppid = status_fields(host.read(base + '/status'))
            exes = set(); cgroups = set(); uids = set(uids); gids = set(gids + groups)
            # Every thread: credentials are per task, and a zombie leader hides
            # the executable that its live threads still run.
            for task in [name] + [t for t in host.listdir(base + '/task') if t != name]:
                prefix = base if task == name else base + '/task/' + task
                try:
                    if task != name:
                        t_uids, t_gids, t_groups, _ = status_fields(host.read(prefix + '/status'))
                        uids.update(t_uids); gids.update(t_gids + t_groups)
                    try: exes.add(host.readlink(prefix + '/exe'))
                    except FileNotFoundError: pass  # kernel thread, zombie or exiting task
                    for line in host.read(prefix + '/cgroup').decode('utf-8', 'replace').splitlines():
                        if line.startswith('0::'): cgroups.add(line[3:])
                except (FileNotFoundError, ProcessLookupError):
                    if task == name: raise
            cmdline = host.read(base + '/cmdline').split(b'\0')
        except (FileNotFoundError, ProcessLookupError):
            continue  # exited during the scan
        rows[int(name)] = dict(uids=sorted(uids), gids=sorted(gids), ppid=ppid, exes=sorted(exes), cmdline=cmdline, cgroups=sorted(cgroups))
    require(len(rows) > 0)
    self_pid = host.self_pid(); excluded = set(); pid = self_pid
    while pid in rows and pid > 1 and pid not in excluded:
        excluded.add(pid); pid = rows[pid]['ppid']
    flagged = []
    for pid in sorted(rows):
        row = rows[pid]; reasons = []
        ids = row['uids'] + row['gids']
        if SERVICE_ID in ids: reasons.append('service_id')
        if any(i in RUNTIME_IDS for i in ids): reasons.append('runtime_id')
        for exe in row['exes']:
            exe = exe[:-len(' (deleted)')] if exe.endswith(' (deleted)') else exe
            base = exe.rsplit('/', 1)[-1]
            if exe and base.startswith(VMM_EXE_PREFIXES): reasons.append('vmm_executable')
            if exe and base in OWNED_EXE_NAMES: reasons.append('owned_executable')
            if any(exe.startswith(root) for root in EXE_ROOTS): reasons.append('installation_executable')
        if any(under(cgroup, cg) for cgroup in row['cgroups'] for cg in OWNED_CGROUPS): reasons.append('owned_cgroup')
        reasons = sorted(set(reasons))
        joined = b'\0'.join(row['cmdline']).decode('utf-8', 'replace')
        if pid not in excluded and any(s in joined for s in OWNED_TEXT): reasons.append('installation_cmdline')
        # Command lines are never retained: they can carry operator arguments.
        if reasons: flagged.append(dict(pid=pid, reasons=reasons, uids=row['uids'], gids=row['gids'], exes=row['exes'], cgroups=row['cgroups']))
    # /proc/<n> also resolves a thread ID that readdir does not list: any
    # existing process or thread with a pinned number counts as present.
    named = {str(p): p in rows or host.lexists('/proc/' + str(p)) for p in (CONTROLLER_QGA_PID, HELPER_PID) + VMM_PIDS}
    return dict(scanned=len(rows), named_pids_present=named, flagged=flagged[:MAX_LISTED], flagged_count=len(flagged),
                service_id_count=sum('service_id' in row['reasons'] for row in flagged), observer_and_ancestors=sorted(excluded))


def cgroup_evidence(host):
    require(host.lexists('/sys/fs/cgroup/cgroup.controllers'))  # unified hierarchy only
    owned = [cg for cg in OWNED_CGROUPS if host.lexists('/sys/fs/cgroup' + cg)]
    vmm = []; owned_by_id = []; stack = ['/sys/fs/cgroup']; seen = 0
    while stack:
        directory = stack.pop()
        for name in host.listdir(directory):
            path = directory + '/' + name
            try: info = host.lstat(path)
            except FileNotFoundError: continue
            if not stat.S_ISDIR(info.st_mode): continue
            seen += 1; require(seen <= 100000)
            if any(x in name for x in VMM_EXE_PREFIXES): vmm.append(path[len('/sys/fs/cgroup'):])
            # /sys is outside the filesystem walk: a cgroup delegated to the
            # service or a jailed runtime ID is an owned cgroup.
            if any(i == SERVICE_ID or i in RUNTIME_IDS for i in (info.st_uid, info.st_gid)): owned_by_id.append(path[len('/sys/fs/cgroup'):])
            stack.append(path)
    return dict(owned_present=owned, vmm_named=sorted(vmm)[:MAX_LISTED], vmm_named_count=len(vmm),
                owned_by_id=sorted(owned_by_id)[:MAX_LISTED], owned_by_id_count=len(owned_by_id), directories=seen)


def unit_evidence(host):
    show = {}
    for unit in UNITS:
        values = {}
        for line in host.command('/usr/bin/systemctl', 'show', unit, '--no-pager', '--property=' + SHOW).splitlines():
            key, sep, value = line.partition('=')
            if sep: values[key] = value
        show[unit] = {k: values.get(k) for k in sorted(NOT_FOUND)}
    names = set(UNITS) | {u + '.d' for u in UNITS}; found = []; seen = 0
    for tree in UNIT_TREES:
        if not host.lexists(tree): continue
        stack = [(tree, 0)]
        while stack:
            directory, depth = stack.pop()
            try: names_here = host.listdir(directory)
            except FileNotFoundError: continue  # removed during the scan: not present
            for name in names_here:
                path = directory + '/' + name
                try:
                    info = host.lstat(path)
                    target = host.readlink(path) if stat.S_ISLNK(info.st_mode) else ''
                except FileNotFoundError: continue
                seen += 1; require(seen <= 200000)
                if name in names or target.rsplit('/', 1)[-1] in names: found.append(path)
                if stat.S_ISDIR(info.st_mode) and depth < 6: stack.append((path, depth + 1))
    return dict(show=show, unit_paths=sorted(found)[:MAX_LISTED], unit_paths_count=len(found))


def mount_points(host):
    points = []
    for line in host.read('/proc/self/mountinfo', 4 << 20).decode('utf-8', 'replace').splitlines():
        fields = line.split(' ')
        if len(fields) > 4:
            points.append(fields[4].encode('latin-1', 'replace').decode('unicode_escape'))
    return points


def install_evidence(host):
    watched = SOURCES + (HELPER_RUNTIME_DIR,) + ANCHORS
    mounts = sorted({m for m in mount_points(host) if any(under(m, w) for w in watched)})
    return dict(present=[p for p in SOURCES + (HELPER_RUNTIME_DIR,) if host.lexists(p)], mounts=mounts)


def account_line(path, f):
    reasons = []
    if f[0] == SERVICE_NAME: reasons.append('name')
    if path == '/etc/passwd' and len(f) >= 4:
        if f[2] == str(SERVICE_ID): reasons.append('uid')
        if f[3] == str(SERVICE_ID): reasons.append('gid')
    if path == '/etc/group' and len(f) >= 4:
        if f[2] == str(SERVICE_ID): reasons.append('gid')
        if SERVICE_NAME in f[3].split(','): reasons.append('member')
    if path == '/etc/gshadow' and len(f) >= 4:
        if SERVICE_NAME in f[2].split(',') or SERVICE_NAME in f[3].split(','): reasons.append('member')
    if path in ('/etc/subuid', '/etc/subgid') and f[0] == str(SERVICE_ID): reasons.append('owner_id')
    return reasons


def account_evidence(host):
    files = {}; matches = []
    for path in ACCOUNT_FILES:
        files[path] = host.lexists(path)
        if not files[path]: continue
        for number, line in enumerate(host.read(path, 16 << 20).decode('utf-8', 'replace').splitlines(), 1):
            reasons = account_line(path, line.split(':'))
            # Only file, line number and reason are kept: never hashes or fields.
            if reasons: matches.append(dict(file=path, line=number, reasons=reasons))
    return dict(files_present=files, matches=matches[:MAX_LISTED], match_count=len(matches), resolves=host.resolves())


def kind(mode):
    for test, name in ((stat.S_ISDIR, 'dir'), (stat.S_ISREG, 'file'), (stat.S_ISLNK, 'symlink'), (stat.S_ISSOCK, 'socket'),
                       (stat.S_ISFIFO, 'fifo'), (stat.S_ISCHR, 'char'), (stat.S_ISBLK, 'block')):
        if test(mode): return name
    return 'other'


def filesystem_evidence(host):
    """Every lstat-visible path carrying UID or GID 61002, except /proc, /sys and
    the contents of the four root-only teardown anchors (the reviewed archive)."""
    anchors = {}
    for anchor in ANCHORS:
        if host.lexists(anchor):
            info = host.lstat(anchor)
            anchors[anchor] = dict(kind=kind(info.st_mode), uid=info.st_uid, gid=info.st_gid, mode=stat.S_IMODE(info.st_mode))
        else: anchors[anchor] = None
    residual = []; violations = []; unreadable = []; scanned = 0; stack = ['/']
    while stack:
        directory = stack.pop()
        try: names = host.listdir(directory)
        except (FileNotFoundError, NotADirectoryError): continue
        except OSError: unreadable.append(directory); continue
        for name in names:
            path = (directory.rstrip('/') + '/' + name)
            if path in SCAN_PRUNE: continue
            try: info = host.lstat(path)
            except FileNotFoundError: continue
            except OSError: unreadable.append(path); continue
            scanned += 1; require(scanned <= MAX_SCAN)
            if SERVICE_ID in (info.st_uid, info.st_gid):
                mode = stat.S_IMODE(info.st_mode)
                entry = dict(path=path, kind=kind(info.st_mode), uid=info.st_uid, gid=info.st_gid, mode=mode)
                setgid = stat.S_ISREG(info.st_mode) and info.st_mode & stat.S_ISGID
                # Coordinator decision: a root-owned entry that merely carries the
                # dangling GID is residue, listed explicitly; it does not fail
                # account_absent. Any other 61002 owner, or a setgid-61002 file, does.
                (residual if info.st_uid == 0 and info.st_gid == SERVICE_ID and not setgid else violations).append(entry)
            if stat.S_ISDIR(info.st_mode) and path not in ANCHORS: stack.append(path)
    key = lambda e: e['path']
    return dict(scanned=scanned, pruned=list(SCAN_PRUNE) + list(ANCHORS), anchors=anchors,
                residual=sorted(residual, key=key)[:MAX_LISTED], residual_count=len(residual),
                violations=sorted(violations, key=key)[:MAX_LISTED], violation_count=len(violations), unreadable=sorted(unreadable)[:MAX_LISTED])


def forwarding_evidence(host):
    sysctl = {p: text(host, p) for p in FORWARDING}
    nft = sum(1 for line in host.command('/usr/sbin/nft', 'list', 'ruleset').splitlines() if line.strip())
    rules = {}
    for binary in ('/usr/sbin/iptables-save', '/usr/sbin/ip6tables-save'):
        rules[binary] = sum(1 for line in host.command(binary).splitlines() if line.startswith('-A ')) if host.lexists(binary) else None
    return dict(sysctl=sysctl, nftables_lines=nft, appended_rules=rules)


def derive(raw):
    """The eight lab02 absence booleans. Pure: recomputed by the observation mode."""
    p, c, n, s, i, a, f, w = (raw[k] for k in ('processes', 'cgroups', 'namespaces', 'services', 'install_paths', 'account', 'filesystem_61002', 'forwarding'))
    anchors_closed = all(v is None or (v['kind'] == 'dir' and v['uid'] == 0 and v['gid'] == 0 and v['mode'] == 0o700) for v in f['anchors'].values())
    return dict(
        controller_exited=p['named_pids_present'][str(CONTROLLER_QGA_PID)] is False,
        all_owned_lineages_absent=not any(p['named_pids_present'][str(x)] for x in (HELPER_PID,) + VMM_PIDS) and p['flagged_count'] == 0,
        owned_cgroups_absent=c['owned_present'] == [] and c['vmm_named_count'] == 0 and c['owned_by_id_count'] == 0,
        owned_namespaces_absent=n['netns_entries'] == [] and n['links'] == LINKS,
        services_absent=all(s['show'][u] == NOT_FOUND for u in UNITS) and s['unit_paths_count'] == 0,
        install_paths_absent=i['present'] == [] and i['mounts'] == [],
        account_absent=(a['match_count'] == 0 and not any(a['resolves'].values()) and p['service_id_count'] == 0
                        and all(a['files_present'][x] is True for x in REQUIRED_ACCOUNT_FILES)
                        and f['violation_count'] == 0 and f['unreadable'] == [] and anchors_closed
                        and f['residual_count'] <= MAX_LISTED),
        forwarding_removed=(all(v == '0' for v in w['sysctl'].values()) and w['nftables_lines'] == 0
                            and all(v in (0, None) for v in w['appended_rules'].values())))


def observe(host, now=None):
    started = now or datetime.now(timezone.utc)
    same_namespaces(host)
    ident = identity(host)
    require(ident == dict(hostname=HOSTNAME, vm_uuid=profile.VM, vm_boot_id=profile.BOOT))
    raw = dict(version=1, scope=SCOPE, observed_at=utc(started), **ident,
               processes=process_evidence(host), cgroups=cgroup_evidence(host),
               namespaces=dict(netns_entries=host.listdir('/run/netns') if host.lexists('/run/netns') else [],
                               links=host.listdir('/sys/class/net')),
               services=unit_evidence(host), install_paths=install_evidence(host), account=account_evidence(host),
               filesystem_61002=filesystem_evidence(host), forwarding=forwarding_evidence(host))
    raw['residual_dangling_gid_paths'] = [e['path'] for e in raw['filesystem_61002']['residual']]
    require(identity(host) == ident)  # same boot for the whole observation
    same_namespaces(host)
    raw['completed_at'] = utc(datetime.now(timezone.utc) if now is None else now)
    raw['derived'] = derive(raw)
    return raw


def validate_observation(raw):
    require(type(raw) is dict and set(raw) == RAW_FIELDS)
    require(type(raw['version']) is int and raw['version'] == 1 and raw['scope'] == SCOPE)
    require(raw['hostname'] == HOSTNAME and raw['vm_uuid'] == profile.VM and raw['vm_boot_id'] == profile.BOOT)
    try:
        derived = derive(raw)
        residual = [e['path'] for e in raw['filesystem_61002']['residual']]
    except (KeyError, TypeError, AttributeError, IndexError):
        raise ValueError('Absence observation is incomplete') from None
    require(raw['derived'] == derived and set(derived) == set(DERIVED) and all(type(v) is bool for v in derived.values()))
    require(raw['residual_dangling_gid_paths'] == residual and all(type(x) is str for x in residual))
    receipt_time(raw['observed_at']); receipt_time(raw['completed_at'])
    return raw


def parent_document(raw):
    p = strict(raw)
    require(type(p) is dict and set(p) == {'observed_at', 'containers', 'services', 'firewall_sha256', 'firewall_normalization', 'vm_uuid'})
    require(p['vm_uuid'] == PARENT_VM and hexvalue(p['firewall_sha256'], 64))
    require(type(p['firewall_normalization']) is str and p['firewall_normalization'] != '')
    for key, nonempty in (('containers', False), ('services', True)):
        v = p[key]; require(type(v) is list and all(type(x) is str for x in v) and v == sorted(v) and (v or not nonempty))
    receipt_time(p['observed_at'])
    return p


def pid_absent(pid):
    try: os.kill(pid, 0)
    except ProcessLookupError: return True
    except PermissionError: return False
    return False


def operator_observation(baseline_raw, baseline_sha256, fresh_raw, now=None, absent=pid_absent):
    """Mirror of `lab-d03-teardown parent-compare` plus the operator PID check."""
    now = now or datetime.now(timezone.utc)
    require(hexvalue(baseline_sha256, 64) and digest(baseline_raw) == baseline_sha256)
    before, after = parent_document(baseline_raw), parent_document(fresh_raw)
    require(receipt_time(after['observed_at']) > receipt_time(before['observed_at']))
    preserved = {k: v for k, v in before.items() if k != 'observed_at'} == {k: v for k, v in after.items() if k != 'observed_at'}
    return dict(version=1, scope=OPERATOR_SCOPE, observed_at=utc(now), parent_baseline_sha256=baseline_sha256,
                parent_observation_sha256=digest(fresh_raw), parent_observed_at=after['observed_at'],
                parent_baseline_preserved=preserved, operator_pids_absent={str(p): absent(p) for p in OPERATOR_PIDS})


def validate_operator(o):
    require(type(o) is dict and set(o) == OPERATOR_FIELDS and type(o['version']) is int and o['version'] == 1 and o['scope'] == OPERATOR_SCOPE)
    require(hexvalue(o['parent_baseline_sha256'], 64) and hexvalue(o['parent_observation_sha256'], 64))
    require(type(o['parent_baseline_preserved']) is bool and type(o['operator_pids_absent']) is dict)
    require(set(o['operator_pids_absent']) == {str(p) for p in OPERATOR_PIDS} and all(type(v) is bool for v in o['operator_pids_absent'].values()))
    return o


def compose(report_raw, absence_raw, operator_raw, cp_observation_raw, cp_acceptance_raw, now=None):
    """Exact collector observation.json. Refuses unless every absence field holds."""
    now = now or datetime.now(timezone.utc)
    require(digest(report_raw) == profile.REPORT_SHA)
    report = strict(report_raw); require(report['plan_sha256'] == INSTALLATION_PLAN_SHA256)
    raw = validate_observation(strict(absence_raw))
    operator = validate_operator(strict(operator_raw))
    cp = strict(cp_observation_raw)
    require(type(cp) is dict and type(cp.get('version')) is int and cp['version'] == 1 and cp.get('scope') == CP_SCOPE)
    acceptance = strict(cp_acceptance_raw)
    require(type(acceptance) is dict and set(acceptance) == CP_ACCEPTANCE and acceptance['observation_sha256'] == digest(cp_observation_raw))
    # Defence in depth: the bound snapshot itself names the accepted chain and holds no reservation.
    try:
        require(cp['transaction_read_only'] == 'on' and cp['transaction_isolation'] == 'repeatable read')
        require(cp['cleanup']['operation_id'] == acceptance['cleanup_operation_id'])
        require(cp['peer_deletion']['operation_id'] == acceptance['peer_delete_operation_id'] and cp['peer_deletion']['receipt_sha256'] == acceptance['peer_delete_sha256'])
        require(type(cp['unreleased_machine_reservations']) is int and cp['unreleased_machine_reservations'] == 0)
        require(type(cp['unreleased_checkpoint_reservations']) is int and cp['unreleased_checkpoint_reservations'] == 0)
        require(type(cp['machines']) is list and len(cp['machines']) == 2 and all(m['desired_state'] == m['observed_state'] == 'deleted' for m in cp['machines']))
    except (KeyError, TypeError):
        raise ValueError('CP observation is incomplete') from None
    times = [receipt_time(v)[0] for v in (raw['observed_at'], operator['observed_at'], operator['parent_observed_at'], cp['observed_at'])]
    require(all(-30 <= (now - t).total_seconds() <= 300 for t in times))
    derived = dict(raw['derived'])
    derived['controller_exited'] = derived['controller_exited'] and all(operator['operator_pids_absent'].values())
    absence = dict(derived, parent_baseline_preserved=operator['parent_baseline_preserved'],
                   observation_sha256=digest(absence_raw), installation_plan_sha256=INSTALLATION_PLAN_SHA256,
                   controller_qga_pid=CONTROLLER_QGA_PID)
    require(set(absence) == profile.ABSENCE | {'observation_sha256', 'installation_plan_sha256', 'controller_qga_pid'})
    false = sorted(k for k in profile.ABSENCE if absence[k] is not True)
    if false: raise AbsenceNotEstablished(false)
    return dict(observed_at=utc(min(times)), vm_uuid=raw['vm_uuid'], vm_boot_id=raw['vm_boot_id'], cp_acceptance=acceptance, absence=absence)


class AbsenceNotEstablished(ValueError):
    def __init__(self, fields): super().__init__('Absence not established'); self.fields = fields


def is_root(): return os.geteuid() == 0 and sys.platform.startswith('linux')


def output_path(value):
    path = Path(value); require(path.is_absolute())
    protected_package_path(path.parent, os.geteuid())
    require(not os.path.lexists(path))
    return path


def main(argv=None, host=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    modes = parser.add_subparsers(dest='mode', required=True)
    o = modes.add_parser('observe'); o.add_argument('--output', required=True)
    p = modes.add_parser('operator')
    for name in ('parent-baseline', 'parent-observation', 'output'): p.add_argument('--' + name, required=True)
    p.add_argument('--parent-baseline-sha256', required=True)
    c = modes.add_parser('observation')
    for name in ('report', 'absence-observation', 'operator-observation', 'cp-observation', 'cp-acceptance', 'output'): c.add_argument('--' + name, required=True)
    a = parser.parse_args(argv)
    if a.mode == 'observe':
        require(is_root())
        out = output_path(a.output)
        raw = json_bytes(observe(host or Host())); write_new(out, raw, 0o600)
        d = json.loads(raw)['derived']
        print(json.dumps(dict(observed=True, execution_allowed=False, observation_sha256=digest(raw), lab02_absent=all(d.values()),
                              false_fields=sorted(k for k, v in d.items() if not v),
                              residual_dangling_gid_paths=len(json.loads(raw)['residual_dangling_gid_paths'])), sort_keys=True))
        return 0 if all(d.values()) else 3
    if a.mode == 'operator':
        out = output_path(a.output)
        value = operator_observation(private_input(Path(a.parent_baseline), 1 << 20), a.parent_baseline_sha256,
                                     private_input(Path(a.parent_observation), 1 << 20))
        raw = json_bytes(value); write_new(out, raw, 0o600)
        ok = value['parent_baseline_preserved'] and all(value['operator_pids_absent'].values())
        print(json.dumps(dict(observed=True, execution_allowed=False, operator_observation_sha256=digest(raw), preserved_and_absent=ok), sort_keys=True))
        return 0 if ok else 3
    out = output_path(a.output)
    try:
        value = compose(private_input(Path(a.report), 32 << 20), private_input(Path(a.absence_observation), 64 << 20),
                        private_input(Path(a.operator_observation), 65536), private_input(Path(a.cp_observation), 32 << 20),
                        private_input(Path(a.cp_acceptance), 65536))
    except AbsenceNotEstablished as error:
        print(json.dumps(dict(assembled=False, execution_allowed=False, false_fields=error.fields), sort_keys=True))
        return 3
    raw = json_bytes(value); require(len(raw) <= 65536); write_new(out, raw, 0o600)
    print(json.dumps(dict(assembled=True, execution_allowed=False, observation_json_sha256=digest(raw),
                          absence_observation_sha256=value['absence']['observation_sha256']), sort_keys=True))
    return 0


if __name__ == '__main__':
    try: raise SystemExit(main())
    except SystemExit: raise
    except Exception:
        print('{"observed":false,"execution_allowed":false,"error":"d03_absence_observation_rejected"}')
        raise SystemExit(1)
