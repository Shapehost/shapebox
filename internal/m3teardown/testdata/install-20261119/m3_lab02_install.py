#!/usr/bin/env python3
"""Lab02-only preparation of the persistent M3 installation (execution-order step 2).

Runs as root on the exact lab02 VM through the UUID-pinned QGA path. Each
subcommand refuses existing state instead of adopting it, never prints secret
material and writes a root-only receipt under STATE. It does not run the product
installer, issue tickets, create users or start workloads: those remain the
documented product commands (vmctl bootstrap/service-plan/service-apply, the
user CLI) run separately after review of each receipt.

Subcommands, in order:
  preflight      read-only observation of every path, account and port used here
  route-account  scoped SSH local-forwarding account for 127.0.0.1:18443 only
  cp-prepare     CP account, binaries, PostgreSQL role/database, server TLS,
                 node issuer, execution key, configuration and unit (not started)
  cp-start       bootstrap token (applies migrations), then enable --now and health
  node-prepare   service account 61002 and protected node/service-install inputs
                 bound to an issued ticket's reserved node ID and the pinned candidate

Every input is pinned here (signed release v0.0.0-lab+m3.85718976, candidate
candidate-tdhzf2wX, guest agent, Firecracker and kernel); a different input needs
a reviewed change to this file. Before each host change the tool appends an
intent line to STATE/journal.jsonl, so an interrupted or refused run leaves an
exact list of what it may have created for the step-4 teardown.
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
FWD_USER = 'ac-m3-forward'

ETC = Path('/etc/agents-cloud')
PRIV = ETC / 'private'
CP_BIN = Path('/opt/agents-cloud/bin')
CP_CONFIG = ETC / 'control-plane.json'
CP_UNIT = Path('/etc/systemd/system/agents-cloud-control-plane.service')
CA_DIR = Path('/var/lib/agents-cloud-m3-ca')
STATE = Path('/var/lib/agents-cloud-m3')
FWD_HOME = Path('/var/lib/agents-cloud-m3-forward')
SSHD_FRAGMENT = Path('/etc/ssh/sshd_config.d/40-agents-cloud-m3-forward.conf')
RUN_SSHD = Path('/run/sshd')
ROOT_UID = 0
INPUT = Path('/etc/agents-cloud-input')
INPUT_BIN = Path('/opt/agents-cloud-input')
DATA = Path('/var/lib/agents-cloud')
RUNTIME = DATA / 'm3-desktop-runtime'
DESKTOP_IMAGES = DATA / 'desktop-images'
CANDIDATE = DESKTOP_IMAGES / 'candidate-tdhzf2wX'
FIRECRACKER_DIR = Path('/opt/agents-cloud-lab/release-v1.16.0-x86_64')
FIRECRACKER_PINS = {
    'firecracker-v1.16.0-x86_64': '9b15fcdc63f95262c40c9eacfb510fca4353b567dd7624086f759982158efa61',
    'jailer-v1.16.0-x86_64': '86314fcb7754e21ab7c05704188985932c3688b2fe27976b1de4434373d8fc33',
}
KERNEL = DATA / 'artifacts' / 'vmlinux-6.1.155'
KERNEL_SHA = 'e20e46d0c36c55c0d1014eb20576171b3f3d922260d9f792017aeff53af3d4f2'
GUEST_AGENT_SHA = '656c6a33e6c4f8d32b8c7ae075bf440659d4850066487c5fc7839f459fe7f356'
# Signed lab release (archive dd4c5b2a…, manifest a1a07484…), verified and
# extracted on lab02 in fresh-cycle C.2. File pins are the signed manifest's values.
RELEASE_VERSION = 'v0.0.0-lab+m3.85718976'
RELEASE_ARCHIVE_SHA = 'dd4c5b2a6d730e7dca15eabc1a919cd69e9ef8a434e422b6828175bc7bc16a13'
RELEASE_DIR = Path('/opt/agents-cloud-lab/release-m3-85718976-20261119/extracted')
RELEASE_PINS = {
    'bin/control-plane': '9b0be3d47e4c2891fbaf84a509a862a68c0c3eab0dd3d4975ca41d084cbb464c',
    'bin/vmctl': '788aacdb4f466d6da3b91c462408963c08098cc9a4f1c4568ff063a8a39e7b00',
    'bin/node-agent': '5081e3da6d4b1f6d14555acb74a80a182b10405bd5b9699baf7b1afb76fb449f',
    'share/systemd/agents-cloud-control-plane.service': '6178afe76a9017ea54b966648e57d1e02f9507173e3bfa128251def59ae8f696',
    'share/sysusers.d/agents-cloud-control-plane.conf': '648519acd4569dcfde2e61e528a42a86dcc79a403ded6265831bd3467e33663d',
}
# Desktop candidate built in fresh-cycle C.4 (unqualified; values from C.5).
CANDIDATE_PINS = {
    'root.ext4': '8ea4af04ca278fb6bd661e12480bc222d7fed336193980247e46a4bc58357b9e',
    'data.ext4': '543a7a2d4a43a49f40257e9f8c425b07447d27be1f0e7222777dfddb7e69f828',
    'build-manifest.json': '684d2eaf07fcd444dc6cfc7bf164193455bb35f2873f0f583f44c5b0c7b5f280',
    'SHA256SUMS': '380516237f879841a6936a4617895aaa4f6fc00cb83442165600a2f5a15c614d',
}
# Node services are started by service-apply but not enabled at boot; the M1
# restart checks use explicit restarts (coordinator decision for PR #378).
ENABLE_SERVICE = False
# Peer addresses used to compare other users' effective sshd settings.
SSHD_CHECK_ADDRESSES = ('127.0.0.1', '192.168.122.1')
SMOKE_UID = 61001
HELPER_CGROUP = '/sys/fs/cgroup/system.slice/agents-cloud-helper.service'
HELPER_SOCKET = '/run/agents-cloud-helper/helper.sock'
# Node relay fair share per project (H5 of the fresh-cycle runbook, D.0): the
# product default, written explicitly so the node-prepare receipt records it.
RELAY_PROJECT_PERCENT = 50
SHAPE = dict(version=1, vcpus=2, memory_mib=2048, overhead_mib=512, disk_mib=6144, snapshot_mib=6144, pids_max=256)
SHAPE_SHA = hashlib.sha256(json.dumps(SHAPE, separators=(',', ':')).encode()).hexdigest()
# Desktop fleet of one plus an equal qualification reserve (desktop_fixture.runtime_contract).
CAPACITY = {'uid_base': 200000, 'gid_base': 200000, 'vcpus': 2, 'memory_mib': 2560, 'disk_mib': 12288}
QUALIFICATION_RESERVE = {'vcpus': 2, 'memory_mib': 2560, 'disk_mib': 12288}
MEMORY_POLICY = {'version': 1,
                 'node': {'memory_max_bytes': 256 << 20, 'swap_max_bytes': 0, 'transfer_slots': 1},
                 'host': {'system_reserve_bytes': 2 << 30, 'helper_reserve_bytes': 256 << 20,
                          'node_reserve_bytes': 256 << 20, 'runtime_budget_bytes': 6 << 30}}
TLS_DAYS = 90  # accepted for the lab server CA and leaf (coordinator decision)
SHA = re.compile(r'^[0-9a-f]{64}$')
NODE_ID = re.compile(r'^[0-9a-f]{32}$')
CP_PATHS = (ETC, CP_BIN.parent, CP_UNIT, CA_DIR)
NODE_PATHS = (INPUT, INPUT_BIN, RUNTIME, Path('/etc/agents-cloud-services'), Path('/opt/agents-cloud-services'),
              DATA / 'service-agent', DATA / 'service-install', DATA / 'service-network', Path('/var/lib/agents-cloud-node'),
              Path('/run/agents-cloud-helper'), Path('/etc/systemd/system/agents-cloud-node.service'),
              Path('/etc/systemd/system/agents-cloud-helper.service'), Path('/etc/systemd/system/agents-cloud-network.service'))
ROUTE_PATHS = (FWD_HOME, SSHD_FRAGMENT)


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


def receipt(name, value):
    ensure_state()
    value = dict(value, journal=str(STATE / 'journal.jsonl'))
    path = STATE / (name + '.json')
    write(path, json.dumps(value, indent=2, sort_keys=True) + '\n', 0o400)
    out = dict(value, receipt=str(path), receipt_sha256=digest(path))
    print(json.dumps(out, sort_keys=True))
    return out


def sshd_effective(user, addr='127.0.0.1'):
    out = run('sshd', '-T', '-C', 'user=%s,host=localhost,addr=%s,laddr=127.0.0.1,lport=22' % (user, addr)).stdout
    return sorted(line for line in out.splitlines() if line.strip())


def sshd_others():
    """Effective sshd settings of every other account, from loopback and the libvirt gateway."""
    names = sorted({entry.pw_name for entry in pwd.getpwall()} - {FWD_USER})
    require('root' in names, 'root account missing')
    return {'%s@%s' % (name, addr): sshd_effective(name, addr) for name in names for addr in SSHD_CHECK_ADDRESSES}


# ---- route account -------------------------------------------------------

def authorized_key_line(public_key):
    parts = public_key.strip().split()
    require(len(parts) in (2, 3) and parts[0] == 'ssh-ed25519' and '\n' not in public_key.strip(), 'one ssh-ed25519 public key required')
    raw = base64.b64decode(parts[1], validate=True)
    require(len(raw) == 51 and raw[:4] == b'\x00\x00\x00\x0b' and raw[4:15] == b'ssh-ed25519', 'malformed ed25519 key')
    return 'restrict,port-forwarding,permitopen="127.0.0.1:%d",command="/usr/bin/false" ssh-ed25519 %s m3-forward\n' % (PORT, parts[1])


def sshd_fragment():
    return ('# agents-cloud M3 lab02 forwarding account: local forward to the CP origin only.\n'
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
            '-subj', '/CN=agents-cloud M3 lab02 server CA', '-addext', 'basicConstraints=critical,CA:TRUE',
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


def cp_prepare(args):
    check_host()
    require(not any(exists(p) for p in CP_PATHS) and account(CP_USER) is None, 'control-plane paths or account already exist')
    require(port_free(PORT), 'CP port already in use')
    release, pins = RELEASE_DIR, RELEASE_PINS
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
    mkdir(ETC, 0o750, 0, cp.pw_gid)
    mkdir(PRIV, 0o700, cp.pw_uid, cp.pw_gid)
    # PostgreSQL: fresh random role/database; verifier computed here, plaintext only in the 0600 URL file.
    role, database, password = 'ac_m3_' + secrets.token_hex(6), 'ac_m3_' + secrets.token_hex(6), secrets.token_urlsafe(32)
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
        'binaries': {str(CP_BIN / 'control-plane'): pins['bin/control-plane'], str(CP_BIN / 'vmctl'): pins['bin/vmctl']},
        'config': str(CP_CONFIG), 'config_sha256': digest(CP_CONFIG), 'unit': str(CP_UNIT), 'unit_sha256': digest(CP_UNIT),
        'release': {'version': RELEASE_VERSION, 'archive_sha256': RELEASE_ARCHIVE_SHA, 'dir': str(RELEASE_DIR)},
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


def cp_start(args):
    check_host()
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
    """H5: an explicit share in the node client's range (0 would mean absent, i.e. the default)."""
    value = RELAY_PROJECT_PERCENT
    require(type(value) is int and 1 <= value <= 100, 'relay_project_percent must be an integer from 1 to 100')
    return value


def node_config(reserved):
    return {'server_url': ORIGIN, 'server_ca_file': str(INPUT / 'server-ca.pem'), 'node_ca_file': str(INPUT / 'node-ca.pem'),
            'ticket_file': str(INPUT / 'ticket'), 'state_directory': str(DATA / 'service-agent'),
            'expected_node_id': reserved, 'helper_socket': HELPER_SOCKET, 'auto_qualification': True,
            'runtime_reconciliation': True, 'lifecycle_reconciliation': True, 'exec_reconciliation': True,
            'file_reconciliation': True, 'terminal_relay': True, 'desktop_relay': True, 'file_stream_relay': True,
            'relay_project_percent': relay_project_percent()}


def installer_config(node_agent_sha):
    return {'enable_service': ENABLE_SERVICE, 'data_dir': str(DATA),
            'artifacts': [{'kind': 'node-agent', 'path': str(INPUT_BIN / 'node-agent'), 'sha256': node_agent_sha}],
            'min_memory_bytes': 1 << 30, 'min_disk_bytes': 4 << 30, 'node_config_file': str(INPUT / 'node.json')}


def services_config(node_agent_sha):
    return {'installer': installer_config(node_agent_sha), 'helper_preflight_file': str(INPUT / 'preflight.json'),
            'smoke_profile_file': str(INPUT / 'smoke-profile.json'),
            'runtime': {'trust_file': str(INPUT / 'runtime-trust.json'), 'capacity': CAPACITY,
                        'qualification_reserve': QUALIFICATION_RESERVE},
            'resource_policy': MEMORY_POLICY, 'managed_ipv4_forwarding': True}


def check_release():
    require(RELEASE_DIR.is_dir() and not RELEASE_DIR.is_symlink(), 'release directory missing')
    for name, sha in RELEASE_PINS.items():
        path = RELEASE_DIR / name
        require(path.is_file() and not path.is_symlink() and digest(path) == sha, 'release file differs: ' + name)


def candidate_pins(candidate=None):
    """Verify the pinned candidate: exact image/manifest pins and every SHA256SUMS row."""
    candidate = Path(candidate or CANDIDATE)
    require(candidate.parent == DESKTOP_IMAGES and candidate.name.startswith('candidate-') and not candidate.is_symlink(), 'invalid candidate path')
    info = candidate.stat()
    require(info.st_uid == ROOT_UID and stat.S_IMODE(info.st_mode) == 0o700, 'candidate protections differ')
    for name in ('build-manifest.json', 'SHA256SUMS'):
        require(digest(candidate / name) == CANDIDATE_PINS[name], 'candidate file differs: ' + name)
    manifest = json.loads((candidate / 'build-manifest.json').read_text())
    require(manifest.get('qualified') is False and manifest.get('template') == 'linux-desktop' and manifest.get('root_bytes') == 4 << 30
            and manifest.get('data_bytes') == 1 << 30, 'desktop manifest differs')
    rows = {}
    for line in (candidate / 'SHA256SUMS').read_text().splitlines():
        sha, name = line.split(maxsplit=1)
        name = name.lstrip('*')
        relative = Path(name)
        require(SHA.match(sha) and not relative.is_absolute() and '..' not in relative.parts and name not in rows, 'unsafe candidate checksum row')
        rows[name] = sha
    require(rows.get('guest-agent') == GUEST_AGENT_SHA, 'candidate guest agent differs from the pinned agent')
    for name in ('root.ext4', 'data.ext4'):
        require(rows.get(name) == CANDIDATE_PINS[name], 'candidate image pin differs: ' + name)
    for name, sha in rows.items():
        path = candidate / name
        require(path.is_file() and not path.is_symlink() and digest(path) == sha, 'candidate input changed: ' + name)
    return rows['root.ext4'], rows['data.ext4'], CANDIDATE_PINS['build-manifest.json']


def smoke_profile(candidate, root_sha, data_sha):
    artifact = lambda path, sha: {'path': str(path), 'sha256': sha}
    return {'version': 1, 'cgroup_root': HELPER_CGROUP, 'workspace': str(RUNTIME / 'workspace'), 'uid': SMOKE_UID, 'gid': SMOKE_UID,
            'firecracker': artifact(RUNTIME / 'firecracker-v1.16.0-x86_64', FIRECRACKER_PINS['firecracker-v1.16.0-x86_64']),
            'jailer': artifact(RUNTIME / 'jailer-v1.16.0-x86_64', FIRECRACKER_PINS['jailer-v1.16.0-x86_64']),
            'kernel': artifact(KERNEL, KERNEL_SHA), 'rootfs': artifact(Path(candidate) / 'root.ext4', root_sha),
            'data_disk': artifact(Path(candidate) / 'data.ext4', data_sha), 'restricted_network': True,
            'runtime_profile': SHAPE, 'runtime_profile_sha256': SHAPE_SHA}


def execution_public_key():
    out = run(CP_BIN / 'vmctl', 'execution-key-public', '--key-file', PRIV / 'execution.key', user=CP_USER).stdout
    return json.loads(out)['public_key']


def disk_budget_ok():
    fs = os.statvfs(DATA)
    budget = SHAPE['disk_mib'] + SHAPE['snapshot_mib']
    return fs.f_bavail * fs.f_frsize >= (2 * budget + 768) << 20


def node_prepare(args):
    check_host()
    require(NODE_ID.match(args.reserved_node_id), 'reserved node ID must be 32 lowercase hex')
    config = node_config(args.reserved_node_id)
    require(exists(STATE / 'cp-start.json'), 'control plane is not started')
    require(not any(exists(p) for p in NODE_PATHS), 'node installation paths already exist')
    require(account(NODE_USER) is None and not uid_used(NODE_UID) and not gid_used(NODE_UID), 'service identity 61002 already in use')
    require(run('systemctl', 'show', 'agents-cloud-network.service', '--property=LoadState', '--value', check=False).stdout.strip() == 'not-found', 'existing forwarding unit')
    require(disk_budget_ok(), 'data filesystem lacks fleet plus qualification disk budget')
    ticket = Path(args.ticket_file)
    info = ticket.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == ROOT_UID and stat.S_IMODE(info.st_mode) == 0o600 and info.st_size > 0, 'ticket file must be a root 0600 regular file')
    root_sha, data_sha, manifest_sha = candidate_pins()
    check_release()
    release, node_agent_sha = RELEASE_DIR, RELEASE_PINS['bin/node-agent']
    for name, sha in FIRECRACKER_PINS.items():
        require(digest(FIRECRACKER_DIR / name) == sha, 'Firecracker pin differs')
    require(digest(KERNEL) == KERNEL_SHA, 'kernel pin differs')
    public_key = execution_public_key()
    journal('account', NODE_USER, uid=NODE_UID, group=NODE_USER, gid=NODE_UID)
    run('groupadd', '--system', '--gid', NODE_UID, NODE_USER)
    run('useradd', '--system', '--uid', NODE_UID, '--gid', NODE_UID, '--no-user-group', '--home-dir', '/nonexistent',
        '--no-create-home', '--shell', '/usr/sbin/nologin', NODE_USER)
    user = account(NODE_USER)
    require(user is not None and (user.pw_uid, user.pw_gid, user.pw_dir, user.pw_shell) == (NODE_UID, NODE_UID, '/nonexistent', '/usr/sbin/nologin'), 'service account differs')
    require(not [g.gr_name for g in grp.getgrall() if NODE_USER in g.gr_mem], 'service account has supplementary groups')
    mkdir(INPUT_BIN, 0o755)
    copy_pinned(release / 'bin/node-agent', INPUT_BIN / 'node-agent', node_agent_sha, 0o755)
    mkdir(RUNTIME, 0o700)
    mkdir(RUNTIME / 'workspace', 0o700)
    for name, sha in FIRECRACKER_PINS.items():
        copy_pinned(FIRECRACKER_DIR / name, RUNTIME / name, sha, 0o555)
    mkdir(INPUT, 0o700)
    write(INPUT / 'server-ca.pem', (ETC / 'server-ca.pem').read_bytes(), 0o644)
    write(INPUT / 'node-ca.pem', (ETC / 'node-ca.pem').read_bytes(), 0o644)
    move_ticket(ticket, INPUT / 'ticket')
    write(INPUT / 'node.json', json.dumps(config, indent=2) + '\n', 0o600)
    write(INPUT / 'preflight.json', json.dumps(installer_config(node_agent_sha), indent=2) + '\n', 0o600)
    write(INPUT / 'runtime-trust.json', json.dumps({'node_id': args.reserved_node_id, 'public_key': public_key}) + '\n', 0o600)
    write(INPUT / 'smoke-profile.json', json.dumps(smoke_profile(CANDIDATE, root_sha, data_sha), indent=2) + '\n', 0o600)
    write(INPUT / 'services.json', json.dumps(services_config(node_agent_sha), indent=2) + '\n', 0o600)
    names = ('node.json', 'preflight.json', 'runtime-trust.json', 'smoke-profile.json', 'services.json', 'server-ca.pem', 'node-ca.pem')
    return receipt('node-prepare', {
        'account': {'name': NODE_USER, 'uid': NODE_UID, 'gid': NODE_UID}, 'reserved_node_id': args.reserved_node_id,
        'candidate': str(CANDIDATE), 'candidate_manifest_sha256': manifest_sha, 'root_sha256': root_sha, 'data_sha256': data_sha,
        'guest_agent_sha256': GUEST_AGENT_SHA, 'node_agent_sha256': node_agent_sha, 'shape_sha256': SHAPE_SHA,
        'relay_project_percent': json.loads((INPUT / 'node.json').read_text())['relay_project_percent'],
        'inputs': {name: digest(INPUT / name) for name in names}, 'ticket_copied': True, 'ticket_source_removed': str(ticket),
        'ticket_digest_recorded': False, 'enable_service': ENABLE_SERVICE, 'next': 'vmctl node service-plan --config %s --output %s' % (INPUT / 'services.json', INPUT / 'service-plan.json')})


# ---- preflight -----------------------------------------------------------

def preflight(_args):
    check_host()
    out = {'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(), 'port_free': port_free(PORT),
           'paths_present': sorted(str(p) for p in CP_PATHS + NODE_PATHS + ROUTE_PATHS + (STATE,) if exists(p)),
           'accounts_present': sorted(n for n in (CP_USER, NODE_USER, FWD_USER) if account(n)),
           'uid_gid_61002_used': uid_used(NODE_UID) or gid_used(NODE_UID),
           'run_gid_61002': sorted(str(p) for p in Path('/run').iterdir() if p.lstat().st_gid == NODE_UID),
           'ssh': run('systemctl', 'is-active', 'ssh.socket', 'ssh.service', check=False).stdout.split(),
           'postgresql': run('systemctl', 'is-active', 'postgresql@16-main.service', check=False).stdout.strip(),
           'desktop_disk_budget_ok': disk_budget_ok(),
           'state_present': exists(STATE),
           'mem_available_kib': int(next(l.split()[1] for l in Path('/proc/meminfo').read_text().splitlines() if l.startswith('MemAvailable:'))),
           'ip_forward': Path('/proc/sys/net/ipv4/ip_forward').read_text().strip()}
    print(json.dumps(out, sort_keys=True))
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest='command', required=True)
    sub.add_parser('preflight').set_defaults(func=preflight)
    p = sub.add_parser('route-account')
    p.add_argument('--public-key-file', required=True)
    p.set_defaults(func=route_account)
    sub.add_parser('cp-prepare').set_defaults(func=cp_prepare)
    p = sub.add_parser('cp-start')
    p.add_argument('--ttl', default='15m', choices=('15m', '30m', '60m'))
    p.set_defaults(func=cp_start)
    p = sub.add_parser('node-prepare')
    for name in ('reserved-node-id', 'ticket-file'):
        p.add_argument('--' + name, required=True)
    p.set_defaults(func=node_prepare)
    args = parser.parse_args(argv)
    _journal['command'] = None if args.command == 'preflight' else args.command
    try:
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
