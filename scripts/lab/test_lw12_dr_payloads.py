"""Tests for the LW12a DR drill tooling in scripts/lab/lw12_dr/.

Run from the repository root (Mac interpreters are enough: /bin/bash 3.2 and a
python3 >= 3.9 first on PATH as `python3`):
  python3 -B -m unittest discover -s scripts/lab -p 'test_lw12_dr_*.py'

The payloads need root on lab02. These tests run them past the host check on a
relocated temporary root, with fakes for id, runuser, psql, pg_lsclusters,
pg_createcluster, pg_dropcluster, systemctl, openssl, the release's
control-plane-recovery and control-plane (the fake control plane listens on
a free loopback port in place of 127.0.0.1:18544 and applies the startup gate's six refusals), and a fake /proc.
Nothing here touches PostgreSQL or any host. The pin rows are checked by
test_lw12_dr_pins.py, a separate file, so filling them changes no pinned file.
"""
import getpass
import hashlib
import json
import os
import re
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

LAB = Path(__file__).resolve().parent
DIR = LAB / 'lw12_dr'
BASH = '/bin/bash'
LAB02_UUID = 'cb9d447f-5fc1-4e42-9358-4db0d7925d83'
BOOT = 'd7a1d856-0f6c-4926-9782-064907e41b68'
RUN = 'lw12-20261214-a'
ENTRY1, ENTRY2 = 'cp-20261127T023112Z', 'cp-20261128T024501Z'
MARKER = 'dr-drill-marker-20261214-r1'
RECEIPT_REASON = 'control plane failed: restored installation receipt is missing, incomplete or does not match configuration'
KEY_REASON = ("control plane failed: restored installation keys are missing, do not match the restored metadata, "
              "or are the source installation's keys")
PATH_RE = re.compile(r'(?<![\w.$/-])/(?:etc|opt|var|sys|proc|run|usr/lib/postgresql)(?=/)')
ME = getpass.getuser()
PY = sys.executable

sys.path.insert(0, str(DIR))
import lw12_dr_record as record  # noqa: E402


def text(name):
    return (DIR / name).read_text()


def python_body(name):
    t = text(name)
    return t[t.index("<<'PY'"):].split('\n', 1)[1].rsplit('\nPY\n', 1)[0]


def write(path, content, mode=0o644):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    os.chmod(str(path), mode)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def doc_of(out):
    lines = [l for l in out.splitlines() if l.startswith('{')]
    return json.loads(lines[-1])


def backup_stages(sealed=False, identity=False, offsite=False):
    names = ['configuration', 'backup', 'verify_files', 'verify_restore']
    if sealed:
        names.append('seal')
    names.append('record')
    if identity:
        names.append('key_identity')
    if offsite:
        names.extend(('offsite', 'recheck_seal'))
    names.append('retention')
    durations = {'backup': 4000, 'verify_restore': 3000, 'seal': 500, 'key_identity': 100,
                 'offsite': 1500, 'recheck_seal': 250}
    return [{'name': name, 'duration_ms': durations.get(name, 0)} for name in names]


# ------------------------------------------------------------------ fakes ----
FAKE_RUNUSER = r'''#!/bin/sh
# runuser -u USER -- CMD...: run CMD as ourselves
[ "$1" = -u ] && [ "$3" = -- ] || { echo "fake runuser: bad args" >&2; exit 9; }
echo "runuser $2 $4" >> "$FAKE/calls.log"
shift 3
exec "$@"
'''

FAKE_PSQL = r'''#!PY
import json, os, re, sys
fake = os.environ['FAKE']
st_path = os.path.join(fake, 'pg.json')
st = json.load(open(st_path))
args = sys.argv[1:]
var = {}
for i, a in enumerate(args):
    if a == '-v' and '=' in args[i + 1]:
        k, v = args[i + 1].split('=', 1)
        var[k] = v
port = args[args.index('-p') + 1] if '-p' in args else '5432'
db = args[args.index('-d') + 1]
sql = sys.stdin.read()
with open(os.path.join(fake, 'calls.log'), 'a') as f:
    f.write('psql %s %s %s\n' % (port, db, ' '.join(sql.split())[:200]))
def save():
    json.dump(st, open(st_path, 'w'))
if st.get('psql_fail') and st['psql_fail'] in sql:
    sys.stderr.write('ERROR: injected\n'); sys.exit(3)
if 'CREATE ROLE' in sql:
    st['role'] = True; st['role_sql'] = sql; save(); sys.exit(0)
if "json_build_object('super'" in sql:
    print(json.dumps(st.get('role_attrs', {'super': False, 'createdb': True, 'createrole': False, 'replication': False,
                                           'bypassrls': False, 'login': True}))); sys.exit(0)
if 'SHOW server_version' in sql:
    print('16.10 (Ubuntu 16.10-0ubuntu0.24.04.1)'); sys.exit(0)
m = re.search(r'CREATE DATABASE (\w+) OWNER (\w+)', sql)
if m:
    if m.group(1) in st['dbs']:
        sys.stderr.write('ERROR: exists\n'); sys.exit(3)
    st['dbs'].append(m.group(1)); st['create_sql'] = sql; save(); sys.exit(0)
if '-- q:target' in sql:
    assert db in st['dbs'], db
    assert 'READ ONLY' in sql
    t = dict(st['target'])
    t['marker_rows'] = st['target_marker'] if var.get('marker') else -1
    print(json.dumps(t)); sys.exit(0)
if '-- q:original' in sql:
    assert port == '5432' and 'READ ONLY' in sql
    assert var.get('snap'), var
    print(json.dumps(st['original'])); sys.exit(0)
if 'SELECT datname FROM pg_database' in sql:
    for d in st['dbs']:
        print(d)
    sys.exit(0)
m = re.search(r'DROP DATABASE IF EXISTS (\w+) WITH \(FORCE\)', sql)
if m:
    st['dbs'] = [d for d in st['dbs'] if d != m.group(1)]; save(); sys.exit(0)
sys.stderr.write('fake psql: unexpected SQL\n'); sys.exit(9)
'''

FAKE_CLUSTERS = r'''#!PY
import json, os, shutil, sys
fake, root = os.environ['FAKE'], os.environ['FAKE_ROOT']
st_path = os.path.join(fake, 'pg.json')
st = json.load(open(st_path))
name = os.path.basename(sys.argv[0])
with open(os.path.join(fake, 'calls.log'), 'a') as f:
    f.write('%s %s\n' % (name, ' '.join(sys.argv[1:])))
dirs = [os.path.join(root, 'var/lib/postgresql/16/lw12dr'), os.path.join(root, 'etc/postgresql/16/lw12dr')]
if name == 'pg_lsclusters':
    print('16  main    5432 online postgres /var/lib/postgresql/16/main /var/log/postgresql/postgresql-16-main.log')
    if st.get('cluster'):
        print('16  lw12dr  %s %s postgres /var/lib/postgresql/16/lw12dr /var/log/x.log' % (st['cluster'], st.get('cluster_state', 'online')))
elif name == 'pg_createcluster':
    if st.get('createcluster_fail'):
        sys.stderr.write('Error: injected\n'); sys.exit(1)
    st['cluster'] = sys.argv[sys.argv.index('-p') + 1]
    for d in dirs:
        os.makedirs(d)
elif name == 'pg_dropcluster':
    st['cluster'] = None
    for d in dirs[1:] if st.get('dropcluster_leaves_data') else dirs:
        shutil.rmtree(d, True)
json.dump(st, open(st_path, 'w'))
'''

FAKE_SYSTEMCTL = r'''#!PY
import os, sys
unit = sys.argv[2]
props = {'agents-cloud-control-plane.service': 'ActiveState=active\nSubState=running\nResult=success\nNRestarts=0\n',
         'agents-cloud-control-plane-backup.service': 'ActiveState=inactive\nSubState=dead\nResult=success\nNRestarts=0\n',
         'agents-cloud-control-plane-backup.timer': 'ActiveState=active\nResult=success\nTimersCalendar={ OnCalendar=*-*-* 02:30:00 UTC ; next_elapse=Tue 2026-12-15 02:30:00 UTC }\nRandomizedDelayUSec=30min\nLastTriggerUSec=Mon 2026-12-14 02:41:07 UTC\nNextElapseUSecRealtime=Tue 2026-12-15 02:30:00 UTC\n'}
sys.stdout.write(props[unit])
'''

FAKE_OPENSSL = r'''#!PY
import os, sys
a = sys.argv[1:]
def out(flag, body):
    p = a[a.index(flag) + 1]
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.write(fd, body.encode()); os.close(fd)
if a[0] == 'req':
    out('-keyout', 'fake tls key\n'); out('-out', 'fake tls cert\n')
elif a[0] == 'genpkey':
    out('-out', 'fake wrong key\n')
else:
    sys.exit(9)
'''

FAKE_RECOVERY = r'''#!PY
# fake control-plane-recovery (release N) for the LW12a tests
import json, os, shutil, sys
fake = os.environ.get('FAKE') or open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'FAKE')).read().strip()
st = json.load(open(os.path.join(fake, 'cli.json')))
cmd, a = sys.argv[1], sys.argv[2:]
def arg(k):
    return a[a.index(k) + 1]
with open(os.path.join(fake, 'calls.log'), 'a') as f:
    f.write('recovery %s %s\n' % (cmd, ' '.join(a)))
if cmd in ('decrypt-backup', 'verify-key-bundle', 'verify-restore', 'restore'):
    assert a.count('--backup-manifest-sha256') == 1 and arg('--backup-manifest-sha256') == st['manifest_sha256']
if st.get('fail') == cmd:
    sys.stderr.write('control-plane-recovery: control-plane recovery refused: %s: injected\n' % cmd); sys.exit(1)
if cmd == 'decrypt-backup':
    out = arg('--output')
    assert not os.path.exists(out)
    os.mkdir(out, 0o700)
    for f in ('manifest.json', 'inventory.json', 'metadata.dump', 'artifacts.json'):
        shutil.copy(os.path.join(fake, 'plain', f), os.path.join(out, f))
    print(json.dumps({'backup_manifest_sha256': st.get('decrypt_digest', st['manifest_sha256']), 'output': 'created'}))
elif cmd == 'verify-key-bundle':
    print(json.dumps({'key_bundle': 'verified', 'backup_manifest_sha256': st.get('bundle_digest', st['manifest_sha256']),
                      'keys': {'execution_signing_public_key': 'src-exec', 'node_ca_cert_sha256': 'a' * 64}}))
elif cmd == 'verify-restore':
    assert '--scratch-database-url' in a
    print(json.dumps({'scratch_database': 'ac_backup_verify_' + 'a' * 32, 'tables': 80, 'rows': 1234, 'duration_ms': 812,
                      'scratch_database_dropped': st.get('dropped', True)}))
elif cmd == 'restore':
    assert arg('--mode') == 'fenced' and '--keys' not in a and '--wrapping-key' not in a
    if '--source-execution-key' not in a or arg('--source-execution-key') not in ('retained', 'compromised'):
        sys.stderr.write('control-plane-recovery: control-plane recovery refused: fenced restore requires --source-execution-key\n'); sys.exit(1)
    cfg = json.load(open(arg('--target-config')))
    assert 'recovery_receipt_sha256' not in cfg
    for k in ('node_ca_cert_file', 'node_ca_key_file', 'execution_signing_key_file'):
        fd = os.open(cfg[k], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600); os.write(fd, b'fresh'); os.close(fd)
    keys = {'node_ca_cert_sha256': 'n' * 64, 'node_ca_spki_sha256': 's' * 64, 'execution_signing_public_key': 'fresh-exec'}
    src = dict(keys) if st.get('same_keys') else {'node_ca_cert_sha256': 'o' * 64, 'node_ca_spki_sha256': 't' * 64,
                                                  'execution_signing_public_key': 'src-exec'}
    if st.get('same_exec_key'):
        src['execution_signing_public_key'] = keys['execution_signing_public_key']
    receipt = {'format': 'agents-cloud-restore-receipt-v2', 'completed': True, 'mode': 'fenced', 'restored_at': '2026-12-14T10:00:05Z',
               'backup_manifest_sha256': st.get('receipt_manifest', st['manifest_sha256']), 'source_snapshot_at': '2026-11-27T02:31:01.123456Z',
               'source_external_origin': 'https://127.0.0.1:18443', 'target_external_origin': cfg['external_origin'], 'schema': 'public',
               'migrations': {'version': 78, 'plan_sha256': 'p' * 64}, 'keys': keys, 'source_keys': src,
               'source_execution_key': st.get('receipt_source_execution_key', arg('--source-execution-key')),
               'artifacts': {'references': 0, 'verified': 0, 'logical_mib': 0, 'duration_ms': 0},
               'fencing': {'revoked_nodes': 1, 'revoked_auth_sessions': 3},
               'stages': [{'name': name, 'duration_ms': 0} for name in
                          ('verify_backup', 'target_configuration', 'keys', 'artifacts', 'target_preflight',
                           'pg_restore', 'verify_and_fence', 'install_keys')],
               'total_ms': 0}
    fd = os.open(cfg['recovery_receipt_file'], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    raw = (json.dumps(receipt, indent=2) + '\n').encode()
    os.write(fd, raw); os.close(fd)
    output = st.get('receipt_output')
    if output == 'lost':
        sys.stderr.write('control-plane-recovery: restore committed but receipt output failed. Keep the target offline.\n')
        sys.exit(1)
    if output == 'sync_failure':
        sys.stderr.write('warning: restore committed but receipt cleanup sync failed.\n')
    if output == 'empty':
        sys.exit(0)
    if output == 'crlf':
        raw = raw.replace(b'\n', b'\r\n')
    if output == 'missing_newline':
        raw = raw[:-1]
    sys.stdout.buffer.write(raw)
else:
    sys.exit(9)
'''

FAKE_CP = r'''#!PY
# fake control plane: the startup gate's six refusals, then serve on the listen address
import hashlib, json, os, signal, socket, sys, time
fake = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'FAKE')).read().strip()
st = json.load(open(os.path.join(fake, 'cli.json')))
cfg = json.load(open(sys.argv[sys.argv.index('--config') + 1]))
def refuse(why):
    sys.stderr.write(why + '\n'); sys.exit(1)
if st.get('unrelated_failure') and st['unrelated_failure'] in sys.argv[-1]:
    refuse('control plane failed: unrelated failure')
serve_anyway = st.get('serve_probe') and st['serve_probe'] in sys.argv[-1]
if st.get('hang_probe') and st['hang_probe'] in sys.argv[-1]:
    time.sleep(600)
if not serve_anyway:
    if not cfg['external_origin'].startswith('https://lw12-dr-target.invalid'):
        refuse(RECEIPT_REASON)
    if not cfg['execution_signing_key_file'].endswith('/keys/execution.key') or not cfg['node_ca_cert_file'].endswith('/keys/node-ca.crt'):
        refuse(KEY_REASON)
    try:
        raw = open(cfg['recovery_receipt_file'], 'rb').read()
    except OSError:
        refuse(RECEIPT_REASON)
    if 'recovery_receipt_sha256' in cfg and cfg['recovery_receipt_sha256'] != hashlib.sha256(raw).hexdigest():
        refuse(RECEIPT_REASON)
    if json.loads(raw).get('completed') is not True:
        refuse(RECEIPT_REASON)
if st.get('never_serve'):
    time.sleep(600)
host, port = cfg['listen'].rsplit(':', 1)
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((host, int(port))); s.listen(4)
signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
print('Agents Cloud control plane is serving', flush=True)
while True:
    c, _ = s.accept(); c.close()
'''


class Fixture:
    """A relocated root, fake binaries and fake PostgreSQL state."""

    def __init__(self, test):
        self.test = test
        self.dir = Path(tempfile.mkdtemp(prefix='lw12-'))
        test.addCleanup(shutil.rmtree, str(self.dir), True)
        self.root, self.fake, self.bin = self.dir / 'root', self.dir / 'fake', self.dir / 'bin'
        self.port = free_port()
        for d in (self.root, self.fake, self.bin):
            d.mkdir(parents=True)
        write(self.root / 'etc/hostname', 'agents-cloud-m0-02\n')
        write(self.root / 'sys/class/dmi/id/product_uuid', LAB02_UUID.upper() + '\n')
        write(self.root / 'proc/sys/kernel/random/boot_id', BOOT + '\n')
        (self.root / 'var/lib').mkdir(parents=True)
        write(self.bin / 'id', '#!/bin/sh\necho "${FAKE_UID:-0}"\n', 0o755)
        write(self.bin / 'runuser', FAKE_RUNUSER, 0o755)
        for name, body in (('psql', FAKE_PSQL), ('pg_lsclusters', FAKE_CLUSTERS), ('pg_createcluster', FAKE_CLUSTERS),
                           ('pg_dropcluster', FAKE_CLUSTERS), ('systemctl', FAKE_SYSTEMCTL), ('openssl', FAKE_OPENSSL)):
            write(self.bin / name, body.replace('#!PY', '#!' + PY), 0o755)
        bindir = self.root / 'opt/agents-cloud/bin'
        write(bindir / 'control-plane-recovery', FAKE_RECOVERY.replace('#!PY', '#!' + PY), 0o755)
        write(bindir / 'control-plane', FAKE_CP.replace('#!PY', '#!' + PY).replace(
            'KEY_REASON', repr(KEY_REASON)).replace('RECEIPT_REASON', repr(RECEIPT_REASON)), 0o755)
        write(bindir / 'vmctl', 'vmctl\n', 0o755)
        write(bindir / 'FAKE', str(self.fake) + '\n')
        write(self.root / 'usr/lib/postgresql/16/bin/pg_dump', '#!/bin/sh\necho "pg_dump (PostgreSQL) 16.10"\n', 0o755)
        self.pins = {'control-plane': sha(bindir / 'control-plane'), 'control-plane-recovery': sha(bindir / 'control-plane-recovery')}
        self.pg({'dbs': [], 'cluster': None, 'target_marker': 0,
                 'target': {'ids': ['p1', 'p2', 'p3'], 'projects_total': 3, 'nodes_total': 1, 'nodes_not_revoked': 0,
                            'unrevoked_sessions': 0, 'restorable_publications': 0},
                 'original': {'marker_rows': 1, 'marker_after_snapshot': 1, 'ids': ['p1', 'p2']}})
        self.cli({})
        self.env = {'PATH': '%s:/usr/bin:/bin:/usr/sbin:/sbin' % self.bin, 'HOME': str(self.dir), 'LC_ALL': 'C',
                    'FAKE': str(self.fake), 'FAKE_ROOT': str(self.root)}
        # python3 for the payload: the interpreter running these tests
        write(self.bin / 'python3', '#!/bin/sh\nexec %s "$@"\n' % PY, 0o755)

    def pg(self, state=None, **kw):
        p = self.fake / 'pg.json'
        st = json.loads(p.read_text()) if p.exists() else {}
        st.update(state or {})
        st.update(kw)
        p.write_text(json.dumps(st))
        return st

    def cli(self, state, manifest_sha=None):
        st = dict(state)
        st.setdefault('manifest_sha256', manifest_sha or getattr(self, 'manifest_sha', 'm' * 64))
        (self.fake / 'cli.json').write_text(json.dumps(st))

    def compose(self, name, values):
        t = PATH_RE.sub(lambda m: str(self.root) + m.group(0), text(name))
        t = t.replace("CP_USER = 'agents-cloud-cp'", 'CP_USER = %r' % ME)
        t = t.replace('TARGET_PORT = 18544', 'TARGET_PORT = %d' % self.port)
        t = t.replace("ENV = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'LANG': 'C.UTF-8'}", 'ENV = dict(os.environ)')
        return ''.join('%s=%s\n' % (k, shlex.quote(v)) for k, v in values.items()) + t

    def run(self, name, values, timeout=120):
        return subprocess.run([BASH, '-c', self.compose(name, values)], capture_output=True, text=True, timeout=timeout, env=self.env)

    def calls(self):
        p = self.fake / 'calls.log'
        return p.read_text().splitlines() if p.exists() else []

    # ---- the installation and the backup schedule
    def install(self, sealed=False, entries=(ENTRY1, ENTRY2)):
        write(self.root / 'etc/agents-cloud/control-plane.json', json.dumps(
            {'listen': '127.0.0.1:18443', 'external_origin': 'https://127.0.0.1:18443',
             'node_ca_cert_file': '/etc/agents-cloud/private/node-ca.crt', 'node_ca_key_file': '/etc/agents-cloud/private/node-ca.key',
             'execution_signing_key_file': '/etc/agents-cloud/private/execution.key'}))
        broot = self.root / 'var/lib/agents-cloud-backup'
        broot.mkdir(parents=True)
        os.chmod(str(broot), 0o700)
        write(self.root / 'etc/agents-cloud/backup.json', json.dumps(
            {'version': 1, 'server_config': '/etc/agents-cloud/control-plane.json', 'backup_root': str(broot),
             'postgres_bin': '/usr/lib/postgresql/16/bin', 'verify_database_url_file': '/etc/agents-cloud/backup-verify.url',
             'encryption_key_file': '/etc/agents-cloud/backup.key' if sealed else None,
             'retention': {'daily': 7, 'weekly': 4, 'max_total_bytes': 1 << 34}}))
        plain = self.fake / 'plain'
        plain.mkdir()
        manifest = {'format': 'agents-cloud-control-plane-backup-v1', 'snapshot_at': '2026-11-27T02:31:01.123456Z',
                    'source': {'schema': 'public', 'database': 'ac_rn_0123456789ab', 'server_version': '16.10',
                               'external_origin': 'https://127.0.0.1:18443'},
                    'pg_dump_version': 'pg_dump (PostgreSQL) 16.10', 'files': {'metadata.dump': {'sha256': 'd' * 64, 'bytes': 4096}},
                    'artifacts': {'references': 0, 'excluded_by_state': {}}, 'inventory': {'tables': 80, 'rows': 1234, 'sequences': 3}}
        write(plain / 'manifest.json', json.dumps(manifest, indent=2), 0o600)
        write(plain / 'inventory.json', json.dumps({'database': {'encoding': 'UTF8', 'collation': 'en_US.UTF-8', 'ctype': 'en_GB.UTF-8'},
                                                    'tables': []}), 0o600)
        write(plain / 'metadata.dump', 'dump', 0o600)
        write(plain / 'artifacts.json', '{}', 0o600)
        self.manifest_sha = sha(plain / 'manifest.json')
        self.cli({})
        for i, e in enumerate(entries):
            d = broot / e
            d.mkdir()
            os.chmod(str(d), 0o700)
            if sealed:
                write(d / 'backup.sealed', 'sealed bytes', 0o600)
            else:
                for f in ('manifest.json', 'inventory.json', 'metadata.dump', 'artifacts.json'):
                    shutil.copy(str(plain / f), str(d / f))
            snap = '2026-11-2%dT02:%02d:01.123456Z' % (7 + i, 31 + i)
            write(d / 'verification.json', json.dumps(
                {'format': 'v1', 'name': e, 'snapshot_at': snap, 'verified_at': snap, 'manifest_sha256': self.manifest_sha,
                 'inventory': {'tables': 80, 'rows': 1234}, 'restore_check': {'duration_ms': 800}, 'encrypted': sealed,
                 'files': {}}), 0o600)
        write(broot / 'status.json', json.dumps(
            {'format': 'v1', 'success': True, 'started_at': '2026-12-13T02:45:00Z', 'finished_at': '2026-12-13T02:45:09Z',
             'backup': entries[-1], 'snapshot_at': '2026-12-13T02:45:01Z', 'manifest_sha256': self.manifest_sha, 'encrypted': sealed,
             'restore_check': {'tables': 80, 'rows': 1234, 'duration_ms': 800, 'scratch_database_dropped': True},
             'retention': {'verified': 2, 'newest_verified': entries[-1], 'deleted': [], 'over_bound': False},
             'offsite': {'configured': False, 'result': 'not_configured'},
             'stages': backup_stages(sealed)}), 0o600)
        return broot

    def custody(self, files=('keys.bundle', 'wrapping.key')):
        c = self.dir / 'custody'
        c.mkdir()
        os.chmod(str(c), 0o700)
        for f in files:
            write(c / f, 'custody material', 0o600)
        return c

    def provision(self):
        r = self.run('lw12-dr-scratch-pg.sh', {'BOOT_ID': BOOT, 'RUN': RUN, 'MODE': 'provision',
                                                'LAB_CONFIRM': '--lab-confirm=scratch-pg:provision:%s' % RUN})
        self.test.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return doc_of(r.stdout)

    def restore_values(self, n='1', entry=ENTRY1, custody=None, key_custody='onhost', **kw):
        v = {'BOOT_ID': BOOT, 'RUN': RUN, 'N': n, 'ENTRY': entry, 'MARKER': MARKER, 'CUSTODY_DIR': str(custody or self.dir / 'custody'),
             'KEY_CUSTODY': key_custody, 'MANIFEST_SHA256': self.manifest_sha,
             'RECOVERY_SHA256': self.pins['control-plane-recovery'],
             'CONTROL_PLANE_SHA256': self.pins['control-plane'], 'LAB_CONFIRM': '--lab-confirm=restore:%s:%s:%s' % (RUN, n, entry)}
        v.update(kw)
        return v

    def restore(self, **kw):
        r = self.run('lw12-dr-restore.sh', self.restore_values(**kw), timeout=300)
        return r, (doc_of(r.stdout) if r.stdout.strip().startswith('{') or '\n{' in r.stdout else None)

    def cleanup(self, n='1'):
        r = self.run('lw12-dr-cleanup.sh', {'BOOT_ID': BOOT, 'RUN': RUN, 'N': n, 'LAB_CONFIRM': '--lab-confirm=cleanup:%s:%s' % (RUN, n)})
        return r, doc_of(r.stdout) if '{' in r.stdout else None


def free_port():
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    port = s.getsockname()[1]
    s.close()
    return port


def port_free(port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind(('127.0.0.1', port))
        return True
    except OSError:
        return False
    finally:
        s.close()


# ------------------------------------------------------------------- text ----
class Text(unittest.TestCase):
    PAYLOADS = ('lw12-dr-observe.sh', 'lw12-dr-scratch-pg.sh', 'lw12-dr-restore.sh', 'lw12-dr-cleanup.sh')

    def test_restore_timestamp_carries_at_second_and_day_boundaries(self):
        body = python_body('lw12-dr-restore.sh')
        scope = {'time': time}
        exec(body[body.index('def utc(t):'):body.index('def parse_utc(s):')], scope)
        for at, expected in ((0.9994, '1970-01-01T00:00:00.999Z'),
                             (0.9996, '1970-01-01T00:00:01.000Z'),
                             (86399.9999, '1970-01-02T00:00:00.000Z'),
                             (1798761599.9999, '2027-01-01T00:00:00.000Z')):
            with self.subTest(at=at):
                self.assertEqual(scope['utc'](at), expected)

    def test_parse(self):
        for name in self.PAYLOADS:
            self.assertEqual(subprocess.run([BASH, '-n', str(DIR / name)]).returncode, 0, name)
            compile(python_body(name), name, 'exec')

    def test_observe_writes_nothing(self):
        body = text('lw12-dr-observe.sh')
        for word in ('O_WRONLY', 'O_CREAT', "'w')", 'os.mkdir', 'unlink', 'rmtree', 'psql', 'pg_createcluster', 'pg_dropcluster',
                     'runuser', 'kill', 'chown', 'chmod'):
            self.assertNotIn(word, body, word)

    def test_restore_never_passes_the_key_bundle_to_restore_and_never_takes_over(self):
        body = text('lw12-dr-restore.sh')
        self.assertNotIn("'takeover'", body)
        self.assertNotIn("'--attestation'", body)
        restore = body[body.index("args = ['restore'"):body.index('restore_receipt(args)', body.index("args = ['restore'"))]
        self.assertNotIn('keys.bundle', restore)
        self.assertNotIn('wrapping', restore)
        self.assertIn("'--mode', 'fenced'", restore)
        self.assertIn("'--source-execution-key', 'retained'", restore)
        self.assertNotIn('compromised', restore)

    def test_original_database_is_only_read(self):
        body = text('lw12-dr-restore.sh')
        for m in re.finditer(r'psql\(ORIGINAL_PORT, [^)]*', body):
            seg = body[m.start():m.start() + 900]
            self.assertIn('READ ONLY', body[body.index('common = ('):body.index('common = (') + 200])
            for bad in ('INSERT', 'UPDATE', 'DELETE', 'DROP', 'CREATE', 'ALTER', 'TRUNCATE'):
                self.assertNotIn(bad, seg.split('COMMIT;')[0], bad)

    def test_publications_are_counted_as_the_artifact_manifest_counts_them(self):
        body = python_body('lw12-dr-restore.sh')
        q = body[body.index("'restorable_publications'"):body.index('COMMIT;', body.index('-- q:target'))]
        for part in ("p.state IN ('verified', 'released')", 'snapshot_publication_dispatch d WHERE d.publication_id = p.id AND d.result IS NOT NULL',
                     'snapshot_publication_reservations r WHERE r.publication_id = p.id AND r.remote_released_at IS NULL',
                     'NOT EXISTS (SELECT 1 FROM snapshot_publication_cancellations c WHERE c.publication_id = p.id)',
                     'NOT EXISTS (SELECT 1 FROM snapshot_publication_tombstones t WHERE t.publication_id = p.id AND t.revoked_at IS NULL)'):
            self.assertIn(part, q)
        src = (LAB.parents[1] / 'internal/cprecovery/artifacts.go')
        if src.exists():
            go = src.read_text()
            for table in ('snapshot_publication_dispatch', 'snapshot_publication_reservations', 'snapshot_publication_cancellations',
                          'snapshot_publication_tombstones', 'remote_released_at IS NULL', 't.revoked_at IS NULL'):
                self.assertIn(table, go)

    def test_original_projects_are_those_at_the_snapshot(self):
        body = python_body('lw12-dr-restore.sh')
        q = body[body.index('-- q:original'):body.index('COMMIT;', body.index('-- q:original'))]
        self.assertIn("'marker_after_snapshot', (SELECT count(*) FROM projects WHERE name = :'marker' AND created_at > :'snap'::timestamptz)", q)
        self.assertIn("'ids', (SELECT coalesce(json_agg(id ORDER BY id), '[]'::json) FROM projects WHERE created_at <= :'snap'::timestamptz)", q)

    def test_the_url_file_belongs_to_the_cp_account(self):
        # The tests run as one user, so ownership is checked in the text.
        body = python_body('lw12-dr-scratch-pg.sh')
        self.assertIn('    os.chown(URL_FILE, cp.pw_uid, cp.pw_gid)\n', body)
        self.assertLess(body.index("f.write('postgres://"), body.index('os.chown(URL_FILE'))
        self.assertIn("os.fchown(f.fileno(), cp.pw_uid, cp.pw_gid)", python_body('lw12-dr-restore.sh'))

    def test_cleanup_drops_only_the_scratch_cluster_databases(self):
        body = python_body('lw12-dr-cleanup.sh')
        self.assertIn("'-p', str(SCRATCH_PORT)", body)
        self.assertNotIn('5432', body)
        self.assertEqual(body.count("psql('DROP DATABASE"), 1)
        self.assertEqual(body.count('psql('), 3)

    def test_fixed_names(self):
        for name in ('lw12-dr-restore.sh', 'lw12-dr-cleanup.sh'):
            self.assertIn('TARGET_PORT = 18544', python_body(name))
        self.assertIn("TARGET_DB = 'ac_dr_%s_r%s' % (RUN[5:].replace('-', '_'), N)", python_body('lw12-dr-restore.sh'))
        self.assertIn("TARGET_DB = 'ac_dr_%s_r%s' % (RUN[5:].replace('-', '_'), N)", python_body('lw12-dr-cleanup.sh'))


# ---------------------------------------------------------------- refusals ---
class Refusals(unittest.TestCase):
    def test_missing_or_malformed_values_are_refused_before_anything_runs(self):
        f = Fixture(self)
        f.install()
        f.custody()
        good = f.restore_values()
        for k, bad in (('BOOT_ID', 'X'), ('RUN', 'lw12-2026-a'), ('N', '0'), ('N', '10'), ('ENTRY', 'cp-1'), ('MARKER', 'marker'),
                       ('CUSTODY_DIR', 'relative'), ('CUSTODY_DIR', '/a/../b'), ('KEY_CUSTODY', 'files'), ('KEY_CUSTODY', ''),
                       ('MANIFEST_SHA256', 'A' * 64), ('MANIFEST_SHA256', 'a' * 63),
                       ('RECOVERY_SHA256', 'A' * 64), ('CONTROL_PLANE_SHA256', '<pinned at merge>'),
                       ('LAB_CONFIRM', '--lab-confirm=restore:%s:2:%s' % (RUN, ENTRY1))):
            v = dict(good, **{k: bad})
            r = f.run('lw12-dr-restore.sh', v)
            self.assertEqual(r.returncode, 2, (k, bad, r.stdout))
            self.assertTrue(r.stdout.startswith('refused: '), (k, r.stdout))
        for k in good:
            v = dict(good)
            del v[k]
            r = f.run('lw12-dr-restore.sh', v)
            self.assertEqual(r.returncode, 2, k)
        self.assertEqual(f.calls(), [])

    def test_wrong_host_user_or_boot_is_refused(self):
        f = Fixture(self)
        f.install()
        f.custody()
        f.provision()
        v = f.restore_values()
        for path, content, why in (('etc/hostname', 'agents-cloud-m0-01\n', 'not lab02 (hostname)'),
                                   ('sys/class/dmi/id/product_uuid', '7d884427-4524-4109-a73b-fc847229a72d\n', 'not lab02 (SMBIOS UUID)'),
                                   ('proc/sys/kernel/random/boot_id', 'e' * 8 + BOOT[8:] + '\n', 'not the boot BOOT_ID names')):
            old = (f.root / path).read_text()
            write(f.root / path, content)
            r = f.run('lw12-dr-restore.sh', v)
            self.assertEqual(r.returncode, 2, path)
            self.assertIn(why, r.stdout)
            write(f.root / path, old)
        f.env['FAKE_UID'] = '1000'
        self.assertEqual(f.run('lw12-dr-restore.sh', v).returncode, 2)
        f.calls_before = len(f.calls())
        for name, values in (('lw12-dr-observe.sh', {'RUN': RUN}),
                             ('lw12-dr-scratch-pg.sh', {'BOOT_ID': BOOT, 'RUN': RUN, 'MODE': 'provision',
                                                        'LAB_CONFIRM': '--lab-confirm=scratch-pg:provision:' + RUN}),
                             ('lw12-dr-cleanup.sh', {'BOOT_ID': BOOT, 'RUN': RUN, 'N': '1', 'LAB_CONFIRM': '--lab-confirm=cleanup:%s:1' % RUN})):
            self.assertEqual(f.run(name, values).returncode, 2, name)
        self.assertEqual(len(f.calls()), f.calls_before)
        self.assertFalse(any(c.startswith('recovery') for c in f.calls()))

    def test_unpinned_or_other_binaries_are_refused(self):
        f = Fixture(self)
        f.install()
        f.custody()
        f.provision()
        for k in ('RECOVERY_SHA256', 'CONTROL_PLANE_SHA256'):
            r, d = f.restore(**{k: 'f' * 64})
            self.assertEqual(r.returncode, 2, r.stdout)
            self.assertIn('not the prepended release N pin', d['refused'])
        self.assertFalse((f.root / 'var/lib/agents-cloud-lab-dr' / RUN / 'r1').exists())

    def test_restore_preconditions(self):
        f = Fixture(self)
        f.install()
        c = f.custody()
        r, d = f.restore()
        self.assertEqual(r.returncode, 2)
        self.assertIn('no scratch cluster record', d['refused'])
        f.provision()
        r, d = f.restore(entry='cp-20261201T000000Z', LAB_CONFIRM='--lab-confirm=restore:%s:1:cp-20261201T000000Z' % RUN)
        self.assertIn('verification.json', d['refused'])
        os.chmod(str(c), 0o750)
        r, d = f.restore()
        self.assertIn('0700', d['refused'])
        os.chmod(str(c), 0o700)
        os.remove(str(c / 'wrapping.key'))
        r, d = f.restore()
        self.assertIn('wrapping.key is missing', d['refused'])
        r, d = f.restore(key_custody='offhost')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        os.chmod(str(c / 'keys.bundle'), 0o640)
        f.cleanup('1')
        r, d = f.restore(n='2', key_custody='onhost', LAB_CONFIRM='--lab-confirm=restore:%s:2:%s' % (RUN, ENTRY1))
        self.assertEqual(r.returncode, 2)
        f.pg(cluster_state='down')
        r, d = f.restore(n='3', key_custody='offhost', LAB_CONFIRM='--lab-confirm=restore:%s:3:%s' % (RUN, ENTRY1))
        self.assertIn('not online', d['refused'])

    def test_a_used_run_number_or_a_busy_port_is_refused(self):
        f = Fixture(self)
        f.install()
        f.custody()
        f.provision()
        r, d = f.restore()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        r, d = f.restore()
        self.assertIn('already exists', d['refused'])
        f.cleanup('1')
        r, d = f.restore()
        self.assertIn('run number already used', d['refused'])
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)  # the earlier run's connection may sit in TIME_WAIT
        s.bind(('127.0.0.1', f.port))
        s.listen(1)
        try:
            r, d = f.restore(n='2', LAB_CONFIRM='--lab-confirm=restore:%s:2:%s' % (RUN, ENTRY1))
            self.assertIn('in use', d['refused'])
        finally:
            s.close()


# ------------------------------------------------------------- scratch PG ----
class ScratchPG(unittest.TestCase):
    def test_provision_then_destroy(self):
        f = Fixture(self)
        d = f.provision()
        self.assertEqual(d['verdict'], 'provisioned')
        self.assertEqual(d['role_attributes']['super'], False)
        run_dir = f.root / 'var/lib/agents-cloud-lab-dr' / RUN
        url = (run_dir / 'scratch.url').read_text()
        self.assertRegex(url, r'^postgres://ac_dr_restore:[0-9a-f]{48}@127\.0\.0\.1:5433/postgres\?sslmode=disable\n$')
        self.assertEqual(oct((run_dir / 'scratch.url').stat().st_mode & 0o777), '0o600')
        self.assertNotIn(url.split(':')[2].split('@')[0], json.dumps(d))
        self.assertNotIn('postgres://', json.dumps(d))
        self.assertIn('pg_createcluster 16 lw12dr -p 5433 --start -o listen_addresses=127.0.0.1', f.calls())
        role_sql = json.loads((f.fake / 'pg.json').read_text())['role_sql']
        self.assertRegex(role_sql, r'^CREATE ROLE ac_dr_restore LOGIN NOSUPERUSER CREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD ')
        journal = (run_dir / 'journal.jsonl').read_text()
        self.assertLess(journal.index('createcluster'), journal.index('create_role'))
        r = f.run('lw12-dr-scratch-pg.sh', {'BOOT_ID': BOOT, 'RUN': RUN, 'MODE': 'provision',
                                             'LAB_CONFIRM': '--lab-confirm=scratch-pg:provision:%s' % RUN})
        self.assertEqual(r.returncode, 2)
        self.assertIn('already exists', doc_of(r.stdout)['refused'])
        (run_dir / 'r1').mkdir()
        dv = {'BOOT_ID': BOOT, 'RUN': RUN, 'MODE': 'destroy', 'LAB_CONFIRM': '--lab-confirm=scratch-pg:destroy:%s' % RUN}
        r = f.run('lw12-dr-scratch-pg.sh', dv)
        self.assertEqual(r.returncode, 2)
        self.assertIn('per-run directories remain', doc_of(r.stdout)['refused'])
        (run_dir / 'r1').rmdir()
        r = f.run('lw12-dr-scratch-pg.sh', dv)
        self.assertEqual(r.returncode, 0, r.stdout)
        d = doc_of(r.stdout)
        self.assertEqual(d['verdict'], 'destroyed')
        self.assertFalse(any(d['after'].values()))
        self.assertFalse((run_dir / 'scratch.url').exists())
        self.assertIn('pg_dropcluster 16 lw12dr --stop', f.calls())

    def test_provision_refuses_existing_state_and_reports_failures(self):
        f = Fixture(self)
        f.pg(cluster='5433')
        r = f.run('lw12-dr-scratch-pg.sh', {'BOOT_ID': BOOT, 'RUN': RUN, 'MODE': 'provision',
                                             'LAB_CONFIRM': '--lab-confirm=scratch-pg:provision:%s' % RUN})
        self.assertEqual(r.returncode, 2)
        f.pg(cluster=None)
        (f.root / 'var/lib/postgresql/16/lw12dr').mkdir(parents=True)
        r = f.run('lw12-dr-scratch-pg.sh', {'BOOT_ID': BOOT, 'RUN': RUN, 'MODE': 'provision',
                                             'LAB_CONFIRM': '--lab-confirm=scratch-pg:provision:%s' % RUN})
        self.assertEqual(r.returncode, 2)
        self.assertNotIn('pg_createcluster', ' '.join(f.calls()))
        shutil.rmtree(str(f.root / 'var/lib/postgresql'))
        f.pg(createcluster_fail=True)
        r = f.run('lw12-dr-scratch-pg.sh', {'BOOT_ID': BOOT, 'RUN': RUN, 'MODE': 'provision',
                                             'LAB_CONFIRM': '--lab-confirm=scratch-pg:provision:%s' % RUN})
        self.assertEqual(r.returncode, 4)
        self.assertEqual(doc_of(r.stdout)['verdict'], 'failed')

    def test_superuser_role_fails(self):
        f = Fixture(self)
        f.pg(role_attrs={'super': True, 'createdb': True, 'createrole': False, 'replication': False, 'bypassrls': False, 'login': True})
        r = f.run('lw12-dr-scratch-pg.sh', {'BOOT_ID': BOOT, 'RUN': RUN, 'MODE': 'provision',
                                             'LAB_CONFIRM': '--lab-confirm=scratch-pg:provision:%s' % RUN})
        self.assertEqual(r.returncode, 4)
        self.assertIn('managed-service shape', doc_of(r.stdout)['failed'])

    def test_destroy_checks_everything_is_gone(self):
        f = Fixture(self)
        f.provision()
        f.pg(dropcluster_leaves_data=True)
        r = f.run('lw12-dr-scratch-pg.sh', {'BOOT_ID': BOOT, 'RUN': RUN, 'MODE': 'destroy',
                                             'LAB_CONFIRM': '--lab-confirm=scratch-pg:destroy:%s' % RUN})
        self.assertEqual(r.returncode, 4, r.stdout)
        d = doc_of(r.stdout)
        self.assertEqual(d['after']['data_dir'], True)
        self.assertIn('not fully removed', d['failed'])

    def test_wrong_confirmation_is_refused(self):
        f = Fixture(self)
        for mode, confirm in (('provision', 'scratch-pg:destroy:' + RUN), ('provision', 'scratch-pg:provision:lw12-20261214-b'),
                              ('destroy', 'scratch-pg:provision:' + RUN)):
            r = f.run('lw12-dr-scratch-pg.sh', {'BOOT_ID': BOOT, 'RUN': RUN, 'MODE': mode, 'LAB_CONFIRM': '--lab-confirm=' + confirm})
            self.assertEqual(r.returncode, 2, confirm)
            self.assertIn('LAB_CONFIRM', r.stdout)
        self.assertEqual(f.calls(), [])

    def test_destroy_needs_this_runs_record(self):
        f = Fixture(self)
        r = f.run('lw12-dr-scratch-pg.sh', {'BOOT_ID': BOOT, 'RUN': RUN, 'MODE': 'destroy',
                                             'LAB_CONFIRM': '--lab-confirm=scratch-pg:destroy:%s' % RUN})
        self.assertEqual(r.returncode, 2)
        f.provision()
        rec = f.root / 'var/lib/agents-cloud-lab-dr' / RUN / 'scratch-pg.json'
        rec.write_text(rec.read_text().replace(RUN, 'lw12-20261214-b'))
        r = f.run('lw12-dr-scratch-pg.sh', {'BOOT_ID': BOOT, 'RUN': RUN, 'MODE': 'destroy',
                                             'LAB_CONFIRM': '--lab-confirm=scratch-pg:destroy:%s' % RUN})
        self.assertEqual(r.returncode, 2)
        self.assertNotIn('pg_dropcluster', ' '.join(f.calls()))


# ----------------------------------------------------------------- restore ---
class Restore(unittest.TestCase):
    def fixture(self, sealed=False, custody=('keys.bundle', 'wrapping.key')):
        f = Fixture(self)
        f.install(sealed=sealed)
        f.custody(custody + (('backup.key',) if sealed else ()))
        f.provision()
        return f

    def assert_pinned_restore(self, f, d):
        target = f.root / 'var/lib/agents-cloud-lab-dr' / RUN / 'r1/target'
        self.assertEqual(d['manifest_pin_sha256'], f.manifest_sha)
        self.assertIs(d['checks']['receipt_bytes_match'], True)
        self.assertIs(d['checks']['startup_receipt_pinned'], True)
        receipt = target / 'restore-receipt.json'
        digest = sha(receipt)
        self.assertEqual(d['receipt']['sha256'], digest)
        config = json.loads((target / 'server.json').read_text())
        self.assertNotIn('recovery_receipt_sha256', config)
        config['recovery_receipt_sha256'] = digest
        self.assertEqual(json.loads((target / 'server-pinned.json').read_text()), config)
        self.assertIn(str(target / 'server-pinned.json'), (target.parent.parent / 'journal.jsonl').read_text())
        probe = json.loads((target / 'probe-changed_receipt.json').read_text())
        changed = Path(probe['recovery_receipt_file'])
        self.assertEqual(probe['recovery_receipt_sha256'], digest)
        self.assertEqual(json.loads(changed.read_bytes()), json.loads(receipt.read_bytes()))
        self.assertNotEqual(sha(changed), digest)

    def test_a_passing_run(self):
        f = self.fixture()
        r, d = f.restore()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(d['verdict'], 'pass')
        self.assertTrue(all(d['checks'].values()), d['checks'])
        self.assert_pinned_restore(f, d)
        self.assertEqual(sorted(d['startup_refusals']), sorted(record.PROBES))
        for name, v in d['startup_refusals'].items():
            self.assertEqual(v['result'], 'refused', name)
            self.assertEqual(v['exit'], 1)
            self.assertEqual(v['reason'], KEY_REASON if name in ('wrong_execution_key', 'source_keys') else RECEIPT_REASON)
        for k in ('copy', 'unseal', 'key_bundle_check', 'verify_restore', 'provision_target', 'restore', 'startup', 'rto_total'):
            self.assertIsInstance(d['durations_s'][k], float, k)
        self.assertEqual(d['durations_s']['unseal'], 0.0)
        split = sum(d['durations_s'][k] for k in ('copy', 'unseal', 'key_bundle_check', 'verify_restore', 'provision_target',
                                                   'restore', 'startup'))
        self.assertLessEqual(split, d['durations_s']['rto_total'] + 0.01)
        # snapshot 2026-11-27T02:31:01.123456Z; t0 is now
        self.assertAlmostEqual(d['rpo_s'], time.time() - record_time('2026-11-27T02:31:01.123456Z'), delta=120)
        self.assertGreater(d['rpo_s'], 0)
        self.assertTrue(record.consistent_timing(d, 'onhost'))
        self.assertEqual(d['restored_state']['projects_missing_in_target'], 0)
        self.assertNotIn('ids', d['restored_state'])
        self.assertNotIn('p1', json.dumps(d))
        self.assertTrue(d['receipt']['keys_differ_from_source'])
        self.assertRegex(d['receipt']['sha256'], r'^[0-9a-f]{64}$')
        run_dir = f.root / 'var/lib/agents-cloud-lab-dr' / RUN
        kept = json.loads((run_dir / 'kept/r1.json').read_text())
        self.assertEqual(kept, d)
        st = json.loads((f.fake / 'pg.json').read_text())
        self.assertIn('ac_dr_20261214_a_r1', st['dbs'])
        self.assertIn("LC_COLLATE 'en_US.UTF-8' LC_CTYPE 'en_GB.UTF-8'", st['create_sql'])
        self.assertIn('OWNER ac_dr_restore', st['create_sql'])
        dburl = (run_dir / 'r1/target/database-url').read_text()
        self.assertRegex(dburl, r'^postgres://ac_dr_restore:[0-9a-f]{48}@127\.0\.0\.1:5433/ac_dr_20261214_a_r1\?sslmode=disable&search_path=public\n$')
        for secret in (dburl.split(':')[2].split('@')[0], 'postgres://', 'fake tls key', 'custody material'):
            self.assertNotIn(secret, r.stdout)
        probe = json.loads((run_dir / 'r1/target/probe-source_keys.json').read_text())
        self.assertEqual((probe['node_ca_cert_file'], probe['node_ca_key_file'], probe['execution_signing_key_file']),
                         ('/etc/agents-cloud/private/node-ca.crt', '/etc/agents-cloud/private/node-ca.key',
                          '/etc/agents-cloud/private/execution.key'))
        for name, field, value in (('impersonating_origin', 'external_origin', 'https://127.0.0.1:18443'),
                                   ('missing_receipt', 'recovery_receipt_file', str(run_dir / 'r1/target/absent-receipt.json'))):
            self.assertEqual(json.loads((run_dir / ('r1/target/probe-%s.json' % name)).read_text())[field], value)
        self.assertIs(json.loads((run_dir / 'r1/target/tampered-receipt.json').read_text())['completed'], False)
        server = json.loads((run_dir / 'r1/target/server.json').read_text())
        self.assertEqual(server['listen'], '127.0.0.1:%d' % f.port)
        self.assertNotEqual(server['external_origin'], 'https://127.0.0.1:18443')
        calls = f.calls()
        restore = [c for c in calls if c.startswith('recovery restore')]
        self.assertEqual(len(restore), 1)
        self.assertNotIn('keys.bundle', restore[0])
        self.assertNotIn('--publication-backend', restore[0])
        self.assertIn(' --mode fenced --source-execution-key retained ', restore[0])
        self.assertEqual(d['receipt']['source_execution_key'], 'retained')
        self.assertTrue(any(c.startswith('recovery verify-key-bundle') for c in calls))
        order = [c.split()[1] for c in calls if c.startswith('recovery ')]
        self.assertEqual(order, ['verify-key-bundle', 'verify-restore', 'restore'])
        self.assertTrue(port_free(f.port), 'the target and the probes are stopped')
        journal = (run_dir / 'journal.jsonl').read_text()
        self.assertLess(journal.index('"create_database"'), journal.index('"restore"'))
        self.assertLess(journal.index('"restore"'), journal.index('"start_target"'))

    def test_sealed_entry_is_unsealed_with_the_custody_key_and_offhost_skips_the_bundle(self):
        f = self.fixture(sealed=True, custody=())
        r, d = f.restore(key_custody='offhost')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assert_pinned_restore(f, d)
        self.assertIsInstance(d['durations_s']['unseal'], float)
        self.assertIsNone(d['durations_s']['key_bundle_check'])
        self.assertIn('offhost', d['key_bundle']['result'])
        calls = [c for c in f.calls() if c.startswith('recovery ')]
        self.assertTrue(calls[0].startswith('recovery decrypt-backup'))
        self.assertIn(str(f.dir / 'custody/backup.key'), calls[0])
        self.assertFalse(any('verify-key-bundle' in c for c in calls))
        self.assertTrue(any('/unsealed/' + ENTRY1 in c for c in calls if c.startswith('recovery restore')))

    def test_wrong_manifest_pin_stops_before_copy_or_recovery(self):
        for sealed in (False, True):
            with self.subTest(sealed=sealed):
                f = self.fixture(sealed=sealed)
                r, d = f.restore(MANIFEST_SHA256='0' * 64)
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                self.assertIn('verification.json', d['refused'])
                self.assertFalse(any(c.startswith('recovery ') for c in f.calls()))
                self.assertFalse((f.root / 'var/lib/agents-cloud-lab-dr' / RUN / 'r1').exists())

    def test_committed_restore_requires_exact_stdout_before_startup(self):
        for fault in ('empty', 'lost', 'missing_newline', 'crlf', 'other_manifest', 'sync_failure'):
            with self.subTest(fault=fault):
                f = self.fixture()
                f.cli({'receipt_manifest': '0' * 64} if fault == 'other_manifest' else {'receipt_output': fault})
                r, d = f.restore()
                self.assertEqual(r.returncode, 4, r.stdout + r.stderr)
                self.assertEqual(d['failed_stage'], 'restore')
                if fault in ('empty', 'missing_newline', 'crlf'):
                    self.assertIn('receipt bytes mismatch', d['failed'])
                if fault == 'sync_failure':
                    self.assertIn('receipt cleanup sync failed', d['failed'])
                run_dir = f.root / 'var/lib/agents-cloud-lab-dr' / RUN
                self.assertTrue((run_dir / 'r1/target/restore-receipt.json').is_file())
                self.assertFalse((run_dir / 'r1/target/server-pinned.json').exists())
                self.assertNotIn('"start_target"', (run_dir / 'journal.jsonl').read_text())
                self.assertEqual(sum(c.startswith('recovery restore ') for c in f.calls()), 1)
                self.assertNotIn('fresh-exec', r.stdout + r.stderr)

    def test_sealed_entry_needs_the_backup_key(self):
        f = Fixture(self)
        f.install(sealed=True)
        f.custody()
        f.provision()
        r, d = f.restore()
        self.assertEqual(r.returncode, 2)
        self.assertIn('backup.key', d['refused'])

    def test_publication_backend_is_passed_when_in_custody(self):
        f = self.fixture(custody=('keys.bundle', 'wrapping.key', 'publication-backend.json'))
        r, d = f.restore()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        restore = [c for c in f.calls() if c.startswith('recovery restore')][0]
        self.assertIn('--publication-backend %s/custody/publication-backend.json' % f.dir, restore)

    def test_restored_state_failures_fail_the_run(self):
        cases = (
            ({'target_marker': 1}, 'marker_absent_in_target'),
            ({'original': {'marker_rows': 1, 'marker_after_snapshot': 0, 'ids': ['p1']}}, 'marker_on_original_after_snapshot'),
            ({'original': {'marker_rows': 1, 'marker_after_snapshot': 1, 'ids': ['p1', 'p9']}}, 'older_data_present'),
            ({'original': {'marker_rows': 1, 'marker_after_snapshot': 1, 'ids': []}}, 'older_data_present'),
            ({'target': {'ids': ['p1', 'p2'], 'projects_total': 2, 'nodes_total': 1, 'nodes_not_revoked': 1,
                         'unrevoked_sessions': 0, 'restorable_publications': 0}}, 'fencing_complete'),
            ({'target': {'ids': ['p1', 'p2'], 'projects_total': 2, 'nodes_total': 1, 'nodes_not_revoked': 0,
                         'unrevoked_sessions': 2, 'restorable_publications': 0}}, 'fencing_complete'),
            ({'target': {'ids': ['p1', 'p2'], 'projects_total': 2, 'nodes_total': 1, 'nodes_not_revoked': 0,
                         'unrevoked_sessions': 0, 'restorable_publications': 1}}, 'publications_restorable'),
        )
        for state, check in cases:
            with self.subTest(check=check, state=state):
                f = self.fixture()
                f.pg(state)
                r, d = f.restore()
                self.assertEqual(r.returncode, 5, r.stdout + r.stderr)
                self.assertEqual(d['verdict'], 'fail')
                self.assertEqual([k for k, v in d['checks'].items() if not v], [check])

    def test_receipt_and_probe_failures_fail_the_run(self):
        for cli, check in (({'same_keys': True}, 'fresh_keys'), ({'same_exec_key': True}, 'fresh_keys'),
                           ({'dropped': False}, 'verify_restore_dropped'),
                           ({'receipt_source_execution_key': 'compromised'}, 'receipt_complete_fenced'),
                           ({'serve_probe': 'probe-source_keys'}, 'startup_refusals_all_refused'),
                           ({'serve_probe': 'probe-changed_receipt'}, 'startup_refusals_all_refused'),
                           ({'unrelated_failure': 'probe-changed_receipt'}, 'startup_refusals_all_refused'),
                           ({'serve_probe': 'probe-missing_receipt'}, 'startup_refusals_all_refused')):
            with self.subTest(cli=cli):
                f = self.fixture()
                f.cli(cli)
                r, d = f.restore()
                self.assertEqual(r.returncode, 5, r.stdout + r.stderr)
                self.assertEqual([k for k, v in d['checks'].items() if not v], [check])
                self.assertTrue(port_free(f.port))
        f = self.fixture()
        f.cli({'serve_probe': 'probe-tampered_receipt'})
        r, d = f.restore()
        self.assertEqual(d['startup_refusals']['tampered_receipt']['result'], 'SERVED')
        self.assertEqual(d['startup_refusals']['impersonating_origin']['result'], 'refused')

    def test_a_snapshot_after_t0_fails(self):
        f = self.fixture()
        p = f.root / 'var/lib/agents-cloud-backup' / ENTRY1 / 'verification.json'
        rec = json.loads(p.read_text())
        rec['snapshot_at'] = '2099-01-01T00:00:00Z'
        p.write_text(json.dumps(rec))
        r, d = f.restore()
        self.assertEqual(r.returncode, 5, r.stdout)
        self.assertEqual([k for k, v in d['checks'].items() if not v], ['snapshot_before_t0'])

    def test_a_probe_that_hangs_is_stopped_and_fails(self):
        f = self.fixture()
        f.cli({'hang_probe': 'probe-wrong_execution_key'})
        body = f.compose('lw12-dr-restore.sh', f.restore_values()).replace('SERVE_WAIT_S, STOP_WAIT_S, PROBE_S = 180, 30, 20',
                                                                           'SERVE_WAIT_S, STOP_WAIT_S, PROBE_S = 60, 5, 2')
        r = subprocess.run([BASH, '-c', body], capture_output=True, text=True, timeout=120, env=f.env)
        d = doc_of(r.stdout)
        self.assertEqual(r.returncode, 5, r.stdout)
        self.assertEqual(d['startup_refusals']['wrong_execution_key']['result'], 'STILL_RUNNING')
        self.assertEqual([k for k, v in d['checks'].items() if not v], ['startup_refusals_all_refused'])

    def test_misbound_bundle_stops_before_verification_restore(self):
        f = self.fixture()
        f.cli({'bundle_digest': '0' * 64})
        r, d = f.restore()
        self.assertEqual(r.returncode, 4, r.stdout)
        self.assertIn('different backup manifest', d['failed'])
        self.assertFalse(any(c.startswith('recovery verify-restore') for c in f.calls()))

    def test_an_unsealed_entry_with_another_manifest_fails(self):
        f = self.fixture(sealed=True, custody=())
        f.cli({'decrypt_digest': '0' * 64})
        r, d = f.restore(key_custody='offhost')
        self.assertEqual(r.returncode, 4, r.stdout)
        self.assertIn('manifest digest differs', d['failed'])
        self.assertFalse(any(c.startswith('recovery verify-restore') for c in f.calls()))
        f = self.fixture()
        (f.root / 'var/lib/agents-cloud-backup' / ENTRY1 / 'manifest.json').write_text('{"tampered": true}')
        r, d = f.restore()
        self.assertEqual(r.returncode, 4, r.stdout)
        self.assertIn('manifest.json digest differs', d['failed'])

    def test_a_failed_step_stops_and_reports(self):
        for fail in ('verify-restore', 'restore', 'verify-key-bundle'):
            with self.subTest(fail=fail):
                f = self.fixture()
                f.cli({'fail': fail})
                r, d = f.restore()
                self.assertEqual(r.returncode, 4, r.stdout)
                self.assertEqual(d['verdict'], 'failed')
                self.assertIn('restore exited 1' if fail == 'restore' else 'injected', d['failed_detail'])
                self.assertTrue((f.root / 'var/lib/agents-cloud-lab-dr' / RUN / 'kept/r1.json').exists())
        f = self.fixture()
        f.pg(psql_fail='CREATE DATABASE')
        r, d = f.restore()
        self.assertEqual(r.returncode, 4)
        self.assertEqual(d['failed_stage'], 'provision_target')
        self.assertFalse(any(c.startswith('recovery restore') for c in f.calls()))

    def test_a_target_that_never_serves_is_stopped(self):
        f = self.fixture()
        f.cli({'never_serve': True})
        body = f.compose('lw12-dr-restore.sh', f.restore_values()).replace('SERVE_WAIT_S, STOP_WAIT_S, PROBE_S = 180, 30, 20',
                                                                           'SERVE_WAIT_S, STOP_WAIT_S, PROBE_S = 2, 5, 2')
        r = subprocess.run([BASH, '-c', body], capture_output=True, text=True, timeout=120, env=f.env)
        d = doc_of(r.stdout)
        self.assertEqual(r.returncode, 4)
        self.assertEqual(d['failed_stage'], 'startup')
        self.assertEqual(d['target_stop_on_failure']['signal'], 'SIGTERM')

    def test_sigterm_stops_the_target(self):
        f = self.fixture()
        f.cli({'never_serve': True})
        p = subprocess.Popen([BASH, '-c', f.compose('lw12-dr-restore.sh', f.restore_values())], stdout=subprocess.PIPE, text=True,
                             env=f.env, start_new_session=True)
        deadline = time.time() + 60
        while 'start_target' not in ((f.root / 'var/lib/agents-cloud-lab-dr' / RUN / 'journal.jsonl').read_text()
                                     if (f.root / 'var/lib/agents-cloud-lab-dr' / RUN / 'journal.jsonl').exists() else ''):
            self.assertLess(time.time(), deadline)
            time.sleep(0.1)
        time.sleep(0.5)
        py = [int(x) for x in subprocess.run(['pgrep', '-g', str(p.pid), '-f', ' -I - lw12-'], capture_output=True, text=True).stdout.split()]
        for pid in py:
            os.kill(pid, signal.SIGTERM)
        out, _ = p.communicate(timeout=60)
        d = doc_of(out)
        self.assertEqual(p.returncode, 4)
        self.assertEqual(d['signal'], 'SIGTERM')
        self.assertEqual(d['target_stop_on_failure']['signal'], 'SIGTERM')


def record_time(s):
    import calendar
    m = re.match(r'^(.{19})(\.\d+)?Z$', s)
    return calendar.timegm(time.strptime(m.group(1), '%Y-%m-%dT%H:%M:%S')) + float('0' + (m.group(2) or '.0'))


# ----------------------------------------------------------------- cleanup ---
class Cleanup(unittest.TestCase):
    def test_after_a_run(self):
        f = Fixture(self)
        f.install()
        f.custody()
        f.provision()
        r, d = f.restore()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        st = json.loads((f.fake / 'pg.json').read_text())
        st['dbs'].append('ac_backup_verify_' + 'b' * 32)
        st['dbs'].append('ac_rn_0123456789ab')
        (f.fake / 'pg.json').write_text(json.dumps(st))
        r, c = f.cleanup('1')
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertEqual(c['verdict'], 'clean')
        self.assertEqual(sorted(c['databases_dropped']), sorted(['ac_dr_20261214_a_r1', 'ac_backup_verify_' + 'b' * 32]))
        st = json.loads((f.fake / 'pg.json').read_text())
        self.assertEqual(st['dbs'], ['ac_rn_0123456789ab'])
        run_dir = f.root / 'var/lib/agents-cloud-lab-dr' / RUN
        self.assertFalse((run_dir / 'r1').exists())
        kept = json.loads((run_dir / 'kept/r1.cleanup.json').read_text())
        self.assertEqual(kept['receipt_sha256'], d['receipt']['sha256'])
        self.assertTrue((run_dir / 'kept/r1.json').exists())
        self.assertTrue((f.dir / 'custody/keys.bundle').exists())
        self.assertTrue((f.root / 'var/lib/agents-cloud-backup' / ENTRY1 / 'verification.json').exists())
        r, c = f.cleanup('1')
        self.assertEqual(r.returncode, 0)
        self.assertFalse(c['run_directory_present'])

    def test_stops_a_left_target(self):
        f = Fixture(self)
        f.install()
        f.custody()
        f.provision()
        run_dir = f.root / 'var/lib/agents-cloud-lab-dr' / RUN
        (run_dir / 'r1/target').mkdir(parents=True)
        cfg = str(run_dir / 'r1/target/server.json')
        cp = str(f.root / 'opt/agents-cloud/bin/control-plane')
        def dummy_process():
            process = subprocess.Popen(['sleep', '300'])
            # Cleanups run in reverse order. Reap each child even if setup fails.
            self.addCleanup(process.wait, timeout=10)
            self.addCleanup(process.kill)
            return process

        sleeper = dummy_process()
        other = dummy_process()
        write(f.root / 'proc' / str(sleeper.pid) / 'cmdline', '\0'.join(['runuser', '-u', ME, '--', cp, '--config', cfg]) + '\0')
        write(f.root / 'proc' / str(other.pid) / 'cmdline', '\0'.join([cp, '--config', '/etc/agents-cloud/control-plane.json']) + '\0')
        # Reap the target while cleanup is waiting and mirror Linux /proc.
        # Otherwise a zombie stays visible for the entire termination timeout.
        with ThreadPoolExecutor(max_workers=1) as pool:
            cleanup = pool.submit(f.cleanup, '1')
            self.assertEqual(sleeper.wait(10), -signal.SIGTERM)
            (f.root / 'proc' / str(sleeper.pid) / 'cmdline').unlink()
            r, c = cleanup.result()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(c['processes_found'], 1)
        self.assertEqual(c['processes_killed'], 0)
        self.assertIsNone(other.poll(), 'the original control plane is not touched')
        self.assertEqual(c['verdict'], 'clean')

    def test_wrong_confirmation_is_refused(self):
        f = Fixture(self)
        f.install()
        f.custody()
        f.provision()
        r, d = f.restore()
        self.assertEqual(r.returncode, 0, r.stdout)
        for confirm in ('cleanup:%s:2' % RUN, 'cleanup:lw12-20261214-b:1', 'restore:%s:1' % RUN):
            r = f.run('lw12-dr-cleanup.sh', {'BOOT_ID': BOOT, 'RUN': RUN, 'N': '1', 'LAB_CONFIRM': '--lab-confirm=' + confirm})
            self.assertEqual(r.returncode, 2, confirm)
            self.assertIn('LAB_CONFIRM', r.stdout)
        self.assertTrue((f.root / 'var/lib/agents-cloud-lab-dr' / RUN / 'r1').is_dir())

    def test_refuses_a_foreign_directory(self):
        f = Fixture(self)
        run_dir = f.root / 'var/lib/agents-cloud-lab-dr' / RUN
        run_dir.mkdir(parents=True)
        os.symlink('/tmp', str(run_dir / 'r1'))
        r, c = f.cleanup('1')
        self.assertEqual(r.returncode, 2)
        self.assertTrue(os.path.exists('/tmp'))


# ----------------------------------------------------------------- observe ---
class Observe(unittest.TestCase):
    def test_reads_the_schedule_and_entries(self):
        f = Fixture(self)
        f.install(sealed=True)
        r = f.run('lw12-dr-observe.sh', {'RUN': RUN})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        d = doc_of(r.stdout)
        self.assertEqual(d['observation'], 'complete')
        self.assertEqual(d['release_sha256']['control-plane'], f.pins['control-plane'])
        self.assertEqual([e['name'] for e in d['entries']], [ENTRY1, ENTRY2])
        self.assertTrue(all(e['verified'] and e['encrypted'] for e in d['entries']))
        self.assertEqual(d['status']['success'], True)
        self.assertEqual(record.backup_duration_s(d['status'], d['schedule']), 7.5)
        timer = d['units']['agents-cloud-control-plane-backup.timer']
        self.assertEqual(timer['RandomizedDelayUSec'], '30min')
        self.assertEqual(record.schedule_interval_s(timer['TimersCalendar']), 86400)
        self.assertEqual(record.duration_s(timer['RandomizedDelayUSec']), 1800)
        self.assertIsNone(d['scratch_cluster'])
        f.provision()
        d = doc_of(f.run('lw12-dr-observe.sh', {'RUN': RUN}).stdout)
        self.assertEqual(d['scratch_cluster']['status'], 'online')
        self.assertIn('scratch.url', d['drill_state'])
        self.assertNotIn('postgres://', json.dumps(d))

    def test_ambiguous_timer_properties_do_not_supply_a_schedule(self):
        f = Fixture(self)
        f.install()
        for prop, extra in (('TimersCalendar', '{ OnCalendar=weekly }'),
                            ('RandomizedDelayUSec', '1h'),
                            ('TimersCalendar', 'x' * 201)):
            with self.subTest(prop=prop, extra=extra):
                script = FAKE_SYSTEMCTL.replace('#!PY', '#!' + PY)
                if len(extra) > 200:
                    script = script.replace('next_elapse=Tue', 'next_elapse=' + extra)
                else:
                    script = script.replace('TimersCalendar=', prop + '=' + extra + r'\nTimersCalendar=')
                write(f.bin / 'systemctl', script, 0o755)
                r = f.run('lw12-dr-observe.sh', {'RUN': RUN})
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                timer = doc_of(r.stdout)['units']['agents-cloud-control-plane-backup.timer']
                self.assertIsNone(timer[prop])

    def test_an_entry_without_a_record_is_not_verified(self):
        f = Fixture(self)
        broot = f.install()
        os.remove(str(broot / ENTRY1 / 'verification.json'))
        rec = json.loads((broot / ENTRY2 / 'verification.json').read_text())
        rec['name'] = ENTRY1
        (broot / ENTRY2 / 'verification.json').write_text(json.dumps(rec))
        (broot / 'cp-junk').mkdir()
        d = doc_of(f.run('lw12-dr-observe.sh', {'RUN': RUN}).stdout)
        self.assertEqual([(e['name'], e['verified']) for e in d['entries']], [(ENTRY1, False), (ENTRY2, False)])
        self.assertEqual(d['entries_total'], 2)

    def test_unconfigured_schedule_is_refused_observation(self):
        f = Fixture(self)
        r = f.run('lw12-dr-observe.sh', {'RUN': RUN})
        self.assertEqual(r.returncode, 3)
        self.assertEqual(doc_of(r.stdout)['observation'], 'refused')


# ------------------------------------------------------------------ record ---
INSTALL_TOOL_PINNED = '''PLACEHOLDER = '<pinned at merge>'
RELEASE_PINS = {
    'bin/control-plane': '%s',
    'bin/control-plane-recovery': '%s',
    'bin/vmctl': PLACEHOLDER,
}
'''


class Record(unittest.TestCase):
    def tool(self, cp='a' * 64, rec='b' * 64):
        d = Path(tempfile.mkdtemp(prefix='lw12r-'))
        self.addCleanup(shutil.rmtree, str(d), True)
        p = d / 'tool.py'
        p.write_text(INSTALL_TOOL_PINNED % (cp, rec))
        return p

    def test_pins_refuse_until_release_n_is_pinned(self):
        unpinned = "'bin/control-plane': PLACEHOLDER" in (LAB / 'release_n_lab02_install.py').read_text()
        self.assertEqual(record.main(['pins']), 2 if unpinned else 0)
        p = self.tool()
        self.assertEqual(record.release_pins(str(p)), {'bin/control-plane': 'a' * 64, 'bin/control-plane-recovery': 'b' * 64})
        for cp, rec in (('PLACEHOLDER', 'b' * 64), ('a' * 64, 'B' * 64), ('a' * 63, 'b' * 64)):
            src = INSTALL_TOOL_PINNED % (cp, rec)
            if cp == 'PLACEHOLDER':
                src = src.replace("'PLACEHOLDER'", 'PLACEHOLDER')
            p.write_text(src)
            with self.assertRaises(record.Refused):
                record.release_pins(str(p))
        p.write_text("RELEASE_PINS = {'bin/control-plane': x(), 'bin/control-plane-recovery': 'b'}\n")
        with self.assertRaises(record.Refused):
            record.release_pins(str(p))

    def evidence(self, entries=(0, 1, 0), key_custody='onhost'):
        d = Path(tempfile.mkdtemp(prefix='lw12e-'))
        self.addCleanup(shutil.rmtree, str(d), True)
        rel = {'control-plane': 'a' * 64, 'control-plane-recovery': 'b' * 64}
        schedule = {'encrypted': False, 'custody_identity_configured': False, 'offsite_configured': False}
        status = {'success': True, 'finished_at': '2026-12-14T03:03:27Z', 'encrypted': False,
                  'offsite': {'result': 'not_configured'}, 'stages': backup_stages()}
        units = {'agents-cloud-control-plane.service': {'ActiveState': 'active'},
                 'agents-cloud-control-plane-backup.timer': {'ActiveState': 'active',
                                                             'TimersCalendar': '{ OnCalendar=*-*-* 02:30:00 UTC ; next_elapse=x }',
                                                             'RandomizedDelayUSec': '30min'}}
        def put(name, obj):
            prefix = '' if name.startswith('key-bundle-') else 'qga stdout\n'
            (d / name).write_text(prefix + json.dumps(obj) + '\n')
        inventory = [
            {'name': 'cp-20261214T030320Z', 'verified': True, 'encrypted': False,
             'manifest_sha256': 'c' * 64, 'snapshot_at': '2026-12-14T03:03:20Z'},
            {'name': 'cp-20261214T020320Z', 'verified': True, 'encrypted': True,
             'manifest_sha256': 'd' * 64, 'snapshot_at': '2026-12-14T02:03:20Z'},
        ]
        put('observe-before.json', {'observation': 'complete', 'run': RUN, 'release_sha256': dict(rel, vmctl='v' * 64), 'units': units,
                                    'schedule': schedule, 'status': status, 'scratch_cluster': None, 'entries': inventory})
        put('observe-final.json', {'observation': 'complete', 'run': RUN, 'release_sha256': rel, 'units': units,
                                   'schedule': schedule, 'status': status, 'scratch_cluster': None})
        put('scratch-provision.json', {'verdict': 'provisioned', 'run': RUN, 'role_attributes': {'super': False}})
        put('scratch-destroy.json', {'verdict': 'destroyed', 'run': RUN})
        for n, index in enumerate(entries, 1):
            backup = inventory[index]
            entry, msha = backup['name'], backup['manifest_sha256']
            put('r%d.json' % n, {
                'run': RUN, 'n': n, 'entry': entry, 'verdict': 'pass', 'key_custody': key_custody, 'release_sha256': rel,
                'manifest_pin_sha256': msha,
                'checks': {'served': True, 'fencing_complete': True, 'receipt_bytes_match': True, 'startup_receipt_pinned': True,
                           'snapshot_before_t0': True, 'receipt_complete_fenced': True, 'fresh_keys': True,
                           'verify_restore_dropped': True, 'marker_absent_in_target': True,
                           'marker_on_original_after_snapshot': True, 'older_data_present': True,
                           'publications_restorable': True, 'target_stopped': True, 'startup_refusals_all_refused': True,
                           **({'key_bundle_verified': True} if key_custody == 'onhost' else {})},
                'startup_refusals': {p: {'result': 'refused', 'exit': 1,
                                         'reason': KEY_REASON if p in ('wrong_execution_key', 'source_keys') else RECEIPT_REASON}
                                     for p in record.PROBES},
                'volume': {'artifact_references': 0},
                'restored_state': {'manifest_artifact_references': 0, 'restorable_publications': 0,
                                   'marker_rows_target': 0, 'marker_after_snapshot_original': 1, 'projects_missing_in_target': 0,
                                   'projects_at_snapshot_original': 3, 'nodes_not_revoked': 0, 'unrevoked_sessions': 0},
                'receipt': {'mode': 'fenced', 'completed': True, 'keys_differ_from_source': True, 'sha256': 'f' * 64,
                            'source_execution_key': 'retained', 'backup_manifest_sha256': msha, 'source_snapshot_at': backup['snapshot_at'],
                            'total_ms': 1500,
                            'stages': [{'name': name, 'duration_ms': 100} for name in (
                                'verify_backup', 'target_configuration', 'keys', 'artifacts', 'target_preflight',
                                'pg_restore', 'verify_and_fence', 'install_keys')],
                            'artifacts': {'references': 0, 'verified': 0, 'logical_mib': 0, 'duration_ms': 1}},
                'entry_record': {'manifest_sha256': msha, 'encrypted': backup['encrypted'],
                                 'snapshot_at': '2026-12-14T%02d:03:20+02:00' % (5 - index)},
                'key_bundle': {'result': 'verified', 'backup_manifest_sha256': msha,
                               'keys': {'execution_signing_public_key': 'src-exec', 'node_ca_cert_sha256': 'a' * 64}}
                              if key_custody == 'onhost' else {'result': 'offhost: attach'},
                'times_utc': {'t0': '2026-12-14T10:00:%02d.000Z' % n,
                              't_serving': '2026-12-14T10:00:%02d.000Z' % (30 + 2*n)},
                'rpo_s': 25000.0 + 3600 * index + n, 'durations_s': {'rto_total': 30.0 + n, 'copy': 1.0, 'unseal': 0.0,
                    'key_bundle_check': None if key_custody == 'offhost' else 1.0, 'verify_restore': 2.0,
                    'provision_target': 3.0, 'restore': 10.0, 'startup': 12.0}})
            put('cleanup-r%d.json' % n, {'verdict': 'clean', 'run': RUN, 'n': n, 'receipt_sha256': 'f' * 64})
            put('observe-after-r%d.json' % n, {'observation': 'complete', 'run': RUN, 'units': units, 'schedule': schedule, 'status': status})
            if key_custody == 'offhost':
                put('key-bundle-r%d.json' % n, {'key_bundle': 'verified', 'backup_manifest_sha256': msha,
                                                 'keys': {'execution_signing_public_key': 'src-exec', 'node_ca_cert_sha256': 'a' * 64}})
        return d

    def evaluate(self, d, key_custody='onhost', objectives=None):
        return record.evaluate(str(d), key_custody, objectives, str(self.tool()))

    def test_a_passing_drill(self):
        s = self.evaluate(self.evidence())
        self.assertEqual(s['failures'], [])
        self.assertEqual(s['drill'], 'pass')
        self.assertEqual(s['distinct_entries'], 2)
        self.assertEqual(s['measured']['rto_s'], {'min': 31.0, 'max': 33.0})
        self.assertEqual(s['measured']['drill_rpo_s'], {'min': 25001.0, 'max': 28602.0})
        self.assertEqual(s['measured']['schedule_worst_case_rpo_s'], 86400 + 1800 + 7.0)
        self.assertIn('not judged', s['objectives']['status'])
        s = self.evaluate(self.evidence(key_custody='offhost'), key_custody='offhost')
        self.assertEqual(s['failures'], [])
        md = record.markdown(s)
        self.assertIn('| r1 | `cp-20261214T030320Z` |', md)
        self.assertIn('Objectives: not judged', md)

    def test_publication_evidence(self):
        d = self.evidence()
        path = d / 'r2.json'
        doc = doc_of(path.read_text())
        artifacts, state = doc['receipt']['artifacts'], doc['restored_state']
        counts = ((doc['volume'], 'artifact_references'), (artifacts, 'references'), (artifacts, 'verified'),
                  (state, 'manifest_artifact_references'), (state, 'restorable_publications'))

        def check(valid):
            path.write_text(json.dumps(doc) + '\n')
            result = self.evaluate(d, objectives={'rpo_s': 90000, 'rto_s': 60, 'decided_by': 'fixture'})
            self.assertEqual(result['drill'], 'pass' if valid else 'fail')
            self.assertEqual(result['objectives']['status'] == 'judged', valid)
            self.assertEqual(result['runs'][1]['pass'], valid)
            for name in ('rpo_s', 'rto_s'):
                self.assertEqual(result['runs'][1][name] is not None, valid)
                self.assertIsNotNone(result['runs'][0][name])

        check(True)
        artifacts['logical_mib'] = 1
        check(False)
        artifacts['logical_mib'] = 0
        for parent, key in counts + ((artifacts, 'logical_mib'), (artifacts, 'duration_ms')):
            original = parent.pop(key)
            with self.subTest(missing=key):
                check(False)
            mismatched = (1,) if key not in ('logical_mib', 'duration_ms') else ()
            for value in (None, False, 0.0, '0', -1, 2**63) + mismatched:
                with self.subTest(field=key, value=value):
                    parent[key] = value
                    check(False)
            parent[key] = original
        for parent, key in ((doc, 'volume'), (doc, 'restored_state'), (doc['receipt'], 'artifacts')):
            original = parent[key]
            parent[key] = [1]
            with self.subTest(malformed=key):
                check(False)
            parent[key] = original
        before = d / 'observe-before.json'
        inventory = doc_of(before.read_text())
        for encrypted in (False, True):
            inventory['entries'][1]['encrypted'] = doc['entry_record']['encrypted'] = encrypted
            before.write_text(json.dumps(inventory) + '\n')
            for n in (0, 3, 100000, 100001):
                with self.subTest(encrypted=encrypted, count=n):
                    for parent, key in counts:
                        parent[key] = n
                    artifacts['logical_mib'] = n * 4
                    check(n <= 100000)
                    if n == 3:
                        artifacts.update(logical_mib=0, duration_ms=0)
                        check(True)

    def test_restore_evidence_requires_manifest_and_receipt_pins(self):
        for case, mutate in (
                ('missing manifest pin', lambda doc: doc.pop('manifest_pin_sha256')),
                ('changed manifest pin', lambda doc: doc.update(manifest_pin_sha256='0' * 64)),
                ('missing publication check', lambda doc: doc['checks'].pop('publications_restorable')),
                ('missing custody check', lambda doc: doc['checks'].pop('key_bundle_verified')),
                ('missing byte check', lambda doc: doc['checks'].pop('receipt_bytes_match')),
                ('missing startup check', lambda doc: doc['checks'].pop('startup_receipt_pinned')),
                ('nonboolean startup check', lambda doc: doc['checks'].update(startup_receipt_pinned=1)),
                ('wrong source key', lambda doc: doc['receipt'].update(source_execution_key='compromised')),
                ('changed receipt digest', lambda doc: doc['receipt'].update(sha256='0' * 64)),
                ('missing changed probe', lambda doc: doc['startup_refusals'].pop('changed_receipt')),
                ('wrong exit', lambda doc: doc['startup_refusals']['changed_receipt'].update(exit=0)),
                ('boolean exit', lambda doc: doc['startup_refusals']['changed_receipt'].update(exit=True)),
                ('generic failure', lambda doc: doc['startup_refusals']['changed_receipt'].update(reason='startup failed')),
                ('wrong key refusal', lambda doc: doc['startup_refusals']['source_keys'].update(reason=RECEIPT_REASON)),
                ('wrong receipt refusal', lambda doc: doc['startup_refusals']['changed_receipt'].update(reason=KEY_REASON))):
            with self.subTest(case=case):
                d = self.evidence()
                path = d / 'r2.json'
                doc = doc_of(path.read_text())
                mutate(doc)
                path.write_text(json.dumps(doc) + '\n')
                result = self.evaluate(d, objectives={'rpo_s': 90000, 'rto_s': 60, 'decided_by': 'fixture'})
                self.assertEqual(result['drill'], 'fail')
                self.assertIn('not judged', result['objectives']['status'])
                self.assertFalse(result['runs'][1]['pass'])
        # Even two identical digest fields must contain exactly 64 lowercase hex characters.
        for digest in ('F' * 64, 'f' * 64 + '\n', 10**63):
            with self.subTest(malformed_digest=digest):
                d = self.evidence()
                for path in (d / 'r1.json', d / 'cleanup-r1.json'):
                    doc = doc_of(path.read_text())
                    if 'receipt' in doc:
                        doc['receipt']['sha256'] = digest
                    else:
                        doc['receipt_sha256'] = digest
                    path.write_text(json.dumps(doc) + '\n')
                self.assertEqual(self.evaluate(d)['drill'], 'fail')
        for digest in (None, '0' * 64, 'f' * 64 + '\n', 1):
            with self.subTest(cleanup_digest=digest):
                d = self.evidence()
                path = d / 'cleanup-r1.json'
                doc = doc_of(path.read_text())
                if digest is None:
                    doc.pop('receipt_sha256')
                else:
                    doc['receipt_sha256'] = digest
                path.write_text(json.dumps(doc) + '\n')
                self.assertEqual(self.evaluate(d)['drill'], 'fail')

    def test_restore_requires_one_verified_backup_in_the_initial_inventory(self):
        for case, mutate in (
                ('missing inventory', lambda doc: doc.pop('entries')),
                ('malformed inventory', lambda doc: doc.update(entries={})),
                ('absent entry', lambda doc: doc['entries'].pop()),
                ('duplicate entry', lambda doc: doc['entries'].append(doc['entries'][1])),
                ('unknown name', lambda doc: doc['entries'][1].update(name=ENTRY1)),
                ('unverified', lambda doc: doc['entries'][1].update(verified=False)),
                ('bad verification type', lambda doc: doc['entries'][1].update(verified=1)),
                ('another digest', lambda doc: doc['entries'][1].update(manifest_sha256='e' * 64)),
                ('missing encryption flag', lambda doc: doc['entries'][1].pop('encrypted')),
                ('different encryption', lambda doc: doc['entries'][1].update(encrypted=False)),
                ('invalid time', lambda doc: doc['entries'][1].update(snapshot_at=None)),
                ('different snapshot', lambda doc: doc['entries'][1].update(snapshot_at='2026-12-14T02:03:20.000000001Z'))):
            with self.subTest(case=case):
                d = self.evidence()
                path = d / 'observe-before.json'
                doc = json.loads(path.read_text().splitlines()[-1])
                mutate(doc)
                path.write_text(json.dumps(doc) + '\n')
                result = self.evaluate(d, objectives={'rpo_s': 90000, 'rto_s': 60, 'decided_by': 'fixture'})
                self.assertEqual(result['drill'], 'fail')
                self.assertIn('r2: expected one matching verified entry in observe-before', result['failures'])
                self.assertFalse(result['runs'][1]['pass'])
                self.assertLess(result['distinct_entries'], 2)
                self.assertIn('not judged', result['objectives']['status'])
                if result['distinct_entries'] == 1:
                    self.assertEqual(result['measured']['drill_rpo_s']['max'], 25003.0)

    def test_schedule_requires_complete_observations_in_the_same_window(self):
        for phase, key, value, reason in (
                ('before', 'run', '', 'invalid RUN'),
                ('before', 'run', None, 'invalid RUN'),
                ('final', 'run', None, 'different RUN'),
                ('final', 'run', 'lw12-20261214-b', 'different RUN'),
                ('before', 'observation', 'refused', 'observe-before is not complete'),
                ('final', 'observation', None, 'observe-final is not complete'),
                ('final', 'scratch_cluster', None, 'scratch cluster')):
            with self.subTest(phase=phase, key=key, value=value):
                d = self.evidence()
                path = d / ('observe-%s.json' % phase)
                doc = json.loads(path.read_text().splitlines()[-1])
                if value is None:
                    del doc[key]
                else:
                    doc[key] = value
                path.write_text(json.dumps(doc) + '\n')
                result = self.evaluate(d, objectives={'rpo_s': 90000, 'rto_s': 60, 'decided_by': 'fixture'})
                self.assertEqual(result['drill'], 'fail')
                self.assertTrue(any(reason in f for f in result['failures']), result['failures'])
                self.assertIn('not judged', result['objectives']['status'])

    def test_schedule_rpo_requires_valid_stage_durations(self):
        d = self.evidence()
        path = d / 'observe-before.json'
        doc = json.loads(path.read_text().splitlines()[-1])
        objectives = {'rpo_s': 88205, 'rto_s': 60, 'decided_by': 'fixture'}
        baseline = self.evaluate(d, objectives=objectives)
        self.assertEqual(baseline['measured']['schedule_worst_case_rpo_s'], 88207)
        self.assertFalse(baseline['objectives']['rpo_met'])
        stages = backup_stages()
        del stages[3]['duration_ms']
        malformed = [None, [], {}, 'bad', [None], [stages[0], []], stages]
        for bad in (None, True, False, -1, 0.1, '1000', 'bad', 2**63, 10**400):
            stages = backup_stages()
            stages[3]['duration_ms'] = bad
            malformed.append(stages)
        for stages in malformed:
            with self.subTest(stages=stages):
                doc['status']['stages'] = stages
                path.write_text(json.dumps(doc) + '\n')
                result = self.evaluate(d, objectives=objectives)
                self.assertEqual(result['drill'], 'fail')
                self.assertIn('invalid scheduled backup stages before the window', result['failures'])
                self.assertIsNone(result['measured']['schedule_worst_case_rpo_s'])
                self.assertIsNone(result['measured']['schedule_worst_case_rpo_basis']['backup_duration_s'])
                self.assertEqual(result['measured']['drill_rpo_s'], baseline['measured']['drill_rpo_s'])
                self.assertEqual(result['objectives'], {'status': 'not judged: invalid backup schedule evidence'})

        doc['status']['stages'] = backup_stages()
        doc['status']['stages'][3]['duration_ms'] = 0
        path.write_text(json.dumps(doc) + '\n')
        result = self.evaluate(d, objectives=objectives)
        self.assertEqual(result['failures'], [])
        self.assertEqual(result['measured']['schedule_worst_case_rpo_s'], 88204)
        self.assertTrue(result['objectives']['rpo_met'])

    def test_schedule_stages_match_successful_producer_order(self):
        for sealed, identity, result, duration in (
                (False, False, 'not_configured', 7), (False, True, 'not_configured', 7.1),
                (True, False, 'not_configured', 7.5), (True, True, 'not_configured', 7.6),
                (True, False, 'succeeded', 9.25), (True, True, 'failed', 9.35), (True, True, 'timed_out', 9.35)):
            with self.subTest(sealed=sealed, identity=identity, result=result):
                configured = result != 'not_configured'
                schedule = {'encrypted': sealed, 'custody_identity_configured': identity, 'offsite_configured': configured}
                stages = backup_stages(sealed, identity, configured)
                status = {'encrypted': sealed, 'offsite': {'result': result}, 'stages': stages}

                def measured(**updates):
                    return record.backup_duration_s(dict(status, **updates), schedule)

                self.assertEqual(measured(), duration)
                for i, stage in enumerate(stages):
                    self.assertIsNone(measured(stages=stages[:i] + stages[i+1:]))
                    self.assertIsNone(measured(stages=stages[:i] + [stage] + stages[i:]))
                self.assertIsNone(measured(stages=stages[::-1]))
                self.assertIsNone(measured(stages=stages + [{'name': 'other', 'duration_ms': 0}]))
                self.assertIsNone(measured(encrypted=not sealed))
                self.assertIsNone(measured(encrypted=int(sealed)))
                self.assertIsNone(measured(offsite=None))
                self.assertIsNone(measured(offsite={'result': 'skipped'}))
                self.assertIsNone(measured(offsite={'result': 'not_configured' if configured else 'succeeded'}))
                for flag in schedule:
                    for invalid in (None, int(schedule[flag]), not schedule[flag]):
                        self.assertIsNone(record.backup_duration_s(status, {**schedule, flag: invalid}))
        self.assertIsNone(record.backup_duration_s(
            {'encrypted': False, 'offsite': {'result': 'failed'}, 'stages': backup_stages(offsite=True)},
            {'encrypted': False, 'offsite_configured': True, 'custody_identity_configured': False}))

    def test_offsite_seal_recheck_in_every_observation(self):
        d = self.evidence()
        objectives = {'rpo_s': 88209, 'rto_s': 60, 'decided_by': 'fixture'}
        for path in d.glob('observe-*.json'):
            doc = doc_of(path.read_text())
            doc['schedule'].update(encrypted=True, offsite_configured=True)
            doc['status'].update(encrypted=True, offsite={'result': 'succeeded'},
                                 stages=backup_stages(sealed=True, offsite=True))
            path.write_text(json.dumps(doc) + '\n')
        # The 250 ms local recheck alone takes this sample over the objective.
        result = self.evaluate(d, objectives=objectives)
        self.assertEqual(result['failures'], [])
        self.assertEqual(result['measured']['schedule_worst_case_rpo_s'], 88209.25)
        self.assertIs(result['objectives']['rpo_met'], False)

        for observation, outcome in (('before', 'succeeded'), ('after-r1', 'failed'), ('final', 'timed_out')):
            path = d / ('observe-%s.json' % observation)
            doc = doc_of(path.read_text())
            status = doc['status']
            status['offsite']['result'] = outcome
            stages = status['stages']
            self.assertEqual([s['name'] for s in stages[-3:]], ['offsite', 'recheck_seal', 'retention'])
            hook, recheck, retention = stages[-3:]
            for case, tail in (('missing', [hook, retention]),
                               ('duplicate', [hook, recheck, recheck, retention]),
                               ('before hook', [recheck, hook, retention])):
                with self.subTest(observation=observation, case=case):
                    status['stages'] = stages[:-3] + tail
                    path.write_text(json.dumps(doc) + '\n')
                    result = self.evaluate(d, objectives=objectives)
                    self.assertEqual(result['drill'], 'fail')
                    self.assertIsNone(result['measured']['schedule_worst_case_rpo_s'])
                    self.assertEqual(result['objectives'], {'status': 'not judged: invalid backup schedule evidence'})
            status['stages'] = stages
            path.write_text(json.dumps(doc) + '\n')
            self.assertEqual(self.evaluate(d, objectives=objectives)['failures'], [])

    def test_incomplete_schedule_stages_prevent_objective_judgment(self):
        for observation in ('before', 'after-r1', 'final'):
            with self.subTest(observation=observation):
                d = self.evidence()
                path = d / ('observe-%s.json' % observation)
                doc = doc_of(path.read_text())
                del doc['status']['stages'][3]
                path.write_text(json.dumps(doc) + '\n')
                result = self.evaluate(d, objectives={'rpo_s': 88205, 'rto_s': 60, 'decided_by': 'fixture'})
                self.assertEqual(result['drill'], 'fail')
                self.assertIsNone(result['measured']['schedule_worst_case_rpo_s'])
                self.assertEqual(result['objectives'], {'status': 'not judged: invalid backup schedule evidence'})

    def test_schedule_finish_order_uses_instants(self):
        for first, last, expected in (
                ('2026-12-14T05:45:09+01:00', '2026-12-14T04:45:09Z', None),
                ('2026-12-14T04:45:09Z', '2026-12-14T04:45:09.000000001Z', None),
                ('2026-12-14T04:45:09.000000001Z', '2026-12-14T04:45:09Z', 'backwards'),
                ('2026-12-14T04:45:09Z', '2026-12-14T05:45:09+02:00', 'backwards'),
                (None, '2026-12-14T04:45:09Z', 'invalid status.json finished_at before'),
                ('2026-12-14T04:45:09Z', '2026-12-14T04:45:09+24:00', 'invalid status.json finished_at after')):
            with self.subTest(first=first, last=last):
                d = self.evidence()
                for phase, value in (('before', first), ('final', last)):
                    path = d / ('observe-%s.json' % phase)
                    doc = json.loads(path.read_text().splitlines()[-1])
                    doc['status']['finished_at'] = value
                    path.write_text(json.dumps(doc) + '\n')
                result = self.evaluate(d, objectives={'rpo_s': 90000, 'rto_s': 60, 'decided_by': 'fixture'})
                if expected is None:
                    self.assertEqual(result['failures'], [])
                else:
                    self.assertEqual(result['drill'], 'fail')
                    self.assertTrue(any(expected in f for f in result['failures']), result['failures'])
                    self.assertIn('not judged', result['objectives']['status'])

    def test_timing_evidence_must_match_each_restore(self):
        for key, value in (('rpo_s', 1), ('rpo_s', True), ('rpo_s', None),
                           ('times_utc.t_serving', '2026-12-14T10:00:00.999Z'),
                           ('times_utc.t0', '2026-12-14T10:00:01.002Z'),
                           ('entry_record.snapshot_at', '2026-12-14T03:03:20+24:00'),
                           ('receipt.source_snapshot_at', '2026-12-14T03:03:20.000000001Z'),
                           ('durations_s.rto_total', 0.5), ('durations_s.rto_total', float('inf')),
                           ('durations_s.rto_total', 31.0001), ('durations_s.startup', 30),
                           ('durations_s.copy', -0.5), ('durations_s.restore', '1'), ('durations_s.restore', 0),
                           ('receipt.stages', []), ('receipt.stages', 'omit'), ('receipt.total_ms', 'omit'),
                           ('receipt.total_ms', 799), ('receipt.total_ms', 10002), ('receipt.total_ms', 1500.0),
                           ('durations_s.unseal', False), ('durations_s.key_bundle_check', None),
                           ('durations_s.provision_target', 'omit')):
            with self.subTest(key=key, value=value):
                d = self.evidence()
                path = d / 'r1.json'
                doc = json.loads(path.read_text().splitlines()[-1])
                parent, _, field = key.rpartition('.')
                obj = doc[parent] if parent else doc
                if value == 'omit':
                    del obj[field]
                else:
                    obj[field] = value
                path.write_text(json.dumps(doc) + '\n')
                result = self.evaluate(d, objectives={'rpo_s': 90000, 'rto_s': 60, 'decided_by': 'fixture'})
                self.assertIn('not judged', result['objectives']['status'])
                self.assertEqual(result['drill'], 'fail')
                self.assertFalse(result['runs'][0]['pass'])
                self.assertEqual(result['measured']['rto_s']['min'], 32.0)
                self.assertEqual(result['measured']['drill_rpo_s']['min'], 25003.0)

    def test_custody_cli_document(self):
        d = self.evidence(key_custody='offhost')
        path = d / 'key-bundle-r1.json'
        raw = json.dumps(json.loads(path.read_text()), indent=2) + '\n'
        path.write_text(raw)
        self.assertEqual(self.evaluate(d, key_custody='offhost')['drill'], 'pass')
        for bad in (raw + raw, raw.replace('{', '{"key_bundle":"invalid",', 1)):
            path.write_text(bad)
            self.assertEqual(self.evaluate(d, key_custody='offhost')['drill'], 'fail')

    def test_custody_must_identify_the_selected_backup(self):
        for custody in ('onhost', 'offhost'):
            for field, value in (('backup_manifest_sha256', None), ('backup_manifest_sha256', 'd' * 64), ('keys', {})):
                with self.subTest(custody=custody, field=field, value=value):
                    d = self.evidence(key_custody=custody)
                    path = d / ('r1.json' if custody == 'onhost' else 'key-bundle-r1.json')
                    doc = doc_of(path.read_text())
                    bundle = doc['key_bundle'] if custody == 'onhost' else doc
                    if value is None:
                        del bundle[field]
                    else:
                        bundle[field] = value
                    path.write_text(json.dumps(doc))
                    result = self.evaluate(d, key_custody=custody)
                    self.assertEqual(result['drill'], 'fail')
                    self.assertEqual(result['measured']['rto_s']['min'], 32.0)
                    self.assertTrue(any('key bundle' in why for why in result['failures']))

    def test_restore_stage_clock(self):
        run = doc_of((self.evidence() / 'r1.json').read_text())
        receipt = run['receipt']
        stages = receipt['stages']
        for total, valid in ((800, True), (10001, True), (10002, False), (799, False)):
            receipt['total_ms'] = total
            self.assertEqual(record.consistent_timing(run, 'onhost'), valid)
        receipt['total_ms'] = 1500
        for bad in (stages[:-1], stages[::-1], stages + stages[:1], stages[1:2] + stages[1:], [None] + stages[1:]):
            receipt['stages'] = bad
            self.assertFalse(record.consistent_timing(run, 'onhost'))
        receipt['stages'] = stages
        for value in (False, None, '100', 100.0, -1, 2**63):
            stages[0]['duration_ms'] = value
            self.assertFalse(record.consistent_timing(run, 'onhost'))
        stages[0]['duration_ms'] = 100
        for duration, valid in ((100, True), (101, False)):
            receipt['artifacts']['duration_ms'] = duration
            self.assertEqual(record.consistent_timing(run, 'onhost'), valid)

    def test_timing_rounding_and_offhost_custody(self):
        d = self.evidence(key_custody='offhost')
        run = json.loads((d / 'r1.json').read_text().splitlines()[-1])
        run['durations_s']['rto_total'] = 30.999
        self.assertTrue(record.consistent_timing(run, 'offhost'))
        run['durations_s']['rto_total'] = 30.998
        self.assertFalse(record.consistent_timing(run, 'offhost'))
        run['durations_s']['rto_total'] = 31.0
        run['durations_s']['key_bundle_check'] = 0
        self.assertFalse(record.consistent_timing(run, 'offhost'))

    def test_objectives_are_judged_only_when_decided(self):
        d = self.evidence()
        s = self.evaluate(d, objectives={'rpo_s': 90000, 'rto_s': 60, 'decided_by': 'brief 7'})
        self.assertEqual((s['objectives']['rpo_met'], s['objectives']['rto_met']), (True, True))
        s = self.evaluate(d, objectives={'rpo_s': 3600, 'rto_s': 32, 'decided_by': 'brief 7'})
        self.assertEqual((s['objectives']['rpo_met'], s['objectives']['rto_met']), (False, False))
        self.assertEqual(s['drill'], 'pass', 'objectives do not change the drill verdict')

    def test_objectives_input_is_required_and_validated(self):
        d = self.evidence()
        with self.assertRaises(SystemExit):
            record.main(['evaluate', str(d), '--key-custody', 'onhost', '--install-tool', str(self.tool())])
        with self.assertRaises(SystemExit):
            record.main(['evaluate', str(d), '--objectives-undecided', '--install-tool', str(self.tool())])
        o = d / 'obj.json'
        for bad in ({'rpo_s': float('nan'), 'rto_s': 1, 'decided_by': 'x'},
                    {'rpo_s': 1, 'rto_s': float('inf'), 'decided_by': 'x'},
                    {'rpo_s': 0, 'rto_s': 5, 'decided_by': 'x'}, {'rpo_s': 5, 'rto_s': True, 'decided_by': 'x'},
                    {'rpo_s': 5, 'rto_s': 5, 'decided_by': ' '}, {'rpo_s': 5, 'rto_s': 5}, {'rpo_s': 5, 'rto_s': 5, 'decided_by': 'x', 'y': 1}):
            o.write_text(json.dumps(bad))
            self.assertEqual(record.main(['evaluate', str(d), '--key-custody', 'onhost', '--objectives', str(o),
                                          '--install-tool', str(self.tool())]), 2, bad)
        o.write_text(json.dumps({'rpo_s': 90000, 'rto_s': 60, 'decided_by': 'brief 7'}))
        out = d / 'report.md'
        self.assertEqual(record.main(['evaluate', str(d), '--key-custody', 'onhost', '--objectives', str(o),
                                      '--install-tool', str(self.tool()), '--markdown', str(out)]), 0)
        self.assertIn('Objectives: judged', out.read_text())

    def test_failures(self):
        cases = []
        cases.append(('two runs', lambda d: (d / 'r3.json').unlink(), 'only 2 passing runs'))
        cases.append(('one entry', None, 'distinct entries'))
        def set_(name, path, value):
            def f(d):
                lines = (d / name).read_text().splitlines()
                doc = json.loads(lines[-1])
                cur = doc
                for k in path[:-1]:
                    cur = cur[k]
                cur[path[-1]] = value
                (d / name).write_text(json.dumps(doc) + '\n')
            return f
        cases += [
            ('verdict', set_('r1.json', ['verdict'], 'fail'), "r1: verdict 'fail'"),
            ('custody', set_('r2.json', ['key_custody'], 'offhost'), 'r2: key custody'),
            ('release', set_('r1.json', ['release_sha256', 'control-plane'], 'e' * 64), 'r1: binaries are not release N'),
            ('before cp', set_('observe-before.json', ['units', 'agents-cloud-control-plane.service'], None),
             'control plane not active before'),
            ('before timer', set_('observe-before.json', ['units', 'agents-cloud-control-plane-backup.timer', 'ActiveState'], 'inactive'),
             'backup timer not active before'),
            ('before failed', set_('observe-before.json', ['status', 'success'], False), 'did not succeed before'),
            ('before non-boolean', set_('observe-before.json', ['status', 'success'], 1), 'did not succeed before'),
            ('before release', set_('observe-before.json', ['release_sha256', 'control-plane-recovery'], 'e' * 64), 'observe-before'),
            ('check', set_('r1.json', ['checks', 'served'], False), 'r1: a check failed: served'),
            ('probe', set_('r1.json', ['startup_refusals', 'source_keys', 'result'], 'SERVED'), 'six startup refusals'),
            ('probe missing', lambda d: set_('r1.json', ['startup_refusals'], {p: {'result': 'refused'} for p in record.PROBES[:4]})(d),
             'six startup refusals'),
            ('marker', set_('r1.json', ['restored_state', 'marker_rows_target'], 1), 'marker'),
            ('older', set_('r1.json', ['restored_state', 'projects_missing_in_target'], 1), 'older data'),
            ('fencing', set_('r1.json', ['restored_state', 'unrevoked_sessions'], 1), 'fencing'),
            ('receipt', set_('r1.json', ['receipt', 'keys_differ_from_source'], False), 'fresh keys'),
            ('receipt mode', set_('r1.json', ['receipt', 'mode'], 'takeover'), 'fresh keys'),
            ('receipt backup', set_('r1.json', ['receipt', 'backup_manifest_sha256'], '0' * 64), 'another backup'),
            ('bundle', set_('r1.json', ['key_bundle', 'result'], 'offhost'), 'key bundle not verified'),
            ('cleanup', set_('cleanup-r2.json', ['verdict'], 'failed'), 'r2: cleanup not clean'),
            ('cleanup missing', lambda d: (d / 'cleanup-r3.json').unlink(), 'r3: missing evidence file'),
            ('destroy', set_('scratch-destroy.json', ['verdict'], 'refused'), 'not destroyed'),
            ('provision super', set_('scratch-provision.json', ['role_attributes', 'super'], True), 'superuser'),
            ('cluster left', set_('observe-final.json', ['scratch_cluster'], {'status': 'online'}), 'still listed'),
            ('cp down', set_('observe-final.json', ['units', 'agents-cloud-control-plane.service', 'ActiveState'], 'failed'),
             'original control plane not active'),
            ('timer', set_('observe-final.json', ['units', 'agents-cloud-control-plane-backup.timer', 'ActiveState'], 'inactive'),
             'backup timer'),
            ('schedule failed', set_('observe-final.json', ['status', 'success'], False), 'did not succeed'),
            ('schedule back', set_('observe-final.json', ['status', 'finished_at'], '2026-12-01T00:00:00Z'), 'backwards'),
            ('secret', lambda d: (d / 'r2.json').write_text((d / 'r2.json').read_text() + 'postgres://u:p@h/db\n'), 'no-secrets'),
            ('secret hex', lambda d: (d / 'cleanup-r1.json').write_text('x ' + 'ab' * 24 + '\n' + (d / 'cleanup-r1.json').read_text()),
             'no-secrets'),
            ('key', lambda d: (d / 'r2.json').write_text('-----BEGIN PRIVATE KEY-----\n' + (d / 'r2.json').read_text()), 'no-secrets'),
            ('wrong n', set_('r2.json', ['n'], 3), 'r2: RUN or N'),
            ('secret elsewhere', lambda d: (d / 'notes.txt').write_text('password=hunter2\n'), 'notes.txt: matches the no-secrets'),
            ('secret nested', lambda d: ((d / 'qga-r1').mkdir(), (d / 'qga-r1' / 'stderr').write_text('postgres://u:p@h/db\n')),
             'qga-r1/stderr: matches the no-secrets'),
            ('after cp', set_('observe-after-r2.json', ['units', 'agents-cloud-control-plane.service', 'ActiveState'], 'failed'),
             'r2: the original or its backup schedule was not healthy'),
            ('after timer', set_('observe-after-r1.json', ['units', 'agents-cloud-control-plane-backup.timer', 'ActiveState'], 'inactive'),
             'r1: the original or its backup schedule'),
            ('after status', set_('observe-after-r3.json', ['status', 'success'], False), 'r3: the original or its backup schedule'),
            ('after refused', set_('observe-after-r1.json', ['observation'], 'refused'), 'r1: the original or its backup schedule'),
            ('after missing', lambda d: (d / 'observe-after-r2.json').unlink(), 'r2: missing evidence file'),
        ]
        for name, mutate, expect in cases:
            with self.subTest(name=name):
                if name == 'one entry':
                    d = self.evidence(entries=(0, 0, 0))
                else:
                    d = self.evidence()
                    mutate(d)
                s = self.evaluate(d)
                self.assertEqual(s['drill'], 'fail', name)
                self.assertTrue(any(expect in f for f in s['failures']), (name, s['failures']))
        d = self.evidence(entries=(0, 0, 0, 1))
        set_('r4.json', ['verdict'], 'fail')(d)
        s = self.evaluate(d)
        self.assertEqual(s['distinct_entries'], 1)
        self.assertTrue(any('distinct entries' in f for f in s['failures']), s['failures'])
        d = self.evidence(key_custody='offhost')
        (d / 'key-bundle-r2.json').unlink()
        s = self.evaluate(d, key_custody='offhost')
        self.assertTrue(any('r2: missing evidence file' in f for f in s['failures']), s['failures'])
        d = self.evidence(key_custody='offhost')
        set_('key-bundle-r1.json', ['key_bundle'], 'mismatch')(d)
        s = self.evaluate(d, key_custody='offhost')
        self.assertTrue(any('custody-side key bundle' in f for f in s['failures']))

    def test_missing_inputs_are_refused(self):
        d = self.evidence()
        (d / 'observe-before.json').unlink()
        with self.assertRaises(record.Refused):
            self.evaluate(d)
        d = self.evidence()
        (d / 'scratch-destroy.json').write_text('no json here\n')
        with self.assertRaises(record.Refused):
            self.evaluate(d)
        with self.assertRaises(record.Refused):
            self.evaluate(Path('/nonexistent-lw12'))
        self.assertEqual(record.main(['evaluate', str(self.evidence()), '--key-custody', 'onhost', '--objectives-undecided',
                                      '--install-tool', '/nonexistent']), 2)

    def test_schedule_rpo_timer_precision(self):
        d = self.evidence()
        path = d / 'observe-before.json'
        doc = json.loads(path.read_text().splitlines()[-1])
        timer = doc['units']['agents-cloud-control-plane-backup.timer']
        shipped = timer['TimersCalendar']
        objectives = {'rpo_s': 88207, 'rto_s': 60, 'decided_by': 'fixture'}
        for calendar, delay, estimate, met in (
                (shipped, '30min', 88207, True),
                (shipped, '30min 1us', 88207.000001, False),
                (shipped, '1800.000001s', 88207.000001, False),
                (shipped, '29min 59s 999ms 999us', 88206.999999, True),
                (shipped, 0, None, False),
                (shipped, '30min 0.1us', None, False),
                (shipped.replace('UTC', 'Europe/Berlin'), '30min', None, False),
                (shipped.replace(' UTC', ''), '30min', None, False),
                (shipped.replace('02:30:00', '24:00:00'), '30min', None, False)):
            with self.subTest(calendar=calendar, delay=delay):
                timer.update(TimersCalendar=calendar, RandomizedDelayUSec=delay)
                path.write_text(json.dumps(doc) + '\n')
                result = self.evaluate(d, objectives=objectives)
                self.assertEqual(result['drill'], 'pass')
                self.assertEqual(result['measured']['schedule_worst_case_rpo_s'], estimate)
                self.assertIs(result['objectives']['rpo_met'], met)
                self.assertTrue(result['objectives']['rto_met'])

    def test_time_spans_and_calendar(self):
        self.assertEqual(record.duration_s('30min'), 1800)
        self.assertEqual(record.duration_s('1h 30min'), 5400)
        self.assertEqual(record.duration_s('0'), 0)
        self.assertAlmostEqual(record.duration_s('5s 200ms'), 5.2)
        for bad in (None, '', 'soon', '5 parsecs', '1x', '9' * 400, '18446744073709551615us',
                    'infinity', '30min 0.0000001s', 0, False, ['0']):
            self.assertIsNone(record.duration_s(bad), bad)
        self.assertEqual(record.schedule_interval_s('{ OnCalendar=*-*-* 02:30:00 UTC ; next_elapse=x }'), 86400)
        self.assertEqual(record.schedule_interval_s('OnCalendar=*-*-* 23:59:59 UTC'), 86400)
        for other in ('{ OnCalendar=Mon *-*-* 02:30:00 UTC ; x }', '{ OnCalendar=*-*-* 00/6:00:00 ; x }',
                      'OnCalendar=*-*-* 01:60:00 UTC', 'OnCalendar=*-*-* 01:00:60 UTC',
                      'OnCalendar=*-*-* 02:30:00 UTC extra', 'BadOnCalendar=*-*-* 02:30:00 UTC',
                      '{ OnCalendar=*-*-* 02:30:00 UTC } { OnCalendar=weekly }', ['OnCalendar=*-*-* 02:30:00 UTC'], None, ''):
            self.assertIsNone(record.schedule_interval_s(other), other)
        d = self.evidence()
        lines = (d / 'observe-before.json').read_text().splitlines()
        doc = json.loads(lines[-1])
        doc['units']['agents-cloud-control-plane-backup.timer']['TimersCalendar'] = '{ OnCalendar=hourly ; x }'
        (d / 'observe-before.json').write_text(json.dumps(doc) + '\n')
        s = self.evaluate(d)
        self.assertIsNone(s['measured']['schedule_worst_case_rpo_s'])
        s = self.evaluate(d, objectives={'rpo_s': 90000, 'rto_s': 60, 'decided_by': 'b'})
        self.assertFalse(s['objectives']['rpo_met'], 'an unknown worst case never meets an objective')


if __name__ == '__main__':
    unittest.main()
