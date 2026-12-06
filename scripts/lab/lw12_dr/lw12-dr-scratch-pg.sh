# lab02 QGA payload (MUTATING): the LW12a scratch PostgreSQL server, a separate
# PostgreSQL 16 cluster on lab02 that receives every drill restore
# (docs/runbooks/control-plane-dr-drill.md, "LW12a on release N": P.1 and C.3).
# The original installation's cluster and database are never touched. Prepend:
#   BOOT_ID=<lowercase boot UUID>   the boot the window runs in
#   RUN=lw12-<YYYYMMDD>-<1..12 [a-z0-9]>
#   MODE=provision|destroy
#   LAB_CONFIRM=--lab-confirm=scratch-pg:<MODE>:<RUN>
#
# provision refuses (exit 2, nothing changed) unless: root on lab02 in BOOT_ID;
# the CP account agents-cloud-cp exists; no cluster 16/lw12dr is listed, nothing
# accepts connections on 127.0.0.1:5433 and neither of its directories exists;
# /var/lib/agents-cloud-lab-dr/<RUN>/scratch-pg.json does not exist; and the root
# filesystem has 4 GiB free. It then records scratch-pg.json (O_EXCL, before any
# change), creates the cluster with pg_createcluster (port 5433, listening on
# 127.0.0.1 only, Ubuntu's default local peer and host scram authentication),
# creates the role ac_dr_restore (LOGIN NOSUPERUSER CREATEDB NOCREATEROLE
# NOREPLICATION NOBYPASSRLS: the OPS-09 managed-service shape) with a random
# password, and writes that role's maintenance URL to
# /var/lib/agents-cloud-lab-dr/<RUN>/scratch.url (agents-cloud-cp, 0600). The
# password is passed on psql's stdin and written only to that file.
#
# destroy refuses unless scratch-pg.json names this RUN and that cluster, and no
# per-run directory r1..r9 is left under the RUN directory (run lw12-dr-cleanup.sh
# first). It then runs pg_dropcluster --stop for that one cluster, removes
# scratch.url and checks the cluster, its directories and its port are gone.
#
# Every change is appended to /var/lib/agents-cloud-lab-dr/<RUN>/journal.jsonl
# before it happens. Output: one JSON document; never a password or URL.
# Exit 0: done and verified; 2: refused (nothing changed); 4: a step or the
# check after it failed (a stop condition: inspect, then destroy).
set -u
refuse() { echo "refused: $*"; exit 2; }
[[ ${BOOT_ID-} =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] || refuse 'BOOT_ID must be prepended as the lowercase boot UUID'
[[ ${RUN-} =~ ^lw12-20[0-9]{6}-[a-z0-9]{1,12}$ ]] || refuse 'RUN must be prepended as lw12-<YYYYMMDD>-<1..12 [a-z0-9]>'
[[ ${MODE-} =~ ^(provision|destroy)$ ]] || refuse 'MODE must be provision or destroy'
[ "${LAB_CONFIRM-}" = "--lab-confirm=scratch-pg:$MODE:$RUN" ] || refuse 'LAB_CONFIRM must be exactly --lab-confirm=scratch-pg:<MODE>:<RUN>'
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr '[:upper:]' '[:lower:]' < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
[ "$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)" = "$BOOT_ID" ] || refuse 'not the boot BOOT_ID names (lab02 rebooted?)'
python3 -I - "$RUN" "$MODE" <<'PY'
import json, os, pwd, secrets, socket, stat, subprocess, sys, time

RUN, MODE = sys.argv[1:3]
BASE = '/var/lib/agents-cloud-lab-dr'
RUN_DIR = BASE + '/' + RUN
RECORD = RUN_DIR + '/scratch-pg.json'
URL_FILE = RUN_DIR + '/scratch.url'
JOURNAL = RUN_DIR + '/journal.jsonl'
VERSION, CLUSTER, PORT = '16', 'lw12dr', 5433
DATA_DIR = '/var/lib/postgresql/%s/%s' % (VERSION, CLUSTER)
CONF_DIR = '/etc/postgresql/%s/%s' % (VERSION, CLUSTER)
ROLE = 'ac_dr_restore'
CP_USER = 'agents-cloud-cp'
MIN_FREE = 4 << 30
doc = {'payload': 'lw12-dr-scratch-pg', 'version': 1, 'run': RUN, 'mode': MODE, 'cluster': '%s/%s' % (VERSION, CLUSTER),
       'port': PORT, 'role': ROLE, 'utc_start': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}


def finish(code, verdict):
    doc['verdict'], doc['exit'] = verdict, code
    doc['utc_end'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    print(json.dumps(doc, sort_keys=True, separators=(',', ':')))
    sys.exit(code)


def refuse(why):
    doc['refused'] = why
    finish(2, 'refused')


def fail(why):
    doc['failed'] = why
    finish(4, 'failed')


def journal(event, **kw):
    line = dict(kw, event=event, utc=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()))
    fd = os.open(JOURNAL, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, (json.dumps(line, sort_keys=True) + '\n').encode())
        os.fsync(fd)
    finally:
        os.close(fd)


def run(argv, stdin=None, timeout=120):
    try:
        p = subprocess.run(argv, input=stdin, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except (OSError, subprocess.TimeoutExpired) as e:
        return 127, '', type(e).__name__


def printable(s, n=200):
    return ''.join(c if ' ' <= c <= '~' else '?' for c in s[-n:])


def listed():
    rc, out, _ = run(['pg_lsclusters', '--no-header'])
    if rc != 0:
        fail('pg_lsclusters failed')
    for line in out.splitlines():
        f = line.split()
        if len(f) >= 4 and f[0] == VERSION and f[1] == CLUSTER:
            return {'port': f[2], 'status': f[3]}
    return None


def port_open():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(2)
    try:
        return s.connect_ex(('127.0.0.1', PORT)) == 0
    finally:
        s.close()


def safe_dir(path, owner_uid=0):
    st = os.lstat(path)
    return stat.S_ISDIR(st.st_mode) and st.st_uid == owner_uid and not stat.S_IMODE(st.st_mode) & 0o022


def psql(sql, db='postgres'):
    return run(['runuser', '-u', 'postgres', '--', 'psql', '-XAtq', '-v', 'ON_ERROR_STOP=1', '-p', str(PORT), '-d', db], stdin=sql)


try:
    cp = pwd.getpwnam(CP_USER)
except KeyError:
    refuse('the CP account %s does not exist' % CP_USER)

if MODE == 'provision':
    if listed() is not None:
        refuse('cluster %s/%s already exists' % (VERSION, CLUSTER))
    if port_open():
        refuse('something already accepts connections on 127.0.0.1:%d' % PORT)
    for p in (DATA_DIR, CONF_DIR):
        if os.path.lexists(p):
            refuse('%s already exists' % p)
    if os.path.lexists(RECORD):
        refuse('%s already exists (one scratch cluster per RUN)' % RECORD)
    fs = os.statvfs('/')
    if fs.f_bavail * fs.f_frsize < MIN_FREE:
        refuse('root filesystem has less than 4 GiB free')
    for d in (BASE, RUN_DIR):
        if os.path.lexists(d):
            if not safe_dir(d):
                refuse('%s is not a root-owned directory without group/world write' % d)
        else:
            os.mkdir(d, 0o755)
            os.chmod(d, 0o755)
    record = {'run': RUN, 'cluster': '%s/%s' % (VERSION, CLUSTER), 'port': PORT, 'data_dir': DATA_DIR, 'conf_dir': CONF_DIR,
              'role': ROLE, 'created_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}
    fd = os.open(RECORD, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump(record, f, sort_keys=True)
        f.flush()
        os.fsync(f.fileno())
    journal('createcluster', cluster=record['cluster'], port=PORT)
    rc, _, err = run(['pg_createcluster', VERSION, CLUSTER, '-p', str(PORT), '--start', '-o', 'listen_addresses=127.0.0.1'], timeout=300)
    doc['createcluster_exit'] = rc
    if rc != 0:
        doc['createcluster_tail'] = printable(err)
        fail('pg_createcluster failed')
    got = listed()
    doc['cluster_state'] = got
    if not got or got['port'] != str(PORT) or got['status'] != 'online':
        fail('cluster not online on port %d after pg_createcluster' % PORT)
    password = secrets.token_hex(24)
    journal('create_role', role=ROLE)
    rc, _, err = psql("CREATE ROLE %s LOGIN NOSUPERUSER CREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '%s';\n" % (ROLE, password))
    if rc != 0:
        fail('CREATE ROLE failed')
    rc, out, _ = psql("SELECT json_build_object('super',rolsuper,'createdb',rolcreatedb,'createrole',rolcreaterole,"
                      "'replication',rolreplication,'bypassrls',rolbypassrls,'login',rolcanlogin) FROM pg_roles WHERE rolname='%s';\n" % ROLE)
    try:
        doc['role_attributes'] = json.loads(out.strip())
    except ValueError:
        fail('role attributes unreadable')
    if doc['role_attributes'] != {'super': False, 'createdb': True, 'createrole': False, 'replication': False, 'bypassrls': False,
                                  'login': True}:
        fail('role attributes differ from the managed-service shape')
    rc, out, _ = psql('SHOW server_version;\n')
    doc['server_version'] = printable(out.strip(), 40)
    journal('write_url', path=URL_FILE)
    fd = os.open(URL_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as f:
        f.write('postgres://%s:%s@127.0.0.1:%d/postgres?sslmode=disable\n' % (ROLE, password, PORT))
    os.chown(URL_FILE, cp.pw_uid, cp.pw_gid)
    st = os.lstat(URL_FILE)
    doc['url_file'] = {'path': URL_FILE, 'owner': CP_USER if st.st_uid == cp.pw_uid else st.st_uid, 'mode': '%04o' % stat.S_IMODE(st.st_mode)}
    finish(0, 'provisioned')

# destroy
try:
    with open(RECORD) as f:
        record = json.load(f)
except (OSError, ValueError):
    refuse('no readable %s' % RECORD)
if record.get('run') != RUN or record.get('cluster') != '%s/%s' % (VERSION, CLUSTER) or record.get('data_dir') != DATA_DIR:
    refuse('scratch-pg.json does not name this RUN and cluster')
left = sorted(n for n in os.listdir(RUN_DIR) if len(n) == 2 and n[0] == 'r' and n[1] in '123456789')
if left:
    refuse('per-run directories remain (%s): run lw12-dr-cleanup.sh first' % ','.join(left))
before = listed()
doc['cluster_state_before'] = before
if before is not None:
    journal('dropcluster', cluster=record['cluster'])
    rc, _, err = run(['pg_dropcluster', VERSION, CLUSTER, '--stop'], timeout=300)
    doc['dropcluster_exit'] = rc
    if rc != 0:
        doc['dropcluster_tail'] = printable(err)
        fail('pg_dropcluster failed')
if os.path.lexists(URL_FILE):
    journal('remove_url', path=URL_FILE)
    os.unlink(URL_FILE)
after = {'listed': listed() is not None, 'data_dir': os.path.lexists(DATA_DIR), 'conf_dir': os.path.lexists(CONF_DIR),
         'port_open': port_open(), 'url_file': os.path.lexists(URL_FILE)}
doc['after'] = after
if any(after.values()):
    fail('scratch cluster not fully removed')
fd = os.open(RUN_DIR + '/scratch-pg.destroyed.json', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
with os.fdopen(fd, 'w') as f:
    json.dump({'run': RUN, 'destroyed_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}, f)
finish(0, 'destroyed')
PY
