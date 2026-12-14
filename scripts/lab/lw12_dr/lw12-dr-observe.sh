# lab02 QGA payload (read-only): the LW12a DR drill read set
# (docs/runbooks/control-plane-dr-drill.md, "LW12a on release N": O.1 before
# the window, O.2 after each run, O.3 after cleanup). Prepend:
#   RUN=lw12-<YYYYMMDD>-<1..12 [a-z0-9]>   the window's run ID
#
# Prints ONE JSON document, bounded, with no credential, URL, key or row data:
#   - the installed release binaries' SHA-256 (control-plane, control-plane-recovery,
#     vmctl) and the PostgreSQL client version;
#   - the original control plane's unit state and the backup timer and service
#     (ActiveState, Result, the timer's calendar and randomized delay, last and
#     next trigger);
#   - the backup schedule's status.json: success, entry, snapshot_at, manifest
#     digest, restore-check counts, stages, retention summary;
#   - every cp-YYYYMMDDTHHMMSSZ entry under the backup root: verification.json
#     (verified or not), snapshot_at, manifest digest, inventory counts, sealed or
#     plain, and the byte size of each listed file;
#   - the drill's own state: the scratch cluster line from pg_lsclusters, and
#     what exists under /var/lib/agents-cloud-lab-dr/<RUN> (names only).
# "observation" is "complete", or "refused" (exit 3) when a required file cannot
# be read. It writes nothing.
set -u
refuse() { echo "refused: $*"; exit 2; }
[[ ${RUN-} =~ ^lw12-20[0-9]{6}-[a-z0-9]{1,12}$ ]] || refuse 'RUN must be prepended as lw12-<YYYYMMDD>-<1..12 [a-z0-9]>'
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr '[:upper:]' '[:lower:]' < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
python3 -I - "$RUN" <<'PY'
import hashlib, json, os, re, stat, subprocess, sys, time

RUN = sys.argv[1]
ETC = '/etc/agents-cloud'
BIN = '/opt/agents-cloud/bin'
PGBIN = '/usr/lib/postgresql/16/bin'
BACKUP_JSON = ETC + '/backup.json'
BASE = '/var/lib/agents-cloud-lab-dr'
CLUSTER = ('16', 'lw12dr', '5433')
ENTRY = re.compile(r'^cp-[0-9]{8}T[0-9]{6}Z$')
HEX64 = re.compile(r'^[0-9a-f]{64}$')
MAX_ENTRIES = 64
doc = {'payload': 'lw12-dr-observe', 'version': 1, 'run': RUN, 'utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}
problems = []


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def read_json(path, limit=1 << 20):
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
        raise ValueError('not a bounded regular file')
    with open(path, 'rb') as f:
        return json.loads(f.read(limit).decode('utf-8'))


def run(argv, timeout=20):
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout
    except (OSError, subprocess.TimeoutExpired):
        return 127, ''


def printable(s, n=200):
    return ''.join(c if ' ' <= c <= '~' else '?' for c in s[:n])


release = {}
for name in ('control-plane', 'control-plane-recovery', 'vmctl'):
    try:
        release[name] = sha256(os.path.join(BIN, name))
    except OSError:
        release[name] = None
        problems.append('missing %s/%s' % (BIN, name))
doc['release_sha256'] = release
rc, out = run([PGBIN + '/pg_dump', '--version'])
doc['pg_dump_version'] = printable(out.strip()) if rc == 0 else None

UNIT_PROPS = ('ActiveState', 'SubState', 'Result', 'NRestarts')
TIMER_PROPS = ('ActiveState', 'Result', 'TimersCalendar', 'RandomizedDelayUSec', 'LastTriggerUSec', 'NextElapseUSecRealtime')
units = {}
for unit, props in (('agents-cloud-control-plane.service', UNIT_PROPS), ('agents-cloud-control-plane-backup.service', UNIT_PROPS),
                    ('agents-cloud-control-plane-backup.timer', TIMER_PROPS)):
    rc, out = run(['systemctl', 'show', unit, '--no-pager'] + ['-p' + p for p in props])
    got = {}
    for line in out.splitlines():
        k, _, v = line.partition('=')
        if k in props:
            # A second calendar line must not silently replace the first.
            # Truncation can also discard a trigger or part of a delay.
            if k in ('TimersCalendar', 'RandomizedDelayUSec') and (k in got or len(v) > 200):
                got[k] = None
            else:
                got[k] = printable(v)
    units[unit] = got if rc == 0 else None
doc['units'] = units

backup_root = None
try:
    cfg = read_json(BACKUP_JSON)
    backup_root = cfg.get('backup_root')
    doc['schedule'] = {'backup_root': backup_root, 'encrypted': bool(cfg.get('encryption_key_file')),
                       'offsite_configured': bool(cfg.get('offsite')), 'retention': cfg.get('retention'),
                       'custody_identity_configured': bool(cfg.get('custody_identity_file')),
                       'config_sha256': sha256(BACKUP_JSON)}
except (OSError, ValueError, AttributeError):
    doc['schedule'] = None
    problems.append('backup schedule %s unreadable (is the scheduled job configured?)' % BACKUP_JSON)

if isinstance(backup_root, str) and backup_root.startswith('/') and os.path.isdir(backup_root):
    try:
        st = read_json(os.path.join(backup_root, 'status.json'))
        rs = st.get('restore_check') or {}
        ret = st.get('retention') or {}
        doc['status'] = {k: st.get(k) for k in ('success', 'started_at', 'finished_at', 'failed_stage', 'backup', 'snapshot_at',
                                                'manifest_sha256', 'encrypted', 'stages')}
        doc['status']['restore_check'] = {k: rs.get(k) for k in ('tables', 'rows', 'duration_ms', 'scratch_database_dropped')}
        doc['status']['retention'] = {k: ret.get(k) for k in ('newest_verified', 'verified', 'incomplete', 'foreign', 'over_bound',
                                                               'future_dated', 'deferred', 'refused') if k in ret}
        doc['status']['retention']['deleted_count'] = len(ret.get('deleted') or [])
        doc['status']['offsite'] = {k: (st.get('offsite') or {}).get(k) for k in ('result', 'exit_code')}
    except (OSError, ValueError, AttributeError):
        doc['status'] = None
        problems.append('status.json unreadable')
    entries = []
    names = sorted(n for n in os.listdir(backup_root) if ENTRY.match(n))
    doc['entries_total'] = len(names)
    for name in names[-MAX_ENTRIES:]:
        path = os.path.join(backup_root, name)
        e = {'name': name}
        try:
            lst = os.lstat(path)
            e['directory'] = stat.S_ISDIR(lst.st_mode)
            e['mode'] = '%04o' % stat.S_IMODE(lst.st_mode)
            files = sorted(os.listdir(path)) if e['directory'] else []
            e['files'] = {f: os.lstat(os.path.join(path, f)).st_size for f in files[:16]}
            rec = read_json(os.path.join(path, 'verification.json'))
            inv = rec.get('inventory') or {}
            e.update({'verified': rec.get('name') == name and bool(HEX64.match(str(rec.get('manifest_sha256', '')))),
                      'snapshot_at': rec.get('snapshot_at'), 'verified_at': rec.get('verified_at'),
                      'manifest_sha256': rec.get('manifest_sha256'), 'encrypted': bool(rec.get('encrypted')),
                      'tables': inv.get('tables'), 'rows': inv.get('rows'),
                      'restore_check_ms': (rec.get('restore_check') or {}).get('duration_ms')})
        except FileNotFoundError:
            e['verified'] = False
        except (OSError, ValueError, AttributeError):
            e['verified'] = False
            e['unreadable'] = True
        entries.append(e)
    doc['entries'] = entries
elif backup_root is not None:
    problems.append('backup root missing or not a directory')

rc, out = run(['pg_lsclusters', '--no-header'])
doc['scratch_cluster'] = None
if rc == 0:
    for line in out.splitlines():
        f = line.split()
        if len(f) >= 4 and (f[0], f[1]) == CLUSTER[:2]:
            doc['scratch_cluster'] = {'version': f[0], 'name': f[1], 'port': f[2], 'status': f[3]}
run_dir = os.path.join(BASE, RUN)
if os.path.isdir(run_dir) and not os.path.islink(run_dir):
    doc['drill_state'] = sorted(os.listdir(run_dir))[:32]
    kept = os.path.join(run_dir, 'kept')
    doc['kept'] = sorted(os.listdir(kept))[:32] if os.path.isdir(kept) else []
else:
    doc['drill_state'] = None

doc['problems'] = problems
doc['observation'] = 'refused' if problems else 'complete'
print(json.dumps(doc, sort_keys=True, separators=(',', ':')))
sys.exit(3 if problems else 0)
PY
