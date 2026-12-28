# lab02 QGA payload (MUTATING): ONE measured LW12a DR drill run on release N
# (docs/runbooks/control-plane-dr-drill.md, "LW12a on release N", R.1-R.3).
# It restores one scheduled backup entry, in fenced mode, into a fresh database
# on the scratch cluster (lw12-dr-scratch-pg.sh), starts a target control plane
# on 127.0.0.1:18544 from that restore, checks the restored state, stops it and
# probes the six startup-gate refusals. The original installation keeps running;
# its database is only read (READ ONLY transaction). Prepend:
#   BOOT_ID=<lowercase boot UUID>
#   RUN=lw12-<YYYYMMDD>-<1..12 [a-z0-9]>      the window (scratch-pg provisioned for it)
#   N=<1..9>                                   the run number within RUN
#   ENTRY=cp-<YYYYMMDD>T<HHMMSS>Z              a verified entry of the backup schedule
#   MANIFEST_SHA256=<64 lowercase hex>         independently retained backup manifest pin
#   MARKER=dr-drill-marker-<1..40 [a-z0-9-]>   the name of the marker project created on
#                                              the original through the product AFTER the
#                                              entry's snapshot_at (runbook R.1)
#   CUSTODY_DIR=/abs/path                      H-KEY: where the custody material is for
#                                              this window (owned by agents-cloud-cp, 0700)
#   KEY_CUSTODY=onhost|offhost                 H-KEY: onhost runs verify-key-bundle here
#                                              with CUSTODY_DIR/keys.bundle and wrapping.key;
#                                              offhost skips it (its output is attached to
#                                              the evidence from wherever custody is)
#   RECOVERY_SHA256=<64 hex>                   release N's bin/control-plane-recovery pin
#   CONTROL_PLANE_SHA256=<64 hex>              release N's bin/control-plane pin
#   LAB_CONFIRM=--lab-confirm=restore:<RUN>:<N>:<ENTRY>
# There are no defaults: KEY_CUSTODY and CUSTODY_DIR are owner decisions (H-KEY).
#
# Refuses (exit 2, nothing changed) unless: root on lab02 in BOOT_ID; both
# installed binaries equal the prepended pins; the scratch cluster recorded for
# RUN is online; RUN/r<N> and RUN/kept/r<N>.json do not exist; ENTRY is a
# directory under the schedule's backup root with a verification.json matching it and MANIFEST_SHA256;
# CUSTODY_DIR is a real agents-cloud-cp 0700 directory holding backup.key when the
# entry is sealed (and keys.bundle and wrapping.key when KEY_CUSTODY=onhost), each
# a single-link agents-cloud-cp 0600 file; 127.0.0.1:18544 is free; no target from
# another run is alive; and /var/lib has room for three copies of the entry.
#
# Then, timing every step from t0 (the declared disaster):
#   copy (the entry, as an off-site copy would arrive) -> unseal (sealed entries:
#   decrypt-backup) -> key-bundle check (onhost only) -> verify-restore against the
#   scratch cluster -> target provision (database owned by ac_dr_restore with the
#   backup's encoding and collation, TLS, server.json) -> restore --mode fenced
#   (with CUSTODY_DIR/publication-backend.json if present; never a key bundle) ->
#   start the target and wait for "is serving" (t_serving).
# Restorable publications are counted with the predicate the backup's artifact
# manifest uses (internal/cprecovery/artifacts.go collectArtifacts): verified or
# released, dispatched, reservation held, not cancelled, not tombstoned.
# Then, outside the timed path: the restored-state checks (counts only; project
# IDs are compared in memory and never printed), the original's marker read, the
# target stop and the six refusal probes (impersonating origin, wrong execution
# key, the original's keys, a tampered receipt, a missing receipt, a whitespace-only change).
#
# Every change is appended to RUN/journal.jsonl first. Output: one JSON document,
# also written to RUN/kept/r<N>.json (root 0600): times, durations, RPO and the
# RTO split, volume, receipt summary and digest, checks and verdict. No URL,
# password, key or row data. Exit 0: verdict pass; 5: ran to the end, a check
# failed; 4: a step failed or a signal came (the target is stopped; run
# lw12-dr-cleanup.sh); 2: refused.
set -u
umask 077
refuse() { echo "refused: $*"; exit 2; }
[[ ${BOOT_ID-} =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] || refuse 'BOOT_ID must be prepended as the lowercase boot UUID'
[[ ${RUN-} =~ ^lw12-20[0-9]{6}-[a-z0-9]{1,12}$ ]] || refuse 'RUN must be prepended as lw12-<YYYYMMDD>-<1..12 [a-z0-9]>'
[[ ${N-} =~ ^[1-9]$ ]] || refuse 'N must be prepended as the run number 1..9'
[[ ${ENTRY-} =~ ^cp-20[0-9]{6}T[0-9]{6}Z$ ]] || refuse 'ENTRY must be prepended as cp-<YYYYMMDD>T<HHMMSS>Z'
[[ ${MANIFEST_SHA256-} =~ ^[0-9a-f]{64}$ ]] || refuse 'MANIFEST_SHA256 must be prepended as the independent backup manifest pin'
[[ ${MARKER-} =~ ^dr-drill-marker-[a-z0-9-]{1,40}$ ]] || refuse 'MARKER must be prepended as dr-drill-marker-<1..40 [a-z0-9-]>'
[[ ${CUSTODY_DIR-} =~ ^/[A-Za-z0-9._/-]{1,200}$ ]] && [[ ! $CUSTODY_DIR =~ (^|/)\.\.?(/|$) ]] || refuse 'CUSTODY_DIR must be prepended as a clean absolute path (H-KEY)'
[[ ${KEY_CUSTODY-} =~ ^(onhost|offhost)$ ]] || refuse 'KEY_CUSTODY must be prepended as onhost or offhost (H-KEY; no default)'
[[ ${RECOVERY_SHA256-} =~ ^[0-9a-f]{64}$ ]] || refuse 'RECOVERY_SHA256 must be prepended as release N bin/control-plane-recovery pin'
[[ ${CONTROL_PLANE_SHA256-} =~ ^[0-9a-f]{64}$ ]] || refuse 'CONTROL_PLANE_SHA256 must be prepended as release N bin/control-plane pin'
[ "${LAB_CONFIRM-}" = "--lab-confirm=restore:$RUN:$N:$ENTRY" ] || refuse 'LAB_CONFIRM must be exactly --lab-confirm=restore:<RUN>:<N>:<ENTRY>'
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr '[:upper:]' '[:lower:]' < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
[ "$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)" = "$BOOT_ID" ] || refuse 'not the boot BOOT_ID names (lab02 rebooted?)'
python3 -I - "$RUN" "$N" "$ENTRY" "$MARKER" "$CUSTODY_DIR" "$KEY_CUSTODY" "$RECOVERY_SHA256" "$CONTROL_PLANE_SHA256" "$MANIFEST_SHA256" <<'PY'
import calendar, hashlib, json, os, pwd, re, signal, socket, stat, subprocess, sys, time

RUN, N, ENTRY, MARKER, CUSTODY, KEY_CUSTODY, RECOVERY_PIN, CP_PIN, MANIFEST_PIN = sys.argv[1:10]
BIN = '/opt/agents-cloud/bin'
RECOVERY, CONTROL_PLANE = BIN + '/control-plane-recovery', BIN + '/control-plane'
PGBIN = '/usr/lib/postgresql/16/bin'
ORIGINAL_CONFIG = '/etc/agents-cloud/control-plane.json'
BACKUP_JSON = '/etc/agents-cloud/backup.json'
BASE = '/var/lib/agents-cloud-lab-dr'
RUN_DIR = BASE + '/' + RUN
RN = RUN_DIR + '/r' + N
KEPT = RUN_DIR + '/kept'
KEPT_DOC = KEPT + '/r' + N + '.json'
JOURNAL = RUN_DIR + '/journal.jsonl'
SCRATCH_RECORD = RUN_DIR + '/scratch-pg.json'
SCRATCH_URL = RUN_DIR + '/scratch.url'
SCRATCH_PORT, ORIGINAL_PORT = 5433, 5432
CLUSTER = ('16', 'lw12dr')
ROLE = 'ac_dr_restore'
CP_USER = 'agents-cloud-cp'
TARGET_PORT = 18544
TARGET_HOST = 'lw12-dr-target.invalid'
TARGET_ORIGIN = 'https://%s:%d' % (TARGET_HOST, TARGET_PORT)
TARGET_DB = 'ac_dr_%s_r%s' % (RUN[5:].replace('-', '_'), N)
SERVING = 'is serving'
SERVE_WAIT_S, STOP_WAIT_S, PROBE_S = 180, 30, 20
IDENT = re.compile(r'^[a-z_][a-z0-9_]{0,62}$')
LOCALE = re.compile(r'^[A-Za-z0-9_.@-]{1,64}$')
# The environment of every command and of the target (no inherited variables).
ENV = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'LANG': 'C.UTF-8'}
REFUSAL_PROBES = ('impersonating_origin', 'wrong_execution_key', 'source_keys', 'tampered_receipt', 'missing_receipt',
                  'changed_receipt')
RECEIPT_REASON = 'control plane failed: restored installation receipt is missing, incomplete or does not match configuration'
KEY_REASON = ("control plane failed: restored installation keys are missing, do not match the restored metadata, "
              "or are the source installation's keys")

doc = {'payload': 'lw12-dr-restore', 'version': 1, 'run': RUN, 'n': int(N), 'entry': ENTRY, 'marker': MARKER,
       'manifest_pin_sha256': MANIFEST_PIN, 'key_custody': KEY_CUSTODY, 'target_database': TARGET_DB, 'target_origin': TARGET_ORIGIN,
       'utc_start': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}
state = {'mutated': False, 'target': None}
SIGNALS = (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)


class Interrupted(Exception):
    pass


class StepFailed(Exception):
    pass


def on_signal(signum, _frame):
    doc.setdefault('signal', signal.Signals(signum).name)
    raise Interrupted(signal.Signals(signum).name)


def utc(t):
    seconds, millis = divmod(round(t * 1000), 1000)
    return time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(seconds)) + '.%03dZ' % millis


def parse_utc(s):
    m = re.match(r'^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?(Z|[+-]\d\d:\d\d)$', str(s))
    if not m:
        raise ValueError('not an RFC 3339 time')
    t = calendar.timegm(time.strptime(m.group(1), '%Y-%m-%dT%H:%M:%S')) + float('0' + (m.group(2) or '.0'))
    if m.group(3) != 'Z':
        sign = 1 if m.group(3)[0] == '+' else -1
        t -= sign * (int(m.group(3)[1:3]) * 3600 + int(m.group(3)[4:6]) * 60)
    return t


def printable(s, n=160):
    s = re.sub(r'postgres(ql)?://\S*', '<url>', s)
    return ''.join(c if ' ' <= c <= '~' else '?' for c in s[:n])


def emit(code, verdict):
    doc['verdict'], doc['exit'] = verdict, code
    doc['utc_end'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    text = json.dumps(doc, sort_keys=True, separators=(',', ':'))
    if state['mutated']:
        try:
            fd = os.open(KEPT_DOC, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'w') as f:
                f.write(text + '\n')
        except OSError as e:
            doc['kept_write_error'] = type(e).__name__
            text = json.dumps(doc, sort_keys=True, separators=(',', ':'))
    print(text)
    sys.exit(code)


def refuse(why):
    doc['refused'] = why
    emit(2, 'refused')


def journal(event, **kw):
    line = dict(kw, event=event, n=int(N), utc=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()))
    fd = os.open(JOURNAL, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, (json.dumps(line, sort_keys=True) + '\n').encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    state['mutated'] = True


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def read_json(path, limit=8 << 20):
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
        raise ValueError('not a bounded regular file')
    with open(path, 'rb') as f:
        return json.loads(f.read(limit).decode('utf-8'))


def run(argv, stdin=None, timeout=120):
    try:
        p = subprocess.run(argv, input=stdin, capture_output=True, text=True, timeout=timeout, env=ENV)
        return p.returncode, p.stdout, p.stderr
    except (OSError, subprocess.TimeoutExpired) as e:
        return 124, '', type(e).__name__


def as_cp(argv, timeout=120):
    return run(['runuser', '-u', CP_USER, '--'] + argv, timeout=timeout)


def recovery(stage, args, timeout):
    rc, out, err = as_cp([RECOVERY] + args, timeout=timeout)
    if rc != 0:
        doc['failed_detail'] = printable(err.strip().splitlines()[-1] if err.strip() else 'exit %d' % rc)
        raise StepFailed(stage)
    try:
        return json.loads(out)
    except ValueError:
        raise StepFailed(stage + ': output is not JSON')


def check_installed_receipt(raw):
    limit = 1 << 20
    fd = os.open(T + '/restore-receipt.json', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as installed:
        st = os.fstat(fd)
        if not (stat.S_ISREG(st.st_mode) and st.st_uid == cp.pw_uid and stat.S_IMODE(st.st_mode) == 0o600 and st.st_nlink == 1):
            raise StepFailed('restore receipt is not a private regular file')
        if not 0 < len(raw) <= limit or installed.read(limit + 1) != raw:
            raise StepFailed('restore receipt bytes mismatch')


def restore_receipt(args):
    # A failed output may follow commit. Never retry or derive the pin from
    # the installed file. Binary capture preserves even line endings.
    try:
        p = subprocess.run(['runuser', '-u', CP_USER, '--', RECOVERY] + args, capture_output=True, timeout=7300, env=ENV)
    except (OSError, subprocess.TimeoutExpired):
        raise StepFailed('restore outcome unknown')
    if p.returncode != 0:
        doc['failed_detail'] = 'restore exited %d' % p.returncode
        raise StepFailed('restore')
    if b'restore committed but receipt cleanup sync failed' in p.stderr:
        raise StepFailed('restore committed but receipt cleanup sync failed')
    check_installed_receipt(p.stdout)
    try:
        receipt = json.loads(p.stdout.decode('utf-8'))
    except ValueError:
        raise StepFailed('invalid restore receipt')
    if not isinstance(receipt, dict) or receipt.get('backup_manifest_sha256') != MANIFEST_PIN:
        raise StepFailed('restore receipt does not match MANIFEST_SHA256')
    return receipt, p.stdout


def psql(port, db, sql, variables=(), timeout=60):
    argv = ['runuser', '-u', 'postgres', '--', 'psql', '-XAtq', '-v', 'ON_ERROR_STOP=1', '-p', str(port), '-d', db]
    for k, v in variables:
        argv += ['-v', '%s=%s' % (k, v)]
    return run(argv, stdin=sql, timeout=timeout)


def mkdir_cp(path):
    journal('mkdir', path=path)
    os.mkdir(path, 0o700)
    os.chown(path, cp.pw_uid, cp.pw_gid)
    os.chmod(path, 0o700)


def write_cp(path, data):
    journal('write', path=path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as f:
        f.write(data)
        os.fchown(f.fileno(), cp.pw_uid, cp.pw_gid)


def private_file(path):
    st = os.lstat(path)
    return stat.S_ISREG(st.st_mode) and st.st_uid == cp.pw_uid and stat.S_IMODE(st.st_mode) == 0o600 and st.st_nlink == 1


def port_free(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind(('127.0.0.1', port))
        return True
    except OSError:
        return False
    finally:
        s.close()


def spawn_cp(config, out, err):
    return subprocess.Popen(['runuser', '-u', CP_USER, '--', CONTROL_PLANE, '--config', config], stdin=subprocess.DEVNULL,
                            stdout=open(out, 'w'), stderr=open(err, 'w'), start_new_session=True, env=ENV)


def stop_group(p):
    if p.poll() is not None:
        return {'exit': p.returncode, 'signal': None}
    sent = 'SIGTERM'
    try:
        os.killpg(p.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        p.wait(STOP_WAIT_S)
    except subprocess.TimeoutExpired:
        sent = 'SIGKILL'
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        p.wait(10)
    return {'exit': p.returncode, 'signal': sent}


def read_text(path, n=1 << 16):
    try:
        with open(path, 'rb') as f:
            return f.read(n).decode('utf-8', 'replace')
    except OSError:
        return ''


# ---------------------------------------------------------------- preconditions
try:
    cp = pwd.getpwnam(CP_USER)
except KeyError:
    refuse('the CP account %s does not exist' % CP_USER)
release = {}
for name, path, pin in (('control-plane', CONTROL_PLANE, CP_PIN), ('control-plane-recovery', RECOVERY, RECOVERY_PIN)):
    try:
        release[name] = sha256_file(path)
    except OSError:
        refuse('%s is missing' % path)
    if release[name] != pin:
        refuse('installed %s is not the prepended release N pin' % name)
doc['release_sha256'] = release
try:
    scratch = read_json(SCRATCH_RECORD)
except (OSError, ValueError):
    refuse('no scratch cluster record for RUN (run lw12-dr-scratch-pg.sh MODE=provision first)')
if scratch.get('run') != RUN or scratch.get('cluster') != '/'.join(CLUSTER) or scratch.get('port') != SCRATCH_PORT:
    refuse('scratch-pg.json does not name this RUN and cluster')
rc, out, _ = run(['pg_lsclusters', '--no-header'])
if not any(l.split()[:4] == [CLUSTER[0], CLUSTER[1], str(SCRATCH_PORT), 'online'] for l in out.splitlines() if l.strip()):
    refuse('scratch cluster %s is not online on port %d' % ('/'.join(CLUSTER), SCRATCH_PORT))
if os.path.lexists(RUN_DIR + '/scratch-pg.destroyed.json'):
    refuse('the scratch cluster of this RUN was destroyed')
try:
    if not private_file(SCRATCH_URL):
        refuse('scratch.url is not an agents-cloud-cp 0600 single-link file')
except OSError:
    refuse('scratch.url is missing')
if os.path.lexists(RN):
    refuse('%s already exists (one directory per run number; clean up or use the next N)' % RN)
if os.path.lexists(KEPT_DOC):
    refuse('%s already exists (run number already used)' % KEPT_DOC)
try:
    backup_root = read_json(BACKUP_JSON).get('backup_root')
except (OSError, ValueError, AttributeError):
    refuse('backup schedule configuration unreadable')
if not isinstance(backup_root, str) or not backup_root.startswith('/'):
    refuse('backup_root is not absolute')
entry_dir = os.path.join(backup_root, ENTRY)
try:
    est = os.lstat(entry_dir)
    if not stat.S_ISDIR(est.st_mode):
        refuse('ENTRY is not a directory')
    record = read_json(os.path.join(entry_dir, 'verification.json'))
except (OSError, ValueError):
    refuse('ENTRY has no readable verification.json (not a verified entry)')
if not isinstance(record, dict) or record.get('name') != ENTRY or record.get('manifest_sha256') != MANIFEST_PIN:
    refuse('verification.json does not name ENTRY and match MANIFEST_SHA256')
try:
    snapshot_at = parse_utc(record.get('snapshot_at'))
except ValueError:
    refuse('verification.json snapshot_at unreadable')
sealed = bool(record.get('encrypted'))
entry_files = {}
for f in sorted(os.listdir(entry_dir)):
    entry_files[f] = os.lstat(os.path.join(entry_dir, f)).st_size
doc['entry_record'] = {'snapshot_at': record.get('snapshot_at'), 'manifest_sha256': record['manifest_sha256'], 'encrypted': sealed,
                       'inventory': record.get('inventory'), 'files_bytes': entry_files}
try:
    cst = os.lstat(CUSTODY)
except OSError:
    refuse('CUSTODY_DIR does not exist')
if not stat.S_ISDIR(cst.st_mode) or cst.st_uid != cp.pw_uid or stat.S_IMODE(cst.st_mode) != 0o700:
    refuse('CUSTODY_DIR must be a real agents-cloud-cp 0700 directory')
need = (['backup.key'] if sealed else []) + (['keys.bundle', 'wrapping.key'] if KEY_CUSTODY == 'onhost' else [])
for name in need:
    try:
        if not private_file(os.path.join(CUSTODY, name)):
            refuse('CUSTODY_DIR/%s is not an agents-cloud-cp 0600 single-link file' % name)
    except OSError:
        refuse('CUSTODY_DIR/%s is missing' % name)
backend = os.path.join(CUSTODY, 'publication-backend.json')
has_backend = os.path.lexists(backend)
if has_backend and not private_file(backend):
    refuse('CUSTODY_DIR/publication-backend.json is not an agents-cloud-cp 0600 single-link file')
doc['custody'] = {'files_present': sorted(n for n in os.listdir(CUSTODY))[:16], 'publication_backend': has_backend}
if not port_free(TARGET_PORT):
    refuse('127.0.0.1:%d is in use (a target from another run still alive?)' % TARGET_PORT)
for other in sorted(os.listdir(RUN_DIR)):
    pidfile = os.path.join(RUN_DIR, other, 'target', 'cp.pid')
    if re.match(r'^r[1-9]$', other) and os.path.exists(pidfile):
        try:
            pid = int(read_text(pidfile).split()[0])
            os.kill(pid, 0)
            refuse('the target of %s is still alive' % other)
        except (ValueError, IndexError, ProcessLookupError, PermissionError):
            pass
fs = os.statvfs(RUN_DIR)
if fs.f_bavail * fs.f_frsize < 3 * sum(entry_files.values()) + (1 << 30):
    refuse('not enough free space for three copies of the entry plus 1 GiB')
try:
    original = read_json(ORIGINAL_CONFIG)
except (OSError, ValueError):
    refuse('original control-plane configuration unreadable')
source_key_paths = [original.get(k) for k in ('node_ca_cert_file', 'node_ca_key_file', 'execution_signing_key_file')]
if not all(isinstance(p, str) and p.startswith('/') for p in source_key_paths):
    refuse('original configuration lacks its authority key paths')

# ---------------------------------------------------------------- timed path
for s in SIGNALS:
    signal.signal(s, on_signal)
durations, times = {}, {}
checks = doc['checks'] = {}
stage = 'prepare'
try:
    if not os.path.isdir(KEPT):
        journal('mkdir', path=KEPT)
        os.mkdir(KEPT, 0o700)
    mkdir_cp(RN)
    for d in ('copy', 'unsealed', 'target', 'target/keys'):
        mkdir_cp(RN + '/' + d)
    T = RN + '/target'

    t0 = time.time()
    times['t0'] = utc(t0)
    doc['rpo_s'] = round(t0 - snapshot_at, 3)

    stage = 'copy'
    t = time.time()
    journal('copy', entry=ENTRY)
    rc, _, err = as_cp(['cp', '-a', entry_dir, RN + '/copy/' + ENTRY], timeout=3600)
    if rc != 0:
        doc['failed_detail'] = printable(err)
        raise StepFailed(stage)
    durations['copy'] = round(time.time() - t, 3)
    backup = RN + '/copy/' + ENTRY

    stage = 'unseal'
    if sealed:
        t = time.time()
        journal('decrypt-backup', entry=ENTRY)
        out = recovery(stage, ['decrypt-backup', '--sealed', backup + '/backup.sealed', '--encryption-key', CUSTODY + '/backup.key',
                               '--backup-manifest-sha256', MANIFEST_PIN, '--output', RN + '/unsealed/' + ENTRY], 3600)
        if out.get('backup_manifest_sha256') != MANIFEST_PIN:
            raise StepFailed('unseal: manifest digest differs from verification.json')
        backup = RN + '/unsealed/' + ENTRY
        durations['unseal'] = round(time.time() - t, 3)
    else:
        durations['unseal'] = 0.0
    manifest = read_json(backup + '/manifest.json')
    inventory = read_json(backup + '/inventory.json', 64 << 20)
    if sha256_file(backup + '/manifest.json') != MANIFEST_PIN:
        raise StepFailed('unseal: manifest.json digest differs from verification.json')
    source = manifest.get('source') or {}
    schema, source_db = source.get('schema', ''), source.get('database', '')
    dbdesc = inventory.get('database') or {}
    if not IDENT.match(schema) or not IDENT.match(source_db):
        raise StepFailed('manifest schema or database name not an identifier')
    if not (dbdesc.get('encoding') == 'UTF8' and LOCALE.match(str(dbdesc.get('collation', ''))) and LOCALE.match(str(dbdesc.get('ctype', '')))):
        raise StepFailed('inventory database description unexpected')
    doc['volume'] = {'tables': (manifest.get('inventory') or {}).get('tables'), 'rows': (manifest.get('inventory') or {}).get('rows'),
                     'dump_bytes': ((manifest.get('files') or {}).get('metadata.dump') or {}).get('bytes'),
                     'sealed_bytes': entry_files.get('backup.sealed'),
                     'artifact_references': (manifest.get('artifacts') or {}).get('references')}
    doc['source'] = {'schema': schema, 'database': source_db, 'server_version': source.get('server_version'),
                     'pg_dump_version': manifest.get('pg_dump_version')}

    stage = 'key_bundle_check'
    if KEY_CUSTODY == 'onhost':
        t = time.time()
        out = recovery(stage, ['verify-key-bundle', '--backup', backup, '--keys', CUSTODY + '/keys.bundle', '--wrapping-key',
                               CUSTODY + '/wrapping.key', '--backup-manifest-sha256', MANIFEST_PIN], 600)
        if out.get('key_bundle') != 'verified' or out.get('backup_manifest_sha256') != MANIFEST_PIN:
            raise StepFailed('key_bundle_check: missing verification or different backup manifest')
        doc['key_bundle'] = {'result': out['key_bundle'], 'keys': out.get('keys'),
                             'backup_manifest_sha256': out['backup_manifest_sha256']}
        durations['key_bundle_check'] = round(time.time() - t, 3)
        checks['key_bundle_verified'] = out.get('key_bundle') == 'verified'
    else:
        doc['key_bundle'] = {'result': 'offhost: attach the custody-side verify-key-bundle output'}
        durations['key_bundle_check'] = None

    stage = 'verify_restore'
    t = time.time()
    journal('verify-restore', cluster='/'.join(CLUSTER))
    vr = recovery(stage, ['verify-restore', '--backup', backup, '--scratch-database-url', SCRATCH_URL, '--postgres-bin', PGBIN,
                          '--backup-manifest-sha256', MANIFEST_PIN, '--timeout', '30m'], 2000)
    durations['verify_restore'] = round(time.time() - t, 3)
    doc['verify_restore'] = {k: vr.get(k) for k in ('tables', 'rows', 'duration_ms', 'scratch_database_dropped')}

    stage = 'provision_target'
    t = time.time()
    journal('create_database', database=TARGET_DB, cluster='/'.join(CLUSTER))
    rc, _, err = psql(SCRATCH_PORT, 'postgres', "CREATE DATABASE %s OWNER %s TEMPLATE template0 ENCODING 'UTF8' LC_COLLATE '%s' LC_CTYPE '%s';\n"
                      % (TARGET_DB, ROLE, dbdesc['collation'], dbdesc['ctype']))
    if rc != 0:
        doc['failed_detail'] = printable(err)
        raise StepFailed(stage + ': CREATE DATABASE')
    scratch_url = read_text(SCRATCH_URL).strip()
    m = re.match(r'^(postgres://%s:[0-9a-f]{48}@127\.0\.0\.1:%d)/postgres\?sslmode=disable$' % (ROLE, SCRATCH_PORT), scratch_url)
    if not m:
        raise StepFailed(stage + ': scratch.url has an unexpected form')
    write_cp(T + '/database-url', '%s/%s?sslmode=disable&search_path=%s\n' % (m.group(1), TARGET_DB, schema))
    scratch_url = None
    journal('tls', path=T)
    rc, _, err = run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '3',
                      '-subj', '/CN=' + TARGET_HOST, '-addext', 'subjectAltName=DNS:' + TARGET_HOST, '-keyout', T + '/tls.key',
                      '-out', T + '/tls.crt'])
    if rc != 0:
        raise StepFailed(stage + ': openssl req')
    for f in ('tls.key', 'tls.crt'):
        os.chown(T + '/' + f, cp.pw_uid, cp.pw_gid)
        os.chmod(T + '/' + f, 0o600)
    target = {'listen': '127.0.0.1:%d' % TARGET_PORT, 'external_origin': TARGET_ORIGIN, 'database_url_file': T + '/database-url',
              'tls_cert_file': T + '/tls.crt', 'tls_key_file': T + '/tls.key', 'node_ca_cert_file': T + '/keys/node-ca.crt',
              'node_ca_key_file': T + '/keys/node-ca.key', 'execution_signing_key_file': T + '/keys/execution.key',
              'recovery_receipt_file': T + '/restore-receipt.json'}
    write_cp(T + '/server.json', json.dumps(target, indent=2, sort_keys=True) + '\n')
    durations['provision_target'] = round(time.time() - t, 3)

    stage = 'restore'
    t = time.time()
    journal('restore', mode='fenced', database=TARGET_DB)
    # A planned drill: the source execution key is not compromised (runbook step 6).
    args = ['restore', '--backup', backup, '--backup-manifest-sha256', MANIFEST_PIN,
            '--target-config', T + '/server.json', '--postgres-bin', PGBIN, '--mode', 'fenced',
            '--source-execution-key', 'retained', '--timeout', '2h'] + (['--publication-backend', backend] if has_backend else [])
    receipt, receipt_bytes = restore_receipt(args)
    receipt_pin = hashlib.sha256(receipt_bytes).hexdigest()
    checks['receipt_bytes_match'] = True
    durations['restore'] = round(time.time() - t, 3)
    keys, src_keys = receipt.get('keys') or {}, receipt.get('source_keys') or {}
    doc['receipt'] = {'sha256': receipt_pin, 'format': receipt.get('format'), 'mode': receipt.get('mode'),
                      'completed': receipt.get('completed'), 'total_ms': receipt.get('total_ms'), 'stages': receipt.get('stages'),
                      'backup_manifest_sha256': receipt.get('backup_manifest_sha256'),
                      'source_snapshot_at': receipt.get('source_snapshot_at'), 'source_execution_key': receipt.get('source_execution_key'),
                      'fencing': receipt.get('fencing'), 'artifacts': {k: (receipt.get('artifacts') or {}).get(k)
                                                                       for k in ('references', 'verified', 'logical_mib', 'duration_ms')},
                      'keys_differ_from_source': bool(keys) and bool(src_keys) and all(
                          keys.get(k) and keys.get(k) != src_keys.get(k)
                          for k in ('node_ca_cert_sha256', 'node_ca_spki_sha256', 'execution_signing_public_key'))}

    stage = 'startup'
    t = time.time()
    target['recovery_receipt_sha256'] = receipt_pin
    pinned = T + '/server-pinned.json'
    write_cp(pinned, json.dumps(target, indent=2, sort_keys=True) + '\n')
    journal('start_target', config=pinned)
    proc = spawn_cp(pinned, T + '/cp.out', T + '/cp.err')
    state['target'] = proc
    write_cp(T + '/cp.pid', '%d %s\n' % (proc.pid, pinned))
    deadline = time.time() + SERVE_WAIT_S
    while SERVING not in read_text(T + '/cp.out'):
        if proc.poll() is not None or time.time() > deadline:
            doc['failed_detail'] = printable(read_text(T + '/cp.err').strip()[-160:])
            raise StepFailed(stage + ': target did not report serving')
        time.sleep(0.1)
    t_serving = time.time()
    times['t_serving'] = utc(t_serving)
    durations['startup'] = round(t_serving - t, 3)
    durations['rto_total'] = round(t_serving - t0, 3)
    s = socket.create_connection(('127.0.0.1', TARGET_PORT), timeout=5)
    s.close()
    checks['served'] = True
    check_installed_receipt(receipt_bytes)
    checks['startup_receipt_pinned'] = read_json(pinned) == target

    # ------------------------------------------------------------ untimed checks
    stage = 'restored_state'
    common = ("BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;\nSET LOCAL statement_timeout = '30s';\n"
              "SET LOCAL search_path = %s;\n" % schema)
    rc, out, err = psql(SCRATCH_PORT, TARGET_DB, common + """-- q:target
SELECT json_build_object(
 'marker_rows', (SELECT count(*) FROM projects WHERE name = :'marker'),
 'ids', (SELECT coalesce(json_agg(id ORDER BY id), '[]'::json) FROM projects),
 'projects_total', (SELECT count(*) FROM projects),
 'nodes_total', (SELECT count(*) FROM nodes),
 'nodes_not_revoked', (SELECT count(*) FROM nodes WHERE state <> 'Revoked'),
 'unrevoked_sessions', (SELECT count(*) FROM auth_sessions WHERE revoked_at IS NULL),
 'restorable_publications', (SELECT count(*) FROM snapshot_publications p WHERE p.state IN ('verified', 'released')
   AND EXISTS (SELECT 1 FROM snapshot_publication_dispatch d WHERE d.publication_id = p.id AND d.result IS NOT NULL)
   AND EXISTS (SELECT 1 FROM snapshot_publication_reservations r WHERE r.publication_id = p.id AND r.remote_released_at IS NULL)
   AND NOT EXISTS (SELECT 1 FROM snapshot_publication_cancellations c WHERE c.publication_id = p.id)
   AND NOT EXISTS (SELECT 1 FROM snapshot_publication_tombstones t WHERE t.publication_id = p.id AND t.revoked_at IS NULL)));
COMMIT;
""", variables=(('marker', MARKER),))
    lines = [l for l in out.splitlines() if l.startswith('{')]
    if rc != 0 or len(lines) != 1:
        doc['failed_detail'] = printable(err)
        raise StepFailed(stage + ': target query failed')
    tq = json.loads(lines[0])
    rc, out, err = psql(ORIGINAL_PORT, source_db, common + """-- q:original
SELECT json_build_object(
 'marker_rows', (SELECT count(*) FROM projects WHERE name = :'marker'),
 'marker_after_snapshot', (SELECT count(*) FROM projects WHERE name = :'marker' AND created_at > :'snap'::timestamptz),
 'ids', (SELECT coalesce(json_agg(id ORDER BY id), '[]'::json) FROM projects WHERE created_at <= :'snap'::timestamptz));
COMMIT;
""", variables=(('marker', MARKER), ('snap', record['snapshot_at'])))
    lines = [l for l in out.splitlines() if l.startswith('{')]
    if rc != 0 or len(lines) != 1:
        doc['failed_detail'] = printable(err)
        raise StepFailed(stage + ': original query failed')
    oq = json.loads(lines[0])
    target_ids, original_ids = set(tq.pop('ids')), set(oq.pop('ids'))
    rs = dict(tq)
    rs.update({'marker_rows_original': oq['marker_rows'], 'marker_after_snapshot_original': oq['marker_after_snapshot'],
               'projects_at_snapshot_original': len(original_ids), 'projects_missing_in_target': len(original_ids - target_ids),
               'manifest_artifact_references': doc['volume']['artifact_references']})
    rs['marker_rows_target'] = rs.pop('marker_rows')
    doc['restored_state'] = rs
    target_ids = original_ids = None

    stage = 'stop_target'
    doc['target_stop'] = stop_group(proc)
    state['target'] = None

    stage = 'startup_refusals'
    wrong_key = T + '/wrong-execution.key'
    journal('wrong_key', path=wrong_key)
    rc, _, _ = run(['openssl', 'genpkey', '-algorithm', 'ed25519', '-out', wrong_key])
    if rc != 0:
        raise StepFailed(stage + ': openssl genpkey')
    os.chown(wrong_key, cp.pw_uid, cp.pw_gid)
    os.chmod(wrong_key, 0o600)
    tampered = dict(receipt, completed=False)
    write_cp(T + '/tampered-receipt.json', json.dumps(tampered, indent=2) + '\n')
    write_cp(T + '/changed-receipt.json', receipt_bytes.decode('utf-8') + ' ')
    variants = {
        'changed_receipt': dict(target, recovery_receipt_file=T + '/changed-receipt.json'),
        'impersonating_origin': dict(target, external_origin=source.get('external_origin') or ''),
        'wrong_execution_key': dict(target, execution_signing_key_file=wrong_key),
        'source_keys': dict(target, node_ca_cert_file=source_key_paths[0], node_ca_key_file=source_key_paths[1],
                            execution_signing_key_file=source_key_paths[2]),
        'tampered_receipt': dict(target, recovery_receipt_file=T + '/tampered-receipt.json'),
        'missing_receipt': dict(target, recovery_receipt_file=T + '/absent-receipt.json'),
    }
    refusals = {}
    for name in REFUSAL_PROBES:
        cfg = T + '/probe-' + name + '.json'
        write_cp(cfg, json.dumps(variants[name], indent=2, sort_keys=True) + '\n')
        journal('probe', probe=name)
        p = spawn_cp(cfg, T + '/probe.out', T + '/probe.err')
        state['target'] = p
        try:
            p.wait(PROBE_S)
        except subprocess.TimeoutExpired:
            pass
        served = SERVING in read_text(T + '/probe.out')
        stopped = stop_group(p)
        state['target'] = None
        if served:
            refusals[name] = {'result': 'SERVED'}
        elif stopped['signal'] is not None:
            refusals[name] = {'result': 'STILL_RUNNING'}
        else:
            last = (read_text(T + '/probe.err').strip().splitlines() or [''])[-1]
            expected = KEY_REASON if name in ('wrong_execution_key', 'source_keys') else RECEIPT_REASON
            if stopped['exit'] == 1 and last == expected:
                refusals[name] = {'result': 'refused', 'exit': 1, 'reason': expected}
            else:
                refusals[name] = {'result': 'UNEXPECTED_EXIT', 'exit': stopped['exit']}
    doc['startup_refusals'] = refusals
    stage = 'done'
except (StepFailed, Interrupted, OSError, ValueError, KeyError, TypeError) as e:
    doc['failed_stage'] = stage
    doc['failed'] = printable('%s: %s' % (type(e).__name__, e))
finally:
    for s in SIGNALS:
        signal.signal(s, signal.SIG_IGN)
    if state['target'] is not None:
        try:
            doc['target_stop_on_failure'] = stop_group(state['target'])
        except (OSError, subprocess.TimeoutExpired) as e:
            doc['target_stop_on_failure'] = {'error': type(e).__name__}
doc['times_utc'] = times
doc['durations_s'] = durations
if 'failed_stage' in doc:
    emit(4, 'failed')

rs, rc_ = doc['restored_state'], doc['receipt']
checks.update({
    'snapshot_before_t0': doc['rpo_s'] > 0,
    'receipt_complete_fenced': rc_['completed'] is True and rc_['mode'] == 'fenced' and rc_['backup_manifest_sha256'] == MANIFEST_PIN
                               and rc_['source_execution_key'] == 'retained',
    'fresh_keys': rc_['keys_differ_from_source'],
    'verify_restore_dropped': doc['verify_restore'].get('scratch_database_dropped') is True,
    'marker_absent_in_target': rs['marker_rows_target'] == 0,
    'marker_on_original_after_snapshot': rs['marker_after_snapshot_original'] == 1,
    'older_data_present': rs['projects_at_snapshot_original'] >= 1 and rs['projects_missing_in_target'] == 0,
    'fencing_complete': rs['nodes_not_revoked'] == 0 and rs['unrevoked_sessions'] == 0,
    'publications_restorable': rs['restorable_publications'] == rs['manifest_artifact_references'],
    'target_stopped': doc['target_stop'].get('signal') in (None, 'SIGTERM'),
    'startup_refusals_all_refused': sorted(doc['startup_refusals']) == sorted(REFUSAL_PROBES)
                                    and all(v['result'] == 'refused' for v in doc['startup_refusals'].values()),
})
emit(0 if all(checks.values()) else 5, 'pass' if all(checks.values()) else 'fail')
PY
