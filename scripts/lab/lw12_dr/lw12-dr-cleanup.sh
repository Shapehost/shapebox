# lab02 QGA payload (MUTATING): clean up ONE LW12a drill run
# (docs/runbooks/control-plane-dr-drill.md, "LW12a on release N", C.1-C.2).
# Removes exactly what lw12-dr-restore.sh created for RUN and N, keeping its
# record. Prepend:
#   BOOT_ID=<lowercase boot UUID>
#   RUN=lw12-<YYYYMMDD>-<1..12 [a-z0-9]>
#   N=<1..9>
#   LAB_CONFIRM=--lab-confirm=cleanup:<RUN>:<N>
#
# Refuses (exit 2, nothing changed) unless root on lab02 in BOOT_ID and
# /var/lib/agents-cloud-lab-dr/<RUN>/r<N> is a real directory owned by
# agents-cloud-cp (or is already gone). Then, each step journalled first:
#   1. stops every process whose command line runs the release control plane with
#      a configuration under r<N>/target/ (the target or a probe, and its runuser
#      parent): SIGTERM to each such PID only, SIGKILL after 30 s;
#   2. on the scratch cluster (port 5433) only, when it is still online: drops the
#      run's target database ac_dr_<RUN date and suffix>_r<N> and every
#      ac_backup_verify_<32 hex> database (left by an interrupted verify-restore),
#      WITH (FORCE);
#   3. records the receipt's SHA-256 (if a receipt exists) in
#      RUN/kept/r<N>.cleanup.json, then removes r<N> (restored keys, receipt, TLS,
#      database URL, the copied and unsealed entry);
#   4. checks: no such process, port 18544 free, neither database listed, r<N> gone.
# It never touches the original installation, its database, the backup root or
# the custody directory. Output: one JSON document. Exit 0: clean and verified;
# 2: refused; 4: a step or the final check failed.
set -u
refuse() { echo "refused: $*"; exit 2; }
[[ ${BOOT_ID-} =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] || refuse 'BOOT_ID must be prepended as the lowercase boot UUID'
[[ ${RUN-} =~ ^lw12-20[0-9]{6}-[a-z0-9]{1,12}$ ]] || refuse 'RUN must be prepended as lw12-<YYYYMMDD>-<1..12 [a-z0-9]>'
[[ ${N-} =~ ^[1-9]$ ]] || refuse 'N must be prepended as the run number 1..9'
[ "${LAB_CONFIRM-}" = "--lab-confirm=cleanup:$RUN:$N" ] || refuse 'LAB_CONFIRM must be exactly --lab-confirm=cleanup:<RUN>:<N>'
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr '[:upper:]' '[:lower:]' < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
[ "$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)" = "$BOOT_ID" ] || refuse 'not the boot BOOT_ID names (lab02 rebooted?)'
python3 -I - "$RUN" "$N" <<'PY'
import hashlib, json, os, pwd, re, shutil, signal, socket, stat, subprocess, sys, time

RUN, N = sys.argv[1:3]
CONTROL_PLANE = '/opt/agents-cloud/bin/control-plane'
BASE = '/var/lib/agents-cloud-lab-dr'
RUN_DIR = BASE + '/' + RUN
RN = RUN_DIR + '/r' + N
KEPT = RUN_DIR + '/kept'
JOURNAL = RUN_DIR + '/journal.jsonl'
PROC = '/proc/'
SCRATCH_PORT = 5433
TARGET_PORT = 18544
CLUSTER = ('16', 'lw12dr')
CP_USER = 'agents-cloud-cp'
TARGET_DB = 'ac_dr_%s_r%s' % (RUN[5:].replace('-', '_'), N)
VERIFY_DB = re.compile(r'^ac_backup_verify_[0-9a-f]{32}$')
STOP_WAIT_S = 30
doc = {'payload': 'lw12-dr-cleanup', 'version': 1, 'run': RUN, 'n': int(N), 'target_database': TARGET_DB,
       'utc_start': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}


def finish(code, verdict):
    doc['verdict'], doc['exit'] = verdict, code
    doc['utc_end'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    print(json.dumps(doc, sort_keys=True, separators=(',', ':')))
    sys.exit(code)


def refuse(why):
    doc['refused'] = why
    finish(2, 'refused')


def journal(event, **kw):
    line = dict(kw, event=event, n=int(N), utc=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()))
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
        return 124, '', type(e).__name__


def psql(sql):
    return run(['runuser', '-u', 'postgres', '--', 'psql', '-XAtq', '-v', 'ON_ERROR_STOP=1', '-p', str(SCRATCH_PORT), '-d', 'postgres'],
               stdin=sql)


def cluster_online():
    rc, out, _ = run(['pg_lsclusters', '--no-header'])
    return rc == 0 and any(l.split()[:4] == [CLUSTER[0], CLUSTER[1], str(SCRATCH_PORT), 'online'] for l in out.splitlines() if l.strip())


def ours():
    """PIDs of control-plane processes (and their runuser parents) configured under RN/target/."""
    found = []
    for name in os.listdir(PROC):
        if not name.isdigit():
            continue
        try:
            with open(os.path.join(PROC, name, 'cmdline'), 'rb') as f:
                argv = f.read(8192).split(b'\0')
        except OSError:
            continue
        argv = [a.decode('utf-8', 'replace') for a in argv if a]
        if CONTROL_PLANE in argv and '--config' in argv:
            i = argv.index('--config')
            if i + 1 < len(argv) and argv[i + 1].startswith(RN + '/target/'):
                found.append(int(name))
    return sorted(found)


def alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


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


def databases():
    rc, out, _ = psql("SELECT datname FROM pg_database WHERE datname = '%s' OR datname ~ '^ac_backup_verify_[0-9a-f]{32}$' ORDER BY 1;\n"
                      % TARGET_DB)
    if rc != 0:
        raise RuntimeError('database list unreadable')
    return [l for l in out.splitlines() if l == TARGET_DB or VERIFY_DB.match(l)]


try:
    cp = pwd.getpwnam(CP_USER)
except KeyError:
    refuse('the CP account %s does not exist' % CP_USER)
if not os.path.isdir(RUN_DIR) or os.path.islink(RUN_DIR):
    refuse('no drill directory for RUN')
present = os.path.lexists(RN)
if present:
    st = os.lstat(RN)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != cp.pw_uid:
        refuse('%s is not a real directory owned by %s' % (RN, CP_USER))
doc['run_directory_present'] = present

try:
    # 1. processes
    pids = ours()
    doc['processes_found'] = len(pids)
    if pids:
        journal('stop_processes', count=len(pids))
        for pid in pids:
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        deadline = time.time() + STOP_WAIT_S
        while any(alive(p) for p in pids) and time.time() < deadline:
            time.sleep(0.2)
        left = [p for p in pids if alive(p)]
        doc['processes_killed'] = len(left)
        for pid in left:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        time.sleep(0.5)

    # 2. databases on the scratch cluster
    online = cluster_online()
    doc['scratch_cluster_online'] = online
    dropped = []
    if online:
        for name in databases():
            journal('drop_database', database=name)
            rc, _, _ = psql('DROP DATABASE IF EXISTS %s WITH (FORCE);\n' % name)
            if rc != 0:
                raise RuntimeError('DROP DATABASE %s failed' % name)
            dropped.append(name)
    doc['databases_dropped'] = dropped

    # 3. keep the receipt digest, then remove r<N>
    if present:
        receipt = RN + '/target/restore-receipt.json'
        kept = {'run': RUN, 'n': int(N), 'receipt_sha256': None}
        if os.path.isfile(receipt) and not os.path.islink(receipt):
            with open(receipt, 'rb') as f:
                kept['receipt_sha256'] = hashlib.sha256(f.read()).hexdigest()
        doc['receipt_sha256'] = kept['receipt_sha256']
        if not os.path.isdir(KEPT):
            os.mkdir(KEPT, 0o700)
        path = KEPT + '/r' + N + '.cleanup.json'
        if not os.path.lexists(path):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'w') as f:
                json.dump(dict(kept, cleaned_at=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())), f, sort_keys=True)
        journal('remove_run_directory', path=RN)
        shutil.rmtree(RN)
except (OSError, RuntimeError) as e:
    doc['failed'] = '%s: %s' % (type(e).__name__, str(e)[:160])
    finish(4, 'failed')

after = {'processes': len(ours()), 'target_port_free': port_free(TARGET_PORT), 'run_directory': os.path.lexists(RN)}
try:
    after['databases'] = databases() if cluster_online() else []
except RuntimeError:
    after['databases'] = ['<unreadable>']
doc['after'] = after
clean = after['processes'] == 0 and after['target_port_free'] and not after['run_directory'] and not after['databases']
if not clean:
    doc['failed'] = 'cleanup check failed'
    finish(4, 'failed')
finish(0, 'clean')
PY
