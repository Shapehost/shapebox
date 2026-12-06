# lab02 QGA payload (MUTATING, lab fault injection; needs CF-H1): the LW5 helper
# death at one boundary under the DEFAULT helper unit
# (docs/runbooks/checkpoint-fault-gates.md K1 and K5). One run arms one gdb
# breakpoint in the running helper. When the helper reaches it, the payload
# stops the helper and sends one SIGKILL to exactly its MainPID, then only
# observes. Prepend:
#   BOOT_ID=<lowercase boot UUID>   the boot the window runs in
#   RUN=lw5-<YYYYMMDD>-<1..12 [a-z0-9]>   the window's run ID
#   GATE=k1|k5
#   BOUNDARY=  k1: contained-launch
#              k5: capture|vmm-exit|claim|snapshot-load|guest-ready
#   MODE=kill|continue
#   HELPER_SHA256=<64 hex>   SHA-256 of the running helper's executable
#   VMS=none|<32 hex>[,...]  every leaf under $H/persistent at arming, exactly (0 to 4)
#   ARM_S=<30..900>          how long the breakpoint waits for the boundary
#   CF_H1=<reference>        the owner's CF-H1 approval ([A-Za-z0-9._:/-]{3,80}),
#                            recorded; K1 and K5 do not run without it
#   LAB_CONFIRM=--lab-confirm=<GATE>:<BOUNDARY>:<RUN>
#
# $H is /sys/fs/cgroup/system.slice/agents-cloud-helper.service. The boundary is
# the entry of one fixed function of the helper (the release binary keeps its
# symbols: internal/releasebuild/build.go builds without -s -w):
#   contained-launch  hostruntime.(*persistentSession).recordLaunchedOwnership:
#                     the contained process runs and its launched record is not
#                     written yet (the M5 boundary of scripts/lab/cold_contained_fault.py)
#   capture           hostruntime.(*persistentSession).CaptureCheckpoint
#   vmm-exit          hostruntime.(*persistentSession).CheckpointExit
#   claim             checkpoint.(*Store).ClaimResume
#   snapshot-load     hostruntime.loadCheckpointPausedNetwork
#   guest-ready       hostruntime.checkpointClockReady (the suspend's clock probe
#                     calls it too: arm guest-ready only after the suspend completed)
#
# MODE=kill refuses (exit 2, nothing done) unless: the values match their forms
# and LAB_CONFIRM; root on lab02 in BOOT_ID; gdb is installed; the helper unit is
# active/running with DropInPaths empty and KillMode=control-group (the default
# unit: any drop-in is a stop); its MainPID's executable has HELPER_SHA256 and
# no tracer; the leaves under $H/persistent are exactly VMS; no process runs
# under $H/smoke; and nothing is recorded for this GATE, BOUNDARY and RUN. It
# records the arming (/run/agents-cloud-lab/lw5/<RUN>/<GATE>-<BOUNDARY>.arm.json,
# O_EXCL) before gdb attaches. gdb resolves the breakpoint on the executable
# before it attaches (a missing symbol: gdb never attaches, exit 2). Then:
#   - not reached within ARM_S: gdb is interrupted, deletes the breakpoint and
#     detaches; the helper keeps running (exit 3);
#   - reached: gdb sends SIGSTOP to the helper and detaches. The payload checks
#     the helper is stopped (state T), untraced and still the unit's MainPID with
#     the same start time; for contained-launch it also needs exactly one
#     operation whose prepared and containment records were written after the
#     arming and whose launched record is absent (names and times only, never
#     contents). If a check fails, it sends SIGCONT and exits 3 (nothing killed).
#     Otherwise it sends SIGKILL to that one PID, waits up to 10 s for it to go,
#     and observes for 60 s: the unit (MainPID, NRestarts, ActiveState, Result,
#     ExecMainCode/Status, DropInPaths), the leaves and the firecracker and
#     jailer processes with their cgroups (exit 0, "killed").
# SIGHUP, SIGINT or SIGTERM while armed disarms as above; while the helper is
# stopped and not yet killed, it sends SIGCONT; both exit 4. MODE=continue is
# the path after an interrupted run (the payload itself killed): once per GATE,
# BOUNDARY and RUN, if no result is recorded, it interrupts the recorded gdb if
# it still runs this run's script, and sends SIGCONT to the recorded helper PID
# if that process is still stopped, untraced and has the recorded start time.
# Output: one JSON document, with "injected_fault" naming the boundary. It never
# restarts, reloads or edits a unit, writes no drop-in, and signals no process
# other than the one helper PID and its own gdb.
set -u
refuse() { echo "refused: $*"; exit 2; }
[[ ${BOOT_ID-} =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] || refuse 'BOOT_ID must be prepended as the lowercase boot UUID'
[[ ${RUN-} =~ ^lw5-20[0-9]{6}-[a-z0-9]{1,12}$ ]] || refuse 'RUN must be prepended as lw5-<YYYYMMDD>-<1..12 [a-z0-9]>'
[[ ${GATE-} =~ ^(k1|k5)$ ]] || refuse 'GATE must be k1 or k5'
if [ "$GATE" = k1 ]; then
  [ "${BOUNDARY-}" = contained-launch ] || refuse 'BOUNDARY must be contained-launch for GATE=k1'
else
  [[ ${BOUNDARY-} =~ ^(capture|vmm-exit|claim|snapshot-load|guest-ready)$ ]] || refuse 'BOUNDARY must be capture, vmm-exit, claim, snapshot-load or guest-ready for GATE=k5'
fi
[[ ${MODE-} =~ ^(kill|continue)$ ]] || refuse 'MODE must be kill or continue'
[[ ${HELPER_SHA256-} =~ ^[0-9a-f]{64}$ ]] || refuse 'HELPER_SHA256 must be prepended as 64 lowercase hex'
[[ ${VMS-} =~ ^(none|[0-9a-f]{32}(,[0-9a-f]{32}){0,3})$ ]] || refuse 'VMS must be none or 1 to 4 comma-separated 32-hex leaf IDs'
[[ ${ARM_S-} =~ ^[1-9][0-9]{1,2}$ ]] && [ "$ARM_S" -ge 30 ] && [ "$ARM_S" -le 900 ] || refuse 'ARM_S must be 30..900'
[[ ${CF_H1-} =~ ^[A-Za-z0-9._:/-]{3,80}$ ]] || refuse 'CF_H1 must name the owner approval (K1 and K5 do not run without CF-H1)'
[ "${LAB_CONFIRM-}" = "--lab-confirm=$GATE:$BOUNDARY:$RUN" ] || refuse 'LAB_CONFIRM must be exactly --lab-confirm=<GATE>:<BOUNDARY>:<RUN>'
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr '[:upper:]' '[:lower:]' < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
[ "$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)" = "$BOOT_ID" ] || refuse 'not the boot BOOT_ID names (lab02 rebooted?)'
GDB=$(command -v gdb) || refuse 'gdb is not installed on this host (installing it is an owner decision)'
python3 -I - "$RUN" "$GATE" "$BOUNDARY" "$MODE" "$HELPER_SHA256" "$VMS" "$ARM_S" "$CF_H1" "$GDB" <<'PY'
import hashlib, json, os, re, signal, subprocess, sys, time

run_id, gate, boundary, mode, helper_sha, vms, arm_s, cf_h1, gdb = sys.argv[1:10]
arm_s = int(arm_s)
vms = [] if vms == 'none' else vms.split(',')
H = '/sys/fs/cgroup/system.slice/agents-cloud-helper.service'
PROFILE = '/etc/agents-cloud-services/smoke-profile.json'
STATE = '/run/agents-cloud-lab/lw5'
HELPER = 'agents-cloud-helper.service'
SYMBOLS = {
    'contained-launch': 'github.com/ccycv/agents-cloud/internal/hostruntime.(*persistentSession).recordLaunchedOwnership',
    'capture': 'github.com/ccycv/agents-cloud/internal/hostruntime.(*persistentSession).CaptureCheckpoint',
    'vmm-exit': 'github.com/ccycv/agents-cloud/internal/hostruntime.(*persistentSession).CheckpointExit',
    'claim': 'github.com/ccycv/agents-cloud/internal/checkpoint.(*Store).ClaimResume',
    'snapshot-load': 'github.com/ccycv/agents-cloud/internal/hostruntime.loadCheckpointPausedNetwork',
    'guest-ready': 'github.com/ccycv/agents-cloud/internal/hostruntime.checkpointClockReady',
}
SYMBOL = SYMBOLS[boundary]
UNIT_PROPS = ('MainPID', 'ExecMainPID', 'ExecMainCode', 'ExecMainStatus', 'ActiveState', 'SubState', 'Result', 'NRestarts',
              'KillMode', 'DropInPaths', 'InvocationID')
GDB_READY_S, DISARM_S, EXIT_WAIT_S, OBSERVE_S, POLL_S = 30, 20, 10, 60, 0.05
name = '%s-%s' % (gate, boundary)
d = os.path.join(STATE, run_id)
doc = {'payload': 'lw5-helper-kill', 'version': 1, 'run': run_id, 'gate': gate, 'boundary': boundary, 'mode': mode,
       'symbol': SYMBOL, 'cf_h1': cf_h1, 'vms': vms,
       'injected_fault': 'LW5 lab fault injection: SIGKILL of the helper MainPID at the entry of %s (gate %s); not a natural crash' % (SYMBOL, gate),
       'utc_start': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}
SIGNALS = (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)
state = {'quiet': 0, 'armed': False}


class Interrupted(Exception):
    pass


def on_signal(signum, _frame):
    doc.setdefault('signal', signal.Signals(signum).name)
    if not state['quiet']:
        raise Interrupted(doc['signal'])


def utc():
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())


def finish(code, verdict):
    doc['verdict'], doc['exit'], doc['utc_end'] = verdict, code, utc()
    if state['armed']:
        record(name + '.result.json', {k: doc.get(k) for k in ('verdict', 'exit', 'helper', 'killed_utc', 'outcome', 'operation')})
    print(json.dumps(doc, sort_keys=True, separators=(',', ':')))
    sys.exit(code)


def refuse(why):
    doc['refused'] = why
    finish(2, 'refused')


def read(path, limit=1 << 16):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        return os.read(fd, limit).decode('utf-8', 'replace')
    finally:
        os.close(fd)


def record(fname, content):
    """Create <RUN>/<fname> exactly once (O_EXCL); False if it exists."""
    os.makedirs(d, 0o700, exist_ok=True)
    try:
        fd = os.open(os.path.join(d, fname), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        return False
    try:
        os.write(fd, (content if isinstance(content, str) else json.dumps(content, sort_keys=True) + '\n').encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    return True


def show():
    try:
        r = subprocess.run(['systemctl', 'show', '-p', ','.join(UNIT_PROPS), HELPER], stdin=subprocess.DEVNULL,
                           capture_output=True, timeout=5)
    except Exception:
        return {}
    got = {}
    for line in r.stdout.decode('utf-8', 'replace').splitlines():
        k, sep, v = line.partition('=')
        if sep and k in UNIT_PROPS and k not in got and re.fullmatch(r'[A-Za-z0-9 :._/@-]{0,200}', v):
            got[k] = v
    return got


def stat_of(pid):
    """(state, start ticks, tracer PID) of a process, or None when it is gone."""
    try:
        s = read('/proc/%d/stat' % pid).rsplit(')', 1)[1].split()
        tracer = re.search(r'^TracerPid:\s*(\d+)$', read('/proc/%d/status' % pid), re.M)
        return s[0], int(s[19]), int(tracer.group(1)) if tracer else -1
    except (OSError, IndexError, ValueError):
        return None


def exe_sha(pid):
    h = hashlib.sha256()
    with open('/proc/%d/exe' % pid, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()


def leaves():
    p = H + '/persistent'
    return sorted(n for n in os.listdir(p) if os.path.isdir(os.path.join(p, n)) and not os.path.islink(os.path.join(p, n)))


def procs(group):
    return [int(p) for p in read(group + '/cgroup.procs', 1 << 20).split() if p.isdigit()]


def vmms():
    out = []
    for n in sorted(os.listdir('/proc/')):
        if not n.isdigit():
            continue
        try:
            comm = read('/proc/%s/comm' % n).strip()
            if comm in ('firecracker', 'jailer'):
                cg = [l[3:] for l in read('/proc/%s/cgroup' % n).splitlines() if l.startswith('0::')]
                out.append({'pid': int(n), 'comm': comm, 'cgroup': (cg or [''])[0][:200]})
        except OSError:
            continue
    return out[:16]


def unlaunched_since(since):
    """Operations with prepared and containment records written at or after since, and no launched record."""
    try:
        ws = json.loads(read(PROFILE))['workspace']
    except Exception as e:
        raise ValueError('workspace unreadable (%s)' % type(e).__name__)
    found = []
    fleet = os.path.join(ws, 'fleet')
    for owner in sorted(os.listdir(fleet)):
        po = os.path.join(fleet, owner, 'persistent-ownership')
        if not re.fullmatch(r'[0-9a-f]{32}', owner) or not os.path.isdir(po):
            continue
        names = set(os.listdir(po))
        for n in sorted(names):
            m = re.fullmatch(r'([0-9a-f]{32})\.prepared\.json', n)
            if not m:
                continue
            op = m.group(1)
            if op + '.containment.json' in names and op + '.launched.json' not in names \
                    and os.lstat(os.path.join(po, n)).st_mtime >= since:
                found.append({'owner': owner, 'operation': op})
    return found


def gdb_script(pid, files):
    return '\n'.join([
        'set pagination off', 'set confirm off', 'set debuginfod enabled off', 'set auto-load off',
        'set breakpoint pending off', 'set non-stop off',
        'handle SIGURG nostop noprint pass', 'handle SIGPIPE nostop noprint pass', 'handle SIGINT stop print nopass',
        'file /proc/%d/exe' % pid,
        "break '%s'" % SYMBOL,
        'attach %d' % pid,
        'commands 1', 'silent',
        "python open(%r, 'x').write('hit')" % files['hit'],
        'python __import__("os").kill(%d, 19)' % pid,
        'detach', 'quit', 'end',
        "python open(%r, 'x').write('ready')" % files['ready'],
        'continue',
        "python open(%r, 'x').write('disarmed')" % files['disarmed'],
        'delete', 'detach', 'quit', ''])


def disarm(debugger, files):
    """Interrupt gdb so that it deletes the breakpoint and detaches; True when it did."""
    if debugger.poll() is None:
        try:
            debugger.send_signal(signal.SIGINT)
        except ProcessLookupError:
            pass
        try:
            debugger.wait(timeout=DISARM_S)
        except subprocess.TimeoutExpired:
            doc['disarm'] = 'gdb_did_not_exit_STOP'
            return False
    doc['gdb_exit'] = debugger.returncode
    if os.path.exists(files['hit']):
        return False
    ok = os.path.exists(files['disarmed'])
    doc['disarm'] = 'detached' if ok else 'gdb_exited_without_detach_STOP'
    return ok


def gone(pid):
    s = stat_of(pid)
    return s is None or s[0] in ('Z', 'X')


# ---------- continue path ----------
if mode == 'continue':
    for s in SIGNALS:
        signal.signal(s, signal.SIG_IGN)
    try:
        arm = json.loads(read(os.path.join(d, name + '.arm.json')))
    except Exception as e:
        refuse('no arming of this GATE and BOUNDARY recorded for this RUN (%s)' % type(e).__name__)
    if (arm.get('run'), arm.get('gate'), arm.get('boundary')) != (run_id, gate, boundary):
        refuse('the recorded arming names another run, gate or boundary')
    if os.path.exists(os.path.join(d, name + '.result.json')):
        refuse('the kill run finished and recorded its result; there is nothing to continue')
    if not record(name + '.continue.json', {'run': run_id, 'utc': doc['utc_start']}):
        refuse('the continue path already ran for this GATE, BOUNDARY and RUN')
    pid, ticks = arm['helper']['pid'], arm['helper']['start_ticks']
    doc['helper'] = arm['helper']
    try:
        gpid = int(read(os.path.join(d, name + '.gdb-pid')).strip())
        cmd = read('/proc/%d/cmdline' % gpid).split('\0')
    except (OSError, ValueError):
        gpid, cmd = None, []
    if gpid and arm['gdb_script'] in cmd and not gone(gpid):
        os.kill(gpid, signal.SIGINT)
        t0 = time.monotonic()
        while time.monotonic() - t0 < DISARM_S and not gone(gpid):
            time.sleep(0.2)
        doc['gdb'] = 'interrupted' if gone(gpid) else 'still_running_STOP'
    else:
        doc['gdb'] = 'not_running'
    s = stat_of(pid)
    doc['helper_state_before'] = s and s[0]
    if s and s[1] == ticks and s[2] != 0:
        finish(4, 'helper_still_traced_STOP')
    if s and s[1] == ticks and s[0] == 'T':
        os.kill(pid, signal.SIGCONT)
        time.sleep(0.5)
        s2 = stat_of(pid)
        doc['helper_state_after'] = s2 and s2[0]
        if s2 and s2[0] != 'T':
            finish(0, 'continued')
        finish(4, 'continue_FAILED')
    finish(4 if doc['gdb'] == 'still_running_STOP' else 0, 'nothing_to_continue')

# ---------- kill: checks, nothing done ----------
if os.path.lexists(os.path.join(d, name + '.arm.json')):
    refuse('this GATE and BOUNDARY are already recorded for this RUN (never retry a mutating payload; MODE=continue)')
try:
    unit = show()
    doc['unit_before'] = unit
    if unit.get('ActiveState') != 'active' or unit.get('SubState') != 'running' or unit.get('MainPID', '0') in ('', '0'):
        refuse('the helper unit is not active/running')
    if unit.get('DropInPaths', 'x') != '':
        refuse('the helper unit has a drop-in (%s): not the default unit (stop condition)' % unit.get('DropInPaths', '?')[:200])
    if unit.get('KillMode') != 'control-group':
        refuse('the helper unit KillMode is %s, not the default control-group' % unit.get('KillMode'))
    pid = int(unit['MainPID'])
    s = stat_of(pid)
    if s is None or s[0] in ('T', 't', 'Z', 'X'):
        refuse('the helper MainPID %d is not a running process' % pid)
    if s[2] != 0:
        refuse('the helper is already traced (TracerPid %d)' % s[2])
    if exe_sha(pid) != helper_sha:
        refuse('the helper executable does not match HELPER_SHA256')
    found = leaves()
    if found != sorted(vms):
        refuse('the leaves under persistent are %s, not VMS' % (','.join(found) or 'none')[:300])
    for dd, _, _ in os.walk(H + '/smoke'):
        if procs(dd):
            refuse('a process runs under %s (only the gate fixture machines may run)' % dd[len(H) + 1:][:120])
    doc['helper'] = {'pid': pid, 'start_ticks': s[1], 'exe_sha256': helper_sha}
    doc['vmms_before'] = vmms()
except (OSError, ValueError, KeyError) as e:
    refuse('a pre-check read failed: %s %s' % (type(e).__name__, str(e)[:120]))
files = {k: os.path.join(d, '%s.gdb-%s' % (name, k)) for k in ('hit', 'ready', 'disarmed')}
script = os.path.join(d, name + '.gdb')
armed_at = time.time()
if not record(name + '.arm.json', {'run': run_id, 'gate': gate, 'boundary': boundary, 'symbol': SYMBOL, 'cf_h1': cf_h1,
                                   'helper': doc['helper'], 'gdb_script': script, 'armed_at': armed_at, 'utc': doc['utc_start']}):
    refuse('this GATE and BOUNDARY are already recorded for this RUN (never retry a mutating payload; MODE=continue)')
state['armed'] = True

# ---------- arm, wait, verify, kill, observe ----------
for s in SIGNALS:
    signal.signal(s, on_signal)
debugger = None
stopped = False
try:
    record(name + '.gdb', gdb_script(pid, files))
    log = open(os.path.join(d, name + '.gdb.log'), 'x')
    debugger = subprocess.Popen([gdb, '--nx', '--batch', '-x', script], stdin=subprocess.DEVNULL, stdout=log,
                                stderr=subprocess.STDOUT, start_new_session=True)
    doc['gdb_pid'] = debugger.pid
    record(name + '.gdb-pid', '%d\n' % debugger.pid)
    t0 = time.monotonic()
    while not os.path.exists(files['ready']):
        if debugger.poll() is not None:
            doc['gdb_exit'] = debugger.returncode
            s = stat_of(pid)
            if s and s[2] == 0 and s[0] not in ('T', 't'):
                refuse('gdb exited before arming (the symbol is missing or attach failed); the helper was not changed')
            raise RuntimeError('gdb exited before arming and the helper is not running untraced')
        if time.monotonic() - t0 > GDB_READY_S:
            state['quiet'] += 1
            disarm(debugger, files)
            finish(4, 'gdb_not_ready_STOP')
        time.sleep(POLL_S)
    doc['armed_utc'] = utc()
    t0 = time.monotonic()
    while not os.path.exists(files['hit']) and time.monotonic() - t0 < arm_s and debugger.poll() is None:
        time.sleep(POLL_S)
    if not os.path.exists(files['hit']):
        state['quiet'] += 1
        ok = disarm(debugger, files)
        if not os.path.exists(files['hit']):
            s = stat_of(pid)
            doc['helper_after'] = s and {'state': s[0], 'tracer': s[2]}
            if ok and s and s[1] == doc['helper']['start_ticks'] and s[2] == 0 and s[0] not in ('T', 't'):
                doc['outcome'] = 'boundary_not_reached_within_%ds' % arm_s
                finish(3, 'not_reached')
            finish(4, 'disarm_FAILED')
        state['quiet'] -= 1  # the boundary arrived during the disarm
    # The boundary was reached: gdb stopped the helper and detaches.
    stopped = True
    doc['hit_utc'] = utc()
    try:
        debugger.wait(timeout=DISARM_S)
    except subprocess.TimeoutExpired:
        raise RuntimeError('gdb did not exit after the boundary')
    doc['gdb_exit'] = debugger.returncode
    t0 = time.monotonic()
    while True:
        s = stat_of(pid)
        if s is None or (s[0] == 'T' and s[2] == 0) or time.monotonic() - t0 > 5:
            break
        time.sleep(POLL_S)
    unit = show()
    doc['unit_at_boundary'] = unit
    doc['leaves_at_boundary'] = leaves()
    doc['vmms_at_boundary'] = vmms()
    why = None
    if s is None or s[1] != doc['helper']['start_ticks']:
        why = 'the helper process is gone or replaced'
    elif s[0] != 'T' or s[2] != 0:
        why = 'the helper is not stopped and untraced (state %s, tracer %d)' % (s[0], s[2])
    elif unit.get('MainPID') != str(pid):
        why = 'the unit MainPID changed'
    elif boundary == 'contained-launch':
        ops = unlaunched_since(armed_at - 1)
        doc['unlaunched_operations'] = ops
        if len(ops) != 1:
            why = 'expected exactly one operation with prepared and containment records and no launched record, found %d' % len(ops)
        else:
            doc['operation'] = ops[0]
    if why:
        doc['boundary_unverified'] = why
        if s is not None and s[1] == doc['helper']['start_ticks'] and s[0] == 'T':
            os.kill(pid, signal.SIGCONT)
            doc['helper_continued'] = True
        stopped = False
        doc['outcome'] = 'boundary_unverified_helper_continued'
        finish(3, 'not_reached')
    # ---------- the one kill ----------
    state['quiet'] += 1
    os.kill(pid, signal.SIGKILL)
    stopped = False
    doc['killed_utc'] = utc()
    t0 = time.monotonic()
    while time.monotonic() - t0 < EXIT_WAIT_S:
        s = stat_of(pid)
        if s is None or s[1] != doc['helper']['start_ticks'] or s[0] in ('Z', 'X'):
            break
        time.sleep(POLL_S)
    else:
        doc['outcome'] = 'helper_did_not_exit_within_%ds' % EXIT_WAIT_S
        finish(4, 'kill_FAILED')
    doc['helper_exit_s'] = round(time.monotonic() - t0, 2)
    t0, samples, last = time.monotonic(), [], None
    while time.monotonic() - t0 < OBSERVE_S:
        u = show()
        key = tuple(u.get(k) for k in ('MainPID', 'ActiveState', 'SubState', 'NRestarts', 'Result'))
        if key != last:
            samples.append({'t_s': round(time.monotonic() - t0, 2), 'unit': u, 'leaves': leaves(), 'vmms': vmms()})
            last = key
        time.sleep(0.5)
    doc['observed'] = samples[:40]
    doc['unit_after'] = show()
    doc['leaves_after'], doc['vmms_after'] = leaves(), vmms()
    doc['outcome'] = 'helper_killed_at_boundary'
    finish(0, 'killed')
except Interrupted:
    state['quiet'] += 1
    doc['outcome'] = 'interrupted %s' % doc.get('signal')
    if stopped:
        s = stat_of(pid)
        if s and s[1] == doc['helper']['start_ticks'] and s[0] == 'T':
            os.kill(pid, signal.SIGCONT)
            doc['helper_continued'] = True
    elif debugger is not None:
        disarm(debugger, files)
    finish(4, 'interrupted')
except SystemExit:
    raise
except Exception as e:
    state['quiet'] += 1
    doc['outcome'] = 'error %s %s' % (type(e).__name__, str(e)[:160])
    if debugger is not None and debugger.poll() is None:
        disarm(debugger, files)
    if stopped:
        s = stat_of(pid)
        if s and s[1] == doc['helper']['start_ticks'] and s[0] == 'T':
            os.kill(pid, signal.SIGCONT)
            doc['helper_continued'] = True
    finish(4, 'window_FAILED')
PY
