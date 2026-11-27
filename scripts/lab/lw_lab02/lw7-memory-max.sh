# lab02 QGA payload (MUTATING, lab fault injection): the LW7 memory.max writes
# (docs/runbooks/lw7-oom-drill.md B.2, C.2/C.4, D.1/D.3, F.1). Each run makes ONE
# lowering of ONE fixed cgroup file, restores the recorded value itself, and
# prints both. Prepend:
#   BOOT_ID=<lowercase boot UUID>   the boot the window runs in
#   RUN=lw7-<YYYYMMDD>-<1..12 [a-z0-9]>   the window's run ID
#   CASE=leaf|persistent|helper|supervisor
#   MODE=lower|restore
#   VM=<32 hex>        the targeted VM: the operation ID of its leaf
#                      $H/persistent/<VM> (B: the leaf written; C: the expected
#                      victim; D: the running co-tenant; F: one of the VMs)
#   VMS=<32 hex>[,...] every leaf under $H/persistent, exactly (1 to 4); each is a
#                      fixture VM that this case may kill (P-3)
#   LAB_CONFIRM=--lab-confirm=<CASE>:<VM>:<RUN>   the exact confirmation
# For CASE=helper and MODE=lower only:
#   VALUE=<bytes>      the lowered $H/memory.max, a multiple of 4096, at least
#                      memory.current + 64 MiB and below the current value
#   HOLD_S=<30..300>   how long the lowered value is held while VC is started
#
# $H is /sys/fs/cgroup/system.slice/agents-cloud-helper.service. The one file per
# case, and the lowered value the payload computes itself:
#   leaf        $H/persistent/<VM>/memory.max  anon(leaf) - 64 MiB, page-rounded (B.2)
#   persistent  $H/persistent/memory.max       anon(persistent) - 64 MiB (C.2)
#   helper      $H/memory.max                  VALUE (D.1; nothing is meant to die)
#   supervisor  $H/supervisor/memory.max       memory.current(supervisor) - 4 MiB (F.1)
#
# MODE=lower refuses (exit 2, nothing written) unless: the values match their
# forms and LAB_CONFIRM; root on lab02 in BOOT_ID; the leaves under persistent are
# exactly VMS and each holds a process; no process runs under $H/smoke; the
# helper unit is active/running (for
# supervisor: its cgroup holds exactly the helper's MainPID); the lowered value
# is below the recorded one; for leaf and persistent, no active swap device can
# take the memory instead (A.5: "not reached: swap available"); and no lowering
# of this CASE was recorded for this RUN. It then records the value before
# (/run/agents-cloud-lab/lw7/<RUN>/<CASE>.lower.json, O_EXCL, before the write),
# writes the lowered value once, and:
#   leaf, persistent  waits up to 30 s for that cgroup's memory.events oom_kill to
#                     rise, then writes the recorded value back if the cgroup
#                     still exists (a VM that was not killed is not left lowered);
#   helper            holds HOLD_S (stops early if $H's oom_kill rises), records
#                     any new leaf, then writes the recorded value back;
#   supervisor        waits up to 30 s for systemd's kill proof of the helper
#                     (ExecMainPID the old MainPID, ExecMainCode=2,
#                     ExecMainStatus=9) and then, inside the 10 s RestartSec,
#                     writes the recorded value back if $H/supervisor still
#                     exists; then waits up to 60 s for the restarted helper and
#                     reads $H/supervisor/memory.max again (F.3: it must be the
#                     recorded value).
# If anything fails after the write, or SIGHUP, SIGINT or SIGTERM arrives, the
# recorded value is written back and the payload exits 4 (a signal during the
# restore is recorded as "signal" and does not cut it short). MODE=restore is
# the restore path after an interrupted lower: ignoring those signals, it reads
# the record and, once per CASE and RUN, writes the recorded value back if the
# file still exists and differs. Exit 0: restored and verified; 2: refused
# (nothing written); 4: a write or the restore check failed, or a signal came
# (a stop condition).
# Output: one JSON document, with "injected_fault" naming the file. It never
# writes memory.swap.max, runs swapoff, systemctl set-property, daemon-reload or
# a restart, and never touches another file.
set -u
refuse() { echo "refused: $*"; exit 2; }
[[ ${BOOT_ID-} =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] || refuse 'BOOT_ID must be prepended as the lowercase boot UUID'
[[ ${RUN-} =~ ^lw7-20[0-9]{6}-[a-z0-9]{1,12}$ ]] || refuse 'RUN must be prepended as lw7-<YYYYMMDD>-<1..12 [a-z0-9]>'
[[ ${CASE-} =~ ^(leaf|persistent|helper|supervisor)$ ]] || refuse 'CASE must be leaf, persistent, helper or supervisor'
[[ ${MODE-} =~ ^(lower|restore)$ ]] || refuse 'MODE must be lower or restore'
[[ ${VM-} =~ ^[0-9a-f]{32}$ ]] || refuse 'VM must be prepended as the 32-hex operation ID of the targeted VM'
[[ ${VMS-} =~ ^[0-9a-f]{32}(,[0-9a-f]{32}){0,3}$ ]] || refuse 'VMS must be prepended as every leaf under persistent, 1 to 4 comma-separated 32-hex IDs'
[ "${LAB_CONFIRM-}" = "--lab-confirm=$CASE:$VM:$RUN" ] || refuse 'LAB_CONFIRM must be exactly --lab-confirm=<CASE>:<VM>:<RUN>'
if [ "$CASE:$MODE" = helper:lower ]; then
  [[ ${VALUE-} =~ ^[1-9][0-9]{0,15}$ ]] || refuse 'VALUE must be prepended in bytes for CASE=helper MODE=lower'
  [[ ${HOLD_S-} =~ ^[1-9][0-9]{1,2}$ ]] && [ "$HOLD_S" -ge 30 ] && [ "$HOLD_S" -le 300 ] || refuse 'HOLD_S must be 30..300 for CASE=helper MODE=lower'
else
  [ -z "${VALUE+set}" ] && [ -z "${HOLD_S+set}" ] || refuse 'VALUE and HOLD_S are only for CASE=helper MODE=lower'
fi
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr '[:upper:]' '[:lower:]' < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
[ "$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)" = "$BOOT_ID" ] || refuse 'not the boot BOOT_ID names (lab02 rebooted?)'
python3 -I - "$RUN" "$CASE" "$MODE" "$VM" "$VMS" "${VALUE:-0}" "${HOLD_S:-0}" <<'PY'
import errno, json, os, re, signal, subprocess, sys, time

run_id, case, mode, vm, vms, value_arg, hold_s = sys.argv[1:6] + [int(sys.argv[6]), int(sys.argv[7])]
vms = vms.split(',')
SLICE = '/sys/fs/cgroup/system.slice'
H = SLICE + '/agents-cloud-helper.service'
STATE = '/run/agents-cloud-lab/lw7'
HELPER = 'agents-cloud-helper.service'
PATHS = {'leaf': H + '/persistent/' + vm, 'persistent': H + '/persistent', 'helper': H, 'supervisor': H + '/supervisor'}
GROUP = PATHS[case]
FILE = GROUP + '/memory.max'
MIB, PAGE = 1 << 20, 4096
KILL_WAIT_S, POLL_S = 30, 0.2
SUPERVISOR_POLL_S, RESTART_SEC, RESTART_WAIT_S = 0.1, 10, 60
UNIT_PROPS = ('MainPID', 'ExecMainPID', 'ExecMainCode', 'ExecMainStatus', 'ActiveState', 'SubState', 'Result', 'NRestarts',
              'InvocationID')
doc = {'payload': 'lw7-memory-max', 'version': 1, 'run': run_id, 'case': case, 'mode': mode, 'vm': vm, 'vms': vms, 'file': FILE,
       'injected_fault': 'LW7 lab fault injection: one lowering of %s (case %s), restored by this payload; not a natural OOM' % (FILE, case),
       'utc_start': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}
SIGNALS = (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)
guard = {'quiet': 0}  # > 0 while restoring or closing: a signal is recorded, not raised


class Interrupted(KeyboardInterrupt):
    pass


def on_signal(signum, _frame):
    name = signal.Signals(signum).name
    doc.setdefault('signal', name)
    if not guard['quiet']:
        raise Interrupted(name)


def finish(code, verdict):
    doc['verdict'], doc['exit'] = verdict, code
    doc['utc_end'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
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


def limit_of(path):
    v = read(path).strip()
    if not re.fullmatch(r'max|[0-9]{1,20}', v):
        raise ValueError('unexpected memory.max %r' % v[:40])
    return v


def keyed(path, key):
    for line in read(path, 1 << 20).splitlines():
        k, _, v = line.partition(' ')
        if k == key and v.isdigit():
            return int(v)
    raise ValueError('%s has no %s' % (path, key))


def procs(group):
    return [int(p) for p in read(group + '/cgroup.procs', 1 << 20).split() if p.isdigit()]


def leaves():
    p = H + '/persistent'
    return sorted(n for n in os.listdir(p) if os.path.isdir(os.path.join(p, n)) and not os.path.islink(os.path.join(p, n)))


def write_limit(path, v):
    """The only write: one memory.max of this case's cgroup."""
    if path != FILE or not re.fullmatch(r'max|[0-9]{1,20}', v):
        raise AssertionError('write outside the case file')
    fd = os.open(path, os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW)
    try:
        os.write(fd, v.encode())
    finally:
        os.close(fd)
    doc.setdefault('writes', []).append({'value': v, 'utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())})


def show():
    try:
        r = subprocess.run(['systemctl', 'show', '-p', ','.join(UNIT_PROPS), HELPER], stdin=subprocess.DEVNULL,
                           capture_output=True, timeout=5)
    except Exception:
        return {}
    got = {}
    for line in r.stdout.decode('utf-8', 'replace').splitlines():
        k, sep, v = line.partition('=')
        if sep and k in UNIT_PROPS and k not in got and re.fullmatch(r'[A-Za-z0-9 :._-]{0,80}', v):
            got[k] = v
    return got


def record(name, content):
    """Create <RUN>/<name> exactly once (O_EXCL); False if it exists."""
    d = os.path.join(STATE, run_id)
    os.makedirs(d, 0o700, exist_ok=True)
    try:
        fd = os.open(os.path.join(d, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        return False
    try:
        os.write(fd, (json.dumps(content, sort_keys=True) + '\n').encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    return True


def restore(before):
    """Write the recorded value back if the cgroup still exists; True when it reads back as recorded.
    A signal during the restore is recorded and does not interrupt it."""
    guard['quiet'] += 1
    try:
        ok = restore_once(before)
    finally:
        guard['quiet'] -= 1
    if not guard['quiet'] and 'signal' in doc:
        raise Interrupted(doc['signal'])  # the signal deferred during the restore ends the window now
    return ok


def restore_once(before):
    if not os.path.isdir(GROUP):
        doc['restore'] = 'not_needed_cgroup_gone'
        return True
    try:
        now = limit_of(FILE)
        if now != before:
            write_limit(FILE, before)
        doc['restored_readback'] = limit_of(FILE)
    except OSError as e:
        # ENODEV: the cgroup was removed between the open and the write.
        if e.errno in (errno.ENOENT, errno.ENODEV) and not os.path.isdir(GROUP):
            doc['restore'] = 'not_needed_cgroup_gone'
            return True
        doc['restore'] = 'write_failed %s' % type(e).__name__
        return False
    except Exception as e:
        doc['restore'] = 'write_failed %s' % type(e).__name__
        return False
    ok = doc['restored_readback'] == before
    doc['restore'] = 'verified' if ok else 'mismatch'
    return ok


# ---------- restore path ----------
if mode == 'restore':
    for s in SIGNALS:
        signal.signal(s, signal.SIG_IGN)  # the restore path runs once per CASE and RUN: never cut it short
    try:
        lowered = json.loads(read(os.path.join(STATE, run_id, case + '.lower.json')))
    except Exception as e:
        refuse('no lowering of this CASE recorded for this RUN (%s)' % type(e).__name__)
    if (lowered.get('run'), lowered.get('case'), lowered.get('vm'), lowered.get('file')) != (run_id, case, vm, FILE):
        refuse('the recorded lowering names another VM, run or file')
    before = lowered.get('before')
    if not isinstance(before, str) or not re.fullmatch(r'max|[0-9]{1,20}', before):
        refuse('the recorded value is malformed')
    if not record(case + '.restore.json', {'run': run_id, 'case': case, 'vm': vm, 'utc': doc['utc_start']}):
        refuse('the restore path already ran for this CASE and RUN')
    doc['before'] = before
    try:
        doc['current'] = limit_of(FILE)
    except FileNotFoundError:
        doc['current'] = None
    except Exception as e:
        doc['current'] = 'unreadable %s' % type(e).__name__
    if restore(before):
        finish(0, 'restored')
    finish(4, 'restore_FAILED')

# ---------- lower: checks, nothing written ----------
try:
    if vm not in vms or len(set(vms)) != len(vms):
        refuse('VM must be one of VMS, and VMS must not repeat')
    found = leaves()
    if found != sorted(vms):
        refuse('the leaves under persistent are %s, not VMS' % ','.join(found)[:300])
    for v in vms:
        if not procs(H + '/persistent/' + v):
            refuse('leaf %s holds no process' % v)
    for d, _, _ in os.walk(H + '/smoke'):
        if procs(d):
            refuse('a process runs under %s (P-3: only the VMS fixture machines)' % d[len(H) + 1:][:120])
    unit = show()
    doc['unit_before'] = unit
    if unit.get('ActiveState') != 'active' or unit.get('SubState') != 'running' or unit.get('MainPID', '0') in ('', '0'):
        refuse('the helper unit is not active/running')
    before = limit_of(FILE)
    doc['before'] = before
    doc['events_before'] = keyed(GROUP + '/memory.events', 'oom_kill')
    if case in ('leaf', 'persistent'):
        swaps = [l for l in read('/proc/swaps').splitlines()[1:] if l.split()]
        chain = [limit_of(p + '/memory.swap.max') for p in (SLICE, H, H + '/persistent', H + '/persistent/' + vm)]
        doc['swap'] = {'devices': len(swaps), 'swap_max_chain': chain}
        if swaps and '0' not in chain:
            refuse('not_reached_swap_available: an active swap device can take the memory (A.5); record the case as not reached')
        anon = keyed(GROUP + '/memory.stat', 'anon')
        doc['anon'] = anon
        target = (anon - 64 * MIB) // PAGE * PAGE
    elif case == 'helper':
        current = int(read(GROUP + '/memory.current').strip())
        doc['current'] = current
        if value_arg % PAGE or value_arg < current + 64 * MIB:
            refuse('VALUE must be a multiple of 4096 and at least memory.current + 64 MiB (%d)' % (current + 64 * MIB))
        target = value_arg
    else:
        members = procs(GROUP)
        doc['supervisor_procs'] = members
        if members != [int(unit['MainPID'])]:
            refuse('the supervisor cgroup does not hold exactly the helper MainPID')
        current = int(read(GROUP + '/memory.current').strip())
        doc['current'] = current
        target = (current - 4 * MIB) // PAGE * PAGE
    if target <= 0 or (before != 'max' and target >= int(before)):
        refuse('the lowered value %d is not below the recorded %s' % (target, before))
    doc['target'] = str(target)
except (OSError, ValueError) as e:
    refuse('a pre-check read failed: %s %s' % (type(e).__name__, str(e)[:120]))
if not record(case + '.lower.json', {'run': run_id, 'case': case, 'vm': vm, 'vms': vms, 'file': FILE, 'before': before,
                                     'target': doc['target'], 'utc': doc['utc_start']}):
    refuse('a lowering of this CASE is already recorded for this RUN (never retry a mutating payload; MODE=restore restores)')

# ---------- the one write, the window, the restore ----------
restored = False
try:
    for s in SIGNALS:
        signal.signal(s, on_signal)
    try:
        write_limit(FILE, doc['target'])
        doc['lowered_readback'] = limit_of(FILE)
    except Exception as e:
        doc['lower'] = 'write_failed %s' % type(e).__name__
        restored = restore(before)
        finish(4, 'lower_FAILED')
    t0 = time.monotonic()
    if case in ('leaf', 'persistent'):
        killed = False
        while time.monotonic() - t0 < KILL_WAIT_S:
            try:
                if keyed(GROUP + '/memory.events', 'oom_kill') > doc['events_before']:
                    killed = True
                    break
            except (OSError, ValueError):
                break
            time.sleep(POLL_S)
        doc['kill_observed'], doc['waited_s'] = killed, round(time.monotonic() - t0, 1)
        try:
            doc['events_after'] = {k: keyed(GROUP + '/memory.events', k) for k in ('oom', 'oom_kill', 'max', 'high')}
        except (OSError, ValueError):
            doc['events_after'] = None
        restored = restore(before)
        outcome = 'killed' if killed else 'not_killed_within_%ds' % KILL_WAIT_S
    elif case == 'helper':
        start_leaves, killed, new = set(vms), False, []
        while time.monotonic() - t0 < hold_s:
            try:
                if keyed(GROUP + '/memory.events', 'oom_kill') > doc['events_before']:
                    killed = True
                    break
                new = sorted(set(leaves()) - start_leaves)
            except (OSError, ValueError):
                pass
            time.sleep(1)
        doc['held_s'], doc['kill_observed'], doc['new_leaves'] = round(time.monotonic() - t0, 1), killed, new
        restored = restore(before)
        outcome = 'oom_kill_during_hold_STOP' if killed else 'held'
    else:
        old = doc['unit_before']['MainPID']
        proof = None
        while time.monotonic() - t0 < KILL_WAIT_S:
            u = show()
            if u.get('ExecMainPID') == old and u.get('ExecMainCode') == '2' and u.get('ExecMainStatus') == '9':
                proof = time.monotonic()
                doc['unit_at_proof'] = u
                break
            time.sleep(SUPERVISOR_POLL_S)
        doc['kill_proof'] = proof is not None
        restored = restore(before)
        if proof is not None:
            doc['restore_after_proof_s'] = round(time.monotonic() - proof, 2)
            doc['restore_within_restart_sec'] = time.monotonic() - proof < RESTART_SEC
            t1, back = time.monotonic(), {}
            while time.monotonic() - t1 < RESTART_WAIT_S:
                back = show()
                if back.get('ActiveState') == 'active' and back.get('SubState') == 'running' and back.get('MainPID') not in ('', '0', old):
                    break
                time.sleep(0.5)
            doc['unit_after'] = back
            doc['restarted'] = back.get('ActiveState') == 'active' and back.get('MainPID') not in ('', '0', old)
            try:
                doc['after_restart_value'] = limit_of(FILE)
            except Exception as e:
                doc['after_restart_value'] = 'unreadable %s' % type(e).__name__
            outcome = 'killed_and_restarted' if doc['restarted'] else 'killed_not_restarted_within_%ds' % RESTART_WAIT_S
            if doc['after_restart_value'] != before or not doc['restore_within_restart_sec']:
                restored = False
        else:
            outcome = 'no_kill_proof_within_%ds' % KILL_WAIT_S
    doc['outcome'] = outcome
except (Exception, KeyboardInterrupt) as e:
    # Any unexpected failure or a signal in the window: restore (below), report, exit 4.
    guard['quiet'] += 1
    doc['outcome'] = ('interrupted %s' % doc.get('signal', 'SIGINT')) if isinstance(e, KeyboardInterrupt) else 'window_error %s' % type(e).__name__
    if 'restore' not in doc:
        restore(before)
    record(case + '.result.json', {k: doc.get(k) for k in ('before', 'target', 'outcome', 'restore', 'restored_readback')})
    finish(4, 'window_FAILED')
finally:
    guard['quiet'] += 1
    if not restored and 'restore' not in doc:
        restored = restore(before)
record(case + '.result.json', {k: doc.get(k) for k in ('before', 'target', 'outcome', 'restore', 'restored_readback')})
if restored:
    finish(0, 'restored')
finish(4, 'restore_FAILED')
PY
