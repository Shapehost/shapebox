# lab02 QGA payload (MUTATING, labelled lab fault injection): the LW4 LNX-04
# memory balloon (docs/runbooks/lw4-create-family-kills.md, section L). It holds
# locked anonymous memory so that /proc/meminfo MemAvailable sits at about
# LEAVE_MIB for HOLD_S seconds, then frees it. It writes no file outside its
# record, changes no sysctl, cgroup or unit, and signals no process. Prepend:
#   BOOT_ID=<lowercase boot UUID>          the boot the window runs in
#   RUN=lw4-<YYYYMMDD>-<1..12 [a-z0-9]>    the window's run ID
#   LEAVE_MIB=<1024..262144>               the MemAvailable to leave, in MiB
#   HOLD_S=<30..600>                       how long to hold it
#   LAB_CONFIRM=--lab-confirm=balloon:<LEAVE_MIB>:<RUN>
#
# It refuses (nothing allocated) unless: the values match their forms and
# LAB_CONFIRM; root on lab02 in BOOT_ID; MemAvailable is more than LEAVE_MIB +
# 256 MiB; and no balloon with this LEAVE_MIB is recorded for this RUN
# (/run/agents-cloud-lab/lw4/<RUN>/balloon-<LEAVE_MIB>.json, O_EXCL, written
# before the first allocation). It sets its own oom_score_adj to 1000 (the
# kernel's first OOM victim is the balloon), then maps and mlock()s anonymous
# memory in steps of at most 64 MiB until MemAvailable <= LEAVE_MIB. If mlock
# fails while swap is on, it frees everything and stops (exit 4): a balloon
# that can be swapped out does not hold MemAvailable down. It stops filling,
# frees everything and exits 4 if MemAvailable falls below 512 MiB (the floor)
# at any time, or if it would hold more than MemTotal. It samples MemAvailable
# every 2 s while holding, frees everything, waits 3 s and reads it once more.
# SIGHUP, SIGINT and SIGTERM free everything and exit 4. A SIGKILL or the QGA
# runner's timeout also frees it: the memory belongs to this process only.
# Exit: 0 held and freed; 2 refused; 3 not reached (MemAvailable did not come
# down to LEAVE_MIB + 128 MiB); 4 floor, signal, mlock or another failure.
# Output: one JSON document with "injected_fault".
set -u
refuse() { echo "refused: $*"; exit 2; }
[[ ${BOOT_ID-} =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] || refuse 'BOOT_ID must be prepended as the lowercase boot UUID'
[[ ${RUN-} =~ ^lw4-20[0-9]{6}-[a-z0-9]{1,12}$ ]] || refuse 'RUN must be prepended as lw4-<YYYYMMDD>-<1..12 [a-z0-9]>'
[[ ${LEAVE_MIB-} =~ ^[1-9][0-9]{3,5}$ ]] && [ "$LEAVE_MIB" -ge 1024 ] && [ "$LEAVE_MIB" -le 262144 ] || refuse 'LEAVE_MIB must be 1024..262144'
[[ ${HOLD_S-} =~ ^[1-9][0-9]{1,2}$ ]] && [ "$HOLD_S" -ge 30 ] && [ "$HOLD_S" -le 600 ] || refuse 'HOLD_S must be 30..600'
[ "${LAB_CONFIRM-}" = "--lab-confirm=balloon:$LEAVE_MIB:$RUN" ] || refuse 'LAB_CONFIRM must be exactly --lab-confirm=balloon:<LEAVE_MIB>:<RUN>'
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr '[:upper:]' '[:lower:]' < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
[ "$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)" = "$BOOT_ID" ] || refuse 'not the boot BOOT_ID names (lab02 rebooted?)'
python3 -I - "$RUN" "$LEAVE_MIB" "$HOLD_S" <<'PY'
import ctypes, json, mmap, os, signal, stat, sys, time

run_id, leave, hold_s = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
STATE = '/run/agents-cloud-lab/lw4'
MIB, STEP_MIB, FLOOR_MIB, MARGIN_MIB, REACH_MIB = 1 << 20, 64, 512, 256, 128
SAMPLE_S, SETTLE_S = 2, 3
doc = {'payload': 'lw4-mem-balloon', 'version': 1, 'run': run_id, 'leave_mib': leave, 'hold_s': hold_s,
       'injected_fault': 'LW4 LNX-04 lab fault injection: locked anonymous memory held so MemAvailable is about %d MiB' % leave,
       'utc_start': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}
held = []
claim = {'fd': None}


class Interrupted(KeyboardInterrupt):
    pass


def on_signal(signum, _frame):
    doc.setdefault('signal', signal.Signals(signum).name)
    raise Interrupted(doc['signal'])


def meminfo():
    out = {}
    with open('/proc/meminfo') as f:
        for line in f:
            k, _, v = line.partition(':')
            parts = v.split()
            if parts and parts[0].isdigit():
                out[k] = int(parts[0]) // 1024
    for k in ('MemTotal', 'MemAvailable', 'SwapTotal'):
        if k not in out:
            raise OSError('/proc/meminfo has no %s' % k)
    return out


def allocate(mib, swap_on):
    size = mib * MIB
    m = mmap.mmap(-1, size, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
    buf = ctypes.c_char.from_buffer(m)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.mlock(ctypes.c_void_p(ctypes.addressof(buf)), ctypes.c_size_t(size)) != 0:
        err = ctypes.get_errno()
        if swap_on:
            del buf
            m.close()
            raise OSError(err, 'mlock failed while swap is on')
        for off in range(0, size, mmap.PAGESIZE):
            m[off] = 1
        doc['mlock'] = 'failed (errno %d); pages touched instead, swap is off' % err
    return (m, buf)


def release():
    while held:
        m, buf = held.pop()
        del buf
        m.close()


def finish(code, verdict):
    release()
    doc['verdict'], doc['exit'] = verdict, code
    doc['utc_end'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    out = json.dumps(doc, sort_keys=True, separators=(',', ':'))
    if claim['fd'] is not None:
        os.ftruncate(claim['fd'], 0)
        os.pwrite(claim['fd'], out.encode(), 0)
        os.fsync(claim['fd'])
        os.close(claim['fd'])
        claim['fd'] = None
    print(out)
    sys.exit(code)


def refuse(why):
    doc['refused'] = why
    finish(2, 'refused')


def main():
    for s in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
        signal.signal(s, on_signal)
    m0 = meminfo()
    doc['before'] = {k: m0[k] for k in ('MemTotal', 'MemAvailable', 'SwapTotal')}
    if m0['MemAvailable'] <= leave + MARGIN_MIB:
        refuse('MemAvailable %d MiB is not above LEAVE_MIB + %d MiB' % (m0['MemAvailable'], MARGIN_MIB))
    d = os.path.join(STATE, run_id)
    os.makedirs(d, 0o700, exist_ok=True)
    st = os.lstat(d)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        refuse('%s is not a private directory of this user' % d)
    try:
        claim['fd'] = os.open(os.path.join(d, 'balloon-%d.json' % leave), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        refuse('a balloon with this LEAVE_MIB is already recorded for this RUN')
    with open('/proc/self/oom_score_adj', 'w') as f:
        f.write('1000')
    swap_on = m0['SwapTotal'] > 0
    filled, t0 = 0, time.monotonic()
    doc['filling'] = True
    while True:
        avail = meminfo()['MemAvailable']
        if avail < FLOOR_MIB:
            doc['floor_at_fill_mib'] = filled
            finish(4, 'floor')
        if avail <= leave:
            break
        step = min(STEP_MIB, avail - leave)
        step = (step + 3) // 4 * 4
        if filled + step > m0['MemTotal']:
            doc['filled_mib'] = filled
            finish(3, 'not_reached')
        held.append(allocate(step, swap_on))
        filled += step
    doc['filled_mib'], doc['fill_seconds'] = filled, round(time.monotonic() - t0, 1)
    avail = meminfo()['MemAvailable']
    doc['reached_mib'] = avail
    if avail > leave + REACH_MIB:
        finish(3, 'not_reached')
    samples, end = [avail], time.monotonic() + hold_s
    doc['held_from'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    while time.monotonic() < end:
        time.sleep(min(SAMPLE_S, max(0, end - time.monotonic())))
        a = meminfo()['MemAvailable']
        samples.append(a)
        if a < FLOOR_MIB:
            doc['samples_min_mib'], doc['samples_max_mib'] = min(samples), max(samples)
            finish(4, 'floor')
    doc['held_until'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    doc['samples'], doc['samples_min_mib'], doc['samples_max_mib'] = len(samples), min(samples), max(samples)
    release()
    time.sleep(SETTLE_S)
    doc['after_mib'] = meminfo()['MemAvailable']
    finish(0, 'held')


try:
    main()
except Interrupted:
    finish(4, 'interrupted')
except (OSError, ValueError) as e:
    doc['failure'] = '%s: %s' % (type(e).__name__, str(e)[:200])
    finish(4 if 'filling' in doc else 2, 'fault' if 'filling' in doc else 'refused')
PY
