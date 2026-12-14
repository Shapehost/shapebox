# lab02 QGA payload: the M1 follow-on R4 revocation reads on release N, install A
# (docs/runbooks/m1-follow-on-release-n.md, R4). Prepend:
#   BOOT_ID=<lowercase boot UUID>          the boot the window runs in
#   RUN=m1f-<YYYYMMDD>-<1..12 [a-z0-9]>    the follow-on's run ID
#   NODE=<32 hex>                          install A's node ID (the one being revoked)
#   MODE=watch|start
# MODE=watch (read-only) also needs:
#   WAIT_S=<60..900>   how long to wait for the node agent's main process to exit
# MODE=start (MUTATING: one `systemctl start`) also needs:
#   LAB_CONFIRM=--lab-confirm=start-revoked:<NODE>:<RUN>
#
# watch: sent (in the background) just BEFORE the Mac tool's `revoke`. It reads
#   `systemctl show` of agents-cloud-node.service every 0.25 s until the main
#   process it first saw has exited, and keeps that first exit sample
#   (ExecMainCode, ExecMainStatus, Result, NRestarts, ActiveState, SubState):
#   systemd may unload ("collect") an inactive unit that nothing references, after
#   which `systemctl show` reports zeros, so the read is taken at once. It then
#   observes 30 s more for any restart (a new main PID, activating, NRestarts > 0),
#   reads the node and helper journal since it started (counts of the revocation
#   line, `revocation detail`, exit, restart-counter, start-limit, `node agent
#   failed` and heartbeat lines; never a line's text), and reads the revocation
#   marker. If the unit is already down when it starts, it records
#   `initial=already_stopped` and whatever `systemctl show` still holds
#   (`show=retained` or `show=collected`).
# start: after watch, once. It refuses unless the marker exists and names NODE,
#   the node unit is inactive or failed (not active, activating or deactivating),
#   the helper unit is active/running (the node unit has Requires= on it, so a
#   start would also start a stopped helper), and no start is recorded for RUN
#   (/run/agents-cloud-lab/m1f/<RUN>/start-revoked.json, O_EXCL, written before
#   the start). It runs `systemctl start agents-cloud-node.service` once, takes
#   the exit sample as watch does (at most 30 s), observes 30 s more, and reads
#   the journal and the marker again.
#
# The marker (<data dir>/service-agent/revoked.json, the data directory read from
# the installed service plan) is read with O_NOFOLLOW: only whether it exists, its
# owner, group and mode, and its node_id (compared with NODE) are kept. Nothing
# else of it is printed or stored (the inode is kept to show that a start does not
# rewrite it). Its other fields include a certificate hash.
#
# Pass (watch): the first exit sample has ExecMainCode=1 (exited),
# ExecMainStatus=77, Result=success, NRestarts=0 and ActiveState=inactive; no
# restart in the 30 s after; at least one revocation line, no `node agent failed`
# line, no restart-counter or start-limit line; the marker exists, owner 61002,
# mode 0600, and names NODE.
# Pass (start): `systemctl start` returned 0; the same exit sample, with the main
# process running for at most 10 s; no restart in the 30 s after; exactly one
# revocation line, one exit line, no heartbeat, `node agent failed`,
# restart-counter or start-limit line since the start; the marker unchanged.
# Output: one JSON document. Exit 0 pass, 1 fail or not observed, 2 refused,
# 4 observer error. It never revokes, stops, resets, enables or reloads
# anything, never reads the identity beyond its node_id, and never prints a
# journal line, a key or a token.
set -u
refuse() { echo "refused: $*"; exit 2; }
[[ ${BOOT_ID-} =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] || refuse 'BOOT_ID must be prepended as the lowercase boot UUID'
[[ ${RUN-} =~ ^m1f-20[0-9]{6}-[a-z0-9]{1,12}$ ]] || refuse 'RUN must be prepended as m1f-<YYYYMMDD>-<1..12 [a-z0-9]>'
[[ ${NODE-} =~ ^[0-9a-f]{32}$ ]] || refuse 'NODE must be prepended as the 32-hex node ID'
[[ ${MODE-} =~ ^(watch|start)$ ]] || refuse 'MODE must be watch or start'
if [ "$MODE" = watch ]; then
  [[ ${WAIT_S-} =~ ^[1-9][0-9]{1,2}$ ]] && [ "$WAIT_S" -ge 60 ] && [ "$WAIT_S" -le 900 ] || refuse 'WAIT_S must be 60..900 for MODE=watch'
  [ -z "${LAB_CONFIRM+set}" ] || refuse 'LAB_CONFIRM is only for MODE=start'
else
  [ "${LAB_CONFIRM-}" = "--lab-confirm=start-revoked:$NODE:$RUN" ] || refuse 'LAB_CONFIRM must be exactly --lab-confirm=start-revoked:<NODE>:<RUN>'
  [ -z "${WAIT_S+set}" ] || refuse 'WAIT_S is only for MODE=watch'
fi
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr '[:upper:]' '[:lower:]' < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
[ "$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)" = "$BOOT_ID" ] || refuse 'not the boot BOOT_ID names (lab02 rebooted?)'
python3 -I - "$RUN" "$NODE" "$MODE" "${WAIT_S:-0}" "$BOOT_ID" <<'PY'
import json, os, re, stat, subprocess, sys, time

run_id, node, mode, wait_s, boot = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), sys.argv[5]
PLAN = '/etc/agents-cloud-input/service-plan.json'
STATE = '/run/agents-cloud-lab/m1f'
NODE_UNIT, HELPER = 'agents-cloud-node.service', 'agents-cloud-helper.service'
NODE_UID = 61002
EXIT_STATUS = '77'
POLL_S = 0.25
START_WAIT_S = 30
SETTLE_S = 30
MAX_RUN_MS = 10000
PROPS = ('LoadState', 'ActiveState', 'SubState', 'Result', 'MainPID', 'ExecMainPID', 'ExecMainCode', 'ExecMainStatus',
         'NRestarts', 'InvocationID', 'ExecMainStartTimestampMonotonic', 'ExecMainExitTimestampMonotonic')
VALUE = re.compile(r'[A-Za-z0-9 :._+/@=-]{0,120}')
JTIME = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|\+00:00)')
JIDENT = re.compile(r'[A-Za-z0-9_.@-]{1,40}(?:\[[0-9]{1,10}\])?')
CLASSES = (('revoked', re.compile(r'^node revoked by control plane; stopping$')),
           ('revocation_detail', re.compile(r'^revocation detail:')),
           ('agent_failed', re.compile(r'^node agent failed: ')),
           ('heartbeat', re.compile(r'^Heartbeat accepted')),
           ('exit_77', re.compile(r'Main process exited, code=exited, status=77/')),
           ('exit', re.compile(r'Main process exited, code=')),
           ('deactivated', re.compile(r'Deactivated successfully')),
           ('restart_counter', re.compile(r'Scheduled restart job, restart counter is at ')),
           ('start_limit', re.compile(r'Start request repeated too quickly')))
doc = {'payload': 'm1f-revoked', 'version': 1, 'run': run_id, 'node': node, 'mode': mode, 'boot_id': boot,
       'utc_start': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}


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
        return os.read(fd, limit)
    finally:
        os.close(fd)


def data_dir():
    try:
        d = json.loads(read(PLAN, 1 << 20).decode('utf-8'))['config']['installer']['data_dir']
    except (OSError, ValueError, KeyError, TypeError):
        refuse('the installed service plan is missing or unreadable')
    if not isinstance(d, str) or not re.fullmatch(r'(/[A-Za-z0-9_.-]+)+', d) or '/..' in d or '/./' in d + '/':
        refuse('the service plan data directory is not a clean absolute path')
    return d


def marker(d):
    """Existence, owner, group, mode, inode and node_id of revoked.json; nothing else of it."""
    path = d + '/service-agent/revoked.json'
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return {'exists': False}
    except OSError as e:
        return {'exists': 'unreadable_' + type(e).__name__}
    out = {'exists': True, 'regular': stat.S_ISREG(st.st_mode), 'uid': st.st_uid, 'gid': st.st_gid,
           'mode': '%04o' % stat.S_IMODE(st.st_mode), 'ino': st.st_ino}
    if not stat.S_ISREG(st.st_mode):
        out['node_id'] = 'not_regular'
        return out
    try:
        got = json.loads(read(path, 1 << 16).decode('utf-8'))
        nid = got.get('node_id') if isinstance(got, dict) else None
    except (OSError, ValueError, UnicodeDecodeError):
        nid = None
    out['node_id'] = nid if isinstance(nid, str) and re.fullmatch(r'[0-9a-f]{32}', nid) else 'invalid'
    out['names_node'] = out['node_id'] == node
    return out


def marker_ok(m):
    return (m.get('exists') is True and m.get('regular') is True and m.get('uid') == NODE_UID and m.get('mode') == '0600'
            and m.get('names_node') is True)


def show(unit=NODE_UNIT):
    try:
        r = subprocess.run(['systemctl', 'show', '-p', ','.join(PROPS), unit], capture_output=True, timeout=30)
    except Exception as e:
        return {'rc': 'error_' + type(e).__name__}
    got = {'rc': r.returncode}
    for line in r.stdout.decode('utf-8', 'replace').splitlines()[:64]:
        k, sep, v = line.partition('=')
        if sep and k in PROPS and k not in got:
            got[k] = v if VALUE.fullmatch(v) else '<unprintable>'
    return got


def alive(st):
    return st.get('ActiveState') in ('active', 'activating', 'deactivating', 'reloading')


def down(st):
    """No main process: stopped, or waiting for an automatic restart (which is a failure here)."""
    return not alive(st) or st.get('SubState') == 'auto-restart'


def exited(st, pid):
    """The main process `pid` (or any, if None) has exited, as systemd reports it."""
    if st.get('rc') != 0 or st.get('ExecMainExitTimestampMonotonic', '0') in ('0', '', '<unprintable>'):
        return False
    return pid is None or st.get('ExecMainPID') == pid


def collected(st):
    return (st.get('LoadState') != 'loaded' or (st.get('ExecMainPID', '0') == '0' and st.get('ExecMainExitTimestampMonotonic', '0') in ('0', '')))


def journal(since):
    args = ['journalctl', '-u', NODE_UNIT, '-u', HELPER, '-b', '--utc', '--since', '@%d' % since, '-o', 'short-iso-precise',
            '--no-pager', '-q']
    try:
        r = subprocess.run(args, capture_output=True, timeout=60)
    except Exception as e:
        return 'error_' + type(e).__name__
    if r.returncode != 0:
        return 'rc_%d' % r.returncode
    counts, unparsed = {name: [0, None, None] for name, _ in CLASSES}, 0
    for line in r.stdout.decode('utf-8', 'replace').splitlines()[:20000]:
        at, _, rest = line.partition(' ')
        _, _, rest = rest.partition(' ')
        ident, sep, message = rest.partition(': ')
        if not (JTIME.fullmatch(at) and sep and JIDENT.fullmatch(ident)):
            unparsed += 1
            continue
        for name, pattern in CLASSES:
            if pattern.search(message):
                c = counts[name]
                c[0] += 1
                c[1] = c[1] or at
                c[2] = at
    counts['unparsed'] = [unparsed, None, None]
    return counts


def n(counts, name):
    return counts[name][0] if isinstance(counts, dict) else -1


def settle(pid, seconds_):
    """Check all reads through the final sample, bounding only the displayed history."""
    end, changes, last = time.monotonic() + seconds_, [], None
    fields = ('ActiveState', 'SubState', 'NRestarts', 'ExecMainPID', 'MainPID')
    complete, restarted = True, False
    while True:
        final = time.monotonic() >= end
        st = show()
        key = tuple(st.get(k) for k in fields)
        active, sub, count, exited_pid, main_pid = key
        if (st.get('rc') != 0 or not active or not sub or
                not all(v and v.isdecimal() for v in (count, exited_pid, main_pid))):
            complete = False
        elif (alive(st) or count != '0' or exited_pid not in (pid, '0') or main_pid != '0'):
            restarted = True
        elif active not in ('inactive', 'failed'):
            complete = False
        if key != last and len(changes) < 20:
            changes.append(dict(zip(fields, key)))
        last = key
        if final:
            return {'seconds': seconds_, 'changes': changes, 'restarted': restarted, 'complete': complete}, st
        time.sleep(POLL_S)


def sample_ok(st):
    return (st.get('ExecMainCode') == '1' and st.get('ExecMainStatus') == EXIT_STATUS and st.get('Result') == 'success'
            and st.get('NRestarts') == '0' and st.get('ActiveState') == 'inactive')


def wait_exit(pid, seconds_):
    end = time.monotonic() + seconds_
    while True:
        st = show()
        if exited(st, pid) and down(st):
            return st
        if time.monotonic() >= end:
            return None
        time.sleep(POLL_S)


def receipt():
    for path in (os.path.dirname(STATE), STATE, STATE + '/' + run_id):
        try:
            os.mkdir(path, 0o700)
        except FileExistsError:
            pass
        st = os.lstat(path)
        if not (stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and st.st_mode & 0o077 == 0):
            refuse('%s is not a private directory of this user' % path)
    try:
        return os.open(STATE + '/' + run_id + '/start-revoked.json', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        refuse('a start is already recorded for this RUN; it never runs again')


def watch(d):
    since = int(time.time()) - 1
    first = show()
    doc['initial_sample'] = first
    if first.get('rc') != 0:
        refuse('systemctl show of the node unit failed')
    # An activating unit in auto-restart has already lost its main process.
    # Preserve the failed exit instead of polling for the exit of MainPID=0.
    if not down(first):
        pid = first.get('MainPID')
        doc['initial'] = 'running'
        st = wait_exit(pid, wait_s)
        if st is None:
            doc['exit_sample'] = None
            doc['marker'] = marker(d)
            doc['journal'] = journal(since)
            finish(1, 'not-observed')
    else:
        doc['initial'] = 'already_stopped'
        doc['show'] = 'collected' if collected(first) else 'retained'
        pid, st = first.get('ExecMainPID'), first
    doc['exit_sample'] = st
    doc['exit_sample_utc'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    doc['settle'], doc['after_sample'] = settle(st.get('ExecMainPID'), SETTLE_S)
    no_restart = doc['settle']['complete'] and not doc['settle']['restarted']
    counts = journal(since)
    doc['journal'] = counts
    m = marker(d)
    doc['marker'] = m
    checks = {'exit_sample': sample_ok(st), 'no_restart': no_restart, 'revocation_line': n(counts, 'revoked') >= 1,
              'no_failure_lines': all(n(counts, k) == 0 for k in ('agent_failed', 'restart_counter', 'start_limit')),
              'marker': marker_ok(m)}
    if doc.get('show') == 'collected':
        checks['exit_sample'] = False
    doc['checks'] = checks
    finish(0 if all(checks.values()) else 1, 'pass' if all(checks.values()) else 'fail')


def start(d):
    m = marker(d)
    doc['marker_before'] = m
    if not (m.get('exists') is True and m.get('names_node') is True):
        refuse('no revocation marker naming NODE: the agent was not revoked (or not this node)')
    before = show()
    doc['before_sample'] = before
    if before.get('rc') != 0 or alive(before) or before.get('ActiveState') not in ('inactive', 'failed'):
        refuse('the node unit is not inactive or failed')
    helper = show(HELPER)
    doc['helper_before'] = {k: helper.get(k) for k in ('ActiveState', 'SubState', 'MainPID', 'InvocationID')}
    if not (helper.get('ActiveState') == 'active' and helper.get('SubState') == 'running'):
        refuse('the helper unit is not active/running: the node unit requires it, so a start would start it')
    fd = receipt()
    since = int(time.time()) - 1
    with os.fdopen(fd, 'w') as f:
        json.dump({'run': run_id, 'node': node, 'boot_id': boot, 'action': 'start', 'unit': NODE_UNIT,
                   'utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}, f, sort_keys=True)
        f.write('\n')
    old_pid = before.get('ExecMainPID')
    try:
        r = subprocess.run(['systemctl', 'start', NODE_UNIT], capture_output=True, timeout=60)
        doc['start_rc'] = r.returncode
    except Exception as e:
        doc['start_rc'] = 'error_' + type(e).__name__
    end, st = time.monotonic() + START_WAIT_S, None
    while time.monotonic() < end:
        cur = show()
        if exited(cur, None) and cur.get('ExecMainPID') not in (old_pid, '0', None) and down(cur):
            st = cur
            break
        time.sleep(POLL_S)
    doc['exit_sample'] = st
    if st is None:
        doc['after_sample'] = show()
        doc['journal'] = journal(since)
        doc['marker'] = marker(d)
        finish(1, 'not-observed')
    try:
        run_ms = (int(st['ExecMainExitTimestampMonotonic']) - int(st['ExecMainStartTimestampMonotonic'])) // 1000
    except (KeyError, ValueError):
        run_ms = None
    doc['run_ms'] = run_ms
    doc['settle'], doc['after_sample'] = settle(st.get('ExecMainPID'), SETTLE_S)
    no_restart = doc['settle']['complete'] and not doc['settle']['restarted']
    counts = journal(since)
    doc['journal'] = counts
    after = marker(d)
    doc['marker'] = after
    checks = {'start_rc_0': doc.get('start_rc') == 0, 'exit_sample': sample_ok(st),
              'immediate': run_ms is not None and 0 <= run_ms <= MAX_RUN_MS, 'no_restart': no_restart,
              'one_revocation_line': n(counts, 'revoked') == 1, 'one_exit_77': n(counts, 'exit_77') == 1 and n(counts, 'exit') == 1,
              'no_other_lines': all(n(counts, k) == 0 for k in ('agent_failed', 'heartbeat', 'restart_counter', 'start_limit')),
              'marker': marker_ok(after) and after == m}
    doc['checks'] = checks
    finish(0 if all(checks.values()) else 1, 'pass' if all(checks.values()) else 'fail')


try:
    d = data_dir()
    doc['data_dir'] = d
    if mode == 'watch':
        watch(d)
    else:
        start(d)
except SystemExit:
    raise
except Exception as e:
    doc['observer_error'] = type(e).__name__
    finish(4, 'observer-error')
PY
