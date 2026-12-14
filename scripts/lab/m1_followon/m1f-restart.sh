# lab02 QGA payload (MUTATING): one restart for the M1 follow-on R2 on release N,
# install A (docs/runbooks/m1-follow-on-release-n.md, R2). It runs ONE
# `systemctl restart` of ONE side, then observes the rediscovery on the host. Prepend:
#   BOOT_ID=<lowercase boot UUID>          the boot the window runs in
#   RUN=m1f-<YYYYMMDD>-<1..12 [a-z0-9]>    the follow-on's run ID (the Mac tool's M1F_RUN)
#   SIDE=cp|node|helper
#   NODE=<32 hex>                          install A's node ID
#   LAB_CONFIRM=--lab-confirm=restart:<SIDE>:<NODE>:<RUN>   the exact confirmation
#
# SIDE and the one unit it restarts:
#   cp      shapebox-control-plane.service. Needs a live machine (a firecracker
#           or jailer process in a leaf of the helper's persistent cgroup).
#   node    shapebox-node.service only (never the helper). Needs a live machine
#           and this RUN's passing cp record.
#   helper  shapebox-helper.service. The node unit has Requires= on it, so
#           systemd restarts the agent too (helper and agent together). Refused
#           while any VMM process, any leaf under the helper's persistent cgroup or
#           any process under its smoke cgroup exists: the helper unit keeps
#           KillMode=control-group and every microVM runs in its delegated cgroup,
#           so a helper restart ends every running machine (D6 of the M1 audit).
#           A smoke run lives in a leaf smoke/<operation>, and the helper refuses
#           to start while any smoke leaf is left, so any smoke leaf refuses too.
#
# It refuses (exit 2, nothing changed) unless: the values match their forms and
# LAB_CONFIRM; root on lab02 in BOOT_ID; the installed service plan names a clean
# data directory; the node identity there names NODE; every unit it reads is
# loaded and active/running; the VMM condition of SIDE holds; and no restart of
# SIDE is recorded for RUN. It then records the restart
# (/run/agents-cloud-lab/m1f/<RUN>/restart-<SIDE>.json, O_EXCL, before the
# restart), prints `restart_at` (UTC, whole seconds, taken immediately before
# `systemctl restart`: the Mac tool's --restarted-at), restarts once and observes
# for at most 60 s (cp), 120 s (node) or 180 s (helper):
#   cp      /healthz answers 200, the CP unit is active/running with a new main
#           PID, and the node journal has a heartbeat line after the restart;
#   node    the node unit is active/running with a new main PID and its journal
#           has a heartbeat line of that PID after the restart;
#   helper  the helper and node units are both active/running with new main PIDs
#           (systemd restarts the agent through Requires=), and the node journal
#           has a heartbeat line of the new node main PID after the restart.
# Pass also needs: the identity still names NODE; NRestarts=0 on the restarted
# unit(s); the units it did not restart kept their main PID and invocation; for
# cp and node the same machine VMM processes (PID and start time, in the helper's
# persistent cgroup) before and after; for helper no machine VMM and no persistent
# leaf after (a qualification smoke microVM may run after a helper restart); no `node agent failed`, revocation, restart-counter
# or start-limit line since the restart.
# Output: one JSON document (bounded), also kept as restart-<SIDE>.result.json.
# Exit 0 pass, 1 fail, 2 refused, 4 observer error. It never prints a journal
# line, a key, a token or a file's content; it never stops, starts, enables or
# reloads anything, and never repeats its restart: a second send for the same
# SIDE and RUN is refused.
set -u
refuse() { echo "refused: $*"; exit 2; }
[[ ${BOOT_ID-} =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] || refuse 'BOOT_ID must be prepended as the lowercase boot UUID'
[[ ${RUN-} =~ ^m1f-20[0-9]{6}-[a-z0-9]{1,12}$ ]] || refuse 'RUN must be prepended as m1f-<YYYYMMDD>-<1..12 [a-z0-9]>'
[[ ${SIDE-} =~ ^(cp|node|helper)$ ]] || refuse 'SIDE must be cp, node or helper'
[[ ${NODE-} =~ ^[0-9a-f]{32}$ ]] || refuse 'NODE must be prepended as the 32-hex node ID'
[ "${LAB_CONFIRM-}" = "--lab-confirm=restart:$SIDE:$NODE:$RUN" ] || refuse 'LAB_CONFIRM must be exactly --lab-confirm=restart:<SIDE>:<NODE>:<RUN>'
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr '[:upper:]' '[:lower:]' < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
[ "$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)" = "$BOOT_ID" ] || refuse 'not the boot BOOT_ID names (lab02 rebooted?)'
python3 -I - "$RUN" "$SIDE" "$NODE" "$BOOT_ID" <<'PY'
import calendar, json, os, re, subprocess, sys, time

run_id, side, node, boot = sys.argv[1:5]
PLAN = '/root/service-plan.json'
STATE = '/run/agents-cloud-lab/m1f'
CA = '/etc/shapebox-input/server-ca.pem'
HEALTH = 'https://127.0.0.1:18443/healthz'
HELPER_CG = '/sys/fs/cgroup/system.slice/shapebox-helper.service'
PROC = '/proc'
CP, NODE_UNIT, HELPER = 'shapebox-control-plane.service', 'shapebox-node.service', 'shapebox-helper.service'
TARGET = {'cp': CP, 'node': NODE_UNIT, 'helper': HELPER}[side]
READ = {'cp': (CP, NODE_UNIT, HELPER), 'node': (CP, NODE_UNIT, HELPER), 'helper': (CP, HELPER, NODE_UNIT)}[side]
RESTARTED = {'cp': (CP,), 'node': (NODE_UNIT,), 'helper': (HELPER, NODE_UNIT)}[side]
KEPT = tuple(u for u in READ if u not in RESTARTED)
WAIT_S = {'cp': 60, 'node': 120, 'helper': 180}[side]
POLL_S = 1
PROPS = ('LoadState', 'ActiveState', 'SubState', 'Result', 'MainPID', 'ExecMainPID', 'NRestarts', 'InvocationID')
VALUE = re.compile(r'[A-Za-z0-9 :._+/@=-]{0,120}')
JTIME = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|\+00:00)')
JIDENT = re.compile(r'[A-Za-z0-9_.@-]{1,40}(?:\[[0-9]{1,10}\])?')
CLASSES = (('heartbeat', re.compile(r'^Heartbeat accepted')),
           ('agent_failed', re.compile(r'^node agent failed: ')),
           ('revoked', re.compile(r'^node revoked by control plane')),
           ('control_plane_unavailable', re.compile(r'^Control plane unavailable')),
           ('exit', re.compile(r'Main process exited, code=')),
           ('restart_counter', re.compile(r'Scheduled restart job, restart counter is at ')),
           ('start_limit', re.compile(r'Start request repeated too quickly')))
doc = {'payload': 'm1f-restart', 'version': 1, 'run': run_id, 'side': side, 'node': node, 'boot_id': boot,
       'unit': TARGET, 'utc_start': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}
record = {}


def utc(t=None):
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(t))


def finish(code, verdict):
    doc['verdict'], doc['exit'] = verdict, code
    doc['utc_end'] = utc()
    text = json.dumps(doc, sort_keys=True, separators=(',', ':'))
    if record.get('dir'):
        try:
            fd = os.open(record['dir'] + '/restart-%s.result.json' % side, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'w') as f:
                f.write(text + '\n')
        except OSError as e:
            doc['result_record'] = 'error_' + type(e).__name__
            text = json.dumps(doc, sort_keys=True, separators=(',', ':'))
    print(text)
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
        plan = json.loads(read(PLAN, 1 << 20).decode('utf-8'))
        d = plan['config']['installer']['data_dir']
    except (OSError, ValueError, KeyError, TypeError):
        refuse('the installed service plan is missing or unreadable')
    if not isinstance(d, str) or not re.fullmatch(r'(/[A-Za-z0-9_.-]+)+', d) or '/..' in d or '/./' in d + '/':
        refuse('the service plan data directory is not a clean absolute path')
    return d


def identity(d):
    """The node ID of the installed identity; nothing else of the file is kept."""
    try:
        got = json.loads(read(d + '/service-agent/identity.json', 1 << 20).decode('utf-8')).get('node_id')
    except (OSError, ValueError, AttributeError):
        return None
    return got if isinstance(got, str) and re.fullmatch(r'[0-9a-f]{32}', got) else 'invalid'


def show(unit):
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


def running(st):
    return (st.get('rc') == 0 and st.get('LoadState') == 'loaded' and st.get('ActiveState') == 'active'
            and st.get('SubState') == 'running' and st.get('MainPID', '0') not in ('0', '<unprintable>', None))


def units():
    return {u: show(u) for u in READ}


def vmms():
    """[[pid, comm, start time in ticks, cgroup class]] of every firecracker or jailer process.

    The class is `persistent` for a process in a leaf of the helper's persistent
    cgroup (a machine), `smoke` in its smoke cgroup (a qualification microVM,
    which may start or end at any time), `unknown` if the cgroup is unreadable,
    else `other`. Every class blocks a helper restart."""
    out = []
    for name in sorted(os.listdir(PROC), key=lambda n: (len(n), n)):
        if not name.isdigit():
            continue
        try:
            comm = read('%s/%s/comm' % (PROC, name), 256).decode('utf-8', 'replace').strip()
            if comm not in ('firecracker', 'jailer'):
                continue
            stat = read('%s/%s/stat' % (PROC, name), 4096).decode('utf-8', 'replace')
            start = stat.rsplit(')', 1)[1].split()[19]
        except (OSError, IndexError):
            continue
        try:
            cg = read('%s/%s/cgroup' % (PROC, name), 4096).decode('utf-8', 'replace')
        except OSError:
            cg = ''
        cls = 'unknown' if not cg else 'persistent' if '/shapebox-helper.service/persistent/' in cg else 'smoke' if '/shapebox-helper.service/smoke' in cg else 'other'
        out.append([int(name), comm, start, cls])
    return out[:64]


def machines(vmm):
    return [v for v in vmm if v[3] == 'persistent']


def leaves(group):
    try:
        return sorted(n for n in os.listdir(group) if os.path.isdir(os.path.join(group, n)) and not os.path.islink(os.path.join(group, n)))[:64]
    except FileNotFoundError:
        return []


def smoke_procs():
    """PIDs directly in the helper's smoke cgroup. A smoke run lives in a leaf
    smoke/<operation>; the caller refuses on any such leaf (with or without a process)."""
    try:
        return [p for p in read(HELPER_CG + '/smoke/cgroup.procs', 1 << 20).decode().split() if p.isdigit()][:64]
    except FileNotFoundError:
        return []


def health():
    try:
        r = subprocess.run(['curl', '-sS', '--max-time', '5', '--cacert', CA, '-o', '/dev/null', '-w', '%{http_code}', HEALTH],
                           capture_output=True, timeout=15)
    except Exception:
        return 'error'
    if r.returncode != 0:
        return 'error'
    code = r.stdout.decode('ascii', 'replace').strip()
    return code if re.fullmatch(r'[0-9]{3}', code) else 'none'


def seconds(at):
    t = calendar.timegm(time.strptime(at[:19], '%Y-%m-%dT%H:%M:%S'))
    m = re.match(r'\.([0-9]+)', at[19:])
    return t + (float('0.' + m.group(1)) if m else 0.0)


def journal(since):
    """{class: [count, first, last]}, [(epoch, ident, class)] since the epoch second, or (None, reason)."""
    args = ['journalctl', '-u', NODE_UNIT, '-u', HELPER, '-b', '--utc', '--since', '@%d' % since, '-o', 'short-iso-precise',
            '--no-pager', '-q']
    try:
        r = subprocess.run(args, capture_output=True, timeout=60)
    except Exception as e:
        return None, 'error_' + type(e).__name__
    if r.returncode != 0:
        return None, 'rc_%d' % r.returncode
    counts, hits, unparsed = {}, [], 0
    for line in r.stdout.decode('utf-8', 'replace').splitlines()[:20000]:
        at, _, rest = line.partition(' ')
        _, _, rest = rest.partition(' ')
        ident, sep, message = rest.partition(': ')
        if not (JTIME.fullmatch(at) and sep and JIDENT.fullmatch(ident)):
            unparsed += 1
            continue
        for name, pattern in CLASSES:
            if pattern.search(message):
                c = counts.setdefault(name, [0, at, at])
                c[0] += 1
                c[2] = at
                hits.append((seconds(at), ident, name))
    counts['unparsed'] = [unparsed, None, None]
    return counts, hits


def n(counts, name):
    return counts.get(name, [0])[0] if counts else 0


def heartbeat_after(hits, after, pid=None):
    return any(c == 'heartbeat' and t >= after and (pid is None or ident == 'node-agent[%s]' % pid) for t, ident, c in hits or [])


def receipt_dir():
    for path in (os.path.dirname(STATE), STATE, STATE + '/' + run_id):
        try:
            os.mkdir(path, 0o700)
        except FileExistsError:
            pass
        st = os.lstat(path)
        if not (os.path.isdir(path) and not os.path.islink(path) and st.st_uid == os.getuid() and st.st_mode & 0o077 == 0):
            refuse('%s is not a private directory of this user' % path)
    return path


def main():
    d = data_dir()
    doc['data_dir'] = d
    before_id = identity(d)
    doc['identity_node_before'] = before_id
    if before_id != node:
        refuse('the installed identity does not name NODE')
    before = units()
    doc['units_before'] = before
    for u in READ:
        if not running(before[u]):
            refuse('%s is not loaded and active/running' % u)
    vmm_before = vmms()
    persistent = leaves(HELPER_CG + '/persistent')
    smoke = smoke_procs()
    smoke_leaves = leaves(HELPER_CG + '/smoke')
    doc.update(vmm_before=vmm_before, persistent_leaves_before=persistent, smoke_procs_before=smoke, smoke_leaves_before=smoke_leaves)
    if side in ('cp', 'node') and not (machines(vmm_before) and persistent):
        refuse('no live machine: R2 restarts cp and node with a VMM running (none found)')
    if side == 'helper' and (vmm_before or persistent or smoke or smoke_leaves):
        refuse('a VMM, a persistent leaf, a smoke leaf or a smoke process exists: a helper restart would end it (D6), and the '
               'helper does not start with a smoke leaf left; delete and settle first')
    if side == 'cp' and (not os.path.isfile(CA) or not os.path.getsize(CA)):
        refuse('missing server CA for health check')
    rdir = '%s/%s' % (STATE, run_id)
    if side == 'node':
        try:
            cp = json.loads(read(rdir + '/restart-cp.result.json').decode('utf-8'))
        except (OSError, ValueError):
            cp = {}
        if cp.get('verdict') != 'pass' or cp.get('node') != node:
            refuse('no passing cp restart is recorded for this RUN and NODE; cp comes first')
    rdir = receipt_dir()
    try:
        fd = os.open(rdir + '/restart-%s.json' % side, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        refuse('a %s restart is already recorded for this RUN; it never runs again' % side)
    record['dir'] = rdir
    restart_at = int(time.time())
    with os.fdopen(fd, 'w') as f:
        json.dump({'run': run_id, 'side': side, 'node': node, 'boot_id': boot, 'unit': TARGET, 'restart_at': utc(restart_at),
                   'main_pid_before': before[TARGET].get('MainPID')}, f, sort_keys=True)
        f.write('\n')
    doc['restart_at'] = utc(restart_at)
    try:
        r = subprocess.run(['systemctl', 'restart', TARGET], capture_output=True, timeout=120)
        doc['restart_rc'] = r.returncode
    except Exception as e:
        doc['restart_rc'] = 'error_' + type(e).__name__
    after_s = restart_at + 1  # the restart happened in [restart_at, restart_at + 1)
    started, ended, samples = time.monotonic(), 'deadline', 0
    while True:
        samples += 1
        now = units()
        counts, hits = journal(restart_at)
        new = {u: running(now[u]) and now[u].get('MainPID') != before[u].get('MainPID') for u in RESTARTED}
        if side == 'cp':
            code = health()
            doc['health'] = code
            ok = code == '200' and new[CP] and heartbeat_after(hits, after_s)
        elif side == 'node':
            ok = new[NODE_UNIT] and heartbeat_after(hits, after_s, now[NODE_UNIT].get('MainPID'))
        else:
            ok = new[HELPER] and new[NODE_UNIT] and heartbeat_after(hits, after_s, now[NODE_UNIT].get('MainPID'))
        if ok:
            ended = 'observed'
            break
        if counts is not None and (n(counts, 'agent_failed') or n(counts, 'revoked') or n(counts, 'start_limit')):
            ended = 'failure-line'
            break
        if time.monotonic() - started >= WAIT_S:
            break
        time.sleep(POLL_S)
    doc.update(ended=ended, samples=samples, observed_s=int(time.monotonic() - started))
    after = units()
    vmm_after = vmms()
    after_id = identity(d)
    counts, hits = journal(restart_at)
    doc.update(units_after=after, vmm_after=vmm_after, persistent_leaves_after=leaves(HELPER_CG + '/persistent'),
               identity_node_after=after_id, restarted_main_pid_new={u: after[u].get('MainPID') != before[u].get('MainPID') for u in RESTARTED})
    if counts is None:
        doc['journal'] = 'unreadable ' + str(hits)
    else:
        doc['journal'] = {k: v for k, v in sorted(counts.items())}
    node_pid = after[NODE_UNIT].get('MainPID')
    checks = {
        'restart_rc_0': doc.get('restart_rc') == 0,
        'observed': ended == 'observed',
        'identity_unchanged': after_id == node,
        'restarted_running_new_pid': all(running(after[u]) and after[u].get('MainPID') != before[u].get('MainPID') for u in RESTARTED),
        'nrestarts_0': all(after[u].get('NRestarts') == '0' for u in RESTARTED),
        'others_kept': all(running(after[u]) and all(after[u].get(k) == before[u].get(k) for k in ('MainPID', 'InvocationID')) for u in KEPT),
        'journal_readable': counts is not None,
        'no_failure_lines': counts is not None and not any(n(counts, k) for k in ('agent_failed', 'revoked', 'restart_counter', 'start_limit')),
    }
    if side in ('cp', 'node'):
        checks['vmm_kept'] = bool(machines(vmm_before)) and machines(vmm_after) == machines(vmm_before)
    else:
        checks['no_machine_after'] = not machines(vmm_after) and not doc['persistent_leaves_after']
        checks['node_running'] = running(after[NODE_UNIT])
    if side == 'cp':
        checks['health_200'] = health() == '200'
        checks['node_heartbeat_after'] = heartbeat_after(hits if counts is not None else [], after_s)
    else:
        checks['node_heartbeat_after_of_current_pid'] = heartbeat_after(hits if counts is not None else [], after_s, node_pid)
    doc['checks'] = checks
    finish(0 if all(checks.values()) else 1, 'pass' if all(checks.values()) else 'fail')


try:
    main()
except SystemExit:
    raise
except Exception as e:
    doc['observer_error'] = type(e).__name__
    finish(4, 'observer-error')
PY
