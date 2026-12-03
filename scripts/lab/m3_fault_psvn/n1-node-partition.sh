# lab02 QGA payload (MUTATING, lab fault injection): fault matrix N1, the
# node<->CP partition of docs/runbooks/m3-fault-drivers-p1-s1-v1-n1.md. One run
# adds ONE owned nftables table, `inet agents_cloud_drill`, whose only rule drops
# packets that the node agent's own sockets send to the control plane's address
# and port (output hook, `meta skuid <NODE_UID> ip|ip6 daddr <CP_ADDR> tcp dport
# <CP_PORT>`), holds it HOLD_S seconds and deletes the table itself before it
# exits. Only sockets owned by the node unit's UID and only that one destination
# match: SSH, the browser tunnel, the helper, the control plane, every other
# process and every other destination of the node agent keep their traffic
# (docs/runbooks/resilience-drills.md, "Scope and authority": an owned
# packet-filter table named agents_cloud_drill).
# Prepend:
#   BOOT_ID=<lowercase boot UUID>          the boot the window runs in
#   RUN=lw2-<YYYYMMDD>-<1..12 [a-z0-9]>    the window's run ID
#   MODE=drop|remove
#   NODE_UID=<uid>                          the node unit's UID (installed: 61002)
#   CP_ADDR=<IPv4 or IPv6 literal>          the CP address the node agent connects to
#                                           (canonical form, as `ss -tn` prints it)
#   CP_PORT=<1..65535>                      the port the node agent connects to
#   LAB_CONFIRM=--lab-confirm=n1:<NODE_UID>:<CP_ADDR>:<CP_PORT>:<RUN>
# For MODE=drop only:
#   HOLD_S=<30..300>                        how long the table stays
#
# MODE=drop refuses (exit 2, nothing written) unless: the values match their
# forms and LAB_CONFIRM; root on lab02 in BOOT_ID; NODE_UID is not 0 and is the
# real UID of agents-cloud-node.service's active MainPID; every process with
# that UID runs in the node unit's cgroup; CP_ADDR is a canonical unicast
# address; CP_PORT is not 22 and the node agent holds at least one established
# TCP connection to CP_ADDR:CP_PORT; the table does not exist yet; and no N1
# drop was recorded for this RUN (/run/agents-cloud-lab/lw2-n1/<RUN>/drop.json,
# O_EXCL, written before the table). Before it adds the table it arms a dead-man
# timer, a transient systemd timer `agents-cloud-drill-n1-<RUN>.timer` that runs
# `nft delete table inet agents_cloud_drill` HOLD_S + 120 s later; if that
# cannot be armed, nothing is added (exit 4). It then adds the table, lists it
# back, samples the rule counter, the node unit and the node agent's
# connections every 5 s for HOLD_S, deletes the table, and disarms the timer
# only once the table is verified absent. SIGHUP, SIGINT or SIGTERM during the
# hold deletes the table and exits 4; a signal during or after the delete is
# recorded and does not cut it short. If the payload is killed (SIGKILL, a
# guest-agent restart, a crash), the dead-man timer removes the table;
# MODE=remove (once per RUN) removes it sooner: it deletes the table if it
# exists, checks it is gone and disarms the timer. Exit 0: the table was
# removed and verified absent; 2: refused; 4: arming, adding, listing or
# removing failed, or a signal came (a stop condition).
# Output: one JSON document; it prints no secret and reads no configuration.
set -u
refuse() { echo "refused: $*"; exit 2; }
[[ ${BOOT_ID-} =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] || refuse 'BOOT_ID must be prepended as the lowercase boot UUID'
[[ ${RUN-} =~ ^lw2-20[0-9]{6}-[a-z0-9]{1,12}$ ]] || refuse 'RUN must be prepended as lw2-<YYYYMMDD>-<1..12 [a-z0-9]>'
[[ ${MODE-} =~ ^(drop|remove)$ ]] || refuse 'MODE must be drop or remove'
[[ ${NODE_UID-} =~ ^[1-9][0-9]{0,9}$ ]] || refuse 'NODE_UID must be prepended as the node unit UID (not 0)'
[[ ${CP_ADDR-} =~ ^([0-9]{1,3}(\.[0-9]{1,3}){3}|[0-9a-f]{0,4}(:[0-9a-f]{0,4}){2,7})$ ]] || refuse 'CP_ADDR must be prepended as the CP IPv4 or lowercase IPv6 literal'
[[ ${CP_PORT-} =~ ^[1-9][0-9]{0,4}$ ]] && [ "$CP_PORT" -le 65535 ] && [ "$CP_PORT" != 22 ] || refuse 'CP_PORT must be 1..65535 and not 22'
[ "${LAB_CONFIRM-}" = "--lab-confirm=n1:$NODE_UID:$CP_ADDR:$CP_PORT:$RUN" ] || refuse 'LAB_CONFIRM must be exactly --lab-confirm=n1:<NODE_UID>:<CP_ADDR>:<CP_PORT>:<RUN>'
if [ "$MODE" = drop ]; then
  [[ ${HOLD_S-} =~ ^[1-9][0-9]{1,2}$ ]] && [ "$HOLD_S" -ge 30 ] && [ "$HOLD_S" -le 300 ] || refuse 'HOLD_S must be 30..300 for MODE=drop'
else
  [ -z "${HOLD_S+set}" ] || refuse 'HOLD_S is only for MODE=drop'
fi
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr '[:upper:]' '[:lower:]' < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
[ "$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)" = "$BOOT_ID" ] || refuse 'not the boot BOOT_ID names (lab02 rebooted?)'
python3 -I - "$RUN" "$MODE" "$NODE_UID" "$CP_ADDR" "$CP_PORT" "${HOLD_S:-0}" <<'PY'
import ipaddress, json, os, re, signal, subprocess, sys, time

run_id, mode = sys.argv[1:3]
uid, addr_text, port, hold_s = int(sys.argv[3]), sys.argv[4], int(sys.argv[5]), int(sys.argv[6])
NFT = '/usr/sbin/nft'
FAMILY, TABLE = 'inet', 'agents_cloud_drill'
UNIT = 'agents-cloud-node.service'
STATE = '/run/agents-cloud-lab/lw2-n1'
SAMPLE_S = 5
DEADMAN_GRACE_S = 120
DEADMAN = 'agents-cloud-drill-n1-%s' % run_id
doc = {'payload': 'lw2-n1-node-partition', 'version': 2, 'run': run_id, 'mode': mode, 'node_uid': uid, 'cp_addr': addr_text,
       'cp_port': port, 'table': '%s %s' % (FAMILY, TABLE),
       'injected_fault': 'LW2 N1 lab fault injection: drop node-agent (uid %d) packets to %s tcp port %d; removed by this payload' % (uid, addr_text, port),
       'utc_start': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}
SIGNALS = (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)
guard = {'quiet': 0}


class Interrupted(KeyboardInterrupt):
    pass


def on_signal(signum, _frame):
    doc.setdefault('signal', signal.Signals(signum).name)
    if not guard['quiet']:
        raise Interrupted(doc['signal'])


def finish(code, verdict):
    doc['verdict'], doc['exit'] = verdict, code
    doc['utc_end'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    print(json.dumps(doc, sort_keys=True, separators=(',', ':'))[:60000])
    sys.exit(code)


def refuse(why):
    doc['refused'] = why
    finish(2, 'refused')


def address(text):
    """The address an ss peer or CP_ADDR names; an IPv4-mapped IPv6 address is its IPv4 address."""
    a = ipaddress.ip_address(text.strip('[]').split('%', 1)[0])
    return a.ipv4_mapped if a.version == 6 and a.ipv4_mapped else a


try:
    cp_addr = ipaddress.ip_address(addr_text)
except ValueError:
    refuse('CP_ADDR is not an IP address')
if str(cp_addr) != addr_text or address(addr_text) != cp_addr or cp_addr.is_unspecified or cp_addr.is_multicast \
        or cp_addr.is_link_local or (cp_addr.is_reserved and not cp_addr.is_loopback):
    refuse('CP_ADDR must be a canonical unicast address (not unspecified, multicast, link-local, reserved or IPv4-mapped)')
RULESET = ('table %s %s {\n  chain node_to_cp {\n    type filter hook output priority 0; policy accept;\n'
           '    meta skuid %d %s daddr %s tcp dport %d counter drop\n  }\n}\n') % (
    FAMILY, TABLE, uid, 'ip' if cp_addr.version == 4 else 'ip6', cp_addr, port)


def run(argv, stdin=None, timeout=10):
    r = subprocess.run(argv, input=stdin, capture_output=True, timeout=timeout)
    return r.returncode, r.stdout.decode('utf-8', 'replace'), r.stderr.decode('utf-8', 'replace')[:300]


def table_rules():
    """None when the table is absent; else the list of its rules (JSON)."""
    code, out, _ = run([NFT, '-j', 'list', 'table', FAMILY, TABLE])
    if code != 0:
        return None
    items = json.loads(out).get('nftables', [])
    return [i['rule'] for i in items if 'rule' in i]


def counter(rules):
    for r in rules or []:
        for e in r.get('expr', []):
            if isinstance(e, dict) and isinstance(e.get('counter'), dict):
                return e['counter'].get('packets')
    return None


def show():
    code, out, _ = run(['systemctl', 'show', '-p', 'MainPID,ActiveState,SubState,NRestarts', UNIT])
    got = {}
    for line in out.splitlines():
        k, sep, v = line.partition('=')
        if sep and re.fullmatch(r'[A-Za-z0-9 :._-]{0,80}', v):
            got[k] = v
    return got


def status_uid(pid):
    with open('/proc/%d/status' % pid) as f:
        for line in f:
            if line.startswith('Uid:'):
                return int(line.split()[1])
    raise ValueError('no Uid line')


def in_unit(pid):
    with open('/proc/%d/cgroup' % pid) as f:
        return any(l.rstrip('\n').split(':', 2)[-1].split('/')[-1] == UNIT or ('/' + UNIT + '/') in l for l in f)


def node_connections(main_pid):
    """Established TCP connections of the node unit's MainPID to CP_ADDR:CP_PORT, and to CP_PORT elsewhere."""
    code, out, _ = run(['ss', '-tnpH', 'state', 'established'])
    if code != 0:
        raise ValueError('ss failed')
    n, elsewhere = 0, 0
    for line in out.splitlines():
        f = line.split()
        if len(f) < 5 or ('pid=%s,' % main_pid) not in line:
            continue
        host, _, peer_port = f[3].rpartition(':')
        if peer_port != str(port):
            continue
        try:
            same = address(host) == cp_addr
        except ValueError:
            same = False
        if same:
            n += 1
        else:
            elsewhere += 1
    return n, elsewhere


def record(name, content):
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


def remove():
    """Delete the table if present; True when it is verified absent. Signals are deferred.

    The dead-man timer is disarmed only once the table is verified absent, so a
    failed removal leaves it armed as the backstop."""
    guard['quiet'] += 1
    try:
        if table_rules() is not None:
            code, _, err = run([NFT, 'delete', 'table', FAMILY, TABLE])
            doc.setdefault('deletes', []).append({'exit': code, 'utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())})
        gone = table_rules() is None
        doc['removed'] = 'verified' if gone else 'still_present'
        if gone:
            try:
                doc['deadman_disarm_exit'] = run(['systemctl', 'stop', DEADMAN + '.timer'])[0]
            except (OSError, subprocess.SubprocessError) as e:
                doc['deadman_disarm_exit'] = type(e).__name__  # an armed timer later deletes an absent table: harmless
        return gone
    except Exception as e:
        doc['removed'] = 'remove_failed %s' % type(e).__name__
        return False
    finally:
        guard['quiet'] -= 1


# ---------- remove path ----------
if mode == 'remove':
    for s in SIGNALS:
        signal.signal(s, signal.SIG_IGN)
    try:
        with open(os.path.join(STATE, run_id, 'drop.json')) as f:
            dropped = json.load(f)
    except Exception as e:
        refuse('no N1 drop recorded for this RUN (%s)' % type(e).__name__)
    if (dropped.get('node_uid'), dropped.get('cp_addr'), dropped.get('cp_port')) != (uid, addr_text, port):
        refuse('the recorded drop names another UID, address or port')
    if not record('remove.json', {'run': run_id, 'utc': doc['utc_start']}):
        refuse('the remove path already ran for this RUN')
    finish(0, 'removed') if remove() else finish(4, 'remove_FAILED')

# ---------- drop: checks, nothing written ----------
try:
    unit = show()
    doc['unit_before'] = unit
    main = unit.get('MainPID', '0')
    if unit.get('ActiveState') != 'active' or unit.get('SubState') != 'running' or not main.isdigit() or main == '0':
        refuse('the node unit is not active/running')
    if status_uid(int(main)) != uid:
        refuse('NODE_UID is not the real UID of the node unit MainPID')
    for p in os.listdir('/proc/'):
        if p.isdigit():
            try:
                if status_uid(int(p)) == uid and not in_unit(int(p)):
                    refuse('a process with NODE_UID runs outside the node unit (pid %s)' % p)
            except (FileNotFoundError, ProcessLookupError):
                continue
    doc['node_connections_before'], doc['node_connections_elsewhere_before'] = node_connections(main)
    if doc['node_connections_before'] < 1:
        refuse('the node agent holds no established connection to CP_ADDR:CP_PORT')
    if table_rules() is not None:
        refuse('the table inet agents_cloud_drill already exists')
except (OSError, ValueError, subprocess.SubprocessError) as e:
    refuse('a pre-check failed: %s %s' % (type(e).__name__, str(e)[:120]))
if not record('drop.json', {'run': run_id, 'node_uid': uid, 'cp_addr': addr_text, 'cp_port': port, 'utc': doc['utc_start']}):
    refuse('an N1 drop is already recorded for this RUN (never retry a mutating payload; MODE=remove removes)')

# ---------- the dead-man timer: removes the table if this process dies ----------
try:
    code, _, err = run(['systemd-run', '--unit=' + DEADMAN, '--collect', '--quiet',
                        '--on-active=%ds' % (hold_s + DEADMAN_GRACE_S), '--timer-property=AccuracySec=1s',
                        NFT, 'delete', 'table', FAMILY, TABLE])
except (OSError, subprocess.SubprocessError) as e:
    code, err = None, type(e).__name__
doc['deadman'] = {'unit': DEADMAN + '.timer', 'after_s': hold_s + DEADMAN_GRACE_S, 'arm_exit': code}
if code != 0:
    doc['deadman']['error'] = err[:200]
    finish(4, 'deadman_FAILED')

# ---------- the one table, the hold, the removal ----------
removed = False
try:
    for s in SIGNALS:
        signal.signal(s, on_signal)
    code, _, err = run([NFT, '-f', '-'], stdin=RULESET.encode())
    doc['added'] = {'exit': code, 'utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}
    rules = table_rules()
    if code != 0 or rules is None or len(rules) != 1:
        doc['add'] = 'add_failed'
        removed = remove()
        finish(4, 'add_FAILED')
    t0, samples = time.monotonic(), []
    while True:
        u = show()
        conns, elsewhere = node_connections(u.get('MainPID', '0'))
        samples.append({'t_s': round(time.monotonic() - t0, 1), 'packets': counter(table_rules()),
                        'node_restarts': u.get('NRestarts'), 'node_state': u.get('ActiveState'),
                        'node_connections': conns, 'node_connections_elsewhere': elsewhere})
        if time.monotonic() - t0 >= hold_s:
            break
        time.sleep(min(SAMPLE_S, max(0.0, hold_s - (time.monotonic() - t0))))
    doc['samples'] = samples[:80]
    doc['dropped_packets'] = samples[-1]['packets']
    removed = remove()
    guard['quiet'] += 1  # from here on a signal is recorded only, so the receipt is always printed
    outcome = 'held'
except (Exception, KeyboardInterrupt) as e:
    guard['quiet'] += 1
    doc['outcome'] = ('interrupted %s' % doc.get('signal', 'SIGINT')) if isinstance(e, KeyboardInterrupt) else 'hold_error %s' % type(e).__name__
    if 'removed' not in doc:
        remove()
    record('result.json', {k: doc.get(k) for k in ('outcome', 'removed', 'dropped_packets')})
    finish(4, 'hold_FAILED')
doc['outcome'] = outcome
u = show()
doc['unit_after'] = u
record('result.json', {k: doc.get(k) for k in ('outcome', 'removed', 'dropped_packets')})
finish(0, 'removed') if removed else finish(4, 'remove_FAILED')
PY
