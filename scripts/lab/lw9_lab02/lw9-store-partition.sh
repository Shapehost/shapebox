# lab02 QGA payload (MUTATING, lab fault injection): LW9 prerequisite F-6, the
# store partition of A8b (docs/runbooks/object-store-provider-acceptance.md).
# Built like N1 (scripts/lab/m3_fault_psvn/n1-node-partition.sh) but aimed at
# the object store, and it does not stay in the foreground for the hold:
# MODE=drop adds ONE owned nftables table, `inet agents_cloud_drill`, and
# returns; the hold ends at MODE=remove or, at the latest, when its dead-man
# timer deletes the table HOLD_S seconds after it was armed. The table's chain
# hooks output (policy accept) and holds one rule per address family:
#   meta skuid <NODE_UID> ip|ip6 daddr <STORE_ADDRS> tcp dport <port>
#     counter reject with tcp reset comment "agents-cloud-lw9-f6 <RUN>"
# Only sockets owned by the node unit's UID and only the store's addresses and
# port match: the control plane path, SSH, the helper (root), lw9-store.sh
# (root), every other process and every other host keep their traffic. Every
# packet of the node agent to the store, established or new, gets a TCP reset,
# so each restore import fails with a class SNP-56 (a) never counts
# (store_unreadable, backend_unavailable, timeout).
# Prepend:
#   BOOT_ID=<lowercase boot UUID>          the boot the window runs in
#   RUN=lw9-<YYYYMMDD>-<1..12 [a-z0-9]>    the case's run ID (A8b: …-a8b)
#   MODE=drop|remove
#   NODE_UID=<uid>                          the node unit's UID (installed: 61002)
#   ENDPOINT=https://<host>[:<port>]        the store endpoint; must equal the
#                                           running node's publication backend
#                                           destination endpoint (port 443 if absent)
#   STORE_ADDRS=<addr>[,<addr>…]            canonical IPv4/IPv6 literals, 1..4:
#                                           exactly the addresses ENDPOINT's host
#                                           resolves to on lab02 (an IP literal
#                                           host resolves to itself)
#   LAB_CONFIRM=--lab-confirm=f6:<NODE_UID>:<STORE_ADDRS>:<port>:<RUN>
# For MODE=drop only:
#   HOLD_S=<60..10800>                      the hard maximum of the hold (3 h): the
#                                           dead-man timer deletes the table then
# Optional:
#   DRY_RUN=1                               every check, then print the plan:
#                                           no claim, no timer, no table
#
# MODE=drop refuses (exit 2, nothing written) unless: the values match their
# forms and LAB_CONFIRM; root on lab02 in BOOT_ID; NODE_UID is not 0 and is the
# real UID of agents-cloud-node.service's active MainPID; every process with
# that UID runs in the node unit's cgroup; the node's own configuration
# (/run/credentials/agents-cloud-node.service/node.json and the publication
# backend file it names) has a non-empty destination endpoint equal to
# ENDPOINT; ENDPOINT's host resolves to exactly STORE_ADDRS, each a canonical
# unicast address (not unspecified/wildcard, multicast, link-local, reserved or
# IPv4-mapped); the port is not 22; no address and port of the control plane
# (the node's server_url, resolved) is a store target; the table does not exist
# (it is shared with N1 and the resilience drills: another driver's rule
# refuses); no other agents-cloud-drill-* unit is loaded (a stale dead-man timer
# would cut the hold); and no F-6 drop was recorded for this RUN
# (/run/agents-cloud-lab/lw9/<RUN>/f6-drop.json, O_EXCL, written before the
# timer). A drop already recorded for this RUN with the same values whose table
# is still listed, owned and guarded by an active dead-man timer is reported as
# `already_held` (exit 0) and changes nothing; once lifted, a RUN is never
# re-applied. The node agent need not hold a store connection (it dials the
# store only while it works); the receipt records its connections before and
# after the table.
# Before it adds the table it arms the dead-man timer, a transient systemd timer
# `agents-cloud-drill-f6-<RUN>.timer` that runs `nft delete table inet
# agents_cloud_drill` HOLD_S seconds later; if that cannot be armed, nothing is
# added (exit 4). It adds the table in one nft transaction that starts with
# `create table` (so it never merges into a table that appeared meanwhile),
# lists it back and checks it is exactly
# this RUN's (chain, rules, comment), records the rule handles, then samples the
# node agent's established connections to the store every 5 s for at most 60 s
# until none is left (the store client's keep-alive and idle timeouts are 30 s).
# MODE=remove (the lift; repeatable) needs this RUN's drop record with the same
# values. If the table is listed it must be this RUN's (else refused, left in
# place); it is deleted and verified absent. Then the dead-man timer is stopped.
# The first lift is recorded in f6-remove.json (O_EXCL): how (`removed`, or
# `already_absent` when the timer fired first or someone else deleted it), the
# time, the rejected-packet counter, and when the dead-man service ran (from its
# journal). A later remove reports `already_removed` and the first record.
# Signals are ignored: every run ends with its receipt. If the payload dies
# anyway, the dead-man timer removes the table at the end of the hold.
# Exit 0: held / already_held / removed / already_removed / dry_run;
# 2: refused (nothing written, or for drop nothing beyond the claim);
# 4: arming, adding, listing or removing failed (a stop condition).
# Output: one JSON document. It prints no secret: from the node configuration
# it reads only server_url, publication_backend_file and the destination
# endpoint; it never opens the credential files.
set -u
refuse() { echo "refused: $*"; exit 2; }
[[ ${BOOT_ID-} =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] || refuse 'BOOT_ID must be prepended as the lowercase boot UUID'
[[ ${RUN-} =~ ^lw9-20[0-9]{6}-[a-z0-9]{1,12}$ ]] || refuse 'RUN must be prepended as lw9-<YYYYMMDD>-<1..12 [a-z0-9]>'
[[ ${MODE-} =~ ^(drop|remove)$ ]] || refuse 'MODE must be drop or remove'
[[ ${NODE_UID-} =~ ^[1-9][0-9]{0,9}$ ]] || refuse 'NODE_UID must be prepended as the node unit UID (not 0)'
[[ ${ENDPOINT-} =~ ^https://[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:[1-9][0-9]{0,4})?$ ]] || refuse 'ENDPOINT must be https://<host>[:<port>]'
HOSTPORT=${ENDPOINT#https://}
if [[ $HOSTPORT == *:* ]]; then STORE_PORT=${HOSTPORT##*:}; else STORE_PORT=443; fi
[ "$STORE_PORT" -le 65535 ] && [ "$STORE_PORT" != 22 ] || refuse 'ENDPOINT port must be 1..65535 and not 22'
[[ ${STORE_ADDRS-} =~ ^[0-9a-f.:]{2,39}(,[0-9a-f.:]{2,39}){0,3}$ ]] || refuse 'STORE_ADDRS must be 1..4 comma-separated IPv4 or lowercase IPv6 literals'
[ "${LAB_CONFIRM-}" = "--lab-confirm=f6:$NODE_UID:$STORE_ADDRS:$STORE_PORT:$RUN" ] || refuse 'LAB_CONFIRM must be exactly --lab-confirm=f6:<NODE_UID>:<STORE_ADDRS>:<port>:<RUN>'
if [ "$MODE" = drop ]; then
  [[ ${HOLD_S-} =~ ^[1-9][0-9]{1,4}$ ]] && [ "$HOLD_S" -ge 60 ] && [ "$HOLD_S" -le 10800 ] || refuse 'HOLD_S must be 60..10800 for MODE=drop'
else
  [ -z "${HOLD_S+set}" ] || refuse 'HOLD_S is only for MODE=drop'
fi
[[ ${DRY_RUN-0} =~ ^[01]$ ]] || refuse 'DRY_RUN must be 0 or 1'
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr '[:upper:]' '[:lower:]' < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
[ "$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)" = "$BOOT_ID" ] || refuse 'not the boot BOOT_ID names (lab02 rebooted?)'
python3 -I - "$RUN" "$MODE" "$NODE_UID" "$ENDPOINT" "$STORE_PORT" "$STORE_ADDRS" "${HOLD_S:-0}" "${DRY_RUN:-0}" <<'PY'
import ipaddress, json, os, pwd, re, signal, socket, stat, subprocess, sys, time, urllib.parse

run_id, mode, uid_text, endpoint, port_text, addrs_text, hold_text, dry_text = sys.argv[1:9]
uid, port, hold_s, dry = int(uid_text), int(port_text), int(hold_text), dry_text == '1'
NFT = '/usr/sbin/nft'
FAMILY, TABLE, CHAIN = 'inet', 'agents_cloud_drill', 'node_to_store'
UNIT = 'agents-cloud-node.service'
CREDENTIALS = '/run/credentials/agents-cloud-node.service'
NODE_CONFIG = CREDENTIALS + '/node.json'
STATE = '/run/agents-cloud-lab/lw9'
DEADMAN = 'agents-cloud-drill-f6-%s' % run_id
COMMENT = 'agents-cloud-lw9-f6 %s' % run_id
HOLD_MAX_S = 10800
SAMPLE_S, SETTLE_S = 5, 60
GETADDRINFO = socket.getaddrinfo
for s in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
    signal.signal(s, signal.SIG_IGN)


def utc(t=None):
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(t))


doc = {'payload': 'lw9-f6-store-partition', 'version': 1, 'run': run_id, 'mode': mode, 'dry_run': dry, 'node_uid': uid,
       'endpoint': endpoint, 'store_port': port, 'table': '%s %s' % (FAMILY, TABLE), 'utc_start': utc(),
       'injected_fault': 'LW9 A8b lab fault injection: reset node-agent (uid %d) TCP to the object store %s port %d; '
                         'lifted by MODE=remove or the dead-man timer' % (uid, addrs_text, port)}


def finish(code, verdict):
    doc['verdict'], doc['exit'] = verdict, code
    doc['utc_end'] = utc()
    print(json.dumps(doc, sort_keys=True, separators=(',', ':'))[:60000])
    sys.exit(code)


def refuse(why):
    doc['refused'] = why
    finish(2, 'refused')


def canonical(text):
    """A canonical unicast address, or a refusal: no wildcard, multicast, link-local, reserved or IPv4-mapped."""
    try:
        a = ipaddress.ip_address(text)
    except ValueError:
        refuse('%r is not an IP address' % text[:60])
    if str(a) != text or (a.version == 6 and a.ipv4_mapped) or a.is_unspecified or a.is_multicast or a.is_link_local \
            or (a.is_reserved and not a.is_loopback):
        refuse('%s must be a canonical unicast address (not unspecified, multicast, link-local, reserved or IPv4-mapped)' % text)
    return a


def peer(text):
    """The address an ss peer names; an IPv4-mapped IPv6 address is its IPv4 address."""
    a = ipaddress.ip_address(text.strip('[]').split('%', 1)[0])
    return a.ipv4_mapped if a.version == 6 and a.ipv4_mapped else a


addr_list = addrs_text.split(',')
if len(set(addr_list)) != len(addr_list):
    refuse('STORE_ADDRS names an address twice')
targets = sorted((canonical(a) for a in addr_list), key=lambda a: (a.version, int(a)))
by_family = {}
for a in targets:
    by_family.setdefault('ip' if a.version == 4 else 'ip6', []).append(str(a))
doc['store_addrs'] = [str(a) for a in targets]
if not 60 <= hold_s <= HOLD_MAX_S and mode == 'drop':
    refuse('HOLD_S must be 60..%d' % HOLD_MAX_S)


def rule_text(family, addrs):
    daddr = addrs[0] if len(addrs) == 1 else '{ %s }' % ', '.join(addrs)
    return 'meta skuid %d %s daddr %s tcp dport %d counter reject with tcp reset comment "%s"' % (uid, family, daddr, port, COMMENT)


# `create table` fails if the table exists, and nft -f applies the file as one
# transaction: the table is never merged into another driver's.
RULESET = ('create table %s %s\nadd chain %s %s %s { type filter hook output priority 0; policy accept; }\n' % (
    FAMILY, TABLE, FAMILY, TABLE, CHAIN) + ''.join('add rule %s %s %s %s\n' % (FAMILY, TABLE, CHAIN, rule_text(f, by_family[f]))
                                                   for f in ('ip', 'ip6') if f in by_family))


def run(argv, stdin=None, timeout=15):
    r = subprocess.run(argv, input=stdin, capture_output=True, timeout=timeout)
    return r.returncode, r.stdout.decode('utf-8', 'replace'), r.stderr.decode('utf-8', 'replace')[:300]


def listing():
    """None when the table is absent; else its parsed JSON items."""
    code, out, _ = run([NFT, '-j', 'list', 'table', FAMILY, TABLE])
    if code != 0:
        return None
    return json.loads(out).get('nftables', [])


def uid_matches(right):
    if isinstance(right, int) and not isinstance(right, bool):
        return right == uid
    if isinstance(right, str):
        if right == str(uid):
            return True
        try:
            return right == pwd.getpwuid(uid).pw_name
        except KeyError:
            return False
    return False


def rule_owned(rule):
    """The family whose addresses this rule rejects, when the rule is exactly one of this RUN's; else None."""
    if rule.get('family') != FAMILY or rule.get('table') != TABLE or rule.get('chain') != CHAIN or rule.get('comment') != COMMENT:
        return None
    expr, seen, family, nfproto = rule.get('expr'), set(), None, None
    if not isinstance(expr, list):
        return None
    for e in expr:
        if not isinstance(e, dict) or len(e) != 1:
            return None
        (kind, v), = e.items()
        if kind == 'counter' and isinstance(v, dict) and 'counter' not in seen:
            seen.add('counter')
        elif kind == 'reject' and v == {'type': 'tcp reset'} and 'reject' not in seen:
            seen.add('reject')
        elif kind == 'match' and isinstance(v, dict) and v.get('op') in ('==', 'in'):
            left, right = v.get('left'), v.get('right')
            if left == {'meta': {'key': 'skuid'}} and 'skuid' not in seen and uid_matches(right):
                seen.add('skuid')
            elif isinstance(left, dict) and left.get('payload', {}).get('field') == 'daddr' and 'daddr' not in seen:
                family = left['payload'].get('protocol')
                got = right.get('set') if isinstance(right, dict) else [right]
                if family not in by_family or not isinstance(got, list) or not all(isinstance(x, str) for x in got):
                    return None
                if sorted(got) != sorted(by_family[family]):
                    return None
                seen.add('daddr')
            elif left == {'payload': {'protocol': 'tcp', 'field': 'dport'}} and right == port and 'dport' not in seen:
                seen.add('dport')
            elif left == {'meta': {'key': 'l4proto'}} and right in (6, 'tcp') and 'l4proto' not in seen:
                seen.add('l4proto')  # the dependency nft may list for `reject with tcp reset` (tests/py/inet/reject.t)
            elif left == {'meta': {'key': 'nfproto'}} and right in ('ipv4', 'ipv6') and 'nfproto' not in seen:
                seen.add('nfproto')
                nfproto = right
            else:
                return None
        else:
            return None
    if seen - {'l4proto', 'nfproto'} != {'skuid', 'daddr', 'dport', 'counter', 'reject'}:
        return None
    if 'nfproto' in seen and nfproto != {'ip': 'ipv4', 'ip6': 'ipv6'}[family]:
        return None
    return family


def ownership(items):
    """(owned, rule handles, rejected packets) of a listed table."""
    chains = [i['chain'] for i in items if 'chain' in i]
    rules = [i['rule'] for i in items if 'rule' in i]
    families = [rule_owned(r) for r in rules]
    chain_ok = len(chains) == 1 and all(chains[0].get(k) == v for k, v in (
        ('name', CHAIN), ('type', 'filter'), ('hook', 'output'), ('prio', 0), ('policy', 'accept')))
    owned = chain_ok and None not in families and sorted(families) == sorted(by_family)
    packets = 0
    for r in rules:
        for e in r.get('expr', []):
            if isinstance(e, dict) and isinstance(e.get('counter'), dict):
                packets += int(e['counter'].get('packets') or 0)
    return owned, [r.get('handle') for r in rules], packets


def show(unit, props):
    code, out, _ = run(['systemctl', 'show', '-p', props, unit])
    got = {}
    for line in out.splitlines():
        k, sep, v = line.partition('=')
        if sep and re.fullmatch(r'[A-Za-z0-9 :._-]{0,80}', v):
            got[k] = v
    return got


def deadman_state():
    code, out, _ = run(['systemctl', 'is-active', DEADMAN + '.timer'])
    return out.strip()[:40] or 'unknown'


def status_uid(pid):
    with open('/proc/%d/status' % pid) as f:
        for line in f:
            if line.startswith('Uid:'):
                return int(line.split()[1])
    raise ValueError('no Uid line')


def in_unit(pid):
    with open('/proc/%d/cgroup' % pid) as f:
        return any(l.rstrip('\n').split(':', 2)[-1].split('/')[-1] == UNIT or ('/' + UNIT + '/') in l for l in f)


def store_connections(main_pid):
    """Established TCP connections of the node unit's MainPID to a store target, and to the store port elsewhere."""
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
            hit = peer(host) in targets
        except ValueError:
            hit = False
        if hit:
            n += 1
        else:
            elsewhere += 1
    return n, elsewhere


def read_json(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
            raise ValueError('%s is not a regular file of at most %d bytes' % (path, limit))
        raw = os.read(fd, limit + 1)
    finally:
        os.close(fd)
    v = json.loads(raw.decode('utf-8'))
    if not isinstance(v, dict):
        raise ValueError('%s is not a JSON object' % path)
    return v


def https_origin(text, what):
    """(host, port) of an https origin as the node agent dials it; a refusal for anything else."""
    if not isinstance(text, str) or not text:
        refuse('%s is empty' % what)
    u = urllib.parse.urlsplit(text[:-1] if text.endswith('/') else text)
    try:
        p = u.port or 443
    except ValueError:
        refuse('%s has an invalid port' % what)
    if u.scheme != 'https' or not u.hostname or u.username or u.password or u.path or u.query or u.fragment:
        refuse('%s is not an https origin' % what)
    if u.hostname in ('*', '0.0.0.0', '::') or '*' in u.hostname:
        refuse('%s names a wildcard host' % what)
    return u.hostname, p


def resolve(host, p, what):
    try:
        infos = GETADDRINFO(host, p, 0, socket.SOCK_STREAM)
    except (OSError, UnicodeError) as e:
        refuse('%s does not resolve (%s)' % (what, type(e).__name__))
    out = set()
    for info in infos:
        try:
            out.add(peer(info[4][0]))
        except ValueError:
            refuse('%s resolves to a non-IP address' % what)
    if not out:
        refuse('%s resolves to no address' % what)
    return out


def run_dir(create):
    d = os.path.join(STATE, run_id)
    if create:
        os.makedirs(d, 0o700, exist_ok=True)
    st = os.lstat(d)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        refuse('%s is not a private directory of this user' % d)
    return d


def record(name, content):
    fd = os.open(os.path.join(run_dir(True), name), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, (json.dumps(content, sort_keys=True) + '\n').encode())
        os.fsync(fd)
    finally:
        os.close(fd)


def recorded(name):
    try:
        return read_json(os.path.join(STATE, run_id, name), 65536)
    except FileNotFoundError:
        return None


CLAIM = {'run': run_id, 'node_uid': uid, 'endpoint': endpoint, 'store_addrs': doc['store_addrs'], 'store_port': port}


def same_claim(drop):
    return all(drop.get(k) == v for k, v in CLAIM.items())


def remove_table():
    """Delete this RUN's table if listed; True when it is verified absent."""
    try:
        items = listing()
        if items is not None:
            owned, handles, packets = ownership(items)
            if not owned:
                doc['removed'] = 'not_owned'
                return False
            doc['rejected_packets'] = packets
            code, _, _ = run([NFT, 'delete', 'table', FAMILY, TABLE])
            doc.setdefault('deletes', []).append({'exit': code, 'utc': utc()})
        gone = listing() is None
        doc['removed'] = ('verified' if items is not None else 'already_absent') if gone else 'still_present'
        if gone:
            doc['lifted_utc'] = utc()
        return gone
    except Exception as e:
        doc['removed'] = 'remove_failed %s' % type(e).__name__
        return False


def disarm():
    """Stop the dead-man timer; only after the table is verified absent."""
    doc['deadman_before_disarm'] = deadman_state()
    try:
        doc['deadman_disarm_exit'] = run(['systemctl', 'stop', DEADMAN + '.timer'])[0]
    except (OSError, subprocess.SubprocessError) as e:
        doc['deadman_disarm_exit'] = type(e).__name__  # an armed timer later deletes an absent table: harmless
    doc['deadman_after_disarm'] = deadman_state()


def deadman_ran():
    """When the dead-man service ran, from its journal (first entry), or None."""
    try:
        code, out, _ = run(['journalctl', '-q', '--no-pager', '-o', 'json', '-n', '20', '-u', DEADMAN + '.service'])
    except (OSError, subprocess.SubprocessError):
        return None
    stamps = []
    for line in out.splitlines()[:20]:
        try:
            stamps.append(int(json.loads(line).get('__REALTIME_TIMESTAMP')))
        except (ValueError, TypeError, AttributeError):
            continue
    return utc(min(stamps) / 1e6) if code == 0 and stamps else None


# ---------- remove: the lift (repeatable) ----------
if mode == 'remove':
    try:
        drop, first = recorded('f6-drop.json'), recorded('f6-remove.json')
    except Exception as e:
        refuse('an F-6 record of this RUN is unreadable (%s)' % type(e).__name__)
    if drop is None:
        refuse('no F-6 drop recorded for this RUN')
    if not same_claim(drop):
        refuse('the recorded drop names another UID, endpoint, address or port')
    doc['deadman'] = drop.get('deadman')
    if dry:
        items = listing()
        doc['table_listed'] = items is not None
        if items is not None:
            doc['table_owned'], doc['rule_handles'], doc['rejected_packets'] = ownership(items)
        doc['deadman_state'] = deadman_state()
        doc['first_lift'] = first
        doc['plan'] = 'delete the table if listed and owned, verify it absent, stop %s.timer' % DEADMAN
        finish(0, 'dry_run')
    if not remove_table():
        if doc.get('removed') == 'not_owned':
            refuse('the table inet agents_cloud_drill is not this RUN\'s partition; left in place')
        finish(4, 'remove_FAILED')
    disarm()
    doc['deadman_ran_utc'] = deadman_ran()
    if first is not None:
        doc['first_lift'] = first
        finish(0, 'already_removed')
    lift = {'run': run_id, 'how': doc['removed'], 'lifted_utc': doc.get('lifted_utc'), 'rejected_packets': doc.get('rejected_packets'),
            'deadman_ran_utc': doc['deadman_ran_utc'], 'drop_utc': drop.get('utc')}
    try:
        record('f6-remove.json', lift)
    except FileExistsError:
        doc['first_lift'] = recorded('f6-remove.json')
        finish(0, 'already_removed')
    doc['lift'] = lift
    finish(0, 'removed')

# ---------- drop: checks, nothing written ----------
try:
    unit = show(UNIT, 'MainPID,ActiveState,SubState,NRestarts')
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
    node = read_json(NODE_CONFIG, 65536)
    backend_path = node.get('publication_backend_file')
    if not isinstance(backend_path, str) or not backend_path.startswith(CREDENTIALS + '/') or '/..' in backend_path \
            or os.path.dirname(backend_path) != CREDENTIALS:
        refuse('the node configuration names no publication backend file in its credential directory')
    backend = read_json(backend_path, 16384)
    dest = backend.get('destination')
    node_endpoint = dest.get('endpoint') if isinstance(dest, dict) else None
    store_host, store_port = https_origin(node_endpoint, 'the node publication endpoint')
    if (node_endpoint[:-1] if node_endpoint.endswith('/') else node_endpoint) != endpoint:
        refuse('ENDPOINT is not the running node publication endpoint')
    if store_port != port:
        refuse('the node publication endpoint port is not the ENDPOINT port')
    resolved = resolve(store_host, port, 'the store host')
    doc['store_resolved'] = sorted(str(a) for a in resolved)
    if resolved != set(targets):
        refuse('STORE_ADDRS must be exactly the addresses the store host resolves to (%s)' % ','.join(doc['store_resolved']))
    cp_host, cp_port = https_origin(node.get('server_url'), 'the node server_url')
    cp = resolve(cp_host, cp_port, 'the control plane host')
    doc['cp'] = {'port': cp_port, 'addrs': sorted(str(a) for a in cp)}
    if cp_port == port and cp & set(targets):
        refuse('a store target is the control plane address and port: the partition would cut the CP path')
    for a in cp:
        if a.is_unspecified:
            refuse('the control plane resolves to a wildcard address')
    prior = recorded('f6-drop.json')
    items = listing()
    if prior is not None:
        if not same_claim(prior):
            refuse('an F-6 drop with other values is recorded for this RUN')
        if recorded('f6-remove.json') is not None:
            refuse('this RUN\'s partition was lifted; a RUN is never re-applied (use a new RUN)')
        owned = ownership(items) if items is not None else (False, [], 0)
        if items is None or not owned[0]:
            refuse('this RUN\'s drop is recorded but its table is %s; MODE=remove records the lift, then use a new RUN'
                   % ('absent' if items is None else 'not this RUN\'s'))
        doc['deadman'], doc['deadman_state'] = prior.get('deadman'), deadman_state()
        doc['rule_handles'], doc['rejected_packets'] = owned[1], owned[2]
        if doc['deadman_state'] != 'active':
            finish(4, 'deadman_MISSING')  # held without its safety net: MODE=remove now
        finish(0, 'already_held')
    if items is not None:
        refuse('the table inet agents_cloud_drill already exists (another driver\'s rule)')
    code, out, _ = run(['systemctl', 'list-units', '--all', '--plain', '--no-legend', '--no-pager', 'agents-cloud-drill-*'])
    loaded = sorted({l.split()[0] for l in out.splitlines() if l.strip()})
    if code != 0 or loaded:
        refuse('another agents-cloud-drill unit is loaded (%s)' % ','.join(loaded)[:200] if loaded else 'systemctl list-units failed')
    doc['store_connections_before'], doc['store_connections_elsewhere_before'] = store_connections(main)
except (OSError, ValueError, subprocess.SubprocessError) as e:
    refuse('a pre-check failed: %s %s' % (type(e).__name__, str(e)[:120]))

DEADMAN_ARGV = ['systemd-run', '--unit=' + DEADMAN, '--collect', '--quiet', '--on-active=%ds' % hold_s,
                '--timer-property=AccuracySec=1s', NFT, 'delete', 'table', FAMILY, TABLE]
if dry:
    doc['plan'] = {'ruleset': RULESET, 'deadman': ' '.join(DEADMAN_ARGV), 'hold_s': hold_s,
                   'claim': os.path.join(STATE, run_id, 'f6-drop.json')}
    finish(0, 'dry_run')
armed_at = time.time()
doc['deadman'] = {'unit': DEADMAN + '.timer', 'after_s': hold_s, 'due_utc': utc(armed_at + hold_s)}
try:
    record('f6-drop.json', dict(CLAIM, utc=doc['utc_start'], hold_s=hold_s, deadman=doc['deadman']))
except FileExistsError:
    refuse('an F-6 drop is already recorded for this RUN')

# ---------- the dead-man timer: the hard end of the hold ----------
try:
    code, _, err = run(DEADMAN_ARGV)
except (OSError, subprocess.SubprocessError) as e:
    code, err = None, type(e).__name__
doc['deadman']['arm_exit'] = code
if code != 0:
    doc['deadman']['error'] = err[:200]
    finish(4, 'deadman_FAILED')

# ---------- the one table ----------
try:
    code, _, err = run([NFT, '-f', '-'], stdin=RULESET.encode())
    doc['added'] = {'exit': code, 'utc': utc()}
    items = listing()
    owned = ownership(items) if items is not None else (False, [], 0)
    if code != 0 or not owned[0]:
        doc['add'] = 'add_failed'
        if code != 0:
            doc['add_error'] = err[:200]
        if items is not None and (owned[0] or code == 0):
            # this run created it (create table succeeded, or the rules are this RUN's): delete it
            doc.setdefault('deletes', []).append({'exit': run([NFT, 'delete', 'table', FAMILY, TABLE])[0], 'utc': utc()})
            items = listing()
        if items is None or not ownership(items)[0]:
            doc['removed'] = 'verified' if items is None else 'not_owned'
            disarm()  # never leave a timer that would delete a table this run does not own
        else:
            doc['removed'] = 'still_present'
        finish(4, 'add_FAILED')
    doc['rule_handles'] = owned[1]
    held = {'run': run_id, 'utc': doc['added']['utc'], 'rule_handles': owned[1], 'store_addrs': doc['store_addrs'], 'store_port': port,
            'deadman_due_utc': doc['deadman']['due_utc']}
    record('f6-held.json', held)
    t0, samples = time.monotonic(), []
    while True:
        u = show(UNIT, 'MainPID,ActiveState,NRestarts')
        conns, elsewhere = store_connections(u.get('MainPID', '0'))
        items = listing()
        samples.append({'t_s': round(time.monotonic() - t0, 1), 'store_connections': conns, 'store_connections_elsewhere': elsewhere,
                        'rejected_packets': ownership(items)[2] if items is not None else None,
                        'node_state': u.get('ActiveState'), 'node_restarts': u.get('NRestarts')})
        if conns == 0 or time.monotonic() - t0 >= SETTLE_S:
            break
        time.sleep(SAMPLE_S)
    doc['samples'] = samples[:20]
    doc['store_connections_after'] = samples[-1]['store_connections']
    doc['table_listed_after'] = samples[-1]['rejected_packets'] is not None
except Exception as e:
    doc['outcome'] = 'add_error %s' % type(e).__name__
    finish(4, 'add_FAILED')
if not doc['table_listed_after']:
    finish(4, 'table_GONE')
finish(0, 'held')
PY
