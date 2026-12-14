# lab02 QGA payload (read-only): the LW6 host reads of one or two persistent
# network claims (docs/runbooks/lw6-hostile-guest-network.md, "Host reads",
# gap G2). Prepend:
#   IDS=<32 hex>[,<32 hex>]   the claim IDs (ID1, ID2): the operation IDs whose
#        namespaces ac-persistent-<ID> the machines' starts created
#
# It runs exactly the runbook's reads, as root, each with a 10 s timeout, and
# prints ONE JSON document:
# - host: uname -r, nft --version, gc_thresh1..3 of /proc/sys/net/ipv4/neigh/default,
#   the host nf_conntrack_count and nf_conntrack_max;
# - listing: `ip -j netns list` (the ac-persistent-/ac-qualification- names, the
#   rest counted only), the host's acpo*/acpi* veth links (`ip -j link show`),
#   and the claim file names under <workspace>/persistent-network (the workspace
#   is the installed smoke profile's `workspace`);
# - per ID: the claim's slot, namespace, limits and policy digests (from
#   <ID>.active.json, with intent-only records diagnostic at most); the named counters and the
#   anonymous rule counters of `nft -j list table inet T` in the VM namespace,
#   of `nft -j list table arp T` there (#705: arp_spoof_drops,
#   arp_malformed_drops) and of `nft -j list table inet T` in the host
#   namespace, each with SHA-256 of the rules and full table (handles and counts
#   removed, so a changed rule shows and a moving counter does not); the
#   `nft -a list chain inet T ingress_guard` lines (anonymous fragment and
#   option counters); the neighbour tables (`ip -n NS [-6] -j neigh show dev
#   tap0` and of the whole namespace, with entry counts); tap0's link (its
#   address is the gateway MAC); tap0's IPv6 addresses and the namespace's IPv6
#   routes; the namespace's nf_conntrack_count;
# - observation: "complete", or "refused" with the reasons (a requested
#   namespace or table is missing or a read failed); then the payload exits 3.
# It never runs `nft` with anything but `list`, never writes a file, a table, a
# namespace or a sysctl, and starts no probe. Output is bounded (64 entries per
# list, 300 characters per string, 96 KiB in all).
set -u
refuse() { echo "refused: $*"; exit 2; }
[[ ${IDS-} =~ ^[0-9a-f]{32}(,[0-9a-f]{32})?$ ]] || refuse 'IDS must be prepended as one or two 32-hex claim IDs, comma-separated'
[ "${IDS%%,*}" != "${IDS#*,}" ] || [[ $IDS != *,* ]] || refuse 'IDS names the same claim twice'
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr '[:upper:]' '[:lower:]' < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
python3 -I - "$IDS" /etc/agents-cloud-services/smoke-profile.json <<'PY'
import hashlib, json, os, re, stat, subprocess, sys, time

ids, profile_path = sys.argv[1].split(','), sys.argv[2]
NFT = '/usr/sbin/nft'
TIMEOUT_S = 10
LIST_MAX, STR_MAX, OUT_MAX = 64, 300, 96 * 1024
HOST_INET = {'private_drops', 'host_drops', 'other_drops', 'ip_spoof_drops', 'mac_spoof_drops', 'ipv6_drops'}
VM_INET = HOST_INET | {'mac_spoof_ipv4_drops', 'egress_rate_drops', 'egress_packet_drops', 'conn_rate_drops',
                       'conn_limit_drops', 'ingress_rate_drops'}
VM_ARP = {'arp_spoof_drops', 'arp_malformed_drops'}
LIMIT_KEY = re.compile(r'[a-z0-9_]{1,48}')
HEX64 = re.compile(r'[0-9a-f]{64}')
problems = []


def clean(s):
    s = ''.join(c if ' ' <= c <= '~' else '?' for c in str(s))
    return s if len(s) <= STR_MAX else s[:STR_MAX] + '...(+%d)' % (len(s) - STR_MAX)


def run(argv, label):
    """stdout text, or None (the failure is recorded)."""
    try:
        r = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=TIMEOUT_S)
    except Exception as e:
        problems.append('%s: %s' % (label, type(e).__name__))
        return None
    if r.returncode != 0:
        problems.append('%s: exit %d %s' % (label, r.returncode, clean(r.stderr.decode('utf-8', 'replace').strip()[:160])))
        return None
    if len(r.stdout) > 4 << 20:
        problems.append('%s: output over 4 MiB' % label)
        return None
    return r.stdout.decode('utf-8', 'replace')


def run_json(argv, label):
    out = run(argv, label)
    if out is None:
        return None
    try:
        return json.loads(out) if out.strip() else []
    except ValueError:
        problems.append('%s: not JSON' % label)
        return None


def read_small(path, label):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            return os.read(fd, 4096).decode('utf-8', 'replace').strip()
        finally:
            os.close(fd)
    except OSError as e:
        problems.append('%s: %s' % (label, type(e).__name__))
        return None


def capped(items):
    items = list(items)
    return {'count': len(items), 'items': items[:LIST_MAX], 'truncated': len(items) > LIST_MAX}


def without_counters(node):
    if isinstance(node, dict):
        return {k: without_counters(v) for k, v in sorted(node.items()) if k not in ('packets', 'bytes', 'handle')}
    if isinstance(node, list):
        return [without_counters(v) for v in node]
    return node


def digest(items, go_json=True):
    raw = json.dumps(items, sort_keys=True, separators=(',', ':'), ensure_ascii=not go_json)
    if go_json:
        # encoding/json escapes HTML even inside nft operators such as "&".
        for char in ('&', '<', '>', '\u2028', '\u2029'):
            raw = raw.replace(char, '\\u%04x' % ord(char))
    return hashlib.sha256(raw.encode()).hexdigest()


def nft_summary(doc, label, family, table, expected, policy):
    def invalid(reason):
        problems.append('%s: %s' % (label, reason))
        return None

    def valid_counts(c):
        return all(type(c.get(k)) is int and 0 <= c[k] < 1 << 64 for k in ('packets', 'bytes'))

    if not isinstance(doc, dict) or not isinstance(doc.get('nftables'), list):
        return invalid('no nftables list')
    named, anonymous, rules, chains, objects = {}, [], [], [], []
    seen_table = False
    for item in doc['nftables']:
        if not isinstance(item, dict) or len(item) != 1:
            return invalid('malformed nftables object')
        kind, obj = next(iter(item.items()))
        if kind == 'metainfo':
            continue
        if not isinstance(obj, dict) or obj.get('family') != family or obj.get('name' if kind == 'table' else 'table') != table:
            return invalid('unexpected table identity')
        objects.append(without_counters(item))
        if kind == 'table':
            if seen_table:
                return invalid('duplicate table')
            seen_table = True
        elif kind == 'counter':
            name = obj.get('name')
            if not isinstance(name, str) or name in named or not valid_counts(obj):
                return invalid('invalid or duplicate named counter')
            named[name] = {'packets': obj['packets'], 'bytes': obj['bytes']}
        elif kind == 'chain':
            chains.append(clean(obj.get('name')))
        elif kind == 'rule':
            expr = obj.get('expr')
            if not isinstance(expr, list) or not expr or not all(isinstance(e, dict) for e in expr):
                return invalid('malformed rule')
            rules.append(without_counters(obj))
            for e in expr:
                if isinstance(e.get('counter'), dict):
                    if not valid_counts(e['counter']) or obj.get('chain') != 'ingress_guard':
                        return invalid('invalid anonymous counter')
                    rest = [x for x in expr if 'counter' not in x]
                    anonymous.append({'chain': obj['chain'], 'handle': obj.get('handle'),
                                      'packets': e['counter']['packets'], 'bytes': e['counter']['bytes'],
                                      'match': clean(json.dumps(rest, sort_keys=True, separators=(',', ':')))})
    if not seen_table or not rules or not chains:
        return invalid('incomplete table')
    if named.keys() != expected or len(anonymous) != (2 if family == 'inet' else 0):
        return invalid('unexpected counter inventory')
    policy.extend(objects)
    return {'named': named, 'named_unlisted': [], 'anonymous': capped(anonymous), 'chains': capped(chains),
            'rules': len(rules), 'rules_sha256': digest(rules, go_json=False), 'table_sha256': digest(objects)}


def neigh(entries):
    out = []
    for e in entries if isinstance(entries, list) else []:
        if isinstance(e, dict):
            out.append({'dst': clean(e.get('dst')), 'dev': clean(e.get('dev', '')), 'lladdr': clean(e.get('lladdr', '')),
                        'state': [clean(s) for s in (e.get('state') or [])][:4]})
    return capped(out)


def claim(ws, cid):
    if ws is None:
        return None
    for suffix in ('.active.json', '.intent.json'):
        path = os.path.join(ws, 'persistent-network', cid + suffix)
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            continue
        except OSError as e:
            problems.append('claim %s%s: %s' % (cid, suffix, type(e).__name__))
            return None
        try:
            raw = os.read(fd, 1 << 16)
        finally:
            os.close(fd)
        try:
            c = json.loads(raw.decode('utf-8'))
        except ValueError:
            problems.append('claim %s%s: not JSON' % (cid, suffix))
            return None
        if not isinstance(c, dict):
            problems.append('claim %s%s: not an object' % (cid, suffix))
            return None
        if (suffix != '.active.json' or c.get('id') != cid or c.get('namespace') != 'ac-persistent-' + cid
                or type(c.get('slot')) is not int or not 1 <= c['slot'] <= 32):
            problems.append('claim %s: missing or mismatched active identity' % cid)
        limits = c.get('limits') if isinstance(c.get('limits'), dict) else {}
        return {'file': cid + suffix, 'sha256': hashlib.sha256(raw).hexdigest(),
                'id_matches': c.get('id') == cid, 'slot': c.get('slot') if isinstance(c.get('slot'), int) else None,
                'namespace': clean(c.get('namespace')),
                'limits': {k: v for k, v in sorted(limits.items()) if LIMIT_KEY.fullmatch(k) and isinstance(v, int)},
                'namespace_policy_sha256': c.get('namespace_policy_sha256') if HEX64.fullmatch(str(c.get('namespace_policy_sha256'))) else None,
                'host_policy_sha256': c.get('host_policy_sha256') if HEX64.fullmatch(str(c.get('host_policy_sha256'))) else None,
                'tap_mac': clean(c.get('tap_mac', ''))}
    problems.append('claim %s: no .active.json or .intent.json' % cid)
    return None


doc = {'payload': 'lw6-net-observe', 'version': 1, 'utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), 'ids': ids}
doc['boot_id'] = read_small('/proc/sys/kernel/random/boot_id', 'boot_id')
host = {}
host['uname_r'] = clean((run(['uname', '-r'], 'uname -r') or '').strip())
host['nft_version'] = clean((run([NFT, '--version'], 'nft --version') or '').strip())
for n in (1, 2, 3):
    host['gc_thresh%d' % n] = read_small('/proc/sys/net/ipv4/neigh/default/gc_thresh%d' % n, 'gc_thresh%d' % n)
host['nf_conntrack_count'] = read_small('/proc/sys/net/netfilter/nf_conntrack_count', 'host nf_conntrack_count')
host['nf_conntrack_max'] = read_small('/proc/sys/net/netfilter/nf_conntrack_max', 'host nf_conntrack_max')
doc['host'] = host

listing = {}
netns = run_json(['ip', '-j', 'netns', 'list'], 'ip netns list')
names = [clean(n.get('name')) for n in netns if isinstance(n, dict)] if isinstance(netns, list) else []
ours = sorted(n for n in names if re.fullmatch(r'ac-(persistent|qualification)-[0-9a-f]{32}', n))
listing['netns'] = capped(ours)
listing['netns_other'] = len(names) - len(ours)
links = run_json(['ip', '-j', 'link', 'show'], 'ip link show')
veth = []
for l in links if isinstance(links, list) else []:
    if isinstance(l, dict) and re.fullmatch(r'acp[oi][0-9a-f]{10}', str(l.get('ifname'))):
        veth.append({'ifname': l['ifname'], 'ifindex': l.get('ifindex'), 'operstate': clean(l.get('operstate', '')),
                     'link_netnsid': l.get('link_netnsid'), 'address': clean(l.get('address', ''))})
listing['veth'] = capped(sorted(veth, key=lambda v: v['ifname']))
ws = None
try:
    with open(profile_path, 'rb') as f:
        w = json.loads(f.read(1 << 20).decode('utf-8')).get('workspace')
    if isinstance(w, str) and w.startswith('/') and os.path.normpath(w) == w and w != '/':
        ws = w
    else:
        problems.append('smoke profile: workspace invalid')
except Exception as e:
    problems.append('smoke profile: %s' % type(e).__name__)
listing['workspace'] = ws
claims = None
if ws is not None:
    try:
        d = os.path.join(ws, 'persistent-network')
        if not stat.S_ISDIR(os.lstat(d).st_mode):
            raise NotADirectoryError()
        claims = sorted(n for n in os.listdir(d) if re.fullmatch(r'[0-9a-f]{32}(\.[a-z-]{1,32})?\.json', n))
    except OSError as e:
        problems.append('claim directory: %s' % type(e).__name__)
listing['claim_files'] = capped(claims or [])
doc['listing'] = listing

doc['claims'] = []
for cid in ids:
    ns, table = 'ac-persistent-' + cid, 'acpn_' + cid[:12]
    c = {'id': cid, 'namespace': ns, 'table': table, 'namespace_present': ns in ours, 'claim': claim(ws, cid)}
    if not c['namespace_present']:
        problems.append('%s: namespace absent' % ns)
        doc['claims'].append(c)
        continue
    inns = ['ip', 'netns', 'exec', ns]
    # Match PersistentNetwork.policyDigest: inet first, then the namespace ARP guard.
    vm, outer = [], []
    for key, prefix, family, expected, policy in (
            ('vm_inet', inns, 'inet', VM_INET, vm), ('vm_arp', inns, 'arp', VM_ARP, vm),
            ('host_inet', [], 'inet', HOST_INET, outer)):
        label = ns + ' ' + family if prefix else 'host inet ' + table
        table_doc = run_json(prefix + [NFT, '-j', 'list', 'table', family, table], label)
        c[key] = nft_summary(table_doc, label, family, table, expected, policy)
    if c['claim'] and c['vm_inet'] and c['vm_arp'] and c['host_inet']:
        for field, objects in (('namespace_policy_sha256', vm), ('host_policy_sha256', outer)):
            if c['claim'][field] != digest(objects):
                problems.append('%s: %s mismatch' % (ns, field))
    guard = run(inns + [NFT, '-a', 'list', 'chain', 'inet', table, 'ingress_guard'], '%s ingress_guard' % ns)
    c['ingress_guard'] = capped(clean(l.strip()) for l in (guard or '').splitlines() if l.strip())
    c['neigh_tap0_v4'] = neigh(run_json(['ip', '-n', ns, '-j', 'neigh', 'show', 'dev', 'tap0'], '%s neigh tap0' % ns))
    c['neigh_tap0_v6'] = neigh(run_json(['ip', '-n', ns, '-6', '-j', 'neigh', 'show', 'dev', 'tap0'], '%s neigh6 tap0' % ns))
    c['neigh_all_v4'] = neigh(run_json(['ip', '-n', ns, '-j', 'neigh', 'show'], '%s neigh' % ns))
    c['neigh_all_v6'] = neigh(run_json(['ip', '-n', ns, '-6', '-j', 'neigh', 'show'], '%s neigh6' % ns))
    tap = run_json(['ip', '-n', ns, '-j', 'link', 'show', 'dev', 'tap0'], '%s link tap0' % ns)
    t = tap[0] if isinstance(tap, list) and len(tap) == 1 and isinstance(tap[0], dict) else {}
    c['tap0'] = {'gateway_mac': clean(t.get('address', '')), 'ifindex': t.get('ifindex'), 'mtu': t.get('mtu'),
                 'operstate': clean(t.get('operstate', ''))}
    addrs = run_json(['ip', '-n', ns, '-6', '-j', 'addr', 'show', 'dev', 'tap0'], '%s addr6 tap0' % ns)
    c['tap0_ipv6'] = capped({'local': clean(a.get('local')), 'prefixlen': a.get('prefixlen'), 'scope': clean(a.get('scope', ''))}
                            for i in (addrs if isinstance(addrs, list) else []) if isinstance(i, dict)
                            for a in (i.get('addr_info') or []) if isinstance(a, dict))
    routes = run_json(['ip', '-n', ns, '-6', '-j', 'route', 'show'], '%s route6' % ns)
    c['ipv6_routes'] = capped({'dst': clean(r.get('dst')), 'dev': clean(r.get('dev', '')), 'protocol': clean(r.get('protocol', '')),
                               'metric': r.get('metric')} for r in (routes if isinstance(routes, list) else []) if isinstance(r, dict))
    count = run(inns + ['cat', '/proc/sys/net/netfilter/nf_conntrack_count'], '%s nf_conntrack_count' % ns)
    c['nf_conntrack_count'] = clean(count.strip()) if count is not None else None
    doc['claims'].append(c)

doc['problems'] = capped(clean(p) for p in problems)
doc['observation'] = 'refused' if problems else 'complete'
out = json.dumps(doc, sort_keys=True, separators=(',', ':'))
if len(out) > OUT_MAX:
    for c in doc['claims']:
        for k in ('neigh_all_v4', 'neigh_all_v6', 'ingress_guard'):
            if isinstance(c.get(k), dict):
                c[k]['items'], c[k]['truncated'] = [], True
    doc['output_reduced'] = True
    out = json.dumps(doc, sort_keys=True, separators=(',', ':'))
if len(out) > OUT_MAX:
    problems.append('output over %d bytes' % OUT_MAX)
    out = json.dumps({'payload': doc['payload'], 'version': 1, 'utc': doc['utc'], 'ids': ids, 'observation': 'refused',
                      'problems': capped(clean(p) for p in problems)}, sort_keys=True, separators=(',', ':'))
print(out)
sys.exit(3 if problems else 0)
PY
