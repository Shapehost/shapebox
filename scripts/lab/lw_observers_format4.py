"""Offline derivation of three read-only lab02 observers. Print digests only."""

import hashlib
from pathlib import Path
import sys

LAB = Path(__file__).resolve().parent
sys.path.insert(0, str(LAB))
from review_format4_payloads import ROOT, service_names  # noqa: E402

OPS = 'lw4-ops10-observe.sh'
NET = 'lw6-net-observe.sh'
MEM = 'lw7-observe.sh'
SOURCES = {
    OPS: '6eaebdd48ee7d4034e32b83fe6fbd34c3add2b7a7db6b8806927d74b1fa58054',
    NET: 'e0c103e28a6b356b5557deb63deafc78e35e39fe9320933aff89d869373b0479',
    MEM: '7458610232a90624424c68b0cfab3fcb3cc8dff6aba25cdcd2e53838178147bb',
}
HELPER = 'shapebox-helper.service'
NODE = 'shapebox-node.service'
CONFIG = '/etc/shapebox-services'


def derive(name, source):
    if name not in SOURCES or hashlib.sha256(source).hexdigest() != SOURCES[name]:
        raise ValueError('unreviewed observer')
    old = {now: before for before, now in service_names(ROOT).items()}
    text = source.decode('utf-8')

    def replace(before, after, count=1):
        nonlocal text
        if text.count(before) != count:
            raise ValueError('unexpected observer layout')
        text = text.replace(before, after)

    if name == OPS:
        replace(old[HELPER], HELPER, 2)
        replace('    filesystems.append((name, path))', """    if any(key == name for key, _ in filesystems):
        print('refused: duplicate filesystem label')
        sys.exit(2)
    filesystems.append((name, path))""")
        # Keep both scrapes on the literal loopback origin, including on 3xx.
        replace('    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))',
                '''    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args):
            return None
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())''')
        replace('    h2 = host()', """    h2 = host()
    if h1['helper_pid'] != h2['helper_pid']:
        raise OSError('helper changed between samples')""")
        # Prometheus permits NaN and infinities. Preserve unknown readings as
        # JSON null and never let positive infinity satisfy a positive gauge.
        replace("""        try:
            out[m.group(1) + (m.group(2) or '')] = float(m.group(3))
        except ValueError:
            continue""", """        series = m.group(1) + (m.group(2) or '')
        if series in out:
            raise ValueError('duplicate metric')
        value = float(m.group(3))
        out[series] = value if math.isfinite(value) else None""")
        replace('        if x is None:', '        if series not in b:')
        replace('        elif math.isnan(x):', '        elif x is None:')
        replace('json.dumps(doc, sort_keys=True', 'json.dumps(doc, allow_nan=False, sort_keys=True')
    elif name == NET:
        replace(old[CONFIG], CONFIG)
        replace('import hashlib, json, os', 'import hashlib, ipaddress, json, os')
        replace('def run_json(argv, label):', """def check_ip_rows(argv, rows):
    if 'neigh' in argv:
        for row in rows:
            address = row.get('dst')
            if not isinstance(address, str):
                raise ValueError('missing neighbour address')
            parsed = ipaddress.ip_address(address)
            if (('-6' in argv and parsed.version != 6)
                    or ('dev' in argv and row.get('dev', 'tap0') != 'tap0')
                    or not isinstance(row.get('state', []), list)):
                raise ValueError('invalid neighbour')
    if 'addr' in argv and rows:
        if len(rows) != 1 or rows[0].get('ifname') != 'tap0' or not isinstance(rows[0].get('addr_info'), list):
            raise ValueError('invalid address interface')
        for row in rows[0]['addr_info']:
            if (not isinstance(row, dict) or row.get('family') != 'inet6'
                    or not isinstance(row.get('local'), str) or ipaddress.ip_address(row['local']).version != 6
                    or type(row.get('prefixlen')) is not int or not 0 <= row['prefixlen'] <= 128):
                raise ValueError('invalid IPv6 address')


def run_json(argv, label):""")
        replace("doc['host'] = host", """def conntrack(value, label):
    if value is None or not re.fullmatch(r'[0-9]{1,10}', value) or int(value) >= 1 << 32:
        problems.append(label + ': invalid conntrack reading')
        return None
    return value


for key in ('nf_conntrack_count', 'nf_conntrack_max'):
    host[key] = conntrack(host[key], key)
doc['host'] = host""")
        replace('clean(count.strip()) if count is not None else None',
                'conntrack(count.strip(), ns) if count is not None else None')
        # Empty lists can be valid. Missing output or an object instead of
        # an ip list cannot establish absence. nft has its own schema.
        replace('        return json.loads(out) if out.strip() else []', """        data = json.loads(out)
        if argv[0] == 'ip' and argv[1] != 'netns':
            if not isinstance(data, list) or not all(isinstance(item, dict) for item in data):
                raise ValueError('invalid ip list')
            if 'route' in argv and not all(isinstance(item.get('dst'), str) and item['dst'] for item in data):
                raise ValueError('invalid route')
            check_ip_rows(argv, data)
        return data""")
        # Ordinary starts pin only the outer link. Restore claims additionally
        # record the TAP pair. See network_pool_linux.go and runtimeprofile/network.go.
        replace("LIMIT_KEY = re.compile(r'[a-z0-9_]{1,48}')", '''LIMITS = {
    'egress_kbps': (1000, 10000000), 'ingress_kbps': (1000, 10000000),
    'egress_packets_per_second': (100, 1000000), 'new_connections_per_second': (1, 10000),
    'max_connections': (16, 65536),
}''')
        replace('def claim(ws, cid):', '''def unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError('duplicate claim field')
    return fields


def claim(ws, cid):''')
        replace("c = json.loads(raw.decode('utf-8'))", "c = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_fields)")
        replace("        return {'file': cid + suffix", '''        if (limits.keys() != LIMITS.keys() or
                any(type(limits[k]) is not int or not lo <= limits[k] <= hi for k, (lo, hi) in LIMITS.items())):
            problems.append('claim %s: invalid effective limits' % cid)
            limits = {}
        index = c.get('host_ifindex')
        outer = [v['ifindex'] for v in veth if v['ifname'] == 'acpo' + cid[:10]]
        if (type(c.get('version')) is not int or c['version'] != 1 or type(index) is not int or index < 1
                or len(outer) != 1 or type(outer[0]) is not int or outer[0] != index
                or sum(v['ifindex'] == index for v in veth) != 1):
            problems.append('claim %s: invalid version or host link' % cid)
        if 'tap_ifindex' in c or 'tap_mac' in c:
            if (type(c.get('tap_ifindex')) is not int or c['tap_ifindex'] < 1 or
                    not isinstance(c.get('tap_mac'), str) or not c['tap_mac']):
                problems.append('claim %s: incomplete tap identity' % cid)
        return {'file': cid + suffix, 'tap_ifindex': c.get('tap_ifindex') if type(c.get('tap_ifindex')) is int else None''')
        replace("{k: v for k, v in sorted(limits.items()) if LIMIT_KEY.fullmatch(k) and isinstance(v, int)}", 'limits')
        replace("doc['claims'] = []", '''slots, links = set(), set()
doc['claims'] = []''')
        replace("    if not c['namespace_present']:", '''    if c['claim']:
        slot = c['claim']['slot']
        if slot in slots or cid[:10] in links:
            problems.append('%s: duplicate claim slot or link' % ns)
        slots.add(slot)
        links.add(cid[:10])
    if not c['namespace_present']:''')
        replace("    c['tap0'] = {", """    if (t.get('ifname') != 'tap0' or type(t.get('ifindex')) is not int or t['ifindex'] <= 0
            or not re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}', str(t.get('address', '')), re.I)):
        problems.append(ns + ': missing or invalid tap0')
    elif c['claim'] and c['claim']['tap_mac'] and (c['claim']['tap_mac'].lower() != t['address'].lower()
                                                  or c['claim']['tap_ifindex'] != t['ifindex']):
        problems.append(ns + ': tap0 identity mismatch')
    c['tap0'] = {""")
        # Refuse a link back to a profile from another installation.
        replace("    with open(profile_path, 'rb') as f:",
                """    fd = os.open(profile_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= 1 << 20:
            raise ValueError('invalid profile')""")
        # Bound reads on the opened descriptor. A prefix cannot attest a claim.
        replace('os.open(path, os.O_RDONLY | os.O_NOFOLLOW)',
                'os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)')
        replace('            raw = os.read(fd, 1 << 16)', """            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= 1 << 16:
                raise ValueError('invalid claim')
            raw = os.read(fd, (1 << 16) + 1)
            if len(raw) != info.st_size:
                raise ValueError('incomplete claim')
        except (OSError, ValueError) as e:
            problems.append('claim %s%s: %s' % (cid, suffix, type(e).__name__))
            return None""")
    elif name == MEM:
        replace(old[HELPER], HELPER, 3)
        replace(old[NODE], NODE)
        replace("    doc['boot_id'] = read('/proc/sys/kernel/random/boot_id').strip()", """    doc['boot_id'] = read('/proc/sys/kernel/random/boot_id').strip()
    if not re.fullmatch(r'[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}', doc['boot_id']):
        problems.append('invalid boot_id')
        doc['boot_id'] = None""")
        # A failed or restarting service is observable. A missing unit is not.
        replace('def show(unit, props):', """def show(unit, props):
    props = ('LoadState',) + props""")
        replace('    return got', """    if got.get('LoadState') != 'loaded' or any(not got.get(k) for k in props):
        problems.append('incomplete unit observation: ' + unit)
    return got""")
        # A single read can stop at an internal procfs buffer boundary.
        replace("        return os.read(fd, limit).decode('utf-8', 'replace')", """        with os.fdopen(fd, 'rb', closefd=False) as stream:
            raw = stream.read(limit + 1)
        if len(raw) > limit:
            raise OSError('reading exceeds limit')
        return raw.decode('utf-8', 'replace')""")
        replace("    return v if re.fullmatch(r'max|[0-9]{1,20}', v) else clean(v)",
                """    if not re.fullmatch(r'[0-9]{1,20}', v) and not (v == 'max' and path.endswith('.max')):
        problems.append(label + ': invalid value')
        return None
    return v""")
        # Require the counters used by the drill. A missing reading is
        # neither a zero count nor evidence that a cgroup survived.
        replace('            out[k] = int(v)\n    return out', """            if k in out:
                problems.append(label + ': duplicate counter')
                return None
            out[k] = int(v)
    required = keys if keys is not None else ('oom', 'oom_kill')
    if not all(k in out for k in required):
        problems.append(label + ': missing counter')
        return None
    return out""")
        # A header alone means no swap. An empty or partial read does not.
        replace("""    for line in read('/proc/swaps').splitlines()[1:]:
        p = line.split()
        if len(p) >= 4:
            swaps.append""", """    raw = read('/proc/swaps')
    lines = raw.splitlines()
    if (not raw.endswith('\\n') or
            lines[0].split() != ['Filename', 'Type', 'Size', 'Used', 'Priority']):
        raise ValueError('invalid swap header')
    for line in lines[1:]:
        p = line.split()
        if (len(p) != 5 or p[1] not in ('file', 'partition') or not p[2].isdigit()
                or not p[3].isdigit() or not re.fullmatch(r'-?[0-9]+', p[4])):
            raise ValueError('invalid swap row')
        swaps.append""")
        replace('    swaps_ok = True\nexcept OSError as e:', '    swaps_ok = True\nexcept (OSError, ValueError) as e:')
        # Avoid buffering unbounded journals during a memory-pressure drill.
        # Apply one deadline to the pipe reads and child exit, and reap only
        # the observer's own command on overflow or timeout.
        replace('        r = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=TIMEOUT_S)',
                """        import select
        limit = 8 << 20
        data = bytearray()
        deadline = time.monotonic() + TIMEOUT_S
        with subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL) as r:
            try:
                while True:
                    left = deadline - time.monotonic()
                    if left <= 0 or not select.select([r.stdout], [], [], left)[0]:
                        raise TimeoutError()
                    chunk = os.read(r.stdout.fileno(), min(65536, limit + 1 - len(data)))
                    if not chunk:
                        break
                    data.extend(chunk)
                    if len(data) > limit:
                        problems.append(label + ': output over 8 MiB')
                        return None
                r.wait(timeout=max(0, deadline - time.monotonic()))
            finally:
                if r.poll() is None:
                    r.kill()""")
        replace('return r.stdout[:8 << 20].decode', 'return data.decode')
    return text.encode('utf-8')


def candidates():
    return {name: derive(name, (LAB / 'lw_lab02' / name).read_bytes()) for name in SOURCES}


if __name__ == '__main__':
    for filename, candidate in candidates().items():
        print(filename, hashlib.sha256(candidate).hexdigest())
