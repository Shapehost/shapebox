# lab02 QGA payload (read-only): the CKP-22 host-stack guard's inputs and decision
# (docs/runbooks/ckp22-host-stack-drill.md). Prepend:
#   NODE=<32 hex>     the release-N node ID
#   STATE=<path>      the node agent state directory, <installer data_dir>/service-agent:
#        /var/lib/agents-cloud/service-agent (H-N2 data-xfs shape) or
#        /var/lib/agents-cloud/m5-desktop-runtime/service-agent (lab-image shape)
# Optional:
#   DB=ac_rn_<12 hex> the product database (the install's database.name). Without DB
#        the host must hold exactly one ac_rn_ database.
#
# It prints ONE JSON document with:
# - host: boot ID, architecture, the kernel string the guard compares
#   (`uname -r` + " " + `uname -v`), the /boot/vmlinuz-* names (no content);
# - inputs: what the root sanction command observes (internal/hostruntime
#   ObserveHostStack): the SHA-256 of /etc/machine-id (never the ID itself); the
#   CPU identity digest computed as internal/hostruntime cpuIdentity does, with a
#   per-field summary (vendor, family, model, stepping, model name, microcode
#   revisions with counts, distinct flag sets); the installed smoke profile's
#   Firecracker and jailer pins, and for each pinned path its lstat, whether it is
#   a mount point, its on-disk SHA-256 against the pin, and whether its namespace
#   passes internal/hostruntime trusted (root-owned, no symlink, not group- or
#   other-writable up to /), as ObserveHostStack requires;
# - current: the recomputed host stack and its domain-separated SHA-256
#   (internal/hoststack Stack.SHA256), or null with the reasons it is unverified;
# - baseline: the state directory's identity; <STATE>/host-stack-baseline.json's
#   lstat (mode, owner, size) and, when it is a safe file, its fields (stack,
#   stack_sha256 recomputed, source, sanctioned_at). The file holds only digests,
#   the kernel string and a time;
# - decision.observer: the guard state this payload derives from the inputs above
#   (internal/hoststack Evaluate: unbaselined, sanctioned, changed with the
#   changed fields, or unverified) and its refusal reason;
# - decision.cp: the node's last reported heartbeat capability host_stack from
#   the CP (nodes.capabilities->'host_stack'), parsed as the CP does (an invalid
#   value counts as unverified), the heartbeat age, the node's maintenance state;
#   decision.agree compares the two;
# - machines: every machine on NODE (at most 32): observed and desired state,
#   current operation, newest live checkpoint ID and state;
# - units: `systemctl show` of the helper and node units (state, PID, restarts);
# - observation: "complete", or "refused" with the reasons (exit 3).
# The CP read is one SELECT in a REPEATABLE READ READ ONLY transaction as the
# postgres OS user (peer authentication; no URL or password is used or printed),
# with SET LOCAL timeouts; NODE reaches SQL only as a psql variable. Files are
# opened without following a final symlink and with size bounds. It writes
# nothing, opens no socket, and prints no key, ticket, certificate, plan or
# profile content beyond the two pins and paths. Output is bounded.
set -u
refuse() { echo "refused: $*"; exit 2; }
[[ ${NODE-} =~ ^[0-9a-f]{32}$ ]] || refuse 'NODE must be prepended as 32 lowercase hex digits'
case ${STATE-} in
  /var/lib/agents-cloud/service-agent|/var/lib/agents-cloud/m5-desktop-runtime/service-agent) ;;
  *) refuse 'STATE must be prepended as /var/lib/agents-cloud/service-agent or /var/lib/agents-cloud/m5-desktop-runtime/service-agent' ;;
esac
if [ -n "${DB+set}" ]; then
  [[ $DB =~ ^ac_rn_[0-9a-f]{12}$ ]] || refuse 'DB must be prepended as ac_rn_ and 12 lowercase hex'
fi
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr '[:upper:]' '[:lower:]' < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
dbs=$(runuser -u postgres -- psql -XAtq -d postgres -c "SELECT datname FROM pg_database WHERE datname LIKE 'ac\_rn\_%'" < /dev/null) || refuse 'database list unreadable'
if [ -n "${DB+set}" ]; then
  [ "$(printf '%s\n' "$dbs" | grep -cxF "$DB")" -eq 1 ] || refuse "database $DB not found"
  db=$DB
else
  if [ "$(printf '%s\n' "$dbs" | grep -c .)" -ne 1 ] || ! printf '%s\n' "$dbs" | grep -Eqx 'ac_rn_[0-9a-f]{12}'; then
    refuse 'expected exactly one ac_rn_ database (prepend DB=<database.name> to select one)'
  fi
  db=$dbs
fi
rows=$(runuser -u postgres -- psql -XAtq -v ON_ERROR_STOP=1 -v node="$NODE" -d "$db" <<'SQL' 2>&1
BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL statement_timeout = '15s';
SET LOCAL lock_timeout = '1s';
SET LOCAL TIME ZONE 'UTC';
SELECT json_build_object(
 'node', (SELECT json_build_object('id', n.id, 'state', n.state, 'last_heartbeat_at', n.last_heartbeat_at,
   'heartbeat_age_s', round(extract(epoch FROM clock_timestamp() - n.last_heartbeat_at)::numeric, 1),
   'revoked', n.revoked_at IS NOT NULL, 'host_stack', n.capabilities->'host_stack',
   'maintenance', c.maintenance, 'drain_only', c.drain_only)
   FROM nodes n LEFT JOIN node_capacities c ON c.node_id = n.id WHERE n.id = :'node'),
 'machines', (SELECT coalesce(json_agg(json_build_object('id', m.id, 'observed_state', m.observed_state,
   'desired_state', m.desired_state, 'current_operation_id', m.current_operation_id,
   'checkpoint', (SELECT json_build_object('id', k.id, 'state', k.state) FROM machine_checkpoints k
                  WHERE k.machine_id = m.id AND k.node_id = m.node_id AND k.state NOT IN ('retired', 'aborted')
                  ORDER BY k.created_at DESC, k.id LIMIT 1)) ORDER BY m.created_at, m.id), '[]'::json)
   FROM (SELECT * FROM machines WHERE node_id = :'node' AND observed_state <> 'deleted'
         ORDER BY created_at, id LIMIT 33) m),
 'now', clock_timestamp());
COMMIT;
SQL
)
status=$?
python3 -I - "$NODE" "$STATE" "$db" "$status" "$rows" <<'PY'
import hashlib, json, os, re, stat, subprocess, sys, time

node, state_dir, db, psql_status, rows = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), sys.argv[5]
PROFILE = '/etc/agents-cloud-services/smoke-profile.json'
MACHINE_ID, CPUINFO, BOOT_ID = '/etc/machine-id', '/proc/cpuinfo', '/proc/sys/kernel/random/boot_id'
MOUNTINFO, BOOT = '/proc/self/mountinfo', '/boot'
BASELINE_NAME = 'host-stack-baseline.json'
BASELINE_SOURCE = 'vmctl-node-host-stack-sanction'
AGENT_UID = AGENT_GID = 61002
# internal/hostruntime/profile.go: the Firecracker/jailer v1.16.0 pins.
FIRECRACKER_PIN = '9b15fcdc63f95262c40c9eacfb510fca4353b567dd7624086f759982158efa61'
JAILER_PIN = '86314fcb7754e21ab7c05704188985932c3688b2fe27976b1de4434373d8fc33'
# internal/hostruntime trusted: the namespace walk stops at / and admits root-owned entries only.
TRUST_ROOT, TRUSTED_UIDS = '/', (0,)
FIELDS = ('architecture', 'cpu', 'firecracker', 'host_id', 'jailer', 'kernel')
STACK_KEYS = ('version', 'architecture', 'host_id_sha256', 'kernel', 'cpu_fingerprint_sha256', 'firecracker_sha256',
              'jailer_sha256')
BASELINE_KEYS = ('version', 'source', 'stack', 'stack_sha256', 'sanctioned_at')
STATUS_KEYS = ('version', 'state', 'baseline_sha256', 'current_sha256', 'changed_fields')
STATES = ('unbaselined', 'sanctioned', 'changed', 'unverified')
CPU_KEYS = ('vendor_id', 'cpu family', 'model', 'stepping', 'model name', 'microcode', 'flags')
HEX64, HEX32 = re.compile(r'[0-9a-f]{64}'), re.compile(r'[0-9a-f]{32}')
UUID = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}')
PATH = re.compile(r'/[A-Za-z0-9._+/-]{1,1023}')
TIME = re.compile(r'([0-9]{4})-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?(Z|\+00:00|-00:00)')
STR_MAX, LIST_MAX, MACHINES_MAX, OUT_MAX = 300, 16, 32, 64 * 1024
ARTIFACT_MAX = 256 << 20
problems = []


def clean(s):
    s = ''.join(c if ' ' <= c <= '~' else '?' for c in str(s))
    return s if len(s) <= STR_MAX else s[:STR_MAX] + '...(+%d)' % (len(s) - STR_MAX)


def form(v, pattern):
    return v if isinstance(v, str) and pattern.fullmatch(v) else 'invalid'


def read_bounded(path, limit, follow=False):
    """Read at most limit bytes; refuse a final symlink unless follow (procfs)."""
    fd = os.open(path, os.O_RDONLY | (0 if follow else os.O_NOFOLLOW) | os.O_NONBLOCK)
    try:
        chunks, total = [], 0
        while True:
            b = os.read(fd, min(1 << 16, limit + 1 - total))
            if not b:
                break
            chunks.append(b)
            total += len(b)
            if total > limit:
                raise ValueError('exceeds %d bytes' % limit)
        return b''.join(chunks)
    finally:
        os.close(fd)


def go_json_string(s):
    # encoding/json: HTML-safe escapes and U+2028/U+2029; otherwise as Python with ensure_ascii=False.
    out = json.dumps(s, ensure_ascii=False)
    for a, b in (('<', '\\u003c'), ('>', '\\u003e'), ('&', '\\u0026'), (chr(0x2028), '\\u2028'), (chr(0x2029), '\\u2029')):
        out = out.replace(a, b)
    return out


def stack_sha256(s):
    # internal/hoststack Stack.SHA256: json.Marshal of the struct (field order fixed), domain-separated.
    body = '{"version":%d,%s}' % (s['version'], ','.join('%s:%s' % (go_json_string(k), go_json_string(s[k])) for k in STACK_KEYS[1:]))
    return hashlib.sha256(b'agents-cloud-host-stack-v1\n' + body.encode('utf-8')).hexdigest()


def bounded_text(s, n):
    return (isinstance(s, str) and s != '' and len(s.encode('utf-8')) <= n and s.strip() == s
            and not any(ord(c) < 0x20 or 0x7f <= ord(c) <= 0x9f for c in s))


def stack_valid(s):
    return (isinstance(s, dict) and s.get('version') == 1 and type(s.get('version')) is int
            and s.get('architecture') in ('amd64', 'arm64') and bounded_text(s.get('kernel'), 512)
            and all(isinstance(s.get(k), str) and HEX64.fullmatch(s[k]) for k in
                    ('host_id_sha256', 'cpu_fingerprint_sha256', 'firecracker_sha256', 'jailer_sha256')))


def changed_fields(b, c):
    pairs = (('architecture', 'architecture'), ('cpu', 'cpu_fingerprint_sha256'), ('firecracker', 'firecracker_sha256'),
             ('host_id', 'host_id_sha256'), ('jailer', 'jailer_sha256'), ('kernel', 'kernel'))
    return [name for name, key in pairs if b[key] != c[key]]


def cpu_identity(data):
    # internal/hostruntime cpuIdentity: per processor the stable fields, flags sorted; processors sorted.
    processors, summary = [], {k: {} for k in CPU_KEYS}
    for block in data.strip().split('\n\n'):
        fields = {}
        for line in block.split('\n'):
            k, sep, v = line.partition(':')
            if not sep:
                continue
            k, v = k.strip(), ' '.join(v.split())
            if k in CPU_KEYS:
                if k in fields:
                    raise ValueError('duplicate CPU identity field')
                if k == 'flags':
                    v = ' '.join(sorted(v.split()))
                fields[k] = v
        if not fields:
            continue
        if not fields.get('vendor_id') or not fields.get('flags') or not fields.get('model'):
            raise ValueError('incomplete x86 CPU identity')
        processors.append(''.join('%s:%s\n' % (k, fields[k]) for k in sorted(fields)))
        for k in CPU_KEYS:
            v = fields.get(k, '<absent>')
            if k == 'flags':
                v = hashlib.sha256(v.encode('utf-8')).hexdigest()
            summary[k][v] = summary[k].get(v, 0) + 1
    if not processors:
        raise ValueError('CPU identity missing')
    processors.sort()
    digest = hashlib.sha256('\n'.join(processors).encode('utf-8')).hexdigest()
    out = {'processors': len(processors)}
    for k in CPU_KEYS:
        name = 'flag_sets' if k == 'flags' else k.replace(' ', '_')
        items = sorted(summary[k].items())
        out[name] = [{'value': clean(v) if k != 'flags' else v, 'count': n} for v, n in items[:LIST_MAX]]
        if len(items) > LIST_MAX:
            out[name + '_truncated'] = len(items)
    return digest, out


def lstat_view(path):
    st = os.lstat(path)
    kind = ('regular' if stat.S_ISREG(st.st_mode) else 'symlink' if stat.S_ISLNK(st.st_mode) else
            'directory' if stat.S_ISDIR(st.st_mode) else 'other')
    return st, {'kind': kind, 'mode': '%04o' % stat.S_IMODE(st.st_mode), 'uid': st.st_uid, 'gid': st.st_gid,
                'size': st.st_size, 'nlink': st.st_nlink}


def mount_points():
    try:
        raw = read_bounded(MOUNTINFO, 4 << 20, follow=True).decode('utf-8', 'replace')
    except (OSError, ValueError) as e:
        problems.append('mountinfo: %s' % type(e).__name__)
        return None
    points = set()
    for line in raw.splitlines():
        parts = line.split(' ')
        if len(parts) > 4:
            # No octal escape to decode: PATH admits none of the characters mountinfo escapes.
            points.add(parts[4])
    return points


def trusted(path):
    """internal/hostruntime trusted(path, false), as ObserveHostStack applies it to each pinned
    file: every component up to / root-owned, not a symlink and not group- or other-writable,
    the parents directories and the leaf a regular file. None when trusted, else the reason."""
    if not path.startswith('/') or os.path.normpath(path) != path:
        return 'absolute clean path required'
    p = path
    while True:
        try:
            st = os.lstat(p)
        except OSError as e:
            return e.strerror or type(e).__name__
        if st.st_uid not in TRUSTED_UIDS or stat.S_ISLNK(st.st_mode) or stat.S_IMODE(st.st_mode) & 0o022:
            return 'untrusted namespace at %s' % clean(p)
        if p != path:
            if not stat.S_ISDIR(st.st_mode):
                return 'directory required'
        elif not stat.S_ISREG(st.st_mode):
            return 'regular file required'
        if p in (TRUST_ROOT, '/'):
            return None
        p = os.path.dirname(p)


def file_sha256(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError('not a regular file')
        h, total = hashlib.sha256(), 0
        while True:
            b = os.read(fd, 1 << 20)
            if not b:
                break
            total += len(b)
            if total > limit:
                raise ValueError('exceeds bound')
            h.update(b)
        return h.hexdigest()
    finally:
        os.close(fd)


doc = {'payload': 'ckp22-observe', 'version': 1, 'utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
       'node': node, 'state_dir': state_dir, 'database': db}

# ---- host ---------------------------------------------------------------------------
u = os.uname()
arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(u.machine, 'unsupported:' + clean(u.machine))
kernel = u.release + ' ' + u.version
host = {'architecture': arch, 'kernel': clean(kernel), 'kernel_release': clean(u.release)}
try:
    host['boot_id'] = form(read_bounded(BOOT_ID, 128, follow=True).decode('ascii', 'replace').strip(), UUID)
except (OSError, ValueError) as e:
    host['boot_id'] = 'unreadable %s' % type(e).__name__
try:
    names = sorted(n for n in os.listdir(BOOT) if n.startswith('vmlinuz-'))
    host['installed_kernels'] = [clean(n) for n in names[:LIST_MAX]]
    host['installed_kernels_count'] = len(names)
    host['running_kernel_installed'] = ('vmlinuz-' + u.release) in names
except OSError as e:
    host['installed_kernels'] = 'unreadable %s' % type(e).__name__
doc['host'] = host

# ---- inputs -------------------------------------------------------------------------
inputs, unverified = {}, []
if arch not in ('amd64',):
    unverified.append('architecture %s is not the qualified amd64' % arch)
if not bounded_text(kernel, 512):
    unverified.append('kernel string is not bounded text')
try:
    mid = read_bounded(MACHINE_ID, 128, follow=True).decode('ascii').strip()  # os.Open, as generationRead
    if not HEX32.fullmatch(mid):
        raise ValueError('invalid machine identity')
    inputs['host_id_sha256'] = hashlib.sha256(mid.encode('ascii')).hexdigest()
except (OSError, ValueError, UnicodeDecodeError) as e:
    inputs['host_id_sha256'] = None
    problems.append('machine-id: %s' % (e if isinstance(e, ValueError) else type(e).__name__))
try:
    digest, summary = cpu_identity(read_bounded(CPUINFO, 4 << 20, follow=True).decode('utf-8'))
    inputs['cpu_fingerprint_sha256'], inputs['cpu'] = digest, summary
except (OSError, ValueError, UnicodeDecodeError) as e:
    inputs['cpu_fingerprint_sha256'] = None
    problems.append('cpuinfo: %s' % (e if isinstance(e, ValueError) else type(e).__name__))
pins = {}
try:
    _, pview = lstat_view(PROFILE)
    if pview['kind'] != 'regular':
        raise ValueError('not a regular file')
    profile = json.loads(read_bounded(PROFILE, 1 << 20).decode('utf-8'))
    for name in ('firecracker', 'jailer'):
        a = profile.get(name) if isinstance(profile, dict) else None
        if not isinstance(a, dict) or not isinstance(a.get('path'), str) or not PATH.fullmatch(a['path']) \
                or '/../' in a['path'] + '/' or not isinstance(a.get('sha256'), str) or not HEX64.fullmatch(a['sha256']):
            raise ValueError('%s artifact is not a path and a SHA-256' % name)
        pins[name] = {'path': a['path'], 'sha256': a['sha256']}
except (OSError, ValueError, UnicodeDecodeError) as e:
    problems.append('smoke profile: %s' % (e if isinstance(e, ValueError) else type(e).__name__))
points = mount_points()
artifacts = {}
for name, pin in (('firecracker', FIRECRACKER_PIN), ('jailer', JAILER_PIN)):
    if name not in pins:
        unverified.append('%s pin unreadable' % name)
        continue
    a = {'path': pins[name]['path'], 'pin_sha256': pins[name]['sha256'], 'pin_is_v1_16_0': pins[name]['sha256'] == pin}
    if not a['pin_is_v1_16_0']:
        unverified.append('%s pin is not the v1.16.0 pin' % name)
    try:
        _, a['lstat'] = lstat_view(a['path'])
        a['mount_point'] = None if points is None else a['path'] in points
        a['sha256'] = file_sha256(a['path'], ARTIFACT_MAX) if a['lstat']['kind'] == 'regular' else None
    except (OSError, ValueError) as e:
        a['sha256'] = None
        a['error'] = e.strerror if isinstance(e, OSError) and e.strerror else clean(e)
    a['matches_pin'] = a.get('sha256') == a['pin_sha256']
    if not a['matches_pin']:
        unverified.append('%s file does not verify against its pin' % name)
    reason = trusted(a['path'])
    a['namespace'] = 'trusted' if reason is None else reason
    if reason is not None:
        unverified.append('%s namespace is not trusted: %s' % (name, reason))
    artifacts[name] = a
inputs['artifacts'] = artifacts
doc['inputs'] = inputs

current = None
if inputs.get('host_id_sha256') and inputs.get('cpu_fingerprint_sha256') and len(pins) == 2:
    candidate = {'version': 1, 'architecture': arch, 'host_id_sha256': inputs['host_id_sha256'], 'kernel': kernel,
                 'cpu_fingerprint_sha256': inputs['cpu_fingerprint_sha256'],
                 'firecracker_sha256': pins['firecracker']['sha256'], 'jailer_sha256': pins['jailer']['sha256']}
    if not unverified and stack_valid(candidate):
        current = candidate
elif not unverified:
    unverified.append('a stack input is unreadable')
doc['current'] = None if current is None else dict(current, kernel=clean(current['kernel']), sha256=stack_sha256(current))
if current is None:
    doc['current_unverified'] = unverified or ['invalid host stack']

# ---- baseline -----------------------------------------------------------------------
baseline, baseline_error = None, None
bview = {'path': os.path.join(state_dir, BASELINE_NAME)}
try:
    _, sview = lstat_view(state_dir)
    bview['state_dir'] = sview
    if not (sview['kind'] == 'directory' and sview['mode'] == '0700' and sview['uid'] == AGENT_UID and sview['gid'] == AGENT_GID):
        problems.append('state directory identity rejected (want a 0700 directory owned by %d:%d)' % (AGENT_UID, AGENT_GID))
except OSError as e:
    problems.append('state directory: %s' % type(e).__name__)
try:
    st, view = lstat_view(bview['path'])
    bview['present'], bview['lstat'] = True, view
    if view['kind'] != 'regular' or stat.S_IMODE(st.st_mode) & 0o077 or st.st_uid != AGENT_UID:
        raise ValueError('unsafe host stack baseline file')
    fd = os.open(bview['path'], os.O_RDONLY | os.O_NOFOLLOW)
    try:
        opened = os.fstat(fd)
        if (opened.st_dev, opened.st_ino) != (st.st_dev, st.st_ino):
            raise ValueError('unsafe host stack baseline file')
        raw = os.read(fd, 4097)
    finally:
        os.close(fd)
    if len(raw) > 4096:
        raise ValueError('host stack baseline exceeds bound')
    b = json.loads(raw.decode('utf-8'))
    if not isinstance(b, dict) or sorted(b) != sorted(BASELINE_KEYS) or not isinstance(b['stack'], dict) \
            or sorted(b['stack']) != sorted(STACK_KEYS):
        raise ValueError('host stack baseline: unknown or missing field')
    m = TIME.fullmatch(b['sanctioned_at']) if isinstance(b['sanctioned_at'], str) else None
    if not (b['version'] == 1 and type(b['version']) is int and b['source'] == BASELINE_SOURCE and stack_valid(b['stack'])
            and b['stack_sha256'] == stack_sha256(b['stack']) and m and 2000 <= int(m.group(1)) <= 9999):
        raise ValueError('invalid host stack baseline')
    baseline = b
    bview['source'], bview['sanctioned_at'], bview['stack_sha256'] = b['source'], b['sanctioned_at'], b['stack_sha256']
    bview['stack'] = dict(b['stack'], kernel=clean(b['stack']['kernel']))
except FileNotFoundError:
    bview['present'] = False
except (OSError, ValueError, UnicodeDecodeError) as e:
    baseline_error = e.strerror if isinstance(e, OSError) and e.strerror else clean(e)
    bview['error'] = baseline_error
doc['baseline'] = bview

# ---- decision -----------------------------------------------------------------------
# internal/hoststack Evaluate.
obs = {'state': None, 'baseline_sha256': None, 'current_sha256': None if current is None else stack_sha256(current),
       'changed_fields': []}
if baseline_error is not None:
    obs['state'] = 'unverified'
elif baseline is None:
    obs['state'] = 'unbaselined'
else:
    obs['baseline_sha256'] = baseline['stack_sha256']
    if current is None:
        obs['state'] = 'unverified'
    elif stack_sha256(current) == baseline['stack_sha256']:
        obs['state'] = 'sanctioned'
    else:
        obs['state'] = 'changed'
        obs['changed_fields'] = changed_fields(baseline['stack'], current)


def refusal(state):
    return {'unbaselined': None, 'sanctioned': None, 'changed': 'host_stack_changed'}.get(state, 'host_stack_unverified')


obs['refusal_reason'] = refusal(obs['state'])


def status_valid(s):
    # internal/hoststack Status.Valid.
    if not isinstance(s, dict) or not set(s) <= set(STATUS_KEYS) or s.get('version') != 1 or type(s.get('version')) is not int:
        return False
    # JSON null decodes as the zero value in Go; any other non-string (0, false) is a decode error.
    bs, cs, cf = ('' if s.get('baseline_sha256') is None else s['baseline_sha256'],
                  '' if s.get('current_sha256') is None else s['current_sha256'],
                  [] if s.get('changed_fields') is None else s.get('changed_fields'))
    if not isinstance(bs, str) or not isinstance(cs, str) or not isinstance(cf, list):
        return False
    if (bs and not HEX64.fullmatch(bs)) or (cs and not HEX64.fullmatch(cs)) or len(cf) > len(FIELDS):
        return False
    if not all(isinstance(f, str) and f in FIELDS for f in cf) or cf != sorted(set(cf)):
        return False
    st = s.get('state')
    if st == 'unbaselined':
        return bs == '' and not cf
    if st == 'sanctioned':
        return bs != '' and cs == bs and not cf
    if st == 'changed':
        return bs != '' and cs != '' and cs != bs and len(cf) > 0
    return st == 'unverified' and not cf


cp = {'reported': None}
doc['machines'] = []
lines = [l for l in rows.splitlines() if l.startswith('{')]
if psql_status != 0 or len(lines) != 1:
    problems.append('query failed (psql exit %d)' % psql_status)
    doc['psql_tail'] = clean(rows[-300:])
else:
    try:
        got = json.loads(lines[0])
        n = got.get('node')
        if not isinstance(n, dict):
            problems.append('node %s not found' % node)
        else:
            hs = n.get('host_stack')
            cp.update({'node_state': clean(n.get('state')), 'last_heartbeat_at': clean(n.get('last_heartbeat_at')),
                       'heartbeat_age_s': n.get('heartbeat_age_s') if isinstance(n.get('heartbeat_age_s'), (int, float)) else None,
                       'revoked': n.get('revoked') is True, 'maintenance': clean(n.get('maintenance')),
                       'drain_only': n.get('drain_only') if isinstance(n.get('drain_only'), bool) else None,
                       'reported': hs is not None})
            if hs is not None:
                valid = status_valid(hs)
                cp['valid'] = valid
                s = hs if valid else {'state': 'unverified'}
                cp['state'] = s['state']
                cp['baseline_sha256'] = s.get('baseline_sha256') or None
                cp['current_sha256'] = s.get('current_sha256') or None
                cp['changed_fields'] = list(s.get('changed_fields') or [])
                cp['refusal_reason'] = refusal(s['state'])
        ms = got.get('machines') or []
        for m in ms[:MACHINES_MAX]:
            k = m.get('checkpoint') if isinstance(m.get('checkpoint'), dict) else None
            doc['machines'].append({'id': form(m.get('id'), HEX32), 'observed_state': clean(m.get('observed_state')),
                                    'desired_state': clean(m.get('desired_state')),
                                    'current_operation_id': form(m.get('current_operation_id'), HEX32),
                                    'checkpoint': None if k is None else {'id': form(k.get('id'), HEX32), 'state': clean(k.get('state'))}})
        doc['machines_truncated'] = len(ms) > MACHINES_MAX
        doc['cp_now'] = clean(got.get('now'))
    except (ValueError, AttributeError, TypeError):
        problems.append('query output is not the expected JSON')
disagree = []
if cp.get('reported') is False:
    disagree.append('the node reports no host_stack capability (the CP does not apply the guard)')
elif cp.get('reported'):
    for k in ('state', 'baseline_sha256', 'current_sha256', 'changed_fields'):
        if cp.get(k) != obs.get(k):
            disagree.append(k)
doc['decision'] = {'observer': obs, 'cp': cp, 'agree': bool(cp.get('reported')) and not disagree, 'disagreement': disagree}

# ---- units --------------------------------------------------------------------------
units = {}
for unit in ('agents-cloud-helper.service', 'agents-cloud-node.service'):
    try:
        r = subprocess.run(['systemctl', 'show', unit, '-p', 'ActiveState', '-p', 'SubState', '-p', 'MainPID', '-p', 'NRestarts'],
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=20)
        props = {}
        for line in r.stdout.decode('utf-8', 'replace').splitlines()[:8]:
            k, _, v = line.partition('=')
            if k in ('ActiveState', 'SubState', 'MainPID', 'NRestarts'):
                props[k] = clean(v)
        units[unit] = props
    except (OSError, subprocess.SubprocessError) as e:
        units[unit] = {'error': type(e).__name__}
doc['units'] = units

doc['problems'] = problems
doc['observation'] = 'refused' if problems else 'complete'
out = json.dumps(doc, sort_keys=True, separators=(',', ':'))
if len(out) > OUT_MAX:
    doc['machines'], doc['machines_truncated'] = doc['machines'][:4], True
    out = json.dumps(doc, sort_keys=True, separators=(',', ':'))
print(out[:OUT_MAX])
sys.exit(3 if problems else 0)
PY
