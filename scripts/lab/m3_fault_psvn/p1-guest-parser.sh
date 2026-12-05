# lab02 QGA payload (MUTATING inside ONE fixture guest: its file-stream journal and
# one control file under /data; lab fault injection): fault matrix P1 (BRW-20),
# docs/runbooks/m3-fault-drivers-p1-s1-v1-n1.md. It speaks the guest file-stream
# protocol directly to ONE fixture machine's guest bridge (vsock port 1026, the
# same CONNECT path the helper uses, internal/hostruntime/file_stream_linux.go),
# so no gateway, control plane or helper check stands between the malformed
# bytes and the guest parser (internal/guestfilestream/wire.go,
# internal/guestfilestreambridge/bridge.go). The guest bridge checks no
# signature of its own: authority is the host's (bridge.go reads only the boot
# ID and agent epoch), so this payload needs and reads no key or credential.
# Prepend:
#   BOOT_ID=<lowercase boot UUID>          the boot the window runs in
#   RUN=lw2-<YYYYMMDD>-<1..12 [a-z0-9]>    the window's run ID
#   VM=<32 hex>                             the fixture machine's runtime leaf
#                                           under $H/persistent (its operation ID)
#   LAB_CONFIRM=--lab-confirm=p1:<VM>:<RUN> the exact confirmation
#
# It refuses (exit 2, nothing sent) unless the values match their forms and
# LAB_CONFIRM; root on lab02 in BOOT_ID; the leaf $H/persistent/<VM> exists and
# holds exactly one firecracker process whose jail root has a vsock.sock socket;
# and no P1 run was recorded for this RUN (/run/agents-cloud-lab/lw2-p1/<RUN>,
# O_EXCL: a mutating payload is never retried).
#
# Then, on fresh connections to that one socket, in order:
#   1. discover: the guest's boot ID and agent epoch (a read);
#   2. control: one valid 131172-byte upload (prepare, write, commit, release),
#      published by the guest as /data/workspace/lw2-p1-<run tail>-control;
#      it must reach "committed". If it does not, nothing else is sent (exit 4);
#   3. eight malformed metadata frames (zero length, over 16 KiB, not an
#      object, unknown field, trailing value, unknown operation, wrong
#      version, expired request): each must get no reply at all;
#   4. a lookup with no fault (control for the unknown-field and trailing cases):
#      it must answer "absent";
#   5. seven malformed payload streams, each on its own transfer after a valid
#      prepare (wrong digest, truncated, missing terminal frame, offset gap,
#      oversized chunk, overrun past the size, descriptor not matching the
#      command): each must end without a "prepared" status; a lookup must
#      not show prepared/committed; a commit must get no reply; a release
#      must answer "released".
# Output: one JSON document (bounded). Exit 0: every case as expected
# ("guest_refused"); 2: refused before anything was sent; 3: a case deviated
# (verdict UNEXPECTED_ACCEPT when the guest accepted malformed bytes, else
# check_FAILED); 4: the socket, discovery or the control upload failed.
# It never prints file bytes, and never touches another VM, the helper, the
# node or the control plane.
set -u
refuse() { echo "refused: $*"; exit 2; }
[[ ${BOOT_ID-} =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] || refuse 'BOOT_ID must be prepended as the lowercase boot UUID'
[[ ${RUN-} =~ ^lw2-20[0-9]{6}-[a-z0-9]{1,12}$ ]] || refuse 'RUN must be prepended as lw2-<YYYYMMDD>-<1..12 [a-z0-9]>'
[[ ${VM-} =~ ^[0-9a-f]{32}$ ]] || refuse 'VM must be prepended as the 32-hex runtime leaf of the fixture machine'
[ "${LAB_CONFIRM-}" = "--lab-confirm=p1:$VM:$RUN" ] || refuse 'LAB_CONFIRM must be exactly --lab-confirm=p1:<VM>:<RUN>'
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr '[:upper:]' '[:lower:]' < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
[ "$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)" = "$BOOT_ID" ] || refuse 'not the boot BOOT_ID names (lab02 rebooted?)'
python3 -I - "$RUN" "$VM" <<'PY'
import hashlib, json, os, re, socket, stat, struct, sys, time

run_id, vm = sys.argv[1:3]
H = '/sys/fs/cgroup/system.slice/agents-cloud-helper.service'
LEAF = H + '/persistent/' + vm
STATE = '/run/agents-cloud-lab/lw2-p1'
PORT = 1026
VERSION = 2
CHUNK = 64 << 10
META_MAX = 16 << 10
WAIT_S = 8.0          # the bridge reads a request within 5 s; a refusal closes at once
SIZE = 2 * CHUNK + 100
doc = {'payload': 'lw2-p1-guest-parser', 'version': 1, 'run': run_id, 'vm': vm,
       'injected_fault': 'LW2 P1 lab fault injection: malformed guest file-stream frames sent directly to one fixture guest',
       'utc_start': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), 'cases': []}


def finish(code, verdict):
    doc['verdict'], doc['exit'] = verdict, code
    doc['utc_end'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    out = json.dumps(doc, sort_keys=True, separators=(',', ':'))
    print(out[:60000])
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


# ---------- target: the one firecracker process of this leaf ----------
try:
    if not os.path.isdir(LEAF) or os.path.islink(LEAF):
        refuse('no runtime leaf %s under persistent' % vm)
    pids = [int(p) for p in read(LEAF + '/cgroup.procs').split() if p.isdigit()]
    vmms = [p for p in pids if read('/proc/%d/comm' % p).strip() == 'firecracker']
    if len(vmms) != 1:
        refuse('the leaf holds %d firecracker processes, not exactly one' % len(vmms))
    SOCK = '/proc/%d/root/vsock.sock' % vmms[0]
    if not os.path.lexists(SOCK) or not stat.S_ISSOCK(os.lstat(SOCK).st_mode):
        refuse('the jail root has no vsock socket')
except OSError as e:
    refuse('a pre-check read failed: %s' % type(e).__name__)
doc['vmm_pid'] = vmms[0]

d = os.path.join(STATE, run_id)
try:
    os.makedirs(d, 0o700, exist_ok=True)
    fd = os.open(os.path.join(d, 'started.json'), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
except FileExistsError:
    refuse('a P1 run is already recorded for this RUN (never retry a mutating payload)')
except OSError as e:
    refuse('cannot record the run: %s' % type(e).__name__)
os.write(fd, (json.dumps({'run': run_id, 'vm': vm, 'utc': doc['utc_start']}) + '\n').encode())
os.fsync(fd)
os.close(fd)


# ---------- wire ----------
class Transport(Exception):
    pass


def hexid(label):
    return hashlib.sha256(('lw2-p1:%s:%s' % (run_id, label)).encode()).hexdigest()[:32]


def utc(t):
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(t))


def dial():
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(WAIT_S)
    try:
        s.connect(SOCK)
        s.sendall(b'CONNECT %d\n' % PORT)
        line = b''
        while not line.endswith(b'\n'):
            b = s.recv(1)
            if not b or len(line) > 64:
                raise Transport('vsock handshake')
            line += b
    except (OSError, socket.timeout):
        s.close()
        raise Transport('vsock connect')
    if not re.fullmatch(rb'OK [1-9][0-9]{0,9}\n', line):
        s.close()
        raise Transport('vsock handshake')
    return s


def frame(obj):
    b = json.dumps(obj, separators=(',', ':')).encode()
    return struct.pack('>I', len(b)) + b


def chunk(offset, data, length=None):
    return struct.pack('>QI', offset, len(data) if length is None else length) + data


def recv_exact(s, n):
    b = b''
    while len(b) < n:
        part = s.recv(n - len(b))
        if not part:
            return b, True
        b += part
    return b, False


def read_frame(s):
    """One metadata frame, or None when the guest closed (or stayed silent) without one."""
    try:
        head, closed = recv_exact(s, 4)
        if closed:
            return None
        (n,) = struct.unpack('>I', head)
        if n == 0 or n > META_MAX:
            raise Transport('guest frame length')
        body, closed = recv_exact(s, n)
        if closed:
            raise Transport('guest frame truncated')
        v = json.loads(body.decode())
        if not isinstance(v, dict):
            raise Transport('guest frame not an object')
        return v
    except socket.timeout:
        return None
    except (ConnectionResetError, BrokenPipeError):
        return None  # the guest closed while our bytes were unread: a close, not a reply
    except (OSError, ValueError):
        raise Transport('guest frame')


def closed_quietly(s):
    """True when the guest closes the connection, with no byte, within WAIT_S."""
    try:
        return s.recv(1) == b''
    except socket.timeout:
        return False
    except OSError:
        return True


def exchange(data):
    # Never half-close a control request: the bridge reads EOF as the host's
    # disconnect and cancels the call (bridge.go ServeConn).
    s = dial()
    try:
        s.sendall(data)
        return read_frame(s)
    except OSError:
        raise Transport('send')
    finally:
        s.close()


def request(op, command=None, descriptor=None, discovery=None, expires=None):
    q = {'version': VERSION, 'operation': op, 'expires_at': utc(time.time() + 25 if expires is None else expires)}
    if command is not None:
        q['command'] = command
    if descriptor is not None:
        q['descriptor'] = descriptor
    if discovery is not None:
        q['discovery'] = discovery
    return q


runtime = {'project_id': hexid('project'), 'machine_id': hexid('machine'), 'assignment_id': hexid('assignment'),
           'start_operation_id': hexid('start'), 'start_command_sha256': hashlib.sha256(b'lw2-p1-start').hexdigest(),
           'node_id': 'lw2-p1-direct', 'node_generation_sha256': hashlib.sha256(b'lw2-p1-node').hexdigest(),
           'machine_generation': 1, 'assignment_epoch': 1}


def content(label, size=SIZE):
    out, i = b'', 0
    while len(out) < size:
        out += hashlib.sha256(('%s:%s:%d' % (run_id, label, i)).encode()).digest()
        i += 1
    return out[:size]


def command(label, data, claimed=None):
    now = time.time()
    c = dict(runtime, version=VERSION, guest_boot_id=guest['boot'], agent_epoch=guest['epoch'], transfer_id=hexid(label),
             action='put', name='lw2-p1-%s-%s' % (run_id.rsplit('-', 1)[1], label.replace('_', '-')), size=len(data),
             max_bytes=0, content_sha256=claimed or hashlib.sha256(data).hexdigest(), issued_at=utc(now - 30),
             expires_at=utc(now + 300))
    return c


def accepted(r, op):
    return isinstance(r, dict) and r.get('version') == VERSION and r.get('accepted') is True and isinstance(r.get('request_sha256'), str)


def state_of(r):
    st = r.get('status') if isinstance(r, dict) else None
    return st.get('state') if isinstance(st, dict) else None


def descriptor_of(r):
    st = r.get('status') if isinstance(r, dict) else None
    d = st.get('descriptor') if isinstance(st, dict) else None
    return d if isinstance(d, dict) else None


def control_op(op, c, descriptor=None):
    r = exchange(frame(request(op, command=c, descriptor=descriptor)))
    return r if accepted(r, op) else None


def write(c, descriptor, payload, half_close=True):
    """Send a write request and raw payload bytes; return (header reply, final frame)."""
    s = dial()
    try:
        s.sendall(frame(request('write', command=c, descriptor=descriptor)))
        head = read_frame(s)
        if not accepted(head, 'write'):
            return head, None
        try:
            s.sendall(payload)
            if half_close:
                s.shutdown(socket.SHUT_WR)
        except OSError:
            return head, None  # the guest closed while bytes were still in flight
        return head, read_frame(s)
    finally:
        s.close()


def frames(data):
    out, off = b'', 0
    while off < len(data):
        out += chunk(off, data[off:off + CHUNK])
        off += CHUNK
    return out


# ---------- 1. discover ----------
guest = {}
try:
    disc = dict(runtime, version=VERSION, transfer_id=hexid('discover'), challenge_id=hexid('challenge'), guest_boot_id='', agent_epoch='')
    r = exchange(frame(request('discover', discovery=disc)))
    dr = r.get('discovery') if isinstance(r, dict) else None
    if not accepted(r, 'discover') or not isinstance(dr, dict):
        raise Transport('discover answered nothing')
    guest = {'boot': dr.get('guest_boot_id'), 'epoch': dr.get('agent_epoch')}
    if not re.fullmatch(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', guest['boot'] or '') or \
            not re.fullmatch(r'[0-9a-f]{32}', guest['epoch'] or ''):
        raise Transport('discover identity malformed')
    doc['guest_boot_id'] = guest['boot']
except Transport as e:
    doc['setup'] = str(e)
    finish(4, 'setup_FAILED')

# ---------- 2. control upload ----------
data = content('control')
c = command('control', data)
reserved = False
try:
    p = control_op('prepare', c)
    reserved = state_of(p) == 'reserved'  # the guest holds a transfer from here on
    desc = descriptor_of(p)
    if not reserved or not isinstance(desc, dict):
        raise Transport('control prepare: %s' % state_of(p))
    head, final = write(c, desc, frames(data) + chunk(len(data), b''), half_close=False)
    if not isinstance(final, dict) or final.get('state') != 'prepared':
        raise Transport('control write did not reach prepared')
    cm = control_op('commit', c, desc)
    if state_of(cm) != 'committed':
        raise Transport('control commit: %s' % state_of(cm))
    rel = control_op('release', c)
    doc['control'] = {'name': c['name'], 'bytes': len(data), 'sha256': c['content_sha256'], 'prepared': True,
                      'committed': True, 'release': state_of(rel)}
except Transport as e:
    doc['control'] = {'failed': str(e)}
    if reserved:
        # A reserved or prepared transfer that is never released blocks every
        # later file stream on this guest until its command expires.
        try:
            doc['control']['release'] = state_of(control_op('release', c)) or 'none'
        except Transport as r:
            doc['control']['release'] = 'failed %s' % r
    finish(4, 'control_FAILED')

results = doc['cases']


def record(case, ok, **kw):
    kw.update(case=case, ok=bool(ok))
    results.append(kw)


# ---------- 3. malformed metadata: no reply at all ----------
probe = command('lookup', b'')
lookup_ok = frame(request('lookup', command=probe))
body = json.dumps(request('lookup', command=probe), separators=(',', ':')).encode()
unknown = json.loads(body.decode())
unknown['lw2_p1_unknown_field'] = 1
trailing = body + b' {}'
meta_cases = [
    ('meta_zero_length', struct.pack('>I', 0)),
    ('meta_oversize_length', struct.pack('>I', META_MAX + 1)),
    ('meta_not_object', struct.pack('>I', 3) + b'[1]'),
    ('meta_unknown_field', frame(unknown)),
    ('meta_trailing_value', struct.pack('>I', len(trailing)) + trailing),
    ('meta_unknown_operation', frame(request('delete', command=probe))),
    ('meta_wrong_version', frame(dict(request('lookup', command=probe), version=1))),
    ('meta_expired_request', frame(request('lookup', command=probe, expires=time.time() - 60))),
]
for name, raw in meta_cases:
    try:
        s = dial()
        try:
            s.sendall(raw)
            quiet = closed_quietly(s)
        finally:
            s.close()
        record(name, quiet, reply='none' if quiet else 'bytes_or_open')
    except (Transport, OSError) as e:
        record(name, False, error=type(e).__name__)
try:
    r = exchange(lookup_ok)
    record('lookup_without_fault', accepted(r, 'lookup') and state_of(r) == 'absent', state=state_of(r))
except Transport as e:
    record('lookup_without_fault', False, error=str(e))

# ---------- 5. malformed payload streams ----------
def stream_case(name, payload, claimed=None, tweak=None):
    """One transfer: a valid prepare, then a write whose bytes (or descriptor) are malformed.

    The transfer is always released: the guest engine admits no new transfer while
    one is neither released nor committed (internal/guestfilestream engine capacity)."""
    data = content(name)
    c = command(name, data, claimed)
    prepared, rel = False, None
    try:
        p = control_op('prepare', c)
        prepared = state_of(p) == 'reserved'  # the guest holds a transfer from here on
        desc = descriptor_of(p)
        if not prepared or not isinstance(desc, dict):
            raise Transport('prepare %s' % state_of(p))
        head, final = write(c, tweak(desc) if tweak else desc, payload(data))
        got = final.get('state') if isinstance(final, dict) else None
        look = control_op('lookup', c)
        commit = exchange(frame(request('commit', command=c, descriptor=desc)))
        rel = control_op('release', c)
        accepted_bytes = got == 'prepared' or state_of(look) in ('prepared', 'committed') or commit is not None
        ok = not accepted_bytes and state_of(rel) == 'released'
        record(name, ok, write_header='accepted' if accepted(head, 'write') else 'none', final=got or 'none',
               lookup=state_of(look) or 'none', commit_reply='none' if commit is None else (state_of(commit) or 'reply'),
               release=state_of(rel) or 'none', accepted_malformed=accepted_bytes)
    except Transport as e:
        if prepared and rel is None:
            try:
                rel = control_op('release', c)
            except Transport:
                rel = None
        record(name, False, error=str(e), release=state_of(rel) or 'none')


other = hashlib.sha256(b'lw2-p1-other-digest').hexdigest()
def frames_from(data, start, offset=None):
    """data[start:] as ordinary chunks whose offsets start at offset (default: start)."""
    out, off, wire = b'', start, start if offset is None else offset
    while off < len(data):
        part = data[off:off + CHUNK]
        out += chunk(wire, part)
        off += len(part)
        wire += len(part)
    return out


# Each stream has exactly one defect; a guest missing only that check would accept it,
# except where a second check necessarily covers the same bytes (noted).
stream_case('stream_wrong_digest', lambda b: frames(b) + chunk(len(b), b''), claimed=other)
# A terminal frame before the declared size (the digest differs too).
stream_case('stream_truncated', lambda b: frames(b[:CHUNK]) + chunk(CHUNK, b''))
# Every byte, then EOF instead of the zero-length terminal frame.
stream_case('stream_missing_terminal', lambda b: frames(b))
# Every byte, but the second and later chunks claim offsets one past the bytes sent.
stream_case('stream_offset_gap', lambda b: chunk(0, b[:CHUNK]) + frames_from(b, CHUNK, CHUNK + 1) + chunk(len(b) + 1, b''))
# Every byte, but the first chunk is one byte over the 64 KiB chunk bound.
stream_case('stream_oversize_chunk', lambda b: chunk(0, b[:CHUNK + 1]) + frames_from(b, CHUNK + 1) + chunk(len(b), b''))
# One byte past the declared size (the size at the terminal frame and the digest differ too).
stream_case('stream_overrun', lambda b: frames(b) + chunk(len(b), b'x') + chunk(len(b) + 1, b''))
# A descriptor for other bytes than the command's (a consistent shorter upload).
stream_case('stream_descriptor_mismatch', lambda b: frames(b[:-1]) + chunk(len(b) - 1, b''),
            tweak=lambda d: dict(d, size=d['size'] - 1, content_sha256=hashlib.sha256(content('stream_descriptor_mismatch')[:-1]).hexdigest()))

doc['cases_total'] = len(results)
doc['cases_ok'] = sum(1 for r in results if r['ok'])
if any(r.get('accepted_malformed') for r in results):
    finish(3, 'UNEXPECTED_ACCEPT')
if doc['cases_ok'] != len(results):
    finish(3, 'check_FAILED')
finish(0, 'guest_refused')
PY
