# lab02 QGA payload (MUTATING, lab fault injection): the LW5 K2 stale-grant
# presentation (docs/runbooks/checkpoint-fault-gates.md K2, CKP-35). One run
# presents ONE captured Resume request, whose grant was issued before the abort
# fence and has not expired, to the helper once, and records what changed.
# Prepend:
#   BOOT_ID=<lowercase boot UUID>   the boot the window runs in
#   RUN=lw5-<YYYYMMDD>-<1..12 [a-z0-9]>   the window's run ID
#   OPERATION=<32 hex>   the fenced resume operation (its abort-intent exists)
#   OWNER=<32 hex>       the fleet owner: <workspace>/fleet/<OWNER>
#   REQUEST_SHA256=<64 hex>   SHA-256 of the captured request file
#   LAB_CONFIRM=--lab-confirm=k2:<OPERATION>:<RUN>
#
# The captured request is /run/agents-cloud-lab/lw5/<RUN>/k2-request.json: the
# exact {"command","grant"} body of POST /v1/linux-runtime/checkpoint/resume
# (internal/localhelper/runtime_checkpoint.go RuntimeCheckpointResumeRequest),
# root-owned, mode 0600, one link, at most 64 KiB. How it is captured is an
# owner decision (scripts/lab/lw5_lab02/README.md); this payload only presents
# it. It never prints the command or the grant, only their IDs, times and digests.
#
# It refuses (exit 2, nothing sent) unless: the values match their forms and
# LAB_CONFIRM; root on lab02 in BOOT_ID; the file has REQUEST_SHA256 and is a
# version-5 checkpoint resume for OPERATION with a linux_checkpoint_resume
# grant for OPERATION that expires at least 3 s from now and was issued before
# the fence; <workspace>/fleet/<OWNER>/persistent-checkpoints/<OPERATION>.abort-intent.json
# exists (the fence) and <OPERATION>.resume-intent.json does not (no claim);
# the helper unit is active/running; no leaf $H/persistent/<OPERATION> exists;
# and no presentation is recorded for this RUN. It records the presentation
# (/run/agents-cloud-lab/lw5/<RUN>/k2.present.json, O_EXCL) and the state
# before, then, as the helper's allowed client UID and socket GID from
# /etc/agents-cloud-services/helper.json (the helper accepts no other peer), sends
# the request once over /run/agents-cloud-helper/helper.sock and reads the reply
# (status, the typed failure-cause header, at most 512 bytes of body). It then
# reads the state again: the names, sizes and modification times of the
# OPERATION entries in persistent-checkpoints and persistent-ownership, the
# SHA-256 of <CHECKPOINT>.ownership.json and of the listing of the checkpoint's
# artifact directory, the leaf and the firecracker processes.
# Exit 0: refused (409) by the fence and nothing changed. The helper answers 409
# for every manager failure, so the typed cause must name the abort fence:
# class recovery_required at stage manager_projection (the abort intent in the
# successor projection) or manager_fence (internal/hostruntime/persistent_checkpoint_manager.go
# resume). Exit 3: not tested (a 403: the grant was refused; or a 409 with any
# other cause, e.g. manager_source busy); 4: anything else (a 2xx is a launch:
# STOP; a change in the state after a refusal: STOP). It never retries.
set -u
refuse() { echo "refused: $*"; exit 2; }
[[ ${BOOT_ID-} =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] || refuse 'BOOT_ID must be prepended as the lowercase boot UUID'
[[ ${RUN-} =~ ^lw5-20[0-9]{6}-[a-z0-9]{1,12}$ ]] || refuse 'RUN must be prepended as lw5-<YYYYMMDD>-<1..12 [a-z0-9]>'
[[ ${OPERATION-} =~ ^[0-9a-f]{32}$ ]] || refuse 'OPERATION must be prepended as 32 lowercase hex'
[[ ${OWNER-} =~ ^[0-9a-f]{32}$ ]] || refuse 'OWNER must be prepended as 32 lowercase hex'
[[ ${REQUEST_SHA256-} =~ ^[0-9a-f]{64}$ ]] || refuse 'REQUEST_SHA256 must be prepended as 64 lowercase hex'
[ "${LAB_CONFIRM-}" = "--lab-confirm=k2:$OPERATION:$RUN" ] || refuse 'LAB_CONFIRM must be exactly --lab-confirm=k2:<OPERATION>:<RUN>'
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr '[:upper:]' '[:lower:]' < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
[ "$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)" = "$BOOT_ID" ] || refuse 'not the boot BOOT_ID names (lab02 rebooted?)'
python3 -I - "$RUN" "$OPERATION" "$OWNER" "$REQUEST_SHA256" <<'PY'
import datetime, hashlib, json, os, re, socket, stat, subprocess, sys, time

run_id, operation, owner, request_sha = sys.argv[1:5]
H = '/sys/fs/cgroup/system.slice/agents-cloud-helper.service'
PROFILE = '/etc/agents-cloud-services/smoke-profile.json'
HELPER_CONFIG = '/etc/agents-cloud-services/helper.json'
SOCKET = '/run/agents-cloud-helper/helper.sock'
STATE = '/run/agents-cloud-lab/lw5'
PATH = '/v1/linux-runtime/checkpoint/resume'
SCOPE = 'linux_checkpoint_resume'
CAUSE = 'x-agents-cloud-failure-cause'
MAX_BODY, MARGIN_S, REPLY_TIMEOUT_S = 65536, 3, 100
FENCE_STAGES = ('manager_projection', 'manager_fence')
d = os.path.join(STATE, run_id)
doc = {'payload': 'lw5-stale-grant', 'version': 1, 'run': run_id, 'operation': operation, 'owner': owner,
       'injected_fault': 'LW5 lab fault injection: one presentation of a captured pre-fence Resume grant for %s' % operation,
       'utc_start': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}
presented = {'recorded': False}


def finish(code, verdict):
    doc['verdict'], doc['exit'] = verdict, code
    doc['utc_end'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    if presented['recorded']:
        record('k2.result.json', {k: doc.get(k) for k in ('verdict', 'exit', 'reply', 'changed')})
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


def record(fname, content):
    os.makedirs(d, 0o700, exist_ok=True)
    try:
        fd = os.open(os.path.join(d, fname), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        return False
    try:
        os.write(fd, (json.dumps(content, sort_keys=True) + '\n').encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    return True


def when(v):
    """An RFC 3339 time from a grant or command as a UTC timestamp."""
    m = re.fullmatch(r'(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})', v or '')
    if not m:
        raise ValueError('unparsable time')
    t = datetime.datetime.strptime(m.group(1), '%Y-%m-%dT%H:%M:%S')
    off = 0 if m.group(3) == 'Z' else (1 if m.group(3)[0] == '+' else -1) * (int(m.group(3)[1:3]) * 3600 + int(m.group(3)[4:6]) * 60)
    frac = float('0' + m.group(2)) if m.group(2) else 0.0
    return (t - datetime.datetime(1970, 1, 1)).total_seconds() - off + frac


def entries(directory):
    out = []
    try:
        names = sorted(os.listdir(directory))
    except FileNotFoundError:
        return None
    for n in names:
        if n.startswith(operation):
            st = os.lstat(os.path.join(directory, n))
            out.append([n, stat.S_IFMT(st.st_mode), st.st_size, st.st_mtime_ns])
    return out


def listing_sha(directory):
    rows = []
    for root, dirs, files in os.walk(directory):
        dirs.sort()
        for n in sorted(files):
            st = os.lstat(os.path.join(root, n))
            rows.append('%s %d %d %o' % (os.path.relpath(os.path.join(root, n), directory), st.st_size, st.st_mtime_ns, st.st_mode))
    return hashlib.sha256('\n'.join(rows).encode()).hexdigest(), len(rows)


def file_sha(path):
    try:
        return hashlib.sha256(read(path, 1 << 22)).hexdigest()
    except FileNotFoundError:
        return None


def vmms():
    out = []
    for n in sorted(os.listdir('/proc/')):
        if n.isdigit():
            try:
                if read('/proc/%s/comm' % n).decode().strip() in ('firecracker', 'jailer'):
                    out.append(int(n))
            except OSError:
                pass
    return out


def snapshot(fleet, checkpoint):
    art = os.path.join(fleet, 'checkpoint-artifacts')
    lsha, count = listing_sha(os.path.join(art, checkpoint))
    return {'persistent_checkpoints': entries(os.path.join(fleet, 'persistent-checkpoints')),
            'persistent_ownership': entries(os.path.join(fleet, 'persistent-ownership')),
            'ownership_sha256': file_sha(os.path.join(art, checkpoint + '.ownership.json')),
            'artifact_listing_sha256': lsha, 'artifact_files': count,
            'leaf_present': os.path.lexists(os.path.join(H, 'persistent', operation)), 'vmms': vmms()}


def present(body, uid, gid):
    """One request over the helper socket as the helper's allowed client; returns (status, cause, body)."""
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r)
        try:
            if os.geteuid() == 0:
                os.setgroups([])
            os.setgid(gid)
            os.setuid(uid)
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(REPLY_TIMEOUT_S)
            s.connect(SOCKET)
            s.sendall(('POST %s HTTP/1.1\r\nHost: helper.invalid\r\nContent-Type: application/json\r\n'
                       'Content-Length: %d\r\nConnection: close\r\n\r\n' % (PATH, len(body))).encode() + body)
            reply = b''
            while len(reply) < MAX_BODY + 8192:
                chunk = s.recv(65536)
                if not chunk:
                    break
                reply += chunk
            os.write(w, reply[:MAX_BODY + 8192])
            os._exit(0)
        except BaseException as e:
            os.write(w, ('\0client %s' % type(e).__name__).encode())
            os._exit(1)
    os.close(w)
    reply = b''
    while True:
        chunk = os.read(r, 65536)
        if not chunk:
            break
        reply += chunk
    os.close(r)
    _, rc = os.waitpid(pid, 0)
    if rc != 0 or reply.startswith(b'\0'):
        return None, None, reply[1:200].decode('utf-8', 'replace')
    head, _, rest = reply.partition(b'\r\n\r\n')
    lines = head.decode('iso-8859-1').split('\r\n')
    m = re.fullmatch(r'HTTP/1\.[01] (\d{3}) .*', lines[0] if lines else '')
    if not m:
        return None, None, 'unparsable reply'
    headers = {}
    for l in lines[1:]:
        k, _, v = l.partition(':')
        headers[k.strip().lower()] = v.strip()
    return int(m.group(1)), headers.get(CAUSE, '')[:512], rest[:512].decode('utf-8', 'replace')


# ---------- checks, nothing sent ----------
try:
    req = os.path.join(d, 'k2-request.json')
    st = os.lstat(req)
    if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or stat.S_IMODE(st.st_mode) != 0o600 or st.st_nlink != 1 or st.st_size > MAX_BODY:
        refuse('the captured request must be a root-owned 0600 regular file with one link, at most 64 KiB')
    body = read(req, MAX_BODY + 1)
    if hashlib.sha256(body).hexdigest() != request_sha:
        refuse('the captured request does not match REQUEST_SHA256')
    q = json.loads(body)
    if not isinstance(q, dict) or sorted(q) != ['command', 'grant']:
        refuse('the captured request must be exactly {"command","grant"}')
    c, g = q['command'], q['grant']
    resume = c.get('checkpoint_resume') or {}
    p = g.get('payload') or {}
    if c.get('version') != 5 or (resume.get('identity') or {}).get('operation_id') != operation:
        refuse('the captured command is not a version-5 checkpoint resume of OPERATION')
    if p.get('scope') != SCOPE or p.get('operation_id') != operation:
        refuse('the captured grant is not a %s grant for OPERATION' % SCOPE)
    checkpoint = (resume.get('manifest') or {}).get('checkpoint_id', '')
    if not re.fullmatch(r'[0-9a-f]{32}', checkpoint):
        refuse('the captured command names no checkpoint')
    issued, expires = when(p.get('issued_at')), when(p.get('expires_at'))
    ws = json.loads(read(PROFILE))['workspace']
    fleet = os.path.join(ws, 'fleet', owner)
    fence = os.path.join(fleet, 'persistent-checkpoints', operation + '.abort-intent.json')
    try:
        fst = os.lstat(fence)
    except FileNotFoundError:
        refuse('no abort fence for OPERATION (%s.abort-intent.json)' % operation)
    if not stat.S_ISREG(fst.st_mode):
        refuse('the abort fence is not a regular file')
    if os.path.lexists(os.path.join(fleet, 'persistent-checkpoints', operation + '.resume-intent.json')):
        refuse('OPERATION already has a resume intent (claimed): not a pre-claim stale grant')
    if not issued < fst.st_mtime:
        refuse('the grant was issued at or after the fence was written')
    cfg = json.loads(read(HELPER_CONFIG))
    uid, gid = cfg['allowed_uid'], cfg['socket_gid']
    if not (isinstance(uid, int) and isinstance(gid, int) and 0 < uid < 65534 and 0 < gid < 65534):
        refuse('the helper client UID/GID are not plain service IDs')
    r = subprocess.run(['systemctl', 'show', '-p', 'ActiveState,SubState', 'agents-cloud-helper.service'],
                       stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
    if r.stdout.decode().split() != ['ActiveState=active', 'SubState=running']:
        refuse('the helper unit is not active/running')
    before = snapshot(fleet, checkpoint)
    if before['leaf_present']:
        refuse('a leaf for OPERATION exists (a launch)')
    if before['ownership_sha256'] is None:
        refuse('the checkpoint ownership record is missing')
    left = expires - time.time()
    if left < MARGIN_S:
        refuse('the grant expires in %.1f s (needs at least %d s): it is no longer still-valid' % (left, MARGIN_S))
except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
    refuse('a pre-check failed: %s %s' % (type(e).__name__, str(e)[:120]))
doc.update(checkpoint=checkpoint, grant_issued_at=p['issued_at'], grant_expires_at=p['expires_at'],
           command_sha256=p.get('command_sha256'), fence_mtime=fst.st_mtime, before=before, request_sha256=request_sha,
           client_uid=uid, client_gid=gid)
if not record('k2.present.json', {'run': run_id, 'operation': operation, 'request_sha256': request_sha, 'before': before,
                                  'utc': doc['utc_start']}):
    refuse('a presentation is already recorded for this RUN (never retry)')
presented['recorded'] = True

# ---------- the one presentation ----------
left = expires - time.time()
doc['grant_seconds_left_at_send'] = round(left, 2)
if left < 1:
    finish(3, 'grant_expired_before_send_not_sent')
status, cause, text = present(body, uid, gid)
doc['reply'] = {'status': status, 'failure_cause': cause, 'body': text}
time.sleep(1)
after = snapshot(fleet, checkpoint)
doc['after'] = after
doc['changed'] = sorted(k for k in after if k != 'vmms' and after[k] != before[k])  # VMMs are recorded, not compared
if status is None:
    finish(4, 'no_reply_STOP')
if 200 <= status < 300:
    finish(4, 'resume_accepted_after_fence_STOP')
if status == 403:
    finish(3, 'grant_refused_fence_not_tested')
if status == 409 and doc['changed']:
    finish(4, 'refused_but_state_changed_STOP')
if status == 409:
    try:
        typed = json.loads(cause)
        by_fence = isinstance(typed, dict) and typed.get('class') == 'recovery_required' and typed.get('stage') in FENCE_STAGES
    except ValueError:
        by_fence = False
    if by_fence:
        finish(0, 'refused_before_claim')
    finish(3, 'refused_not_by_the_fence_not_tested')
finish(4, 'unexpected_reply_STOP')
PY
