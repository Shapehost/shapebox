# lab02 QGA payload (MUTATING, lab fault injection): the LW9 A7 node-agent kill
# in the middle of one publication upload
# (docs/runbooks/object-store-provider-acceptance.md, A7). One run sends at most
# ONE SIGKILL, to the node agent's MainPID, and changes nothing else. Prepend:
#   BOOT_ID=<lowercase boot UUID>          the boot the window runs in
#   RUN=lw9-<YYYYMMDD>-<1..12 [a-z0-9]>    the window's run ID
#   ENDPOINT, REGION, BUCKET, PREFIX, CA_FILE, CRED_FILE, PROJECT
#                                          as for lw9-store.sh (store reads only)
#   PUBLICATION=<32 hex>                   the publication being uploaded
#   NODE_STATE=/<path>                     the node agent's state directory
#   WAIT_S=<10..3600>                      how long to wait for mid-upload
#   LAB_CONFIRM=--lab-confirm=a7:<PUBLICATION>:<RUN>
#
# It refuses (nothing frozen or signalled) unless: the values match their forms
# and LAB_CONFIRM; root on lab02 in BOOT_ID; agents-cloud-node.service is
# active/running for at least 70 s, its MainPID is in its cgroup and that
# cgroup's cgroup.freeze reads 0; the project's publications/ listing is empty
# (a fresh fixture project, so any chunk under it is this upload's); and no A7
# run is recorded for this RUN (/run/agents-cloud-lab/lw9/<RUN>/a7.kill.json,
# O_EXCL). Then, until WAIT_S, it polls for MID-UPLOAD: the node journal
# <NODE_STATE>/publications/<PUBLICATION>.json is prepared without a result,
# at least one chunk is under the project's chunks/ prefix and the manifest is
# absent. At mid-upload it freezes the node unit's cgroup (cgroup.freeze = 1,
# confirmed by cgroup.events within 1 s), and while frozen (at most 4 s) checks
# again: no journal result, no manifest, every command-inbox/*.json non-empty
# JSON (an empty inbox record would make the restarted agent refuse its inbox;
# then it thaws and tries again, at most 3 times), MainPID unchanged and in the
# cgroup. Only then it sends SIGKILL through a pidfd opened on MainPID, and
# thaws on every path. It then waits up to 30 s for systemd's kill proof
# (ExecMainPID the old MainPID, ExecMainCode=2, ExecMainStatus=9) and up to
# 60 s for the restarted unit, and lists the store again.
# SIGHUP, SIGINT and SIGTERM while frozen are recorded, never cut the thaw short,
# and stop the kill (missed:signal).
# Exit: 0 killed, proven and restarted; 2 refused; 3 missed (nothing signalled:
# missed:passed, missed:deadline, missed:inbox, missed:freeze, missed:pid,
# missed:signal); 4 the thaw, the kill proof or the restart failed (a stop).
# Output: one JSON document. The credential is never printed.
set -u
refuse() { echo "refused: $*"; exit 2; }
path_ok() { [[ $1 =~ ^/[A-Za-z0-9._/-]{1,255}$ ]] && [[ $1 != *..* ]] && [[ $1 != */ ]]; }
[[ ${BOOT_ID-} =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] || refuse 'BOOT_ID must be prepended as the lowercase boot UUID'
[[ ${RUN-} =~ ^lw9-20[0-9]{6}-[a-z0-9]{1,12}$ ]] || refuse 'RUN must be prepended as lw9-<YYYYMMDD>-<1..12 [a-z0-9]>'
[[ ${ENDPOINT-} =~ ^https://[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?:[1-9][0-9]{0,4}$ ]] && [ "${ENDPOINT##*:}" -le 65535 ] || refuse 'ENDPOINT must be https://<host>:<port>'
[[ ${REGION-} =~ ^[a-z0-9-]{1,63}$ ]] || refuse 'REGION must match the node backend region form'
[[ ${BUCKET-} =~ ^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$ ]] && [[ $BUCKET != *..* ]] || refuse 'BUCKET must be an S3 bucket name'
[[ ${PREFIX-} =~ ^[A-Za-z0-9_-]{1,128}(/[A-Za-z0-9_-]{1,128}){0,7}$ ]] || refuse 'PREFIX must be the node backend prefix (segments [A-Za-z0-9_-])'
path_ok "${CA_FILE-}" || refuse 'CA_FILE must be an absolute path'
path_ok "${CRED_FILE-}" || refuse 'CRED_FILE must be an absolute path'
[[ ${PROJECT-} =~ ^[A-Za-z0-9_-]{1,128}$ ]] || refuse 'PROJECT must be the project ID'
[[ ${PUBLICATION-} =~ ^[0-9a-f]{32}$ ]] || refuse 'PUBLICATION must be 32 lowercase hex'
path_ok "${NODE_STATE-}" || refuse 'NODE_STATE must be the node state directory, an absolute path'
[[ ${WAIT_S-} =~ ^[1-9][0-9]{1,3}$ ]] && [ "$WAIT_S" -ge 10 ] && [ "$WAIT_S" -le 3600 ] || refuse 'WAIT_S must be 10..3600'
[ "${LAB_CONFIRM-}" = "--lab-confirm=a7:$PUBLICATION:$RUN" ] || refuse 'LAB_CONFIRM must be exactly --lab-confirm=a7:<PUBLICATION>:<RUN>'
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr '[:upper:]' '[:lower:]' < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
[ "$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)" = "$BOOT_ID" ] || refuse 'not the boot BOOT_ID names (lab02 rebooted?)'
python3 -I - "$RUN" "$ENDPOINT" "$REGION" "$BUCKET" "$PREFIX" "$CA_FILE" "$CRED_FILE" "$PROJECT" "$PUBLICATION" "$NODE_STATE" "$WAIT_S" <<'PY'
import hashlib, hmac, http.client, json, os, re, signal, ssl, stat, subprocess, sys, time, urllib.parse
import xml.etree.ElementTree as ET

run_id, endpoint, region, bucket, prefix, ca_file, cred_file, project, publication, node_state = sys.argv[1:11]
wait_s = int(sys.argv[11])
STATE = '/run/agents-cloud-lab/lw9'
UNIT = 'agents-cloud-node.service'
CG = '/sys/fs/cgroup/system.slice/agents-cloud-node.service'
PACING_S, FREEZE_CONFIRM_S, FREEZE_MAX_S, ATTEMPTS, POLL_S = 70, 1.0, 4.0, 3, 0.2
KILL_PROOF_S, RESTART_S = 30, 60
PROJECT_PREFIX = '%s/projects/%s/' % (prefix, project)
MANIFEST_KEY = PROJECT_PREFIX + 'publications/%s/manifest-v1.json' % publication
JOURNAL = os.path.join(node_state, 'publications', publication + '.json')
INBOX = os.path.join(node_state, 'command-inbox')
UNIT_PROPS = ('MainPID', 'ExecMainPID', 'ExecMainCode', 'ExecMainStatus', 'ActiveState', 'SubState', 'NRestarts',
              'ActiveEnterTimestampMonotonic')
doc = {'payload': 'lw9-upload-kill', 'version': 1, 'run': run_id, 'project': project, 'publication': publication,
       'injected_fault': 'LW9 A7 lab fault injection: one SIGKILL of the node agent during the upload of publication %s' % publication,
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
    out = json.dumps(doc, sort_keys=True, separators=(',', ':'))
    if claim['fd'] is not None:
        os.ftruncate(claim['fd'], 0)
        os.pwrite(claim['fd'], out.encode(), 0)
        os.fsync(claim['fd'])
        os.close(claim['fd'])
        claim['fd'] = None
    print(out)
    sys.exit(code)


claim = {'fd': None}


def refuse(why):
    doc['refused'] = why
    finish(2, 'refused')


def sha(b):
    return hashlib.sha256(b).hexdigest()


# --- s3 client: identical in lw9-store.sh and lw9-upload-kill.sh ---
class S3Error(Exception):
    pass


def _q(s, keep_slash):
    return urllib.parse.quote(s, safe='-_.~/' if keep_slash else '-_.~')


def _mac(key, msg):
    return hmac.new(key, msg.encode('utf-8'), hashlib.sha256).digest()


def sigv4(method, host, path, query, headers, payload_sha256, amz_date, key_id, secret, region):
    """The headers of one request signed with AWS Signature Version 4 (service s3)."""
    h = {}
    for k, v in headers.items():
        h[k.lower()] = ' '.join(str(v).split())
    h['host'] = host
    h['x-amz-date'] = amz_date
    h['x-amz-content-sha256'] = payload_sha256
    names = sorted(h)
    canonical = '\n'.join([method, _q(path, True), '&'.join('%s=%s' % (_q(k, False), _q(v, False)) for k, v in sorted(query)),
                           ''.join('%s:%s\n' % (n, h[n]) for n in names), ';'.join(names), payload_sha256])
    scope = '%s/%s/s3/aws4_request' % (amz_date[:8], region)
    to_sign = '\n'.join(['AWS4-HMAC-SHA256', amz_date, scope, hashlib.sha256(canonical.encode('utf-8')).hexdigest()])
    k = _mac(('AWS4' + secret).encode('utf-8'), amz_date[:8])
    for part in (region, 's3', 'aws4_request'):
        k = _mac(k, part)
    signature = hmac.new(k, to_sign.encode('utf-8'), hashlib.sha256).hexdigest()
    h['authorization'] = 'AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s' % (key_id, scope, ';'.join(names), signature)
    return h


def _private_file(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_nlink != 1 or st.st_size > limit:
            raise S3Error('%s: not a single-link regular file of this user within %d bytes' % (path, limit))
        return st, os.read(fd, limit + 1)
    finally:
        os.close(fd)


def load_credential(path):
    st, raw = _private_file(path, 1024)
    if st.st_mode & 0o077:
        raise S3Error('credential file is readable by others')
    lines = raw.split(b'\n')
    if len(lines) not in (2, 3) or (len(lines) == 3 and lines[2] != b''):
        raise S3Error('credential file must hold exactly two lines')
    key_id, secret = lines[0].decode('ascii', 'replace'), lines[1].decode('ascii', 'replace')
    if not re.fullmatch(r'[A-Za-z0-9]{3,128}', key_id) or not re.fullmatch(r'[\x21-\x7e]{8,256}', secret):
        raise S3Error('credential file lines have the wrong form')
    return key_id, secret


def _local(tag):
    return tag.rsplit('}', 1)[-1]


def _child(el, name):
    for c in el:
        if _local(c.tag) == name:
            return c.text or ''
    return None


class S3:
    def __init__(self, endpoint, region, bucket, ca_file, credential, timeout=30):
        u = urllib.parse.urlsplit(endpoint)
        self.host, self.port = u.hostname, u.port
        st, _ = _private_file(ca_file, 1 << 16)
        if st.st_mode & 0o022:
            raise S3Error('CA file is writable by others')
        self.ctx = ssl.create_default_context(cafile=ca_file)
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        self.region, self.bucket, self.timeout = region, bucket, timeout
        self.key_id, self.secret = credential
        self.requests = 0

    def call(self, method, key, query=(), body=b'', limit=1 << 20, timeout=None):
        path = '/' + self.bucket + ('/' + key if key else '')
        query = list(query)
        headers = sigv4(method, '%s:%d' % (self.host, self.port), path, query, {}, sha(body), time.strftime('%Y%m%dT%H%M%SZ', time.gmtime()),
                        self.key_id, self.secret, self.region)
        if method == 'PUT':
            headers['content-length'] = str(len(body))
            headers['content-type'] = 'application/octet-stream'
        url = _q(path, True) + ('?' + '&'.join('%s=%s' % (_q(k, False), _q(v, False)) for k, v in query) if query else '')
        self.requests += 1
        conn = http.client.HTTPSConnection(self.host, self.port, context=self.ctx, timeout=timeout or self.timeout)
        try:
            conn.request(method, url, body=body if method == 'PUT' else None, headers=headers)
            r = conn.getresponse()
            if method == 'GET' and any(len(r.headers.get_all(k, [])) > 1
                                       for k in ('Content-Length', 'Transfer-Encoding')):
                raise S3Error('duplicate GET framing header')
            data = r.read(limit + 1) if method != 'HEAD' else b''
            if len(data) > limit:
                raise S3Error('%s response exceeds %d bytes' % (method, limit))
            return r.status, dict((k.lower(), v) for k, v in r.getheaders()), data
        except (OSError, http.client.HTTPException) as e:
            raise S3Error('%s failed: %s' % (method, type(e).__name__))
        finally:
            conn.close()

    def get(self, key, limit, timeout=None):
        status, headers, body = self.call('GET', key, limit=limit, timeout=timeout)
        # A bounded HTTPResponse.read may silently return a partial body on EOF.
        length = headers.get('content-length')
        transfer = headers.get('transfer-encoding')
        if not ((transfer is None and length == str(len(body))) or
                (length is None and transfer and transfer.lower() == 'chunked')):
            raise S3Error('incomplete or ambiguous GET response')
        if status == 404:
            self.confirm_missing(key, body)
            return None
        if status != 200:
            raise S3Error('GET answered %d' % status)
        return body, headers.get('x-amz-version-id', '')

    def confirm_missing(self, key, body):
        # A proxy or a missing bucket can also return 404. Never echo the
        # service response, which may contain private request details.
        message = 'GET 404 did not confirm NoSuchKey'
        if len(body) > 65536 or b'<!' in body or b'\x00' in body:
            raise S3Error(message)
        try:
            root = ET.fromstring(body.decode('utf-8'))
        except (ET.ParseError, UnicodeError, ValueError):
            raise S3Error(message) from None
        if root.tag not in ('Error', '{http://s3.amazonaws.com/doc/2006-03-01/}Error'):
            raise S3Error(message)
        namespace = root.tag[:-len('Error')]
        for field, expected in (('Code', 'NoSuchKey'), ('Key', key), ('BucketName', self.bucket)):
            rows = [child for child in root.iter() if _local(child.tag) == field]
            if not rows and field != 'Code':
                continue
            if (len(rows) != 1 or rows[0] not in root or rows[0].tag != namespace + field
                    or len(rows[0]) or rows[0].text != expected):
                raise S3Error(message)

    def head(self, key, timeout=None):
        started = time.monotonic()
        status, _, _ = self.call('HEAD', key, timeout=timeout)
        if status == 200:
            return True
        if status != 404:
            raise S3Error('HEAD answered %d' % status)
        # HEAD has no error body. Spend only the remaining probe budget.
        remaining = (timeout or self.timeout) - (time.monotonic() - started)
        if remaining <= 0:
            raise S3Error('manifest probe timed out')
        return self.get(key, 65536, timeout=remaining) is not None

    def put(self, key, body):
        status, h, _ = self.call('PUT', key, body=body)
        if status != 200:
            raise S3Error('PUT answered %d' % status)
        return h.get('x-amz-version-id', '')

    def _xml(self, data):
        try:
            return ET.fromstring(data)
        except ET.ParseError:
            raise S3Error('listing is not XML')

    def list_keys(self, prefix, pages=10, max_keys=1000):
        out, token = [], None
        for _ in range(pages):
            q = [('list-type', '2'), ('max-keys', str(max_keys)), ('prefix', prefix)]
            if token:
                q.append(('continuation-token', token))
            status, _, data = self.call('GET', '', q)
            if status != 200:
                raise S3Error('ListObjectsV2 answered %d' % status)
            root = self._xml(data)
            for c in root:
                if _local(c.tag) == 'Contents':
                    out.append((_child(c, 'Key'), int(_child(c, 'Size') or 0)))
            if _child(root, 'IsTruncated') != 'true':
                return out
            token = _child(root, 'NextContinuationToken')
            if not token:
                raise S3Error('truncated listing without a continuation token')
        raise S3Error('listing exceeds %d pages' % pages)

    def list_versions(self, prefix, pages=10):
        out, marker = [], None
        for _ in range(pages):
            q = [('versions', ''), ('max-keys', '1000'), ('prefix', prefix)]
            if marker:
                q += [('key-marker', marker[0]), ('version-id-marker', marker[1])]
            status, _, data = self.call('GET', '', q)
            if status != 200:
                raise S3Error('ListObjectVersions answered %d' % status)
            root = self._xml(data)
            for c in root:
                kind = _local(c.tag)
                if kind in ('Version', 'DeleteMarker'):
                    out.append({'key': _child(c, 'Key'), 'version_id': _child(c, 'VersionId') or '', 'latest': _child(c, 'IsLatest') == 'true',
                                'delete_marker': kind == 'DeleteMarker', 'size': int(_child(c, 'Size') or 0)})
            if _child(root, 'IsTruncated') != 'true':
                return out
            marker = (_child(root, 'NextKeyMarker'), _child(root, 'NextVersionIdMarker'))
            if not marker[0]:
                raise S3Error('truncated version listing without a marker')
        raise S3Error('version listing exceeds %d pages' % pages)
# --- end s3 client ---


def read(path, limit=1 << 16):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        return os.read(fd, limit).decode('utf-8', 'replace')
    finally:
        os.close(fd)


def unit():
    out = subprocess.run(['systemctl', 'show', UNIT] + ['-p' + p for p in UNIT_PROPS], capture_output=True, text=True, timeout=10)
    props = dict(line.split('=', 1) for line in out.stdout.splitlines() if '=' in line)
    if out.returncode != 0 or any(p not in props for p in UNIT_PROPS):
        raise OSError('systemctl show %s failed' % UNIT)
    return props


def procs():
    return [int(x) for x in read(CG + '/cgroup.procs').split()]


def frozen():
    for line in read(CG + '/cgroup.events').splitlines():
        if line.startswith('frozen '):
            return line.split()[1] == '1'
    raise OSError('cgroup.events has no frozen line')


def write_freeze(value):
    fd = os.open(CG + '/cgroup.freeze', os.O_WRONLY | os.O_NOFOLLOW)
    try:
        os.write(fd, value.encode())
    finally:
        os.close(fd)


def journal():
    """None if absent, else (prepared, result) of the node's publication journal record."""
    try:
        raw = read(JOURNAL, 1 << 17)
    except FileNotFoundError:
        return None
    try:
        rec = json.loads(raw)
    except ValueError:
        return ('partial', None)
    if not isinstance(rec, dict):
        return ('partial', None)
    return (bool(rec.get('prepared')), bool(rec.get('result')))


def inbox_complete():
    try:
        names = sorted(os.listdir(INBOX))
    except FileNotFoundError:
        return True, 0
    n = 0
    for name in names:
        if not name.endswith('.json'):
            continue
        n += 1
        p = os.path.join(INBOX, name)
        st = os.lstat(p)
        if not stat.S_ISREG(st.st_mode) or st.st_size == 0:
            return False, n
        try:
            if not isinstance(json.loads(read(p, 1 << 20)), dict):
                return False, n
        except ValueError:
            return False, n
    return True, n


def kill_main(pid):
    fd = os.pidfd_open(pid)
    try:
        signal.pidfd_send_signal(fd, signal.SIGKILL)
    finally:
        os.close(fd)


def chunk_count(s3):
    return len(s3.list_keys(PROJECT_PREFIX + 'chunks/', pages=1))


def attempt(s3, pid):
    """One freeze, judge and (maybe) kill. Returns 'killed' or a missed:<why>; always thaws."""
    guard['quiet'] += 1
    try:
        write_freeze('1')
        doc['frozen_at'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
        t0 = time.monotonic()
        try:
            # Socket timeouts apply per read. Bound the complete frozen
            # verification, disarming before either signal delivery or thaw.
            def deadline(*_):
                raise S3Error('frozen verification timed out')

            previous = signal.signal(signal.SIGALRM, deadline)
            try:
                remaining = FREEZE_MAX_S - (time.monotonic() - t0)
                if remaining <= 0:
                    return 'missed:deadline'
                signal.setitimer(signal.ITIMER_REAL, remaining)
                while not frozen():
                    if time.monotonic() - t0 > FREEZE_CONFIRM_S:
                        return 'missed:freeze'
                    time.sleep(0.01)
                j = journal()
                if j is None or j[0] is not True or j[1]:
                    return 'missed:passed'
                if s3.head(MANIFEST_KEY, timeout=2):
                    return 'missed:passed'
                ok, n = inbox_complete()
                doc['inbox_records'] = n
                if not ok:
                    return 'missed:inbox'
                if unit()['MainPID'] != str(pid) or pid not in procs():
                    return 'missed:pid'
            finally:
                signal.setitimer(signal.ITIMER_REAL, 0)
                signal.signal(signal.SIGALRM, previous)
            if 'signal' in doc:
                return 'missed:signal'
            if time.monotonic() - t0 >= FREEZE_MAX_S:
                return 'missed:deadline'
            kill_main(pid)
            doc['killed_pid'], doc['killed_at'] = pid, time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
            return 'killed'
        finally:
            for _ in range(3):
                try:
                    write_freeze('0')
                    break
                except OSError:
                    time.sleep(0.1)
            t1 = time.monotonic()
            while time.monotonic() - t1 < 2:
                try:
                    if not frozen():
                        break
                except OSError:
                    pass
                time.sleep(0.01)
            else:
                doc['thaw'] = 'unconfirmed'
            doc['frozen_s'] = round(time.monotonic() - t0, 3)
    finally:
        guard['quiet'] -= 1


def main():
    for s in SIGNALS:
        signal.signal(s, on_signal)
    s3 = S3(endpoint, region, bucket, ca_file, load_credential(cred_file))
    u = unit()
    pid = int(u['MainPID'])
    up = float(read('/proc/uptime').split()[0])
    doc['unit_before'] = u
    if u['ActiveState'] != 'active' or u['SubState'] != 'running' or pid <= 0:
        refuse('%s is not active/running' % UNIT)
    if up - int(u['ActiveEnterTimestampMonotonic']) / 1e6 < PACING_S:
        refuse('%s has been active for less than %d s' % (UNIT, PACING_S))
    if pid not in procs():
        refuse('MainPID is not in %s' % CG)
    if read(CG + '/cgroup.freeze').strip() != '0':
        refuse('cgroup.freeze does not read 0')
    st = os.lstat(node_state)
    if not stat.S_ISDIR(st.st_mode):
        refuse('NODE_STATE is not a directory')
    listed = s3.list_keys(PROJECT_PREFIX + 'publications/')
    if listed:
        refuse('the project already holds a manifest: use a fresh fixture project')
    d = os.path.join(STATE, run_id)
    os.makedirs(d, 0o700, exist_ok=True)
    st = os.lstat(d)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        refuse('%s is not a private directory of this user' % d)
    try:
        claim['fd'] = os.open(os.path.join(d, 'a7.kill.json'), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        refuse('an A7 run is already recorded for this RUN')
    deadline, tries, polls = time.monotonic() + wait_s, 0, 0
    while True:
        if time.monotonic() > deadline:
            doc['polls'] = polls
            finish(3, 'missed:deadline')
        polls += 1
        j = journal()
        if j is not None and j[1]:
            finish(3, 'missed:passed')
        if j is None or j[0] is not True:
            time.sleep(POLL_S)
            continue
        if s3.head(MANIFEST_KEY):
            finish(3, 'missed:passed')
        n = chunk_count(s3)
        if n == 0:
            time.sleep(POLL_S)
            continue
        doc['chunks_before_freeze'], doc['polls'] = n, polls
        tries += 1
        outcome = attempt(s3, pid)
        doc['attempts'] = tries
        if doc.get('thaw') == 'unconfirmed':
            finish(4, 'fault')
        if outcome == 'killed':
            break
        if outcome == 'missed:inbox' and tries < ATTEMPTS:
            time.sleep(1)
            continue
        finish(3, outcome)
    t = time.monotonic()
    while True:
        u = unit()
        if u['ExecMainPID'] == str(pid) and u['ExecMainCode'] == '2' and u['ExecMainStatus'] == '9':
            doc['kill_proof'] = {k: u[k] for k in ('ExecMainPID', 'ExecMainCode', 'ExecMainStatus')}
            break
        if time.monotonic() - t > KILL_PROOF_S:
            doc['unit_after'] = u
            finish(4, 'fault')
        time.sleep(0.2)
    t = time.monotonic()
    while True:
        u = unit()
        if u['ActiveState'] == 'active' and u['SubState'] == 'running' and u['MainPID'] not in ('0', str(pid)):
            doc['unit_after'] = u
            break
        if time.monotonic() - t > RESTART_S:
            doc['unit_after'] = u
            finish(4, 'fault')
        time.sleep(0.5)
    doc['after'] = {'chunks': chunk_count(s3), 'manifest_present': s3.head(MANIFEST_KEY)}
    finish(0, 'killed')


try:
    main()
except Interrupted:
    finish(4 if 'killed_pid' in doc else 3, 'interrupted')
except (S3Error, OSError, ssl.SSLError, ValueError, subprocess.SubprocessError) as e:
    doc['failure'] = '%s: %s' % (type(e).__name__, str(e)[:200])
    finish(4 if 'killed_pid' in doc or 'frozen_at' in doc else 2, 'fault' if 'killed_pid' in doc or 'frozen_at' in doc else 'refused')
PY
