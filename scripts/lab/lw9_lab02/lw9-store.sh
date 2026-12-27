# lab02 QGA payload: the LW9 object-store reads and the A6 chunk tamper
# (docs/runbooks/object-store-provider-acceptance.md, A6-A8). MODE=observe or MODE=verify only
# reads. MODE=tamper and MODE=repair are MUTATING (labelled lab fault injection):
# each writes ONE object, a chunk of one fixture publication, with the test
# administrator's credential. Prepend:
#   BOOT_ID=<lowercase boot UUID>          the boot the window runs in
#   RUN=lw9-<YYYYMMDD>-<1..12 [a-z0-9]>    the window's run ID
#   MODE=observe|verify|tamper|repair
#   ENDPOINT=https://<host>:<port>         the provider endpoint (OBJ-1), no path
#   REGION=<region>                        as in the node's publication backend
#   BUCKET=<PUB>                           the publication bucket
#   PREFIX=<prefix>                        the node backend's object prefix
#   CA_FILE=/<path>                        the OBJ-2 CA PEM on lab02 (root-owned)
#   CRED_FILE=/<path>                      the test-administrator credential on
#                                          lab02: root-owned, mode 0600 or 0400,
#                                          one link; line 1 key ID, line 2 secret
#   PROJECT=<project ID>
#   PUBLICATION=<32 hex>                   the fixture publication
#   MANIFEST_SHA256=<64 hex>|none          the control plane's pin of the
#                                          publication (none: observe only)
#   NODE_STATE=/<path>|none                the node agent's state directory:
#                                          observe then also prints the pin the
#                                          node journal holds (the control
#                                          plane's verified decision)
# For MODE=tamper and MODE=repair only:
#   LAB_CONFIRM=--lab-confirm=a6:<PUBLICATION>:<RUN>
#
# observe: lists every object version and delete marker under
#   <PREFIX>/projects/<PROJECT>/ (ListObjectVersions, at most 10 pages of 1000)
#   and prints counts per manifest and for the chunks, the current chunk keys
#   (up to 2048) and their digest, and for PUBLICATION its manifest state, the
#   pin check and how many of its referenced chunks are current. With NODE_STATE
#   it also reads <NODE_STATE>/publications/<PUBLICATION>.json (read-only) and
#   prints result.manifest_sha256 and completion.decision.manifest_sha256: the
#   source of MANIFEST_SHA256 for the other modes.
# verify: require the CP pin and NODE_STATE=none. Read both disks' stored
#   objects and recheck the manifest. Bounded to 512 extents, 600 seconds.
# tamper (A6): refuses unless the project's publications/ listing holds exactly
#   PUBLICATION's manifest (chunks are shared within a project), the manifest's
#   bytes hash to MANIFEST_SHA256, and the chosen chunk (the first stored extent
#   of the root disk, else of the data disk) hashes to its manifest digest. The
#   restore reads the root disk first, so each 2 s retry of a held restore stops
#   at its first chunk read instead of re-reading the whole root disk. It
#   saves the chunk's bytes and a record under /run/agents-cloud-lab/lw9/<RUN>/
#   (O_EXCL, once per RUN) BEFORE it writes, then PUTs the same bytes with one
#   byte inverted (a new current version; nothing is deleted) and reads back.
# repair: once per RUN, PUTs the saved bytes back if, and only if, the current
#   object is exactly the tampered bytes; if it already holds the original bytes
#   it writes nothing. It never deletes an object or a version.
# Exit: 0 done; 2 refused (nothing written); 3 observation failed (observe or verify);
# 4 a write or its read-back failed, or the object is in a third state (a stop).
# Output: one JSON document. The credential is never printed, logged or passed
# on a command line; no request header is printed.
set -u
refuse() { echo "refused: $*"; exit 2; }
path_ok() { [[ $1 =~ ^/[A-Za-z0-9._/-]{1,255}$ ]] && [[ $1 != *..* ]] && [[ $1 != */ ]]; }
[[ ${BOOT_ID-} =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] || refuse 'BOOT_ID must be prepended as the lowercase boot UUID'
[[ ${RUN-} =~ ^lw9-20[0-9]{6}-[a-z0-9]{1,12}$ ]] || refuse 'RUN must be prepended as lw9-<YYYYMMDD>-<1..12 [a-z0-9]>'
[[ ${MODE-} =~ ^(observe|verify|tamper|repair)$ ]] || refuse 'MODE must be observe, verify, tamper or repair'
[[ ${ENDPOINT-} =~ ^https://[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?:[1-9][0-9]{0,4}$ ]] && [ "${ENDPOINT##*:}" -le 65535 ] || refuse 'ENDPOINT must be https://<host>:<port>'
[[ ${REGION-} =~ ^[a-z0-9-]{1,63}$ ]] || refuse 'REGION must match the node backend region form'
[[ ${BUCKET-} =~ ^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$ ]] && [[ $BUCKET != *..* ]] || refuse 'BUCKET must be an S3 bucket name'
[[ ${PREFIX-} =~ ^[A-Za-z0-9_-]{1,128}(/[A-Za-z0-9_-]{1,128}){0,7}$ ]] || refuse 'PREFIX must be the node backend prefix (segments [A-Za-z0-9_-])'
path_ok "${CA_FILE-}" || refuse 'CA_FILE must be an absolute path'
path_ok "${CRED_FILE-}" || refuse 'CRED_FILE must be an absolute path'
[[ ${PROJECT-} =~ ^[A-Za-z0-9_-]{1,128}$ ]] || refuse 'PROJECT must be the project ID'
[[ ${PUBLICATION-} =~ ^[0-9a-f]{32}$ ]] || refuse 'PUBLICATION must be 32 lowercase hex'
[[ ${MANIFEST_SHA256-} =~ ^([0-9a-f]{64}|none)$ ]] || refuse 'MANIFEST_SHA256 must be 64 lowercase hex or none'
[ "${NODE_STATE-}" = none ] || path_ok "${NODE_STATE-}" || refuse 'NODE_STATE must be the node state directory (absolute path) or none'
if [ "$MODE" = observe ] || [ "$MODE" = verify ]; then
  if [ "$MODE" = verify ]; then
    [ "$MANIFEST_SHA256" != none ] || refuse 'verify needs the MANIFEST_SHA256 pin'
    [ "$NODE_STATE" = none ] || refuse 'verify requires NODE_STATE=none'
  fi
  [ -z "${LAB_CONFIRM+set}" ] || refuse 'LAB_CONFIRM is only for tamper and repair'
else
  [ "$MANIFEST_SHA256" != none ] || refuse 'tamper and repair need the MANIFEST_SHA256 pin'
  [ "${LAB_CONFIRM-}" = "--lab-confirm=a6:$PUBLICATION:$RUN" ] || refuse 'LAB_CONFIRM must be exactly --lab-confirm=a6:<PUBLICATION>:<RUN>'
fi
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr '[:upper:]' '[:lower:]' < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
[ "$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)" = "$BOOT_ID" ] || refuse 'not the boot BOOT_ID names (lab02 rebooted?)'
python3 -I - "$RUN" "$MODE" "$ENDPOINT" "$REGION" "$BUCKET" "$PREFIX" "$CA_FILE" "$CRED_FILE" "$PROJECT" "$PUBLICATION" "$MANIFEST_SHA256" "$NODE_STATE" <<'PY'
import hashlib, hmac, http.client, json, os, re, ssl, stat, sys, time, urllib.parse
import xml.etree.ElementTree as ET

run_id, mode, endpoint, region, bucket, prefix, ca_file, cred_file, project, publication, pin, node_state = sys.argv[1:13]
STATE = '/run/agents-cloud-lab/lw9'
CHUNK_MAX = 8 << 20
MANIFEST_MAX = 32 << 20
KEYS_SHOWN = 2048
PROJECT_PREFIX = '%s/projects/%s/' % (prefix, project)
MANIFEST_KEY = PROJECT_PREFIX + 'publications/%s/manifest-v1.json' % publication
MANIFEST_RE = re.compile(r'^publications/([0-9a-f]{32})/manifest-v1\.json$')
CHUNK_RE = re.compile(r'^chunks/(raw|gzip)/([0-9a-f]{64})$')
doc = {'payload': 'lw9-store', 'version': 1, 'run': run_id, 'mode': mode, 'project': project, 'publication': publication,
       'endpoint': endpoint, 'bucket': bucket, 'prefix': prefix, 'utc_start': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}
readonly = mode in ('observe', 'verify')
if not readonly:
    doc['injected_fault'] = 'LW9 A6 lab fault injection: one chunk of publication %s overwritten by the test administrator' % publication


def finish(code, verdict):
    doc['exit'] = code
    if readonly:
        doc['observation'] = verdict
    else:
        doc['verdict'] = verdict
    doc['utc_end'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    print(json.dumps(doc, sort_keys=True, separators=(',', ':')))
    sys.exit(code)


def refuse(why):
    doc['refused'] = why
    finish(2, 'refused')


def fail(why):
    doc['failure'] = why
    finish(3 if readonly else 4, 'refused' if readonly else 'fault')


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


def referenced(raw, disks=None):
    """(version, [(key below the project prefix, digest, stored bytes)]) of a manifest, root disk first (the restore's read order)."""
    def unique(pairs):
        values = dict(pairs)
        if len(values) != len(pairs):
            raise ValueError('duplicate manifest field')
        return values
    m = json.loads(raw.decode('utf-8'), object_pairs_hook=unique)
    version = m.get('version')
    if type(version) is not int or version not in (1, 2) or m.get('project_id') != project:
        raise ValueError('manifest version or project differs')
    keys = []
    if disks is not None:
        if m['format'] != ('raw-zero-v1' if version == 1 else 'raw-zero-gzip-v2') or m['chunk_bytes'] != CHUNK_MAX:
            raise ValueError('unsupported manifest format')
        if sum(len(m[role]['extents']) for role in disks) > 512:
            raise ValueError('too many extents')
    for disk in ('root', 'data'):
        offset = 0
        for e in m[disk]['extents']:
            if disks is not None:
                if (e['role'] != disk or type(e['offset']) is not int or e['offset'] != offset
                        or type(e['length']) is not int or not 0 < e['length'] <= CHUNK_MAX):
                    raise ValueError('invalid extent range')
                offset += e['length']
            enc = e['encoding']
            if enc == 'zero':
                continue
            if version == 1 and enc == 'raw':
                digest, size = e['sha256'], e['length']
            elif version == 2 and enc in ('raw', 'gzip'):
                digest, size = e['stored_sha256'], e['stored_bytes']
            else:
                raise ValueError('unknown extent encoding')
            if not re.fullmatch(r'[0-9a-f]{64}', digest) or type(size) is not int or not 0 < size <= CHUNK_MAX:
                raise ValueError('extent digest or size has the wrong form')
            keys.append(('chunks/%s/%s' % ('raw' if version == 1 else enc, digest), digest, size))
            if disks is not None:
                disks[disk].add(keys[-1][0])
        if disks is not None and (not disks[disk] or offset != m[disk]['bytes']):
            raise ValueError('incomplete fixture disk')
    return version, keys


def verify(s3):
    import signal

    read_object = s3.get

    def expired(*_):
        raise S3Error('verification time limit reached')

    signal.signal(signal.SIGALRM, expired)
    signal.alarm(600)
    try:
        manifest = read_object(MANIFEST_KEY, 1 << 20)
        if manifest is None or sha(manifest[0]) != pin:
            fail('manifest absent or pin differs')
        disks = {'root': set(), 'data': set()}
        try:
            version, refs = referenced(manifest[0], disks)
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            fail('invalid or oversized verification fixture')
        objects = {}
        for key, digest, size in refs:
            if objects.setdefault(key, (digest, size)) != (digest, size):
                fail('conflicting stored lengths')
        verified = set()
        faults = []
        for key, (digest, size) in objects.items():
            got = read_object(PROJECT_PREFIX + key, CHUNK_MAX)
            if got is None:
                faults.append({'key': key, 'status': 404, 'reason': 'store_missing'})
            elif len(got[0]) != size or sha(got[0]) != digest:
                faults.append({'key': key, 'status': 200, 'reason': 'integrity_mismatch'})
            else:
                verified.add(key)
        if read_object(MANIFEST_KEY, 1 << 20) != manifest:
            fail('manifest or manifest version changed during verification')
        doc['target'] = {'manifest_sha256': pin, 'version': version, 'unique_objects': len(objects),
                         'fault_count': len(faults), 'faults': faults[:16],
                         'disks': {role: {'referenced': len(keys), 'verified': len(keys & verified)}
                                   for role, keys in disks.items()}}
        if faults:
            fail('referenced objects missing or corrupt')
    finally:
        signal.alarm(0)


def observe(s3):
    entries = s3.list_versions(PROJECT_PREFIX)
    keys = {}
    for v in entries:
        if not v['key'] or not v['key'].startswith(PROJECT_PREFIX):
            raise S3Error('listing returned a key outside the project prefix')
        keys.setdefault(v['key'][len(PROJECT_PREFIX):], []).append(v)
    manifests, chunks, other = {}, {'keys': 0, 'current': 0, 'noncurrent_versions': 0, 'delete_markers': 0}, {}
    current_chunks = []
    for rel in sorted(keys):
        vs = keys[rel]
        latest = [v for v in vs if v['latest']]
        state = 'absent' if not latest else ('delete_marker' if latest[0]['delete_marker'] else 'object')
        markers = sum(1 for v in vs if v['delete_marker'])
        m, c = MANIFEST_RE.match(rel), CHUNK_RE.match(rel)
        if m:
            manifests[m.group(1)] = {'current': state, 'versions': len(vs) - markers, 'delete_markers': markers}
        elif c:
            chunks['keys'] += 1
            chunks['delete_markers'] += markers
            chunks['noncurrent_versions'] += sum(1 for v in vs if not v['latest'] and not v['delete_marker'])
            if state == 'object':
                chunks['current'] += 1
                current_chunks.append(rel)
        else:
            top = rel.split('/', 1)[0]
            other[top] = other.get(top, 0) + 1
    doc['manifests'], doc['chunks'], doc['other_keys'] = manifests, chunks, other
    doc['current_chunk_keys_sha256'] = sha('\n'.join(current_chunks).encode())
    doc['current_chunk_keys'] = current_chunks[:KEYS_SHOWN]
    doc['current_chunk_keys_truncated'] = len(current_chunks) > KEYS_SHOWN
    target = {'manifest': manifests.get(publication, {}).get('current', 'absent')}
    if target['manifest'] == 'object':
        got = s3.get(MANIFEST_KEY, MANIFEST_MAX)
        if got is None:
            raise S3Error('manifest vanished between listing and read')
        target['manifest_sha256'] = sha(got[0])
        target['pin'] = 'not_checked' if pin == 'none' else ('match' if target['manifest_sha256'] == pin else 'differs')
        try:
            _, refs = referenced(got[0])
        except (ValueError, KeyError, TypeError) as e:
            target['referenced'] = 'unreadable: %s' % type(e).__name__
        else:
            unique = sorted(set(k for k, _, _ in refs))
            present = set(current_chunks)
            target['referenced_chunks'] = len(unique)
            target['referenced_current'] = sum(1 for k in unique if k in present)
            target['referenced_missing'] = [k for k in unique if k not in present][:16]
    doc['target'] = target
    if node_state != 'none':
        doc['node_journal'] = node_journal()


def node_journal():
    path = os.path.join(node_state, 'publications', publication + '.json')
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return {'present': False}
    try:
        rec = json.loads(os.read(fd, 1 << 17).decode('utf-8'))
    except ValueError:
        return {'present': True, 'readable': False}
    finally:
        os.close(fd)
    if not isinstance(rec, dict):
        return {'present': True, 'readable': False}
    out = {'present': True, 'readable': True}
    for name, path in (('result_manifest_sha256', ('result', 'manifest_sha256')),
                       ('decision_manifest_sha256', ('completion', 'decision', 'manifest_sha256')),
                       ('decision_outcome', ('completion', 'decision', 'outcome'))):
        v = rec
        for k in path:
            v = v.get(k) if isinstance(v, dict) else None
        out[name] = v if isinstance(v, str) else None
    return out


def run_dir():
    d = os.path.join(STATE, run_id)
    os.makedirs(d, 0o700, exist_ok=True)
    st = os.lstat(d)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        refuse('%s is not a private directory of this user' % d)
    return d


def create(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
    finally:
        os.close(fd)


def tamper(s3, d):
    record, original = os.path.join(d, 'a6.tamper.json'), os.path.join(d, 'a6.original.bin')
    if os.path.lexists(record) or os.path.lexists(original):
        refuse('a tamper is already recorded for this RUN')
    listed = sorted(k for k, _ in s3.list_keys(PROJECT_PREFIX + 'publications/'))
    doc['project_manifests'] = len(listed)
    if listed != [MANIFEST_KEY]:
        refuse('the project must hold exactly this publication\'s manifest: chunks are shared within a project')
    got = s3.get(MANIFEST_KEY, MANIFEST_MAX)
    if got is None or sha(got[0]) != pin:
        refuse('the manifest is absent or its bytes differ from MANIFEST_SHA256')
    try:
        version, refs = referenced(got[0])
    except (ValueError, KeyError, TypeError) as e:
        refuse('the manifest cannot be read: %s' % type(e).__name__)
    if not refs:
        refuse('the publication has no stored chunk')
    rel, digest, size = refs[0]
    key = PROJECT_PREFIX + rel
    chunk = s3.get(key, CHUNK_MAX)
    if chunk is None:
        refuse('the chosen chunk is missing')
    data, version_id = chunk
    if sha(data) != digest or len(data) != size:
        refuse('the chosen chunk already differs from the manifest')
    flip = len(data) // 2
    corrupt = data[:flip] + bytes([data[flip] ^ 0xff]) + data[flip + 1:]
    doc['tamper'] = rec = {'key': rel, 'manifest_version': version, 'bytes': len(data), 'original_sha256': digest,
                           'original_version_id': version_id, 'tampered_sha256': sha(corrupt), 'inverted_offset': flip}
    create(original, data)
    create(record, json.dumps(rec, sort_keys=True).encode())
    doc['write'] = 'started'
    rec['tampered_version_id'] = s3.put(key, corrupt)
    doc['write'] = 'done'
    back = s3.get(key, CHUNK_MAX)
    if back is None or sha(back[0]) != rec['tampered_sha256']:
        fail('read-back after the tamper does not return the tampered bytes')
    finish(0, 'tampered')


def repair(s3, d):
    record, original, receipt = (os.path.join(d, n) for n in ('a6.tamper.json', 'a6.original.bin', 'a6.repair.json'))
    if not os.path.lexists(record):
        refuse('no tamper is recorded for this RUN')
    if os.path.lexists(receipt):
        refuse('a repair is already recorded for this RUN')
    _, raw = _private_file(record, 1 << 16)
    rec = json.loads(raw.decode())
    _, data = _private_file(original, CHUNK_MAX)
    if not CHUNK_RE.match(rec.get('key', '')) or sha(data) != rec.get('original_sha256'):
        refuse('the saved bytes do not match the tamper record')
    doc['tamper'] = rec
    key = PROJECT_PREFIX + rec['key']
    cur = s3.get(key, CHUNK_MAX)
    if cur is None:
        fail('the chunk is absent (deleted or collected); nothing written')
    now = sha(cur[0])
    if now == rec['original_sha256']:
        doc['repair'] = 'already_original'
    elif now == rec['tampered_sha256']:
        doc['write'] = 'started'
        doc['repaired_version_id'] = s3.put(key, data)
        doc['write'] = 'done'
        back = s3.get(key, CHUNK_MAX)
        if back is None or sha(back[0]) != rec['original_sha256']:
            fail('read-back after the repair does not return the original bytes')
        doc['repair'] = 'repaired'
    else:
        fail('the chunk holds neither the original nor the tampered bytes; nothing written')
    create(receipt, json.dumps({'repair': doc['repair']}, sort_keys=True).encode())
    finish(0, doc['repair'])


try:
    client = S3(endpoint, region, bucket, ca_file, load_credential(cred_file))
    if mode == 'observe':
        observe(client)
        finish(0, 'complete')
    elif mode == 'verify':
        verify(client)
        finish(0, 'verified')
    elif mode in ('tamper', 'repair'):
        d = run_dir()
        (tamper if mode == 'tamper' else repair)(client, d)
    else:
        refuse('unknown mode')
except (S3Error, OSError, ssl.SSLError, ValueError) as e:
    if not readonly and 'write' not in doc:
        refuse('before any write: %s: %s' % (type(e).__name__, str(e)[:200]))
    fail('%s: %s' % (type(e).__name__, str(e)[:200]))
PY
