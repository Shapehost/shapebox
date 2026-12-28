"""Tests for the LW9 A6-A8 drivers in scripts/lab/lw9_lab02/.

Run from the repository root under the Mac interpreters (/bin/bash 3.2,
/usr/bin/python3 3.9) or in a Linux container with python3 and openssl:
  python3 -B -m unittest discover -s scripts/lab -p 'test_lw9_lab02*.py'

Nothing here reaches a lab host or a real object store. The two QGA payloads
run past their lab02 checks on a relocated temporary root (etc, sys, proc,
run) with a fake `id` and `systemctl`, a fake cgroup tree and node state
directory, against a fake versioned S3 endpoint served over HTTPS with a
throw-away CA made by `openssl`. The fake endpoint checks every request's AWS
Signature Version 4 with its own implementation; the payloads' signer is also
checked against the AWS documentation's example. A watcher thread plays the
kernel (cgroup.events follows cgroup.freeze) and systemd (kill proof, restart)
for the A7 kill, whose pidfd call is replaced by a recorder. The A8 driver runs
against a fake `vmctl` with a scripted control plane. The pin rows are checked
by test_lw9_lab02_pins.py.
"""
import contextlib
import gzip
import io
import hashlib
import hmac
import importlib.util
import json
import os
import re
import shlex
import shutil
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from xml.sax.saxutils import escape

LAB = Path(__file__).resolve().parent
DIR = LAB / 'lw9_lab02'
BASH = '/bin/bash'
LAB02_UUID = 'cb9d447f-5fc1-4e42-9358-4db0d7925d83'
BOOT = 'd7a1d856-0f6c-4926-9782-064907e41b68'
PATH_RE = re.compile(r'(?<![\w.$/-])/(?:etc|sys|proc|run)(?=/)')
RUN = 'lw9-20261201-t1'
PROJECT = 'proj-a6'
PUB = 'a' * 32
OTHER = 'b' * 32
KEY_ID, SECRET = 'AKIDLW9TEST01', 'lw9/fake+secret=NotReal0123'
REGION, BUCKET, PREFIX = 'lab-1', 'pub-bucket', 'agents/lab02'
OPENSSL = shutil.which('openssl')


def text(name):
    return (DIR / name).read_text()


def python_body(name):
    t = text(name)
    return t[t.index("<<'PY'"):].split('\n', 1)[1].rsplit('\nPY\n', 1)[0]


def s3_block(name):
    t = python_body(name)
    a = t.index('# --- s3 client: identical')
    return t[a:t.index('# --- end s3 client ---')]


def write(path, content, mode=0o644):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content)
    os.chmod(str(path), mode)


def sha(b):
    return hashlib.sha256(b).hexdigest()


# ------------------------------------------------------------ fake S3 ------
def _enc(s):
    return urllib.parse.quote(s, safe='-_.~')


def expected_signature(method, raw_path, headers, body):
    """An independent SigV4 check of one received request; returns an error or None."""
    auth = headers.get('Authorization', '')
    m = re.fullmatch(r'AWS4-HMAC-SHA256 Credential=([A-Za-z0-9]+)/([0-9]{8})/([a-z0-9-]+)/s3/aws4_request, '
                     r'SignedHeaders=([a-z0-9;-]+), Signature=([0-9a-f]{64})', auth)
    if not m:
        return 'malformed authorization'
    key_id, day, region, signed, signature = m.groups()
    if key_id != KEY_ID or region != REGION:
        return 'wrong credential scope'
    names = signed.split(';')
    for required in ('host', 'x-amz-content-sha256', 'x-amz-date'):
        if required not in names:
            return 'unsigned ' + required
    if headers.get('x-amz-content-sha256') != sha(body):
        return 'payload hash mismatch'
    amz_date = headers.get('x-amz-date', '')
    if amz_date[:8] != day:
        return 'date mismatch'
    path, _, query = raw_path.partition('?')
    pairs = sorted(urllib.parse.parse_qsl(query, keep_blank_values=True))
    creq = '\n'.join([method, path, '&'.join(_enc(k) + '=' + _enc(v) for k, v in pairs),
                      ''.join('%s:%s\n' % (n, ' '.join(headers.get(n, '').split())) for n in names), signed, sha(body)])
    sts = '\n'.join(['AWS4-HMAC-SHA256', amz_date, '%s/%s/s3/aws4_request' % (day, region), sha(creq.encode())])
    k = ('AWS4' + SECRET).encode()
    for part in (day, region, 's3', 'aws4_request'):
        k = hmac.new(k, part.encode(), hashlib.sha256).digest()
    if hmac.new(k, sts.encode(), hashlib.sha256).hexdigest() != signature:
        return 'signature mismatch'
    return None


class FakeS3:
    """A versioned bucket. objects: key -> [(version_id, bytes or None for a delete marker)], oldest first."""

    def __init__(self, certfile, keyfile):
        self.objects, self.requests, self.errors = {}, [], []
        self.page, self.serial, self.lock = 1000, 0, threading.Lock()
        self.fail = {}  # (method, kind) -> status
        self.ignore_put = False
        self.truncate = None
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def log_message(self, *a):
                pass

            def handle_any(self, method):
                n = int(self.headers.get('Content-Length') or 0)
                body = self.rfile.read(n) if n else b''
                status, headers, data = outer.handle(method, self.path, self.headers, body)
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                if method != 'HEAD':
                    if method == 'GET' and outer.truncate and self.path.endswith(outer.truncate):
                        data = data[:-1]
                        self.close_connection = True
                    self.wfile.write(data)

            def do_GET(self):
                self.handle_any('GET')

            def do_HEAD(self):
                self.handle_any('HEAD')

            def do_PUT(self):
                self.handle_any('PUT')

            def do_DELETE(self):
                self.handle_any('DELETE')

            def do_POST(self):
                self.handle_any('POST')

        self.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile, keyfile)
        self.server.socket = ctx.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def put_object(self, key, data):
        with self.lock:
            self.serial += 1
            self.objects.setdefault(key, []).append(('v%04d' % self.serial, data))

    def current(self, key):
        vs = self.objects.get(key)
        return vs[-1][1] if vs else None

    def handle(self, method, raw_path, headers, body):
        h = dict((k.lower(), v) for k, v in headers.items())
        h['Authorization'] = headers.get('Authorization', '')
        err = expected_signature(method, raw_path, h, body)
        path, _, query = raw_path.partition('?')
        q = dict(urllib.parse.parse_qsl(query, keep_blank_values=True))
        parts = urllib.parse.unquote(path).split('/', 2)
        bucket, key = parts[1], (parts[2] if len(parts) > 2 else '')
        kind = 'list' if 'list-type' in q else 'versions' if 'versions' in q else 'object'
        self.requests.append((method, kind, key or q.get('prefix', '')))
        if err:
            self.errors.append(err)
            return 403, {}, b'<Error><Code>SignatureDoesNotMatch</Code></Error>'
        if bucket != BUCKET or method not in ('GET', 'HEAD', 'PUT'):
            return 405, {}, b''
        if (method, kind, key) in self.fail:
            return self.fail[(method, kind, key)], {}, b''
        if (method, kind) in self.fail:
            return self.fail[(method, kind)], {}, b''
        with self.lock:
            if kind == 'object':
                if method == 'PUT':
                    if self.ignore_put:
                        return 200, {'x-amz-version-id': 'ignored'}, b''
                    self.serial += 1
                    vid = 'v%04d' % self.serial
                    self.objects.setdefault(key, []).append((vid, body))
                    return 200, {'x-amz-version-id': vid}, b''
                vs = self.objects.get(key)
                if not vs or vs[-1][1] is None:
                    error = ('<Error><Code>NoSuchKey</Code><Key>%s</Key><BucketName>%s</BucketName></Error>'
                             % (escape(key), escape(bucket))).encode()
                    headers = {'Content-Length': str(len(error))} if getattr(self, 'duplicate_length', False) else {}
                    return 404, headers, getattr(self, 'missing_body', error)
                return 200, {'x-amz-version-id': vs[-1][0]}, vs[-1][1]
            prefix = q.get('prefix', '')
            limit = min(int(q.get('max-keys', '1000')), self.page)
            if kind == 'list':
                keys = sorted(k for k, vs in self.objects.items() if k.startswith(prefix) and vs[-1][1] is not None)
                start = int(q.get('continuation-token', '0'))
                page = keys[start:start + limit]
                more = start + limit < len(keys)
                xml = ''.join('<Contents><Key>%s</Key><Size>%d</Size></Contents>' % (escape(k), len(self.current(k))) for k in page)
                tail = '<IsTruncated>%s</IsTruncated>' % ('true' if more else 'false')
                if more:
                    tail += '<NextContinuationToken>%d</NextContinuationToken>' % (start + limit)
                return 200, {}, ('<?xml version="1.0"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">%s%s'
                                 '</ListBucketResult>' % (xml, tail)).encode()
            rows = []
            for k in sorted(k for k in self.objects if k.startswith(prefix)):
                vs = self.objects[k]
                for i in range(len(vs) - 1, -1, -1):
                    rows.append((k, vs[i][0], i == len(vs) - 1, vs[i][1]))
            start = 0
            if 'key-marker' in q:
                start = [i for i, r in enumerate(rows) if (r[0], r[1]) == (q['key-marker'], q['version-id-marker'])][0] + 1
            page, more = rows[start:start + limit], start + limit < len(rows)
            xml = ''
            for k, vid, latest, data in page:
                tag = 'DeleteMarker' if data is None else 'Version'
                size = '' if data is None else '<Size>%d</Size>' % len(data)
                xml += '<%s><Key>%s</Key><VersionId>%s</VersionId><IsLatest>%s</IsLatest>%s</%s>' % (
                    tag, escape(k), vid, 'true' if latest else 'false', size, tag)
            tail = '<IsTruncated>%s</IsTruncated>' % ('true' if more else 'false')
            if more:
                tail += '<NextKeyMarker>%s</NextKeyMarker><NextVersionIdMarker>%s</NextVersionIdMarker>' % (escape(page[-1][0]), page[-1][1])
            return 200, {}, ('<ListVersionsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">%s%s</ListVersionsResult>' % (
                xml, tail)).encode()


def make_ca(d):
    """A throw-away CA and a localhost leaf certificate."""
    d = Path(d)
    conf = d / 'ext.cnf'
    conf.write_text('[req]\ndistinguished_name=dn\n[dn]\n[ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n'
                    '[leaf]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n'
                    'extendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\nsubjectKeyIdentifier=hash\n'
                    'authorityKeyIdentifier=keyid\n')

    def ossl(*a):
        r = subprocess.run([OPENSSL] + list(a), capture_output=True, text=True, cwd=str(d))
        if r.returncode != 0:
            raise AssertionError('openssl %s: %s' % (a[0], r.stderr[-400:]))
    ossl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'ca.key', '-out', 'ca.pem', '-days', '2', '-subj', '/CN=lw9 test CA',
         '-config', str(conf), '-extensions', 'ca')
    ossl('req', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'leaf.key', '-out', 'leaf.csr', '-subj', '/CN=localhost',
         '-config', str(conf))
    ossl('x509', '-req', '-in', 'leaf.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-out', 'leaf.pem', '-days', '2',
         '-extfile', str(conf), '-extensions', 'leaf')
    return d / 'ca.pem', d / 'leaf.pem', d / 'leaf.key'


def manifest(version, project, chunks):
    """chunks: list of (role, bytes, encoding); returns (manifest bytes, {key: stored bytes})."""
    stored, disks = {}, {'root': [], 'data': []}
    offset = {'root': 0, 'data': 0}
    for role, raw, enc in chunks:
        e = {'role': role, 'offset': offset[role], 'length': len(raw), 'encoding': enc, 'sha256': sha(raw)}
        offset[role] += len(raw)
        if enc == 'zero':
            e['sha256'] = sha(b'\0' * len(raw))
            if version == 2:
                e.update(stored_sha256='', stored_bytes=0)
        elif version == 1:
            stored['chunks/raw/' + sha(raw)] = raw
        else:
            body = gzip.compress(raw, mtime=0) if enc == 'gzip' else raw
            e.update(stored_sha256=sha(body), stored_bytes=len(body))
            stored['chunks/%s/%s' % (enc, sha(body))] = body
        disks[role].append(e)
    m = {'version': version, 'format': 'raw-zero-v1' if version == 1 else 'raw-zero-gzip-v2', 'chunk_bytes': 8 << 20, 'project_id': project,
         'snapshot_id': 'c' * 32, 'source_manifest_sha256': 'd' * 64}
    for role in ('root', 'data'):
        m[role] = {'bytes': offset[role] or 1, 'sha256': sha(b''.join(raw for name, raw, _ in chunks if name == role)), 'extents': disks[role]}
    return json.dumps(m, sort_keys=True).encode(), stored


@unittest.skipIf(OPENSSL is None, 'openssl is needed for the HTTPS fake')
class StoreFixture(unittest.TestCase):
    """A relocated root, credential and CA files, and a fake versioned S3 over HTTPS."""

    @classmethod
    def setUpClass(cls):
        cls.certdir = tempfile.mkdtemp(prefix='lw9ca-')
        cls.ca, cls.leaf, cls.key = make_ca(cls.certdir)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.certdir, True)

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix='lw9-'))
        self.addCleanup(shutil.rmtree, str(self.dir), True)
        self.root, self.fake, self.bin = self.dir / 'root', self.dir / 'fake', self.dir / 'bin'
        for d in (self.root, self.fake, self.bin):
            d.mkdir()
        write(self.root / 'etc/hostname', 'agents-cloud-m0-02\n')
        write(self.root / 'sys/class/dmi/id/product_uuid', LAB02_UUID.upper() + '\n')
        write(self.root / 'proc/sys/kernel/random/boot_id', BOOT + '\n')
        write(self.bin / 'id', '#!/bin/sh\necho "${FAKE_UID:-0}"\n', 0o755)
        self.cred = self.dir / 'cred'
        write(self.cred, '%s\n%s\n' % (KEY_ID, SECRET), 0o600)
        self.cafile = self.dir / 'ca.pem'
        shutil.copyfile(str(self.ca), str(self.cafile))
        os.chmod(str(self.cafile), 0o644)
        self.s3 = FakeS3(str(self.leaf), str(self.key))
        self.addCleanup(self.s3.close)
        self.env = {'PATH': '%s:/usr/bin:/bin:/usr/sbin:/sbin' % self.bin, 'HOME': str(self.dir), 'LC_ALL': 'C', 'FAKE': str(self.fake)}

    def values(self, **kw):
        v = {'BOOT_ID': BOOT, 'RUN': RUN, 'ENDPOINT': 'https://localhost:%d' % self.s3.port, 'REGION': REGION, 'BUCKET': BUCKET,
             'PREFIX': PREFIX, 'CA_FILE': str(self.cafile), 'CRED_FILE': str(self.cred), 'PROJECT': PROJECT, 'PUBLICATION': PUB}
        v.update(kw)
        return dict((k, x) for k, x in v.items() if x is not None)

    def compose(self, name, values, replace=()):
        t = PATH_RE.sub(lambda m: str(self.root) + m.group(0), text(name))
        for old, new in replace:
            self.assertEqual(t.count(old), 1, old)
            t = t.replace(old, new)
        return ''.join('%s=%s\n' % (k, shlex.quote(v)) for k, v in values.items()) + t

    def run_payload(self, name, values, replace=(), timeout=90, env=None):
        e = dict(self.env, **(env or {}))
        return subprocess.run([BASH, '-c', self.compose(name, values, replace)], capture_output=True, text=True, timeout=timeout, env=e)

    def result(self, r, code):
        self.assertEqual(r.returncode, code, r.stdout + r.stderr)
        lines = r.stdout.splitlines()
        self.assertEqual(len(lines), 1, r.stdout)
        if lines[0].startswith('refused: '):
            return lines[0]
        d = json.loads(lines[0])
        self.assertNotIn(SECRET, r.stdout + r.stderr)
        self.assertNotIn('Signature=', r.stdout + r.stderr)
        self.assertEqual(self.s3.errors, [])
        if code == 2:
            self.assertEqual(d.get('verdict'), 'refused', d)
            return d['refused'] if 'refused' in d else d['failure']
        return d

    def publish(self, version=1, project=PROJECT, pub=PUB, chunks=None):
        if chunks is None:
            chunks = [('root', os.urandom(3000), 'gzip' if version == 2 else 'raw'), ('root', b'\0' * 512, 'zero'), ('data', b'\0' * 4096, 'zero'),
                      ('data', os.urandom(5000), 'gzip' if version == 2 else 'raw'), ('data', os.urandom(700), 'raw')]
        raw, stored = manifest(version, project, chunks)
        base = '%s/projects/%s/' % (PREFIX, project)
        for k, b in stored.items():
            self.s3.put_object(base + k, b)
        self.s3.put_object(base + 'publications/%s/manifest-v1.json' % pub, raw)
        return sha(raw), stored, base


# ------------------------------------------------------------ text ---------
class Text(unittest.TestCase):
    def test_parse(self):
        for name in ('lw9-store.sh', 'lw9-upload-kill.sh'):
            self.assertEqual(subprocess.run([BASH, '-n', str(DIR / name)]).returncode, 0, name)
            compile(python_body(name), name, 'exec')
        compile(text('lw9_restore_race.py'), 'a8', 'exec')

    def test_the_s3_client_is_identical_in_both_payloads(self):
        self.assertEqual(s3_block('lw9-store.sh'), s3_block('lw9-upload-kill.sh'))

    def test_no_delete_or_other_method_and_put_only_in_tamper_and_repair(self):
        for name in ('lw9-store.sh', 'lw9-upload-kill.sh'):
            body = python_body(name)
            methods = set(re.findall(r"self\.call\('([A-Z]+)'", body))
            self.assertEqual(methods, {'GET', 'HEAD', 'PUT'}, name)
            self.assertNotIn('DELETE', body.replace("'DELETE'", ''))
            self.assertNotIn('POST', body)
        store = python_body('lw9-store.sh')
        callers = [m.start() for m in re.finditer(r's3\.put\(', store)]
        self.assertEqual(len(callers), 2)
        for pos in callers:
            fn = store.rfind('\ndef ', 0, pos)
            self.assertIn(store[fn:fn + 16].split('(')[0].split()[-1], ('tamper', 'repair'))
        self.assertNotIn('s3.put(', python_body('lw9-upload-kill.sh'))

    def test_one_signal_one_target_in_the_kill(self):
        body = python_body('lw9-upload-kill.sh')
        self.assertEqual(body.count('pidfd_send_signal'), 1)
        self.assertEqual(body.count('kill_main('), 2)  # definition and one call
        self.assertEqual(body.count('signal.SIGKILL'), 1)
        self.assertIsNone(re.search(r'os\.kill\(|killpg|systemctl.*(stop|restart|kill)', body))
        self.assertIn("['systemctl', 'show', UNIT]", body)

    def test_the_credential_never_reaches_argv_or_output(self):
        for name in ('lw9-store.sh', 'lw9-upload-kill.sh'):
            body = python_body(name)
            self.assertNotRegex(body, r"doc\[[^\]]*\] *= *[^\n]*secret")
            self.assertNotIn('print(', body.replace('print(out)', '').replace('print(json.dumps(doc', ''))
            shell = text(name).split("<<'PY'")[0]
            self.assertNotIn('$(cat "$CRED_FILE")', shell)
            self.assertNotIn('sed -n', shell)

    def test_refuses_bad_values_before_anything_runs(self):
        good = {'BOOT_ID': BOOT, 'RUN': RUN, 'MODE': 'observe', 'ENDPOINT': 'https://s3.lab:9000', 'REGION': REGION, 'BUCKET': BUCKET,
                'PREFIX': PREFIX, 'CA_FILE': '/etc/x/ca.pem', 'CRED_FILE': '/root/cred', 'PROJECT': PROJECT, 'PUBLICATION': PUB,
                'MANIFEST_SHA256': 'none', 'NODE_STATE': 'none'}
        bad = [('RUN', 'lw7-20261201-x'), ('RUN', 'lw9-20261201-'), ('MODE', 'delete'), ('ENDPOINT', 'http://s3.lab:9000'),
               ('ENDPOINT', 'https://s3.lab'), ('ENDPOINT', 'https://s3.lab:99999'), ('ENDPOINT', 'https://s3.lab:9000/x'),
               ('ENDPOINT', 'https://user@s3.lab:9000'), ('BUCKET', 'Pub'), ('BUCKET', 'a..b'), ('PREFIX', 'a//b'), ('PREFIX', '/a'),
               ('CA_FILE', 'ca.pem'), ('CA_FILE', '/etc/../ca'), ('CRED_FILE', '/root/cred/'), ('PROJECT', 'p q'),
               ('PUBLICATION', PUB.upper()), ('PUBLICATION', PUB[:-1]), ('MANIFEST_SHA256', 'x' * 64), ('BOOT_ID', BOOT.upper()),
               ('REGION', 'Lab'), ('PROJECT', "p';id"), ('NODE_STATE', 'state'), ('NODE_STATE', '')]
        for k, x in bad:
            v = dict(good, **{k: x})
            r = run_plain('lw9-store.sh', v)
            self.assertEqual((r.returncode, r.stdout.split(':')[0]), (2, 'refused'), (k, x, r.stdout))
            self.assertIn(k, r.stdout, (k, x))
        r = run_plain('lw9-store.sh', dict(good, LAB_CONFIRM='--lab-confirm=a6:%s:%s' % (PUB, RUN)))
        self.assertIn('LAB_CONFIRM is only for tamper and repair', r.stdout)
        for mode in ('tamper', 'repair'):
            for confirm in (None, '', '--lab-confirm=a6:%s:%s' % (OTHER, RUN), '--lab-confirm=a7:%s:%s' % (PUB, RUN),
                            '--lab-confirm=a6:%s:%s ' % (PUB, RUN)):
                v = dict(good, MODE=mode, MANIFEST_SHA256='f' * 64)
                if confirm is not None:
                    v['LAB_CONFIRM'] = confirm
                self.assertIn('LAB_CONFIRM must be exactly', run_plain('lw9-store.sh', v).stdout, (mode, confirm))
            v = dict(good, MODE=mode, LAB_CONFIRM='--lab-confirm=a6:%s:%s' % (PUB, RUN))
            self.assertIn('need the MANIFEST_SHA256 pin', run_plain('lw9-store.sh', v).stdout)
        kill = dict(good, NODE_STATE='/var/lib/node', WAIT_S='60', LAB_CONFIRM='--lab-confirm=a7:%s:%s' % (PUB, RUN))
        del kill['MODE'], kill['MANIFEST_SHA256']
        kill['NODE_STATE'] = '/var/lib/node'
        for k, x in (('WAIT_S', '9'), ('WAIT_S', '3601'), ('WAIT_S', '060'), ('NODE_STATE', 'state'), ('LAB_CONFIRM', '--lab-confirm=a7:x:y'),
                     ('LAB_CONFIRM', '--lab-confirm=a6:%s:%s' % (PUB, RUN))):
            r = run_plain('lw9-upload-kill.sh', dict(kill, **{k: x}))
            self.assertEqual((r.returncode, r.stdout.split(':')[0]), (2, 'refused'), (k, x))
            self.assertIn(k, r.stdout, (k, x))
        r = run_plain('lw9-upload-kill.sh', kill)  # this Mac is not lab02 (and usually not root)
        self.assertEqual(r.returncode, 2)
        self.assertRegex(r.stdout, r'^refused: (run as root|not lab02)')


def run_plain(name, values):
    header = ''.join('%s=%s\n' % (k, shlex.quote(v)) for k, v in values.items())
    e = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': tempfile.gettempdir(), 'LC_ALL': 'C'}
    return subprocess.run([BASH, '-c', header + text(name)], capture_output=True, text=True, timeout=30, env=e)


class SigV4(unittest.TestCase):
    def load(self):
        ns = {}
        exec(compile('import hashlib, hmac, urllib.parse\n' + s3_block('lw9-store.sh').split('\ndef _private_file')[0], 'sig', 'exec'), ns)
        return ns['sigv4']

    def test_aws_documentation_example_get_object(self):
        # "Example: GET Object" of the AWS S3 Signature Version 4 header documentation.
        h = self.load()('GET', 'examplebucket.s3.amazonaws.com', '/test.txt', [], {'Range': 'bytes=0-9'},
                        'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', '20130524T000000Z',
                        'AKIAIOSFODNN7EXAMPLE', 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY', 'us-east-1')
        self.assertEqual(h['authorization'], 'AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, '
                         'SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, '
                         'Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41')

    def test_query_and_path_encoding_agree_with_the_independent_check(self):
        sig = self.load()
        body = b'x'
        path = '/%s/%s/projects/p/chunks/raw/%s' % (BUCKET, PREFIX, 'a' * 64)
        q = [('prefix', 'a b/c+d='), ('versions', ''), ('key-marker', 'k~')]
        h = sig('PUT', 'localhost:9', path, q, {}, sha(body), '20261201T000000Z', KEY_ID, SECRET, REGION)
        raw = urllib.parse.quote(path, safe='-_.~/') + '?' + '&'.join('%s=%s' % (_enc(k), _enc(v)) for k, v in q)
        hdr = dict(h)
        hdr['Authorization'] = h['authorization']
        self.assertIsNone(expected_signature('PUT', raw, hdr, body))
        hdr['x-amz-date'] = '20261201T000001Z'
        self.assertEqual(expected_signature('PUT', raw, hdr, body), 'signature mismatch')


# ------------------------------------------------------------ lw9-store ----
class Store(StoreFixture):
    def store(self, mode, code, pin='none', replace=(), **kw):
        kw.setdefault('NODE_STATE', 'none')
        v = self.values(MODE=mode, MANIFEST_SHA256=pin, **kw)
        if mode not in ('observe', 'verify') and 'LAB_CONFIRM' not in kw:
            v['LAB_CONFIRM'] = '--lab-confirm=a6:%s:%s' % (PUB, RUN)
        return self.result(self.run_payload('lw9-store.sh', v, replace), code)

    def puts(self):
        return [r for r in self.s3.requests if r[0] == 'PUT']

    def test_off_lab02_and_non_root_are_refused_before_any_request(self):
        r = self.run_payload('lw9-store.sh', self.values(MODE='observe', MANIFEST_SHA256='none', NODE_STATE='none'), env={'FAKE_UID': '501'})
        self.assertEqual((r.returncode, r.stdout.strip()), (2, 'refused: run as root'))
        write(self.root / 'proc/sys/kernel/random/boot_id', BOOT.replace('d', 'e', 1) + '\n')
        r = self.run_payload('lw9-store.sh', self.values(MODE='observe', MANIFEST_SHA256='none', NODE_STATE='none'))
        self.assertIn('not the boot BOOT_ID names', r.stdout)
        write(self.root / 'sys/class/dmi/id/product_uuid', LAB02_UUID.replace('c', 'd', 1))
        self.assertIn('SMBIOS UUID', self.run_payload('lw9-store.sh', self.values(MODE='observe', MANIFEST_SHA256='none', NODE_STATE='none')).stdout)
        self.assertEqual(self.s3.requests, [])

    def test_verify_reads_both_disks_once_per_key_and_rechecks_manifest(self):
        for version in (1, 2):
            self.s3.requests.clear()
            pin, stored, base = self.publish(version)
            doc = self.store('verify', 0, pin=pin)
            self.assertEqual(doc['observation'], 'verified')
            self.assertNotIn('injected_fault', doc)
            self.assertEqual(doc['target'], dict(manifest_sha256=pin, version=version, unique_objects=3,
                             fault_count=0, faults=[], disks={'root': {'referenced': 1, 'verified': 1},
                                                             'data': {'referenced': 2, 'verified': 2}}))
            m = ('GET', 'object', base + 'publications/%s/manifest-v1.json' % PUB)
            self.assertEqual(self.s3.requests, [m] + [('GET', 'object', base + k) for k in stored] + [m])
        pin, _, _ = self.publish(chunks=[('root', b'shared', 'raw'), ('data', b'shared', 'raw')])
        self.assertEqual(self.store('verify', 0, pin=pin)['target']['unique_objects'], 1)

    def test_verify_short_transport_read_is_inconclusive(self):
        for version in (1, 2):
            self.s3.truncate = None
            pin, stored, _ = self.publish(version, chunks=[('root', b'a' * 4096, 'raw'),
                                                         ('data', b'b' * 4096, 'gzip' if version == 2 else 'raw')])
            self.assertEqual(self.store('verify', 0, pin=pin)['target']['unique_objects'], 2)
            self.s3.truncate = next(iter(stored))
            failed = self.store('verify', 3, pin=pin)
            self.assertNotIn('target', failed)
            self.assertEqual(self.puts(), [])

    def test_verify_distinguishes_missing_corrupt_and_denied_reads(self):
        pin, stored, base = self.publish(2)
        root, data = list(stored)[:2]
        self.s3.put_object(base + root, None)
        self.s3.put_object(base + data, b'x' * len(stored[data]))
        target = self.store('verify', 3, pin=pin)['target']
        self.assertEqual(target['faults'], [dict(key=root, status=404, reason='store_missing'),
                                            dict(key=data, status=200, reason='integrity_mismatch')])
        self.assertEqual(target['disks']['root']['verified'], 0)
        self.assertEqual(target['disks']['data']['verified'], 1)
        for status in (403, 503):
            self.s3.fail[('GET', 'object', base + data)] = status
            doc = self.store('verify', 3, pin=pin)
            self.assertNotIn('target', doc)
            self.assertIn(str(status), doc['failure'])
        self.assertEqual(self.puts(), [])

    def test_duplicate_lengths_do_not_prove_object_absence(self):
        pin, stored, base = self.publish()
        self.s3.put_object(base + next(iter(stored)), None)
        self.s3.duplicate_length = True
        doc = self.store('verify', 3, pin=pin)
        self.assertIn('duplicate GET framing header', doc['failure'])
        self.assertNotIn('target', doc)
        self.assertEqual(self.puts(), [])

    def test_verify_rejects_ambiguous_missing_object(self):
        pin, stored, base = self.publish(2)
        self.s3.put_object(base + next(iter(stored)), None)
        code = b'<Code>NoSuchKey</Code>'
        for body in (b'', b'<html>not found</html>', b'<Error><Code>NoSuchBucket</Code></Error>',
                     b'<Error>' + code * 2 + b'</Error>', b'<Error><Detail>' + code + b'</Detail></Error>',
                     b'<Error>' + code + b'<Key>other</Key></Error>',
                     b'<Error>' + code + b'<BucketName>other</BucketName></Error>',
                     b'<!DOCTYPE Error><Error>' + code + b'</Error>',
                     b'<Error>' + code + b' ' * 65536 + b'</Error>'):
            self.s3.missing_body = body
            with self.subTest(prefix=body[:40]):
                doc = self.store('verify', 3, pin=pin)
                self.assertNotIn('target', doc)
                self.assertIn('did not confirm NoSuchKey', doc['failure'])
        self.s3.missing_body = b'<Error xmlns="http://s3.amazonaws.com/doc/2006-03-01/">' + code + b'</Error>'
        self.assertEqual(self.store('verify', 3, pin=pin)['target']['faults'][0]['reason'], 'store_missing')
        self.assertEqual(self.puts(), [])

    def test_verify_refuses_unpinned_oversize_or_changing_fixture(self):
        pin, _, _ = self.publish()
        self.assertIn('MANIFEST_SHA256', self.store('verify', 2))
        self.assertIn('NODE_STATE', self.store('verify', 2, pin=pin, NODE_STATE='/state'))
        self.assertIn('LAB_CONFIRM', self.store('verify', 2, pin=pin, LAB_CONFIRM='yes'))
        self.assertEqual(self.s3.requests, [])
        self.assertNotIn('target', self.store('verify', 3, pin='0' * 64))
        changed = [("if read_object(MANIFEST_KEY, 1 << 20) != manifest:", "if read_object(MANIFEST_KEY, 1 << 20) != (manifest[0], 'other'):")]
        self.assertNotIn('target', self.store('verify', 3, pin=pin, replace=changed))
        self.s3.requests.clear()
        pin, _, _ = self.publish(chunks=[('root', b'x', 'raw')] * 512 + [('data', b'y', 'raw')])
        self.assertNotIn('target', self.store('verify', 3, pin=pin))
        self.assertEqual(len(self.s3.requests), 1)
        self.assertEqual(self.puts(), [])

    def test_observe_counts_versions_markers_and_the_pin(self):
        pin, stored, base = self.publish(version=2)
        self.s3.put_object(base + 'chunks/raw/' + 'f' * 64, b'orphan')
        self.s3.put_object(base + 'chunks/raw/' + 'f' * 64, None)  # a delete marker over a collected orphan
        self.s3.put_object(base + 'publications/%s/manifest-v1.json' % OTHER, b'{}')
        self.s3.put_object(base + 'publications/%s/manifest-v1.json' % OTHER, None)
        self.s3.put_object(base + 'progress/x', b'1')
        self.s3.put_object('%s/projects/%s-other/chunks/raw/%s' % (PREFIX, PROJECT, '1' * 64), b'other project')
        self.s3.page = 2  # force paging
        d = self.store('observe', 0, pin=pin)
        self.assertEqual(d['observation'], 'complete')
        self.assertEqual(d['manifests'], {PUB: {'current': 'object', 'versions': 1, 'delete_markers': 0},
                                          OTHER: {'current': 'delete_marker', 'versions': 1, 'delete_markers': 1}})
        self.assertEqual(d['chunks'], {'keys': 4, 'current': 3, 'noncurrent_versions': 1, 'delete_markers': 1})
        self.assertEqual(d['other_keys'], {'progress': 1})
        self.assertEqual(sorted(d['current_chunk_keys']), sorted(stored))
        self.assertEqual(d['current_chunk_keys_sha256'], sha('\n'.join(sorted(stored)).encode()))
        self.assertEqual(d['target'], {'manifest': 'object', 'manifest_sha256': pin, 'pin': 'match', 'referenced_chunks': 3,
                                       'referenced_current': 3, 'referenced_missing': []})
        self.assertEqual(self.puts(), [])
        d = self.store('observe', 0, pin='0' * 64)
        self.assertEqual(d['target']['pin'], 'differs')
        self.s3.objects[base + sorted(stored)[0]].append(('vx', None))
        d = self.store('observe', 0)
        self.assertEqual((d['target']['pin'], d['target']['referenced_current'], d['target']['referenced_missing']),
                         ('not_checked', 2, [sorted(stored)[0]]))

    def test_observe_reads_the_node_journal_pin(self):
        pin, stored, base = self.publish()
        state = self.dir / 'node'
        d = self.store('observe', 0, NODE_STATE=str(state))
        self.assertEqual(d['node_journal'], {'present': False})
        write(state / 'publications' / (PUB + '.json'), json.dumps({'version': 1, 'result': {'manifest_sha256': pin},
                                                                    'completion': {'decision': {'manifest_sha256': pin, 'outcome': 'verified'}}}))
        d = self.store('observe', 0, NODE_STATE=str(state))
        self.assertEqual(d['node_journal'], {'present': True, 'readable': True, 'result_manifest_sha256': pin,
                                             'decision_manifest_sha256': pin, 'decision_outcome': 'verified'})
        write(state / 'publications' / (PUB + '.json'), '{"version":')
        self.assertEqual(self.store('observe', 0, NODE_STATE=str(state))['node_journal'], {'present': True, 'readable': False})
        self.assertNotIn('node_journal', self.store('observe', 0))

    def test_observe_of_an_absent_publication_and_a_failing_store(self):
        d = self.store('observe', 0)
        self.assertEqual((d['manifests'], d['chunks']['keys'], d['target']), ({}, 0, {'manifest': 'absent'}))
        self.s3.fail[('GET', 'versions')] = 500
        d = self.store('observe', 3)
        self.assertEqual(d['observation'], 'refused')
        self.assertIn('ListObjectVersions answered 500', d['failure'])

    def test_observe_refuses_an_unbounded_listing_and_a_wrong_ca(self):
        self.publish()
        self.s3.page = 1
        for i in range(12):
            self.s3.put_object('%s/projects/%s/chunks/raw/%064x' % (PREFIX, PROJECT, i), b'x')
        src = 'def list_versions(self, prefix, pages=10):'
        d = self.store('observe', 3, replace=[(src, 'def list_versions(self, prefix, pages=3):')])
        self.assertIn('exceeds 3 pages', d['failure'])
        other = Path(tempfile.mkdtemp(prefix='lw9ca2-'))
        self.addCleanup(shutil.rmtree, str(other), True)
        ca2, _, _ = make_ca(other)
        shutil.copyfile(str(ca2), str(self.cafile))
        d = self.store('observe', 3)
        self.assertIn('SSL', d['failure'])

    def test_credential_and_ca_file_checks(self):
        for mode in (0o640, 0o604):
            os.chmod(str(self.cred), mode)
            self.assertIn('readable by others', self.store('observe', 3)['failure'])
        os.chmod(str(self.cred), 0o600)
        for content in ('%s\n' % KEY_ID, '%s\n%s\nextra\n' % (KEY_ID, SECRET), 'bad id\n%s\n' % SECRET, '%s\nshort\n' % KEY_ID):
            write(self.cred, content, 0o600)
            self.assertIn('credential file', self.store('observe', 3)['failure'], content)
        write(self.cred, '%s\n%s' % (KEY_ID, SECRET), 0o600)
        self.store('observe', 0)
        link = self.dir / 'cred-link'
        os.symlink(str(self.cred), str(link))
        self.assertIn('OSError', self.store('observe', 3, CRED_FILE=str(link))['failure'])
        os.link(str(self.cred), str(self.dir / 'cred-hard'))
        self.assertIn('single-link', self.store('observe', 3)['failure'])
        os.unlink(str(self.dir / 'cred-hard'))
        os.chmod(str(self.cafile), 0o666)
        self.assertIn('CA file is writable by others', self.store('observe', 3)['failure'])

    def test_tamper_then_repair(self):
        pin, stored, base = self.publish(version=1)
        d = self.store('tamper', 0, pin=pin)
        self.assertEqual(d['verdict'], 'tampered')
        t = d['tamper']
        data_keys = [k for k in stored if stored[k] is not None]
        key = t['key']
        self.assertIn(key, data_keys)
        original = stored[key]
        self.assertEqual(len(original), 3000)  # the first stored extent of the root disk, the restore's first read
        now = self.s3.current(base + key)
        self.assertEqual(len(now), len(original))
        diff = [i for i in range(len(now)) if now[i] != original[i]]
        self.assertEqual(diff, [len(original) // 2])
        self.assertEqual(now[diff[0]], original[diff[0]] ^ 0xff)
        self.assertEqual((t['original_sha256'], t['tampered_sha256'], t['inverted_offset']), (sha(original), sha(now), 1500))
        self.assertEqual(len(self.s3.objects[base + key]), 2)  # a new version; the original version is kept
        self.assertEqual(len(self.puts()), 1)
        run = self.root / 'run/agents-cloud-lab/lw9' / RUN
        self.assertEqual(oct(os.stat(str(run)).st_mode & 0o777), '0o700')
        self.assertEqual((run / 'a6.original.bin').read_bytes(), original)
        self.assertEqual(oct(os.stat(str(run / 'a6.original.bin')).st_mode & 0o777), '0o600')
        self.assertIn('already recorded', self.store('tamper', 2, pin=pin))
        self.assertEqual(len(self.puts()), 1)
        d = self.store('repair', 0, pin=pin)
        self.assertEqual(d['verdict'], 'repaired')
        self.assertEqual(self.s3.current(base + key), original)
        self.assertEqual(len(self.s3.objects[base + key]), 3)
        self.assertIn('repair is already recorded', self.store('repair', 2, pin=pin))
        self.assertEqual(len(self.puts()), 2)
        self.assertNotIn(('DELETE',), [r[:1] for r in self.s3.requests])

    def test_tamper_of_a_v2_gzip_chunk(self):
        pin, stored, base = self.publish(version=2)
        d = self.store('tamper', 0, pin=pin)
        self.assertTrue(d['tamper']['key'].startswith('chunks/gzip/'))
        self.assertEqual(d['tamper']['manifest_version'], 2)

    def test_tamper_falls_back_to_the_data_disk(self):
        pin, stored, base = self.publish(chunks=[('root', b'\0' * 64, 'zero'), ('data', os.urandom(100), 'raw')])
        d = self.store('tamper', 0, pin=pin)
        self.assertEqual(d['tamper']['bytes'], 100)

    def test_repair_writes_nothing_when_already_original_and_stops_on_a_third_state(self):
        pin, stored, base = self.publish()
        d = self.store('tamper', 0, pin=pin)
        key = base + d['tamper']['key']
        original = stored[d['tamper']['key']]
        self.s3.put_object(key, original)  # someone restored it
        d = self.store('repair', 0, pin=pin)
        self.assertEqual(d['verdict'], 'already_original')
        self.assertEqual(len(self.puts()), 1)
        shutil.rmtree(str(self.root / 'run'))
        d = self.store('tamper', 0, pin=pin)
        self.s3.put_object(key, b'third state')
        d = self.store('repair', 4, pin=pin)
        self.assertIn('neither the original nor the tampered', d['failure'])
        self.assertEqual(self.s3.current(key), b'third state')
        self.s3.put_object(key, None)
        d = self.store('repair', 4, pin=pin)
        self.assertIn('absent', d['failure'])

    def test_repair_refuses_without_a_record_or_with_changed_saved_bytes(self):
        pin, stored, base = self.publish()
        self.assertIn('no tamper is recorded', self.store('repair', 2, pin=pin))
        self.store('tamper', 0, pin=pin)
        p = self.root / 'run/agents-cloud-lab/lw9' / RUN / 'a6.original.bin'
        os.chmod(str(p), 0o600)
        b = p.read_bytes()
        p.write_bytes(b[:-1] + bytes([b[-1] ^ 1]))
        self.assertIn('do not match the tamper record', self.store('repair', 2, pin=pin))
        self.assertEqual(len(self.puts()), 1)

    def test_tamper_refusals_write_nothing(self):
        pin, stored, base = self.publish()
        self.assertIn('bytes differ from MANIFEST_SHA256', self.store('tamper', 2, pin='0' * 64))
        self.s3.put_object(base + 'publications/%s/manifest-v1.json' % OTHER, b'{}')
        self.assertIn('exactly this publication', self.store('tamper', 2, pin=pin))
        self.s3.objects[base + 'publications/%s/manifest-v1.json' % OTHER].append(('vd', None))
        first = [k for k in stored if k.startswith('chunks/') and len(stored[k]) == 3000][0]
        bad = bytearray(stored[first])
        bad[0] ^= 1
        self.s3.put_object(base + first, bytes(bad))  # same length, other bytes
        self.assertIn('already differs', self.store('tamper', 2, pin=pin))
        self.s3.objects[base + first].append(('vd2', None))
        self.assertIn('chosen chunk is missing', self.store('tamper', 2, pin=pin))
        self.assertEqual(len(self.puts()), 0)
        self.assertFalse((self.root / 'run/agents-cloud-lab/lw9' / RUN / 'a6.tamper.json').exists())

    def test_tamper_refuses_a_manifest_of_another_project_or_without_chunks(self):
        raw, _ = manifest(1, 'someone-else', [('data', os.urandom(10), 'raw')])
        self.s3.put_object('%s/projects/%s/publications/%s/manifest-v1.json' % (PREFIX, PROJECT, PUB), raw)
        self.assertIn('cannot be read', self.store('tamper', 2, pin=sha(raw)))
        raw, _ = manifest(1, PROJECT, [('data', b'\0' * 10, 'zero')])
        self.s3.put_object('%s/projects/%s/publications/%s/manifest-v1.json' % (PREFIX, PROJECT, PUB), raw)
        self.assertIn('no stored chunk', self.store('tamper', 2, pin=sha(raw)))

    def test_a_failed_put_or_an_ignored_put_is_a_fault(self):
        pin, stored, base = self.publish()
        self.s3.fail[('PUT', 'object')] = 503
        d = self.store('tamper', 4, pin=pin)
        self.assertEqual((d['verdict'], d['write']), ('fault', 'started'))
        self.assertIn('PUT answered 503', d['failure'])
        shutil.rmtree(str(self.root / 'run'))
        del self.s3.fail[('PUT', 'object')]
        self.s3.ignore_put = True
        d = self.store('tamper', 4, pin=pin)
        self.assertIn('read-back after the tamper', d['failure'])

    def test_a_store_error_before_the_write_is_a_refusal(self):
        pin, stored, base = self.publish()
        self.s3.fail[('GET', 'object')] = 500
        self.assertIn('before any write', self.store('tamper', 2, pin=pin))


# ------------------------------------------------------------ A7 -----------
FAKE_SYSTEMCTL = r'''#!/usr/bin/python3
import json, os, sys
fake = os.environ['FAKE']
a = sys.argv[1:]
with open(os.path.join(fake, 'calls.log'), 'a') as f:
    f.write('systemctl ' + ' '.join(a) + '\n')
if a[:2] != ['show', 'agents-cloud-node.service']:
    sys.exit(9)
u = json.load(open(os.path.join(fake, 'unit.json')))
for p in a[2:]:
    k = p[2:]
    print('%s=%s' % (k, u[k]))
'''


FAKE_KILL = ("def kill_main(pid):\n    with open(os.path.join(os.environ['FAKE'], 'kills.log'), 'a') as f:\n"
             "        f.write('%d:%s\\n' % (pid, read(CG + '/cgroup.freeze').strip()))\n")


class Kill(StoreFixture):
    def setUp(self):
        StoreFixture.setUp(self)
        write(self.bin / 'systemctl', FAKE_SYSTEMCTL, 0o755)
        self.cg = self.root / 'sys/fs/cgroup/system.slice/agents-cloud-node.service'
        write(self.cg / 'cgroup.procs', '4242\n')
        write(self.cg / 'cgroup.freeze', '0\n')
        write(self.cg / 'cgroup.events', 'populated 1\nfrozen 0\n')
        write(self.root / 'proc/uptime', '1000.00 4000.00\n')
        self.state = self.dir / 'node-state'
        (self.state / 'publications').mkdir(parents=True)
        (self.state / 'command-inbox').mkdir()
        write(self.state / 'command-inbox' / ('%s.command.json' % ('1' * 32)), '{"action":"x"}')
        self.unit = {'MainPID': '4242', 'ExecMainPID': '4242', 'ExecMainCode': '0', 'ExecMainStatus': '0', 'ActiveState': 'active',
                     'SubState': 'running', 'NRestarts': '0', 'ActiveEnterTimestampMonotonic': str(900 * 10 ** 6)}
        self.save_unit()
        self.stop = threading.Event()
        self.freeze_log = []
        self.restart = True
        self.proof_code = '2'
        self.watch = threading.Thread(target=self.kernel_and_systemd, daemon=True)
        self.watch.start()
        self.addCleanup(self.watch.join)
        self.addCleanup(self.stop.set)

    def save_unit(self):
        tmp = self.fake / 'unit.json.tmp'
        tmp.write_text(json.dumps(self.unit))
        os.replace(str(tmp), str(self.fake / 'unit.json'))

    def kernel_and_systemd(self):
        seen, killed_at = 0, None
        while not self.stop.is_set():
            f = (self.cg / 'cgroup.freeze').read_text().strip()
            # The fake control file is a regular file. Its writer can be
            # between truncate and write, which is not a thaw request.
            if f not in ('0', '1'):
                self.stop.wait(0.005)
                continue
            want = 'populated 1\nfrozen %s\n' % ('1' if f == '1' else '0')
            if (self.cg / 'cgroup.events').read_text() != want and not getattr(self, 'freeze_stuck', False):
                self.freeze_log.append((time.monotonic(), f))
                # Readers must see one complete kernel-style snapshot.
                tmp = self.cg / 'cgroup.events.tmp'
                tmp.write_text(want)
                tmp.replace(self.cg / 'cgroup.events')
            p = self.fake / 'kills.log'
            kills = [k.split(':')[0] for k in p.read_text().split()] if p.exists() else []
            if len(kills) > seen:
                seen = len(kills)
                self.unit.update(MainPID='0', ExecMainPID=kills[-1], ExecMainCode=self.proof_code, ExecMainStatus='9', ActiveState='activating',
                                 SubState='auto-restart')
                self.save_unit()
                killed_at = time.monotonic()
            if killed_at and self.restart and time.monotonic() - killed_at > 0.5:
                self.unit.update(MainPID='5151', ExecMainPID='5151', ExecMainCode='0', ExecMainStatus='0', ActiveState='active',
                                 SubState='running', NRestarts='1')
                self.save_unit()
                (self.cg / 'cgroup.procs').write_text('5151\n')
                killed_at = None
            time.sleep(0.005)

    def journal(self, prepared=True, result=False):
        rec = {'version': 1, 'intent': True}
        if prepared:
            rec['prepared'] = {'state': 'prepared'}
        if result:
            rec['result'] = {'manifest_sha256': 'a' * 64}
        write(self.state / 'publications' / (PUB + '.json'), json.dumps(rec), 0o600)

    def chunk(self, n=1):
        for i in range(n):
            self.s3.put_object('%s/projects/%s/chunks/raw/%064x' % (PREFIX, PROJECT, i + 1), b'chunk')

    def kill(self, code, wait='10', replacements=(), **kw):
        v = self.values(NODE_STATE=str(self.state), WAIT_S=wait, LAB_CONFIRM='--lab-confirm=a7:%s:%s' % (PUB, RUN), **kw)
        fake_kill = FAKE_KILL
        real = ('def kill_main(pid):\n    fd = os.pidfd_open(pid)\n    try:\n        signal.pidfd_send_signal(fd, signal.SIGKILL)\n'
                '    finally:\n        os.close(fd)\n')
        result = self.run_payload('lw9-upload-kill.sh', v, replace=[(real, fake_kill), *replacements])
        return self.result(result, code)

    def kills(self):
        p = self.fake / 'kills.log'
        return p.read_text().split() if p.exists() else []

    def test_ambiguous_manifest_absence_cannot_trigger_freeze(self):
        self.journal()
        self.chunk()
        self.s3.missing_body = b'<Error><Code>NoSuchBucket</Code></Error>'
        self.assertIn('did not confirm NoSuchKey', self.kill(2))
        self.assertEqual(self.kills(), [])
        self.assertEqual(self.freeze_log, [])

    def test_ambiguous_frozen_read_thaws_without_signal(self):
        self.journal()
        self.chunk()
        handle = self.s3.handle

        def ambiguous(*args):
            if (self.cg / 'cgroup.freeze').read_text().strip() == '1':
                self.s3.missing_body = b'<Error><Code>AccessDenied</Code></Error>'
            return handle(*args)

        self.s3.handle = ambiguous
        result = self.kill(4)
        self.assertIn('did not confirm NoSuchKey', result['failure'])
        self.assertEqual(self.kills(), [])
        self.assertEqual((self.cg / 'cgroup.freeze').read_text().strip(), '0')

    def test_stalled_frozen_check_thaws_without_signal(self):
        self.journal()
        self.chunk()
        marker = 'if s3.head(MANIFEST_KEY, timeout=2):'
        result = self.kill(4, replacements=[(marker, 'if time.sleep(6) or s3.head(MANIFEST_KEY, timeout=2):')])
        self.assertIn('frozen verification timed out', result['failure'])
        self.assertEqual(self.kills(), [])
        self.assertEqual((self.cg / 'cgroup.freeze').read_text().strip(), '0')

    def test_kills_once_at_mid_upload_while_frozen_and_proves_it(self):
        self.journal()
        self.chunk(3)
        d = self.kill(0)
        self.assertEqual(d['verdict'], 'killed')
        self.assertEqual(self.kills(), ['4242:1'])  # signalled while the cgroup was frozen
        self.assertEqual((self.cg / 'cgroup.freeze').read_text().strip(), '0')
        self.assertEqual(d['kill_proof'], {'ExecMainPID': '4242', 'ExecMainCode': '2', 'ExecMainStatus': '9'})
        self.assertEqual(d['unit_after']['MainPID'], '5151')
        self.assertEqual((d['chunks_before_freeze'], d['after'], d['attempts'], d['inbox_records']),
                         (3, {'chunks': 3, 'manifest_present': False}, 1, 1))
        self.assertLess(d['frozen_s'], 4)
        rec = json.loads((self.root / 'run/agents-cloud-lab/lw9' / RUN / 'a7.kill.json').read_text())
        self.assertEqual(rec['verdict'], 'killed')
        self.assertIn('already recorded', self.kill(2))
        self.assertEqual(self.kills(), ['4242:1'])

    def test_waits_for_prepared_and_a_chunk(self):
        self.chunk()  # a chunk alone (journal absent, then not prepared) is not mid-upload

        # Advance the real journal file by poll number. A slow subprocess
        # start must not consume either of the two waiting phases.
        path = self.state / 'publications' / (PUB + '.json')
        self.journal(prepared=False)
        path.rename(str(path) + '.intent')
        self.journal()
        path.rename(str(path) + '.ready')
        advance = """        polls += 1
        if polls == 4:
            os.replace(JOURNAL + '.intent', JOURNAL)
        if polls == 7:
            os.replace(JOURNAL + '.ready', JOURNAL)"""
        d = self.kill(0, replacements=[('        polls += 1', advance)])
        self.assertEqual((d['verdict'], d['attempts'], d['polls']), ('killed', 1, 7))

    def test_prepared_alone_is_not_mid_upload(self):
        self.journal()

        # Return three empty listings before exposing chunks on the fourth
        # poll. Starting the payload slowly must not shorten this sequence.
        handle = self.s3.handle
        listing = ('GET', 'list', '%s/projects/%s/chunks/' % (PREFIX, PROJECT))

        def after_listing(*args):
            response = handle(*args)
            if self.s3.requests[-1] == listing and self.s3.requests.count(listing) == 3:
                self.chunk(2)
            return response

        self.s3.handle = after_listing
        d = self.kill(0)
        self.assertEqual((d['verdict'], d['attempts'], d['chunks_before_freeze']), ('killed', 1, 2))
        self.assertEqual(d['polls'], 4)

    def test_missed_when_the_upload_already_passed(self):
        self.journal(result=True)
        self.chunk()
        self.assertEqual(self.kill(3)['verdict'], 'missed:passed')
        shutil.rmtree(str(self.root / 'run'))
        self.journal()
        self.s3.put_object('%s/projects/%s/publications/%s/manifest-v1.json' % (PREFIX, PROJECT, PUB), b'{}')
        self.assertIn('already holds a manifest', self.kill(2))
        self.assertEqual(self.kills(), [])
        self.assertEqual(self.freeze_log, [])

    def test_missed_inbox_thaws_and_retries_three_times(self):
        self.journal()
        self.chunk()
        write(self.state / 'command-inbox' / ('%s.receipt.json' % ('2' * 32)), '')
        d = self.kill(3)
        self.assertEqual((d['verdict'], d['attempts']), ('missed:inbox', 3))
        self.assertEqual(self.kills(), [])
        self.assertEqual((self.cg / 'cgroup.freeze').read_text().strip(), '0')
        self.assertEqual([f for _, f in self.freeze_log], ['1', '0'] * 3)

    def test_missed_when_the_pid_moved_or_freeze_is_not_confirmed(self):
        self.journal()
        self.chunk()
        write(self.cg / 'cgroup.procs', '4242\n9999\n')
        self.freeze_stuck = True
        d = self.kill(3)
        self.assertEqual(d['verdict'], 'missed:freeze')
        self.assertEqual((self.cg / 'cgroup.freeze').read_text().strip(), '0')
        self.freeze_stuck = False
        shutil.rmtree(str(self.root / 'run'))
        time.sleep(0.05)

        def move():
            while not self.stop.is_set():
                if (self.cg / 'cgroup.freeze').read_text().strip() == '1':
                    self.unit['MainPID'] = '7777'
                    self.save_unit()
                    return
                time.sleep(0.002)
        threading.Thread(target=move, daemon=True).start()
        self.assertEqual(self.kill(3)['verdict'], 'missed:pid')
        self.assertEqual(self.kills(), [])

    def test_deadline_without_mid_upload(self):
        self.journal(prepared=False)
        t = time.monotonic()
        d = self.kill(3, wait='10')
        self.assertEqual(d['verdict'], 'missed:deadline')
        self.assertGreaterEqual(time.monotonic() - t, 10)
        self.assertEqual(self.freeze_log, [])

    def race_on_freeze(self, action):
        def go():
            while not self.stop.is_set():
                if (self.cg / 'cgroup.freeze').read_text().strip() == '1':
                    action()
                    return
                time.sleep(0.001)
        threading.Thread(target=go, daemon=True).start()

    def test_a_result_or_manifest_that_lands_before_the_freeze_is_missed(self):
        self.journal()
        self.chunk()
        self.race_on_freeze(lambda: self.journal(result=True))
        self.assertEqual(self.kill(3)['verdict'], 'missed:passed')
        shutil.rmtree(str(self.root / 'run'))
        self.journal()
        self.race_on_freeze(lambda: self.s3.put_object('%s/projects/%s/publications/%s/manifest-v1.json' % (PREFIX, PROJECT, PUB), b'{}'))
        self.assertEqual(self.kill(3)['verdict'], 'missed:passed')
        self.assertEqual(self.kills(), [])

    def test_a_wrong_kill_proof_is_a_fault(self):
        self.proof_code = '1'
        self.restart = False
        self.journal()
        self.chunk()
        v = self.values(NODE_STATE=str(self.state), WAIT_S='10', LAB_CONFIRM='--lab-confirm=a7:%s:%s' % (PUB, RUN))
        real = ('def kill_main(pid):\n    fd = os.pidfd_open(pid)\n    try:\n        signal.pidfd_send_signal(fd, signal.SIGKILL)\n'
                '    finally:\n        os.close(fd)\n')
        d = self.result(self.run_payload('lw9-upload-kill.sh', v, replace=[
            (real, FAKE_KILL), ('KILL_PROOF_S, RESTART_S = 30, 60', 'KILL_PROOF_S, RESTART_S = 2, 60')]), 4)
        self.assertEqual(d['verdict'], 'fault')
        self.assertNotIn('kill_proof', d)

    def test_no_restart_is_a_fault(self):
        self.restart = False
        self.journal()
        self.chunk()
        src = 'KILL_PROOF_S, RESTART_S = 30, 60'
        v = self.values(NODE_STATE=str(self.state), WAIT_S='10', LAB_CONFIRM='--lab-confirm=a7:%s:%s' % (PUB, RUN))
        fake_kill = FAKE_KILL
        real = ('def kill_main(pid):\n    fd = os.pidfd_open(pid)\n    try:\n        signal.pidfd_send_signal(fd, signal.SIGKILL)\n'
                '    finally:\n        os.close(fd)\n')
        d = self.result(self.run_payload('lw9-upload-kill.sh', v, replace=[(real, fake_kill), (src, 'KILL_PROOF_S, RESTART_S = 30, 2')]), 4)
        self.assertEqual((d['verdict'], d['kill_proof']['ExecMainCode']), ('fault', '2'))

    def test_refusals_before_anything_is_frozen(self):
        self.journal()
        self.chunk()
        self.unit['ActiveEnterTimestampMonotonic'] = str(950 * 10 ** 6)
        self.save_unit()
        self.assertIn('less than 70 s', self.kill(2))
        self.unit['ActiveEnterTimestampMonotonic'] = str(900 * 10 ** 6)
        self.unit['SubState'] = 'start'
        self.save_unit()
        self.assertIn('not active/running', self.kill(2))
        self.unit['SubState'] = 'running'
        self.save_unit()
        write(self.cg / 'cgroup.freeze', '1\n')
        self.assertIn('cgroup.freeze does not read 0', self.kill(2))
        write(self.cg / 'cgroup.freeze', '0\n')
        write(self.cg / 'cgroup.procs', '1\n')
        self.assertIn('MainPID is not in', self.kill(2))
        self.assertEqual(self.kills(), [])
        self.assertFalse((self.root / 'run/agents-cloud-lab/lw9' / RUN / 'a7.kill.json').exists())


# ------------------------------------------------------------ A8 -----------
FAKE_VMCTL = r'''#!/usr/bin/python3
import json, os, sys
a = sys.argv[1:]
assert a[0] == 'user'
action, flags = a[1], dict(zip(a[2::2], a[3::2]))
sd = flags['--state-dir']
p = os.path.join(sd, 'cp.json')
cp = json.load(open(p))
cp['log'].append([action, flags.get('--request', '')])
sc = cp['scenario']
out = None
def save():
    json.dump(cp, open(p, 'w'))
if action == 'publication-retention':
    t = cp.get('tombstone')
    if sc.get('invalid_json'):
        sys.stdout.buffer.write(b'PRIVATE_MARKER\xff')
        sys.exit(0)
    if t is not None:
        t.setdefault('project_id', flags['--project'])
        t.setdefault('operation_id', 'b'*32)
        t.setdefault('grace_until', '2020-12-01T09:00:00.123456789+00:00')
        t['reads'] = t.get('reads', 0) + 1
        if sc.get('collect_after') is not None and t.get('releasable') and t['reads'] >= sc['collect_after']:
            t.setdefault('collection_started_at', '2026-12-01T09:59:00Z')
            t['collected_at'] = '2026-12-01T10:00:00Z'
            t.pop('deferred_reason', None)
        for field, value in sc.get('retention_reads', {}).get(str(t['reads']), {}).items():
            if value is None:
                t.pop(field, None)
            else:
                t[field] = value
    out = {'tombstone': t}
elif action == 'publication-restore':
    if cp.get('tombstone') and not sc.get('r2_admitted'):
        if sc.get('r2_adds_machine'):
            cp['machines'].append(dict(cp['machines'][0], id='a' * 32))
        if sc.get('swap'):
            cp['machines'][0]['id'] = 'b' * 32
        save(); sys.stderr.write('API request rejected: %s\n' % sc.get('r2_error', 'conflict')); sys.exit(1)
    m = {'id': '%032x' % (len(cp['machines']) + 1), 'project_id': flags['--project'], 'observed_state': 'pending', 'desired_state': 'running'}
    m.update(operation_id='d'*32, current_operation_id=sc.get('current_op', 'd'*32))
    cp['machines'].append(m)
    out = {'machine': m, 'replayed': False}
elif action == 'publication-delete':
    if sc.get('finish_before_delete'):
        cp['machines'][0]['observed_state'] = 'running'
    cp['tombstone'] = {'publication_id': flags['--publication'], 'project_id': flags['--project'], 'grace_until': '2020-12-01T09:00:00.123456789+00:00', 'collection_attempts': 0}
    cp['tombstone']['operation_id'] = 'b'*32
    if sc.get('deferred'):
        cp['tombstone']['deferred_reason'] = 'restore_reference'
    if sc.get('releasable'):
        cp['tombstone']['releasable'] = True
    out = {'tombstone': cp['tombstone'], 'replayed': False}
elif action == 'machines':
    cp['machine_reads'] = cp.get('machine_reads', 0) + 1
    if sc.get('running_after') is not None and cp['machine_reads'] >= sc['running_after']:
        cp['machines'][0]['observed_state'] = 'running'
    if sc.get('replace_on') == cp['machine_reads']:
        cp['machines'][0][sc['replace_field']] = 'a' * 32
    assert flags['--view'] == 'all' and '--limit' not in flags and '--after' not in flags
    out = {'machines': cp['machines']}
    if sc.get('partial') == cp['machine_reads']:
        out['next_after'] = 'PRIVATE_MARKER'
    if sc.get('duplicate'):
        out['machines'] += out['machines']
    if sc.get('wrong_project'):
        out['machines'][0]['project_id'] = 'PRIVATE_MARKER'
    if sc.get('bad_state'):
        out['machines'][0]['observed_state'] = 'PRIVATE_MARKER'
elif action == 'snapshot-recovery':
    assert a[-1] == '--json'
    row = dict(machine_id='%032x' % 1, operation_id='d'*32, publication_id=cp['tombstone']['publication_id'],
               state='pending', reference_held=True, actions={'abort': {'eligible': True}})
    row.update(sc.get('row', {}))
    out = dict(project_id=sc.get('view_project', flags['--project']), restores=[row] * sc.get('copies', 1))
elif action == 'publication-restore-abort':
    cp['tombstone']['releasable'] = True
    command = dict(machine_id=flags['--machine'], operation_id=sc.get('abort_op', 'd'*32),
                   restore_project_id=flags['--project'], private='PRIVATE_MARKER',
                   publication_restore={'publication_id': cp['tombstone']['publication_id']})
    out = {'abort': {'state': 'requested', 'command': command}, 'replayed': False}
else:
    sys.exit(9)
if sc.get('bare') and isinstance(out, dict) and len(out) <= 2:
    out = list(out.values())[0]
save()
if isinstance(out, dict):
    out['extra'] = 'PRIVATE_MARKER'
print(json.dumps(out, indent=2))
'''


def load_a8():
    spec = importlib.util.spec_from_file_location('lw9_restore_race', str(DIR / 'lw9_restore_race.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class A8(unittest.TestCase):
    def setUp(self):
        self.m = load_a8()
        self.dir = Path(tempfile.mkdtemp(prefix='lw9a8-'))
        self.addCleanup(shutil.rmtree, str(self.dir), True)
        self.vmctl = self.dir / 'vmctl'
        write(self.vmctl, FAKE_VMCTL, 0o755)
        self.sd, self.ev = self.dir / 'state', self.dir / 'evidence'
        for d in (self.sd, self.ev):
            d.mkdir(mode=0o700)
        self.t = [0.0]

    def environ(self, **kw):
        e = {'VMCTL': str(self.vmctl), 'VMCTL_STATE': str(self.sd), 'EVIDENCE': str(self.ev), 'RUN': RUN, 'PROJECT': PROJECT,
             'PUBLICATION': PUB, 'VARIANT': 'complete', 'PHASE': 'start', 'WAIT_S': '60', 'LAB_CONFIRM': '--lab-confirm=a8:%s:%s' % (PUB, RUN)}
        e.update(kw)
        return dict((k, v) for k, v in e.items() if v is not None)

    def cp(self, **scenario):
        state = {'scenario': scenario, 'machines': [], 'log': [], 'tombstone': scenario.pop('tombstone', None)}
        (self.sd / 'cp.json').write_text(json.dumps(state))

    def log(self):
        return json.loads((self.sd / 'cp.json').read_text())['log']

    def drive(self, **kw):
        v = self.m.env(self.environ(**kw))

        def sleep(s):
            self.t[0] += s
        return self.m.Driver(v, clock=lambda: self.t[0], sleep=sleep).run()

    def test_env_refusals(self):
        for k, x in (('RUN', 'lw9-x'), ('PUBLICATION', 'A' * 32), ('VARIANT', 'both'), ('PHASE', 'all'), ('WAIT_S', '29'),
                     ('WAIT_S', '3601'), ('LAB_CONFIRM', '--lab-confirm=a8:%s:%s' % (OTHER, RUN)), ('LAB_CONFIRM', None),
                     ('VMCTL', 'vmctl'), ('VMCTL', str(self.dir / 'missing')), ('EVIDENCE', str(self.dir / 'nope')),
                     ('VMCTL_STATE', str(self.vmctl)), ('PROJECT', 'a b'), ('MACHINE', '%032x' % 1)):
            with self.assertRaises((ValueError, OSError), msg=(k, x)):
                self.m.env(self.environ(**{k: x}))
        os.chmod(str(self.ev), 0o750)
        with self.assertRaises(ValueError):
            self.m.env(self.environ())
        os.chmod(str(self.ev), 0o700)
        with self.assertRaises(ValueError):
            self.m.env(self.environ(PHASE='release', VARIANT='complete', MACHINE='%032x' % 1))
        with self.assertRaises(ValueError):
            self.m.env(self.environ(PHASE='release', VARIANT='held'))
        os.chmod(str(self.vmctl), 0o644)
        with self.assertRaises(ValueError):
            self.m.env(self.environ())

    def test_complete_start_passes(self):
        self.cp(running_after=4)
        d = self.drive()
        self.assertEqual((d['verdict'], d['exit']), ('pass', 0))
        self.assertEqual(d['r1_machine'], '%032x' % 1)
        self.assertEqual(d['r1_state_after_delete'], 'pending')
        self.assertEqual([c[0] for c in self.log()][:5], ['publication-retention', 'publication-restore', 'publication-delete', 'machines',
                                                         'publication-restore'])
        self.assertEqual([c[1] for c in self.log() if c[0] != 'machines' and c[1]], [RUN + '-a8-r1', RUN + '-a8-d1', RUN + '-a8-r2'])
        r2 = [c for c in d['calls'] if c['flags'].get('request') == RUN + '-a8-r2'][0]
        self.assertEqual(r2['error'], 'conflict')
        self.assertTrue(d['inventory_unchanged'])
        self.assertEqual(d['version'], 2)
        self.assertNotIn('PRIVATE_MARKER', json.dumps(d))

    def test_running_requires_original_operation(self):
        for field in ('operation_id', 'current_operation_id'):
            self.cp(running_after=3, replace_on=3, replace_field=field)
            self.assertEqual(self.drive()['verdict'], 'fail:r1_operation')

    def test_collection_time_continuity(self):
        self.start_file('complete')
        started = '2026-12-01T10:00:00.000000001Z'
        for first in (1, 2):
            for changed, expected in (
                    ({'collection_started_at': None}, 'fail:tombstone_changed'),
                    ({'collection_started_at': '2026-12-01T10:00:00Z',
                      'collected_at': '2026-12-01T10:00:00Z'}, 'fail:tombstone_changed'),
                    ({'collection_started_at': '2026-12-01T11:00:00.000000001+01:00',
                      'collected_at': '2026-12-01T10:00:01Z'}, 'pass')):
                with self.subTest(first=first, changed=changed):
                    self.cp(tombstone={'publication_id': PUB}, retention_reads={
                        str(first): {'collection_started_at': started}, str(first + 1): changed})
                    self.assertEqual(self.drive(PHASE='after-grace')['verdict'], expected)

    def test_inventory_must_be_complete_and_stable(self):
        for scenario in ({'partial': 1}, {'partial': 2}, {'duplicate': True}, {'wrong_project': True}):
            with self.subTest(scenario=scenario):
                self.cp(**scenario)
                d = self.drive()
                self.assertEqual(d['verdict'], 'fail:machines_shape')
                self.assertNotIn('PRIVATE_MARKER', json.dumps(d))
        self.cp(swap=True)
        d = self.drive()
        self.assertFalse(d['inventory_unchanged'])
        self.assertEqual(d['verdict'], 'fail:r2_added_machine')

    def test_receipt_discards_untrusted_output(self):
        for scenario, verdict in [({'invalid_json': True}, 'fail:publication-retention'),
                                  ({'r2_error': 'conflict\nPRIVATE_MARKER'}, 'fail:r2_not_conflict'),
                                  ({'bad_state': True}, 'fail:r1_unexpected_state'),
                                  ({'tombstone': {'publication_id': PUB, 'collected_at': 'PRIVATE_MARKER'}}, 'fail:tombstone_time'),
                                  ({'tombstone': {'publication_id': OTHER}}, 'fail:tombstone_shape')]:
            with self.subTest(scenario=scenario):
                self.cp(**scenario)
                d = self.drive()
                self.assertEqual(d['verdict'], verdict)
                self.assertNotIn('PRIVATE_MARKER', json.dumps(d))
        self.cp(r2_error='conflict (reason: operation_conflict)', running_after=3)
        self.assertEqual(self.drive()['verdict'], 'pass')

    def test_held_start_passes_only_if_r1_stays_pending(self):
        self.cp()
        d = self.drive(VARIANT='held')
        self.assertEqual(d['verdict'], 'pass')
        self.assertEqual(self.t[0], 60)
        self.cp(running_after=3)
        self.assertEqual(self.drive(VARIANT='held', RUN='lw9-20261201-t2', LAB_CONFIRM='--lab-confirm=a8:%s:lw9-20261201-t2' % PUB)['verdict'],
                         'fail:r1_not_held')

    def test_findings_and_misses(self):
        self.cp(r2_admitted=True)
        self.assertEqual(self.drive()['verdict'], 'fail:r2_admitted')
        self.cp(r2_error='quota_exceeded')
        self.assertEqual(self.drive()['verdict'], 'fail:r2_not_conflict')
        self.cp(r2_error='conflicting')
        self.assertEqual(self.drive()['verdict'], 'fail:r2_not_conflict')
        self.cp(r2_adds_machine=True)
        self.assertEqual(self.drive()['verdict'], 'fail:r2_added_machine')
        self.cp(finish_before_delete=True)
        d = self.drive()
        self.assertEqual((d['verdict'], d['exit']), ('missed:restore_finished', 3))
        self.cp()
        d = self.drive()
        self.assertEqual((d['verdict'], d['exit']), ('fail:r1_not_running', 4))
        self.cp(tombstone={'publication_id': PUB})
        d = self.drive()
        self.assertEqual((d['verdict'], d['exit']), ('refused:live_tombstone', 2))
        self.assertEqual([c[0] for c in self.log()], ['publication-retention'])

    def test_unwrapped_or_bare_answers_are_shape_failures(self):
        self.cp(bare=True)
        d = self.drive()
        self.assertEqual((d['verdict'], d['exit']), ('fail:tombstone_shape', 4))
        self.assertEqual([c[0] for c in self.log()], ['publication-retention'])

    def test_after_grace_requires_matching_start(self):
        for variant in ('complete', 'held'):
            with self.subTest(variant=variant):
                self.cp()
                self.assertEqual(self.drive(PHASE='after-grace', VARIANT=variant)['verdict'], 'refused:start_receipt')
                self.assertEqual(self.log(), [])
                path = self.start_file(variant)
                doc = json.loads(path.read_text())
                self.cp()
                other = 'complete' if variant == 'held' else 'held'
                for change in (dict(variant=other), dict(project='other'), dict(publication=OTHER),
                               dict(run='another'), dict(exit=1), dict(r1_machine=None), dict(r1_operation=''),
                               dict(tombstone_after=dict(doc['tombstone_after'], operation_id='e'*32)),
                               dict(tombstone_after=dict(doc['tombstone_after'], grace_until='invalid'))):
                    path.write_text(json.dumps(dict(doc, **change)))
                    self.assertEqual(self.drive(PHASE='after-grace', VARIANT=variant)['verdict'],
                                     'refused:start_receipt', change)
                self.assertEqual(self.log(), [])
                path.write_text(json.dumps(doc))
                for change in (dict(operation_id='f'*32), dict(grace_until='2020-12-01T09:00:00.123456788Z')):
                    self.cp(tombstone=dict(publication_id=PUB, deferred_reason='restore_reference', **change))
                    self.assertEqual(self.drive(PHASE='after-grace', VARIANT=variant)['verdict'],
                                     'fail:tombstone_changed', change)
                path.unlink()

    def test_after_grace_requires_original_held_reference(self):
        self.start_file()
        for change in (dict(operation_id='f'*32), dict(machine_id='a'*32), dict(reference_held=False)):
            self.cp(tombstone=dict(publication_id=PUB, deferred_reason='restore_reference'), row=change)
            self.assertEqual(self.drive(PHASE='after-grace', VARIANT='held')['verdict'], 'refused:restore_identity')
            self.assertEqual([c[0] for c in self.log()], ['publication-retention', 'snapshot-recovery'])

    def test_after_grace(self):
        self.start_file()
        self.cp(tombstone={'publication_id': PUB, 'deferred_reason': 'restore_reference'})
        self.assertEqual(self.drive(VARIANT='held', PHASE='after-grace')['verdict'], 'pass')
        self.cp(tombstone={'publication_id': PUB})
        self.assertEqual(self.drive(VARIANT='held', PHASE='after-grace')['verdict'], 'missed:not_deferred_yet')
        self.cp(tombstone={'publication_id': PUB, 'deferred_reason': 'restore_reference', 'collection_started_at': '2026-12-01T10:00:00Z'})
        self.assertEqual(self.drive(VARIANT='held', PHASE='after-grace')['verdict'], 'fail:collected_while_held')
        self.start_file('complete')
        self.cp(tombstone={'publication_id': PUB, 'releasable': True}, collect_after=3)
        d = self.drive(PHASE='after-grace')
        self.assertEqual(d['verdict'], 'pass')
        self.assertEqual(d['collected_after_s'], 5)
        self.cp(tombstone={'publication_id': PUB})
        self.assertEqual(self.drive(PHASE='after-grace')['verdict'], 'missed:not_collected_yet')
        self.cp()
        self.assertEqual(self.drive(PHASE='after-grace')['verdict'], 'fail:no_tombstone')

    def start_file(self, variant='held'):
        self.cp(deferred=variant == 'held', running_after=3 if variant == 'complete' else None)
        doc = self.drive(VARIANT=variant)
        self.assertEqual(doc['verdict'], 'pass')
        path = self.ev / ('a8-start-%s.json' % RUN)
        write(path, json.dumps(doc), 0o600)
        return path

    def release(self, machine='%032x' % 1):
        return self.drive(VARIANT='held', PHASE='release', MACHINE=machine)

    def test_release(self):
        self.start_file()
        self.cp(tombstone={'publication_id': PUB, 'deferred_reason': 'restore_reference'}, collect_after=3)
        d = self.release()
        self.assertEqual(d['verdict'], 'pass')
        self.assertEqual(d['abort'], {'state': 'requested'})
        self.assertNotIn('PRIVATE_MARKER', json.dumps(d))
        self.assertIn(['publication-restore-abort', RUN + '-a8-abort'], self.log())
        self.cp(tombstone={'publication_id': PUB})
        self.assertEqual(self.release()['verdict'], 'refused:not_deferred_by_restore')
        self.assertNotIn('publication-restore-abort', [c[0] for c in self.log()])
        self.cp(tombstone={'publication_id': PUB, 'deferred_reason': 'restore_reference'}, abort_op='e'*32)
        self.assertEqual(self.release()['verdict'], 'fail:abort_identity')

    def test_release_requires_matching_start_before_calls(self):
        self.cp()
        self.assertEqual(self.release()['verdict'], 'refused:start_receipt')
        path = self.start_file()
        doc = json.loads(path.read_text())
        self.cp()
        self.assertEqual(self.release('c'*32)['verdict'], 'refused:start_receipt')
        for change in (dict(verdict='fail'), dict(project='other'), dict(publication=OTHER),
                       dict(variant='complete'), dict(run='another'), dict(inventory_unchanged=False),
                       dict(r1_operation=None), dict(tombstone_after=dict(publication_id=PUB))):
            path.write_text(json.dumps(dict(doc, **change)))
            self.assertEqual(self.release()['verdict'], 'refused:start_receipt')
        path.write_text(json.dumps(doc))
        path.chmod(0o644)
        self.assertEqual(self.release()['verdict'], 'refused:start_receipt')
        path.chmod(0o600)
        path.rename(self.ev / 'saved')
        path.symlink_to(self.ev / 'saved')
        self.assertEqual(self.release()['verdict'], 'refused:start_receipt')
        self.assertEqual(self.log(), [])

    def test_release_requires_matching_pending_reference(self):
        self.start_file()
        for scenario in (dict(view_project='other'), dict(copies=0), dict(copies=2), dict(row=dict(machine_id='a'*32)),
                         dict(row=dict(publication_id=OTHER)), dict(row=dict(state='running')),
                         dict(row=dict(operation_id='f'*32)),
                         dict(row=dict(reference_held=False)), dict(row=dict(actions={'abort': {'eligible': False}}))):
            self.cp(tombstone={'publication_id': PUB, 'deferred_reason': 'restore_reference'}, **scenario)
            self.assertEqual(self.release()['exit'], 2, scenario)
            self.assertNotIn('publication-restore-abort', [c[0] for c in self.log()])

    def test_operation_continuity(self):
        self.cp(current_op='e'*32)
        self.assertEqual(self.drive(VARIANT='held')['verdict'], 'fail:r1_operation')
        self.assertNotIn('publication-delete', [c[0] for c in self.log()])
        self.start_file()
        self.cp(tombstone=dict(publication_id=PUB, operation_id='f'*32, deferred_reason='restore_reference'))
        self.assertEqual(self.release()['verdict'], 'refused:not_deferred_by_restore')
        self.assertNotIn('publication-restore-abort', [c[0] for c in self.log()])

    def test_grace_must_be_due(self):
        self.start_file()
        self.assertEqual(self.m.epoch_ns('1970-01-01T01:00:00.000000001+01:00'), 1)
        for variant in ('complete', 'held'):
            self.start_file(variant)
            self.cp(tombstone=dict(publication_id=PUB, deferred_reason='restore_reference', grace_until='2099-01-01T00:00:00Z'))
            self.assertEqual(self.drive(PHASE='after-grace', VARIANT=variant)['verdict'], 'refused:before_grace')
        self.assertEqual(self.release()['verdict'], 'refused:before_grace')
        self.assertNotIn('publication-restore-abort', [c[0] for c in self.log()])
        self.start_file('complete')
        self.cp(tombstone=dict(publication_id=PUB, collected_at='2019-01-01T00:00:00Z'))
        self.assertEqual(self.drive(PHASE='after-grace')['verdict'], 'fail:early_collection')

        for start in ('2019-01-01T00:00:00Z', '2026-12-01T10:00:00.000000001Z'):
            self.cp(tombstone=dict(publication_id=PUB, collection_started_at=start, collected_at='2026-12-01T10:00:00Z'))
            self.assertEqual(self.drive(PHASE='after-grace')['verdict'], 'fail:early_collection')

    def test_deadline_is_checked_before_and_after_poll(self):
        d = self.m.Driver(self.m.env(self.environ()), clock=lambda: self.t[0], sleep=lambda s: self.t.__setitem__(0, self.t[0]+s))
        self.assertIsNone(d.until('ready', lambda: self.t[0] >= 35, 31))
        self.assertEqual(self.t[0], 31)
        def late():
            self.t[0] += 32
            return True
        self.assertIsNone(d.until('ready', late, 31))
        self.assertNotIn('ready_after_s', d.doc)
        self.assertIsNone(d.deadline)

    def test_main_writes_one_receipt(self):
        self.start_file()
        self.cp(tombstone={'publication_id': PUB, 'deferred_reason': 'restore_reference', 'requested_by': 'PRIVATE_MARKER'})
        e = self.environ(VARIANT='held', PHASE='after-grace')
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(self.m.main(e), 0)
        self.assertNotIn('PRIVATE_MARKER', output.getvalue())
        p = self.ev / ('a8-after-grace-%s.json' % RUN)
        self.assertEqual(output.getvalue().strip(), p.read_text())
        d = json.loads(p.read_text())
        self.assertEqual((d['verdict'], d['phase']), ('pass', 'after-grace'))
        self.assertEqual(oct(os.stat(str(p)).st_mode & 0o777), '0o600')
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(self.m.main(e), 2)
            self.assertEqual(self.m.main(dict(e, RUN='bad')), 2)
        self.assertEqual([l.split(':')[0] for l in out.getvalue().splitlines()], ['refused', 'refused'])


if __name__ == '__main__':
    unittest.main()
