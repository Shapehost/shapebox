"""Tests for the CKP-22 drill observer scripts/lab/ckp22_lab02/ckp22-observe.sh.

Run from the repository root under the Mac interpreters (/bin/bash 3.2,
/usr/bin/python3 3.9) or any Python 3.9+:
  /usr/bin/python3 -B -m unittest discover -s scripts/lab -p test_ckp22_lab02_observe.py

The payload needs root on lab02. These tests check its text (read-only SQL,
no write call, NODE only as a psql variable, `systemctl show` only), that a
missing or malformed prepended value, a wrong host or a non-root user is
refused before anything runs, and then run it past the host check on a
relocated temporary root (lab02's identity files, /etc/machine-id, a fake
/proc/cpuinfo and mountinfo, /boot, the smoke profile with two artifact files,
the node agent state directory and baseline) with fakes for id, runuser
(psql) and systemctl. Four substitutions are made, each checked to apply
exactly once: the relocated paths, the uname source, the agent account
UID/GID (the files belong to the test user) and the two Firecracker/jailer
pins (no fixture file can hash to the real pins).

The Stack.SHA256 and cpuIdentity vectors are shared with
internal/hoststack/observer_vector_test.go and
internal/hostruntime/cpu_identity_vector_linux_test.go. The pin rows are
checked by test_ckp22_lab02_pins.py, a separate file, so filling them changes
neither pinned file.
"""
import ast
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

LAB = Path(__file__).resolve().parent
PAYLOAD = LAB / 'ckp22_lab02' / 'ckp22-observe.sh'
BASH = '/bin/bash'
LAB02_UUID = 'cb9d447f-5fc1-4e42-9358-4db0d7925d83'
BOOT = 'd7a1d856-0f6c-4926-9782-064907e41b68'
NODE = '3' * 8 + 'c' * 24
M1, M2 = '1' * 8 + 'a' * 24, '2' * 8 + 'b' * 24
OP = '4' * 32
MID = '0123456789abcdef0123456789abcdef'
STATE = '/var/lib/agents-cloud/service-agent'
STATE_M5 = '/var/lib/agents-cloud/m5-desktop-runtime/service-agent'
DB = 'ac_rn_' + 'a' * 12
PATH_RE = re.compile(r'(?<![\w.$/-])/(?:etc|opt|var|sys|proc|run|boot)(?=[/\'"])')
FC_PIN = '9b15fcdc63f95262c40c9eacfb510fca4353b567dd7624086f759982158efa61'
JAILER_PIN = '86314fcb7754e21ab7c05704188985932c3688b2fe27976b1de4434373d8fc33'
RELEASE, VERSION = '6.8.0-88-generic', '#89-Ubuntu SMP PREEMPT_DYNAMIC Sat Oct 11 01:02:03 UTC 2025'
KERNEL = RELEASE + ' ' + VERSION

CPU_VECTOR = ("processor\t: 0\nvendor_id\t: GenuineIntel\ncpu family\t: 6\nmodel\t\t: 85\nmodel name\t: Intel(R) Xeon(R)  Gold 6230\n"
              "stepping\t: 7\nmicrocode\t: 0x5003604\ncpu MHz\t\t: 2100.000\nflags\t\t: fpu vmx sse2 avx\n\n"
              "processor\t: 1\nvendor_id\t: GenuineIntel\ncpu family\t: 6\nmodel\t\t: 85\nmodel name\t: Intel(R) Xeon(R)  Gold 6230\n"
              "stepping\t: 7\nmicrocode\t: 0x5003707\ncpu MHz\t\t: 2200.000\nflags\t\t: avx sse2 fpu vmx\n\n")
CPU_VECTOR_SHA = '68ae9cf95789eb87a49a046cb16660186e12001eaea2bb7e7cd76f4fb1369e75'
STACK_VECTORS = (
    (KERNEL, 'def3adf47eaf1166b9fb5050d7dc7d7054c020ef5cd5f206246bd55ab9390fc1'),
    ('k <a> & "b" \\ c', '4a5508f4ab5027b9a420b2408570c12d41d3b9c8dd9e727e07b83da697e4b2d3'),
    ('x' + chr(0x2028) + 'y' + chr(0x2029) + 'z ' + chr(0xe9), '2519e2b7cdcb1fcb9913465461cc7f492d37f69db5d6b67a8e13a26e7c556b34'),
)


def payload_text():
    return PAYLOAD.read_text()


def python_body():
    t = payload_text()
    return t[t.index("<<'PY'"):].split('\n', 1)[1].rsplit('\nPY\n', 1)[0]


def sql_text():
    t = payload_text()
    return t[t.index("<<'SQL'"):].split('\n', 1)[1].split('\nSQL\n', 1)[0]


def pure():
    """The payload's constants and functions, without running its body."""
    tree = ast.parse(python_body())

    def names(n):
        if isinstance(n, ast.Name):
            return [n.id]
        if isinstance(n, ast.Tuple):
            return [x for e in n.elts for x in names(e)]
        return ['x']
    keep = [n for n in tree.body if isinstance(n, (ast.Import, ast.FunctionDef)) or
            (isinstance(n, ast.Assign) and all(x.isupper() for t in n.targets for x in names(t)))]
    ns = {'problems': []}
    exec(compile(ast.Module(body=keep, type_ignores=[]), str(PAYLOAD), 'exec'), ns)
    return ns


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


FAKE_RUNUSER = r'''#!/usr/bin/python3
import os, sys
fake = os.environ['FAKE']
a = sys.argv[1:]
stdin = '' if '-c' in a else sys.stdin.read()
with open(os.path.join(fake, 'calls.log'), 'a') as f:
    f.write('runuser ' + ' '.join(a) + '\n')
if stdin:
    open(os.path.join(fake, 'sql.txt'), 'w').write(stdin)
if '-c' in a:
    p = os.path.join(fake, 'dbs.txt')
    if not os.path.exists(p):
        sys.exit(2)
    sys.stdout.write(open(p).read()); sys.exit(0)
p = os.path.join(fake, 'rows.txt')
if not os.path.exists(p):
    sys.stderr.write('ERROR: relation "nodes" does not exist\n'); sys.exit(3)
sys.stdout.write(open(p).read())
'''

FAKE_SYSTEMCTL = r'''#!/usr/bin/python3
import os, sys
fake = os.environ['FAKE']
with open(os.path.join(fake, 'calls.log'), 'a') as f:
    f.write('systemctl ' + ' '.join(sys.argv[1:]) + '\n')
if sys.argv[1] != 'show':
    sys.exit(9)
print('ActiveState=active\nSubState=running\nMainPID=4242\nNRestarts=0\nExtra=hidden')
'''


class Fixture:
    """A relocated lab02 root with the guard's inputs, and fake binaries."""

    def __init__(self, test, state=STATE):
        self.test = test
        self.dir = Path(tempfile.mkdtemp(prefix='ckp22-')).resolve()
        test.addCleanup(shutil.rmtree, str(self.dir), True)
        self.root, self.fake, self.bin = self.dir / 'root', self.dir / 'fake', self.dir / 'bin'
        for d in (self.root, self.fake, self.bin):
            d.mkdir(parents=True)
        self.uid, self.gid = os.getuid(), os.getgid()
        write(self.root / 'etc/hostname', 'agents-cloud-m0-02\n')
        write(self.root / 'sys/class/dmi/id/product_uuid', LAB02_UUID.upper() + '\n')
        write(self.root / 'proc/sys/kernel/random/boot_id', BOOT + '\n')
        write(self.root / 'etc/machine-id', MID + '\n', 0o444)
        write(self.root / 'proc/cpuinfo', CPU_VECTOR)
        write(self.root / 'boot' / ('vmlinuz-' + RELEASE), 'k')
        write(self.root / 'boot' / 'vmlinuz-6.8.0-90-generic', 'k')
        write(self.root / 'boot' / 'initrd.img-6.8.0-90-generic', 'i')
        self.fc = self.root / 'opt/agents-cloud-services/firecracker'
        self.jailer = self.root / 'opt/agents-cloud-services/jailer'
        write(self.fc, b'firecracker v1.16.0\n', 0o755)
        write(self.jailer, b'jailer v1.16.0\n', 0o755)
        self.fc_sha, self.jailer_sha = sha(self.fc.read_bytes()), sha(self.jailer.read_bytes())
        write(self.root / 'proc/self/mountinfo', '22 1 252:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw\n')
        self.profile({'version': 1, 'workspace': '/var/lib/agents-cloud/workspace', 'secret_marker': 'SECRET-PROFILE-VALUE',
                      'firecracker': {'path': str(self.fc), 'sha256': self.fc_sha},
                      'jailer': {'path': str(self.jailer), 'sha256': self.jailer_sha}})
        self.state = self.root / state.lstrip('/')
        self.state.mkdir(parents=True)
        os.chmod(str(self.state), 0o700)
        self.baseline_path = self.state / 'host-stack-baseline.json'
        write(self.bin / 'id', '#!/bin/sh\necho "${FAKE_UID:-0}"\n', 0o755)
        write(self.bin / 'runuser', FAKE_RUNUSER, 0o755)
        write(self.bin / 'systemctl', FAKE_SYSTEMCTL, 0o755)
        write(self.fake / 'dbs.txt', DB + '\n')
        self.uname = {'machine': 'x86_64', 'release': RELEASE, 'version': VERSION}
        self.env = {'PATH': '%s:/usr/bin:/bin:/usr/sbin:/sbin' % self.bin, 'HOME': str(self.dir), 'LC_ALL': 'C',
                    'FAKE': str(self.fake)}
        self.cp(host_stack=None)

    def profile(self, doc, mode=0o600):
        write(self.root / 'etc/agents-cloud-services/smoke-profile.json', json.dumps(doc), mode)

    def stack(self, **over):
        s = {'version': 1, 'architecture': 'amd64', 'host_id_sha256': sha(MID.encode()), 'kernel': KERNEL,
             'cpu_fingerprint_sha256': CPU_VECTOR_SHA, 'firecracker_sha256': self.fc_sha, 'jailer_sha256': self.jailer_sha}
        s.update(over)
        return s

    def baseline(self, stack=None, mode=0o400, **over):
        stack = stack or self.stack()
        b = {'version': 1, 'source': 'vmctl-node-host-stack-sanction', 'stack': stack,
             'stack_sha256': pure()['stack_sha256'](stack), 'sanctioned_at': '2026-12-02T10:00:00Z'}
        b.update(over)
        if self.baseline_path.exists():
            os.chmod(str(self.baseline_path), 0o600)
        write(self.baseline_path, json.dumps(b, indent=2) + '\n', mode)
        return b

    def cp(self, host_stack, node=True, machines=None):
        n = None
        if node:
            n = {'id': NODE, 'state': 'Validating', 'last_heartbeat_at': '2026-12-02T10:00:10Z', 'heartbeat_age_s': 4.5,
                 'revoked': False, 'host_stack': host_stack, 'maintenance': 'active', 'drain_only': False}
        if machines is None:
            machines = [{'id': M1, 'observed_state': 'suspended', 'desired_state': 'suspended', 'current_operation_id': OP,
                         'checkpoint': {'id': '5' * 32, 'state': 'suspended'}},
                        {'id': M2, 'observed_state': 'running', 'desired_state': 'running', 'current_operation_id': '6' * 32,
                         'checkpoint': None}]
        write(self.fake / 'rows.txt', 'BEGIN\nSET\nSET\nSET\n' + json.dumps({'node': n, 'machines': machines,
                                                                          'now': '2026-12-02T10:00:14Z'}) + '\nCOMMIT\n')

    def compose(self, values, agent_uid=None):
        t = payload_text()
        subs = (
            (PATH_RE, lambda m: str(self.root) + m.group(0)),
            ('u = os.uname()\n', 'import collections; u = collections.namedtuple("U", "machine release version")'
                                 '(**json.loads(os.environ["FAKE_UNAME"]))\n'),
            ('AGENT_UID = AGENT_GID = 61002\n', 'AGENT_UID, AGENT_GID = %d, %d\n' % (
                self.uid if agent_uid is None else agent_uid, self.gid)),
            ("FIRECRACKER_PIN = '%s'\n" % FC_PIN, "FIRECRACKER_PIN = '%s'\n" % self.fc_sha),
            ("JAILER_PIN = '%s'\n" % JAILER_PIN, "JAILER_PIN = '%s'\n" % self.jailer_sha),
            ("TRUST_ROOT, TRUSTED_UIDS = '/', (0,)\n", "TRUST_ROOT, TRUSTED_UIDS = %r, (0, %d)\n" % (str(self.root), self.uid)),
        )
        for old, new in subs:
            if isinstance(old, str):
                self.test.assertEqual(t.count(old), 1, old)
                t = t.replace(old, new)
            else:
                self.test.assertGreater(len(old.findall(t)), 5)
                t = old.sub(new, t)
        return ''.join('%s=%s\n' % (k, shlex.quote(v)) for k, v in values.items()) + t

    def rel(self, path):
        # The relocation also rewrites the payload's STATE allowlist, so a relocated value is the accepted one.
        return str(self.root) + path

    def run(self, values=None, agent_uid=None, env=None):
        values = {'NODE': NODE, 'STATE': self.rel(STATE)} if values is None else values
        e = dict(self.env, FAKE_UNAME=json.dumps(self.uname), **(env or {}))
        return subprocess.run([BASH, '-c', self.compose(values, agent_uid)], capture_output=True, text=True, timeout=60, env=e)

    def doc(self, values=None, code=0, **kw):
        r = self.run(values, **kw)
        self.test.assertEqual(r.returncode, code, r.stdout + r.stderr)
        self.test.assertEqual(len(r.stdout.splitlines()), 1, r.stdout)
        return json.loads(r.stdout)

    def calls(self):
        p = self.fake / 'calls.log'
        return p.read_text().splitlines() if p.exists() else []

    def tree(self):
        out = {}
        for d, dirs, files in os.walk(str(self.root)):
            for n in dirs + files:
                p = os.path.join(d, n)
                st = os.lstat(p)
                if os.path.islink(p):
                    body = os.readlink(p)
                elif os.path.isfile(p):
                    with open(p, 'rb') as fh:
                        body = fh.read()
                else:
                    body = None
                out[p] = (st.st_mode, st.st_uid, st.st_size, st.st_mtime_ns, body)
        return out


def plain(values, env=None):
    header = ''.join('%s=%s\n' % (k, shlex.quote(v)) for k, v in values.items())
    e = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': tempfile.gettempdir(), 'LC_ALL': 'C'}
    e.update(env or {})
    return subprocess.run([BASH, '-c', header + payload_text()], capture_output=True, text=True, timeout=30, env=e)


def status(state, baseline=None, current=None, changed=None):
    s = {'version': 1, 'state': state}
    if baseline:
        s['baseline_sha256'] = baseline
    if current:
        s['current_sha256'] = current
    if changed:
        s['changed_fields'] = changed
    return s


class Text(unittest.TestCase):
    def test_parses_under_bash_and_python(self):
        self.assertEqual(subprocess.run([BASH, '-n', str(PAYLOAD)]).returncode, 0)
        ast.parse(python_body())
        self.assertTrue(all(ord(c) < 128 for c in payload_text()), 'the payload is ASCII-only')

    def test_sql_is_one_read_only_transaction_and_node_is_a_variable(self):
        sql = sql_text()
        self.assertTrue(sql.startswith('BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;\n'))
        self.assertIn("SET LOCAL statement_timeout = '15s'", sql)
        self.assertIn("SET LOCAL lock_timeout = '1s'", sql)
        self.assertEqual(len(re.findall(r'^SELECT ', sql, re.M)), 1)
        for word in ('INSERT', 'UPDATE', 'DELETE', 'ALTER', 'DROP', 'TRUNCATE', 'CREATE', 'GRANT', 'COPY', '$NODE', 'capabilities,',
                     'capabilities)', 'ticket', 'cert'):
            self.assertNotIn(word, sql)
        self.assertEqual(sql.count(":'node'"), 2)
        self.assertIn("capabilities->'host_stack'", sql)
        self.assertIn('-v node="$NODE"', payload_text())

    def test_python_body_writes_nothing_and_opens_no_socket(self):
        body = python_body()
        for word in ('socket', 'O_WRONLY', 'O_RDWR', 'O_CREAT', 'os.remove', 'os.unlink', 'os.rename', 'os.replace', 'chmod',
                     'chown', 'mkdir', 'rmdir', 'shutil', "'w'", "'a'", 'write_', 'truncate(', 'os.symlink', 'os.link', 'os.system', 'shell=True', 'urllib', 'open('):
            self.assertFalse(word in body.replace('os.open(', 'os.OPEN'), word)
        self.assertEqual(re.findall(r"subprocess\.run\(\['([^']+)', '([^']+)'", body), [('systemctl', 'show')])
        self.assertEqual(body.count('subprocess.run('), 1)
        self.assertEqual(body.count('os.open('), 3)
        for line in body.splitlines():
            if 'os.open(' in line:
                self.assertIn('O_RDONLY', line)

    def test_shell_part_has_no_mutating_command(self):
        shell = payload_text().split("<<'SQL'")[0]
        for word in (' rm ', 'mv ', 'cp ', 'chmod', 'chown', 'tee', '>>', 'systemctl', 'mount', 'vmctl', 'sanction'):
            self.assertNotIn(word, shell.split('\nset -u\n', 1)[1])


class Pure(unittest.TestCase):
    def setUp(self):
        self.ns = pure()

    def test_stack_sha256_vectors_shared_with_go(self):
        for kernel, want in STACK_VECTORS:
            s = {'version': 1, 'architecture': 'amd64', 'host_id_sha256': 'a' * 64, 'kernel': kernel,
                 'cpu_fingerprint_sha256': 'b' * 64, 'firecracker_sha256': FC_PIN, 'jailer_sha256': JAILER_PIN}
            self.assertEqual(self.ns['stack_sha256'](s), want, kernel)

    def test_cpu_identity_vector_shared_with_go(self):
        digest, summary = self.ns['cpu_identity'](CPU_VECTOR)
        self.assertEqual(digest, CPU_VECTOR_SHA)
        self.assertEqual(summary['processors'], 2)
        self.assertEqual(summary['microcode'], [{'value': '0x5003604', 'count': 1}, {'value': '0x5003707', 'count': 1}])
        self.assertEqual(summary['model_name'], [{'value': 'Intel(R) Xeon(R) Gold 6230', 'count': 2}])
        self.assertEqual(len(summary['flag_sets']), 1)

    def test_cpu_identity_ignores_dynamic_lines_and_order_but_not_microcode(self):
        ci = self.ns['cpu_identity']
        blocks = CPU_VECTOR.strip().split('\n\n')
        self.assertEqual(ci('\n\n'.join(reversed(blocks)))[0], CPU_VECTOR_SHA)
        self.assertEqual(ci(CPU_VECTOR.replace('2100.000', '800.000').replace('processor\t: 1', 'processor\t: 7'))[0], CPU_VECTOR_SHA)
        self.assertNotEqual(ci(CPU_VECTOR.replace('0x5003707', '0x5003801'))[0], CPU_VECTOR_SHA)
        self.assertNotEqual(ci(CPU_VECTOR.replace('avx sse2', 'avx2 sse2'))[0], CPU_VECTOR_SHA)
        for bad, why in ((CPU_VECTOR.replace('stepping\t: 7\n', 'stepping\t: 7\nstepping\t: 8\n', 1), 'duplicate'),
                         (CPU_VECTOR.replace('vendor_id\t: GenuineIntel\n', '', 1), 'incomplete'),
                         ('cpu MHz : 1\n\nbogomips : 2\n', 'missing'), ('', 'missing')):
            with self.assertRaisesRegex(ValueError, why):
                ci(bad)

    def test_status_valid_follows_go(self):
        v = self.ns['status_valid']
        a, b = 'a' * 64, 'b' * 64
        good = (status('unbaselined'), status('unbaselined', current=a), status('sanctioned', a, a),
                status('changed', a, b, ['cpu', 'kernel']), status('unverified'), status('unverified', a),
                dict(status('unverified'), changed_fields=None, baseline_sha256=None))
        bad = (status('sanctioned', a, b), status('sanctioned', a), status('changed', a, a, ['cpu']), status('changed', a, b),
               status('changed', a, b, ['kernel', 'cpu']), status('changed', a, b, ['cpu', 'cpu']), status('changed', a, b, ['boot']),
               status('unbaselined', a), status('unverified', changed=['cpu']), status('other'), dict(status('unbaselined'), version=2),
               dict(status('unbaselined'), version=True), dict(status('unbaselined'), extra=1), status('sanctioned', 'A' * 64, 'A' * 64),
               'unbaselined', None, dict(status('changed', a, b), changed_fields='cpu'),
               dict(status('unbaselined'), baseline_sha256=0), dict(status('unverified'), current_sha256=False),
               dict(status('unverified'), baseline_sha256=[]))
        for s in good:
            self.assertTrue(v(s), s)
        for s in bad:
            self.assertFalse(v(s), s)

    def test_stack_valid_and_bounded_text(self):
        f = Fixture(self)
        ok = f.stack()
        self.assertTrue(self.ns['stack_valid'](ok))
        for over in ({'version': 2}, {'version': True}, {'architecture': 'x86_64'}, {'kernel': ''}, {'kernel': ' k'},
                     {'kernel': 'k\n'}, {'kernel': 'k\x85'}, {'kernel': 'k' * 513}, {'host_id_sha256': 'A' * 64},
                     {'jailer_sha256': 'a' * 63}):
            self.assertFalse(self.ns['stack_valid'](dict(ok, **over)), over)
        self.assertTrue(self.ns['stack_valid'](dict(ok, kernel='k' * 512)))
        self.assertFalse(self.ns['stack_valid'](dict(ok, kernel=chr(0xe9) * 257)))

    def test_changed_fields_are_sorted_go_names(self):
        f = Fixture(self)
        a = f.stack()
        b = f.stack(kernel='other', cpu_fingerprint_sha256='c' * 64, jailer_sha256='d' * 64)
        self.assertEqual(self.ns['changed_fields'](a, b), ['cpu', 'jailer', 'kernel'])
        self.assertEqual(self.ns['changed_fields'](a, a), [])


class Refusals(unittest.TestCase):
    def test_prepend_refusals_before_anything_runs(self):
        for vals, why in (({}, 'NODE'), ({'NODE': NODE[:-1], 'STATE': STATE}, 'NODE'), ({'NODE': NODE.upper(), 'STATE': STATE}, 'NODE'),
                          ({'NODE': NODE + '\n', 'STATE': STATE}, 'NODE'), ({'NODE': NODE}, 'STATE'),
                          ({'NODE': NODE, 'STATE': STATE + '/'}, 'STATE'), ({'NODE': NODE, 'STATE': '/var/lib/agents-cloud-node'}, 'STATE'),
                          ({'NODE': NODE, 'STATE': 'rel', 'DB': 'ac_m5_' + 'a' * 12}, 'DB'),
                          ({'NODE': NODE, 'STATE': 'rel', 'DB': 'ac_rn_x'}, 'DB')):
            f = Fixture(self)
            r = f.run(dict(vals, STATE=f.rel(STATE)) if vals.get('STATE') == 'rel' else vals)
            self.assertEqual(r.returncode, 2, vals)
            self.assertTrue(r.stdout.startswith('refused: ' + why), r.stdout)
            self.assertEqual(f.calls(), [])

    def test_off_lab02_or_not_root(self):
        r = plain({'NODE': NODE, 'STATE': STATE})
        self.assertEqual(r.returncode, 2)
        self.assertTrue(r.stdout.startswith('refused:'), r.stdout)
        f = Fixture(self)
        r = f.run(env={'FAKE_UID': '1000'})
        self.assertEqual((r.returncode, r.stdout.strip()), (2, 'refused: run as root'))
        write(f.root / 'etc/hostname', 'agents-cloud-m0-01\n')
        self.assertIn('not lab02 (hostname)', f.run().stdout)
        write(f.root / 'etc/hostname', 'agents-cloud-m0-02\n')
        write(f.root / 'sys/class/dmi/id/product_uuid', '00000000-0000-0000-0000-000000000000\n')
        self.assertIn('not lab02 (SMBIOS UUID)', f.run().stdout)
        self.assertEqual(f.calls(), [])

    def test_database_selection(self):
        f = Fixture(self)
        write(f.fake / 'dbs.txt', '%s\nac_rn_%s\n' % (DB, 'b' * 12))
        self.assertIn('expected exactly one ac_rn_ database', f.run().stdout)
        r = f.run({'NODE': NODE, 'STATE': f.rel(STATE), 'DB': 'ac_rn_' + 'c' * 12})
        self.assertEqual(r.returncode, 2)
        self.assertIn('not found', r.stdout)
        d = f.doc({'NODE': NODE, 'STATE': f.rel(STATE), 'DB': 'ac_rn_' + 'b' * 12})
        self.assertEqual(d['database'], 'ac_rn_' + 'b' * 12)
        os.remove(str(f.fake / 'dbs.txt'))
        self.assertIn('database list unreadable', f.run().stdout)


class Observe(unittest.TestCase):
    def test_unbaselined_agrees_with_the_cp_and_reads_every_input(self):
        f = Fixture(self)
        cur = pure()['stack_sha256'](f.stack())
        f.cp(status('unbaselined', current=cur))
        before = f.tree()
        r = f.run()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(f.tree(), before, 'the payload changed the tree')
        d = json.loads(r.stdout)
        self.assertEqual(d['observation'], 'complete')
        self.assertEqual(d['problems'], [])
        self.assertEqual(d['host']['boot_id'], BOOT)
        self.assertEqual(d['host']['kernel'], KERNEL)
        self.assertEqual(d['host']['architecture'], 'amd64')
        self.assertEqual(d['host']['installed_kernels'], ['vmlinuz-6.8.0-88-generic', 'vmlinuz-6.8.0-90-generic'])
        self.assertTrue(d['host']['running_kernel_installed'])
        self.assertEqual(d['inputs']['host_id_sha256'], sha(MID.encode()))
        self.assertEqual(d['inputs']['cpu_fingerprint_sha256'], CPU_VECTOR_SHA)
        fc = d['inputs']['artifacts']['firecracker']
        self.assertEqual((fc['sha256'], fc['matches_pin'], fc['pin_is_v1_16_0'], fc['mount_point'], fc['lstat']['kind'], fc['namespace']),
                         (f.fc_sha, True, True, False, 'regular', 'trusted'))
        self.assertEqual(d['current']['sha256'], cur)
        self.assertEqual(d['baseline']['present'], False)
        self.assertEqual(d['baseline']['state_dir']['mode'], '0700')
        self.assertEqual(d['decision']['observer'], {'state': 'unbaselined', 'baseline_sha256': None, 'current_sha256': cur,
                                                     'changed_fields': [], 'refusal_reason': None})
        self.assertEqual(d['decision']['cp']['state'], 'unbaselined')
        self.assertEqual((d['decision']['agree'], d['decision']['disagreement']), (True, []))
        self.assertEqual(d['machines'][0], {'id': M1, 'observed_state': 'suspended', 'desired_state': 'suspended',
                                            'current_operation_id': OP, 'checkpoint': {'id': '5' * 32, 'state': 'suspended'}})
        self.assertIsNone(d['machines'][1]['checkpoint'])
        self.assertEqual(d['units']['agents-cloud-node.service'],
                         {'ActiveState': 'active', 'SubState': 'running', 'MainPID': '4242', 'NRestarts': '0'})
        self.assertIn('node=' + NODE, ' '.join(f.calls()))
        self.assertNotIn(NODE, (f.fake / 'sql.txt').read_text())

    def test_sanctioned_then_each_stack_change(self):
        f = Fixture(self)
        b = f.baseline()
        base = b['stack_sha256']
        f.cp(status('sanctioned', base, base))
        d = f.doc()
        self.assertEqual(d['decision']['observer']['state'], 'sanctioned')
        self.assertEqual(d['decision']['observer']['refusal_reason'], None)
        self.assertTrue(d['decision']['agree'])
        self.assertEqual(d['baseline']['stack_sha256'], base)
        self.assertEqual(d['baseline']['lstat']['mode'], '0400')
        self.assertEqual(d['baseline']['sanctioned_at'], '2026-12-02T10:00:00Z')
        # kernel: a boot into another installed kernel
        f.uname['version'] = '#91-Ubuntu SMP PREEMPT_DYNAMIC Mon Nov 24 09:00:00 UTC 2025'
        f.uname['release'] = '6.8.0-90-generic'
        d = f.doc()
        obs = d['decision']['observer']
        self.assertEqual((obs['state'], obs['changed_fields'], obs['refusal_reason']), ('changed', ['kernel'], 'host_stack_changed'))
        self.assertEqual(obs['baseline_sha256'], base)
        self.assertFalse(d['decision']['agree'])
        self.assertEqual(d['decision']['disagreement'], ['state', 'current_sha256', 'changed_fields'])
        f.cp(status('changed', base, obs['current_sha256'], ['kernel']))
        self.assertTrue(f.doc()['decision']['agree'])
        # microcode: one processor's revision
        f.uname.update(release=RELEASE, version=VERSION)
        write(f.root / 'proc/cpuinfo', CPU_VECTOR.replace('0x5003707', '0x5003801'))
        d = f.doc()
        self.assertEqual(d['decision']['observer']['changed_fields'], ['cpu'])
        self.assertEqual([m['value'] for m in d['inputs']['cpu']['microcode']], ['0x5003604', '0x5003801'])
        # host identity
        write(f.root / 'proc/cpuinfo', CPU_VECTOR)
        os.chmod(str(f.root / 'etc/machine-id'), 0o644)
        write(f.root / 'etc/machine-id', 'f' * 32 + '\n')
        self.assertEqual(f.doc()['decision']['observer']['changed_fields'], ['host_id'])
        write(f.root / 'etc/machine-id', MID + '\n')
        self.assertEqual(f.doc()['decision']['observer']['state'], 'sanctioned')

    def test_a_replaced_or_bind_mounted_firecracker_is_unverified(self):
        f = Fixture(self)
        b = f.baseline()
        f.cp(status('unverified', b['stack_sha256']))
        write(f.fc, b'another firecracker\n', 0o755)
        with open(str(f.root / 'proc/self/mountinfo'), 'a') as m:
            m.write('90 22 0:5 /lab/fc %s rw,relatime shared:1 - xfs /dev/vdb rw\n' % str(f.fc).replace(' ', '\\040'))
        d = f.doc()
        a = d['inputs']['artifacts']['firecracker']
        self.assertEqual((a['matches_pin'], a['mount_point'], a['sha256']), (False, True, sha(b'another firecracker\n')))
        self.assertIsNone(d['current'])
        self.assertIn('firecracker file does not verify against its pin', d['current_unverified'])
        obs = d['decision']['observer']
        self.assertEqual((obs['state'], obs['refusal_reason'], obs['current_sha256'], obs['baseline_sha256']),
                         ('unverified', 'host_stack_unverified', None, b['stack_sha256']))
        self.assertTrue(d['decision']['agree'])
        os.remove(str(f.jailer))
        d = f.doc()
        self.assertEqual(d['inputs']['artifacts']['jailer']['matches_pin'], False)
        self.assertIn('error', d['inputs']['artifacts']['jailer'])
        os.symlink(str(f.fc), str(f.jailer))
        d = f.doc()
        self.assertEqual(d['inputs']['artifacts']['jailer']['lstat']['kind'], 'symlink')
        self.assertIsNone(d['inputs']['artifacts']['jailer']['sha256'])
        self.assertEqual(d['inputs']['artifacts']['jailer']['namespace'], 'untrusted namespace at %s' % f.jailer)

    def test_an_untrusted_artifact_namespace_is_unverified(self):
        # ObserveHostStack calls trusted() on each pinned file: same bytes, wrong mode or parent.
        f = Fixture(self)
        b = f.baseline()
        f.cp(status('unverified', b['stack_sha256']))
        for target, mode, where in ((f.fc, 0o777, str(f.fc)), (f.fc, 0o775, str(f.fc)), (f.jailer.parent, 0o777, str(f.jailer.parent)),
                                    (f.root / 'opt', 0o775, str(f.root / 'opt'))):
            before = os.stat(str(target)).st_mode & 0o7777
            os.chmod(str(target), mode)
            d = f.doc()
            name = 'jailer' if target != f.fc else 'firecracker'
            a = d['inputs']['artifacts'][name]
            self.assertEqual((a['matches_pin'], a['namespace']), (True, 'untrusted namespace at %s' % where))
            self.assertIn('%s namespace is not trusted: untrusted namespace at %s' % (name, where), d['current_unverified'])
            self.assertEqual((d['decision']['observer']['state'], d['decision']['agree']), ('unverified', True))
            os.chmod(str(target), before)
        self.assertEqual(f.doc()['decision']['observer']['state'], 'sanctioned')
        os.remove(str(f.jailer))
        f.jailer.mkdir(mode=0o755)
        self.assertEqual(f.doc()['inputs']['artifacts']['jailer']['namespace'], 'regular file required')
        # Without the test account in the owner set, files the test user owns are untrusted (as non-root files are on lab02).
        g = Fixture(self)
        g.baseline()
        t = g.compose({'NODE': NODE, 'STATE': g.rel(STATE)}).replace(
            "TRUST_ROOT, TRUSTED_UIDS = %r, (0, %d)\n" % (str(g.root), g.uid), "TRUST_ROOT, TRUSTED_UIDS = %r, (0,)\n" % str(g.root))
        r = subprocess.run([BASH, '-c', t], capture_output=True, text=True, timeout=60,
                           env=dict(g.env, FAKE_UNAME=json.dumps(g.uname)))
        d = json.loads(r.stdout)
        if g.uid != 0:
            self.assertTrue(d['inputs']['artifacts']['firecracker']['namespace'].startswith('untrusted namespace at '))
            self.assertEqual(d['decision']['observer']['state'], 'unverified')
        else:
            self.assertEqual(d['decision']['observer']['state'], 'sanctioned')

    def test_profile_pins_other_than_v1_16_0_are_unverified(self):
        f = Fixture(self)
        f.baseline()
        f.profile({'firecracker': {'path': str(f.fc), 'sha256': 'e' * 64}, 'jailer': {'path': str(f.jailer), 'sha256': f.jailer_sha}})
        d = f.doc()
        self.assertFalse(d['inputs']['artifacts']['firecracker']['pin_is_v1_16_0'])
        self.assertEqual(d['decision']['observer']['state'], 'unverified')
        for bad in ({'firecracker': {'path': 'relative', 'sha256': f.fc_sha}, 'jailer': {'path': str(f.jailer), 'sha256': f.jailer_sha}},
                    {'firecracker': {'path': str(f.fc) + '/../x', 'sha256': f.fc_sha}, 'jailer': {'path': str(f.jailer), 'sha256': f.jailer_sha}},
                    {'jailer': {'path': str(f.jailer), 'sha256': f.jailer_sha}}, []):
            f.profile(bad)
            d = f.doc(code=3)
            self.assertEqual(d['observation'], 'refused')
            self.assertTrue(any(p.startswith('smoke profile:') for p in d['problems']), d['problems'])
            self.assertEqual(d['decision']['observer']['state'], 'unverified')
        os.remove(str(f.root / 'etc/agents-cloud-services/smoke-profile.json'))
        os.symlink(str(f.fc), str(f.root / 'etc/agents-cloud-services/smoke-profile.json'))
        self.assertIn('smoke profile: not a regular file', f.doc(code=3)['problems'])

    def test_unreadable_or_invalid_host_inputs(self):
        f = Fixture(self)
        f.baseline()
        write(f.root / 'proc/sys/kernel/random/boot_id', 'not-a-boot-id\n')
        f.uname['release'] = '6.8.0-99-generic'
        d = f.doc()
        self.assertEqual((d['host']['boot_id'], d['host']['running_kernel_installed']), ('invalid', False))
        self.assertEqual(d['decision']['observer']['changed_fields'], ['kernel'])
        f.uname['release'] = RELEASE
        for version in ('#89 SMP\x01x', '#89 SMP\x9fx'):
            f.uname['version'] = version
            d = f.doc()
            self.assertIsNone(d['current'])
            self.assertIn('kernel string is not bounded text', d['current_unverified'])
            self.assertEqual(d['decision']['observer']['state'], 'unverified')
        f.uname['version'] = VERSION
        os.chmod(str(f.root / 'etc/machine-id'), 0o644)
        for content, problem in (('NOT-HEX\n', 'machine-id: invalid machine identity'), ('A' * 32 + '\n', 'machine-id: invalid machine identity')):
            write(f.root / 'etc/machine-id', content)
            d = f.doc(code=3)
            self.assertEqual(d['problems'], [problem])
            self.assertEqual(d['decision']['observer']['state'], 'unverified')
        os.remove(str(f.root / 'etc/machine-id'))
        self.assertEqual(f.doc(code=3)['problems'], ['machine-id: FileNotFoundError'])
        write(f.root / 'etc/machine-id', MID + '\n')
        write(f.root / 'proc/cpuinfo', CPU_VECTOR.replace('vendor_id\t: GenuineIntel\n', '', 1))
        self.assertEqual(f.doc(code=3)['problems'], ['cpuinfo: incomplete x86 CPU identity'])
        os.remove(str(f.root / 'proc/cpuinfo'))
        self.assertEqual(f.doc(code=3)['problems'], ['cpuinfo: FileNotFoundError'])

    def test_a_verified_file_under_another_pin_is_still_unverified(self):
        f = Fixture(self)
        b = f.baseline()
        write(f.fc, b'firecracker v1.17.0\n', 0o755)
        new = sha(b'firecracker v1.17.0\n')
        f.profile({'firecracker': {'path': str(f.fc), 'sha256': new}, 'jailer': {'path': str(f.jailer), 'sha256': f.jailer_sha}})
        d = f.doc()
        a = d['inputs']['artifacts']['firecracker']
        self.assertEqual((a['matches_pin'], a['pin_is_v1_16_0']), (True, False))
        self.assertIsNone(d['current'])
        self.assertEqual(d['current_unverified'], ['firecracker pin is not the v1.16.0 pin'])
        self.assertEqual((d['decision']['observer']['state'], d['decision']['observer']['baseline_sha256']), ('unverified', b['stack_sha256']))
        f.profile({'firecracker': {'path': str(f.fc), 'sha256': new.upper()}, 'jailer': {'path': str(f.jailer), 'sha256': f.jailer_sha}})
        self.assertIn('smoke profile: firecracker artifact is not a path and a SHA-256', f.doc(code=3)['problems'])

    def test_unsafe_or_invalid_baselines_are_unverified_never_unbaselined(self):
        f = Fixture(self)
        good = f.stack()
        cases = (
            (lambda: f.baseline(mode=0o440), 'unsafe'),
            (lambda: f.baseline(mode=0o404), 'unsafe'),
            (lambda: f.baseline(stack_sha256='0' * 64), 'invalid'),
            (lambda: f.baseline(source='someone-else'), 'invalid'),
            (lambda: f.baseline(version=2), 'invalid'),
            (lambda: f.baseline(sanctioned_at='2026-12-02T12:00:00+02:00'), 'invalid'),
            (lambda: f.baseline(sanctioned_at='1999-12-31T23:59:59Z'), 'invalid'),
            (lambda: f.baseline(sanctioned_at=None), 'invalid'),
            (lambda: f.baseline(extra=1), 'unknown or missing field'),
            (lambda: f.baseline(stack=dict(good, boot_id='x')), 'unknown or missing field'),
            (lambda: f.baseline(stack=dict(good, architecture='x86_64')), 'invalid'),
            (lambda: f.baseline(source='s' * 4100), 'exceeds bound'),
        )
        for make, why in cases:
            make()
            d = f.doc()
            self.assertEqual(d['decision']['observer']['state'], 'unverified', why)
            self.assertEqual(d['decision']['observer']['baseline_sha256'], None)
            self.assertIn(why, d['baseline']['error'])
            self.assertNotIn('stack', d['baseline'])
        f.baseline()
        os.rename(str(f.baseline_path), str(f.dir / 'real.json'))
        os.symlink(str(f.dir / 'real.json'), str(f.baseline_path))
        d = f.doc()
        self.assertEqual((d['decision']['observer']['state'], d['baseline']['lstat']['kind']), ('unverified', 'symlink'))
        os.remove(str(f.baseline_path))
        write(f.baseline_path, '{"version": 1', 0o400)
        self.assertEqual(f.doc()['decision']['observer']['state'], 'unverified')

    def test_a_wrong_owner_or_state_directory_is_refused(self):
        f = Fixture(self)
        f.baseline()
        d = f.doc(code=3, agent_uid=f.uid + 1)
        self.assertIn('state directory identity rejected', d['problems'][0])
        self.assertEqual(d['decision']['observer']['state'], 'unverified')
        self.assertIn('unsafe', d['baseline']['error'])
        os.chmod(str(f.state), 0o750)
        self.assertIn('state directory identity rejected (want a 0700 directory owned by %d:%d)' % (f.uid, f.gid),
                      f.doc(code=3)['problems'])
        g = Fixture(self, state=STATE_M5)
        self.assertEqual(g.doc({'NODE': NODE, 'STATE': g.rel(STATE_M5)})['state_dir'], g.rel(STATE_M5))
        d = g.doc(code=3)
        self.assertEqual(d['problems'], ['state directory: FileNotFoundError'])

    def test_cp_views(self):
        f = Fixture(self)
        b = f.baseline()
        base = b['stack_sha256']
        f.cp(None)
        d = f.doc()
        self.assertEqual((d['decision']['cp']['reported'], d['decision']['agree']), (False, False))
        self.assertIn('the node reports no host_stack capability', d['decision']['disagreement'][0])
        f.cp(status('changed', base, base, ['kernel']))
        d = f.doc()
        self.assertEqual((d['decision']['cp']['valid'], d['decision']['cp']['state'], d['decision']['cp']['refusal_reason']),
                         (False, 'unverified', 'host_stack_unverified'))
        self.assertFalse(d['decision']['agree'])
        f.cp(status('sanctioned', base, base), node=False)
        d = f.doc(code=3)
        self.assertEqual(d['problems'], ['node %s not found' % NODE])
        os.remove(str(f.fake / 'rows.txt'))
        d = f.doc(code=3)
        self.assertEqual(d['problems'], ['query failed (psql exit 3)'])
        self.assertIn('relation "nodes"', d['psql_tail'])
        write(f.fake / 'rows.txt', 'BEGIN\n{not json\nCOMMIT\n')
        self.assertEqual(f.doc(code=3)['problems'], ['query output is not the expected JSON'])

    def test_no_secret_or_raw_identity_is_printed(self):
        f = Fixture(self)
        f.baseline()
        r = f.run()
        self.assertEqual(r.returncode, 0, r.stdout)
        for word in (MID, 'SECRET-PROFILE-VALUE', 'workspace', 'hidden', 'Extra'):
            self.assertNotIn(word, r.stdout)

    def test_output_is_bounded(self):
        f = Fixture(self)
        f.baseline()
        many = [{'id': '%032x' % i, 'observed_state': 'x' * 400, 'desired_state': 'stopped', 'current_operation_id': 'bad',
                 'checkpoint': None} for i in range(40)]
        f.cp(None, machines=many)
        write(f.root / 'proc/cpuinfo', CPU_VECTOR.replace('Gold 6230', 'Gold ' + 'y' * 600))
        for n in range(20):
            write(f.root / 'boot' / ('vmlinuz-6.%d.0-1-generic' % n), 'k')
        d = f.doc()
        self.assertEqual((len(d['machines']), d['machines_truncated']), (32, True))
        self.assertTrue(d['machines'][0]['observed_state'].endswith('...(+100)'))
        self.assertEqual(d['machines'][0]['current_operation_id'], 'invalid')
        self.assertLessEqual(len(d['inputs']['cpu']['model_name'][0]['value']), 320)
        self.assertEqual((len(d['host']['installed_kernels']), d['host']['installed_kernels_count']), (16, 22))
        self.assertLess(len(json.dumps(d)), 64 * 1024)


if __name__ == '__main__':
    unittest.main()
