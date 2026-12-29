"""Tests for the read-only M5 observation payloads (G5) in scripts/lab/m5_lab02/.

Run from the repository root under the Mac interpreters (/bin/bash 3.2,
/usr/bin/python3 3.9):
  /usr/bin/python3 -B -m unittest discover -s scripts/lab -p test_m5_lab02_observe.py

The payloads need root on lab02. These tests prove that each one refuses every
missing or malformed prepended value before anything runs, that well-formed values
reach only the root/host identity check, and then run each payload past that check
on a relocated temporary root (lab02's identity files, a fake /proc and cgroup
tree, service configuration, node state and workspace) with fakes for id,
systemctl and runuser. That exercises the database selection, the SQL shape, every
file refusal, the allowlisted output and the secret exclusions.
"""
import hashlib
import json
import os
import random
import re
import shlex
import shutil
import stat
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

LAB = Path(__file__).resolve().parent
ROOT = LAB.parents[1]
M5 = LAB / 'm5_lab02'
BASH = '/bin/bash'
# observe-suspend.sh's own fields, files and /proc sampling are tested in test_m5_lab02_observe_suspend.py,
# observe-transition.sh's (M-D.1) in test_m5_lab02_observe_transition.py;
# here it gets the common refusal, host-check and read-only tests.
PAYLOADS = ('observe-qualification.sh', 'observe-ownership.sh', 'observe-runtime.sh', 'observe-holds.sh', 'observe-suspend.sh',
            'observe-transition.sh')
CP = 'c0' * 16
MACHINE = 'aac5b946bdeb3406f10c5590e30fb93c'
DBNAME = 'ac_m5_0123456789ab'
REQUIRED = {'observe-ownership.sh': {'CHECKPOINT': CP}, 'observe-holds.sh': {'MACHINE': MACHINE},
            'observe-qualification.sh': {}, 'observe-runtime.sh': {},
            'observe-suspend.sh': {'OWNER': 'ab' * 16, 'CHECKPOINT': CP, 'SUSPEND_OP': 'cd' * 16},
            'observe-transition.sh': {'OWNER': 'ab' * 16, 'CHECKPOINT': CP, 'OPERATION': 'cd' * 16}}
STATE_M3 = '/var/lib/agents-cloud/service-agent'
STATE_M5 = '/var/lib/agents-cloud/m5-desktop-runtime/service-agent'
OWNER = 'ab' * 16
OPTIONAL = {'observe-qualification.sh': {'DB': DBNAME, 'CHECKPOINT': CP, 'OWNER': OWNER, 'STATE': STATE_M5}, 'observe-holds.sh': {'DB': DBNAME},
            'observe-runtime.sh': {'OPERATION': CP}, 'observe-ownership.sh': {'OWNER': OWNER}, 'observe-suspend.sh': {},
            'observe-transition.sh': {'DB': DBNAME}}
BAD_ID = ['', 'X', CP[:31], CP + '0', CP.upper(), 'c0' * 15 + 'g0', CP + ' x', CP + '\nx', "c0c0'; id", '../' + CP[3:]]
BAD_DB = ['', 'ac_m3_', 'ac_m4_0123456789ab', 'ac_m3_0123456789AB', 'ac_m3_0123456789a', 'ac_m3_0123456789abc', 'postgres',
          "ac_m3_0123456789ab' -c 'x", 'ac_m3_0123456789ab\nac_m5_0123456789ab']
BAD_STATE = ['', 'relative', STATE_M3 + '/', STATE_M5 + '/', STATE_M3 + '\n', '/var/lib/agents-cloud/m3-desktop-runtime/service-agent',
             '/var/lib/agents-cloud/m5-desktop-runtime/../service-agent', '/var/lib/agents-cloud//service-agent', '-' + STATE_M3,
             STATE_M3 + ' ' + STATE_M5, '/tmp/service-agent', 'm5']
BAD = {'DB': BAD_DB, 'STATE': BAD_STATE}
LAB02_UUID = 'cb9d447f-5fc1-4e42-9358-4db0d7925d83'
LAB02_BOOT = 'd7a1d856-0f6c-4926-9782-064907e41b68'
PATH_RE = re.compile(r'(?<![\w.$/-])/(?:etc|opt|var|sys|proc|run)(?=/)')
SECRET = 'SECRET-MATERIAL-7f3a'
HELPER_A = 'a1' * 32
HELPER_B = 'b2' * 32
NODE = 'fb235e48' + '0' * 24
ABSENT = object()   # a key left out of a fixture document


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def iso(seconds):
    return time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(seconds)) + '.123456789Z'


def go_json(doc):
    return json.dumps(doc, separators=(',', ':'), ensure_ascii=False).encode()


def send_plain(name, values):
    """As the QGA runner sends it (bash -c), assignment lines prepended; no relocation."""
    header = ''.join('%s=%s\n' % (k, shlex.quote(v)) for k, v in values.items())
    env = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': tempfile.gettempdir(), 'LC_ALL': 'C'}
    return subprocess.run([BASH, '-c', header + (M5 / name).read_text()], capture_output=True, text=True, timeout=30, env=env)


class Validation(unittest.TestCase):
    def test_payload_set_parses_under_bash_32(self):
        self.assertEqual(sorted(p.name for p in M5.glob('observe-*.sh')), sorted(PAYLOADS))
        version = subprocess.run([BASH, '-c', 'echo $BASH_VERSION'], capture_output=True, text=True).stdout
        self.assertTrue(version.startswith('3.2'), version)
        for name in PAYLOADS:
            result = subprocess.run([BASH, '-n', str(M5 / name)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, name + result.stderr)

    def test_missing_required_values_refuse_before_anything(self):
        for name, required in REQUIRED.items():
            for key in required:
                values = {k: v for k, v in required.items() if k != key}
                result = send_plain(name, values)
                self.assertEqual(result.returncode, 2, name)
                self.assertEqual(result.stdout, result.stdout.splitlines()[0] + '\n', name + result.stdout)
                self.assertRegex(result.stdout, r'^refused: %s must be prepended' % key)

    def test_each_malformed_value_is_refused_by_name(self):
        for name in PAYLOADS:
            valid = dict(REQUIRED[name], **OPTIONAL[name])
            for key in valid:
                for bad in BAD.get(key, BAD_ID):
                    result = send_plain(name, dict(valid, **{key: bad}))
                    self.assertEqual(result.returncode, 2, (name, key, bad, result.stdout))
                    self.assertEqual(result.stdout.count('\n'), 1, (name, key, bad, result.stdout))
                    self.assertRegex(result.stdout, r'^refused: %s must be prepended' % key, (name, key, bad))

    def test_well_formed_values_reach_only_the_identity_check(self):
        for name in PAYLOADS:
            for values in (REQUIRED[name], dict(REQUIRED[name], **OPTIONAL[name])):
                result = send_plain(name, values)
                self.assertEqual(result.returncode, 2, name)
                self.assertIn(result.stdout.strip(), ('refused: run as root', 'refused: not lab02 (hostname)'), name)

    def test_values_and_host_are_checked_before_any_action(self):
        for name in PAYLOADS:
            text = (M5 / name).read_text()
            body = text[text.index('set -u'):]
            host = body.index("[ \"$(id -u)\" = 0 ] || refuse 'run as root'")
            self.assertLess(host, body.index('= agents-cloud-m0-02 ]'))
            self.assertLess(body.index('= agents-cloud-m0-02 ]'), body.index('= %s ]' % LAB02_UUID))
            for action in ('date -u', 'python3', 'runuser', 'systemctl', 'cat /proc'):
                if action in body:
                    self.assertLess(body.index('= %s ]' % LAB02_UUID), body.index(action), (name, action))
            for key in set(REQUIRED[name]) | set(OPTIONAL[name]):
                self.assertLess(body.index('%s must be prepended' % key), host, (name, key))

    @staticmethod
    def segments(text):
        """(kind, line number, line): bash lines, and the bodies of the PY and SQL here-documents."""
        kind, out = 'bash', []
        for n, line in enumerate(text.splitlines(), 1):
            if kind == 'bash':
                out.append(('bash', n, line))
                if "<<'PY'" in line:
                    kind = 'py'
                elif "<<'SQL'" in line:
                    kind = 'sql'
            elif line in ('PY', 'SQL'):
                kind = 'bash'
            else:
                out.append((kind, n, line))
        return out

    def test_payloads_only_read(self):
        """No write, delete, ownership/mode change or unit action anywhere in the text."""
        common = [r'\bsystemctl\b(?!.*\bshow\b)', r"'systemctl', '(?!show)", r'/environ\b', r'\bkill\b']
        forbidden = {
            'bash': [r'\brm\b', r'\bmv\b', r'\bcp\b', r'\binstall\b', r'\bmkdir\b', r'\btouch\b', r'\bchmod\b', r'\bchown\b',
                     r'\btee\b', r'\bdd\b', r'\btruncate\b', r'\bln\b', r'\bsed -i', r'\bmkfifo\b',
                     r'>(?!&1\b|/dev/null\b)'],
            'py': [r'O_WRONLY', r'O_RDWR', r'O_CREAT', r'O_TRUNC', r'O_APPEND', r"open\([^)]*'[wax+]", r'open\([^)]*,\s*\'r[^b\']',
                   r'\.write\(', r'\bos\.(remove|unlink|rename|replace|mkdir|makedirs|rmdir|chmod|chown|symlink|link|truncate|kill|system|popen|exec)',
                   r'\bshutil\.', r'\bsubprocess\.(Popen|call|check_call|check_output)', r'\bsocket\b'],
            'sql': [r'\b(INSERT|UPDATE|DELETE|ALTER|DROP|CREATE|TRUNCATE|GRANT|REVOKE|COPY|CALL|DO|VACUUM|LOCK|SAVEPOINT)\b',
                    r'pg_terminate|pg_cancel|setval|nextval|lo_import|lo_export|pg_read|dblink|\\(?!pset footer off$|echo ===)'],
        }
        for name in PAYLOADS:
            for kind, n, line in self.segments((M5 / name).read_text()):
                if line.lstrip().startswith('#') or not line.strip():
                    continue
                code = re.sub(r"'[^'\n]*'", "''", line) if kind == 'bash' else line
                if kind == 'sql' and re.fullmatch(r'\\echo ===[A-Z-]+', line):
                    code = '\\echo ==='  # a section label, not a statement
                for pattern in forbidden[kind] + common:
                    self.assertIsNone(re.search(pattern, code), '%s:%d %s: %s' % (name, n, pattern, line))
            subprocess_calls = re.findall(r'subprocess\.run\(\[([^\]]*)\]', (M5 / name).read_text())
            for call in subprocess_calls:
                self.assertTrue(call.startswith("'systemctl', 'show', ") or call.startswith("'journalctl', '-u', unit, '-b', '-n', "), (name, call))
                self.assertIsNone(re.search(r'--(rotate|vacuum|flush|sync|relinquish|setup-keys|update-catalog)|--follow|-f\b', call), (name, call))

    def test_runbook_pin_rows(self):
        text = (ROOT / 'docs/runbooks/m5-lab02-installed-transition.md').read_text()
        section = text[text.index('## Pins of the committed M5 files'):]
        section = section[:section.index('\n## ', 5)]
        rows = dict(re.findall(r'^\| `(scripts/lab/m5_lab02/observe-[a-z]+\.sh|scripts/lab/m5_lab02/README\.md|'
                               r'scripts/lab/test_m5_lab02_observe\.py)`[^|]*\| `([^`]+)` \|$', section, re.M))
        expected = {'scripts/lab/m5_lab02/' + n for n in PAYLOADS} | {'scripts/lab/m5_lab02/README.md',
                                                                       'scripts/lab/test_m5_lab02_observe.py'}
        self.assertEqual(set(rows), expected)
        for path, value in rows.items():
            if value != '<pinned at merge>':
                self.assertEqual(value, sha(ROOT / path), path)


# ---------- payloads past the host check, on a relocated root ----------

FAKE_SYSTEMCTL = r"""#!/usr/bin/python3
import json, os, sys
a = sys.argv[1:]
with open(os.environ['FAKE_LOG'], 'a') as f:
    f.write('systemctl ' + ' '.join(a) + '\n')
if not a or a[0] != 'show':
    sys.exit('fake systemctl: only show')
units = json.loads(os.environ.get('FAKE_UNITS', '{}'))
unit = a[-1]
props, value = [], '--value' in a
for i, x in enumerate(a):
    if x == '-p':
        props += a[i + 1].split(',')
u = units.get(unit, {})
for p in props:
    v = u.get(p, '0' if p in ('MainPID', 'NRestarts') else '')
    print(v if value else '%s=%s' % (p, v))
"""

FAKE_RUNUSER = r"""#!/bin/sh
echo "runuser $*" >> "$FAKE_LOG"
case "$*" in
  *pg_database*) [ -z "${FAKE_DBLIST_FAIL-}" ] || exit 2; printf '%s' "${FAKE_DBS-ac_m5_0123456789ab
}" ;;
  *) cat > "$FAKE_LOG.sql"; echo ===FIRST; echo header; [ -z "${FAKE_ROWS-}" ] || seq 1 "$FAKE_ROWS" | sed 's/^/row /' ;;
esac
"""

FAKE_JOURNALCTL = r"""#!/usr/bin/python3
import os, sys
a = sys.argv[1:]
with open(os.environ['FAKE_LOG'], 'a') as f:
    f.write('journalctl ' + ' '.join(a) + '\n')
unit = a[a.index('-u') + 1]
path = os.path.join(os.environ.get('FAKE_JOURNAL_DIR', '/nonexistent'), unit)
if os.environ.get('FAKE_JOURNAL_FAIL') or os.environ.get('FAKE_JOURNAL_FAIL_UNIT') == unit:
    sys.exit(1)
if os.path.exists(path):
    sys.stdout.buffer.write(open(path, 'rb').read())
"""

FAKES = {
    'journalctl': FAKE_JOURNALCTL,
    'id': '#!/bin/sh\n[ "$1" = -u ] && { echo "${FAKE_UID-0}"; exit 0; }\nexec /usr/bin/id "$@"\n',
    'systemctl': FAKE_SYSTEMCTL,
    'runuser': FAKE_RUNUSER,
}


class Relocated(unittest.TestCase):
    """A temporary lab02 root: identity files, configs, node state, workspace, /proc and cgroups."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(os.path.realpath(self.tmp.name))
        self.root, self.bin, self.log = base / 'root', base / 'bin', base / 'calls'
        self.write(self.at('/etc/hostname'), 'agents-cloud-m0-02\n')
        self.write(self.at('/sys/class/dmi/id/product_uuid'), LAB02_UUID.upper() + '\n')
        self.write(self.at('/proc/sys/kernel/random/boot_id'), LAB02_BOOT + '\n')
        for name, text in FAKES.items():
            self.write(self.bin / name, text, 0o755)
        self.ws = self.at('/var/lib/agents-cloud/m5-runtime/workspace')
        self.ws.mkdir(parents=True)
        os.chmod(str(self.ws), 0o700)
        self.write(self.at('/etc/agents-cloud-services/smoke-profile.json'),
                   json.dumps({'version': 1, 'workspace': str(self.ws), 'uid': 61010, 'restricted_network': True}))
        self.write(self.at('/etc/agents-cloud-services/helper.json'), json.dumps({
            'socket_path': '/run/agents-cloud-helper/helper.sock', 'runtime_trust_file': '/etc/agents-cloud-services/runtime-trust.json',
            'runtime_capacity': {'uid_base': 200000, 'gid_base': 200000, 'vcpus': 2, 'memory_mib': 8192, 'disk_mib': 40960},
            'qualification_reserve': {'vcpus': 1, 'memory_mib': 768, 'disk_mib': 4096},
            'resource_policy': {'version': 1, 'note': SECRET},
            'resume_retirement_policy': {'version': 2, 'historical_helper_sha256': HELPER_A, 'historical_provenance_sha256': '',
                                         'historical_helper_path': '/opt/agents-cloud-services/releases/%s/node-agent' % HELPER_A,
                                         'contract': 'current-qualified-helper-before-start-v1'}}))
        self.units = {}

    def tearDown(self):
        self.tmp.cleanup()

    @staticmethod
    def write(path, text, mode=0o600):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text) if isinstance(text, str) else path.write_bytes(text)
        os.chmod(str(path), mode)
        return path

    def at(self, lab_path):
        return self.root / lab_path.lstrip('/')

    def process(self, pid, name, uid=0, gid=0, ppid=1, cgroup='/', args=(), kvm=0, exe=None, start=123456):
        p = self.at('/proc/%d' % pid)
        self.write(p / 'status', 'Name:\t%s\nUmask:\t0022\nPPid:\t%d\nUid:\t%d\t%d\t%d\t%d\nGid:\t%d\t%d\t%d\t%d\n'
                   % (name, ppid, uid, uid, uid, uid, gid, gid, gid, gid), 0o644)
        fields = ['S', str(ppid)] + ['0'] * 17 + [str(start)] + ['0'] * 30
        self.write(p / 'stat', '%d (%s) %s\n' % (pid, name, ' '.join(fields)), 0o644)
        self.write(p / 'cgroup', '0::%s\n' % cgroup, 0o644)
        self.write(p / 'cmdline', '\0'.join((name,) + tuple(args)) + '\0', 0o644)
        self.write(p / 'environ', 'TOKEN=%s\0' % SECRET, 0o600)
        (p / 'fd').mkdir()
        os.symlink('/dev/null', str(p / 'fd' / '0'))
        for i in range(kvm):
            os.symlink('/dev/kvm', str(p / 'fd' / str(10 + i)))
        if exe is not None:
            os.symlink(str(exe), str(p / 'exe'))

    def send(self, name, values, **env):
        text = PATH_RE.sub(lambda m: str(self.root) + m.group(0), (M5 / name).read_text())
        relocate = lambda v: PATH_RE.sub(lambda m: str(self.root) + m.group(0), v)
        header = ''.join('%s=%s\n' % (k, shlex.quote(relocate(v))) for k, v in values.items())
        full = {'PATH': '%s:/usr/bin:/bin:/usr/sbin:/sbin' % self.bin, 'HOME': str(self.root), 'LC_ALL': 'C',
                'FAKE_LOG': str(self.log), 'FAKE_UNITS': json.dumps(self.units)}
        full.update(env)
        return subprocess.run([BASH, '-c', header + text], capture_output=True, text=True, timeout=60, env=full)

    def sql(self):
        return Path(str(self.log) + '.sql').read_text()

    def forget_sql(self):
        if Path(str(self.log) + '.sql').exists():
            os.unlink(str(self.log) + '.sql')

    def calls(self):
        return self.log.read_text() if self.log.exists() else ''

    def assert_refused(self, result, text):
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertEqual(result.stdout, 'refused: %s\n' % text)


class HostChecks(Relocated):
    def test_root_hostname_and_uuid_refuse_before_any_read(self):
        for name in PAYLOADS:
            values = REQUIRED[name]
            self.assert_refused(self.send(name, values, FAKE_UID='1000'), 'run as root')
            self.write(self.at('/etc/hostname'), 'agents-cloud-m0-01\n')
            self.assert_refused(self.send(name, values), 'not lab02 (hostname)')
            self.write(self.at('/etc/hostname'), 'agents-cloud-m0-02\n')
            self.write(self.at('/sys/class/dmi/id/product_uuid'), '00000000-0000-0000-0000-000000000000\n')
            self.assert_refused(self.send(name, values), 'not lab02 (SMBIOS UUID)')
            self.write(self.at('/sys/class/dmi/id/product_uuid'), LAB02_UUID + '\n')
            self.assertEqual(self.calls(), '', name)


class DatabaseSelection(Relocated):
    DB_PAYLOADS = ('observe-qualification.sh', 'observe-holds.sh')

    def setUp(self):
        super().setUp()
        self.write(self.at('/var/lib/agents-cloud/service-agent/identity.json'), json.dumps({'node_id': NODE}))

    def test_exactly_one_database_without_db(self):
        for name in self.DB_PAYLOADS:
            self.forget_sql()
            for dbs in ('', 'ac_m3_fc288b41952c\nac_m5_1bb86ccdff71\n', 'ac_m3_one\n', 'ac_m3_FC288B41952C\n', 'ac_m3_fc288b41952c0\n'):
                result = self.send(name, REQUIRED[name], FAKE_DBS=dbs)
                self.assert_refused(result, 'expected exactly one ac_m3_/ac_m5_ database (prepend DB=<cp-prepare database.name> to select one)')
                self.assertFalse(Path(str(self.log) + '.sql').exists(), (name, dbs))
            for one in ('ac_m3_fc288b41952c\n', 'ac_m5_1bb86ccdff71\n'):
                result = self.send(name, REQUIRED[name], FAKE_DBS=one)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn('database=%s' % one.strip(), result.stdout)
                self.assertIn('-d %s' % one.strip(), self.calls())

    def test_db_selects_one_of_several_and_must_exist(self):
        two = 'ac_m3_fc288b41952c\nac_m5_1bb86ccdff71\n'
        for name in self.DB_PAYLOADS:
            self.log.unlink() if self.log.exists() else None
            result = self.send(name, dict(REQUIRED[name], DB='ac_m5_1bb86ccdff71'), FAKE_DBS=two)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn('-d ac_m5_1bb86ccdff71', self.calls())
            self.assertNotIn('-d ac_m3_fc288b41952c', self.calls())
            os.unlink(str(self.log) + '.sql')
            result = self.send(name, dict(REQUIRED[name], DB='ac_m3_0123456789ab'), FAKE_DBS=two)
            self.assert_refused(result, 'database ac_m3_0123456789ab not found')
            self.assertFalse(Path(str(self.log) + '.sql').exists())

    def test_database_list_failure_refuses(self):
        for name in self.DB_PAYLOADS:
            self.forget_sql()
            self.assert_refused(self.send(name, REQUIRED[name], FAKE_DBLIST_FAIL='1'), 'database list unreadable')
            self.assertFalse(Path(str(self.log) + '.sql').exists())


SQL_FORBIDDEN_COLUMNS = ('request_key', 'retirement_key', 'issuer_id', 'issuer_user_id', 'cert_fingerprint', 'cert_serial',
                         'capabilities', 'manifest', 'evidence', 'execution', 'policy', 'discovery', 'discovery_result')
# jsonb columns that may appear only as a presence test or a named scalar field
JSONB = ('receipt', 'command', 'result', 'preparation_request', 'request', 'execution', 'retry_ownership', 'policy', 'evidence',
         'resume_receipt', 'suspend_receipt', 'cleanup_receipt', 'collect_receipt', 'release_receipt', 'abort_receipt',
         'resume_command', 'suspend_command', 'cleanup_command', 'collect_command', 'abort_command', 'discovery',
         'discovery_result', 'recovery_probe', 'recovery_observation', 'refusal_probe', 'refusal_observation',
         'reboot_compute_release_receipt', 'reboot_storage_release_receipt', 'source_cleanup_receipt', 'manifest', 'capabilities')


class SQLShape(Relocated):
    def setUp(self):
        super().setUp()
        self.write(self.at('/var/lib/agents-cloud/service-agent/identity.json'), json.dumps({'node_id': NODE}))

    def statements(self, name, values):
        result = self.send(name, values)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('rows_rc=0', result.stdout)
        sql = self.sql()
        return result, sql, [l for l in sql.splitlines() if l and not l.startswith('\\')]

    def check(self, name, values, variable, value):
        result, sql, statements = self.statements(name, values)
        self.assertEqual(statements[:5], ['BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;', "SET LOCAL statement_timeout = '15s';",
                                          "SET LOCAL lock_timeout = '1s';", "SET LOCAL TIME ZONE 'UTC';", statements[4]])
        self.assertEqual(statements[-1], 'COMMIT;')
        self.assertEqual(sum(s.startswith('BEGIN') for s in statements), 1)
        for line in statements[4:-1]:
            self.assertTrue(line.startswith('SELECT ') and line.endswith(';') and line.count(';') == 1, line)
            self.assertNotIn('*', line.replace('count(*)', ''), line)
            for column in SQL_FORBIDDEN_COLUMNS:
                self.assertIsNone(re.search(r'\.%s\b(?![_-]|->>)' % column, line), (column, line))
            for column in JSONB:
                for m in re.finditer(r'\b[a-z]\.%s\b(?!_)' % column, line):
                    rest = line[m.end():]
                    self.assertTrue(rest.startswith(' IS NOT NULL') or rest.startswith("->>'") or rest.startswith("->'retired_attempts'"),
                                    (column, line[m.start():m.start() + 80]))
        self.assertIn('-v ON_ERROR_STOP=1', self.calls())
        self.assertIn('-v %s=%s' % (variable, value), self.calls())
        self.assertNotIn(value, sql)
        self.assertIn(":'%s'" % variable, sql)
        return result, sql

    def test_holds_sql(self):
        _, sql = self.check('observe-holds.sh', REQUIRED['observe-holds.sh'], 'machine', MACHINE)
        for section in ('MACHINE', 'MACHINE-RESERVATION', 'CHECKPOINTS', 'CHECKPOINT-RESERVATIONS', 'COLD-SOURCES', 'ATTEMPTS',
                        'COPY-RELEASES', 'RETIREMENTS', 'RETIREMENT-EXECUTIONS', 'DISPOSALS', 'DISPOSAL-EXECUTIONS',
                        'TRANSITION-PREPARATIONS', 'TRANSITION-POLICIES', 'TRANSITION-ATTEMPTS', 'TRANSITION-CANCELLATIONS',
                        'TRANSITION-GRANTS', 'TRANSITION-LIFECYCLE', 'TRANSITION-OWNER-OBSERVATIONS', 'OPEN-HOLDS', 'NODE-HOLDS'):
            self.assertIn('\\echo ===%s\n' % section, sql)
        # G18 (migration 0068): the cancellation, the canceled incarnation and the launch preparation's
        # expiry (the O1 wait of the admitted_not_launched row) are shown; the record only as named fields.
        m0068 = (ROOT / 'migrations/0068_checkpoint_transition_cancellation.sql').read_text()
        for name in ('CREATE TABLE checkpoint_transition_cancellations (', 'ADD COLUMN transition_canceled_at timestamptz',
                     'ADD COLUMN admitted_from jsonb'):
            self.assertIn(name, m0068)
        attempts = [l for l in sql.splitlines() if l.startswith('SELECT t.operation_id AS transition_op')][0]
        for column in ("t.preparation_request->>'expires_at' AS launch_preparation_expires_at",
                       '(t.preparation_request IS NOT NULL) AS launch_preparation_issued',
                       'EXISTS (SELECT 1 FROM checkpoint_transition_cancellations x WHERE x.resume_operation_id = t.operation_id) AS canceled'):
            self.assertIn(column, attempts)
        cancels = [l for l in sql.splitlines() if l.startswith('SELECT x.operation_id AS cancel_op')][0]
        for column in ("x.record->>'outcome' AS outcome", "x.record->>'preparation_issued' AS preparation_issued",
                       "x.record->>'canceled_at' AS canceled_at", 'i.transition_canceled_at FROM machine_incarnations i',
                       "WHERE a.machine_id = :'machine'"):
            self.assertIn(column, cancels)
        self.assertNotIn('x.record AS', cancels)
        self.assertNotIn('t.preparation_request AS', attempts)
        # The CP's launch-preparation lifetime the O1 wait is bound by (9 minutes).
        self.assertIn('ExpiresAt: now.Add(9 * time.Minute)}', (ROOT / 'internal/machines/checkpoint_transition_delivery.go').read_text())
        # The attempt-copy hold is the product's admission accounting, verbatim in substance.
        store = (ROOT / 'internal/machines/store.go').read_text()
        for predicate in ('NOT EXISTS(SELECT 1 FROM checkpoint_resume_disposals d WHERE d.resume_operation_id=a.operation_id AND d.result IS NOT NULL)',
                          'NOT EXISTS(SELECT 1 FROM checkpoint_resume_copy_releases x WHERE x.resume_operation_id=a.operation_id)',
                          'NOT EXISTS(SELECT 1 FROM machine_reboot_collection_copy_releases y WHERE y.resume_operation_id=a.operation_id)',
                          'FROM machine_checkpoint_reservations WHERE ', 'AND released_at IS NULL',
                          'FILTER (WHERE compute_released_at IS NULL)', 'FILTER (WHERE disk_released_at IS NULL)',
                          'FROM machine_checkpoint_cold_recoveries WHERE source_disk_released_at IS NULL '
                          'UNION ALL SELECT project_id,node_id,recovery_source_disk_mib FROM checkpoint_damage_fences '
                          'WHERE recovery_operation_id IS NOT NULL'):
            self.assertIn(predicate, store)
        holds = [l for l in sql.splitlines() if l.startswith('SELECT (SELECT count(*) FROM machine_reservations r')][0]
        for predicate in ('NOT EXISTS (SELECT 1 FROM checkpoint_resume_disposals d WHERE d.resume_operation_id = a.operation_id AND d.result IS NOT NULL)',
                          'NOT EXISTS (SELECT 1 FROM checkpoint_resume_copy_releases x WHERE x.resume_operation_id = a.operation_id)',
                          'NOT EXISTS (SELECT 1 FROM machine_reboot_collection_copy_releases y WHERE y.resume_operation_id = a.operation_id)',
                          'r.released_at IS NULL AND r.compute_released_at IS NULL', 'r.released_at IS NULL AND r.disk_released_at IS NULL',
                          'k.source_disk_released_at IS NULL'):
            self.assertIn(predicate, holds)
        self.assertIn("jsonb_typeof(t.retry_ownership->'retired_attempts') WHEN 'array'", sql)
        # Every attempt-copy hold in both summaries carries all three release predicates.
        node = [l for l in sql.splitlines() if l.startswith('SELECT n.node_id AS node')][0]
        for line, scope in ((holds, "machine_id = :'machine'"), (node, 'node_id = n.node_id')):
            self.assertIn('FROM machine_checkpoint_cold_recoveries k WHERE k.' + scope +
                          ' AND k.source_disk_released_at IS NULL) AS cold_source_mib', line)
            # The frozen observer predates damage recovery. Its cold total
            # alone cannot prove that the additional source charge is zero.
            self.assertNotIn('checkpoint_damage_fences', line)
        for line, copies in ((holds, 2), (node, 1)):
            self.assertEqual(line.count('FROM checkpoint_resume_attempts a WHERE'), copies)
            for start in ('FROM checkpoint_resume_disposals d WHERE d.resume_operation_id = a.operation_id',
                          'FROM checkpoint_resume_copy_releases x WHERE x.resume_operation_id = a.operation_id',
                          'FROM machine_reboot_collection_copy_releases y WHERE y.resume_operation_id = a.operation_id'):
                self.assertEqual(line.count(start), copies, start)
            self.assertEqual(line.count('d.resume_operation_id = a.operation_id AND d.result IS NOT NULL)'), copies)

    def test_qualification_sql(self):
        _, sql = self.check('observe-qualification.sh', {}, 'node', NODE)
        for section in ('NODE', 'QUALIFICATIONS', 'PENDING'):
            self.assertIn('\\echo ===%s\n' % section, sql)
        self.assertIn('q.accepted_at IS NULL AND q.retired_at IS NULL AND q.expires_at > now()', sql)
        self.assertNotIn('q.receipt', sql)

    def test_every_table_exists_in_the_migrations(self):
        migrations = '\n'.join(p.read_text() for p in (ROOT / 'migrations').glob('*.sql'))
        defined = set(re.findall(r'CREATE (?:TABLE|VIEW|OR REPLACE VIEW) (?:IF NOT EXISTS )?([a-z_]+)', migrations))
        for name in ('observe-holds.sh', 'observe-qualification.sh'):
            text = (M5 / name).read_text()
            sql = text[text.index("<<'SQL'"):]
            for table in set(re.findall(r'\b(?:FROM|JOIN) ([a-z_]+)', sql)):
                self.assertIn(table, defined, (name, table))

    def test_node_id_must_be_32_hex_to_read_rows(self):
        for node in ('', 'FB235E48' + '0' * 24, NODE + '0', "x' OR 'a'='a"):
            self.write(self.at('/var/lib/agents-cloud/service-agent/identity.json'), json.dumps({'node_id': node}))
            if Path(str(self.log) + '.sql').exists():
                os.unlink(str(self.log) + '.sql')
            result = self.send('observe-qualification.sh', {})
            self.assertEqual(result.returncode, 3, result.stdout + result.stderr)
            self.assertIn('cp_rows=skipped (node_id unreadable)', result.stdout)
            self.assertIn('pending_at_node=unreadable\n', result.stdout)
            self.assertNotIn('pending_at_node=none', result.stdout)
            self.assertTrue(result.stdout.endswith('observation=refused files_exit=3 node_id=unreadable\n'), result.stdout)
            self.assertFalse(Path(str(self.log) + '.sql').exists(), node)

    def test_database_rows_are_bounded(self):
        result = self.send('observe-holds.sh', REQUIRED['observe-holds.sh'], FAKE_ROWS='1000')
        rows = result.stdout.split('===ROWS\n', 1)[1].split('rows_rc=', 1)[0].splitlines()
        self.assertEqual(len(rows), 401)
        self.assertEqual(rows[-1], 'rows_truncated=602')
        result = self.send('observe-qualification.sh', {}, FAKE_ROWS='1000')
        rows = result.stdout.split('===CP\n', 1)[1].split('rows_rc=', 1)[0].splitlines()
        self.assertEqual(len(rows), 121)
        self.assertEqual(rows[-1], 'rows_truncated=882')


class QualificationFixture(Relocated):
    """Node state, helper processes and the root workspace's qualification-provenance."""

    def setUp(self):
        super().setUp()
        self.now = time.time()
        self.helper_bin = self.write(self.at('/opt/agents-cloud-services/releases/%s/node-agent' % HELPER_A), b'\x7fELF helper A', 0o755)
        self.units = {'agents-cloud-helper.service': {'MainPID': '4100'}, 'agents-cloud-node.service': {'MainPID': '4200'}}
        self.process(4100, 'node-agent', exe=self.helper_bin)
        self.process(4200, 'node-agent', uid=61002, exe=self.helper_bin)
        self.identity({'challenge': self.challenge('1' * 32, 1, -900), 'accepted': self.accepted('1' * 32, 1, -890)})
        self.prov = self.ws / 'qualification-provenance'
        self.prov.mkdir()
        os.chmod(str(self.prov), 0o700)

    def identity(self, qualification):
        q = {'provenance_sha256': 'e' * 64, 'retirement_key': 'RETIRE-' + SECRET, 'key': 'KEY-' + SECRET, 'generation': 'f' * 64, 'started': True,
             'receipt': {'operation_id': '1' * 32, 'evidence': {'note': SECRET}}}
        q.update(qualification)
        self.write(self.at('/var/lib/agents-cloud/service-agent/identity.json'), json.dumps({
            'qualification': q, 'pending_rotation': {'key_pem': SECRET}, 'key_pem': '-----BEGIN PRIVATE KEY-----%s' % SECRET,
            'csr_pem': 'CSR' + SECRET, 'certificate_pem': 'CERT' + SECRET, 'node_id': NODE, 'sequence': 5,
            'server_url': 'https://127.0.0.1:18443', 'server_ca_sha256': 'a' * 64, 'node_ca_sha256': 'b' * 64}))

    def challenge(self, cid, epoch, offset):
        return {'id': cid, 'node_id': NODE, 'epoch': epoch, 'generation_sha256': 'f' * 64,
                'issued_at': iso(self.now + offset), 'expires_at': iso(self.now + offset + 300)}

    def accepted(self, cid, epoch, offset):
        return {'challenge_id': cid, 'epoch': epoch, 'generation_sha256': 'f' * 64, 'receipt_sha256': 'd' * 64,
                'accepted_at': iso(self.now + offset), 'valid_until': iso(self.now + offset + 900), 'scope': 'linux_smoke_only', 'ready': True}

    def capture(self, cid, completed, accepted=None, helper=HELPER_A, epoch=1, boot=LAB02_BOOT, provenance=None, generation_override=None,
                root_preflight=ABSENT, lane_preflight=ABSENT, root=ABSENT):
        lane = {'resource_envelope': {'version': 1}, 'version': 1, 'boot_id': boot, 'helper_sha256': helper, 'workspace_inode': 7}
        root_doc = {'resource_envelope': {'version': 1}, 'version': 1, 'boot_id': boot, 'helper_sha256': helper}
        # HostGeneration's field order (internal/hostruntime/generation.go): the digest comes before version.
        for doc, value in ((lane, lane_preflight), (root_doc, root_preflight)):
            if value is not ABSENT:
                items = list(doc.items())
                doc.clear()
                doc.update(items[:1] + [('preflight_policy_sha256', value)] + items[1:])
        lane_hash = hashlib.sha256(go_json(lane)).hexdigest()
        doc = {'version': 1, 'root': root_doc if root is ABSENT else root,
               'lane': lane, 'receipt': {'version': 2, 'operation_id': cid, 'scope': 'linux_smoke_only', 'generation_sha256': generation_override or lane_hash,
                                         'evidence': {'note': 'RECEIPT-' + SECRET}},
               'receipt_sha256': 'd' * 64, 'started_at': iso(completed - 60), 'completed_at': iso(completed)}
        raw = go_json(doc)
        self.write(self.prov / (cid + '.capture.json'), raw)
        digest = hashlib.sha256(b'agents-cloud/qualification-provenance/v1\x00' + raw).hexdigest()
        if accepted is not None:
            self.write(self.prov / (cid + '.accepted.json'), go_json({'version': 1, 'acceptance': {
                'version': 1, 'node_id': NODE, 'challenge_id': cid, 'epoch': epoch, 'generation_sha256': lane_hash, 'receipt_sha256': 'd' * 64,
                'provenance_sha256': provenance or digest, 'accepted_at': iso(accepted), 'valid_until': iso(accepted + 900)},
                'grant': {'payload': {'scope': 'linux_qualification_provenance_accept'}, 'signature': 'SIG-' + SECRET}}))
        return digest, lane_hash

    def manifest(self, created, generation):
        self.write(self.ws / 'checkpoint-artifacts' / CP / 'manifest.json',
                   go_json({'kind': 'full', 'version': 1, 'checkpoint_id': CP, 'source': {'node_generation_sha256': generation},
                            'created_at': iso(created)}))

    def run_ok(self, values=None):
        result = self.send('observe-qualification.sh', values or {})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn('Traceback', result.stdout)
        self.assertNotIn(SECRET, result.stdout)
        self.assertNotIn('refused', result.stdout)
        return result.stdout

    def run_refused(self, values=None, why=None):
        """Exit 3: observed, fail-closed; no selection and no `pending_at_node=none` it cannot back."""
        result = self.send('observe-qualification.sh', values or {})
        self.assertEqual(result.returncode, 3, result.stdout + result.stderr)
        self.assertNotIn('Traceback', result.stdout)
        self.assertNotIn(SECRET, result.stdout)
        self.assertRegex(result.stdout, r'\nobservation=refused [a-z_=0-9 ]+\n$')
        if why is not None:
            self.assertIn('source_selection=refused %s\n' % why, result.stdout)
            self.assertIn('files_refused=source_%s\n' % why, result.stdout)
            self.assertTrue(result.stdout.endswith('observation=refused files_exit=3\n'), result.stdout)
            self.assertNotRegex(result.stdout, r'(?m)^source_(candidates|challenge_id)=')
        return result.stdout

    def line(self, out, prefix):
        found = [l for l in out.splitlines() if l.startswith(prefix)]
        self.assertEqual(len(found), 1, (prefix, out))
        return found[0]


def acceptance_clock_matches(age, remaining, accepted, before, after):
    """Both counts come from a single clock sample, truncated to seconds."""
    expires = accepted + 900
    return (int(before - accepted) <= age <= int(after - accepted)
            and int(expires - after) <= remaining <= int(expires - before)
            and age + remaining in (899, 900))


class Qualification(QualificationFixture):
    def test_acceptance_clock_boundaries(self):
        accepted = 1_700_000_100.123456789
        # The fixture timestamp can fall on either side of the fractional
        # second of the observation, including the exact second boundary.
        for sample, age, left in ((accepted + 94.9, 94, 805), (accepted + 95.1, 95, 804), (accepted + 95, 95, 805)):
            with self.subTest(sample=sample):
                self.assertTrue(acceptance_clock_matches(age, left, accepted, sample, sample))
                self.assertFalse(acceptance_clock_matches(age + 1, left, accepted, sample, sample))
                self.assertFalse(acceptance_clock_matches(age, left + 1, accepted, sample, sample))
        self.assertFalse(acceptance_clock_matches(94, 804, accepted, accepted + 94.9, accepted + 95.1))

    def test_configuration_identity_and_executables_without_secrets(self):
        out = self.run_ok()
        self.assertIn('resume_retirement_policy version=2 historical_helper_sha256=%s historical_provenance_sha256=empty '
                      'historical_helper_path=/opt/agents-cloud-services/releases/%s/node-agent contract=current-qualified-helper-before-start-v1'
                      % (HELPER_A, HELPER_A), out)
        self.assertIn('resource_policy=present', out)
        self.assertIn('qualification_reserve vcpus=1 memory_mib=768 disk_mib=4096', out)
        self.assertIn('runtime_capacity uid_base=200000 gid_base=200000 vcpus=2 memory_mib=8192 disk_mib=40960', out)
        exe = sha(self.helper_bin)
        self.assertIn('helper_main_pid=4100 exe=%s exe_sha256=%s' % (self.helper_bin, exe), out)
        self.assertIn('node_main_pid=4200 exe=%s exe_sha256=%s' % (self.helper_bin, exe), out)
        self.assertRegex(out, r'workspace=%s kind=dir uid=\d+ mode=700 ' % re.escape(str(self.ws)))
        self.assertIn('node_id=%s' % NODE, out)
        self.assertIn('node_qualification generation=%s started=true receipt=present provenance_sha256=%s provenance_unavailable=false fence=absent retirement=absent'
                      % ('f' * 64, 'e' * 64), out)
        self.assertIn('node_challenge id=%s epoch=1 generation=%s' % ('1' * 32, 'f' * 64), out)
        self.assertIn('node_accepted challenge=%s epoch=1 scope=linux_smoke_only ready=true' % ('1' * 32), out)
        self.assertIn('pending_at_node=none', out)
        self.assertIn('identity uid=', out)
        for word in ('KEY-', 'RETIRE-', 'BEGIN PRIVATE', 'CSR', 'CERT', 'server_url', '18443'):
            self.assertNotIn(word, out)

    def test_pending_challenge_at_node(self):
        self.identity({'challenge': self.challenge('2' * 32, 2, -20), 'accepted': None, 'started': False, 'receipt': None,
                       'provenance_sha256': ''})
        out = self.run_ok()
        self.assertIn('pending_at_node=%s' % ('2' * 32), out)
        self.assertIn('node_challenge id=%s epoch=2' % ('2' * 32), out)

    def test_values_outside_fixed_forms_print_as_invalid(self):
        self.identity({'challenge': dict(self.challenge('3' * 32, 1, -20), id='3' * 31 + 'G'),
                       'accepted': dict(self.accepted('3' * 32, 1, -10), scope='linux smoke\n' + SECRET, epoch='1')})
        out = self.run_ok()
        self.assertIn('node_challenge id=invalid epoch=1', out)
        self.assertIn('node_accepted challenge=%s epoch=invalid scope=invalid' % ('3' * 32), out)

    def test_state_selects_the_m3_default_or_the_m5_node_state(self):
        out = self.run_ok()
        self.assertIn('state=%s\n' % self.at(STATE_M3), out)
        self.assertIn('node_id=%s' % NODE, out)
        m5_node = '5' * 32
        self.write(self.at(STATE_M5 + '/identity.json'), json.dumps({'node_id': m5_node, 'key_pem': SECRET}))
        os.unlink(str(self.log))
        out = self.run_ok({'STATE': STATE_M5})
        self.assertIn('state=%s\n' % self.at(STATE_M5), out)
        self.assertIn('node_id=%s' % m5_node, out)
        self.assertIn('-v node=%s ' % m5_node, self.calls())
        self.assertNotIn('-v node=%s ' % NODE, self.calls())
        self.assertIn('node_id=%s' % NODE, self.run_ok({'STATE': STATE_M3}))
        # Any other directory is refused before anything is read.
        os.unlink(str(self.log))
        result = self.send('observe-qualification.sh', {'STATE': '/var/lib/agents-cloud/m3-desktop-runtime/service-agent'})
        self.assertEqual(result.returncode, 2)
        self.assertRegex(result.stdout, r'^refused: STATE must be prepended as \S+/var/lib/agents-cloud/service-agent or ')
        self.assertEqual(self.calls(), '')

    def test_node_id_for_the_rows_is_read_without_following_and_bounded(self):
        ident = self.at(STATE_M3 + '/identity.json')
        target = self.write(self.root / 'elsewhere.json', json.dumps({'node_id': NODE}))
        for kind, expected in (('symlink', 'identity=unreadable OSError'), ('fifo', 'identity=unreadable not_a_regular_file'),
                               ('large', 'identity=unreadable size_out_of_bounds')):
            os.unlink(str(ident))
            if kind == 'symlink':
                os.symlink(str(target), str(ident))
            elif kind == 'fifo':
                os.mkfifo(str(ident))  # an unbounded open() of it never returns
            else:
                self.write(ident, json.dumps({'node_id': NODE, 'pad': 'x' * (1 << 20)}))
            self.forget_sql()
            out = self.run_refused()
            self.assertIn('pending_at_node=unreadable\n', out, kind)
            self.assertIn(expected, out, kind)
            self.assertIn('cp_rows=skipped (node_id unreadable)', out, kind)
            self.assertFalse(Path(str(self.log) + '.sql').exists(), kind)

    def test_captures_acceptances_and_newest(self):
        a, _ = self.capture('a' * 32, self.now - 1800, self.now - 1795)
        b, gen = self.capture('b' * 32, self.now - 100, self.now - 95, helper=HELPER_B, epoch=2)
        self.capture('c' * 32, self.now - 50)  # capture without acceptance (in progress)
        before = time.time()
        out = self.run_ok()
        after = time.time()
        self.assertIn('captures_total=3 accepted_total=2 captures_without_acceptance=1 acceptances_without_capture=0 unreadable=0', out)
        cap = self.line(out, 'capture challenge=%s' % ('b' * 32))
        self.assertIn('mode=600 nlink=1', cap)
        self.assertIn('receipt_operation_matches=yes scope=linux_smoke_only canonical=yes root_helper=%s lane_helper=%s root_envelope=present lane_envelope=present root_boot_id=%s'
                      % (HELPER_B, HELPER_B, LAB02_BOOT), cap)
        self.assertIn('  lane_generation=%s lane_hash_matches_receipt=yes receipt_sha256=%s provenance_sha256=%s' % (gen, 'd' * 64, b), out)
        acc = self.line(out, 'accepted challenge=%s' % ('b' * 32))
        self.assertIn('challenge_matches=yes epoch=2', acc)
        # iso() retains the whole second and supplies a fixed fraction. Use
        # the timestamp actually written, even when setup crosses a second.
        accepted_at = iso(self.now - 95)
        accepted = int(self.now - 95) + float(accepted_at[19:-1])
        self.assertIn('accepted_at=%s valid_until=%s' % (accepted_at, iso(self.now + 805)), acc)
        counts = re.search(r' age_s=([0-9]+) remaining_s=([0-9]+) grant=present$', acc)
        self.assertIsNotNone(counts, acc)
        age, remaining = map(int, counts.groups())
        self.assertTrue(acceptance_clock_matches(age, remaining, accepted, before, after), acc)
        self.assertIn('  node=%s generation_matches_capture=yes receipt_matches_capture=yes provenance_matches_capture=yes' % NODE, out)
        newest = self.line(out, 'newest_acceptance ')
        self.assertIn('challenge=%s epoch=2' % ('b' * 32), newest)
        self.assertIn(' age_s=%d remaining_s=%d ' % (age, remaining), newest)
        self.assertIn('provenance_sha256=%s lane_helper=%s' % (b, HELPER_B), newest)
        self.assertNotIn('SIG-', out)
        self.assertNotIn('RECEIPT-', out)
        # The printed digest is the domain-separated hash of the exact file bytes.
        raw = (self.prov / ('a' * 32 + '.capture.json')).read_bytes()
        self.assertEqual(a, hashlib.sha256(b'agents-cloud/qualification-provenance/v1\x00' + raw).hexdigest())
        self.assertIn('provenance_sha256=%s' % a, out)

    def test_mismatches_are_reported(self):
        self.capture('a' * 32, self.now - 100, self.now - 95, provenance='9' * 64)
        self.capture('b' * 32, self.now - 90, self.now - 85, generation_override='8' * 64)
        out = self.run_ok()
        self.assertIn('provenance_matches_capture=no', out)
        self.assertIn('lane_generation=%s lane_hash_matches_receipt=no' % ('8' * 64), out)

    def test_unsafe_or_odd_records_are_not_read(self):
        self.capture('a' * 32, self.now - 100, self.now - 95)
        target = self.write(self.root / 'elsewhere.json', go_json({'secret': SECRET}))
        os.symlink(str(target), str(self.prov / ('b' * 32 + '.capture.json')))
        self.write(self.prov / ('c' * 32 + '.capture.json'), b'x' * 70000)
        self.write(self.prov / 'notes.txt', SECRET)
        os.mkfifo(str(self.prov / ('d' * 32 + '.accepted.json')))
        out = self.run_ok()
        self.assertIn('capture challenge=%s unreadable OSError' % ('b' * 32), out)
        self.assertIn('capture challenge=%s unreadable ValueError' % ('c' * 32), out)
        self.assertIn('accepted challenge=%s unreadable ValueError' % ('d' * 32), out)
        self.assertIn('provenance_entries=6 unexpected_names=1', out)
        self.assertIn('unreadable=3', out)

    def test_capture_list_is_bounded(self):
        for i in range(60):
            self.capture('%032x' % (i + 1), self.now - 6000 + i * 60, self.now - 6000 + i * 60 + 5)
        out = self.run_ok()
        self.assertIn('captures_omitted_oldest=12', out)
        self.assertEqual(len([l for l in out.splitlines() if l.startswith('capture challenge=')]), 48)
        self.assertNotIn('capture challenge=%032x ' % 1, out)
        self.assertIn('newest_acceptance challenge=%032x ' % 60, out)

    def test_workspace_must_be_a_clean_absolute_path(self):
        for ws in ('relative/ws', str(self.ws) + '/../x', str(self.ws) + '/', '/', str(self.ws) + ' x', 17, None):
            self.write(self.at('/etc/agents-cloud-services/smoke-profile.json'), json.dumps({'workspace': ws}))
            out = self.run_refused({'CHECKPOINT': CP})
            self.assertIn('workspace=invalid', out)
            self.assertIn('files_refused=source_workspace_invalid\n', out)
            self.assertNotIn('provenance_dir', out)
            self.assertNotIn('manifest', out)
            self.assertNotIn('source_challenge_id', out)

    def test_source_selection_for_a_checkpoint(self):
        created = self.now - 600
        old, gen = self.capture('a' * 32, created - 900, created - 895)
        src, _ = self.capture('b' * 32, created - 100, created - 96)
        self.capture('c' * 32, created - 50, created + 6)           # accepted more than 5 s after created_at
        self.capture('d' * 32, created + 30, created + 31)          # completed after created_at
        self.capture('f' * 32, created + 2, created + 3)            # completed after created_at, accepted within 5 s
        self.capture('e' * 32, created - 40, created - 35, boot='00000000-0000-0000-0000-000000000000')  # other generation
        self.manifest(created, gen)
        out = self.run_ok({'CHECKPOINT': CP})
        self.assertIn('manifest checkpoint_matches=yes', out)
        self.assertIn('source_node_generation=%s' % gen, out)
        self.assertIn('source_candidates=2', out)
        self.assertIn('source_challenge_id=%s source_provenance_sha256=%s' % ('b' * 32, src), out)
        # No candidate: every capture completed after the checkpoint.
        self.manifest(created - 2000, gen)
        out = self.run_ok({'CHECKPOINT': CP})
        self.assertIn('source_candidates=0', out)
        self.assertIn('source_challenge_id=none', out)
        self.assertNotIn('source_challenge_id=' + 'a' * 32, out)

    def test_no_checkpoint_no_selection(self):
        self.capture('a' * 32, self.now - 100, self.now - 95)
        out = self.run_ok()
        self.assertNotRegex(out, r'(?m)^(source_|manifest )')



class FleetFixture(QualificationFixture):
    """E.4 on the installed helper's layout (the W3 stop): the checkpoint lives in its fleet owner's store.

    PersistentFleet.manager (internal/hostruntime/fleet.go) gives the machine's manager the
    workspace <ws>/fleet/<owner>, where <owner> is the routing record's owner, the create
    operation and the manifest's source.disk_owner_operation_id; the manager's checkpoint
    store is <its workspace>/checkpoint-artifacts and the store keeps <CK>/manifest.json
    and <CK>.ownership.json there (internal/checkpoint/store.go). The fleet keeps one
    <operation>.json routing record per operation in <ws>/fleet. Qualification provenance
    stays in the root workspace. IDs are W3's (docs/reports/m5-lab02-w3-2026-11-21.md).
    """
    OWNER = '8f361c2ee9ed1fe61c872cf6a80e5748'    # create operation = disk owner = fleet owner
    CK = 'bd04633b65bb4f867418af627356ca3b'
    MACHINE = 'af63683a885a11cfe24e99bbc239c1b1'
    SUSPEND = '0b5a411dff0811f9f4a98ee4d85f87d2'
    OTHER = 'cd' * 16

    def setUp(self):
        super().setUp()
        self.fleet = self.ws / 'fleet'
        self.fleet.mkdir(mode=0o700)
        self.write(self.fleet / (self.OWNER + '.json'), go_json({
            'runtime_uid': 200000, 'runtime_gid': 200000, 'version': 1, 'owner': self.OWNER, 'operation_id': self.OWNER,
            'command_sha256': '1' * 64, 'network_mode': 'restricted_ipv4_egress', 'profile_sha256': '2' * 64}))
        (self.fleet / self.OTHER).mkdir(mode=0o700)   # another owner's workspace, without this checkpoint
        self.created = self.now - 600
        _, self.gen = self.capture('a' * 32, self.created - 1770, self.created - 1765)
        self.src, _ = self.capture('b' * 32, self.created - 351, self.created - 350)
        self.store = self.fleet / self.OWNER / 'checkpoint-artifacts'

    def fleet_manifest(self, owner=None, store=None, disk_owner=None, checkpoint=None):
        store = store or self.store
        doc = {'kind': 'full', 'version': 1, 'checkpoint_id': checkpoint or self.CK, 'source': {
            'disk_owner_operation_id': disk_owner or owner or self.OWNER, 'artifact_policy_id': 'p', 'network_mode': 'restricted_ipv4_egress',
            'project_id': '88f39e60f7d97d299acd73f423fd029e', 'machine_id': self.MACHINE, 'generation': 2,
            'assignment_id': '7872556a304faff9d45491206aefe34f', 'assignment_epoch': 1, 'node_id': NODE,
            'node_generation_sha256': self.gen, 'start_operation_id': owner or self.OWNER, 'start_command_sha256': '1' * 64,
            'suspend_operation_id': self.SUSPEND, 'suspend_command_sha256': '3' * 64},
            'created_at': iso(self.created)}
        for d in (store, store / self.CK):
            d.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.write(store / self.CK / 'manifest.json', go_json(doc))
        self.write(store / (self.CK + '.ownership.json'), go_json({'version': 1, 'checkpoint_id': self.CK, 'note': 'OWN-' + SECRET}) + b'\n')
        for name in ('root.ext4', 'data.ext4', 'memory.bin', 'state.bin'):
            self.write(store / self.CK / name, 'ART-' + SECRET)
        return hashlib.sha256(go_json(doc)).hexdigest()


class FleetSourceSelection(FleetFixture):
    def test_the_w3_layout_selects_from_the_fleet_owner_store(self):
        digest = self.fleet_manifest()
        self.capture('c' * 32, self.created + 60, self.created + 61)   # the renewal after the suspend
        out = self.run_ok({'CHECKPOINT': self.CK})
        self.assertIn('checkpoint_store checkpoint=%s owner=%s layout=fleet source=discovered\n' % (self.CK, self.OWNER), out)
        self.assertIn('manifest checkpoint_matches=yes sha256=%s ' % digest, out)
        self.assertIn('manifest_owner disk_owner_operation_id=%s store_owner_matches=yes\n' % self.OWNER, out)
        self.assertIn('source_candidates=2\n', out)
        self.assertEqual(self.line(out, 'source_challenge_id='),
                         'source_challenge_id=%s source_provenance_sha256=%s completed_at=%s accepted_at=%s lane_helper=%s'
                         % ('b' * 32, self.src, iso(self.created - 351), iso(self.created - 350), HELPER_A))
        self.assertNotIn('manifest=unreadable', out)
        self.assertNotIn(self.OTHER, out)
        # The same output with OWNER prepended, apart from how the store was found.
        out2 = self.run_ok({'CHECKPOINT': self.CK, 'OWNER': self.OWNER})
        self.assertIn('checkpoint_store checkpoint=%s owner=%s layout=fleet source=prepended\n' % (self.CK, self.OWNER), out2)
        self.assertEqual(self.line(out2, 'source_challenge_id='), self.line(out, 'source_challenge_id='))
        # The pinned bd8da50b payload read only the root store: here it found nothing (W3's E.4).
        self.assertFalse((self.ws / 'checkpoint-artifacts').exists())

    def test_a_renewal_after_the_suspend_never_becomes_the_source(self):
        # W3 resume rule: re-observing later selects the newest capture completed before created_at,
        # however many renewals completed since.
        self.fleet_manifest()
        first = self.line(self.run_ok({'CHECKPOINT': self.CK}), 'source_challenge_id=')
        for i in range(6):
            self.capture('%032x' % (0xe0 + i), self.created + 1 + 870 * i, self.created + 2 + 870 * i)
        out = self.run_ok({'CHECKPOINT': self.CK})
        self.assertEqual(self.line(out, 'source_challenge_id='), first)
        self.assertIn('newest_acceptance challenge=%032x ' % (0xe0 + 5), out)

    def test_discovery_refuses_none_or_several_stores(self):
        self.run_refused({'CHECKPOINT': self.CK}, 'checkpoint_store_none')
        self.assertIn('checkpoint_store=none checkpoint=%s candidates=none\n' % self.CK, self.run_refused({'CHECKPOINT': self.CK}))
        self.fleet_manifest()
        self.fleet_manifest(store=self.fleet / self.OTHER / 'checkpoint-artifacts', disk_owner=self.OWNER)
        out = self.run_refused({'CHECKPOINT': self.CK}, 'checkpoint_store_ambiguous')
        self.assertIn('checkpoint_store=ambiguous checkpoint=%s candidates=%s,%s\n' % (self.CK, self.OWNER, self.OTHER), out)
        self.assertNotIn('manifest', out)
        shutil.rmtree(str(self.fleet / self.OTHER / 'checkpoint-artifacts'))
        # A root store holding the same checkpoint is a second candidate too.
        (self.ws / 'checkpoint-artifacts' / self.CK).mkdir(parents=True)
        out = self.run_refused({'CHECKPOINT': self.CK}, 'checkpoint_store_ambiguous')
        self.assertIn('candidates=root,%s\n' % self.OWNER, out)
        shutil.rmtree(str(self.ws / 'checkpoint-artifacts'))
        # A symlinked owner directory is never a candidate, and a prepended one is not followed.
        os.rename(str(self.fleet / self.OWNER), str(self.root / 'moved'))
        os.symlink(str(self.root / 'moved'), str(self.fleet / self.OWNER))
        self.run_refused({'CHECKPOINT': self.CK}, 'checkpoint_store_none')
        out = self.run_refused({'CHECKPOINT': self.CK, 'OWNER': self.OWNER}, 'manifest_unreadable')
        self.assertIn('manifest=unreadable not_a_directory fleet/%s\n' % self.OWNER, out)

    def test_a_prepended_owner_must_hold_the_checkpoint_and_be_its_disk_owner(self):
        self.fleet_manifest()
        out = self.run_refused({'CHECKPOINT': self.CK, 'OWNER': self.OTHER}, 'manifest_unreadable')
        self.assertIn('checkpoint_store checkpoint=%s owner=%s layout=fleet source=prepended\n' % (self.CK, self.OTHER), out)
        self.assertIn('manifest=unreadable not_a_directory fleet/%s/checkpoint-artifacts\n' % self.OTHER, out)
        # A store whose manifest names another disk owner is not this owner's checkpoint.
        self.fleet_manifest(disk_owner=self.OTHER)
        out = self.run_refused({'CHECKPOINT': self.CK}, 'manifest_owner_mismatch')
        self.assertIn('manifest_owner disk_owner_operation_id=%s store_owner_matches=no\n' % self.OTHER, out)
        self.fleet_manifest(checkpoint='9' * 32)
        out = self.run_refused({'CHECKPOINT': self.CK}, 'manifest_checkpoint_mismatch')
        self.assertIn('manifest checkpoint_matches=no ', out)

    def test_an_ownership_record_alone_makes_a_store_a_candidate(self):
        # observe-ownership.sh's rule: a store holds the checkpoint by its record or by its directory.
        self.fleet_manifest()
        other = self.fleet / self.OTHER / 'checkpoint-artifacts'
        other.mkdir(mode=0o700)
        self.write(other / (self.CK + '.ownership.json'), go_json({'version': 1, 'checkpoint_id': self.CK}) + b'\n')
        out = self.run_refused({'CHECKPOINT': self.CK}, 'checkpoint_store_ambiguous')
        self.assertIn('checkpoint_store=ambiguous checkpoint=%s candidates=%s,%s\n' % (self.CK, self.OWNER, self.OTHER), out)

    def test_an_invalid_manifest_source_refuses_the_selection(self):
        # Without a valid generation and created_at no capture can be bound: a refusal, never `none`.
        self.fleet_manifest()
        path = self.store / self.CK / 'manifest.json'
        good = json.loads(path.read_text())
        for field, value in (('node_generation_sha256', 'G' * 64), ('node_generation_sha256', None), ('created_at', '21 November')):
            doc = json.loads(json.dumps(good))
            if field == 'created_at':
                doc['created_at'] = value
            elif value is None:
                del doc['source'][field]
            else:
                doc['source'][field] = value
            self.write(path, go_json(doc))
            self.run_refused({'CHECKPOINT': self.CK}, 'manifest_source_invalid')

    def test_an_incomplete_provenance_listing_refuses_the_selection(self):
        self.fleet_manifest()
        os.mkfifo(str(self.prov / ('d' * 32 + '.capture.json')))
        self.run_refused({'CHECKPOINT': self.CK}, 'provenance_unreadable_record')
        os.unlink(str(self.prov / ('d' * 32 + '.capture.json')))
        for i in range(1021):   # 1025 names: the payload reads only the first 1024 by name
            self.write(self.prov / ('%032x.junk' % i), 'x')
        self.run_refused({'CHECKPOINT': self.CK}, 'provenance_incomplete')

    def test_default_state_on_the_m5_installation_fails_closed(self):
        # The #529 hazard: the M5 node has no M3 state, so the default STATE reads no identity.
        self.fleet_manifest()
        os.unlink(str(self.at(STATE_M3 + '/identity.json')))
        self.write(self.at(STATE_M5 + '/identity.json'), json.dumps({'node_id': NODE, 'key_pem': SECRET, 'qualification': {
            'challenge': self.challenge('1' * 32, 1, -900), 'accepted': self.accepted('1' * 32, 1, -890)}}))
        out = self.run_refused({'CHECKPOINT': self.CK})
        self.assertIn('identity=unreadable FileNotFoundError\n', out)
        self.assertIn('pending_at_node=unreadable\n', out)
        self.assertNotIn('pending_at_node=none', out)
        self.assertIn('files_refused=identity_unreadable\n', out)
        self.assertTrue(out.endswith('observation=refused files_exit=3 node_id=unreadable\n'), out)
        # The selection itself is still printed: only the identity part failed.
        self.assertIn('source_challenge_id=%s ' % ('b' * 32), out)
        out = self.run_ok({'CHECKPOINT': self.CK, 'STATE': STATE_M5})
        self.assertIn('pending_at_node=none\n', out)
        self.assertIn('source_challenge_id=%s ' % ('b' * 32), out)

    def test_owner_needs_checkpoint(self):
        result = self.send('observe-qualification.sh', {'OWNER': self.OWNER})
        self.assert_refused(result, 'OWNER must be prepended only with CHECKPOINT')
        self.assertEqual(self.calls(), '')


PF_A, PF_B = '5a' * 32, '6b' * 32   # two preflight digests (REV_S3 (b′): one per installed config)


def preflight_rule(out, recorded=None):
    """The runbook's W4″ H.3 / W5″ before-I.2 pass rule ("W5″ precondition: preflight digest equality before I.2")."""
    lines = out.splitlines()
    caps = [l for l in lines if l.startswith('  root_preflight=')]
    src = [l for l in lines if l.startswith('source_preflight=')]
    summary = [l for l in lines if l.startswith('preflight_digests ')]
    if not caps or len(src) != 1 or len(summary) != 1:
        return False
    s = src[0].split('=', 1)[1]
    t = dict(x.split('=', 1) for x in summary[0].split()[1:])
    return (all(l.endswith(' preflight_root_equals_lane=yes') for l in caps) and re.fullmatch(r'[0-9a-f]{64}', s) is not None
            and s == t['newest_accepted_lane'] and t['distinct'] == '1' and (recorded is None or s == recorded))


class PreflightDigests(QualificationFixture):
    """REV_S3 G5 change: each capture's root and lane preflight digests, the summary and the source's."""

    def captures_and_digests(self, out):
        """{challenge: the continuation line after its lane_generation line}; that line follows it directly."""
        lines, found = out.splitlines(), {}
        for i, line in enumerate(lines):
            if line.startswith('capture challenge=') and ' unreadable ' not in line:
                self.assertTrue(lines[i + 1].startswith('  lane_generation='), lines[i + 1])
                self.assertTrue(lines[i + 2].startswith('  root_preflight='), lines[i + 2])
                found[line.split()[1].split('=')[1]] = lines[i + 2]
        self.assertEqual(len([l for l in lines if l.startswith('  root_preflight=')]), len(found))
        return found

    def test_equal_different_absent_and_malformed_digests(self):
        cases = {
            '1' * 32: (PF_A, PF_A, 'root_preflight=%s lane_preflight=%s preflight_root_equals_lane=yes' % (PF_A, PF_A)),
            '2' * 32: (PF_A, PF_B, 'root_preflight=%s lane_preflight=%s preflight_root_equals_lane=no' % (PF_A, PF_B)),
            '3' * 32: (ABSENT, ABSENT, 'root_preflight=none lane_preflight=none preflight_root_equals_lane=no'),
            '4' * 32: (PF_A, ABSENT, 'root_preflight=%s lane_preflight=none preflight_root_equals_lane=no' % PF_A),
            '5' * 32: (PF_A.upper(), PF_A.upper(), 'root_preflight=invalid lane_preflight=invalid preflight_root_equals_lane=no'),
            '6' * 32: (None, PF_A, 'root_preflight=invalid lane_preflight=%s preflight_root_equals_lane=no' % PF_A),
            '7' * 32: (PF_A, 17, 'root_preflight=%s lane_preflight=invalid preflight_root_equals_lane=no' % PF_A),
            '8' * 32: ('', PF_A[:63], 'root_preflight=invalid lane_preflight=invalid preflight_root_equals_lane=no'),
            '9' * 32: (PF_A + '\n' + SECRET, PF_A, 'root_preflight=invalid lane_preflight=%s preflight_root_equals_lane=no' % PF_A),
        }
        for i, (cid, (root, lane, _)) in enumerate(sorted(cases.items())):
            self.capture(cid, self.now - 900 + i * 10, self.now - 895 + i * 10, root_preflight=root, lane_preflight=lane)
        self.capture('a' * 32, self.now - 100, root=['not', 'an', 'object'])
        out = self.run_ok()
        found = self.captures_and_digests(out)
        for cid, (_, _, want) in cases.items():
            self.assertEqual(found[cid], '  ' + want, cid)
        self.assertEqual(found['a' * 32], '  root_preflight=invalid lane_preflight=none preflight_root_equals_lane=no')
        # distinct counts the lane values among the printed captures, none and invalid each as one value.
        self.assertIn('preflight_digests distinct=4 newest_accepted_lane=%s\n' % PF_A, out)

    def test_distinct_and_the_newest_accepted_lane(self):
        self.capture('a' * 32, self.now - 900, self.now - 895, root_preflight=PF_A, lane_preflight=PF_A)
        self.capture('b' * 32, self.now - 100, self.now - 95, helper=HELPER_B, root_preflight=PF_A, lane_preflight=PF_A)
        out = self.run_ok()
        self.assertEqual(self.line(out, 'preflight_digests '), 'preflight_digests distinct=1 newest_accepted_lane=%s' % PF_A)
        self.assertLess(out.index('newest_acceptance challenge=%s' % ('b' * 32)), out.index('preflight_digests '))
        # A newer capture without its acceptance yet: counted, but never the newest accepted one.
        self.capture('c' * 32, self.now - 50, root_preflight=PF_B, lane_preflight=PF_B)
        out = self.run_ok()
        self.assertEqual(self.line(out, 'preflight_digests '), 'preflight_digests distinct=2 newest_accepted_lane=%s' % PF_A)
        # The newest acceptance is the B capture: its lane value is the summary's.
        self.capture('b' * 32, self.now - 100, self.now - 95, helper=HELPER_B, root_preflight=PF_B, lane_preflight=PF_B)
        self.assertIn('preflight_digests distinct=2 newest_accepted_lane=%s\n' % PF_B, self.run_ok())

    def test_no_capture_no_acceptance_and_unreadable_records(self):
        self.assertIn('newest_acceptance=none\npreflight_digests distinct=0 newest_accepted_lane=none\n', self.run_ok())
        self.capture('a' * 32, self.now - 100, lane_preflight=PF_A, root_preflight=PF_A)   # no acceptance
        self.write(self.prov / ('b' * 32 + '.capture.json'), b'{')                           # unreadable: not a value
        out = self.run_ok()
        self.assertIn('capture challenge=%s unreadable ' % ('b' * 32), out)
        self.assertIn('preflight_digests distinct=1 newest_accepted_lane=none\n', out)
        self.assertEqual(len(self.captures_and_digests(out)), 1)

    def test_only_the_printed_captures_count(self):
        for i in range(50):
            pf = PF_B if i < 2 else PF_A    # the two omitted oldest captures hold the other digest
            self.capture('%032x' % (i + 1), self.now - 6000 + i * 60, self.now - 6000 + i * 60 + 5, root_preflight=pf, lane_preflight=pf)
        out = self.run_ok()
        self.assertIn('captures_omitted_oldest=2\n', out)
        self.assertIn('preflight_digests distinct=1 newest_accepted_lane=%s\n' % PF_A, out)
        self.assertNotIn(PF_B, out)

    def test_old_captures_without_the_key_keep_every_existing_line(self):
        # Every existing line of a capture is the same with or without the new digests; only the new line is added.
        _, gen = self.capture('a' * 32, self.now - 100, self.now - 95)
        before = self.run_ok()
        self.assertIn('  root_preflight=none lane_preflight=none preflight_root_equals_lane=no\n', before)
        old = [l for l in before.splitlines() if l.startswith('capture challenge=') or l.startswith('  lane_generation=')]
        self.assertEqual(len(old), 2)
        self.assertIn('  lane_generation=%s lane_hash_matches_receipt=yes receipt_sha256=%s provenance_sha256=' % (gen, 'd' * 64), before)


class PreflightSource(FleetFixture):
    """E.4's source_preflight, and the W4″ H.3 / W5″ I.2 rule over the printed values."""

    def pair(self, source_pf, newest_pf, newest_root_pf=None):
        """An A capture as the checkpoint's source and a later B acceptance (the target side after the handoff)."""
        self.capture('a' * 32, self.created - 1770, self.created - 1765, root_preflight=source_pf, lane_preflight=source_pf)
        self.src, self.gen = self.capture('b' * 32, self.created - 351, self.created - 350, root_preflight=source_pf, lane_preflight=source_pf)
        self.fleet_manifest()
        self.capture('c' * 32, self.created + 60, self.created + 61, helper=HELPER_B,
                     root_preflight=newest_root_pf or newest_pf, lane_preflight=newest_pf)
        return self.run_ok({'CHECKPOINT': self.CK, 'OWNER': self.OWNER})

    def test_source_preflight_follows_the_source_line(self):
        out = self.pair(PF_A, PF_A)
        lines = out.splitlines()
        i = lines.index(self.line(out, 'source_challenge_id='))
        self.assertTrue(lines[i].startswith('source_challenge_id=%s ' % ('b' * 32)))
        self.assertEqual(lines[i + 1], 'source_preflight=%s' % PF_A)
        self.assertTrue(preflight_rule(out))
        self.assertTrue(preflight_rule(out, recorded=PF_A))
        self.assertFalse(preflight_rule(out, recorded=PF_B))   # W5″: not the value W3″ E.4 recorded

    def test_the_source_is_the_checkpoint_capture_not_the_newest(self):
        out = self.pair(PF_A, PF_B)
        self.assertEqual(self.line(out, 'source_preflight='), 'source_preflight=%s' % PF_A)
        self.assertEqual(self.line(out, 'preflight_digests '), 'preflight_digests distinct=2 newest_accepted_lane=%s' % PF_B)

    def test_digest_mismatch_fails_the_rule(self):
        # W5's defect: the handoff changed the digest between the A source and the B target.
        self.assertFalse(preflight_rule(self.pair(PF_A, PF_B)))
        # A root/lane split on the target side only.
        self.assertFalse(preflight_rule(self.pair(PF_A, PF_A, newest_root_pf=PF_B)))
        # A source without the key (a v1 helper's capture, or the key dropped).
        self.assertFalse(preflight_rule(self.pair(ABSENT, ABSENT)))

    def test_source_preflight_is_the_lane_value(self):
        # The lane digest is what ValidateCheckpointTransitionDiff compares as Source.Qualification.
        self.capture('a' * 32, self.created - 1770, self.created - 1765, root_preflight=PF_A, lane_preflight=PF_A)
        self.src, self.gen = self.capture('b' * 32, self.created - 351, self.created - 350, root_preflight=PF_B, lane_preflight=PF_A)
        self.fleet_manifest()
        out = self.run_ok({'CHECKPOINT': self.CK, 'OWNER': self.OWNER})
        self.assertIn('source_challenge_id=%s ' % ('b' * 32), out)
        self.assertEqual(self.line(out, 'source_preflight='), 'source_preflight=%s' % PF_A)
        self.assertFalse(preflight_rule(out))   # the source's own root/lane split fails the rule

    def test_source_without_the_key_or_without_a_source(self):
        out = self.pair(ABSENT, PF_A)
        self.assertEqual(self.line(out, 'source_preflight='), 'source_preflight=none')
        self.created -= 5000   # every capture completed after created_at: no source
        self.fleet_manifest()
        out = self.run_ok({'CHECKPOINT': self.CK, 'OWNER': self.OWNER})
        self.assertIn('source_challenge_id=none\nsource_preflight=none\n', out)

    def test_a_refused_selection_prints_no_source_preflight(self):
        self.pair(PF_A, PF_A)
        out = self.run_refused({'CHECKPOINT': self.CK, 'OWNER': self.OTHER})
        self.assertNotIn('source_preflight', out)
        self.assertIn('preflight_digests distinct=1 ', out)


class OutputBudget(FleetFixture):
    """48 accepted captures with digests, a selected source and the retention lines (16 events shown): nothing is cut."""

    def test_worst_case_is_never_truncated(self):
        self.capture('a' * 32, self.created - 1770, self.created - 1765, root_preflight=PF_A, lane_preflight=PF_A)
        self.src, self.gen = self.capture('b' * 32, self.created - 351, self.created - 350, root_preflight=PF_A, lane_preflight=PF_A)
        self.fleet_manifest()
        for i in range(70):   # renewals after the suspend: 72 accepted captures, the newest 48 printed
            self.capture('%032x' % (i + 1), self.created + 60 + i * 5, self.created + 61 + i * 5, helper=HELPER_B,
                         root_preflight=PF_A, lane_preflight=PF_A)
        env = self.retention_journal([retention_event('history', 'busy', 'pool_lock', n) for n in range(1, 21)])
        result = self.send('observe-qualification.sh', {'CHECKPOINT': self.CK, 'OWNER': self.OWNER, 'STATE': STATE_M3}, **env)
        out = result.stdout
        self.assertEqual(result.returncode, 0, out + result.stderr)
        files = out[out.index('===FILES\n') + 9:out.index('===CP\n')].splitlines()
        self.assertNotIn('files_truncated', out)
        self.assertEqual(len([l for l in files if l.startswith('capture challenge=')]), 48)
        self.assertEqual(len([l for l in files if l.startswith('  root_preflight=')]), 48)
        self.assertEqual(len([l for l in files if l.startswith('accepted challenge=')]), 48)
        self.assertIn('captures_omitted_oldest=24', files)
        self.assertEqual(len([l for l in files if l.startswith('  retention_event ')]), 16)
        for prefix in ('retention_incomplete lines=20 shown=16 ', 'newest_acceptance challenge=', 'preflight_digests distinct=1 ', 'manifest_owner ',
                       'source_candidates=2', 'source_challenge_id=%s ' % ('b' * 32), 'source_preflight=%s' % PF_A):
            self.assertEqual(len([l for l in files if l.startswith(prefix)]), 1, prefix)
        self.assertEqual(files[-1], 'source_preflight=%s' % PF_A)
        self.assertTrue(preflight_rule(out))
        # The old 260-line cap would have cut the tail (source and summary lines); the new one leaves room.
        self.assertGreater(len(files), 260)
        self.assertLessEqual(len(files) + 8, 320, len(files))
        self.assertTrue(all(len(l) <= 700 for l in files))

    def retention_journal(self, lines):
        d = self.root.parent / 'journal'
        self.write(d / 'agents-cloud-helper.service', ''.join(l + '\n' for l in lines).encode('utf-8'))
        return {'FAKE_JOURNAL_DIR': str(d)}

    def test_the_cap_is_the_one_documented(self):
        text = (M5 / 'observe-qualification.sh').read_text()
        self.assertIn("awk 'NR<=320{print} END{if(NR>320)print \"files_truncated=\"NR-320}'", text)
        self.assertNotIn('NR<=260', text)


AT = '2026-11-23T10:00:00.000001+00:00'


def retention_event(prune, outcome, klass, n, at='10:00:00', raw=None):
    ev = raw or '{"version":1,"event":"qualification_retention_incomplete","prune":"%s","outcome":"%s","class":"%s","consecutive_incomplete":%s}' % (
        prune, outcome, klass, n)
    return '2026-11-23T%s.000001+00:00 agents-cloud-m0-02 node-agent[4100]: 2026/11/23 %s %s' % (at, at, ev)


L0 = 'retention_incomplete lines=0 shown=0 last_at=none last_prune=none last_outcome=none last_class=none last_consecutive_incomplete=none last_non_deferred=none'


class Retention(QualificationFixture):
    """The retention_incomplete line (REV_S3 time bound): this boot's helper journal events."""

    def run_journal(self, lines, **env):
        d = self.root.parent / 'journal'
        self.write(d / 'agents-cloud-helper.service', ''.join(l + '\n' for l in lines).encode('utf-8'))
        result = self.send('observe-qualification.sh', {}, FAKE_JOURNAL_DIR=str(d), **env)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn('Traceback', result.stdout)
        self.assertNotIn(SECRET, result.stdout)
        self.events = [l for l in result.stdout.splitlines() if l.startswith('  retention_event ')]
        return self.line(result.stdout, 'retention_incomplete')

    def test_no_event(self):
        self.assertEqual(self.run_journal(['2026-11-23T10:00:00.000001+00:00 agents-cloud-m0-02 node-agent[4100]: 2026/11/23 10:00:00 ready']),
                         'retention_incomplete lines=0 shown=0 last_at=none last_prune=none last_outcome=none last_class=none last_consecutive_incomplete=none last_non_deferred=none')
        self.assertIn('journalctl -u agents-cloud-helper.service -b -n 20000 -o short-iso-precise --no-pager -q\n', self.calls())
        self.assertEqual(len([l for l in self.calls().splitlines() if l.startswith('journalctl')]), 1)

    def test_a_deferred_event(self):
        self.assertEqual(self.run_journal([retention_event('provenance', 'deferred', 'in_flight_session', 1)]),
                         'retention_incomplete lines=1 shown=1 last_at=%s last_prune=provenance last_outcome=deferred last_class=in_flight_session '
                         'last_consecutive_incomplete=1 last_non_deferred=0' % AT)
        self.assertEqual(self.events, ['  retention_event n=1 at=%s prune=provenance outcome=deferred class=in_flight_session '
                                       'consecutive_incomplete=1 non_deferred=0' % AT])

    def test_failed_events_last_one_wins(self):
        lines = [retention_event('provenance', 'deferred', 'in_flight_session', 1, at='09:00:00'),
                 retention_event('history', 'not_run', 'capture_prune_incomplete', 1, at='09:00:00'),
                 retention_event('provenance', 'failed', 'io', 2, at='09:30:00'),
                 # The real line of the helper's own test (qualification_retention_log_test.go), logged with the standard flags.
                 retention_event('x', 'x', 'x', 0, at='09:31:00',
                                 raw='{"version":1,"event":"qualification_retention_incomplete","prune":"history","outcome":"busy","class":"pool_lock","consecutive_incomplete":3}'),
                 retention_event('provenance', 'failed', 'deadline', 3, at='10:00:00')]
        self.assertEqual(self.run_journal(lines),
                         'retention_incomplete lines=5 shown=5 last_at=%s last_prune=provenance last_outcome=failed last_class=deadline '
                         'last_consecutive_incomplete=3 last_non_deferred=2' % AT)
        # history: not_run 1 (non_deferred 1), then busy 3 without its 2: the streak's start is not seen.
        self.assertEqual([l.split(' non_deferred=')[1] for l in self.events], ['0', '1', '1', 'unknown', '2'])

    def test_values_outside_the_enums_print_as_invalid(self):
        for args, want in (
                (('History', 'busy', 'pool_lock', 1), 'last_prune=invalid last_outcome=busy last_class=pool_lock last_consecutive_incomplete=1 last_non_deferred=unknown'),
                (('history', 'completed', 'pool_lock', 1), 'last_prune=history last_outcome=invalid last_class=pool_lock last_consecutive_incomplete=1 last_non_deferred=unknown'),
                (('history', 'busy', SECRET, 1), 'last_prune=history last_outcome=busy last_class=invalid last_consecutive_incomplete=1 last_non_deferred=1'),
                (('history', 'busy', 'pool_lock', '"2"'), 'last_prune=history last_outcome=busy last_class=pool_lock last_consecutive_incomplete=invalid last_non_deferred=unknown'),
                (('history', 'busy', 'pool_lock', 'true'), 'last_prune=history last_outcome=busy last_class=pool_lock last_consecutive_incomplete=invalid last_non_deferred=unknown'),
                (('history', 'busy', 'pool_lock', 0), 'last_prune=history last_outcome=busy last_class=pool_lock last_consecutive_incomplete=invalid last_non_deferred=unknown'),
                (('history', 'busy', 'pool_lock', 2.5), 'last_prune=history last_outcome=busy last_class=pool_lock last_consecutive_incomplete=invalid last_non_deferred=unknown'),
                (('history', 'busy', 'pool_lock', 2 ** 63), 'last_prune=history last_outcome=busy last_class=pool_lock last_consecutive_incomplete=invalid last_non_deferred=unknown')):
            self.assertEqual(self.run_journal([retention_event(*args)]), 'retention_incomplete lines=1 shown=1 last_at=%s %s' % (AT, want), args)

    def test_only_whole_logged_events_count(self):
        ok = retention_event('history', 'busy', 'pool_lock', 1)
        lines = [
            ok,
            # not the event, or not one logged JSON object after the log prefix
            retention_event('x', 'x', 'x', 0, raw='{"event":"qualification_retention_completed","note":"qualification_retention_incomplete"}'),
            retention_event('x', 'x', 'x', 0, raw='{"event":"qualification_retention_incomplete"'),
            retention_event('x', 'x', 'x', 0, raw='["qualification_retention_incomplete"]'),
            '2026-11-23T10:00:02.000001+00:00 agents-cloud-m0-02 node-agent[4100]: 2026/11/23 10:00:02 prune: %s' % ok.split(' ', 5)[5],
            'not a journal line {"event":"qualification_retention_incomplete"}',
            # A message with its own U+2028 and U+0085: one entry, never a forged second one.
            '2026-11-23T10:00:03.000001+00:00 agents-cloud-m0-02 node-agent[4100]: 2026/11/23 10:00:03 error\u2028%s' % retention_event('provenance', 'failed', 'io', 9),
            '2026-11-23T10:00:04.000001+00:00 agents-cloud-m0-02 node-agent[4100]: 2026/11/23 10:00:04 error\u0085%s' % retention_event('provenance', 'failed', 'io', 9),
        ]
        self.assertEqual(self.run_journal(lines),
                         'retention_incomplete lines=1 shown=1 last_at=%s last_prune=history last_outcome=busy last_class=pool_lock '
                         'last_consecutive_incomplete=1 last_non_deferred=1' % AT)

    def test_a_completed_prune_is_silent(self):
        # REV_S3 G12 condition 3: record() logs nothing for a completed prune and resets the count, so the
        # failed 1, 2 streak ended; the later failed 1 starts a new one. The last line stays the newest
        # incomplete prune of the boot, and last_at shows how old it is.
        lines = [retention_event('provenance', 'failed', 'io', 1, at='08:00:00'),
                 retention_event('provenance', 'failed', 'io', 2, at='08:30:00'),
                 retention_event('provenance', 'failed', 'deadline', 1, at='09:30:00')]
        self.assertEqual(self.run_journal(lines),
                         'retention_incomplete lines=3 shown=3 last_at=2026-11-23T09:30:00.000001+00:00 last_prune=provenance last_outcome=failed '
                         'last_class=deadline last_consecutive_incomplete=1 last_non_deferred=1')
        self.assertEqual([l.split(' non_deferred=')[1] for l in self.events], ['1', '2', '1'])
        # Stale: two failures, then completed prunes only: the line still names failed 2, with its own time.
        self.assertEqual(self.run_journal(lines[:2]),
                         'retention_incomplete lines=2 shown=2 last_at=2026-11-23T08:30:00.000001+00:00 last_prune=provenance last_outcome=failed '
                         'last_class=io last_consecutive_incomplete=2 last_non_deferred=2')

    def test_deferrals_are_not_failures(self):
        # consecutive_incomplete counts deferrals: deferred, deferred, failed reads 3 but is one failure.
        lines = [retention_event('history', 'deferred', 'in_flight_session', 1, at='09:00:00'),
                 retention_event('history', 'deferred', 'in_flight_session', 2, at='09:10:00'),
                 retention_event('history', 'failed', 'io', 3, at='09:20:00')]
        self.assertEqual(self.run_journal(lines),
                         'retention_incomplete lines=3 shown=3 last_at=2026-11-23T09:20:00.000001+00:00 last_prune=history last_outcome=failed '
                         'last_class=io last_consecutive_incomplete=3 last_non_deferred=1')
        self.assertEqual(self.events[-1], '  retention_event n=3 at=2026-11-23T09:20:00.000001+00:00 prune=history outcome=failed class=io '
                                          'consecutive_incomplete=3 non_deferred=1')
        # busy after a deferral and a failure: two that were not deferrals.
        lines = [retention_event('history', 'failed', 'io', 1, at='09:00:00'),
                 retention_event('history', 'deferred', 'in_flight_session', 2, at='09:10:00'),
                 retention_event('history', 'busy', 'pool_lock', 3, at='09:20:00')]
        self.assertIn(' last_non_deferred=2', self.run_journal(lines))
        # The two prunes are separate streaks, interleaved.
        lines = [retention_event('provenance', 'failed', 'io', 1, at='09:00:00'),
                 retention_event('history', 'not_run', 'capture_prune_incomplete', 1, at='09:00:00'),
                 retention_event('provenance', 'deferred', 'in_flight_session', 2, at='09:10:00'),
                 retention_event('history', 'not_run', 'capture_prune_incomplete', 2, at='09:10:00')]
        self.run_journal(lines)
        self.assertEqual([l.split(' non_deferred=')[1] for l in self.events], ['1', '1', '1', '2'])

    def test_an_unreadable_event_breaks_its_streak(self):
        # A history event whose outcome is outside the enums cannot be counted, so its streak is unknown
        # until a count of 1 starts a new one, even when a later count looks like it continues the earlier one.
        lines = [retention_event('history', 'failed', 'io', 1, at='09:00:00'),
                 retention_event('history', 'completed', 'io', 2, at='09:10:00'),
                 retention_event('history', 'failed', 'io', 2, at='09:20:00'),
                 retention_event('history', 'failed', 'io', 1, at='09:30:00')]
        self.run_journal(lines)
        self.assertEqual([l.split(' non_deferred=')[1] for l in self.events], ['1', 'unknown', 'unknown', '1'])

    def test_the_real_date_prefixed_line(self):
        # Byte for byte as the helper writes it at REV_S3: log.Printf("%s", json.Marshal(event)) with the
        # standard flags (YYYY/MM/DD HH:MM:SS, local time, one space), under journalctl -o short-iso-precise.
        ev = json.dumps({'version': 1, 'event': 'qualification_retention_incomplete', 'prune': 'history', 'outcome': 'deferred',
                         'class': 'in_flight_session', 'consecutive_incomplete': 1}, separators=(',', ':'))
        real = '2026-11-23T10:00:00.000001+00:00 agents-cloud-m0-02 agents-cloud-helper[812]: 2026/11/23 10:00:00 ' + ev
        self.assertEqual(self.run_journal([real]),
                         'retention_incomplete lines=1 shown=1 last_at=%s last_prune=history last_outcome=deferred last_class=in_flight_session '
                         'last_consecutive_incomplete=1 last_non_deferred=0' % AT)
        # Without the log prefix, with another prefix form, or with text after the object: not the helper's line.
        for message in (ev, '2026/11/23 10:00:00.123456 ' + ev, '10:00:00 ' + ev, '2026/11/23 10:00:00 ' + ev + ' x',
                        '2026/11/23 10:00:00 prefix ' + ev):
            self.assertEqual(self.run_journal(['2026-11-23T10:00:00.000001+00:00 agents-cloud-m0-02 agents-cloud-helper[812]: ' + message]),
                             L0, message)

    def test_only_the_newest_16_events_print(self):
        lines = [retention_event('provenance', 'busy', 'lane_lock', n, at='09:%02d:00' % n) for n in range(1, 21)]
        self.assertIn('retention_incomplete lines=20 shown=16 last_at=2026-11-23T09:20:00.000001+00:00 ', self.run_journal(lines))
        self.assertEqual(len(self.events), 16)
        self.assertTrue(self.events[0].startswith('  retention_event n=5 at=2026-11-23T09:05:00.000001+00:00 prune=provenance outcome=busy '))
        self.assertTrue(self.events[-1].endswith(' consecutive_incomplete=20 non_deferred=20'))

    def test_an_unreadable_journal_is_not_no_event(self):
        self.assertEqual(self.run_journal([retention_event('history', 'busy', 'pool_lock', 1)], FAKE_JOURNAL_FAIL='1'),
                         'retention_incomplete=unreadable journalctl_exit_1')

    def test_the_enums_are_the_sources(self):
        text = (M5 / 'observe-qualification.sh').read_text()
        ns = {}
        start = text.index('RETENTION = {')
        exec(text[start:text.index('\n\n', start)], ns)
        src = (ROOT / 'internal/hostruntime/qualification_retention_report.go').read_text()
        names = dict(re.findall(r'\t(retention[A-Za-z]+)\s+= "([a-z_]+)"', src))
        block = src[src.index('// Retention prune names.\nconst ('):]
        prunes = set(re.findall(r'\tretention[A-Za-z]+\s+= "([a-z_]+)"', block[:block.index('\n)\n')]))
        classify = src[src.index('func classifyQualificationRetention'):src.index('// record counts')]
        classes = set(re.findall(r', "([a-z_]+)"$', classify, re.M))
        # The payload prints exactly release A3's (REV_S3's) enums. After the freeze, #635
        # (89f673dd) added the tenant network prune, which A3 does not run: its prune name
        # tenant_network and its class owner_busy are the only values the working tree may add, both
        # or neither (runbook REV_S3 step 6b, "Source drift after the freeze"; fixed in step 9).
        self.assertEqual(ns['RETENTION']['prune'], {names['retentionProvenance'], names['retentionHistory']})
        added = (prunes - ns['RETENTION']['prune'], classes - ns['RETENTION']['class'])
        self.assertIn(added, ((set(), set()), ({'tenant_network'}, {'owner_busy'})))
        if added[0]:
            self.assertIn('case errors.Is(err, errTenantNetworkOwnerBusy):\n\t\treturn retentionBusy, "owner_busy"\n', classify)
        self.assertEqual(ns['RETENTION']['outcome'], set(names.values()) - prunes - {'completed'})
        self.assertEqual(ns['RETENTION']['class'], classes - added[1])
        self.assertIn('Event: "qualification_retention_incomplete"', src)
        self.assertIn('json:"consecutive_incomplete"', src)
        log = (ROOT / 'internal/localhelper/qualification_retention_log.go').read_text()
        self.assertIn('log.Printf("%s", raw)', log)


def ownership_v1(phase='source_exited', revision=1, resume=None):
    doc = {'version': 1, 'checkpoint_id': CP, 'manifest_sha256': None, 'revision': revision, 'phase': phase,
           'source_exit': {'runtime': {'operation_id': '5' * 32, 'command_sha256': '6' * 64, 'host_boot_id': LAB02_BOOT, 'pid': 4321,
                                       'start_ticks': 99887766, 'cgroup_device': 5, 'cgroup_inode': 12345},
                           'receipt_sha256': '7' * 64, 'exited_at': '2026-11-20T10:00:00.5Z'}}
    if resume:
        doc['resume'] = {'operation_id': resume, 'command_sha256': '8' * 64, 'machine_generation': 3, 'assignment_id': '9' * 32,
                         'assignment_epoch': 1, 'node_generation_sha256': 'f' * 64}
    return doc


class Ownership(Relocated):
    """The unowned root store (<workspace>/checkpoint-artifacts); FleetOwnership reruns every test on the fleet layout."""
    RESUME = '4' * 32
    FLEET = False

    def setUp(self):
        super().setUp()
        self.base = self.ws / 'fleet' / OWNER if self.FLEET else self.ws
        self.prefix = 'fleet/%s/' % OWNER if self.FLEET else ''
        self.store = self.base / 'checkpoint-artifacts'
        manifest = {'kind': 'full', 'version': 1, 'checkpoint_id': CP, 'source': {
            'machine_id': MACHINE, 'project_id': '2' * 32, 'node_id': NODE, 'generation': 2, 'assignment_id': '3' * 32,
            'start_operation_id': '5' * 32, 'suspend_operation_id': '6' * 32, 'disk_owner_operation_id': '5' * 32,
            'node_generation_sha256': 'f' * 64, 'profile_sha256': 'e' * 64, 'artifact_policy_id': 'policy-a.1',
            'network_mode': 'restricted_ipv4_egress'},
            'compatibility': {'host_boot_id': LAB02_BOOT}, 'resources': {'version': 1, 'vcpus': 2, 'memory_mib': 2048, 'overhead_mib': 256,
                                                                       'disk_mib': 6144, 'snapshot_mib': 6144},
            'artifacts': {'root': {'bytes': 1}, 'data': {'bytes': 2}, 'memory': {'bytes': 3}, 'state': {'bytes': 4}},
            'created_at': '2026-11-20T10:00:01Z'}
        self.manifest_raw = go_json(manifest)
        self.write(self.store / CP / 'manifest.json', self.manifest_raw)
        self.manifest_sha = hashlib.sha256(self.manifest_raw).hexdigest()

    def owner(self, doc, newline=True):
        if doc.get('manifest_sha256', '') is None:
            doc['manifest_sha256'] = self.manifest_sha
        body = go_json(doc)
        self.write(self.store / (CP + '.ownership.json'), body + (b'\n' if newline else b''))
        return body

    def run_ok(self, values=None):
        result = self.send('observe-ownership.sh', dict({'CHECKPOINT': CP}, **(values or {})))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn('Traceback', result.stdout)
        self.assertNotIn(SECRET, result.stdout)
        return result.stdout

    def test_source_exited_record_is_printed_exactly(self):
        body = self.owner(ownership_v1())
        out = self.run_ok()
        self.assertIn('ownership_json=%s\n' % body.decode(), out)
        self.assertIn('ownership version=1 revision=1 phase=source_exited checkpoint_matches=yes manifest_sha256=%s' % self.manifest_sha, out)
        self.assertIn('ownership resume=absent resume_machine_generation=none runtime=absent resume_exit=absent source_exit=present', out)
        self.assertIn('trailing_newline=yes canonical=yes file_sha256=%s' % hashlib.sha256(body + b'\n').hexdigest(), out)
        typed = hashlib.sha256(b'agents-cloud/checkpoint-prior-ownership/v1\x00' + body).hexdigest()
        self.assertIn('ownership_typed_sha256=%s domain=agents-cloud/checkpoint-prior-ownership/v1' % typed, out)
        self.assertIn('manifest uid=', out)
        self.assertIn('canonical=yes sha256=%s matches_ownership=yes checkpoint_matches=yes' % self.manifest_sha, out)
        self.assertIn('manifest_source machine=%s project=%s node=%s generation=2' % (MACHINE, '2' * 32, NODE), out)
        self.assertIn('artifact_policy=policy-a.1 network_mode=restricted_ipv4_egress', out)
        self.assertIn('host_boot_id=%s host_boot_is_current=yes' % LAB02_BOOT, out)
        self.assertIn('manifest_resources vcpus=2 memory_mib=2048 overhead_mib=256 disk_mib=6144 snapshot_mib=6144', out)
        self.assertIn('manifest_artifact_bytes root=1 data=2 memory=3 state=4', out)

    def test_claimed_attempt_and_its_journals(self):
        body = self.owner(ownership_v1('resume_claimed', 2, self.RESUME))
        pc = self.base / 'persistent-checkpoints'
        self.write(pc / (self.RESUME + '.resume-intent.json'), 'INTENT-' + SECRET)
        self.write(self.base / 'persistent-ownership' / (self.RESUME + '.prepared.json'), 'PREPARED-' + SECRET)
        self.write(pc / ('1' * 32 + '.resume-intent.json'), 'other')
        self.write(self.store / (CP + '.provenance.json'), 'P-' + SECRET)
        self.write(self.ws / 'qualification-provenance' / (self.RESUME + '.capture.json'), 'x')
        (self.ws / 'fleet').mkdir(exist_ok=True)
        self.write(self.ws / 'unrelated.json', 'x')
        out = self.run_ok()
        self.assertIn('ownership_json=%s\n' % body.decode(), out)
        self.assertIn('ownership version=1 revision=2 phase=resume_claimed', out)
        self.assertIn('ownership resume=%s resume_machine_generation=3 runtime=absent resume_exit=absent' % self.RESUME, out)
        p = self.prefix
        self.assertIn('entry dir=%spersistent-checkpoints name=%s.resume-intent.json kind=file' % (p, self.RESUME), out)
        self.assertIn('entry dir=%spersistent-ownership name=%s.prepared.json kind=file' % (p, self.RESUME), out)
        self.assertIn('entry dir=%scheckpoint-artifacts name=%s kind=dir' % (p, CP), out)
        self.assertIn('entry dir=%scheckpoint-artifacts name=%s.provenance.json kind=file' % (p, CP), out)
        self.assertIn('entry dir=%scheckpoint-artifacts name=%s.ownership.json kind=file' % (p, CP), out)
        self.assertIn('entry dir=qualification-provenance name=%s.capture.json kind=file' % self.RESUME, out)
        self.assertNotIn('1' * 32 + '.resume-intent', out)
        self.assertIn('named_ids=', out)
        for i in (CP, self.RESUME, '5' * 32, '6' * 32):
            self.assertIn(i, self.line(out, 'named_ids='))
        for word in ('INTENT-', 'PREPARED-', 'P-'):
            self.assertNotIn(word + SECRET, out)

    def line(self, out, prefix):
        found = [l for l in out.splitlines() if l.startswith(prefix)]
        self.assertEqual(len(found), 1, (prefix, out))
        return found[0]

    def test_retryable_version_2_with_retired_attempts(self):
        doc = ownership_v1('resume_retryable', 4)
        doc = {'retired_attempts': [{'version': 1, 'resume': ownership_v1('x', 1, self.RESUME)['resume'], 'manifest_sha256': self.manifest_sha,
                                     'receipt_sha256': '1' * 64, 'quarantine_sha256': '2' * 64, 'retained_disk_mib': 0,
                                     'retired_at': '2026-11-20T10:05:00Z'}], **doc}
        doc['version'] = 2
        body = self.owner(doc)
        out = self.run_ok()
        self.assertIn('ownership version=2 revision=4 phase=resume_retryable', out)
        self.assertIn('retired_attempts=1', out)
        self.assertIn('retired_attempt index=0 resume_operation=%s machine_generation=3 retained_disk_mib=0 retired_at=2026-11-20T10:05:00Z' % self.RESUME, out)
        self.assertIn('ownership_json=%s\n' % body.decode(), out)

    def test_transition_version_3_digest_domain(self):
        prior = ownership_v1('resume_retryable', 4)
        prior.update(version=2, manifest_sha256=self.manifest_sha)
        doc = {'version': 3, 'checkpoint_id': CP, 'manifest_sha256': self.manifest_sha, 'revision': 1, 'phase': 'claimed', 'prior_ownership': prior,
               'transition': {'version': 1, 'transition_id': '7' * 32, 'operation_id': '8' * 32, 'policy_sha256': '1' * 64, 'evidence_sha256': '2' * 64,
                              'target_node_generation_sha256': '3' * 64, 'prior_revision': 4},
               'resume': ownership_v1('x', 1, '8' * 32)['resume']}
        body = self.owner(doc)
        out = self.run_ok()
        typed = hashlib.sha256(b'agents-cloud/checkpoint-transition-ownership/v3\x00' + body).hexdigest()
        self.assertIn('ownership_typed_sha256=%s domain=agents-cloud/checkpoint-transition-ownership/v3' % typed, out)
        self.assertIn('transition id=%s operation=%s policy_sha256=%s evidence_sha256=%s target_generation=%s prior_phase=resume_retryable prior_revision=4'
                      % ('7' * 32, '8' * 32, '1' * 64, '2' * 64, '3' * 64), out)
        self.assertIn('transition unlaunched_retirement=absent ambiguous_retirement=absent prior_disposals=0 transition_disposal=absent', out)
        self.assertIn('7' * 32, self.line(out, 'named_ids='))

    def test_record_with_an_unexpected_value_is_withheld(self):
        for odd in ({'note': SECRET}, {'phase': 'Resume Claimed'}, {'Extra': 1}, {'pid': 1.5}):
            doc = ownership_v1()
            doc.update(odd)
            self.owner(doc)
            out = self.run_ok()
            self.assertIn('ownership_json=withheld (a key or value outside the fixed forms)', out)
            self.assertNotIn('ownership_json={', out)

    def test_non_canonical_record_is_reported(self):
        doc = ownership_v1()
        doc['manifest_sha256'] = self.manifest_sha
        self.write(self.store / (CP + '.ownership.json'), json.dumps(doc, indent=1) + '\n')
        out = self.run_ok()
        self.assertIn('canonical=no', out)

    def test_unsafe_ownership_files_are_not_read(self):
        target = self.write(self.root / 'elsewhere.json', go_json(ownership_v1()))
        os.symlink(str(target), str(self.store / (CP + '.ownership.json')))
        out = self.run_ok()
        self.assertIn('ownership=unreadable OSError', out)
        self.assertNotIn('ownership_json', out)
        os.unlink(str(self.store / (CP + '.ownership.json')))
        self.write(self.store / (CP + '.ownership.json'), b' ' * 65537)
        self.assertIn('ownership=unreadable size_out_of_bounds', self.run_ok())
        os.unlink(str(self.store / (CP + '.ownership.json')))
        (self.store / (CP + '.ownership.json')).mkdir()
        self.assertIn('ownership=unreadable not_a_regular_file', self.run_ok())
        os.rmdir(str(self.store / (CP + '.ownership.json')))
        self.write(self.store / (CP + '.ownership.json'), '[1]\n')
        self.assertIn('ownership=unreadable not_an_object', self.run_ok())
        os.unlink(str(self.store / (CP + '.ownership.json')))
        out = self.run_ok()
        self.assertIn('ownership=absent', out)
        self.assertIn('matches_ownership=no', out)

    def test_manifest_mismatch_and_absence(self):
        doc = ownership_v1()
        doc['manifest_sha256'] = '0' * 64
        self.owner(doc)
        self.assertIn('matches_ownership=no', self.run_ok())
        os.unlink(str(self.store / CP / 'manifest.json'))
        self.assertIn('manifest=absent', self.run_ok())

    def test_workspace_must_be_a_clean_absolute_path(self):
        self.owner(ownership_v1())
        for ws in ('relative', str(self.ws) + '/..', '/'):
            self.write(self.at('/etc/agents-cloud-services/smoke-profile.json'), json.dumps({'workspace': ws}))
            out = self.run_ok()
            self.assertIn('workspace=invalid', out)
            self.assertNotIn('ownership', out)


class FleetOwnership(Ownership):
    """The installed helper's layout: <workspace>/fleet/<owner>/checkpoint-artifacts (PersistentFleet.manager)."""
    FLEET = True
    OTHER = 'cd' * 16

    def test_store_is_found_under_its_fleet_owner(self):
        body = self.owner(ownership_v1())
        self.write(self.ws / 'fleet' / (OWNER + '.json'), '{"note":"ROUTE-%s"}' % SECRET)
        self.write(self.ws / 'fleet' / (self.RESUME + '.json'), '{}')
        (self.ws / 'fleet' / self.OTHER).mkdir()  # another owner, without this checkpoint
        out = self.run_ok()
        self.assertIn('owner=%s source=discovered\n' % OWNER, out)
        self.assertIn('ownership_json=%s\n' % body.decode(), out)
        self.assertIn('matches_ownership=yes', out)
        self.assertIn(OWNER, self.line(out, 'named_ids='))
        self.assertIn('entry dir=fleet name=%s kind=dir' % OWNER, out)
        self.assertIn('entry dir=fleet name=%s.json kind=file' % OWNER, out)
        self.assertIn('entry dir=fleet/%s/checkpoint-artifacts name=%s.ownership.json kind=file' % (OWNER, CP), out)
        self.assertNotIn(self.OTHER, out)

    def test_prepended_owner_is_used_as_given(self):
        body = self.owner(ownership_v1())
        out = self.run_ok({'OWNER': OWNER})
        self.assertIn('owner=%s source=prepended\n' % OWNER, out)
        self.assertIn('ownership_json=%s\n' % body.decode(), out)
        out = self.run_ok({'OWNER': self.OTHER})
        self.assertIn('owner=%s source=prepended\n' % self.OTHER, out)
        self.assertIn('ownership=absent', out)
        self.assertIn('manifest=absent', out)
        self.assertNotIn('ownership_json', out)

    def test_no_or_several_stores_print_only_the_candidates(self):
        body = self.owner(ownership_v1())
        shutil.copytree(str(self.base), str(self.ws / 'fleet' / self.OTHER))
        out = self.run_ok()
        self.assertIn('owner=ambiguous candidates=%s,%s\n' % (OWNER, self.OTHER), out)
        self.assertNotIn('ownership', out)
        self.assertNotIn('manifest', out)
        shutil.rmtree(str(self.ws / 'fleet' / self.OTHER))
        self.write(self.ws / 'checkpoint-artifacts' / (CP + '.ownership.json'), body + b'\n')
        self.assertIn('owner=ambiguous candidates=root,%s\n' % OWNER, self.run_ok())
        shutil.rmtree(str(self.ws / 'checkpoint-artifacts'))
        # A symlinked owner directory is never a candidate.
        os.rename(str(self.base), str(self.root / 'moved'))
        os.symlink(str(self.root / 'moved'), str(self.base))
        out = self.run_ok()
        self.assertIn('owner=none candidates=none\n', out)
        self.assertNotIn('ownership', out)


class Runtime(Relocated):
    JAILER_ARGS = ('--id', 'a' * 32, '--exec-file', '/opt/agents-cloud-services/releases/x/firecracker', '--uid', '200003', '--gid', '200003',
                   '--chroot-base-dir', '/var/lib/agents-cloud/m5-runtime/jail', '--netns', '/run/netns/ac-a1', '--', '--api-sock', '/api.socket',
                   '--token=' + SECRET + '"$(id)', '--secret-flag', SECRET, 'positional-' + SECRET, '--uid=' + SECRET, '--id', 'x y')
    EXPECTED_JAILER = ('jailer --id %s --exec-file /opt/agents-cloud-services/releases/x/firecracker --uid 200003 --gid 200003 '
                       '--chroot-base-dir /var/lib/agents-cloud/m5-runtime/jail --netns /run/netns/ac-a1 -- --api-sock /api.socket '
                       '--<other>=<value> --<other> <value> <value> --uid=<value> --id <value>' % ('a' * 32))

    def setUp(self):
        super().setUp()
        self.helper_bin = self.write(self.at('/opt/agents-cloud-services/releases/%s/node-agent' % HELPER_B), b'\x7fELF helper B', 0o755)
        self.cg = self.at('/sys/fs/cgroup/system.slice/agents-cloud-helper.service')
        for sub in ('supervisor', 'persistent/' + 'a' * 32, 'smoke'):
            self.write(self.cg / sub / 'cgroup.procs', '', 0o644)
        self.write(self.cg / 'supervisor' / 'cgroup.procs', '4100\n', 0o644)
        self.write(self.cg / 'persistent' / ('a' * 32) / 'cgroup.procs', '5001\n5002\n', 0o644)
        self.write(self.cg / 'cgroup.procs', '', 0o644)
        self.write(self.at('/sys/fs/cgroup/system.slice/agents-cloud-node.service/cgroup.procs'), '4200\n', 0o644)
        self.units = {'agents-cloud-helper.service': {'MainPID': '4100', 'ControlGroup': '/system.slice/agents-cloud-helper.service',
                                                      'ActiveState': 'active', 'Id': 'agents-cloud-helper.service'},
                      'agents-cloud-node.service': {'MainPID': '4200', 'ControlGroup': '/system.slice/agents-cloud-node.service', 'ActiveState': 'active'},
                      'agents-cloud-network.service': {'MainPID': '0', 'ControlGroup': '', 'ActiveState': 'active'}}
        self.process(4100, 'node-agent', exe=self.helper_bin, cgroup='/system.slice/agents-cloud-helper.service/supervisor')
        self.process(4200, 'node-agent', uid=61002, exe=self.helper_bin, cgroup='/system.slice/agents-cloud-node.service')
        persistent = '/system.slice/agents-cloud-helper.service/persistent/' + 'a' * 32
        self.process(5001, 'jailer', uid=0, ppid=4100, cgroup=persistent,
                     args=self.JAILER_ARGS)
        self.process(5002, 'firecracker', uid=200003, gid=200003, ppid=5001, cgroup=persistent, kvm=2, start=777,
                     args=('--api-sock', '/api.socket'))
        self.process(5003, 'qemu-helper', uid=0, kvm=1)
        self.process(5004, 'sleep', uid=200005)
        own = self.ws / 'persistent-ownership'
        self.write(own / ('a' * 32 + '.prepared.json'), 'P-' + SECRET)
        self.write(own / ('a' * 32 + '.launched.json'), 'L-' + SECRET)
        self.write(own / ('b' * 32 + '.prepared.json'), 'x')
        self.write(own / 'odd name\n.json', 'x')
        self.write(self.ws / 'fleet' / ('a' * 32 + '.json'), '{}')

    def run_ok(self, values=None):
        result = self.send('observe-runtime.sh', values or {})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn('Traceback', result.stdout)
        self.assertNotIn(SECRET, result.stdout)
        self.assertNotIn('$(id)', result.stdout)
        return result.stdout

    def test_units_cgroups_processes_and_journals(self):
        out = self.run_ok()
        inode = os.stat(str(self.cg)).st_ino
        self.assertIn('helper control_group=/system.slice/agents-cloud-helper.service cgroup_inode=%d main_pid=4100 exe=%s exe_sha256=%s '
                      'proc_cgroup=/system.slice/agents-cloud-helper.service/supervisor' % (inode, self.helper_bin, sha(self.helper_bin)), out)
        self.assertIn('network control_group=none cgroup_inode=none main_pid=none', out)
        self.assertIn('cgroup=/system.slice/agents-cloud-helper.service inode=%d procs=0' % inode, out)
        self.assertIn('cgroup=/system.slice/agents-cloud-helper.service/persistent/%s inode=%d procs=2'
                      % ('a' * 32, os.stat(str(self.cg / 'persistent' / ('a' * 32))).st_ino), out)
        self.assertIn('runtime_uid_base=200000', out)
        vmm = [l for l in out.splitlines() if l.startswith('vmm pid=')]
        self.assertEqual(len(vmm), 2, out)
        self.assertIn('vmm pid=5002 name=firecracker ppid=5001 uid=200003,200003 gid=200003,200003 start_ticks=777 '
                      'cgroup=/system.slice/agents-cloud-helper.service/persistent/%s cgroup_inode=%d kvm_fds=2'
                      % ('a' * 32, os.stat(str(self.cg / 'persistent' / ('a' * 32))).st_ino), out)
        self.assertIn('vmm_processes=2', out)
        self.assertIn('kvm_holder pid=5002 name=firecracker kvm_fds=2', out)
        self.assertIn('kvm_holder pid=5003 name=qemu-helper kvm_fds=1', out)
        self.assertIn('kvm_holders=2', out)
        self.assertIn('runtime_uid_process pid=5002 name=firecracker uid=200003,200003', out)
        self.assertIn('runtime_uid_process pid=5004 name=sleep uid=200005,200005', out)
        self.assertIn('runtime_uid_processes=2', out)
        self.assertIn('persistent-ownership entries=4 selected=4 by_suffix=.launched.json:1,.prepared.json:2,<unprintable>:1', out)
        self.assertIn('  persistent-ownership name=%s.launched.json uid=' % ('a' * 32), out)
        self.assertIn('  persistent-ownership name=<unprintable>', out)
        self.assertIn('fleet entries=1 selected=1 by_suffix=.json:1', out)
        self.assertNotIn('odd name', out)

    def test_arguments_are_bounded_and_sanitized(self):
        out = self.run_ok()
        self.assertIn('  args=%s\n' % self.EXPECTED_JAILER, out)
        self.assertIn('  args=firecracker --api-sock /api.socket\n', out)
        # Long argument lists stay bounded.
        shutil.rmtree(str(self.at('/proc/5001')))
        self.process(5001, 'jailer', args=('--id', 'a' * 32) * 200)
        args = [l for l in self.run_ok().splitlines() if l.startswith('  args=jailer')][0]
        self.assertLessEqual(len(args), 2 + len('args=') + 400)

    def test_argument_filter_fuzz_with_planted_secrets(self):
        """A planted secret prints only where it has the exact value form of the known flag right before it."""
        text = (M5 / 'observe-runtime.sh').read_text()
        py = text[text.index("<<'PY'"):]
        py = py[py.index('\n') + 1:py.index("print('===UNIT-PROCESSES')")]
        ns = {}
        exec(compile(py.replace('helper_path, profile_path, operation = sys.argv[1:4]', ''), 'observe-runtime', 'exec'), ns)
        arguments, flags = ns['arguments'], ns['FLAGS']
        rnd = random.Random(20261119)
        secrets = [SECRET, 'ghp_' + 'A' * 36, 'sk-ant-api03-' + 'x' * 20, 'eyJhbGciOi.eyJzdWIi.sig', 'p@ss w0rd', '$(id)', 'a\nb',
                   '/etc/shadow:' + SECRET, 'Bearer XYZ', 'Zm9vYmFyYmF6', 'token=abc', 'f' * 32, 'secretlevel']
        names = list(flags) + ['--token', '--secret', '-t', '--config-file', '--metadata', '-', '---id', '--ID', '--level']
        for _ in range(3000):
            secret = rnd.choice(secrets)
            argv = [rnd.choice(['jailer', 'firecracker', '/usr/bin/jailer', secret])]
            for _ in range(rnd.randint(0, 10)):
                flag, pos = rnd.choice(names), rnd.randrange(4)
                argv += [[flag + '=' + secret], [flag, secret], [flag], [secret]][pos]
            out = arguments('\0'.join(argv))
            self.assertLessEqual(len(out), 400)
            self.assertNotIn('\n', out)
            if secret in out:
                shaped = [f for f, form in flags.items() if form and re.fullmatch(form, secret)]
                self.assertTrue(any(re.search(r'(^| )%s[= ]%s( |$)' % (re.escape(f), re.escape(secret)), out) for f in shaped), (argv, out))
        self.assertEqual(arguments('firecracker\0--level\0secretlevel\0--level=Debug'), 'firecracker --level <value> --level=Debug')

    def test_operation_filter(self):
        out = self.run_ok({'OPERATION': 'b' * 32})
        self.assertIn('persistent-ownership entries=4 selected=1', out)
        self.assertIn('  persistent-ownership name=%s.prepared.json' % ('b' * 32), out)
        self.assertNotIn('name=%s.launched.json' % ('a' * 32), out)

    def test_no_vmm_and_no_helper_cgroup(self):
        for pid in (5001, 5002, 5003, 5004):
            shutil.rmtree(str(self.at('/proc/%d' % pid)))
        shutil.rmtree(str(self.cg))
        shutil.rmtree(str(self.ws / 'persistent-ownership'))
        out = self.run_ok()
        self.assertIn('vmm_processes=0', out)
        self.assertIn('kvm_holders=0', out)
        self.assertIn('runtime_uid_processes=0', out)
        self.assertIn('helper_cgroup=absent', out)
        self.assertIn('cgroup_inode=absent', out)
        self.assertIn('persistent-ownership=absent', out)
        self.assertIn('fleet_owners=0', out)
        self.assertIn('persistent_ownership_total directories=0 unreadable=0 entries=0 selected=0 prepared=0 launched=0', out)

    def test_fleet_owner_journals_are_listed_and_counted_first(self):
        own = self.ws / 'fleet' / OWNER / 'persistent-ownership'
        self.write(own / ('c' * 32 + '.prepared.json'), 'P-' + SECRET)
        self.write(own / ('c' * 32 + '.launched.json'), 'L-' + SECRET)
        self.write(own / ('c' * 32 + '.containment.json'), 'x')
        (self.ws / 'fleet' / ('cd' * 16)).mkdir()  # an owner without journals
        os.symlink(str(own.parent), str(self.ws / 'fleet' / ('ef' * 16)))  # not an owner directory
        out = self.run_ok()
        self.assertIn('fleet_owners=2\n', out)
        self.assertIn('fleet/%s/persistent-ownership entries=3 selected=3 by_suffix=.containment.json:1,.launched.json:1,.prepared.json:1' % OWNER, out)
        self.assertIn('  fleet/%s/persistent-ownership name=%s.launched.json uid=' % (OWNER, 'c' * 32), out)
        self.assertNotIn('ef' * 16 + '/persistent-ownership', out)
        self.assertIn('persistent_ownership_total directories=2 unreadable=0 entries=7 selected=7 prepared=3 launched=2\n', out)
        self.assertLess(out.index('persistent_ownership_total'), out.index('fleet entries='))
        out = self.run_ok({'OPERATION': 'c' * 32})
        self.assertIn('persistent_ownership_total directories=2 unreadable=0 entries=7 selected=3 prepared=1 launched=1\n', out)
        self.assertNotIn('name=%s.launched.json' % ('a' * 32), out)

    # ---- F.3 clear gate: the OPERATION-only ===RESUME-EVENTS section
    OP = 'e1' * 16
    CK = 'bd04633b65bb4f867418af627356ca3b'
    CMD = 'c5' * 32

    def journals(self, helper=(), node=()):
        d = self.root.parent / 'journal'
        self.write(d / 'agents-cloud-helper.service', ''.join(l + '\n' for l in helper).encode('utf-8'))
        self.write(d / 'agents-cloud-node.service', ''.join(l + '\n' for l in node).encode('utf-8'))
        return {'FAKE_JOURNAL_DIR': str(d)}

    def helper_event(self, at, stage, klass, op=None, ck=None, extra=''):
        ev = '{"version":1,"event":"checkpoint_resume_failure","checkpoint_id":"%s","operation_id":"%s","command_sha256":"%s","stage":"%s","class":"%s"%s}' % (
            ck or self.CK, op or self.OP, self.CMD, stage, klass, extra)
        return '2026-11-21T%s.000001+00:00 agents-cloud-m0-02 node-agent[4100]: 2026/11/21 %s %s' % (at, at, ev)

    def node_call(self, at, outcome, op=None, call='checkpoint_resume'):
        return ('2026-11-21T%s.000002+00:00 agents-cloud-m0-02 node-agent[4200]: 2026/11/21 %s INFO helper_call operation_id=%s machine_id=%s '
                'node_id=%s generation=2 call=%s outcome=%s duration_ms=1200' % (at, at, op or self.OP, MACHINE, NODE, call, outcome))

    def run_events(self, env, values=None):
        result = self.send('observe-runtime.sh', values if values is not None else {'OPERATION': self.OP}, **env)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn('Traceback', result.stdout)
        self.assertNotIn(SECRET, result.stdout)
        return result.stdout

    def test_resume_events_only_with_operation(self):
        env = self.journals([self.helper_event('16:24:47', 'backend_start', 'recovery_required')])
        out = self.run_events(env, {})
        self.assertNotIn('===RESUME-EVENTS', out)
        self.assertNotIn('journalctl', self.calls())
        out = self.run_events(env, {'OPERATION': 'b' * 32})
        self.assertIn('===RESUME-EVENTS', out)
        self.assertIn('resume_events helper=0 helper_backend_start=0 helper_manager_claim=0 helper_other=0 helper_unprintable=0 node=0 '
                      'node_failure=0 node_success=0 node_other=0\n', out)

    def test_claim_refusal_and_redelivery_events(self):
        helper = [
            '2026-11-21T16:24:40.000000+00:00 agents-cloud-m0-02 node-agent[4100]: 2026/11/21 16:24:40 unrelated ' + SECRET,
            self.helper_event('16:24:41', 'fleet_source', 'busy'),
            self.helper_event('16:24:47', 'backend_start', 'recovery_required'),
            self.helper_event('16:24:50', 'manager_claim', 'recovery_required'),
            self.helper_event('16:24:51', 'backend_start', 'recovery_required', op='f' * 32),
            self.helper_event('16:24:52', 'Backend', 'x', extra=',"note":"%s"' % SECRET),
            self.helper_event('16:24:53', 'manager_claim', 'recovery_required', ck=SECRET[:32]),
            '2026-11-21T16:24:54.000000+00:00 agents-cloud-m0-02 node-agent[4100]: 2026/11/21 16:24:54 {"event":"checkpoint_resume_failure","operation_id":"%s" truncated' % self.OP,
        ]
        node = [self.node_call('16:24:47', 'failure'), self.node_call('16:24:52', 'failure'), self.node_call('16:24:53', 'success', op='f' * 32),
                self.node_call('16:24:54', 'failure', call='runtime_inspect'),
                # W3b's line, byte for byte apart from the timestamp prefix.
                '2026-11-21T16:25:07.476000+00:00 agents-cloud-m0-02 node-agent[119014]: 2026/11/21 16:25:07 INFO helper_call '
                'operation_id=%s machine_id=af63683a885a11cfe24e99bbc239c1b1 node_id=d4d897aca240313ebe2c3c7a0cba4947 generation=2 '
                'call=checkpoint_resume outcome=success duration_ms=28237' % self.OP]
        out = self.run_events(self.journals(helper, node))
        self.assertIn('journal unit=agents-cloud-helper.service rc=0 lines=8 parsed=8 oldest=2026-11-21T16:24:40.000000+00:00\n', out)
        self.assertIn('resume_event source=helper at=2026-11-21T16:24:41.000001+00:00 checkpoint=%s operation=%s command_sha256=%s stage=fleet_source class=busy\n'
                      % (self.CK, self.OP, self.CMD), out)
        self.assertIn('resume_event source=helper at=2026-11-21T16:24:47.000001+00:00 checkpoint=%s operation=%s command_sha256=%s stage=backend_start class=recovery_required\n'
                      % (self.CK, self.OP, self.CMD), out)
        self.assertIn('stage=manager_claim class=recovery_required\n', out)
        self.assertNotIn('f' * 32, out.split('===RESUME-EVENTS')[1].split('===HELPER-CGROUPS')[0].replace('resume_event', ''))
        self.assertEqual(out.count('resume_event source=helper'), 5, out)
        self.assertEqual(out.count(' unprintable\n'), 2, out)
        self.assertIn('resume_event source=node at=2026-11-21T16:24:47.000002+00:00 operation=%s call=checkpoint_resume outcome=failure duration_ms=1200\n' % self.OP, out)
        self.assertIn('outcome=success duration_ms=28237\n', out)
        self.assertIn('resume_events_complete=yes\n', out)
        self.assertIn('resume_events helper=5 helper_backend_start=1 helper_manager_claim=1 helper_other=1 helper_unprintable=2 node=3 '
                      'node_failure=2 node_success=1 node_other=0\n', out)
        # Read before the cgroup, process and journal scans; the bounded call shape.
        self.assertLess(out.index('===UNIT-PROCESSES'), out.index('===RESUME-EVENTS'))
        self.assertLess(out.index('resume_events helper='), out.index('===HELPER-CGROUPS'))
        self.assertLess(out.index('resume_events helper='), out.index('===PROCESSES'))
        self.assertLess(out.index('resume_events helper='), out.index('persistent_ownership_total'))
        calls = [l for l in self.calls().splitlines() if l.startswith('journalctl')]
        self.assertEqual(calls, ['journalctl -u %s -b -n 20000 -o short-iso-precise --no-pager -q' % u
                                 for u in ('agents-cloud-helper.service', 'agents-cloud-node.service')])

    def test_unreadable_journal_is_incomplete(self):
        out = self.run_events(dict(self.journals([self.helper_event('16:24:47', 'backend_start', 'recovery_required')]), FAKE_JOURNAL_FAIL='1'))
        self.assertIn('journal unit=agents-cloud-helper.service rc=1 lines=0 parsed=0 oldest=none\n', out)
        self.assertIn('resume_events_complete=no\n', out)
        self.assertIn('resume_events helper=0 helper_backend_start=0', out)

    def test_resume_events_are_bounded(self):
        helper = [self.helper_event('16:%02d:%02d' % (25 + i // 60, i % 60), 'manager_claim', 'recovery_required') for i in range(50)]
        out = self.run_events(self.journals(helper))
        self.assertEqual(out.count('resume_event source=helper'), 32)
        self.assertIn('resume_events helper=50 helper_backend_start=0 helper_manager_claim=50', out)

    # ---- the bounded summary of every event (resume_summary), W3c's open observation
    @staticmethod
    def clock(i):
        return '%02d:%02d:%02d' % (10 + i // 3600, i // 60 % 60, i % 60)

    @staticmethod
    def section(out):
        return out[out.index('===RESUME-EVENTS'):out.index('===HELPER-CGROUPS')]

    def summary_lines(self, out, source):
        return [l for l in self.section(out).splitlines() if l.startswith('resume_summary source=%s ' % source)]

    def test_summary_covers_every_event_of_the_w3c_shape(self):
        """W3c's runtime-f4pre counts, with the 174 pre-claim events at stages no event line showed."""
        stages = ([('backend_start', 'recovery_required', '')] + [('manager_claim', 'recovery_required', '')] * 40
                  + [('fleet_source', 'busy', '')] * 100 + [('manager_claim', 'recovery_required', '')] * 3747
                  + [('fleet_capacity', 'busy', '')] * 60 + [('fleet_runtime', 'busy', '')] * 13
                  + [('network_probe', 'invalid', ',"probe":"dns-allow"')])
        self.assertEqual(len(stages), 3962)
        helper = [self.helper_event(self.clock(i), s, c, extra=x) for i, (s, c, x) in enumerate(stages)]
        node = [self.node_call(self.clock(i), 'failure') for i in range(3962)]
        out = self.run_events(self.journals(helper, node))
        # Existing lines unchanged: the W3c counts line byte for byte, 32 event lines per unit.
        self.assertIn('resume_events helper=3962 helper_backend_start=1 helper_manager_claim=3787 helper_other=174 helper_unprintable=0 '
                      'node=3962 node_failure=3962 node_success=0 node_other=0\n', out)
        self.assertEqual(out.count('resume_event source=helper'), 32)
        self.assertEqual(out.count('resume_event source=node'), 32)
        self.assertNotIn('stage=fleet_source', ''.join(l for l in out.splitlines(True) if l.startswith('resume_event ')))
        at = lambda i: '2026-11-21T%s.000001+00:00' % self.clock(i)
        self.assertEqual(self.summary_lines(out, 'helper'), [
            'resume_summary source=helper count=3787 bucket=manager_claim stage=manager_claim class=recovery_required probe=none first=%s last=%s' % (at(1), at(3887)),
            'resume_summary source=helper count=100 bucket=other stage=fleet_source class=busy probe=none first=%s last=%s' % (at(41), at(140)),
            'resume_summary source=helper count=60 bucket=other stage=fleet_capacity class=busy probe=none first=%s last=%s' % (at(3888), at(3947)),
            'resume_summary source=helper count=13 bucket=other stage=fleet_runtime class=busy probe=none first=%s last=%s' % (at(3948), at(3960)),
            'resume_summary source=helper count=1 bucket=backend_start stage=backend_start class=recovery_required probe=none first=%s last=%s' % (at(0), at(0)),
            'resume_summary source=helper count=1 bucket=other stage=network_probe class=invalid probe=dns-allow first=%s last=%s' % (at(3961), at(3961))])
        self.assertIn('resume_summary_total source=helper complete=yes events=3962 groups=6 shown=6 truncated=0 truncated_events=0 '
                      'checkpoints=1 commands=1\n', out)
        self.assertEqual(sum(int(l.split('count=')[1].split()[0]) for l in self.summary_lines(out, 'helper') if 'bucket=other' in l), 174)
        self.assertEqual(self.summary_lines(out, 'node'), [
            'resume_summary source=node count=3962 call=checkpoint_resume outcome=failure first=%s last=%s'
            % (at(0).replace('000001', '000002'), at(3961).replace('000001', '000002'))])
        self.assertIn('resume_summary_total source=node complete=yes events=3962 groups=1 shown=1 truncated=0 truncated_events=0\n', out)
        # After the counts line the gate reads, inside the section; never a gate line itself.
        self.assertLess(out.index('resume_events helper='), out.index('resume_summary source='))
        self.assertLess(out.index('resume_summary_total source=node'), out.index('===HELPER-CGROUPS'))
        self.assertFalse(any(l.startswith('resume_event source=') for l in self.summary_lines(out, 'helper')))

    def test_summary_prints_only_the_emitted_enums(self):
        """Fields outside the helper's and node's enums never print, even in a fixed-form shape."""
        url = 'https://admin:hunter2pw@cp.example.invalid/v1?token=' + SECRET
        helper = [
            self.helper_event('11:00:01', 'ghptokenvalue', 'recovery_required'),         # WORD-shaped, not an emitted stage
            self.helper_event('11:00:02', 'fleet_source', 'skantkeyvalue'),              # WORD-shaped, not an emitted class
            self.helper_event('11:00:03', 'network_probe', 'invalid', extra=',"probe":"%s"' % SECRET),
            self.helper_event('11:00:04', 'network_probe', 'invalid', extra=',"probe":["dns-allow"]'),
            self.helper_event('11:00:05', 'network_probe', 'invalid', extra=',"probe":"dns-allow","token":"%s","url":"%s","file":"%s"'
                              % (SECRET, url, '-----BEGIN PRIVATE KEY-----')),
            self.helper_event('11:00:06', 'fleet_source', 'busy', extra=',"message":"%s"' % url),
            self.helper_event('11:00:07', 'manager_claim', 'recovery_required', ck='Z' * 32),  # unprintable: not hex
            self.helper_event('11:00:08', 'stage with space', 'busy'),                    # unprintable: not a WORD
        ]
        node = [self.node_call('11:00:01', 'hunterpw'), self.node_call('11:00:02', 'failure')]
        out = self.run_events(self.journals(helper, node))
        section = self.section(out)
        for leaked in ('ghptokenvalue', 'skantkeyvalue', 'hunterpw', 'hunter2pw', url, 'https:', 'BEGIN PRIVATE', 'token', 'message',
                       'Z' * 32, 'stage with space'):
            self.assertNotIn(leaked, '\n'.join(self.summary_lines(out, 'helper') + self.summary_lines(out, 'node')), leaked)
        # The whole section never prints a field outside the fixed form. Since the REV_S3 fold-in the per-event
        # lines allowlist stage, class and outcome as the summary does (#564 printed WORD-shaped values as they were).
        for leaked in ('ghptokenvalue', 'skantkeyvalue', 'hunterpw', 'hunter2pw', 'https:', 'BEGIN PRIVATE', 'token=', '"token"',
                       'message', 'Z' * 32, 'stage with space'):
            self.assertNotIn(leaked, section, leaked)
        self.assertIn('stage=<unlisted> class=recovery_required\n', section)
        self.assertIn('stage=fleet_source class=<unlisted>\n', section)
        self.assertIn('call=checkpoint_resume outcome=<unlisted> duration_ms=1200\n', section)
        self.assertEqual(sorted(self.summary_lines(out, 'helper')), sorted([
            'resume_summary source=helper count=2 bucket=other stage=network_probe class=invalid probe=<unlisted> '
            'first=2026-11-21T11:00:03.000001+00:00 last=2026-11-21T11:00:04.000001+00:00',
            'resume_summary source=helper count=2 bucket=unprintable stage=<unprintable> class=<unprintable> probe=<unprintable> '
            'first=2026-11-21T11:00:07.000001+00:00 last=2026-11-21T11:00:08.000001+00:00',
            'resume_summary source=helper count=1 bucket=other stage=<unlisted> class=recovery_required probe=none '
            'first=2026-11-21T11:00:01.000001+00:00 last=2026-11-21T11:00:01.000001+00:00',
            'resume_summary source=helper count=1 bucket=other stage=fleet_source class=<unlisted> probe=none '
            'first=2026-11-21T11:00:02.000001+00:00 last=2026-11-21T11:00:02.000001+00:00',
            'resume_summary source=helper count=1 bucket=other stage=network_probe class=invalid probe=dns-allow '
            'first=2026-11-21T11:00:05.000001+00:00 last=2026-11-21T11:00:05.000001+00:00',
            'resume_summary source=helper count=1 bucket=other stage=fleet_source class=busy probe=none '
            'first=2026-11-21T11:00:06.000001+00:00 last=2026-11-21T11:00:06.000001+00:00']))
        self.assertIn('resume_summary_total source=helper complete=yes events=8 groups=6 shown=6 truncated=0 truncated_events=0 '
                      'checkpoints=1 commands=1\n', out)
        self.assertIn('resume_events helper=8 helper_backend_start=0 helper_manager_claim=0 helper_other=6 helper_unprintable=2 ', out)
        self.assertIn('resume_summary source=node count=1 call=checkpoint_resume outcome=<unlisted> ', out)
        self.assertIn('resume_summary source=node count=1 call=checkpoint_resume outcome=failure ', out)
        self.assertIn('resume_summary_total source=node complete=yes events=2 groups=2 shown=2 truncated=0 truncated_events=0\n', out)

    def test_summary_is_bounded_with_an_explicit_truncation(self):
        # 30 distinct (stage, class) groups of 30, 29, … 1 events; the 24 largest print.
        stages = sorted(s for s in self.enums()['STAGES'] if s not in ('backend_start', 'manager_claim'))[:15]
        groups = [(s, c) for s in stages for c in ('busy', 'invalid')]
        helper, i = [], 0
        for g, (s, c) in enumerate(groups):
            for _ in range(30 - g):
                helper.append(self.helper_event(self.clock(i), s, c))
                i += 1
        out = self.run_events(self.journals(helper))
        lines = self.summary_lines(out, 'helper')
        self.assertEqual(len(lines), 24)
        self.assertEqual([int(l.split('count=')[1].split()[0]) for l in lines], list(range(30, 6, -1)))
        self.assertIn('resume_summary_total source=helper complete=yes events=%d groups=30 shown=24 truncated=6 truncated_events=21 '
                      'checkpoints=1 commands=1\n' % len(helper), out)
        self.assertEqual(len(helper), 465)
        self.assertEqual(out.count('resume_event source=helper'), 32)
        self.assertTrue(all(len(l) <= 700 for l in out.splitlines()))
        self.assertNotIn('output_truncated=', out)
        # The cap itself, on the function: ties order by the group's fields.
        ns = self.enums()
        import contextlib, io
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            ns['summary']('node', {('checkpoint_resume', o): [1, 't', 't'] for o in ('success', 'failure', 'canceled', '<unlisted>')}, True)
            ns['summary']('helper', {('other', 's%02d' % k, 'busy', 'none'): [1, 't', 't'] for k in range(25)}, False, ' x=1')
        text = buf.getvalue().splitlines()
        self.assertEqual([l.split('outcome=')[1].split()[0] for l in text[:4]], ['<unlisted>', 'canceled', 'failure', 'success'])
        self.assertEqual(text[4], 'resume_summary_total source=node complete=yes events=4 groups=4 shown=4 truncated=0 truncated_events=0')
        self.assertEqual(text[5].split()[4], 'stage=s00')
        self.assertEqual(text[28].split()[4], 'stage=s23')
        self.assertEqual(text[29], 'resume_summary_total source=helper complete=no events=25 groups=25 shown=24 truncated=1 truncated_events=1 x=1')
        self.assertEqual(len(text), 30)

    def test_summary_of_an_unreadable_journal_is_incomplete(self):
        out = self.run_events(dict(self.journals([self.helper_event('16:24:47', 'backend_start', 'recovery_required')],
                                                 [self.node_call('16:24:47', 'failure')]), FAKE_JOURNAL_FAIL='1'))
        self.assertIn('resume_events_complete=no\n', out)
        self.assertEqual(self.summary_lines(out, 'helper') + self.summary_lines(out, 'node'), [])
        self.assertIn('resume_summary_total source=helper complete=no events=0 groups=0 shown=0 truncated=0 truncated_events=0 '
                      'checkpoints=0 commands=0\n', out)
        self.assertIn('resume_summary_total source=node complete=no events=0 groups=0 shown=0 truncated=0 truncated_events=0\n', out)
        out = self.run_events(self.journals([], []), {})
        self.assertNotIn('resume_summary', out)

    def test_summary_of_one_unreadable_unit_is_incomplete_for_that_unit_only(self):
        helper, node = [self.helper_event('16:24:47', 'backend_start', 'recovery_required')], [self.node_call('16:24:47', 'success')]
        for failed, readable in (('node', 'helper'), ('helper', 'node')):
            out = self.run_events(dict(self.journals(helper, node), FAKE_JOURNAL_FAIL_UNIT='agents-cloud-%s.service' % failed))
            self.assertIn('resume_events_complete=no\n', out)
            self.assertEqual(self.summary_lines(out, failed), [])
            self.assertIn('resume_summary_total source=%s complete=no events=0 groups=0 shown=0 truncated=0 truncated_events=0' % failed, out)
            self.assertEqual(len(self.summary_lines(out, readable)), 1)
            self.assertIn('resume_summary_total source=%s complete=yes events=1 groups=1 shown=1 truncated=0 truncated_events=0' % readable, out)

    def enums(self):
        text = (M5 / 'observe-runtime.sh').read_text()
        py = text[text.index("<<'PY'"):]
        py = py[py.index('\n') + 1:py.index("print('===UNIT-PROCESSES')")]
        ns = {}
        exec(compile(py.replace('helper_path, profile_path, operation = sys.argv[1:4]', ''), 'observe-runtime', 'exec'), ns)
        return ns

    def test_summary_enums_are_the_sources(self):
        """Bind frozen observer enums and the exact later deny-table extension."""
        ns = self.enums()
        diag = (ROOT / 'internal/hostruntime/checkpoint_resume_diagnostic.go').read_text()
        body = diag[diag.index('func CheckpointResumeDiagnostic'):]
        # REV_S3 (release A3) lists both sets in switch cases. After the freeze, CKP-12 (f8275ee3)
        # moved the same values into the enumSet vars resumeDiagnosticStages/Probes, which the
        # function looks up. Either spelling binds the same sets (runbook REV_S3 step 6b, "Source
        # drift after the freeze"; step 9).
        inline = 'switch failure.Stage {' in body
        table = ('if resumeDiagnosticStages[failure.Stage] {\n\t\t\tstage = failure.Stage\n' in body
                 and 'if stage == "network_probe" && resumeDiagnosticProbes[failure.Probe] {\n\t\t\tprobe = failure.Probe\n' in body)
        self.assertEqual([inline, table].count(True), 1)
        if inline:
            stage_case = body[body.index('switch failure.Stage {'):body.index('stage = failure.Stage')]
            probe_case = body[body.index('switch failure.Probe {'):body.index('probe = failure.Probe')]
        else:
            var = lambda name: re.search(r'^var %s = enumSet\(([^)]*)\)$' % name, diag, re.M).group(1)
            stage_case, probe_case = var('resumeDiagnosticStages'), var('resumeDiagnosticProbes')
        # The helper's own invalid-result case: in localhelper at REV_S3; f8275ee3 moved it into
        # hostruntime's typed FailureCause. Exactly one of the two spellings is present.
        local = (ROOT / 'internal/localhelper/checkpoint_resume_diagnostic.go').read_text()
        cause = (ROOT / 'internal/hostruntime/failure_cause.go')
        cause = cause.read_text() if cause.exists() else ''
        self.assertEqual(['stage, class = "response_validation", "invalid_result"' in local,
                          'return FailureCause{Version: FailureCauseVersion, Stage: "response_validation", Class: "invalid_result"}' in cause].count(True), 1)
        self.assertIn('stage, class = "unknown", "unknown"', body)
        stages = set(re.findall(r'"([a-z_]+)"', stage_case)) | {'unknown', 'response_validation'}
        classes = set(re.findall(r'class = "([a-z_]+)"', body)) | {'invalid_result'}
        self.assertEqual(ns['STAGES'], stages)
        self.assertEqual(ns['CLASSES'], classes)
        # REV_S3 predates the temporary deny counter table. Keep its observer
        # frozen and bind both new labels to the current network probe.
        network = (ROOT / 'internal/hostruntime/network_pool_linux.go').read_text()
        extension = {'deny-probe-table', 'deny-probe-cleanup'}
        self.assertTrue(ns['PROBES'].isdisjoint(extension))
        if 'installDenyProbeTable(' in network:
            for label in extension:
                self.assertIn('result.FailedStage = "%s"' % label, network)
        else:
            extension = set()
        self.assertEqual(ns['PROBES'] | extension, set(re.findall(r'"([a-z0-9-]+)"', probe_case)))
        tel = (ROOT / 'cmd/node-agent/telemetry.go').read_text()
        outcomes = re.search(r'var callOutcomes = \[\]string\{([^}]*)\}', tel).group(1)
        self.assertEqual(ns['OUTCOMES'], set(re.findall(r'"([a-z]+)"', outcomes)))
        # Every printed value is a plain token: nothing a log reader could take for another field.
        for v in ns['STAGES'] | ns['CLASSES'] | ns['PROBES'] | ns['OUTCOMES']:
            self.assertRegex(v, r'^[a-z][a-z0-9_-]{0,39}$')

    # ---- per-event lines bound to the summary's enums; '\n'-only journal entries (REV_S3 step-7 fold-ins)
    def test_event_lines_print_only_the_enums(self):
        helper = [self.helper_event('10:00:01', 'backend_start', 'recovery_required'),
                  self.helper_event('10:00:02', 'backend_restart', 'recovery_required'),   # a word, but no stage the helper emits
                  self.helper_event('10:00:03', 'fleet_source', 'overloaded'),
                  self.helper_event('10:00:04', 'manager_claim', 'busy', extra=',"probe":"dns-allow"')]
        node = [self.node_call('10:00:01', 'failure'), self.node_call('10:00:02', 'timeout'), self.node_call('10:00:03', 'success')]
        out = self.run_events(self.journals(helper, node))
        events = [l for l in self.section(out).splitlines() if l.startswith('resume_event ')]
        self.assertEqual([l.split(' stage=')[1] for l in events if 'source=helper' in l],
                         ['backend_start class=recovery_required', '<unlisted> class=recovery_required', 'fleet_source class=<unlisted>',
                          'manager_claim class=busy'])
        self.assertEqual([l.split(' outcome=')[1] for l in events if 'source=node' in l],
                         ['failure duration_ms=1200', '<unlisted> duration_ms=1200', 'success duration_ms=1200'])
        self.assertNotIn('backend_restart', out)
        self.assertNotIn('overloaded', out)
        self.assertNotIn('timeout', out)
        # The counts are unchanged: an unlisted value is still that bucket's event.
        self.assertIn('resume_events helper=4 helper_backend_start=1 helper_manager_claim=1 helper_other=2 helper_unprintable=0 node=3 '
                      'node_failure=1 node_success=1 node_other=1\n', out)

    def test_event_lines_use_the_summary_enum_sets(self):
        text = (M5 / 'observe-runtime.sh').read_text()
        self.assertIn("listed(stage, STAGES), listed(fields[3], CLASSES)", text)
        self.assertIn("listed(outcome, OUTCOMES), m.group(4)", text)
        self.assertEqual(text.count("print('resume_event source="), 3)

    def test_journal_entries_split_at_newline_only(self):
        sep = ('\u2028', '\u2029', '\u0085', '\x1c', '\x1d', '\x1e', '\x0b', '\x0c', '\r')
        # An event whose JSON holds a raw line separator that JSON allows in a string is one entry, counted once
        # (Go escapes U+2028/U+2029 in JSON, but not U+0085; the C0 ones are not valid raw in JSON).
        raw_ok = sep[:3]
        helper = [self.helper_event('10:00:%02d' % i, 'manager_claim', 'recovery_required', extra=',"note":"a%sb"' % c)
                  for i, c in enumerate(raw_ok)]
        # A forged entry after a separator inside another message is never an event.
        forged = self.helper_event('10:01:00', 'backend_start', 'recovery_required')
        helper += ['2026-11-21T10:01:0%d.000000+00:00 agents-cloud-m0-02 node-agent[4100]: 2026/11/21 10:01:00 error: x%s%s' % (i, c, forged)
                   for i, c in enumerate(sep)]
        node_forged = self.node_call('10:02:00', 'success')
        node = ['2026-11-21T10:02:0%d.000000+00:00 agents-cloud-m0-02 node-agent[4200]: 2026/11/21 10:02:00 note%s%s' % (i, c, node_forged)
                for i, c in enumerate(sep)]
        out = self.run_events(self.journals(helper, node))
        n = len(sep)
        self.assertIn('journal unit=agents-cloud-helper.service rc=0 lines=%d parsed=%d ' % (n + 3, n + 3), out)
        self.assertIn('journal unit=agents-cloud-node.service rc=0 lines=%d parsed=%d ' % (n, n), out)
        self.assertIn('resume_events helper=3 helper_backend_start=0 helper_manager_claim=3 helper_other=0 helper_unprintable=0 node=0 ', out)
        self.assertEqual(self.section(out).count('resume_event source=helper '), 3)
        self.assertNotIn('stage=backend_start', out)
        self.assertNotIn('source=node', out.replace('resume_summary_total source=node', ''))
        # str.splitlines() would have broken every one of these entries in two (and counted the forged tails).
        self.assertEqual(len(''.join(l + '\n' for l in helper).splitlines()), 2 * (n + 3))

    def test_events_are_whole_messages(self):
        ev = self.helper_event('10:00:00', 'backend_start', 'recovery_required')
        call = self.node_call('10:00:00', 'failure')
        prefix, record = ev.split(': ', 1)[0], ev.split(': ', 1)[1]
        node_prefix, node_record = call.split(': ', 1)[0], call.split(': ', 1)[1]
        helper = [ev,
                  prefix + ': resume: ' + record,                    # a record inside another message
                  prefix + ': ' + record[20:],                       # no log date and time
                  prefix + ': ' + record + ' trailing',
                  prefix + ': 2026/11/21 10:00:00 x ' + record[20:]]
        node = [call, node_prefix + ': wrapped ' + node_record, node_prefix + ': ' + node_record[20:], node_prefix + ': ' + node_record + ' x']
        out = self.run_events(self.journals(helper, node))
        self.assertIn('resume_events helper=1 helper_backend_start=1 helper_manager_claim=0 helper_other=0 helper_unprintable=0 node=1 '
                      'node_failure=1 node_success=0 node_other=0\n', out)

    def test_bad_workspace_or_config(self):
        self.write(self.at('/etc/agents-cloud-services/smoke-profile.json'), json.dumps({'workspace': '/tmp/../etc'}))
        self.write(self.at('/etc/agents-cloud-services/helper.json'), '{')
        out = self.run_ok()
        self.assertIn('helper_config=unreadable', out)
        self.assertIn('runtime_uid_base=none', out)
        self.assertIn('workspace=invalid', out)
        self.assertNotIn('persistent-ownership', out)


if __name__ == '__main__':
    unittest.main()
