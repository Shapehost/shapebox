"""Tests for the read-only lab02 payload scripts/lab/m5_lab02/node-journal.sh.

Run from the repository root under the Mac interpreters (/bin/bash 3.2,
/usr/bin/python3 3.9):
  /usr/bin/python3 -B -m unittest discover -s scripts/lab -p test_m5_lab02_node_journal.py

The payload needs root on lab02. These tests check its text (read-only commands
only, the exact systemctl/journalctl forms, values and host checked before any
action), that every missing or malformed value is refused before anything runs,
the window arithmetic against the Python calendar, and then run it past the host
check on a relocated temporary root with fakes for id, systemctl and journalctl:
the unit properties, the window passed to journalctl, the crash-loop summary,
the redaction of planted secrets (fixed and fuzzed), the line and output bounds,
the kernel filter, the smoke-journal records of one challenge and the refusals
of unsafe records. The pin rows of the runbook section are checked by
test_m5_node_journal_pins.py, a separate file, so filling them changes neither
pinned file.
"""
import calendar
import ast
import json
import os
import random
import re
import shlex
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

LAB = Path(__file__).resolve().parent
ROOT = LAB.parents[1]
PAYLOAD = LAB / 'm5_lab02' / 'node-journal.sh'
RUNBOOK = ROOT / 'docs/runbooks/m5-lab02-installed-transition.md'
BASH = '/bin/bash'
LAB02_UUID = 'cb9d447f-5fc1-4e42-9358-4db0d7925d83'
LAB02_BOOT = 'd7a1d856-0f6c-4926-9782-064907e41b68'
PATH_RE = re.compile(r'(?<![\w.$/-])/(?:etc|opt|var|sys|proc|run)(?=/)')
SECRET = 'SECRET-MATERIAL-9c4d'
SINCE, UNTIL = '2026-11-23T10:10:00Z', '2026-11-23T10:20:00Z'
CHALLENGE = '0aff1a8ecdc974dc8bfbc91b2cd375bd'
GENERATION = '9d7c63634e82577035fccd16d93710107a74b3dec57446daf5e52b7547deff67'
HELPER = 'cc3de14f254317a8b78717aef11a3df4afbcfd62d3bcf3d026113b152571582e'
NODE_ID = '4f11d9de8b85b2f0cf620a6014facd66'
UNIT = 'agents-cloud-node.service'
HELPER_UNIT = 'agents-cloud-helper.service'
CP_UNIT = 'agents-cloud-control-plane.service'
FAILED = 'qualification smoke failed; retained receipt requires recovery'

BAD_STAMP = ['', 'x', '2026-11-23T10:10:00', '2026-11-23 10:10:00Z', '2026-11-23T10:10:00z', '2026-13-23T10:10:00Z',
             '2026-11-32T10:10:00Z', '2026-11-23T24:10:00Z', '2026-11-23T10:60:00Z', '2026-11-23T10:10:60Z',
             '2026-11-23T10:10:00.5Z', '2026-11-23T10:10:00+00:00', '26-11-23T10:10:00Z', '2026-11-23T10:10:00Z\nx',
             "2026-11-23T10:10:00Z'; id", ' 2026-11-23T10:10:00Z', '@1795435800', '-1 hour']
BAD_ID = ['', 'X', CHALLENGE[:31], CHALLENGE + '0', CHALLENGE.upper(), 'c0' * 15 + 'g0', CHALLENGE + ' x', CHALLENGE + '\nx',
          "c0c0'; id", '../' + CHALLENGE[3:]]


def epoch(stamp):
    return calendar.timegm(time.strptime(stamp, '%Y-%m-%dT%H:%M:%SZ'))


def send_plain(values):
    """As the QGA runner sends it (bash -c), assignment lines prepended; no relocation."""
    header = ''.join('%s=%s\n' % (k, shlex.quote(v)) for k, v in values.items())
    env = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': tempfile.gettempdir(), 'LC_ALL': 'C'}
    return subprocess.run([BASH, '-c', header + PAYLOAD.read_text()], capture_output=True, text=True, timeout=30, env=env)


def python_body():
    text = PAYLOAD.read_text()
    return text[text.index("<<'PY'"):].split('\n', 1)[1].rsplit('\nPY\n', 1)[0]


def segments():
    """(kind, line number, line): bash lines and the PY here-document's lines."""
    kind, out = 'bash', []
    for n, line in enumerate(PAYLOAD.read_text().splitlines(), 1):
        if kind == 'bash':
            out.append(('bash', n, line))
            if "<<'PY'" in line:
                kind = 'py'
        elif line == 'PY':
            kind = 'bash'
        else:
            out.append((kind, n, line))
    return out


class Text(unittest.TestCase):
    def test_parses_under_bash_32_and_python_39(self):
        version = subprocess.run([BASH, '-c', 'echo $BASH_VERSION'], capture_output=True, text=True).stdout
        self.assertTrue(version.startswith('3.2'), version)
        result = subprocess.run([BASH, '-n', str(PAYLOAD)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        check = subprocess.run(['/usr/bin/python3', '-I', '-c', 'import ast,sys; ast.parse(sys.stdin.read())'],
                               input=python_body(), capture_output=True, text=True)
        self.assertEqual(check.returncode, 0, check.stderr)
        ast.parse(python_body())

    def test_only_reads(self):
        """No write, delete, mode change, unit action or journal maintenance anywhere in the text."""
        common = [r'\bsystemctl\b(?!.*\bshow\b)', r"'systemctl', '(?!show)", r'/environ\b', r'\bkill\b']
        forbidden = {
            'bash': [r'\brm\b', r'\bmv\b', r'\bcp\b', r'\binstall\b', r'\bmkdir\b', r'\btouch\b', r'\bchmod\b', r'\bchown\b',
                     r'\btee\b', r'\bdd\b', r'\btruncate\b', r'\bln\b', r'\bsed -i', r'\bmkfifo\b', r'\bjournalctl\b',
                     r'>(?!&1\b|/dev/null\b)'],
            'py': [r'O_WRONLY', r'O_RDWR', r'O_CREAT', r'O_TRUNC', r'O_APPEND', r"(?<!os\.)open\(", r'\.write\(',
                   r'\bos\.(remove|unlink|rename|replace|mkdir|makedirs|rmdir|chmod|chown|symlink|link|truncate|kill|system|popen|exec)',
                   r'\bshutil\.', r'\bsubprocess\.(Popen|call|check_call|check_output)', r'\bsocket\b',
                   r'--(rotate|vacuum|flush|sync|relinquish|setup-keys|update-catalog|follow|cursor-file)', r"'-f'"],
        }
        for kind, n, line in segments():
            if line.lstrip().startswith('#') or not line.strip():
                continue
            code = re.sub(r"'[^'\n]*'", "''", line) if kind == 'bash' else line
            for pattern in forbidden[kind] + common:
                self.assertIsNone(re.search(pattern, code), '%d %s: %s' % (n, pattern, line))
        self.assertEqual(re.findall(r'os\.open\([^)]*\)', python_body()), ['os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)'])
        calls = re.findall(r'subprocess\.run\((\[[^\]]*\]|\w+)', python_body())
        self.assertEqual(calls, ["['systemctl', 'show', '-p', ','.join(PROPS), unit]", 'args'])
        built = re.findall(r"journal\((\['journalctl'[^\]]*\]) \+ window", python_body())
        self.assertEqual(built, ["['journalctl', '-u', unit, '-b', '--utc']", "['journalctl', '-k', '-b', '--utc']"])
        self.assertIn("window = ['--since', '@%d' % since, '--until', '@%d' % until, '-o', 'short-iso-precise', '--no-pager', '-q']",
                      python_body())

    def test_values_then_host_then_actions(self):
        text = PAYLOAD.read_text()
        body = text[text.index('set -u'):]
        host = body.index("[ \"$(id -u)\" = 0 ] || refuse 'run as root'")
        for key in ('SINCE', 'UNTIL', 'CHALLENGE'):
            self.assertLess(body.index('%s must be prepended' % key), host, key)
        self.assertLess(host, body.index('= agents-cloud-m0-02 ]'))
        self.assertLess(body.index('= agents-cloud-m0-02 ]'), body.index('= %s ]' % LAB02_UUID))
        for action in ('date -u', 'python3', 'cat /proc', 'echo "window'):
            self.assertLess(body.index('= %s ]' % LAB02_UUID), body.index(action), action)
        self.assertTrue(body.rstrip().endswith('PY'))
        self.assertIn("2>&1 | cut -c1-600 | awk 'NR<=1500{print} END{if(NR>1500)print \"output_truncated=\"NR-1500}'", body)

    def test_epoch_matches_the_calendar(self):
        text = PAYLOAD.read_text()
        function = text[text.index('epoch() {'):text.index('\n}\n', text.index('epoch() {')) + 3]
        rng = random.Random(7)
        stamps = ['1970-01-01T00:00:00Z', '2000-02-29T23:59:59Z', '2024-02-29T12:00:00Z', '2026-03-01T00:00:00Z',
                  '2026-11-23T10:12:44Z', '2026-12-31T23:59:59Z', '2027-01-01T00:00:00Z', '2100-03-01T08:09:07Z']
        for _ in range(200):
            stamps.append(time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(rng.randrange(0, 4102444800))))
        script = function + ''.join('epoch %s\n' % ' '.join(re.split(r'[-T:Z]', s)[:6]) for s in stamps)
        out = subprocess.run([BASH, '-c', script], capture_output=True, text=True).stdout.split()
        self.assertEqual(out, [str(epoch(s)) for s in stamps])


class Refusals(unittest.TestCase):
    def test_missing_values_refuse_before_anything(self):
        for values, key in (({'UNTIL': UNTIL}, 'SINCE'), ({'SINCE': SINCE}, 'UNTIL'), ({}, 'SINCE')):
            result = send_plain(values)
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertEqual(result.stdout.count('\n'), 1, result.stdout)
            self.assertRegex(result.stdout, r'^refused: %s must be prepended' % key)

    def test_each_malformed_value_is_refused_by_name(self):
        valid = {'SINCE': SINCE, 'UNTIL': UNTIL, 'CHALLENGE': CHALLENGE}
        cases = [('SINCE', b) for b in BAD_STAMP] + [('UNTIL', b) for b in BAD_STAMP] + [('CHALLENGE', b) for b in BAD_ID]
        for key, bad in cases:
            result = send_plain(dict(valid, **{key: bad}))
            self.assertEqual(result.returncode, 2, (key, bad, result.stdout))
            self.assertEqual(result.stdout.count('\n'), 1, (key, bad, result.stdout))
            self.assertRegex(result.stdout, r'^refused: %s must be prepended' % key, (key, bad))

    def test_window_order_and_length(self):
        for until in ('2026-11-23T10:10:00Z', '2026-11-23T10:09:59Z', '2026-11-23T11:10:01Z', '2026-11-24T10:10:00Z', '2025-11-23T10:20:00Z'):
            result = send_plain({'SINCE': SINCE, 'UNTIL': until})
            self.assertEqual(result.stdout, 'refused: UNTIL must be prepended as YYYY-MM-DDTHH:MM:SSZ (UTC), after SINCE '
                                            'and at most 3600 s later\n', until)
        for since, until in ((SINCE, '2026-11-23T11:10:00Z'), (SINCE, '2026-11-23T10:10:01Z'), ('2026-11-23T23:59:30Z', '2026-11-24T00:29:30Z'),
                             ('2024-02-29T23:30:00Z', '2024-03-01T00:15:00Z')):
            for values in ({'SINCE': since, 'UNTIL': until}, {'SINCE': since, 'UNTIL': until, 'CHALLENGE': CHALLENGE}):
                result = send_plain(values)
                self.assertEqual(result.returncode, 2, values)
                self.assertIn(result.stdout.strip(), ('refused: run as root', 'refused: not lab02 (hostname)'), values)


# ---------- the payload past the host check, on a relocated root ----------

FAKE_SYSTEMCTL = r"""#!/usr/bin/python3
import json, os, sys
a = sys.argv[1:]
with open(os.environ['FAKE_LOG'], 'a') as f:
    f.write('systemctl ' + ' '.join(a) + '\n')
if not a or a[0] != 'show':
    sys.exit('fake systemctl: only show')
units = json.loads(os.environ.get('FAKE_UNITS', '{}'))
props = a[a.index('-p') + 1].split(',')
u = units.get(a[-1], {})
for p in props:
    print('%s=%s' % (p, u.get(p, '0' if p in ('MainPID', 'NRestarts') else '')))
sys.exit(int(os.environ.get('FAKE_SYSTEMCTL_RC', '0')))
"""

FAKE_JOURNALCTL = r"""#!/usr/bin/python3
import os, sys
a = sys.argv[1:]
with open(os.environ['FAKE_LOG'], 'a') as f:
    f.write('journalctl ' + ' '.join(a) + '\n')
name = 'kernel' if '-k' in a else a[a.index('-u') + 1]
if os.environ.get('FAKE_JOURNAL_FAIL') == name:
    sys.exit(1)
path = os.path.join(os.environ.get('FAKE_JOURNAL_DIR', '/nonexistent'), name)
if os.path.exists(path):
    sys.stdout.buffer.write(open(path, 'rb').read())
"""

FAKES = {
    'journalctl': FAKE_JOURNALCTL,
    'id': '#!/bin/sh\n[ "$1" = -u ] && { echo "${FAKE_UID-0}"; exit 0; }\nexec /usr/bin/id "$@"\n',
    'systemctl': FAKE_SYSTEMCTL,
}

NODE_FAILED_UNIT = {'Id': UNIT, 'LoadState': 'loaded', 'ActiveState': 'failed', 'SubState': 'failed', 'Result': 'start-limit-hit',
                    'ExecMainCode': '1', 'ExecMainStatus': '1', 'ExecMainPID': '0', 'MainPID': '0', 'NRestarts': '6',
                    'ExecMainStartTimestamp': 'Mon 2026-11-23 10:13:52 UTC', 'ExecMainExitTimestamp': 'Mon 2026-11-23 10:13:54 UTC',
                    'StartLimitBurst': '5', 'StartLimitIntervalUSec': '5min', 'RestartUSec': '10s', 'MemoryMax': '268435456',
                    'MemoryPeak': '[not set]', 'InvocationID': 'a' * 32, 'UnitFileState': 'enabled', 'NeedDaemonReload': 'no'}


def jline(at, ident, message, host='agents-cloud-m0-02'):
    return '%s %s %s: %s\n' % (at, host, ident, message)


def crash_loop():
    """The H1 shape: the renewal's failed receipt, then five restarts that each fail at once, then the start limit."""
    lines = [jline('2026-11-23T10:12:14.100000+00:00', 'node-agent[239980]', 'Heartbeat accepted'),
             jline('2026-11-23T10:12:44.300000+00:00', 'node-agent[239980]', 'Heartbeat accepted'),
             jline('2026-11-23T10:12:54.400000+00:00', 'node-agent[239980]', 'node agent failed: ' + FAILED)]
    pid, t = 239980, 10 * 3600 + 12 * 60 + 54
    for restart in range(1, 7):
        stamp = lambda s: '2026-11-23T%02d:%02d:%02d.%06d+00:00' % (s // 3600, s // 60 % 60, s % 60, 500000)
        lines += [jline(stamp(t), 'systemd[1]', UNIT + ': Main process exited, code=exited, status=1/FAILURE'),
                  jline(stamp(t), 'systemd[1]', UNIT + ": Failed with result 'exit-code'.")]
        t += 10
        lines.append(jline(stamp(t), 'systemd[1]', UNIT + ': Scheduled restart job, restart counter is at %d.' % restart))
        if restart == 6:
            lines += [jline(stamp(t), 'systemd[1]', UNIT + ': Start request repeated too quickly.'),
                      jline(stamp(t), 'systemd[1]', UNIT + ": Failed with result 'start-limit-hit'."),
                      jline(stamp(t), 'systemd[1]', 'Failed to start ' + UNIT + ' - Agents Cloud unprivileged inventory agent.')]
            break
        pid += 7
        lines.append(jline(stamp(t), 'systemd[1]', 'Started ' + UNIT + ' - Agents Cloud unprivileged inventory agent.'))
        t += 2
        lines += [jline(stamp(t - 1), 'node-agent[%d]' % pid, 'node agent failed: ' + FAILED)]
    return ''.join(lines)


def receipt(success=False, stage='http-allow'):
    doc = {'host_generation': {'version': 1, 'architecture': 'amd64', 'helper_sha256': HELPER, 'preflight_policy_sha256': GENERATION,
                                'kernel': 'Linux ' + SECRET, 'machine_id_hash': 'ab' * 32},
            'generation_sha256': GENERATION, 'version': 2, 'scope': 'linux_smoke_only', 'ready': False, 'operation_id': CHALLENGE,
            'profile_sha256': 'cd' * 32, 'started_at': '2026-11-23T10:12:45.1Z', 'completed_at': '2026-11-23T10:12:54.8Z',
            'success': success, 'error_code': 'smoke_failed',
            'evidence': {'storage': {'source_images_unchanged': True, 'mode': 'xfs_reflink_v1', 'probe_bytes': 1 << 20, 'clone_verified': True,
                                     'independent_writes': True, 'reopened_verified': True, 'root_image_cloned': True, 'data_image_cloned': True},
                         'cgroup_limits': {'memory.max': '1073741824', 'cpu.max': '100000 100000', 'pids.max': '512', 'other': SECRET},
                         'network': {'tcp_443': True, 'failed_stage': stage, 'ipv6_denied': False, 'mode': 'restricted_ipv4_egress', 'dns': True,
                                     'http': False, 'private_denied': False, 'metadata_denied': False, 'gateway_denied': False,
                                     'other_port_denied': False, 'spoofed_ip_denied': False, 'spoofed_mac_denied': False,
                                     'counters': {'private_drops': 0, 'host_drops': 0, 'Bad Key ' + SECRET: 1}},
                         'guest_ready': True, 'block_probe_verified': True, 'cleanup_verified': True, 'vm_state': 'Running',
                         'guest_boot_id': '0f0e0d0c-0b0a-4908-8706-050403020100', 'runtime_uid': 61010, 'seccomp_mode': 2,
                         'cgroup_verified': True, 'network_namespace_verified': True, 'chroot_verified': True}}
    if success:
        del doc['error_code']
    return doc


class Relocated(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(os.path.realpath(self.tmp.name))
        self.root, self.bin, self.log, self.journals = base / 'root', base / 'bin', base / 'calls', base / 'journals'
        self.journals.mkdir()
        self.write(self.at('/etc/hostname'), 'agents-cloud-m0-02\n')
        self.write(self.at('/sys/class/dmi/id/product_uuid'), LAB02_UUID.upper() + '\n')
        self.write(self.at('/proc/sys/kernel/random/boot_id'), LAB02_BOOT + '\n')
        for name, text in FAKES.items():
            self.write(self.bin / name, text, 0o755)
        self.ws = self.at('/var/lib/agents-cloud/m5-desktop-runtime/workspace')
        self.lane = self.ws / 'qualification' / 'operations'
        self.lane.mkdir(parents=True)
        self.write(self.at('/etc/agents-cloud-services/smoke-profile.json'),
                   json.dumps({'version': 1, 'workspace': str(self.ws), 'uid': 61010, 'restricted_network': True, 'note': SECRET}))
        self.units = {UNIT: NODE_FAILED_UNIT, HELPER_UNIT: {'Id': HELPER_UNIT, 'ActiveState': 'active', 'SubState': 'running', 'MainPID': '232318'}}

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

    def journal(self, unit, text):
        self.write(self.journals / unit, text)

    def send(self, values=None, **env):
        values = {'SINCE': SINCE, 'UNTIL': UNTIL} if values is None else values
        text = PATH_RE.sub(lambda m: str(self.root) + m.group(0), PAYLOAD.read_text())
        header = ''.join('%s=%s\n' % (k, shlex.quote(v)) for k, v in values.items())
        full = {'PATH': '%s:/usr/bin:/bin:/usr/sbin:/sbin' % self.bin, 'HOME': str(self.root), 'LC_ALL': 'C',
                'FAKE_LOG': str(self.log), 'FAKE_UNITS': json.dumps(self.units), 'FAKE_JOURNAL_DIR': str(self.journals)}
        full.update(env)
        return subprocess.run([BASH, '-c', header + text], capture_output=True, text=True, timeout=120, env=full)

    def calls(self):
        return self.log.read_text() if self.log.exists() else ''

    def assert_refused(self, result, text):
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertEqual(result.stdout, 'refused: %s\n' % text)


class HostChecks(Relocated):
    def test_root_hostname_and_uuid_refuse_before_any_read(self):
        self.assert_refused(self.send(FAKE_UID='1000'), 'run as root')
        self.write(self.at('/etc/hostname'), 'agents-cloud-m0-01\n')
        self.assert_refused(self.send(), 'not lab02 (hostname)')
        self.write(self.at('/etc/hostname'), 'agents-cloud-m0-02\n')
        self.write(self.at('/sys/class/dmi/id/product_uuid'), '00000000-0000-0000-0000-000000000000\n')
        self.assert_refused(self.send(), 'not lab02 (SMBIOS UUID)')
        self.assertEqual(self.calls(), '')


class Observation(Relocated):
    def test_crash_loop_units_window_and_summary(self):
        self.journal(UNIT, crash_loop())
        result = self.send()
        out = result.stdout
        self.assertEqual(result.returncode, 0, out + result.stderr)
        lines = out.splitlines()
        self.assertRegex(lines[0], r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$')
        self.assertEqual(lines[1], 'boot_id=' + LAB02_BOOT)
        self.assertEqual(lines[2], 'window since=%s until=%s since_epoch=%d until_epoch=%d' % (SINCE, UNTIL, epoch(SINCE), epoch(UNTIL)))
        # every journal read is this boot's window, UTC, quiet, no pager, one -u unit or -k
        reads = [c for c in self.calls().splitlines() if c.startswith('journalctl')]
        window = '-b --utc --since @%d --until @%d -o short-iso-precise --no-pager -q' % (epoch(SINCE), epoch(UNTIL))
        self.assertEqual(reads, ['journalctl -u %s %s' % (u, window) for u in (UNIT, HELPER_UNIT, CP_UNIT)] + ['journalctl -k ' + window])
        shows = [c for c in self.calls().splitlines() if c.startswith('systemctl')]
        self.assertEqual([c.split()[-1] for c in shows], [UNIT, HELPER_UNIT, CP_UNIT, 'agents-cloud-network.service'])
        self.assertTrue(all(c.startswith('systemctl show -p Id,LoadState,') for c in shows))
        unit = [l for l in lines if l.startswith('unit=%s ' % UNIT)]
        self.assertEqual(len(unit), 1)
        for field in ('rc=0', 'ActiveState=failed', 'SubState=failed', 'Result=start-limit-hit', 'ExecMainCode=1', 'ExecMainStatus=1',
                      'NRestarts=6', 'ExecMainStartTimestamp=Mon_2026-11-23_10:13:52_UTC', 'StartLimitBurst=5', 'RestartUSec=10s',
                      'MemoryMax=268435456', 'MemoryPeak=<unprintable>', 'ActiveExitTimestamp=', 'UnitFileState=enabled'):
            self.assertIn(' ' + field, unit[0] + ' ', field)
        self.assertIn('journal unit=%s rc=0 lines=34 unparsed=0' % UNIT, lines)
        self.assertIn('2026-11-23T10:12:54.400000+00:00 node-agent[239980] node agent failed: ' + FAILED, lines)
        summary = [l for l in lines if l.startswith('summary ')]
        def one(prefix):
            found = [l for l in summary if l.startswith(prefix)]
            self.assertEqual(len(found), 1, (prefix, summary))
            return found[0]
        self.assertEqual(one('summary agent_failed '), 'summary agent_failed count=6 first=2026-11-23T10:12:54.400000+00:00 '
                                                       'last=2026-11-23T10:13:53.500000+00:00 value=' + FAILED)
        self.assertRegex(one('summary exit '), r'^summary exit count=6 .* value=exited 1/FAILURE$')
        self.assertRegex(one('summary result count=6'), r"value=exit-code$")
        self.assertRegex(one('summary result count=1'), r"value=start-limit-hit$")
        self.assertRegex(one('summary start_limit '), r'^summary start_limit count=1 ')
        self.assertRegex(one('summary started '), r'^summary started count=5 ')
        self.assertRegex(one('summary heartbeat_accepted '), r'^summary heartbeat_accepted count=2 first=2026-11-23T10:12:14')
        self.assertEqual(len([l for l in summary if l.startswith('summary restart_counter ')]), 6)
        self.assertIn('qualification_line count=6', ' '.join(summary))
        self.assertIn('kernel_matches=0 printed=0 withheld=0', lines)
        self.assertNotIn('===SMOKE-JOURNAL', out)
        self.assertEqual(lines[-1], 'complete=yes')

    def test_secrets_are_redacted_or_withheld(self):
        benign = ['node agent failed: ' + FAILED,
                  'helper_call operation_id=%s call=smoke outcome=error duration_ms=9871' % CHALLENGE,
                  'exe=/opt/agents-cloud-services/releases/%s/node-agent node=%s boot=%s' % (HELPER, NODE_ID, LAB02_BOOT),
                  'Post "https://10.20.0.1:18443/v1/nodes/heartbeat": context deadline exceeded',
                  'qualification_provenance_unavailable for generation ' + GENERATION]
        planted = [
            ('-----BEGIN PRIVATE KEY-----', None),
            ('MIIEvQIBADANBgkqhkiG9w0BAQEFAASC' + SECRET, 'whole'),
            ('Authorization: Bearer abc.' + SECRET, None),
            ('request header bearer ' + SECRET, None),
            ('token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIx.' + SECRET, None),
            ('dial postgres://agents:%s@127.0.0.1:5432/ac_m5?sslmode=disable failed' % SECRET, 'redacted'),
            ('fetch https://example.com/x?token=%s&a=1 failed' % SECRET, 'redacted'),
            ('bootstrap token=%s accepted' % SECRET, 'redacted'),
            ('config {"database_password":"%s","x":1}' % SECRET, 'redacted'),
            ('session_key: %s' % SECRET, 'redacted'),
            ('api-key=%s' % SECRET, 'redacted'),
            ('Cookie: sid=' + SECRET, None),
            ('signature %s' % ('0123456789abcdef' * 8), 'opaque'),
            ('blob aGVsbG8gd29ybGQgdGhpcyBpcyBhIHNlY3JldCBrZXk9PQ end', 'opaque'),
            ('raw k3jx9q2m7vwl0p8z5t1y4r6n3c8b2h7d9f0g end', 'opaque'),
            ('short Zm9vYmFyYmF6cXV4MTIzNDU2 and dGhpcy9pcy9hL3Rlc3QvS2V5MDE= end', 'opaque'),
            ('password=;hunter2' + SECRET, None),
        ]
        text = ''.join(jline('2026-11-23T10:12:%02d.000000+00:00' % i, 'node-agent[1]', m) for i, m in enumerate(benign))
        text += ''.join(jline('2026-11-23T10:13:%02d.000000+00:00' % i, 'node-agent[1]', m) for i, (m, _) in enumerate(planted))
        text += '2026-11-23T10:14:00.000000+00:00 agents-cloud-m0-02 node-agent[1]: tab\there \x1b[31mred\x07 bell \xc3\xa9\n'
        text += '    continuation password=%s\n' % SECRET
        self.journal(UNIT, text)
        out = self.send().stdout
        self.assertNotIn(SECRET, out)
        self.assertNotIn('aGVsbG8gd29ybGQgdGhpcyBpcyBhIHNlY3JldCBrZXk9PQ', out)
        self.assertNotIn('k3jx9q2m7vwl0p8z5t1y4r6n3c8b2h7d9f0g', out)
        self.assertNotIn('Zm9vYmFyYmF6cXV4MTIzNDU2', out)
        self.assertNotIn('S2V5MDE', out)
        self.assertNotIn('hunter2', out)
        self.assertIn('short <opaque> and <opaque> end', out)
        self.assertNotIn('0123456789abcdef' * 8, out)
        self.assertNotIn('BEGIN', out)
        for m in benign:
            self.assertIn(m, out)
        self.assertIn('dial postgres://<userinfo>@127.0.0.1:5432/ac_m5?<query> failed', out)
        self.assertIn('fetch https://example.com/x?<query> failed', out)
        self.assertIn('bootstrap token=<redacted> accepted', out)
        self.assertIn('blob <opaque> end', out)
        self.assertIn('raw <opaque> end', out)
        self.assertIn('signature <opaque>', out)
        self.assertIn('tab    here ?[31mred? bell ??', out)
        self.assertIn('~     continuation password=<redacted>', out)
        self.assertIn('password=<redacted>', out)
        withheld = re.search(r'journal_end unit=%s printed=\d+ withheld=(\d+)' % UNIT, out)
        self.assertEqual(int(withheld.group(1)), 5, out)
        self.assertEqual(out.splitlines()[-1], 'complete=yes')

    def test_adversarial_secrets(self):
        """Quoted and multi-word values, separators after a key, userinfo holding @ or /, scheme-less
        userinfo, spaced credential words, short JWTs and multi-line PEM bodies."""
        planted = [
            ('conn postgres://agents:p@ss%s@127.0.0.1/db failed' % SECRET, 'conn postgres://<userinfo>@127.0.0.1/db failed'),
            ('conn postgres://agents:pa/ss%s@127.0.0.1/db failed' % SECRET, 'conn postgres://<userinfo>@127.0.0.1/db failed'),
            ('dial agents:%s@tcp(127.0.0.1:5432)/db' % SECRET, 'dial <userinfo>@tcp(127.0.0.1:5432)/db'),
            ('url=//user:%s@host/x' % SECRET, 'url=//<userinfo>@host/x'),
            ('config password="my %s pass" next' % SECRET, 'config password=<redacted> next'),
            ('config {"password": "a \\"b\\" %s", "x": 1}' % SECRET, 'config {"password": <redacted>, "x": 1}'),
            ("config password='a %s'" % SECRET, 'config password=<redacted>'),
            ('config password=abc,%s;x' % SECRET, 'config password=<redacted>'),
            ('config pass=%s' % SECRET, 'config pass=<redacted>'),
            ('config token\x00=%s' % SECRET, 'config token?=<redacted>'),
            ('login with password %s' % SECRET, None),
            ('flags --token %s' % SECRET, None),
            ('the secret %s' % SECRET, None),
            ('credentials %s' % SECRET, None),
            ('tls: private key %s' % SECRET, None),
            ('login with password hunt3r', None),
            ('api key AbcDefGhi', None),
            ('jwt eyJhbGci.eyJzdWIi.%s' % SECRET, None),
            ('MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7%s' % SECRET, '<opaque>'),
        ]
        benign = ['credential changed during open', 'credential must be immutable regular file', 'Linux peer credentials required',
                  'bootstrap token accepted', 'token ab1 kept', 'node agent failed: control-plane request failed']
        text = ''.join(jline('2026-11-23T10:12:%02d.000000+00:00' % i, 'node-agent[1]', m) for i, m in enumerate(benign))
        text += ''.join(jline('2026-11-23T10:13:%02d.000000+00:00' % i, 'node-agent[1]', m) for i, (m, _) in enumerate(planted))
        self.journal(UNIT, text)
        out = self.send().stdout
        self.assertNotIn(SECRET, out)
        self.assertNotIn('my ', out)
        self.assertNotIn('hunt3r', out)
        self.assertNotIn('AbcDefGhi', out)
        for m in benign:
            self.assertIn('node-agent[1] ' + m + '\n', out)
        for m, shown in planted:
            if shown is not None:
                self.assertIn('node-agent[1] ' + shown + '\n', out)
        withheld = re.search(r'journal_end unit=%s printed=\d+ withheld=(\d+)' % UNIT, out)
        self.assertEqual(int(withheld.group(1)), len([1 for _, shown in planted if shown is None]), out)

    def test_secret_fuzz(self):
        rng = random.Random(11)
        alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'
        keys = ['token', 'access_token', 'Secret', 'password', 'passwd', 'pwd', 'credential', 'apiKey', 'private_key', 'key', 'auth',
                'authToken', 'cookie', 'session', 'signature', 'ticket', 'dsn', 'BOOTSTRAP_TOKEN']
        forms = ['%s=%s', '%s: %s', '"%s":"%s"', "%s = %s", '%s=%s;', '{"%s": "%s"}']
        secrets, lines = [], []
        for i in range(300):
            secret = ''.join(rng.choice(alphabet) for _ in range(rng.randrange(12, 40))) + 'Q7z'
            secrets.append(secret)
            kind = rng.randrange(4)
            if kind == 0:
                body = rng.choice(forms) % (rng.choice(keys), secret)
            elif kind == 1:
                body = 'https://u%d:%s@host%d.example/p' % (i, secret, i)
            elif kind == 2:
                body = 'https://host%d.example/p?x=%s' % (i, secret)
            else:
                body = ''.join(rng.choice(alphabet) for _ in range(rng.randrange(20, 30))) + secret + 'A1b' * 4
            pre = rng.choice(['node agent failed: ', 'helper: ', '', 'Post "x": '])
            lines.append(jline('2026-11-23T10:1%d:%02d.%06d+00:00' % (rng.randrange(10), rng.randrange(60), i), 'node-agent[1]',
                               pre + body + rng.choice(['', ' end', ', retrying'])))
        self.journal(UNIT, ''.join(lines))
        self.journal(HELPER_UNIT, ''.join(lines[:150]))
        out = self.send().stdout
        for secret in secrets:
            self.assertNotIn(secret, out)
            self.assertNotIn(secret[:20], out)
        self.assertEqual(out.splitlines()[-1], 'complete=yes')

    def test_lines_and_output_are_bounded(self):
        long = 'x ' * 400
        text = ''.join(jline('2026-11-23T10:1%d:%02d.%06d+00:00' % (i // 6000, i // 100 % 60, i), 'node-agent[1]', 'line %d %s' % (i, long))
                       for i in range(1000))
        self.journal(UNIT, text)
        self.journal(HELPER_UNIT, text)
        self.journal(CP_UNIT, text)
        self.journal('kernel', ''.join(jline('2026-11-23T10:12:%02d.000000+00:00' % (i % 60), 'kernel', 'Out of memory: Killed process %d (node-agent)' % i)
                                       for i in range(100)) + jline('2026-11-23T10:12:00.000000+00:00', 'kernel', 'eth0: link up'))
        out = self.send().stdout
        lines = out.splitlines()
        node = lines[lines.index('===JOURNAL unit=%s' % UNIT):lines.index('===SUMMARY unit=%s groups=0' % UNIT)]
        printed = [l for l in node if l.startswith('2026-')]
        self.assertEqual(len(printed), 400)
        self.assertIn('lines_skipped=600', node)
        self.assertTrue(printed[0].startswith('2026-11-23T10:10:00.000000+00:00 node-agent[1] line 0 '))
        self.assertIn(' line 999 ', printed[-1])
        self.assertNotIn(' line 300 ', '\n'.join(printed))
        self.assertIn(' line 900 ', '\n'.join(printed))
        self.assertTrue(all(len(l.split(' ', 2)[2]) <= 400 + len('...(+410)') for l in printed))
        self.assertTrue(printed[0].endswith('...(+%d)' % (len('line 0 ' + long) - 400)), printed[0][-20:])
        self.assertIn('journal_end unit=%s printed=200 withheld=0' % HELPER_UNIT, lines)
        self.assertIn('journal_end unit=%s printed=80 withheld=0' % CP_UNIT, lines)
        self.assertIn('kernel_matches=100 printed=40 withheld=0', lines)
        kernel = lines[lines.index('===KERNEL'):]
        self.assertEqual(len([l for l in kernel if ' kernel Out of memory: Killed process ' in l]), 40)
        self.assertNotIn('link up', out)
        self.assertLessEqual(len(lines), 1501)
        self.assertTrue(all(len(l) <= 600 for l in lines))
        self.assertEqual(lines[-1], 'complete=yes')

    def test_oom_panic_and_revocation_are_summarized(self):
        self.journal(UNIT, ''.join(jline('2026-11-23T10:12:%02d.000000+00:00' % i, ident, m) for i, (ident, m) in enumerate([
            ('systemd[1]', UNIT + ': A process of this unit has been killed by the OOM killer.'),
            ('systemd[1]', UNIT + ": Failed with result 'oom-kill'."),
            ('node-agent[5]', 'panic: runtime error: invalid memory address or nil pointer dereference'),
            ('node-agent[5]', 'fatal error: concurrent map writes'),
            ('node-agent[6]', 'node revoked by control plane; stopping'),
            ('node-agent[6]', 'Heartbeat accepted; qualification unavailable or awaiting recovery; continuing lifecycle reconciliation'),
            ('node-agent[6]', 'Control plane unavailable; retrying with bounded backoff'),
            ('node-agent[6]', 'Runtime reconciliation incomplete; retaining durable work for the next iteration: x')])))
        summary = [l for l in self.send().stdout.splitlines() if l.startswith('summary ')]
        names = sorted((l.split()[1], l.split()[2]) for l in summary)
        self.assertEqual(names, [('control_plane_unavailable', 'count=1'), ('heartbeat_qualification_deferred', 'count=1'),
                                 ('oom', 'count=2'), ('panic', 'count=1'), ('panic', 'count=1'), ('qualification_line', 'count=1'),
                                 ('reconciliation_incomplete', 'count=1'), ('result', 'count=1'), ('revoked', 'count=1')])
        self.assertIn('value=runtime error: invalid memory address or nil pointer dereference', '\n'.join(summary))
        self.assertIn('value=oom-kill', '\n'.join(summary))

    def test_summary_groups_are_bounded(self):
        self.journal(UNIT, ''.join(jline('2026-11-23T10:12:%02d.%06d+00:00' % (i % 60, i), 'node-agent[1]', 'node agent failed: error %d' % i)
                                   for i in range(200)))
        lines = self.send().stdout.splitlines()
        self.assertIn('===SUMMARY unit=%s groups=200' % UNIT, lines)
        self.assertEqual(len([l for l in lines if l.startswith('summary agent_failed ')]), 60)

    def test_unparsed_and_failed_reads_are_reported(self):
        self.journal(UNIT, 'not a journal line token=%s\n' % SECRET + jline('bad-time', 'node-agent[1]', 'x'))
        result = self.send(FAKE_JOURNAL_FAIL=HELPER_UNIT, FAKE_SYSTEMCTL_RC='1')
        out = result.stdout
        self.assertNotIn(SECRET, out)
        self.assertIn('journal unit=%s rc=0 lines=2 unparsed=2' % UNIT, out)
        self.assertIn('~ not a journal line token=<redacted>', out)
        self.assertIn('journal unit=%s rc=1 lines=0 unparsed=0' % HELPER_UNIT, out)
        self.assertNotIn('===SUMMARY unit=%s' % HELPER_UNIT, out)
        last = out.splitlines()[-1]
        self.assertTrue(last.startswith('complete=no incomplete=units:%s,' % UNIT), last)
        self.assertIn('journal:unit=%s' % HELPER_UNIT, last)

    def test_exceptions_print_only_their_type(self):
        # A wrapper python3 plants failures whose messages carry the secret: a read error in a
        # section, and an error escaping every section (max, used by the node journal's bound).
        wrapper = ('#!/bin/sh\nshift 2\nexec /usr/bin/python3 -I -c \'import builtins, os, sys\n'
                   'def boom(*a, **k):\n    raise RuntimeError("%s")\n'
                   'def nolist(*a, **k):\n    raise OSError(5, "%s")\n'
                   'real_max = builtins.max\n'
                   'def bounded_max(*a, **k):\n    return boom() if os.environ.get("BREAK") == "max" and a[:1] == (300,) else real_max(*a, **k)\n'
                   'builtins.max = bounded_max\n'
                   'os.listdir = nolist\n'
                   'sys.argv = ["-"] + sys.argv[1:]\n'
                   'exec(compile(sys.stdin.read(), "<stdin>", "exec"), {"__name__": "__main__"})\n\' "$@"\n') % (SECRET, SECRET)
        self.write(self.bin / 'python3', wrapper, 0o755)
        self.journal(UNIT, jline('2026-11-23T10:12:00.000000+00:00', 'node-agent[1]', 'node agent failed: x'))
        out = self.send({'SINCE': SINCE, 'UNTIL': UNTIL, 'CHALLENGE': CHALLENGE}).stdout
        self.assertNotIn(SECRET, out)
        self.assertIn('dir lane unreadable OSError', out)
        self.assertEqual(out.splitlines()[-1], 'complete=no incomplete=dir:lane')
        out = self.send(BREAK='max').stdout
        self.assertNotIn(SECRET, out)
        self.assertIn('observer_error RuntimeError', out)
        self.assertEqual(out.splitlines()[-1], 'complete=no incomplete=observer')


TIMING_CK, TIMING_OP = '85953374cbc838f3298516bfaba61ff1', '8f6031a36244d5309715b25455eb6fdf'
TIMING_STAGES = ('dispatch', 'lock_wait', 'admission', 'capture_prepare', 'pause', 'snapshot_create', 'capture_copy', 'publish',
                 'source_exit', 'receipt')
COMPLETED = dict(dispatch=3, lock_wait=0, admission=1, capture_prepare=12, pause=4, snapshot_create=11834, capture_copy=402, publish=9,
                 source_exit=211, receipt=2)


def timing_event(outcome='completed', stage='receipt', budget=29874, total=12478, stages=None, **extra):
    """One helper checkpoint_suspend_timing line as REV_S5 logs it: log.Printf's prefix, then json.Marshal of
    logCheckpointSuspendTiming's struct (field order kept, stages_ms keys sorted, grant_budget_ms omitted without a deadline)."""
    doc = dict(version=1, event='checkpoint_suspend_timing', checkpoint_id=TIMING_CK, operation_id=TIMING_OP, command_sha256='5e' * 32,
               outcome=outcome, stage=stage)
    if budget is not None:
        doc['grant_budget_ms'] = budget
    stages = COMPLETED if stages is None else stages
    doc.update(total_ms=total, stages_ms=dict(sorted(stages.items())) if isinstance(stages, dict) else stages)
    doc.update(extra)
    return '2026/11/23 10:12:30 ' + json.dumps(doc, separators=(',', ':'))


def timing_fields(outcome='completed', stage='receipt', budget='29874', total='12478', stages=None, unlisted=0):
    stages = COMPLETED if stages is None else stages
    shown = ','.join('%s:%s' % (k, stages[k]) for k in TIMING_STAGES if k in stages)
    return ('suspend_timing checkpoint_id=%s operation_id=%s outcome=%s stage=%s grant_budget_ms=%s total_ms=%s stages_ms=%s unlisted_stages=%d'
            % (TIMING_CK, TIMING_OP, outcome, stage, budget, total, shown, unlisted))


class SuspendTiming(Relocated):
    """N8 of the G12 REV_S5 delta: the timing line is longer than LINE_MAX, so its fields follow it whole."""

    def helper_section(self, out):
        lines = out.splitlines()
        return lines[lines.index('===JOURNAL unit=%s' % HELPER_UNIT) + 2:lines.index(next(l for l in lines if l.startswith('journal_end unit=%s ' % HELPER_UNIT)))]

    def test_a_cut_timing_line_is_followed_by_its_fields_whole(self):
        failed_stages = dict(dispatch=2, lock_wait=0, admission=1, capture_prepare=10, pause=3, snapshot_create=9981)
        events = [timing_event(), timing_event('failed', 'snapshot_create', 29900, 9997, failed_stages), timing_event(budget=None)]
        self.journal(HELPER_UNIT, ''.join(jline('2026-11-23T10:12:3%d.000000+00:00' % i, 'agents-cloud-helper[5890]', e) for i, e in enumerate(events)))
        out = self.send().stdout
        section = self.helper_section(out)
        self.assertEqual(len(section), 6, section)
        for i, e in enumerate(events):
            # The journal line itself is exactly as before: redacted and cut at 400, snapshot_create lost.
            self.assertGreater(len(e), 440)
            cut = e[:400] + '...(+%d)' % (len(e) - 400)
            self.assertEqual(section[2 * i], '2026-11-23T10:12:3%d.000000+00:00 agents-cloud-helper[5890] %s' % (i, cut))
            self.assertNotIn('snapshot_create":', section[2 * i])
        self.assertEqual(section[1], timing_fields())
        self.assertEqual(section[3], timing_fields('failed', 'snapshot_create', '29900', '9997', failed_stages))
        self.assertEqual(section[5], timing_fields(budget='absent'))
        self.assertIn('snapshot_create:11834,', section[1])
        self.assertIn('journal_end unit=%s printed=3 withheld=0' % HELPER_UNIT, out)
        self.assertNotIn('5e' * 32, '\n'.join(section[1::2]))
        self.assertEqual(out.splitlines()[-1], 'complete=yes')

    def test_only_the_helper_unit_and_only_this_event(self):
        line = jline('2026-11-23T10:12:30.000000+00:00', 'agents-cloud-helper[5890]', timing_event())
        self.journal(UNIT, line)
        self.journal(CP_UNIT, line)
        other = timing_event().replace('checkpoint_suspend_timing', 'checkpoint_suspend_failure')
        self.journal(HELPER_UNIT, ''.join(jline('2026-11-23T10:12:3%d.000000+00:00' % i, 'agents-cloud-helper[5890]', m) for i, m in enumerate(
            [other, 'x ' + timing_event(), timing_event() + ' x', timing_event()[20:].replace('"version":1', '"version":2'),
             '2026/11/23 10:12:30  ' + timing_event()[20:]])))
        self.journal('kernel', jline('2026-11-23T10:12:30.000000+00:00', 'kernel', 'node-agent ' + timing_event()))
        out = self.send().stdout
        self.assertNotIn('suspend_timing ', out)
        self.assertIn('journal_end unit=%s printed=5 withheld=0' % HELPER_UNIT, out)
        # The bare JSON (no log prefix) and an unparsed journal line: only a parsed line of this unit counts.
        self.journal(HELPER_UNIT, jline('2026-11-23T10:12:30.000000+00:00', 'agents-cloud-helper[5890]', timing_event()[20:]) + timing_event() + '\n')
        section = self.helper_section(self.send().stdout)
        self.assertEqual(section[1], timing_fields())
        self.assertEqual(section[2:], ['~ ' + timing_event()[:400] + '...(+%d)' % (len(timing_event()) - 400)])

    def test_values_outside_their_forms(self):
        cases = [
            (timing_event('done', 'Stage ' + SECRET, -1, True, dict(COMPLETED, snapshot_create='9', pause=3600001)),
             timing_fields('<unlisted>', '<unlisted>', 'invalid', 'invalid', dict(COMPLETED, snapshot_create='invalid', pause='invalid'))),
            (timing_event(stages=dict(COMPLETED, **{'token_' + SECRET: 1, 'x': 2}), checkpoint_id=SECRET.lower() + 'a' * 13,
                          operation_id=TIMING_OP.upper()),
             timing_fields(unlisted=2).replace(TIMING_CK, 'invalid').replace(TIMING_OP, 'invalid')),
            (timing_event(total=3600000, stages={}), timing_fields(total='3600000', stages={}).replace('stages_ms=', 'stages_ms=none')),
            (timing_event(stages=[1]), timing_fields(stages={}).replace('stages_ms=', 'stages_ms=invalid')),
            (timing_event(budget=1.5, outcome=None, stage=['receipt'], checkpoint_id=None, operation_id=''),
             timing_fields('<unlisted>', '<unlisted>', 'invalid').replace(TIMING_CK, 'null').replace(TIMING_OP, 'empty')),
            ('2026/11/23 10:12:30 {"version":1,"event":"checkpoint_suspend_timing","stages_ms":{"snapshot_create":1}',
             'suspend_timing invalid'),
            ('{"version":1,"event":"checkpoint_suspend_timing","note":"x"}',
             'suspend_timing checkpoint_id=absent operation_id=absent outcome=absent stage=absent grant_budget_ms=absent '
             'total_ms=absent stages_ms=absent unlisted_stages=0'),
        ]
        self.journal(HELPER_UNIT, ''.join(jline('2026-11-23T10:12:%02d.000000+00:00' % i, 'agents-cloud-helper[5890]', m)
                                          for i, (m, _) in enumerate(cases)))
        out = self.send().stdout
        section = self.helper_section(out)
        self.assertEqual(section[1::2], [want for _, want in cases])
        self.assertNotIn(SECRET.lower()[:6], '\n'.join(section[1::2]).lower())
        self.assertEqual(out.splitlines()[-1], 'complete=yes')

    def test_a_withheld_line_prints_no_fields(self):
        for planted in ('Bearer ' + SECRET, 'token ' + SECRET + '7', '-----BEGIN', 'eyJhbGciOi.' + SECRET):
            self.journal(HELPER_UNIT, jline('2026-11-23T10:12:30.000000+00:00', 'agents-cloud-helper[5890]',
                                            timing_event(stages=dict(COMPLETED, **{planted: 1}))))
            out = self.send().stdout
            self.assertIn('2026-11-23T10:12:30.000000+00:00 agents-cloud-helper[5890] <withheld>', out, planted)
            self.assertNotIn('suspend_timing ', out, planted)
            self.assertIn('journal_end unit=%s printed=1 withheld=1' % HELPER_UNIT, out, planted)

    def test_the_skipped_middle_stays_skipped_and_output_stays_bounded(self):
        stamp = lambda i: '2026-11-23T10:1%d:%02d.%06d+00:00' % (i // 6000, i // 100 % 60, i)
        self.journal(HELPER_UNIT, ''.join(jline(stamp(i), 'agents-cloud-helper[5890]', timing_event(total=i)) for i in range(1000)))
        biggest = {k: 3600000 for k in TIMING_STAGES}
        self.journal(UNIT, ''.join(jline(stamp(i), 'node-agent[1]', 'line %d %s' % (i, 'x ' * 400)) for i in range(1000)))
        self.journal(CP_UNIT, ''.join(jline(stamp(i), 'cp[1]', 'line %d %s' % (i, 'x ' * 400)) for i in range(1000)))
        out = self.send({'SINCE': SINCE, 'UNTIL': UNTIL, 'CHALLENGE': CHALLENGE}).stdout
        lines = out.splitlines()
        fields = [l for l in lines if l.startswith('suspend_timing ')]
        self.assertEqual(fields, [timing_fields(total=str(i)) for i in list(range(150)) + list(range(950, 1000))])
        self.assertIn('lines_skipped=800', lines)
        self.assertIn('journal_end unit=%s printed=200 withheld=0' % HELPER_UNIT, lines)
        self.assertLessEqual(len(lines), 1501)
        self.assertTrue(all(len(l) <= 600 for l in lines))
        self.assertEqual(lines[-1], 'complete=yes')
        self.journal(HELPER_UNIT, jline(stamp(0), 'agents-cloud-helper[5890]', timing_event('replayed', 'capture_prepare', 3600000, 3600000, biggest)))
        widest = [l for l in self.send().stdout.splitlines() if l.startswith('suspend_timing ')]
        self.assertEqual(widest, [timing_fields('replayed', 'capture_prepare', '3600000', '3600000', biggest)])
        self.assertLessEqual(len(widest[0]), 420)


class SmokeJournal(Relocated):
    def values(self):
        return {'SINCE': SINCE, 'UNTIL': UNTIL, 'CHALLENGE': CHALLENGE}

    def section(self, out):
        return out[out.index('===SMOKE-JOURNAL'):]

    def test_failed_receipt_fields(self):
        self.write(self.lane / (CHALLENGE + '.intent.json'), json.dumps({'generation_sha256': GENERATION, 'operation_id': CHALLENGE,
                                                                           'profile_sha256': 'cd' * 32, 'started_at': '2026-11-23T10:12:45.1Z'}))
        self.write(self.lane / (CHALLENGE + '.receipt.json'), json.dumps(receipt()))
        self.write(self.lane / ('ab' * 16 + '.receipt.json'), json.dumps(receipt(True, '')))
        out = self.send(self.values()).stdout
        s = self.section(out)
        self.assertNotIn(SECRET, out)
        self.assertIn('workspace=%s' % self.ws, s)
        self.assertIn('dir lane entries=3 matching=2', s)
        self.assertIn('dir legacy absent', s)
        self.assertIn('entry lane %s.intent.json uid=%d mode=600 size=' % (CHALLENGE, os.getuid()), s)
        self.assertIn('intent operation=%s started_at=2026-11-23T10:12:45.1Z generation_sha256=%s profile_sha256=%s' % (CHALLENGE, GENERATION, 'cd' * 32), s)
        self.assertIn('receipt operation=%s version=2 scope=linux_smoke_only ready=no success=no error_code=smoke_failed '
                      'started_at=2026-11-23T10:12:45.1Z completed_at=2026-11-23T10:12:54.8Z' % CHALLENGE, s)
        self.assertIn('receipt generation_sha256=%s profile_sha256=%s host_generation=present architecture=amd64 '
                      'preflight_policy_sha256=%s helper_sha256=%s' % (GENERATION, 'cd' * 32, GENERATION, HELPER), s)
        self.assertIn('evidence vm_state=Running guest_ready=yes guest_boot_id=0f0e0d0c-0b0a-4908-8706-050403020100 block_probe_verified=yes '
                      'cleanup_verified=yes cgroup_verified=yes network_namespace_verified=yes chroot_verified=yes runtime_uid=61010 seccomp_mode=2', s)
        self.assertIn('evidence cgroup_limits memory.max=1073741824 cpu.max=100000_100000 pids.max=512', s)
        self.assertIn('evidence storage mode=xfs_reflink_v1 probe_bytes=1048576 clone_verified=yes', s)
        self.assertIn('evidence network mode=restricted_ipv4_egress failed_stage=http-allow dns=yes http=no tcp_443=yes', s)
        self.assertIn('evidence network_counters host_drops=0 private_drops=0 count=3', s)
        self.assertEqual(s.count('receipt operation='), 1)
        self.assertEqual(out.splitlines()[-1], 'complete=yes')

    def test_values_outside_their_forms_print_as_invalid(self):
        doc = receipt()
        doc.update(success='yes', error_code='Smoke Failed ' + SECRET, started_at=SECRET, generation_sha256=SECRET)
        doc['evidence'].update(vm_state='Run ning', runtime_uid=True, guest_boot_id=SECRET)
        doc['evidence']['network'].update(failed_stage='http allow ' + SECRET)
        doc['evidence']['storage'] = 'x'
        self.write(self.lane / (CHALLENGE + '.receipt.json'), json.dumps(doc))
        s = self.section(self.send(self.values()).stdout)
        self.assertNotIn(SECRET, s)
        for field in ('success=invalid', 'error_code=invalid', 'started_at=invalid', 'generation_sha256=invalid', 'vm_state=invalid',
                      'runtime_uid=invalid', 'guest_boot_id=invalid', 'failed_stage=invalid', 'evidence storage=invalid'):
            self.assertIn(field, s)

    def test_unsafe_records_are_not_read(self):
        target = self.write(self.root / 'elsewhere.json', json.dumps(receipt()))
        os.symlink(str(target), str(self.lane / (CHALLENGE + '.receipt.json')))
        self.write(self.lane / (CHALLENGE + '.intent.json'), 'x' * 70000)
        out = self.send(self.values()).stdout
        s = self.section(out)
        self.assertIn('receipt lane unreadable OSError', s)
        self.assertIn('intent lane unreadable ValueError', s)
        self.assertNotIn('receipt operation=', s)
        self.assertTrue(out.splitlines()[-1].startswith('complete=no incomplete=intent:lane,receipt:lane'))

    def test_legacy_directory_and_no_records(self):
        legacy = self.ws / 'operations'
        legacy.mkdir()
        self.write(legacy / (CHALLENGE + '.receipt.json'), json.dumps(receipt(True, '')))
        out = self.send(self.values()).stdout
        s = self.section(out)
        self.assertIn('dir lane entries=0 matching=0', s)
        self.assertIn('dir legacy entries=1 matching=1', s)
        self.assertIn('receipt legacy uid=', s)
        self.assertIn('success=yes error_code=absent', s)
        self.assertIn('failed_stage=none', s)
        self.assertEqual(out.splitlines()[-1], 'complete=yes')

    def test_workspace_must_be_a_clean_absolute_path(self):
        profile = self.at('/etc/agents-cloud-services/smoke-profile.json')
        for ws in ('relative/ws', str(self.ws) + '/../x', '/a//b', '/a/./b', 7, None, '/a b', '/' + 'x' * 65):
            self.write(profile, json.dumps({'workspace': ws}))
            out = self.send(self.values()).stdout
            self.assertIn('workspace=invalid', out, ws)
            self.assertNotIn('dir lane', out, ws)
            self.assertEqual(out.splitlines()[-1], 'complete=no incomplete=workspace', ws)
        os.unlink(str(profile))
        out = self.send(self.values()).stdout
        self.assertIn('smoke_profile unreadable FileNotFoundError', out)
        self.assertEqual(out.splitlines()[-1], 'complete=no incomplete=smoke_profile')

    def test_a_lane_path_that_is_not_a_directory(self):
        os.rmdir(str(self.lane))
        os.symlink(str(self.root), str(self.lane))
        out = self.send(self.values()).stdout
        self.assertIn('dir lane not_a_directory', out)
        self.assertTrue(out.splitlines()[-1].startswith('complete=no incomplete=dir:lane'))


if __name__ == '__main__':
    unittest.main()
