"""Tests for the lab02 payload scripts/lab/m5_lab02/node-unit-restart.sh (M-B attempt-2 route 2).

Run from the repository root under the Mac interpreters (/bin/bash 3.2,
/usr/bin/python3 3.9):
  /usr/bin/python3 -B -m unittest discover -s scripts/lab -p test_m5_lab02_node_unit_restart.py

The payload needs root on lab02. These tests check its text (the only unit is
the node unit, the only actions are one `systemctl reset-failed` and one
`systemctl start`, never in the observation loop, no other unit, no revoke, no
node agent or qualification-recover; values and host checked before anything
runs; the redaction block is node-journal.sh's byte for byte), that a missing
or malformed BOOT_ID, a wrong host or another boot is refused before anything
runs, and then run it past the host check on a relocated temporary root with
fakes for id, systemctl (a small unit state machine) and journalctl: the
refusal of every state other than failed/failed with no action, the stop
without a start when the reset fails or leaves another state, the R3 gate met,
lost (a new failure, an exit, a revocation, a restart) and timed out, the
redaction of planted secrets (node-journal's planted lines, fixed and fuzzed),
the output bounds and failed reads. The pin rows of the runbook section are
checked by test_m5_node_unit_restart_pins.py, a separate file, so filling them
changes neither pinned file.

Review of #603: the node unit Requires= the helper, so a start would start a
stopped helper; the payload reads the helper (show only) and refuses unless it
is active/running, reads it again at the end, and the verdict needs the same
helper MainPID and InvocationID. The fake systemctl keeps a state per unit.
"""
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
PAYLOAD = LAB / 'm5_lab02' / 'node-unit-restart.sh'
JOURNAL_PAYLOAD = LAB / 'm5_lab02' / 'node-journal.sh'
BASH = '/bin/bash'
LAB02_UUID = 'cb9d447f-5fc1-4e42-9358-4db0d7925d83'
LAB02_BOOT = 'd7a1d856-0f6c-4926-9782-064907e41b68'
PATH_RE = re.compile(r'(?<![\w.$/-])/(?:etc|opt|var|sys|proc|run)(?=/)')
SECRET = 'SECRET-MATERIAL-9c4d'
UNIT = 'agents-cloud-node.service'
HELPER = 'agents-cloud-helper.service'
DEFERRED = 'Heartbeat accepted; qualification unavailable or awaiting recovery; continuing lifecycle reconciliation'
FAILED = 'qualification smoke failed; retained receipt requires recovery'
REDACTION = '# ---------- redaction ----------\n'
BAD_BOOT = ['', 'x', LAB02_BOOT.upper(), LAB02_BOOT[:-1], LAB02_BOOT + '0', LAB02_BOOT.replace('-', ''), LAB02_BOOT + '\nx',
            "%s'; id" % LAB02_BOOT, ' ' + LAB02_BOOT, LAB02_BOOT.replace('d', 'g', 1), '{%s}' % LAB02_BOOT]

FAILED_STATE = {'Id': UNIT, 'LoadState': 'loaded', 'ActiveState': 'failed', 'SubState': 'failed', 'Result': 'exit-code',
                'ExecMainCode': '1', 'ExecMainStatus': '1', 'ExecMainPID': '241956', 'MainPID': '0', 'NRestarts': '6',
                'ExecMainStartTimestamp': 'Mon 2026-11-23 10:13:52 UTC', 'ExecMainExitTimestamp': 'Mon 2026-11-23 10:13:53 UTC',
                'InvocationID': 'a' * 32, 'NeedDaemonReload': 'no'}
RESET_STATE = dict(FAILED_STATE, ActiveState='inactive', SubState='dead', Result='success', NRestarts='0')
RUNNING_STATE = dict(RESET_STATE, ActiveState='active', SubState='running', ExecMainPID='250001', MainPID='250001',
                     ExecMainCode='0', ExecMainStatus='0', ExecMainStartTimestamp='Mon 2026-11-23 16:00:01 UTC')
HELPER_STATE = {'Id': HELPER, 'LoadState': 'loaded', 'ActiveState': 'active', 'SubState': 'running', 'Result': 'success',
                'MainPID': '232318', 'NRestarts': '0', 'InvocationID': 'b' * 32}
HELPER_PROPS = 'Id,LoadState,ActiveState,SubState,Result,MainPID,NRestarts,InvocationID'


def payload_text():
    return PAYLOAD.read_text()


def python_body():
    text = payload_text()
    return text[text.index("<<'PY'"):].split('\n', 1)[1].rsplit('\nPY\n', 1)[0]


def block(text):
    """From the redaction marker to the next section marker."""
    start = text.index(REDACTION)
    return text[start:text.index('\n# ---------- ', start + 1) + 1]


def segments():
    kind, out = 'bash', []
    for n, line in enumerate(payload_text().splitlines(), 1):
        if kind == 'bash':
            out.append(('bash', n, line))
            if "<<'PY'" in line:
                kind = 'py'
        elif line == 'PY':
            kind = 'bash'
        else:
            out.append((kind, n, line))
    return out


def send_plain(values):
    header = ''.join('%s=%s\n' % (k, shlex.quote(v)) for k, v in values.items())
    env = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': tempfile.gettempdir(), 'LC_ALL': 'C'}
    return subprocess.run([BASH, '-c', header + payload_text()], capture_output=True, text=True, timeout=30, env=env)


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

    def test_the_redaction_is_node_journals_block_byte_for_byte(self):
        mine, theirs = block(payload_text()), block(JOURNAL_PAYLOAD.read_text())
        self.assertEqual(mine, theirs)
        self.assertEqual(payload_text().count(REDACTION), 1)
        self.assertEqual(JOURNAL_PAYLOAD.read_text().count(REDACTION), 1)
        self.assertGreater(mine.count('\n'), 50)
        self.assertIn('def redact(text):', mine)
        self.assertIn('\nLINE_MAX = 400\n', python_body())

    def test_only_the_node_unit_and_only_two_actions(self):
        text = payload_text()
        self.assertEqual(sorted(set(re.findall(r'agents-cloud-[a-z0-9-]+\.service', text))), [HELPER, UNIT])
        body = python_body()
        # The helper is named once and only ever read: two show() calls, never act() or journalctl.
        self.assertEqual(body.count('agents-cloud-helper'), 1)
        self.assertEqual(body.count("HELPER = 'agents-cloud-helper.service'"), 1)
        self.assertEqual(re.findall(r'\bHELPER\b(?!_)[^\n]*', body),
                         ["HELPER = 'agents-cloud-helper.service'", 'HELPER, HELPER_PROPS)', 'HELPER, HELPER_PROPS))',
                          'HELPER, HELPER_PROPS)', 'HELPER, HELPER_PROPS))'])
        self.assertEqual(body.count('show(HELPER, HELPER_PROPS)'), 2)
        self.assertEqual(re.findall(r"\bact\('([a-z-]+)'", body), ['reset-failed', 'start'])
        self.assertIn("r = subprocess.run(['systemctl', verb, NODE], ", body)
        self.assertEqual(re.findall(r"subprocess\.run\((\[[^\]]*\]|\w+)", body),
                         ["['systemctl', 'show', '-p', ','.join(props), unit]", "['systemctl', verb, NODE]", 'args'])
        self.assertIn("args = ['journalctl', '-u', NODE, '-b', '--utc', '--since', '@%d' % since, '-o', 'short-iso-precise', "
                      "'--no-pager', '-q']", body)
        self.assertEqual(body.count("NODE = 'agents-cloud-node.service'"), 1)
        loop = body[body.index('    while True:'):body.index("    print('samples=")]
        self.assertNotIn('act(', loop)
        self.assertLess(body.index("act('reset-failed'"), body.index("act('start'"))
        self.assertLess(body.index("act('start'"), body.index('    while True:'))
        self.assertEqual(body.count('while '), 1)
        self.assertNotRegex(body, r'\bfor\b[^\n]*\n[^\n]*\bact\(')

    def test_never_revokes_recovers_or_runs_the_agent(self):
        forbidden = [r'\bvmctl\b', r'node-revoke', r'qualification-recover', r'/node-agent\b', r"'node-agent'", r'\bkill\b',
                     r"'(restart|stop|reload|enable|disable|mask|kill|daemon-reload|try-restart|reload-or-restart|isolate)'",
                     r'\bsystemctl\s+(restart|stop|reload|enable|disable|mask|kill|daemon-reload)', r'\bcurl\b', r'\bssh\b',
                     r'\brm\b', r'\bmv\b', r'\bcp\b', r'\bchmod\b', r'\bchown\b', r'\btee\b', r'\bdd\b', r'\bsed -i',
                     r'O_WRONLY', r'O_RDWR', r'O_CREAT', r"(?<!\.)\bopen\(", r'\.write\(', r'\bos\.', r'\bshutil\.',
                     r'\bsubprocess\.(Popen|call|check_call|check_output)', r'\bsocket\b', r'--(rotate|vacuum|flush|follow)']
        for kind, n, line in segments():
            if line.lstrip().startswith('#') or not line.strip():
                continue
            code = re.sub(r"'[^'\n]*'", "''", line) if kind == 'bash' else line
            for pattern in forbidden:
                self.assertIsNone(re.search(pattern, code), '%d %s: %s' % (n, pattern, line))
        bash = [re.sub(r"'[^'\n]*'", "''", line) for kind, n, line in segments() if kind == 'bash' and not line.lstrip().startswith('#')]
        self.assertFalse([l for l in bash if re.search(r'\b(systemctl|journalctl)\b', l)], bash)
        self.assertNotRegex('\n'.join(bash), r'>(?!&1\b|/dev/null\b)')

    def test_values_then_host_then_boot_then_actions(self):
        text = payload_text()
        body = text[text.index('set -u'):]
        order = ["refuse 'BOOT_ID must be prepended", "[ \"$(id -u)\" = 0 ] || refuse 'run as root'", '= agents-cloud-m0-02 ]',
                 '= %s ]' % LAB02_UUID, '= "$BOOT_ID" ] || refuse', 'date -u', 'python3 -I -']
        at = [body.index(o) for o in order]
        self.assertEqual(at, sorted(at))
        self.assertIn('set -o pipefail\n', body)
        self.assertTrue(body.rstrip().endswith('PY'))
        self.assertIn("2>&1 | cut -c1-600 | awk 'NR<=1500{print} END{if(NR>1500)print \"output_truncated=\"NR-1500}'", body)
        py = python_body()
        # The deadline and sample times are monotonic; the wall clock only gives the journal's --since.
        self.assertEqual(re.findall(r'time\.(time|monotonic)\(\)', py), ['time', 'monotonic', 'monotonic', 'monotonic'])
        self.assertIn('    since = int(time.time()) - 1\n', py)
        self.assertIn('        if time.monotonic() - started >= OBSERVE_S:\n', py)
        for constant in ('OBSERVE_S = 120\n', 'POLL_S = 3\n', 'GATE_SPAN_S = 20\n', 'HEAD, TAIL = 150, 50\n', 'SAMPLES_MAX = 60\n'):
            self.assertEqual(python_body().count(constant), 1, constant)


class Refusals(unittest.TestCase):
    def test_missing_or_malformed_boot_id_refuses_before_anything(self):
        for values in [{}] + [{'BOOT_ID': b} for b in BAD_BOOT]:
            result = send_plain(values)
            self.assertEqual(result.returncode, 2, (values, result.stdout))
            self.assertEqual(result.stdout, 'refused: BOOT_ID must be prepended as the lowercase boot UUID\n', values)

    def test_a_valid_value_reaches_the_host_check(self):
        result = send_plain({'BOOT_ID': LAB02_BOOT})
        self.assertEqual(result.returncode, 2)
        self.assertIn(result.stdout.strip(), ('refused: run as root', 'refused: not lab02 (hostname)'))


# ---------- the payload past the host check, on a relocated root ----------

FAKE_SYSTEMCTL = r"""#!/usr/bin/python3
import json, os, sys
a = sys.argv[1:]
with open(os.environ['FAKE_LOG'], 'a') as f:
    f.write('systemctl ' + ' '.join(a) + '\n')
if a[:1] == ['show'] and a[-1] == 'agents-cloud-helper.service':
    state = json.load(open(os.environ['FAKE_HELPER_STATE']))
    for p in a[a.index('-p') + 1].split(','):
        print('%s=%s' % (p, state.get(p, '')))
    sys.exit(int(os.environ.get('FAKE_HELPER_SHOW_RC', '0')))
if a[-1] != 'agents-cloud-node.service':
    sys.exit('fake systemctl: unexpected ' + ' '.join(a))
path = os.environ['FAKE_STATE']
state = json.load(open(path))
if a[:1] == ['show']:
    if os.environ.get('FAKE_SHOW_FLIP') and state.get('ActiveState') == 'active':
        state['ExecMainPID'] = str(int(state['ExecMainPID']) + 1)
        json.dump(state, open(path, 'w'))
    if state.get('_pids') and state.get('ActiveState') == 'active':
        state['ExecMainPID'] = state['_pids'].pop(0)
        json.dump(state, open(path, 'w'))
    props = a[a.index('-p') + 1].split(',')
    for p in props:
        print('%s=%s' % (p, state.get(p, '')))
    sys.exit(int(os.environ.get('FAKE_SHOW_RC', '0')))
if len(a) == 2 and a[1] == 'agents-cloud-node.service' and a[0] in ('reset-failed', 'start'):
    rc = int(os.environ.get('FAKE_%s_RC' % a[0].upper().replace('-', '_'), '0'))
    nxt = os.environ.get('FAKE_AFTER_' + a[0].upper().replace('-', '_'))
    if nxt:
        json.dump(json.loads(nxt), open(path, 'w'))
    helper = os.environ.get('FAKE_HELPER_AFTER_' + a[0].upper().replace('-', '_'))
    if helper:
        json.dump(json.loads(helper), open(os.environ['FAKE_HELPER_STATE'], 'w'))
    sys.exit(rc)
sys.exit('fake systemctl: unexpected ' + ' '.join(a))
"""

FAKE_JOURNALCTL = r"""#!/usr/bin/python3
import os, sys
a = sys.argv[1:]
with open(os.environ['FAKE_LOG'], 'a') as f:
    f.write('journalctl ' + ' '.join(a) + '\n')
if os.environ.get('FAKE_JOURNAL_FAIL'):
    sys.exit(1)
path = os.environ.get('FAKE_JOURNAL', '/nonexistent')
if os.path.exists(path):
    sys.stdout.buffer.write(open(path, 'rb').read())
"""

FAKES = {'journalctl': FAKE_JOURNALCTL, 'systemctl': FAKE_SYSTEMCTL,
         'id': '#!/bin/sh\n[ "$1" = -u ] && { echo "${FAKE_UID-0}"; exit 0; }\nexec /usr/bin/id "$@"\n'}


def jline(at, ident, message, host='agents-cloud-m0-02'):
    return '%s %s %s: %s\n' % (at, host, ident, message)


def stamp(s):
    return '2026-11-23T16:%02d:%02d.%06d+00:00' % (s // 60, s % 60, 250000)


def recovered(deferred_at=(2, 33)):
    """systemd's lines for the reset and start, then the deferred iterations."""
    lines = [jline(stamp(1), 'systemd[1]', 'Started ' + UNIT + ' - Agents Cloud unprivileged inventory agent.')]
    for t in deferred_at:
        lines += [jline(stamp(t), 'node-agent[250001]', DEFERRED),
                  jline(stamp(t), 'node-agent[250001]', 'Runtime reconciliation incomplete; retaining durable work for the next '
                                                        'iteration: assignment cc7e8370a61df573b77ad7d69c41e599: helper probe rejected'),
                  jline(stamp(t), 'node-agent[250001]', 'Heartbeat accepted')]
    return ''.join(lines)


class Relocated(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(os.path.realpath(self.tmp.name))
        self.root, self.bin, self.log = base / 'root', base / 'bin', base / 'calls'
        self.state, self.jfile, self.hstate = base / 'state.json', base / 'journal', base / 'helper.json'
        self.write(self.at('/etc/hostname'), 'agents-cloud-m0-02\n')
        self.write(self.at('/sys/class/dmi/id/product_uuid'), LAB02_UUID.upper() + '\n')
        self.write(self.at('/proc/sys/kernel/random/boot_id'), LAB02_BOOT + '\n')
        for name, text in FAKES.items():
            self.write(self.bin / name, text, 0o755)
        self.set_state(FAILED_STATE)
        self.set_helper(HELPER_STATE)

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

    def set_state(self, state):
        self.state.write_text(json.dumps(state))

    def set_helper(self, state):
        self.hstate.write_text(json.dumps(state))

    def journal(self, text):
        self.write(self.jfile, text)

    def send(self, values=None, observe=None, poll=None, **env):
        values = {'BOOT_ID': LAB02_BOOT} if values is None else values
        text = PATH_RE.sub(lambda m: str(self.root) + m.group(0), payload_text())
        if observe is not None:
            text = text.replace('OBSERVE_S = 120\n', 'OBSERVE_S = %d\n' % observe)
        if poll is not None:
            text = text.replace('POLL_S = 3\n', 'POLL_S = %s\n' % poll)
        header = ''.join('%s=%s\n' % (k, shlex.quote(v)) for k, v in values.items())
        full = {'PATH': '%s:/usr/bin:/bin:/usr/sbin:/sbin' % self.bin, 'HOME': str(self.root), 'LC_ALL': 'C',
                'FAKE_LOG': str(self.log), 'FAKE_STATE': str(self.state), 'FAKE_JOURNAL': str(self.jfile), 'FAKE_HELPER_STATE': str(self.hstate),
                'FAKE_AFTER_RESET_FAILED': json.dumps(RESET_STATE), 'FAKE_AFTER_START': json.dumps(RUNNING_STATE)}
        full.update(env)
        return subprocess.run([BASH, '-c', header + text], capture_output=True, text=True, timeout=240, env=full)

    def calls(self):
        return self.log.read_text().splitlines() if self.log.exists() else []

    def verbs(self):
        """The systemctl verbs on the node unit."""
        return [c.split()[1] for c in self.calls() if c.startswith('systemctl ') and c.endswith(' ' + UNIT)]

    def helper_calls(self):
        """Every systemctl call on anything but the node unit: only the helper's show."""
        return [c for c in self.calls() if c.startswith('systemctl ') and not c.endswith(' ' + UNIT)]

    def assert_refused(self, result, text):
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertEqual(result.stdout, 'refused: %s\n' % text)

    def lines(self, result):
        return result.stdout.splitlines()

    def one(self, result, prefix):
        found = [l for l in self.lines(result) if l.startswith(prefix)]
        self.assertEqual(len(found), 1, (prefix, result.stdout))
        return found[0]


class HostChecks(Relocated):
    def test_root_hostname_uuid_and_boot_refuse_before_any_call(self):
        self.assert_refused(self.send(FAKE_UID='1000'), 'run as root')
        self.write(self.at('/etc/hostname'), 'agents-cloud-m0-01\n')
        self.assert_refused(self.send(), 'not lab02 (hostname)')
        self.write(self.at('/etc/hostname'), 'agents-cloud-m0-02\n')
        self.write(self.at('/sys/class/dmi/id/product_uuid'), '00000000-0000-0000-0000-000000000000\n')
        self.assert_refused(self.send(), 'not lab02 (SMBIOS UUID)')
        self.write(self.at('/sys/class/dmi/id/product_uuid'), LAB02_UUID + '\n')
        self.assert_refused(self.send({'BOOT_ID': '1d0a4788-b6d1-4ef3-87ad-c724b4a4c0c1'}), 'not the boot BOOT_ID names (lab02 rebooted?)')
        os.unlink(str(self.at('/proc/sys/kernel/random/boot_id')))
        self.assert_refused(self.send(), 'not the boot BOOT_ID names (lab02 rebooted?)')
        self.assertEqual(self.calls(), [])


class StateRefusals(Relocated):
    def test_every_state_but_failed_failed_refuses_without_action(self):
        states = [RUNNING_STATE, RESET_STATE, dict(FAILED_STATE, SubState='auto-restart', ActiveState='activating'),
                  dict(FAILED_STATE, ActiveState='activating'), dict(FAILED_STATE, ActiveState='active'), dict(FAILED_STATE, SubState='dead'),
                  dict(FAILED_STATE, ActiveState='inactive'), dict(FAILED_STATE, ActiveState='Failed'),
                  dict(FAILED_STATE, ActiveState='failed ', SubState='failed'),
                  {'Id': UNIT, 'LoadState': 'not-found', 'ActiveState': 'inactive', 'SubState': 'dead'}, {}]
        for state in states:
            self.set_state(state)
            if self.log.exists():
                self.log.unlink()
            result = self.send()
            self.assertEqual(result.returncode, 2, (state, result.stdout))
            out = self.lines(result)
            self.assertTrue(out[2].startswith('before unit=%s rc=0 ' % UNIT), out)
            self.assertTrue(out[3].startswith('refused: the node unit is not exactly failed/failed'), out)
            self.assertEqual(out[-3:], ['ended=refused', 'actions=none', 'complete=yes'])
            self.assertEqual(self.verbs(), ['show'], state)
            self.assertEqual(self.helper_calls(), [], state)
            self.assertNotIn('journalctl', '\n'.join(self.calls()))

    def test_a_failed_show_refuses_without_action(self):
        result = self.send(FAKE_SHOW_RC='1')
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertIn('refused: the node unit is not exactly failed/failed (ActiveState=failed SubState=failed rc=1); nothing changed',
                      result.stdout)
        self.assertEqual(self.verbs(), ['show'])

    def test_a_second_send_after_a_start_refuses(self):
        self.journal(recovered())
        self.assertEqual(self.send().returncode, 0)
        self.log.unlink()
        result = self.send()
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertIn('ActiveState=active SubState=running', result.stdout)
        self.assertEqual(self.verbs(), ['show'])


class Reset(Relocated):
    def test_a_failed_reset_never_starts(self):
        result = self.send(FAKE_RESET_FAILED_RC='1', FAKE_AFTER_RESET_FAILED='')
        self.assertEqual(result.returncode, 3, result.stdout)
        self.assertIn('reset-failed rc=1', self.lines(result))
        self.assertIn('stopped: reset-failed did not succeed; not started', self.lines(result))
        self.assertEqual(self.lines(result)[-3:], ['ended=reset-failed', 'actions=reset-failed', 'complete=yes'])
        self.assertEqual(self.verbs(), ['show', 'reset-failed'])

    def test_a_reset_that_leaves_another_state_never_starts(self):
        for after in (FAILED_STATE, RUNNING_STATE, dict(RESET_STATE, NRestarts='6'), dict(RESET_STATE, SubState='failed')):
            self.set_state(FAILED_STATE)
            if self.log.exists():
                self.log.unlink()
            result = self.send(FAKE_AFTER_RESET_FAILED=json.dumps(after))
            self.assertEqual(result.returncode, 3, (after, result.stdout))
            self.assertIn('stopped: the unit is not inactive/dead with NRestarts=0 after reset-failed; not started', result.stdout)
            self.assertEqual(self.verbs(), ['show', 'reset-failed', 'show'], after)
            self.assertNotIn('start rc=', result.stdout)


class Observation(Relocated):
    def test_gate_met_after_one_reset_and_one_start(self):
        self.journal(recovered())
        before = int(time.time())
        result = self.send()
        after = int(time.time())
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        out = self.lines(result)
        self.assertRegex(out[0], r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$')
        self.assertEqual(out[1], 'boot_id=' + LAB02_BOOT)
        self.assertTrue(out[2].startswith('before unit=%s rc=0 Id=%s LoadState=loaded ActiveState=failed SubState=failed Result=exit-code'
                                          % (UNIT, UNIT)), out[2])
        self.assertEqual(out[3], 'helper_before unit=%s rc=0 Id=%s LoadState=loaded ActiveState=active SubState=running Result=success '
                                 'MainPID=232318 NRestarts=0 InvocationID=%s' % (HELPER, HELPER, 'b' * 32))
        since = int(re.fullmatch(r'journal_since=@(\d+)', out[4]).group(1))
        self.assertTrue(before - 2 <= since <= after, (before, since, after))
        self.assertEqual(out[5], 'reset-failed rc=0')
        self.assertIn(' ActiveState=inactive SubState=dead Result=success ', out[6])
        self.assertTrue(out[6].startswith('after_reset unit='))
        self.assertEqual(out[7], 'start rc=0')
        self.assertEqual(out[8], '===OBSERVE max_s=120 poll_s=3')
        self.assertRegex(out[9], r'^sample t=\+\d+s rc=0 ActiveState=active SubState=running NRestarts=0 ExecMainPID=250001 Result=success$')
        self.assertEqual(self.verbs(), ['show', 'reset-failed', 'show', 'start', 'show', 'show'])
        self.assertEqual(self.helper_calls(), ['systemctl show -p %s %s' % (HELPER_PROPS, HELPER)] * 2)
        self.assertTrue(self.one(result, 'helper_final unit=').endswith(' MainPID=232318 NRestarts=0 InvocationID=' + 'b' * 32))
        names = [c.split()[0] + ' ' + c.split()[1] + ' ' + c.split()[-1] for c in self.calls()]
        self.assertEqual(names, ['systemctl show ' + UNIT, 'systemctl show ' + HELPER, 'systemctl reset-failed ' + UNIT,
                                 'systemctl show ' + UNIT, 'systemctl start ' + UNIT, 'systemctl show ' + UNIT,
                                 'journalctl -u -q', 'systemctl show ' + UNIT, 'systemctl show ' + HELPER, 'journalctl -u -q'])
        window = '-b --utc --since @%d -o short-iso-precise --no-pager -q' % since
        self.assertEqual([c for c in self.calls() if c.startswith('journalctl')], ['journalctl -u %s %s' % (UNIT, window)] * 2)
        self.assertIn('2026-11-23T16:00:02.250000+00:00 node-agent[250001] ' + DEFERRED, out)
        self.assertIn('journal lines=7 unparsed=0', out)
        self.assertIn('journal_end printed=7 withheld=0', out)
        self.assertRegex(self.one(result, 'summary heartbeat_deferred '),
                         r'^summary heartbeat_deferred count=2 first=2026-11-23T16:00:02.250000\+00:00 last=2026-11-23T16:00:33.250000\+00:00$')
        self.assertRegex(self.one(result, 'summary heartbeat_accepted '), r'^summary heartbeat_accepted count=2 ')
        self.assertEqual(self.one(result, 'r3 '), 'r3 active_state=active sub_state=running nrestarts=0 result=success main_pids=250001 '
                                                  'heartbeat_deferred=2 deferred_from=node-agent[250001] deferred_span_s=31 heartbeat_accepted=2 agent_failed=0 '
                                                  'exits=0 revoked=0 helper_kept=yes verdict=pass')
        self.assertTrue(self.one(result, 'final unit=').startswith('final unit=%s rc=0 ' % UNIT))
        self.assertEqual(out[-3:], ['ended=gate-met', 'actions=reset-failed,start', 'complete=yes'])

    def test_deferred_lines_closer_than_the_span_do_not_meet_the_gate(self):
        self.journal(recovered((2, 21)))
        result = self.send(observe=2, poll=1)
        self.assertIn('deferred_span_s=19 ', self.one(result, 'r3 '))
        self.assertTrue(self.one(result, 'r3 ').endswith('verdict=fail'))
        self.assertIn('ended=deadline', self.lines(result))
        self.journal(recovered((2, 22)))
        self.set_state(FAILED_STATE)
        result = self.send(observe=2, poll=1)
        self.assertIn('ended=gate-met', self.lines(result))

    def test_deferred_lines_of_another_process_do_not_meet_the_gate(self):
        for ident in ('node-agent[241956]', 'node-agent[25000]', 'other[250001]'):
            self.set_state(FAILED_STATE)
            self.journal(recovered().replace('node-agent[250001]', ident))
            result = self.send(observe=2, poll=1)
            self.assertIn('ended=deadline', self.lines(result), ident)
            self.assertIn(' deferred_from=%s ' % ident, self.one(result, 'r3 '))
            self.assertTrue(self.one(result, 'r3 ').endswith('verdict=fail'), ident)
        self.set_state(FAILED_STATE)
        self.journal(recovered() + jline(stamp(34), 'node-agent[241956]', DEFERRED))
        result = self.send(observe=2, poll=1)
        self.assertIn(' deferred_from=node-agent[241956],node-agent[250001] ', self.one(result, 'r3 '))
        self.assertIn('ended=deadline', self.lines(result))

    def test_one_deferred_heartbeat_times_out_with_one_start(self):
        self.journal(recovered((2,)))
        result = self.send(observe=3, poll=1)
        self.assertEqual(result.returncode, 0, result.stdout)
        out = self.lines(result)
        self.assertIn('ended=deadline', out)
        self.assertTrue(self.one(result, 'r3 ').endswith('heartbeat_deferred=1 deferred_from=node-agent[250001] deferred_span_s=0 heartbeat_accepted=1 agent_failed=0 '
                                                         'exits=0 revoked=0 helper_kept=yes verdict=fail'))
        verbs = self.verbs()
        self.assertEqual(verbs[:4], ['show', 'reset-failed', 'show', 'start'])
        self.assertGreaterEqual(len(verbs), 7)
        self.assertEqual(set(verbs[4:]), {'show'})
        self.assertEqual(verbs.count('start'), 1)
        self.assertEqual(verbs.count('reset-failed'), 1)
        self.assertEqual(len([l for l in out if l.startswith('sample ')]), 1)

    def test_a_new_failure_loses_the_gate_and_is_never_retried(self):
        crash = (recovered((2,)) + jline(stamp(12), 'node-agent[250001]', 'node agent failed: ' + FAILED)
                 + jline(stamp(12), 'systemd[1]', UNIT + ': Main process exited, code=exited, status=1/FAILURE')
                 + jline(stamp(12), 'systemd[1]', UNIT + ": Failed with result 'exit-code'."))
        self.journal(crash)
        after = dict(RUNNING_STATE, ActiveState='activating', SubState='auto-restart', Result='exit-code', ExecMainCode='1', ExecMainStatus='1')
        result = self.send(FAKE_AFTER_START=json.dumps(after))
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn('ended=gate-lost', self.lines(result))
        r3 = self.one(result, 'r3 ')
        self.assertIn('agent_failed=1 exits=1 ', r3)
        self.assertTrue(r3.endswith('verdict=fail'))
        self.assertEqual(self.one(result, 'summary agent_failed '),
                         'summary agent_failed count=1 first=%s last=%s value=node agent failed: %s' % (stamp(12), stamp(12), FAILED))
        self.assertRegex(self.one(result, 'summary result '), r"value=.*Failed with result 'exit-code'\.$")
        self.assertEqual(self.verbs().count('start'), 1)

    def test_each_loss_ends_the_observation(self):
        cases = [(recovered(), dict(RUNNING_STATE, NRestarts='1'), 'nrestarts=1 '),
                 (recovered(), dict(RUNNING_STATE, ActiveState='failed', SubState='failed'), 'active_state=failed '),
                 (recovered(), dict(RUNNING_STATE, ActiveState='inactive', SubState='dead'), 'active_state=inactive '),
                 (recovered((2,)) + jline(stamp(5), 'node-agent[250001]', 'node revoked by control plane; stopping'), RUNNING_STATE, 'revoked=1 '),
                 (recovered((2,)) + jline(stamp(5), 'systemd[1]', UNIT + ': Main process exited, code=exited, status=77/n/a'), RUNNING_STATE, 'exits=1 ')]
        for text, after, field in cases:
            self.set_state(FAILED_STATE)
            self.journal(text)
            result = self.send(FAKE_AFTER_START=json.dumps(after), observe=30)
            self.assertIn('ended=gate-lost', self.lines(result), field)
            self.assertIn(field, self.one(result, 'r3 '))
            self.assertTrue(self.one(result, 'r3 ').endswith('verdict=fail'), field)

    def test_result_other_than_success_fails_the_gate(self):
        self.journal(recovered())
        result = self.send(FAKE_AFTER_START=json.dumps(dict(RUNNING_STATE, Result='exit-code')), observe=2, poll=1)
        self.assertIn('ended=deadline', self.lines(result))
        self.assertIn('result=exit-code ', self.one(result, 'r3 '))
        self.assertTrue(self.one(result, 'r3 ').endswith('verdict=fail'))

    def test_a_failed_start_is_reported_and_observed_once(self):
        self.journal('')
        result = self.send(FAKE_START_RC='1', FAKE_AFTER_START=json.dumps(dict(RESET_STATE, ActiveState='failed', SubState='failed')))
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn('start rc=1', self.lines(result))
        self.assertIn('ended=gate-lost', self.lines(result))
        self.assertIn('journal lines=0 unparsed=0', self.lines(result))
        self.assertEqual(self.verbs().count('start'), 1)

    def test_a_failed_journal_read_is_incomplete(self):
        self.journal(recovered())
        result = self.send(FAKE_JOURNAL_FAIL='1', observe=2, poll=1)
        self.assertIn('journal unreadable rc_1', self.lines(result))
        self.assertTrue(self.one(result, 'r3 ').endswith('verdict=fail'))
        self.assertEqual(self.lines(result)[-1], 'complete=no incomplete=journal')

    def test_secrets_are_redacted_or_withheld(self):
        planted = ['-----BEGIN PRIVATE KEY-----', 'Authorization: Bearer abc.' + SECRET, 'token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIx.' + SECRET,
                   'dial postgres://agents:%s@127.0.0.1:5432/ac_m5?sslmode=disable failed' % SECRET,
                   'fetch https://example.com/x?token=%s&a=1 failed' % SECRET, 'bootstrap token=%s accepted' % SECRET,
                   'config {"database_password":"%s","x":1}' % SECRET, 'login with password %s' % SECRET,
                   'config password="my %s pass" next' % SECRET, 'Cookie: sid=' + SECRET,
                   'node agent failed: control-plane request failed: token=' + SECRET,
                   'blob aGVsbG8gd29ybGQgdGhpcyBpcyBhIHNlY3JldCBrZXk9PQ end']
        text = recovered((2,)) + ''.join(jline(stamp(3 + i), 'node-agent[250001]', m) for i, m in enumerate(planted))
        text += 'not a journal line password=%s\n' % SECRET
        self.journal(text)
        result = self.send()
        out = result.stdout
        self.assertNotIn(SECRET, out)
        self.assertNotIn('aGVsbG8gd29ybGQgdGhpcyBpcyBhIHNlY3JldCBrZXk9PQ', out)
        self.assertNotIn('BEGIN', out)
        self.assertNotIn('my ', out)
        self.assertIn('node-agent[250001] bootstrap token=<redacted> accepted', out)
        self.assertIn('dial postgres://<userinfo>@127.0.0.1:5432/ac_m5?<query> failed', out)
        self.assertIn('~ not a journal line password=<redacted>', out)
        self.assertIn('journal_end printed=17 withheld=5', out)
        self.assertEqual(self.one(result, 'summary agent_failed '),
                         'summary agent_failed count=1 first=%s last=%s value=node agent failed: control-plane request failed: token=<redacted>'
                         % (stamp(13), stamp(13)))
        self.assertEqual(self.lines(result)[-1], 'complete=yes')

    def test_secret_fuzz(self):
        rng = random.Random(13)
        alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'
        keys = ['token', 'access_token', 'Secret', 'password', 'pwd', 'credential', 'apiKey', 'private_key', 'auth', 'cookie',
                'session', 'signature', 'ticket', 'dsn', 'BOOTSTRAP_TOKEN']
        forms = ['%s=%s', '%s: %s', '"%s":"%s"', '%s = %s', '{"%s": "%s"}']
        secrets, lines = [], []
        for i in range(150):
            secret = ''.join(rng.choice(alphabet) for _ in range(rng.randrange(12, 40))) + 'Q7z'
            secrets.append(secret)
            kind = rng.randrange(3)
            body = (rng.choice(forms) % (rng.choice(keys), secret) if kind == 0 else
                    'https://u%d:%s@host%d.example/p' % (i, secret, i) if kind == 1 else 'https://host%d.example/p?x=%s' % (i, secret))
            lines.append(jline(stamp(i % 50 + 3), 'node-agent[250001]', rng.choice(['node agent failed: ', '', 'helper: ']) + body))
        self.journal(recovered((2,)) + ''.join(lines))
        out = self.send().stdout
        for secret in secrets:
            self.assertNotIn(secret[:20], out)

    def test_output_is_bounded(self):
        long = 'x ' * 400
        self.journal(recovered() + ''.join(jline(stamp(34 + i % 20), 'node-agent[250001]', 'line %d %s' % (i, long)) for i in range(1000)))
        result = self.send()
        out = self.lines(result)
        printed = [l for l in out if re.match(r'2026-11-23T16:\d\d:\d\d\.\d{6}\+00:00 ', l)]
        self.assertEqual(len(printed), 200)
        self.assertIn('lines_skipped=%d' % (1007 - 200), out)
        self.assertIn('ended=gate-met', out)
        self.assertTrue(printed[0].endswith('Started %s - Agents Cloud unprivileged inventory agent.' % UNIT), printed[0])
        self.assertTrue(printed[149].split(' ', 2)[2].startswith('line 142 '), printed[149][:80])
        self.assertTrue(printed[-1].endswith('...(+%d)' % (len('line 999 ' + long) - 400)), printed[-1][-20:])
        self.assertIn(' line 999 ', printed[-1])
        self.assertNotIn(' line 500 ', '\n'.join(printed))
        self.assertTrue(all(len(l) <= 600 for l in out))
        self.assertIn('journal_end printed=200 withheld=0', out)

    def test_a_changing_main_pid_never_meets_the_gate_and_samples_are_bounded(self):
        # Two deferred lines, but the main PID changes on every read: not one running agent.
        self.journal(recovered())
        result = self.send(FAKE_SHOW_FLIP='1', observe=8, poll=0)
        out = self.lines(result)
        self.assertIn('ended=deadline', out)
        r3 = self.one(result, 'r3 ')
        self.assertRegex(r3, r' main_pids=250002,250003,(\d+,){5}\d+ ')
        self.assertTrue(r3.endswith('verdict=fail'))
        samples = int(re.search(r'^samples=(\d+) printed=60$', result.stdout, re.M).group(1))
        self.assertGreater(samples, 60)
        self.assertEqual(len([l for l in out if l.startswith('sample ')]), 60)

    def test_a_main_pid_that_changes_at_the_final_read_fails_the_verdict(self):
        # observe=0: one read in the loop (250001), then the final read (250002); the deferred
        # lines are the final process's, so only the one-PID rule over every read refuses.
        self.journal(recovered().replace('node-agent[250001]', 'node-agent[250002]'))
        result = self.send(FAKE_AFTER_START=json.dumps(dict(RUNNING_STATE, _pids=['250001', '250002'])), observe=0)
        out = self.lines(result)
        self.assertIn('ended=deadline', out)
        self.assertEqual([l.split()[6] for l in out if l.startswith('sample ')], ['ExecMainPID=250001'])
        self.assertIn(' ExecMainPID=250002 ', self.one(result, 'final unit='))
        r3 = self.one(result, 'r3 ')
        self.assertIn(' main_pids=250001,250002 heartbeat_deferred=2 deferred_from=node-agent[250002] ', r3)
        self.assertTrue(r3.endswith('verdict=fail'), r3)
        self.assertEqual(self.verbs(), ['show', 'reset-failed', 'show', 'start', 'show', 'show'])

    def test_plain_heartbeats_are_not_deferred(self):
        text = ''.join(jline(stamp(t), 'node-agent[250001]', 'Heartbeat accepted') for t in (2, 33))
        self.journal(text)
        result = self.send(observe=2, poll=1)
        self.assertIn('ended=deadline', self.lines(result))
        self.assertTrue(self.one(result, 'r3 ').endswith('heartbeat_deferred=0 deferred_from=none deferred_span_s=0 heartbeat_accepted=2 agent_failed=0 '
                                                         'exits=0 revoked=0 helper_kept=yes verdict=fail'))

    def test_a_failure_line_alone_loses_the_gate(self):
        self.journal(recovered() + jline(stamp(40), 'node-agent[250001]', 'node agent failed: ' + FAILED))
        result = self.send(observe=30)
        self.assertIn('ended=gate-lost', self.lines(result))
        self.assertIn(' agent_failed=1 exits=0 revoked=0 helper_kept=yes verdict=fail', self.one(result, 'r3 '))

    def test_exceptions_print_only_their_type(self):
        wrapper = ('#!/bin/sh\nshift\nexec /usr/bin/python3 -I -c \'import datetime, sys\n'
                   'class Boom(datetime.datetime):\n    @classmethod\n    def strptime(cls, *a):\n        raise RuntimeError("%s")\n'
                   'datetime.datetime = Boom\n'
                   'exec(compile(sys.stdin.read(), "<stdin>", "exec"), {"__name__": "__main__"})\n\'\n') % SECRET
        self.write(self.bin / 'python3', wrapper, 0o755)
        self.journal(recovered())
        result = self.send()
        self.assertNotIn(SECRET, result.stdout)
        self.assertEqual(result.returncode, 4, result.stdout)
        self.assertIn('observer_error RuntimeError', self.lines(result))
        self.assertEqual(self.lines(result)[-3:], ['ended=observer-error', 'actions=reset-failed,start', 'complete=no incomplete=observer'])
        self.assertEqual(self.verbs().count('start'), 1)


class Helper(Relocated):
    """The node unit Requires= the helper: a start would start a stopped helper, so the payload refuses unless it runs."""

    def test_a_helper_not_active_running_refuses_without_action(self):
        states = [dict(HELPER_STATE, ActiveState='inactive', SubState='dead', MainPID='0'),
                  dict(HELPER_STATE, ActiveState='failed', SubState='failed', MainPID='0', Result='exit-code'),
                  dict(HELPER_STATE, ActiveState='activating', SubState='start'), dict(HELPER_STATE, SubState='exited'),
                  dict(HELPER_STATE, ActiveState='deactivating', SubState='stop-sigterm'), dict(HELPER_STATE, MainPID='0'),
                  dict(HELPER_STATE, MainPID='12\x01'), {'Id': HELPER, 'LoadState': 'not-found', 'ActiveState': 'inactive', 'SubState': 'dead'}, {}]
        for state in states:
            self.set_state(FAILED_STATE)
            self.set_helper(state)
            if self.log.exists():
                self.log.unlink()
            result = self.send()
            self.assertEqual(result.returncode, 2, (state, result.stdout))
            out = self.lines(result)
            self.assertTrue(out[3].startswith('helper_before unit=%s rc=0 ' % HELPER), out)
            self.assertTrue(out[4].startswith('refused: the helper unit is not active/running ('), out)
            self.assertTrue(out[4].endswith('); the node unit requires it, so a start would start it; nothing changed'), out)
            self.assertEqual(out[-3:], ['ended=refused', 'actions=none', 'complete=yes'])
            self.assertEqual(self.verbs(), ['show'], state)
            self.assertEqual(self.helper_calls(), ['systemctl show -p %s %s' % (HELPER_PROPS, HELPER)], state)
            self.assertNotIn('journalctl', '\n'.join(self.calls()))

    def test_a_failed_helper_show_refuses_without_action(self):
        result = self.send(FAKE_HELPER_SHOW_RC='1')
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertIn('refused: the helper unit is not active/running (ActiveState=active SubState=running rc=1)', result.stdout)
        self.assertEqual(self.verbs(), ['show'])

    def test_a_helper_that_changed_fails_the_verdict(self):
        for after in (dict(HELPER_STATE, MainPID='260000'), dict(HELPER_STATE, InvocationID='c' * 32),
                      dict(HELPER_STATE, ActiveState='failed', SubState='failed', MainPID='0'), dict(HELPER_STATE, ActiveState='deactivating')):
            self.set_state(FAILED_STATE)
            self.set_helper(HELPER_STATE)
            self.journal(recovered())
            if self.log.exists():
                self.log.unlink()
            result = self.send(FAKE_HELPER_AFTER_START=json.dumps(after))
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertIn('ended=gate-met', self.lines(result))
            self.assertTrue(self.one(result, 'r3 ').endswith(' revoked=0 helper_kept=no verdict=fail'), (after, result.stdout))
            self.assertEqual(self.verbs().count('start'), 1)

    def test_a_failed_final_helper_show_fails_the_verdict(self):
        self.journal(recovered())
        result = self.send(FAKE_HELPER_AFTER_START=json.dumps(HELPER_STATE))
        self.assertTrue(self.one(result, 'r3 ').endswith('helper_kept=yes verdict=pass'))
        self.set_state(FAILED_STATE)
        # The second helper read fails: rc 1 on every helper show after the start.
        wrapper = self.bin / 'systemctl'
        wrapper.write_text(FAKE_SYSTEMCTL.replace("sys.exit(int(os.environ.get('FAKE_HELPER_SHOW_RC', '0')))",
                                                  "sys.exit(1 if os.path.exists(os.environ['FAKE_STATE'] + '.started') else 0)")
                           .replace("    sys.exit(rc)\n", "    if a[0] == 'start':\n        open(path + '.started', 'w').close()\n    sys.exit(rc)\n"))
        result = self.send()
        self.assertTrue(self.one(result, 'helper_final unit=').startswith('helper_final unit=%s rc=1 ' % HELPER))
        self.assertTrue(self.one(result, 'r3 ').endswith('helper_kept=no verdict=fail'))


class ReviewGaps(Relocated):
    def test_unprintable_property_values_are_not_printed(self):
        self.set_state(dict(FAILED_STATE, ExecMainExitTimestamp='x\x1b[2J' + SECRET, InvocationID='y' * 121))
        result = self.send(observe=0)
        before = self.one(result, 'before unit=')
        self.assertIn(' ExecMainExitTimestamp=<unprintable> ', before)
        self.assertIn(' InvocationID=<unprintable> ', before)
        self.assertNotIn(SECRET, result.stdout)
        self.assertNotIn('\x1b', result.stdout)

    def test_a_withheld_failure_line_is_withheld_in_the_summary_too(self):
        self.journal(recovered() + jline(stamp(40), 'node-agent[250001]', 'node agent failed: Authorization: Bearer ' + SECRET))
        result = self.send(observe=30)
        self.assertNotIn(SECRET, result.stdout)
        self.assertIn('%s node-agent[250001] <withheld>' % stamp(40), self.lines(result))
        self.assertEqual(self.one(result, 'summary agent_failed '), 'summary agent_failed count=1 first=%s last=%s value=<withheld>' % (stamp(40), stamp(40)))
        self.assertIn('ended=gate-lost', self.lines(result))


if __name__ == '__main__':
    unittest.main()
