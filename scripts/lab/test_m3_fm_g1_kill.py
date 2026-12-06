#!/usr/bin/env python3
"""Tests for scripts/lab/m3_fm_g1_kill.py on a fake tree.

A fake `vmctl` plays the guest: it answers the fixture's SNAPSHOT from a state
file and applies the fixture's KILL (a new agent process, NRestarts +1, the
probed shell gone), each behaviour configurable. A fake reader speaks the
stream close client's G1 line protocol. Nothing contacts a host.
Python 3.9+, standard library only; run with `python3 -I`.
"""
import hashlib
import importlib.util
import json
import os
import shutil
import stat
import sys
import tempfile
import unittest
from pathlib import Path

LAB = Path(__file__).resolve().parent


def load(name):
    spec = importlib.util.spec_from_file_location(name, str(LAB / (name + '.py')))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


G1 = load('m3_fm_g1_kill')
FX = load('guest_agent_crash_fixture')
BOOT = '0123abcd-0000-4000-8000-00000000beef'
AGENT = 'a' * 64
UNIT = 'b' * 64
PROBE = '/data/guest-crash-' + 'c' * 32 + '.pid'

FAKE_VMCTL = r'''#!PYTHON
import base64, json, sys
STATE = STATEFILE
SNAPSHOT, KILL = json.load(open(SCRIPTS))
s = json.load(open(STATE))
args = sys.argv[1:]
request = args[args.index('--request') + 1]
q = json.loads(sys.stdin.read())
s['calls'].append({'request': request, 'args': args, 'payload_keys': sorted(q), 'timeout_ms': q['timeout_ms'], 'max_output_bytes': q['max_output_bytes'], 'env': q['env'], 'cwd': q['cwd']})
json.dump(s, open(STATE, 'w'))
def out(status, exit_code=0, stdout=''):
    json.dump(s, open(STATE, 'w'))
    print(json.dumps({'status': status, 'result': {'exit_code': exit_code, 'stdout': base64.b64encode(stdout.encode()).decode(), 'stderr': '', 'timed_out': False, 'truncated': False}}))
    sys.exit(0)
argv = q['argv']
assert argv[:2] == ['/bin/sh', '-c'] and argv[3] == 'sh'
if argv[2] == SNAPSHOT:
    assert argv[4] == s['probe'] and argv[5] == s['agent_sha']
    if s['down'] > 0:
        s['down'] -= 1
        out('completed', 1)
    stat_line = lambda pid, start: '%d (guest-agent) S %s %d 0 0' % (pid, ' '.join(['0'] * 18), start)
    shell = stat_line(s['shell_pid'], 77) if s['shell_alive'] else 'gone'
    out('completed', 0, 'pid=%d\nstat=%s\nrestarts=%d\nboot=%s\nunit_hash=%s\nshell_pid=%d\nshell_stat=%s\n' % (s['pid'], stat_line(s['pid'], s['start']), s['restarts'], s['boot'], s['unit'], s['shell_pid'], shell))
if argv[2] == KILL:
    s['kills'] += 1
    assert argv[4] == str(s['pid']) and argv[5] == str(s['start'])
    if s['kill_exit']:
        json.dump(s, open(STATE, 'w'))
        sys.exit(s['kill_exit'])
    if s['restart']:
        s['pid'] += 100
        s['start'] += 1000
        s['restarts'] += s['restart_delta']
        s['shell_alive'] = s['shell_survives']
        s['boot'] = s['boot_after']
        s['down'] = s['down_after_kill']
    out(s['kill_status'], 0 if s['kill_status'] == 'completed' else -1)
sys.exit(3)
'''

FAKE_READER = r'''#!PYTHON
import json, os, sys
CFG = json.load(open(CONFIG))
json.dump(sorted(os.environ), open(ENVLOG, 'w'))
def say(v):
    sys.stdout.write(json.dumps(v) + '\n'); sys.stdout.flush()
if CFG.get('fail_early'):
    say({'stage': 'observed', 'passed': False, 'error': 'old_create: terminal_create_409'}); sys.exit(1)
say({'stage': 'armed', 'terminal_id': 'd' * 32, 'agent_epoch': 'e' * 32, 'probe_path': CFG['probe'], 'generation': CFG['generation']})
words = []
for line in sys.stdin:
    word = line.strip(); words.append(word)
    json.dump(words, open(WORDLOG, 'w'))
    if word == 'quiet' and not CFG.get('no_quiet'):
        say({'stage': 'quiet', 'quiet_ms': 50000})
        if CFG.get('quit_after_quiet'):
            say({'stage': 'observed', 'passed': False, 'error': 'hold: quiet_window_exceeded'}); sys.exit(1)
    elif word == 'killed':
        say({'stage': 'observed', 'passed': CFG['passed'], 'still_attached': [{'op': 'input', 'stale_epoch': CFG['passed']}], 'reattach_close': {'code': 4422, 'reason': 'session_unavailable', 'class': 'typed'}, 'cookie': 'must-not-be-recorded'}); sys.exit(0 if CFG['passed'] else 1)
    elif word == 'abort':
        say({'stage': 'observed', 'passed': False, 'error': 'hold: unexpected_control'}); sys.exit(1)
'''


class Tree:
    def __init__(self, test, guest=None, reader=None):
        self.dir = Path(tempfile.mkdtemp(prefix='g1-')).resolve()
        test.addCleanup(shutil.rmtree, str(self.dir))
        os.chmod(str(self.dir), 0o700)
        self.receipts = self.dir / 'receipts'
        self.receipts.mkdir(mode=0o700)
        self.state = self.dir / 'guest.json'
        g = {'pid': 4242, 'start': 5555, 'restarts': 0, 'boot': BOOT, 'unit': UNIT, 'shell_pid': 9000, 'shell_alive': True, 'probe': PROBE, 'agent_sha': AGENT,
             'down': 0, 'kills': 0, 'calls': [], 'kill_status': 'unknown', 'kill_exit': 0, 'restart': True, 'restart_delta': 1, 'shell_survives': False,
             'boot_after': BOOT, 'down_after_kill': 1}
        g.update(guest or {})
        self.state.write_text(json.dumps(g))
        scripts = self.dir / 'scripts.json'
        scripts.write_text(json.dumps([FX.SNAPSHOT, FX.KILL]))
        cfg = {'probe': PROBE, 'generation': 3, 'passed': True}
        cfg.update(reader or {})
        (self.dir / 'reader.json').write_text(json.dumps(cfg))
        py = sys.executable
        self.vmctl = self.write('vmctl', FAKE_VMCTL.replace('PYTHON', py).replace('STATEFILE', repr(str(self.state))).replace('SCRIPTS', repr(str(scripts))))
        self.reader = self.write('reader', FAKE_READER.replace('PYTHON', py).replace('CONFIG', repr(str(self.dir / 'reader.json'))).replace('ENVLOG', repr(str(self.dir / 'env.json'))).replace('WORDLOG', repr(str(self.dir / 'words.json'))))

    def write(self, name, text):
        p = self.dir / name
        p.write_text(text)
        os.chmod(str(p), 0o755)
        return str(p)

    def env(self, **override):
        e = {'RUN': 'lw2-20261201-g1a', 'PROJECT': '1' * 32, 'MACHINE': '2' * 32, 'GENERATION': '3', 'BOOT_ID': BOOT, 'AGENT_SHA256': AGENT,
             'ORIGIN': 'https://127.0.0.1:18443', 'CA_FILE': '/private/ca.pem', 'STATE_DIR': '/private/operator',
             'VMCTL': self.vmctl, 'VMCTL_SHA256': hashlib.sha256(Path(self.vmctl).read_bytes()).hexdigest(),
             'READER': self.reader, 'READER_SHA256': hashlib.sha256(Path(self.reader).read_bytes()).hexdigest(),
             'RECEIPT_DIR': str(self.receipts), 'LAB_CONFIRM': '--lab-confirm=G1:' + '2' * 32 + ':lw2-20261201-g1a'}
        e.update(override)
        return e

    def guest(self):
        return json.loads(self.state.read_text())

    def receipt(self):
        return json.loads((self.receipts / 'g1-lw2-20261201-g1a.json').read_text())

    def words(self):
        p = self.dir / 'words.json'
        return json.loads(p.read_text()) if p.exists() else []


def run(tree, **override):
    return G1.main(tree.env(**override), sleep=lambda s: None)


class G1Kill(unittest.TestCase):
    def test_passes_with_one_kill_in_the_runbook_payload_shape(self):
        t = Tree(self)
        self.assertEqual(run(t), 0)
        g, r = t.guest(), t.receipt()
        self.assertEqual(g['kills'], 1)
        kill = [c for c in g['calls'] if c['request'] == 'lw2-20261201-g1a-g1-kill']
        self.assertEqual(len(kill), 1)
        self.assertEqual(kill[0]['payload_keys'], ['argv', 'cwd', 'env', 'max_output_bytes', 'timeout_ms'])
        self.assertEqual((kill[0]['timeout_ms'], kill[0]['max_output_bytes'], kill[0]['env'], kill[0]['cwd']), (30000, 16384, [], '/'))
        args = kill[0]['args']
        for flag, value in (('--project', '1' * 32), ('--machine', '2' * 32), ('--interval', '1s'), ('--origin', 'https://127.0.0.1:18443')):
            self.assertEqual(args[args.index(flag) + 1], value)
        self.assertIn('--command-stdin', args)
        self.assertIn('--wait=true', args)
        self.assertEqual(args[:2], ['user', 'exec'])
        self.assertEqual([c['request'] for c in g['calls']], ['lw2-20261201-g1a-g1-before', 'lw2-20261201-g1a-g1-kill', 'lw2-20261201-g1a-g1-after-1', 'lw2-20261201-g1a-g1-after-2'])
        self.assertTrue(r['passed'])
        self.assertEqual(r['kill'], {'request': 'lw2-20261201-g1a-g1-kill', 'sent': True, 'retried': False, 'exit_code': 0, 'status': 'unknown'})
        self.assertEqual(r['before']['restarts'] + 1, r['after']['restarts'])
        self.assertTrue(all(r['guest_checks'].values()))
        self.assertEqual(r['reader']['reattach_close']['code'], 4422)
        self.assertEqual(t.words(), ['quiet', 'killed'])
        self.assertEqual(stat.S_IMODE(os.stat(str(t.receipts / 'g1-lw2-20261201-g1a.json')).st_mode), 0o600)
        text = json.dumps(r)
        for leak in ('must-not-be-recorded', 'stat=', 'systemctl', FX.KILL[:30], FX.SNAPSHOT[:30]):
            self.assertNotIn(leak, text)
        self.assertEqual(r['fixture_sha256'], hashlib.sha256((LAB / 'guest_agent_crash_fixture.py').read_bytes()).hexdigest())
        env = json.loads((t.dir / 'env.json').read_text())
        self.assertEqual(sorted(set(env) - {'__CF_USER_TEXT_ENCODING', 'LC_CTYPE'}), ['CASE', 'CA_FILE', 'GENERATION', 'LAB_CONFIRM', 'MACHINE', 'ORIGIN', 'PROJECT', 'RECEIPT_DIR', 'RUN', 'STATE_DIR'])

    def test_completed_kill_answer_is_accepted(self):
        t = Tree(self, guest={'kill_status': 'completed'})
        self.assertEqual(run(t), 0)

    def test_refuses_every_malformed_value_before_any_command(self):
        t = Tree(self)
        good = t.env()
        bad = {'RUN': ['', 'lw7-20261201-a', 'lw2-20261201-A'], 'PROJECT': ['', 'A' * 32], 'MACHINE': ['', '2' * 31], 'GENERATION': ['', '0', '03', 'x'],
               'BOOT_ID': ['', BOOT.upper(), BOOT[:-1]], 'AGENT_SHA256': ['', 'A' * 64], 'ORIGIN': ['', 'http://127.0.0.1:1', 'https://localhost:1', 'https://127.0.0.1:1/', 'https://127.0.0.1:99999'],
               'CA_FILE': ['', 'ca.pem', '/a/../b'], 'STATE_DIR': ['', 'x'], 'VMCTL_SHA256': ['', '0' * 64], 'READER_SHA256': ['f' * 64],
               'RECEIPT_DIR': ['', str(t.dir / 'missing')], 'LAB_CONFIRM': ['', '--lab-confirm=G1:' + '2' * 32 + ':lw2-20261201-g1b', '--lab-confirm=T1:' + '2' * 32 + ':lw2-20261201-g1a']}
        for name, values in bad.items():
            for v in values:
                env = dict(good, **{name: v})
                self.assertEqual(G1.main(env, sleep=lambda s: None), 2, (name, v))
        self.assertEqual(t.guest()['calls'], [])
        self.assertFalse((t.dir / 'env.json').exists())
        self.assertEqual(list(t.receipts.iterdir()), [])

    def test_refuses_a_public_receipt_directory_writable_binary_or_existing_receipt(self):
        t = Tree(self)
        os.chmod(str(t.receipts), 0o750)
        self.assertEqual(run(t), 2)
        os.chmod(str(t.receipts), 0o700)
        os.chmod(t.vmctl, 0o775)
        self.assertEqual(run(t), 2)
        os.chmod(t.vmctl, 0o755)
        (t.receipts / 'g1-lw2-20261201-g1a.json').write_text('{}')
        self.assertEqual(run(t), 2)
        self.assertEqual(t.guest()['calls'], [])

    def test_boot_mismatch_or_absent_shell_stops_before_the_kill(self):
        for guest, why in (({'boot': '0123abcd-0000-4000-8000-00000000dead'}, 'BOOT_ID'), ({'shell_alive': False}, 'shell')):
            t = Tree(self, guest=guest)
            self.assertEqual(run(t), 4)
            self.assertEqual(t.guest()['kills'], 0)
            self.assertIn(why, t.receipt()['stop'])
            self.assertEqual(t.words(), ['quiet', 'abort'])

    def test_unexpected_kill_answer_stops_and_is_never_retried(self):
        for guest in ({'kill_status': 'rejected'}, {'kill_status': 'expired'}, {'kill_exit': 1}):
            t = Tree(self, guest=guest)
            self.assertEqual(run(t), 4)
            g = t.guest()
            self.assertEqual(g['kills'], 1)
            self.assertEqual([c['request'] for c in g['calls']].count('lw2-20261201-g1a-g1-kill'), 1)
            r = t.receipt()
            self.assertIn('not retried', r['stop'])
            self.assertFalse(r['kill']['retried'])
            self.assertNotIn('killed', t.words())

    def test_no_new_agent_stops_without_telling_the_reader_killed(self):
        t = Tree(self, guest={'restart': False})
        self.assertEqual(run(t), 4)
        self.assertEqual(len([c for c in t.guest()['calls'] if '-g1-after-' in c['request']]), G1.AFTER_TRIES)
        self.assertEqual(t.words(), ['quiet', 'abort'])
        self.assertIn('no new guest agent', t.receipt()['stop'])

    def test_guest_expectation_failures_fail_the_case(self):
        for guest, check in (({'restart_delta': 2}, 'restarts_plus_one'), ({'shell_survives': True}, 'old_shell_gone'),
                             ({'boot_after': '0123abcd-0000-4000-8000-00000000f00d'}, 'same_boot')):
            t = Tree(self, guest=guest)
            self.assertEqual(run(t), 1)
            r = t.receipt()
            self.assertFalse(r['guest_checks'][check])
            self.assertFalse(r['passed'])
            self.assertEqual(t.guest()['kills'], 1)

    def test_reader_failures_fail_or_stop(self):
        t = Tree(self, reader={'passed': False})
        self.assertEqual(run(t), 1)
        self.assertFalse(t.receipt()['passed'])
        t = Tree(self, reader={'fail_early': True})
        self.assertEqual(run(t), 4)
        self.assertEqual(t.guest()['calls'], [])
        self.assertEqual(t.receipt()['reader_failure'], 'old_create: terminal_create_409')
        for reader in ({'probe': '/tmp/guest-crash-' + 'c' * 32 + '.pid'}, {'generation': 4}):
            t = Tree(self, reader=reader)
            self.assertEqual(run(t), 4)
            self.assertEqual(t.guest()['calls'], [])

    def test_unacknowledged_quiet_window_stops_before_any_exec(self):
        old = G1.QUIET_ACK_S
        G1.QUIET_ACK_S = 1
        self.addCleanup(setattr, G1, 'QUIET_ACK_S', old)
        t = Tree(self, reader={'no_quiet': True})
        self.assertEqual(run(t), 4)
        self.assertEqual(t.guest()['calls'], [])

    def test_no_kill_without_a_live_quiet_reader_or_past_the_kill_deadline(self):
        t = Tree(self, reader={'quit_after_quiet': True})
        self.assertEqual(run(t), 4)
        self.assertEqual(t.guest()['kills'], 0)
        self.assertIn('kill not sent', t.receipt()['stop'])
        self.assertFalse(t.receipt()['kill']['sent'])
        old = G1.KILL_BY_S
        G1.KILL_BY_S = -1
        self.addCleanup(setattr, G1, 'KILL_BY_S', old)
        t = Tree(self)
        self.assertEqual(run(t), 4)
        self.assertEqual(t.guest()['kills'], 0)
        self.assertIn('quiet window spent', t.receipt()['stop'])
        self.assertEqual(t.words(), ['quiet', 'abort'])

    def test_agent_still_activating_is_polled_read_only(self):
        t = Tree(self, guest={'down_after_kill': 3})
        self.assertEqual(run(t), 0)
        g = t.guest()
        self.assertEqual(g['kills'], 1)
        self.assertEqual(len([c for c in g['calls'] if '-g1-after-' in c['request']]), 4)


if __name__ == '__main__':
    unittest.main()
