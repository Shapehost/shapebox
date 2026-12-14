#!/usr/bin/env python3
"""Tests for scripts/lab/lw2_stream_faults.py on a fake tree.

The driver runs against fake vmctl, client and docker executables (small
Python scripts written into a private temporary directory) whose behaviour each
test selects through FAKE_* variables. The guest and container shell bodies
(J2_WRITE, J2_OBSERVE, B1_SNAP, B1_KILL) also run for real, on Linux only
(GNU stat, /proc), against a relocated /data tree and owned fake "chrome"
processes; they are skipped elsewhere.

Python 3.9, standard library only; run with `python3 -I`.
"""
import base64
import hashlib
import importlib.util
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

LAB = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('lw2_stream_faults', str(LAB / 'lw2_stream_faults.py'))
lw2 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lw2)

PROJECT = '0123456789abcdef0123456789abcdef'
MACHINE = 'fedcba9876543210fedcba9876543210'
TERMINAL = '1' * 32
EPOCH = 'a' * 32
BOOT = '01234567-89ab-cdef-0123-456789abcdef'
OTHER_BOOT = '76543210-89ab-cdef-0123-456789abcdef'
CONTAINER = 'ac-m3-executor-' + 'c' * 32
RUN = 'lw2-test-run-0001'
TRANSFER = '2' * 32
RECOVERY = '4' * 32
NONCE = '3' * 32

FAKE_CLIENT = r'''
import json, os, sys, time
a = sys.argv[1:]
mode = a[a.index('--mode') + 1]
log = os.environ['FAKE_LOG']
with open(log, 'a') as f:
    f.write(json.dumps({'tool': 'client', 'argv': a}) + '\n')
s = os.environ.get('FAKE_SCENARIO', '')
def out(**v):
    v.setdefault('cookie', 'private-cookie')  # never kept by the driver
    print(json.dumps(v), flush=True)
def close(code, reason):
    return {'close_code': code, 'close_reason': reason, 'http_status': 0}
if mode == 'l3-send':
    out(stage='terminal_created', terminal_id='%(terminal)s')
    if s == 'l3_nosend':
        sys.exit(1)
    out(stage='input_sent_unacknowledged', terminal_id='%(terminal)s', agent_epoch='%(epoch)s', sequence=5, marker='/tmp/lw2-l3-' + 'e' * 32)
    if s == 'l3_exits':
        sys.exit(1)
    while True:
        time.sleep(1)
elif mode == 'l3-replay':
    assert a[a.index('--sequence') + 1] == '5' and a[a.index('--terminal') + 1] == '%(terminal)s'
    if s == 'l3_not_run_before':
        out(stage='reattached', next_sequence=5, executed_before_replay=False, busy_retries=0)
    else:
        out(stage='reattached', next_sequence=6, executed_before_replay=True, busy_retries=0)
    if s == 'l3_unknown':
        out(stage='l3_result', outcome='unknown', error_code='outcome_unknown', close=close(4422, 'session_unavailable'))
    else:
        out(stage='l3_result', outcome='replayed', replay_next_sequence=6, marker_count=2 if s == 'l3_double' else 1, terminal_status='closed', close=close(4000, 'session_ended'))
elif mode == 'u1':
    out(stage='terminal_created', terminal_id='%(terminal)s')
    out(stage='unknown_answered', terminal_id='%(terminal)s', frames_accepted=17, sequence=19, status='unknown', error_code='outcome_unknown', same_session=True, same_epoch=True, close=close(4422, 'session_unavailable'))
    out(stage='reattached', status='running', same_session=s != 'u1_replaced', same_epoch=True, next_sequence=20, sequence_consumed=s != 'u1_unconsumed', busy_retries=0)
    if s == 'u1_retry_written':
        out(stage='retry_answered', status='running', error_code='', same_session=True, same_epoch=True, close=close(0, ''))
    else:
        out(stage='retry_answered', status='unknown', error_code='outcome_unknown', same_session=True, same_epoch=True, close=close(4422, 'session_unavailable'))
    out(stage='u1_closed', same_session=True, same_epoch=True, terminal_status='closed', busy_retries=0, close=close(4001 if s == 'u1_idle' else 4000, 'idle_timeout' if s == 'u1_idle' else 'session_ended'))
elif mode == 'j2-stage':
    second = sum(1 for l in open(log) if '"j2-stage"' in l) > 1
    if s == 'j2_stage_fails' or second and s == 'j2_recovery_stage_fails':
        out(stage='failed', last_stage='admitted', error='api_refused'); sys.exit(1)
    t = '%(recovery)s' if second else '%(transfer)s'
    out(stage='admitted', transfer_id=t, phase='ready')
    out(stage='prepared', transfer_id=t, size=4096 if second else 65536, content_sha256='f' * 64, guest_state='prepared')
elif mode == 'j2-release':
    if s == 'j2_release_refused':
        out(stage='j2-release', refused=True, http_status=409, code='conflict')
    else:
        out(stage='j2-release', refused=False, transfer_id='%(transfer)s', phase='released', receipt_state='released')
elif mode == 'j2-commit' and a[a.index('--transfer') + 1] == '%(recovery)s':
    if s == 'j2_not_recovered':
        out(stage='j2-commit', refused=True, http_status=409, code='conflict')
    else:
        out(stage='j2-commit', refused=False, transfer_id='%(recovery)s', phase='committed', receipt_state='committed')
elif mode == 'j2-commit':
    if s == 'j2_committed':
        out(stage='j2-commit', refused=False, transfer_id='%(transfer)s', phase='committed', receipt_state='committed')
    elif s == 'j2_untyped':
        out(stage='j2-commit', refused=True, http_status=409, code='untyped')
    else:
        out(stage='j2-commit', refused=True, http_status=409, code='conflict')
elif mode == 'j2-status':
    out(stage='j2-status', refused=False, transfer_id='%(transfer)s', phase='committed' if s == 'j2_committed' else 'prepared', receipt_state='')
elif mode == 'b1-probe':
    out(stage='probe_session', desktop_id='d' * 32)
    plan = {'b1_other': ['closed', 'attached'], 'b1_never': ['busy'] * 4, 'b1_immediate': ['attached']}.get(s, ['busy', 'busy', 'attached'])
    for n, o in enumerate(plan, 1):
        k = close(4409, 'attachment_busy') if o == 'busy' else close(4403, 'revoked') if o == 'closed' else close(0, '')
        out(stage='attempt', n=n, at='2026-11-30T00:00:00Z', after_start_ms=16000 * (n - 1), outcome=o, **k)
    out(stage='probe_done', attached=plan[-1] == 'attached', attempts=len(plan), probe_session_revoked=True)
'''

FAKE_VMCTL = r'''
import base64, json, os, sys
a = sys.argv[1:]
request = a[a.index('--request') + 1]
job = json.load(sys.stdin)
with open(os.environ['FAKE_LOG'], 'a') as f:
    f.write(json.dumps({'tool': 'vmctl', 'request': request, 'argv': job['argv'][:2]}) + '\n')
s = os.environ.get('FAKE_SCENARIO', '')
sys.stderr.write('API detail with private-cookie\n')
if job['argv'][0] == '/bin/cat':
    text = os.environ['FAKE_BOOT_AFTER' if request.endswith('boot-after') else 'FAKE_BOOT'] + '\n'
elif 'written=commit.json' in job['argv'][2]:
    if s == 'j2_write_refused':
        text = 'refused: journal state\n'
    else:
        text = 'written=commit.json\n'
elif request.endswith('j2-released'):
    text = 'target=absent\nnames=allocated.json intent.json prepared.json release.json released.json \nquarantine=\n'
elif request.endswith('j2-recovered'):
    text = 'target=present\nnames=allocated.json commit.json committed.json intent.json prepared.json \nquarantine=\n'
else:
    names = 'allocated.json intent.json payload prepared.json '
    quarantine = 'torn_record.commit.json.0123456789abcdef torn_record.commit.json.0123456789abcdef.json '
    if s == 'j2_not_quarantined':
        names, quarantine = 'allocated.json commit.json intent.json payload prepared.json ', ''
    text = 'target=%%s\nnames=%%s\nquarantine=%%s\nentry=intent.json:900:600:0:1\n' %% ('present' if s == 'j2_published' else 'absent', names, quarantine)
code = 2 if text.startswith('refused') else 0
print(json.dumps({'status': 'completed', 'result': {'exit_code': code, 'timed_out': False, 'truncated': False, 'stdout': base64.b64encode(text.encode()).decode()}}))
'''

FAKE_DOCKER = r'''
import json, os, sys
a = sys.argv[1:]
with open(os.environ['FAKE_LOG'], 'a') as f:
    f.write(json.dumps({'tool': 'docker', 'argv': a[:2]}) + '\n')
s = os.environ.get('FAKE_SCENARIO', '')
state = os.environ['FAKE_STATE']
name = '%(container)s'
if a[0] == 'ps':
    print(name)
    if s == 'b1_two_containers':
        print('ac-m3-executor-' + 'd' * 32)
elif a[0] == 'inspect':
    print(json.dumps([{'Name': '/' + name, 'Id': 'e' * 64, 'State': {'Running': True}, 'Config': {'Labels': {'agents-cloud.m3.executor': 'token'}}}]))
elif a[0] == 'exec':
    script = a[4]
    if 'snapshot=complete' in script:
        if not os.path.exists(state):
            print('browser=4242:777')
            if s == 'b1_two_browsers':
                print('browser=4243:778')
        print('snapshot=complete')
    else:
        assert a[6:] == ['4242', '777'], a
        if s == 'b1_kill_fails':
            print('refused: start time differs'); sys.exit(2)
        open(state, 'w').close()
        if s != 'b1_kill_silent':
            print('killed')
'''


def write_exec(path, body):
    path.write_text('#!%s -I\n%s' % (sys.executable, body))
    path.chmod(0o700)
    return hashlib.sha256(path.read_bytes()).hexdigest()


class Tree:
    def __init__(self):
        self.root = Path(tempfile.mkdtemp(prefix='lw2-test-', dir=os.environ.get('HOME')))
        self.root.chmod(0o700)
        for d in ('evidence', 'state', 'work', 'bin'):
            (self.root / d).mkdir(mode=0o700)
        self.ca = self.root / 'ca.pem'
        self.ca.write_text('ca')
        self.ca.chmod(0o600)
        subs = {'terminal': TERMINAL, 'epoch': EPOCH, 'transfer': TRANSFER, 'recovery': RECOVERY, 'container': CONTAINER}
        self.client_sha = write_exec(self.root / 'bin' / 'client', FAKE_CLIENT % subs)
        self.vmctl_sha = write_exec(self.root / 'bin' / 'vmctl', FAKE_VMCTL % subs)
        write_exec(self.root / 'bin' / 'docker', FAKE_DOCKER % subs)
        self.log = self.root / 'log.jsonl'
        self.log.touch()

    def env(self, case, **over):
        e = {'CASE': case, 'RUN': RUN, 'ORIGIN': 'https://127.0.0.1:18443', 'CA_FILE': str(self.ca),
             'STATE_DIR': str(self.root / 'state'), 'PROJECT': PROJECT, 'MACHINE': MACHINE,
             'CLIENT': str(self.root / 'bin' / 'client'), 'CLIENT_SHA256': self.client_sha, 'EVIDENCE': str(self.root / 'evidence')}
        if case == 'B1':
            e.update(DOCKER=str(self.root / 'bin' / 'docker'), CONTAINER=CONTAINER, WORK_DIR=str(self.root / 'work'), PHASE='initial',
                     LAB_CONFIRM='--lab-confirm=B1:%s:%s:%s' % (CONTAINER, MACHINE, RUN))
        else:
            e.update(GUEST_BOOT_ID=BOOT, VMCTL=str(self.root / 'bin' / 'vmctl'), VMCTL_SHA256=self.vmctl_sha,
                     LAB_CONFIRM='--lab-confirm=%s:%s:%s' % (case, MACHINE, RUN))
        e.update(over)
        return {k: v for k, v in e.items() if v is not None}

    def calls(self, tool=None):
        rows = [json.loads(l) for l in self.log.read_text().splitlines()]
        return [r for r in rows if tool is None or r['tool'] == tool]

    def receipt(self, case='L3'):
        p = self.root / 'evidence' / ('%s-%s.json' % (case, RUN))
        self.assert_private(p)
        return json.loads(p.read_text())

    def assert_private(self, p):
        s = p.lstat()
        assert stat.S_IMODE(s.st_mode) == 0o600, oct(s.st_mode)

    def cleanup(self):
        shutil.rmtree(str(self.root), ignore_errors=True)


class DriverTest(unittest.TestCase):
    def setUp(self):
        self.t = Tree()
        self.addCleanup(self.t.cleanup)
        self.scenario('')
        p = mock.patch.multiple(lw2, L3_HOLD_S=0.2, B1_STAGE_WAIT_S=2)
        p.start()
        self.addCleanup(p.stop)

    def scenario(self, name, boot_after=BOOT):
        p = mock.patch.dict(os.environ, {'FAKE_SCENARIO': name, 'FAKE_LOG': str(self.t.log), 'FAKE_BOOT': BOOT,
                                         'FAKE_BOOT_AFTER': boot_after, 'FAKE_STATE': str(self.t.root / 'killed')})
        p.start()
        self.addCleanup(p.stop)

    def run_case(self, case, **over):
        with mock.patch('sys.stdout'), mock.patch('sys.stderr') as err:
            code = lw2.main(self.t.env(case, **over))
        self.stderr = ''.join(c.args[0] for c in err.write.call_args_list)
        return code

    def progress(self, stage, phase='initial', recorded=None, receipt=NONCE, request=None):
        p = self.t.root / 'work' / ('%s-browser-progress.json' % phase)
        p.write_text(json.dumps({'version': 1, 'phase': recorded or phase, 'receipt_id': receipt, 'stage': stage, 'memory': {'x': 1}}))
        p.chmod(0o600)
        q = self.t.root / 'work' / ('%s-browser-request.json' % phase)
        binding = {'phase': phase, 'project_id': PROJECT, 'machine_id': MACHINE, 'generation': 1, 'receipt_id': NONCE}
        binding.update(request or {})
        q.write_text(json.dumps(binding))
        q.chmod(0o600)

    def no_secret(self, case):
        raw = (self.t.root / 'evidence' / ('%s-%s.json' % (case, RUN))).read_text()
        self.assertNotIn('private-cookie', raw)
        self.assertNotIn('cookie', raw)

    # ---- refusals: nothing runs ----

    def assert_refused(self, case, **over):
        code = self.run_case(case, **over)
        self.assertEqual(code, 2, over)
        self.assertTrue(self.stderr.startswith('refused: '), self.stderr)
        self.assertEqual(self.t.calls(), [])
        self.assertEqual(list((self.t.root / 'evidence').iterdir()), [])

    def test_every_variable_is_required_and_validated(self):
        for key in ('CASE', 'RUN', 'LAB_CONFIRM', 'ORIGIN', 'CA_FILE', 'STATE_DIR', 'PROJECT', 'MACHINE', 'CLIENT', 'CLIENT_SHA256',
                    'EVIDENCE', 'GUEST_BOOT_ID', 'VMCTL', 'VMCTL_SHA256'):
            self.assert_refused('L3', **{key: None})
        for key in ('DOCKER', 'CONTAINER', 'WORK_DIR', 'PHASE'):
            self.assert_refused('B1', **{key: None})
        for key, bad in (('CASE', 'L4'), ('RUN', 'Bad Run'), ('ORIGIN', 'https://10.0.0.1:18443'), ('ORIGIN', 'http://127.0.0.1:18443'),
                         ('PROJECT', 'x' * 32), ('MACHINE', MACHINE.upper()), ('GUEST_BOOT_ID', 'boot'), ('CLIENT_SHA256', 'a' * 63),
                         ('EVIDENCE', str(self.t.root / 'evidence') + '/../evidence'), ('CA_FILE', 'relative.pem')):
            self.assert_refused('L3', **{key: bad})
        self.assert_refused('B1', CONTAINER='ac-m3-executor-x')
        self.assert_refused('B1', PHASE='deleted')
        self.assert_refused('B1', PHASE='cold')

    def test_lab_confirm_must_name_the_case_target_and_run(self):
        for bad in ('--lab-confirm=L3:%s:%s' % (MACHINE, RUN + 'x'), '--lab-confirm=U1:%s:%s' % (MACHINE, RUN),
                    '--lab-confirm=L3:%s:%s' % (PROJECT, RUN), '--lab-confirm=L3:%s' % RUN, 'yes'):
            self.assert_refused('L3', LAB_CONFIRM=bad)
        self.assert_refused('B1', LAB_CONFIRM='--lab-confirm=B1:%s:%s' % (MACHINE, RUN))
        self.assert_refused('B1', LAB_CONFIRM='--lab-confirm=B1:%s:%s:%s' % ('ac-m3-executor-' + 'd' * 32, MACHINE, RUN))

    def test_another_cases_inputs_are_refused(self):
        self.assert_refused('L3', DOCKER='/usr/bin/docker')
        self.assert_refused('J2', CONTAINER=CONTAINER)
        self.assert_refused('B1', VMCTL=str(self.t.root / 'bin' / 'vmctl'))
        self.assert_refused('B1', GUEST_BOOT_ID=BOOT)

    def test_private_paths_and_pins(self):
        (self.t.root / 'evidence').chmod(0o755)
        self.assert_refused('L3')
        (self.t.root / 'evidence').chmod(0o700)
        self.t.ca.chmod(0o644)
        self.assert_refused('L3')
        self.t.ca.chmod(0o600)
        (self.t.root / 'state').chmod(0o750)
        self.assert_refused('U1')
        (self.t.root / 'state').chmod(0o700)
        self.assert_refused('L3', CLIENT_SHA256='0' * 64)
        self.assert_refused('L3', VMCTL_SHA256='0' * 64)
        (self.t.root / 'work').chmod(0o755)
        self.assert_refused('B1')

    def test_one_shot_per_case_and_run(self):
        self.assertEqual(self.run_case('U1'), 0)
        before = self.t.calls()
        self.assertEqual(self.run_case('U1'), 2)
        self.assertIn('one shot', self.stderr)
        self.assertEqual(self.t.calls(), before)
        (self.t.root / 'evidence' / ('U1-%s.json' % RUN)).unlink()
        self.assertEqual(self.run_case('U1'), 2)
        self.assertEqual(self.t.calls(), before)

    # ---- L3 ----

    def test_l3_pass_kills_the_sender_and_replays_once(self):
        self.assertEqual(self.run_case('L3'), 0)
        r = self.t.receipt('L3')
        self.assertEqual((r['verdict'], r['reasons'], r['injected']), ('pass', [], True))
        self.assertEqual(r['send_exit'], -signal.SIGKILL)
        self.assertEqual((r['guest_boot_before'], r['guest_boot_after']), (BOOT, BOOT))
        clients = [c['argv'] for c in self.t.calls('client')]
        self.assertEqual([a[a.index('--mode') + 1] for a in clients], ['l3-send', 'l3-replay'])
        replay = clients[1]
        self.assertEqual(replay[replay.index('--marker') + 1], '/tmp/lw2-l3-' + 'e' * 32)
        self.assertEqual([c['request'] for c in self.t.calls('vmctl')], ['lw2-l3-%s-boot-before' % RUN, 'lw2-l3-%s-boot-after' % RUN])
        self.assertTrue(r['client_killed_at'] > r['input_sent_at'])
        self.no_secret('L3')

    def test_l3_double_side_effect_fails(self):
        self.scenario('l3_double')
        self.assertEqual(self.run_case('L3'), 1)
        self.assertEqual(self.t.receipt('L3')['reasons'], ['not exactly one side effect'])

    def test_l3_input_that_never_ran_is_not_a_lost_response(self):
        self.scenario('l3_not_run_before')
        self.assertEqual(self.run_case('L3'), 1)
        self.assertEqual(self.t.receipt('L3')['reasons'], ['the input did not run before the replay: no lost response'])

    def test_l3_unknown_is_not_the_expected_row(self):
        self.scenario('l3_unknown')
        self.assertEqual(self.run_case('L3'), 1)
        self.assertIn('replay answered unknown', self.t.receipt('L3')['reasons'])

    def test_l3_sender_that_ends_on_its_own_fails(self):
        self.scenario('l3_exits')
        self.assertEqual(self.run_case('L3'), 1)
        r = self.t.receipt('L3')
        self.assertEqual(r['send_exit'], 1)
        self.assertEqual(r['reasons'], ['the send client was not ended by SIGKILL'])

    def test_l3_wrong_guest_boot_runs_nothing(self):
        self.assertEqual(self.run_case('L3', GUEST_BOOT_ID=OTHER_BOOT), 3)
        r = self.t.receipt('L3')
        self.assertEqual((r['verdict'], r['injected']), ('not_run', False))
        self.assertEqual(self.t.calls('client'), [])

    def test_l3_boot_change_is_a_stop(self):
        self.scenario('', boot_after=OTHER_BOOT)
        self.assertEqual(self.run_case('L3'), 1)
        self.assertIn('guest boot ID changed (stop condition)', self.t.receipt('L3')['reasons'])

    def test_l3_send_failure_before_the_mutation(self):
        self.scenario('l3_nosend')
        self.assertEqual(self.run_case('L3'), 4)
        r = self.t.receipt('L3')
        self.assertEqual((r['verdict'], r['injected']), ('error', False))
        self.assertEqual(len(self.t.calls('client')), 1)

    # ---- U1 ----

    def test_u1_pass(self):
        self.assertEqual(self.run_case('U1'), 0)
        r = self.t.receipt('U1')
        self.assertEqual((r['verdict'], r['injected']), ('pass', True))
        self.no_secret('U1')

    def test_u1_failures(self):
        for scenario, reason in (('u1_replaced', 'the shell or epoch was replaced'), ('u1_unconsumed', 'the UNKNOWN sequence was not consumed'),
                                 ('u1_retry_written', 'the exact retry was not answered UNKNOWN again'),
                                 ('u1_idle', 'terminal not closed with 4000 session_ended')):
            with self.subTest(scenario):
                self.setUp()
                self.scenario(scenario)
                self.assertEqual(self.run_case('U1'), 1)
                self.assertEqual(self.t.receipt('U1')['reasons'], [reason])

    # ---- J2 ----

    def test_j2_pass(self):
        self.assertEqual(self.run_case('J2'), 0)
        r = self.t.receipt('J2')
        self.assertEqual((r['verdict'], r['transfer_id'], r['write']['written']), ('pass', TRANSFER, True))
        self.assertEqual(r['observe']['names'], lw2.J2_NAMES_BEFORE.split())
        self.assertEqual(len(r['observe']['quarantine']), 2)
        self.assertEqual(r['recovery']['transfer_id'], RECOVERY)
        self.assertEqual([c['request'].rsplit('-', 1)[-1] for c in self.t.calls('vmctl')], ['before', 'write', 'observe', 'released', 'recovered', 'after'])
        calls = self.t.calls('client')
        modes = [c['argv'][c['argv'].index('--mode') + 1] for c in calls]
        self.assertEqual(modes, ['j2-stage', 'j2-commit', 'j2-status', 'j2-release', 'j2-stage', 'j2-commit'])
        transfers = [c['argv'][c['argv'].index('--transfer') + 1] for c in calls if '--transfer' in c['argv']]
        self.assertEqual(transfers, [TRANSFER, TRANSFER, TRANSFER, RECOVERY])
        first, second = calls[0]['argv'], calls[4]['argv']
        for stage in (first, second):
            self.assertRegex(stage[stage.index('--name') + 1], r'^lw2-j2-[0-9a-f]{16}$')
            self.assertRegex(stage[stage.index('--request') + 1], r'^[0-9a-f]{32}$')
        self.assertNotEqual(first[first.index('--name') + 1], second[second.index('--name') + 1])
        self.assertNotEqual(first[first.index('--request') + 1], second[second.index('--request') + 1])
        self.t.assert_private(self.t.root / 'evidence' / ('J2-%s.input' % RUN))
        self.t.assert_private(self.t.root / 'evidence' / ('J2-%s.recovery.input' % RUN))
        self.no_secret('J2')

    def test_j2_failures(self):
        for scenario, reason in (('j2_committed', 'commit was not a typed refusal'), ('j2_untyped', 'commit was not a typed refusal'),
                                 ('j2_published', 'a file was published or the guest read failed'),
                                 ('j2_not_quarantined', 'the malformed record was not quarantined with evidence'),
                                 ('j2_release_refused', 'release did not free the damaged transfer'),
                                 ('j2_recovery_stage_fails', 'the machine did not take a new transfer'),
                                 ('j2_not_recovered', 'the machine did not take a new transfer')):
            with self.subTest(scenario):
                self.setUp()
                self.scenario(scenario)
                self.assertEqual(self.run_case('J2'), 1)
                self.assertIn(reason, self.t.receipt('J2')['reasons'])

    def test_j2_refused_writer_never_commits(self):
        self.scenario('j2_write_refused')
        self.assertEqual(self.run_case('J2'), 1)
        self.assertEqual(self.t.receipt('J2')['reasons'], ['the malformed record was not written'])
        self.assertNotIn('j2-commit', json.dumps(self.t.calls('client')))
        self.assertNotIn('j2-release', json.dumps(self.t.calls('client')))

    def test_j2_unprepared_transfer_is_not_run(self):
        self.scenario('j2_stage_fails')
        self.assertEqual(self.run_case('J2'), 3)
        self.assertEqual([c['request'].rsplit('-', 1)[-1] for c in self.t.calls('vmctl')], ['before'])

    # ---- B1 ----

    def test_b1_pass(self):
        self.progress('desktop_renewal')
        failure = self.t.root / 'work' / 'initial-browser-failure.json'
        failure.write_text(json.dumps({'stage': 'desktop_renewal', 'classification': 'browser_process_killed', 'error': 'x private-cookie', 'renderer_crashes': 0}))
        self.assertEqual(self.run_case('B1'), 0)
        r = self.t.receipt('B1')
        self.assertEqual((r['verdict'], r['browser_gone'], r['kill']), ('pass', True, {'exit_code': 0, 'killed': True}))
        self.assertEqual(r['release_path'], 'after_busy')
        self.assertEqual(r['adapter_failure'], {'stage': 'desktop_renewal', 'classification': 'browser_process_killed', 'renderer_crashes': 0})
        self.assertEqual(self.t.calls('vmctl'), [])
        self.assertEqual([c['argv'][0] for c in self.t.calls('docker')], ['ps', 'inspect', 'exec', 'exec', 'exec'])
        self.assertEqual([c['argv'] for c in self.t.calls('docker')[2:]], [['exec', 'e' * 64]] * 3)
        self.no_secret('B1')

    def test_b1_immediate_release_passes_and_is_recorded(self):
        self.progress('desktop_renewal')
        self.scenario('b1_immediate')
        self.assertEqual(self.run_case('B1'), 0)
        r = self.t.receipt('B1')
        self.assertEqual([a['outcome'] for a in r['probe'] if a['stage'] == 'attempt'], ['attached'])
        self.assertEqual(r['release_path'], 'immediate')

    def test_b1_refuses_to_kill_unless_exactly_one_target(self):
        for scenario in ('b1_two_containers', 'b1_two_browsers'):
            with self.subTest(scenario):
                self.setUp()
                self.progress('desktop_renewal')
                self.scenario(scenario)
                self.assertEqual(self.run_case('B1'), 3)
                self.assertFalse((self.t.root / 'killed').exists())
                self.assertEqual(self.t.calls('client'), [])

    def test_b1_refuses_a_run_on_another_machine(self):
        for over in ({'machine_id': 'b' * 32}, {'project_id': 'b' * 32}, {'phase': 'cold_restart'}, {'receipt_id': '4' * 32}, {'receipt_id': None}):
            with self.subTest(over):
                self.setUp()
                self.progress('desktop_renewal', request=over)
                self.assertEqual(self.run_case('B1'), 3)
                r = self.t.receipt('B1')
                self.assertEqual((r['verdict'], r['run_bound'], r['injected']), ('not_run', False, False))
                self.assertFalse((self.t.root / 'killed').exists())
                self.assertEqual(self.t.calls('client'), [])
        self.setUp()
        self.progress('desktop_renewal')
        (self.t.root / 'work' / 'initial-browser-request.json').unlink()
        self.assertEqual(self.run_case('B1'), 3)
        self.assertFalse((self.t.root / 'killed').exists())

    def test_b1_waits_for_the_stream_stage(self):
        self.progress('desktop_control')
        self.assertEqual(self.run_case('B1'), 3)
        self.assertEqual(self.t.receipt('B1')['progress_stage'], 'desktop_control')
        self.assertFalse((self.t.root / 'killed').exists())
        self.setUp()
        self.progress('desktop_renewal', phase='cold_restart')
        self.assertEqual(self.run_case('B1'), 3)

    def test_b1_waits_through_another_phases_stage(self):
        self.progress('desktop_renewal', recorded='cold_restart')
        import threading
        t = threading.Timer(0.8, self.progress, ('desktop_renewal',))
        t.start()
        self.addCleanup(t.cancel)
        self.assertEqual(self.run_case('B1'), 0)
        self.assertEqual(self.t.receipt('B1')['progress_stage'], 'desktop_renewal')

    def test_b1_cold_restart_phase_reads_the_adapters_file(self):
        self.progress('desktop_renewal', phase='cold_restart')
        self.assertEqual(self.run_case('B1', PHASE='cold_restart'), 0)
        self.assertEqual(self.t.receipt('B1')['progress_stage'], 'desktop_renewal')

    def test_b1_failures(self):
        for scenario, reason in (('b1_other', 'a refusal other than 4409 attachment_busy before the attach'),
                                 ('b1_never', 'no attach admitted within the probe window'),
                                 ('b1_kill_fails', 'the kill was not delivered'), ('b1_kill_silent', 'the kill was not delivered')):
            with self.subTest(scenario):
                self.setUp()
                self.progress('desktop_renewal')
                self.scenario(scenario)
                self.assertEqual(self.run_case('B1'), 1)
                self.assertIn(reason, self.t.receipt('B1')['reasons'])


class Verdicts(unittest.TestCase):
    J2_Q = ['torn_record.commit.json.0123456789abcdef', 'torn_record.commit.json.0123456789abcdef.json']

    def j2_args(self):
        observe = {'completed': True, 'target': 'absent', 'names': lw2.J2_NAMES_BEFORE.split(), 'quarantine': list(self.J2_Q)}
        status = [{'stage': 'j2-status', 'phase': 'prepared'}]
        ok = [{'stage': 'j2-commit', 'refused': True, 'http_status': 409, 'code': 'conflict'}]
        release = {'exit': 0, 'answer': [{'stage': 'j2-release', 'refused': False, 'phase': 'released'}]}
        recovery = {'observe_released': {'completed': True, 'target': 'absent', 'names': lw2.J2_NAMES_RELEASED.split()},
                    'stage_exit': 0, 'commit_exit': 0,
                    'commit': [{'stage': 'j2-commit', 'refused': False, 'phase': 'committed', 'receipt_state': 'committed'}],
                    'observe': {'completed': True, 'target': 'present', 'names': lw2.J2_NAMES_RECOVERED.split()}}
        return observe, status, ok, release, recovery

    def test_j2_commit_must_say_refused(self):
        observe, status, ok, release, recovery = self.j2_args()
        self.assertEqual(lw2.j2_verdict(True, 0, ok, status, observe, release, recovery), [])
        for bad in (dict(ok[0], refused=False), dict(ok[0], http_status=200), dict(ok[0], code='request_failed'), dict(ok[0], code='<unsafe>')):
            self.assertEqual(lw2.j2_verdict(True, 0, [bad], status, observe, release, recovery), ['commit was not a typed refusal'], bad)

    def test_j2_quarantine_names_must_pair(self):
        observe, status, ok, release, recovery = self.j2_args()
        for q in ([], self.J2_Q[:1], self.J2_Q[::-1], [self.J2_Q[0], 'torn_record.commit.json.fedcba9876543210.json'],
                  ['torn_record.intent.json.0123456789abcdef', 'torn_record.intent.json.0123456789abcdef.json'], self.J2_Q + ['x']):
            self.assertEqual(lw2.j2_verdict(True, 0, ok, status, dict(observe, quarantine=q), release, recovery),
                             ['the malformed record was not quarantined with evidence'], q)
        self.assertEqual(lw2.j2_verdict(True, 0, ok, status, dict(observe, names=lw2.J2_NAMES_AFTER.split()), release, recovery),
                         ['the malformed record was not quarantined with evidence'])

    def test_j2_release_and_recovery_are_required(self):
        observe, status, ok, release, recovery = self.j2_args()
        freed = 'release did not free the damaged transfer'
        taken = 'the machine did not take a new transfer'
        for r, rec, why in ((dict(release, exit=1), recovery, freed), ({'exit': 0, 'answer': []}, recovery, freed),
                            (dict(release, answer=[{'stage': 'j2-release', 'refused': False, 'phase': 'prepared'}]), recovery, freed),
                            (release, dict(recovery, observe_released=dict(recovery['observe_released'], names=lw2.J2_NAMES_BEFORE.split())), freed),
                            (release, dict(recovery, stage_exit=1), taken), (release, dict(recovery, commit_exit=None), taken),
                            (release, dict(recovery, commit=[dict(recovery['commit'][0], receipt_state='')]), taken),
                            (release, dict(recovery, observe=dict(recovery['observe'], target='absent')), taken),
                            (release, dict(recovery, observe=dict(recovery['observe'], names=lw2.J2_NAMES_BEFORE.split())), taken)):
            self.assertEqual(lw2.j2_verdict(True, 0, ok, status, observe, r, rec), [why], (r, rec))
        self.assertEqual(lw2.j2_verdict(True, 0, ok, status, observe, None, {}), [freed, taken])


class Sanitizing(unittest.TestCase):
    def test_clean_keeps_only_allowed_keys_and_safe_scalars(self):
        v = lw2.clean({'stage': 'x', 'cookie': 'c', 'error': 'has space', 'close': {'close_code': 4000, 'ticket': 't', 'close_reason': 'a' * 200},
                       'sequence': 1 << 60, 'marker': ['list']})
        self.assertEqual(v, {'stage': 'x', 'error': '<unsafe>', 'close': {'close_code': 4000, 'close_reason': '<unsafe>'},
                             'sequence': '<unsafe>', 'marker': '<unsafe>'})
        self.assertEqual(lw2.stages(b'not json\n{"stage":"a","cookie":"c"}\n[1]\n'), [{'stage': 'a'}])


LINUX = sys.platform.startswith('linux') and subprocess.run(['stat', '-c', '%a', '/'], capture_output=True).returncode == 0


@unittest.skipUnless(LINUX and os.geteuid() == 0, 'GNU stat, /proc and root (the lab container) only')
class GuestScripts(unittest.TestCase):
    """J2_WRITE and J2_OBSERVE against a relocated /data tree."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, str(self.root), True)
        self.d = self.root / 'data' / '.agents-cloud-file-stream' / TRANSFER
        self.d.mkdir(parents=True, mode=0o700)
        os.chmod(str(self.d), 0o700)
        (self.root / 'data' / 'workspace').mkdir()
        for n in ('intent.json', 'allocated.json', 'prepared.json', 'payload'):
            (self.d / n).write_text('{}')
            (self.d / n).chmod(0o600)

    def sh(self, script, *a):
        body = script.replace('/data/', str(self.root / 'data') + '/')
        return subprocess.run(['/bin/sh', '-c', body, 'sh', *a], capture_output=True, text=True)

    def test_writer_creates_one_private_truncated_record(self):
        r = self.sh(lw2.J2_WRITE, TRANSFER, 'lw2-j2-0123456789abcdef')
        self.assertEqual((r.returncode, r.stdout), (0, 'written=commit.json\n'))
        p = self.d / 'commit.json'
        self.assertEqual(p.read_bytes(), b'{"command":')
        self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o600)
        with self.assertRaises(ValueError):
            json.loads(p.read_text())
        r = self.sh(lw2.J2_WRITE, TRANSFER, 'lw2-j2-0123456789abcdef')
        self.assertEqual((r.returncode, r.stdout), (2, 'refused: journal state\n'))
        self.assertEqual(p.read_bytes(), b'{"command":')

    def test_writer_refuses_a_journal_with_other_transfers(self):
        (self.d.parent / ('3' * 32)).mkdir(mode=0o700)
        r = self.sh(lw2.J2_WRITE, TRANSFER, 'lw2-j2-a')
        self.assertEqual((r.returncode, r.stdout), (2, 'refused: other transfers\n'))
        self.assertFalse((self.d / 'commit.json').exists())

    def test_writer_refusals_write_nothing(self):
        (self.root / 'data' / 'workspace' / 'lw2-j2-target').write_text('x')
        for a, why in (((TRANSFER, 'lw2-j2-target'), 'refused: target exists'), (('../x' + 'a' * 28, 'lw2-j2-a'), 'refused: transfer'),
                       (('a' * 31, 'lw2-j2-a'), 'refused: transfer'), ((TRANSFER, 'other'), 'refused: name'),
                       ((TRANSFER, 'lw2-j2-../x'), 'refused: name'), (('3' * 32, 'lw2-j2-a'), 'refused: journal directory')):
            r = self.sh(lw2.J2_WRITE, *a)
            self.assertEqual((r.returncode, r.stdout), (2, why + '\n'), a)
        os.chmod(str(self.d), 0o755)
        self.assertEqual(self.sh(lw2.J2_WRITE, TRANSFER, 'lw2-j2-a').stdout, 'refused: journal mode\n')
        os.chmod(str(self.d), 0o700)
        (self.d / 'payload').unlink()
        self.assertEqual(self.sh(lw2.J2_WRITE, TRANSFER, 'lw2-j2-a').stdout, 'refused: journal state\n')
        self.assertFalse((self.d / 'commit.json').exists())

    def test_observer_reads_names_and_target(self):
        self.sh(lw2.J2_WRITE, TRANSFER, 'lw2-j2-a')
        r = self.sh(lw2.J2_OBSERVE, TRANSFER, 'lw2-j2-a')
        lines = r.stdout.splitlines()
        self.assertEqual(lines[:3], ['target=absent', 'names=' + lw2.J2_NAMES_AFTER, 'quarantine='])
        q = self.root / 'data' / '.agents-cloud-file-stream-quarantine' / TRANSFER
        q.mkdir(parents=True, mode=0o700)
        for n in ('torn_record.commit.json.0123456789abcdef.json', 'torn_record.commit.json.0123456789abcdef'):
            (q / n).write_text('{}')
        self.assertEqual(self.sh(lw2.J2_OBSERVE, TRANSFER, 'lw2-j2-a').stdout.splitlines()[2],
                         'quarantine=torn_record.commit.json.0123456789abcdef torn_record.commit.json.0123456789abcdef.json ')
        self.assertIn('entry=commit.json:11:600:0:1', lines)
        (self.root / 'data' / 'workspace' / 'lw2-j2-a').write_text('x')
        self.assertEqual(self.sh(lw2.J2_OBSERVE, TRANSFER, 'lw2-j2-a').stdout.splitlines()[0], 'target=present')
        self.assertIn(lw2.J2_NAMES_BEFORE, lw2.J2_WRITE)


@unittest.skipUnless(LINUX, 'Linux /proc only')
class ContainerScripts(unittest.TestCase):
    """B1_SNAP and B1_KILL against owned fake browser processes."""

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, str(self.dir), True)
        chrome = self.dir / 'chrome'
        shutil.copyfile('/bin/sh', str(chrome))
        chrome.chmod(0o700)
        self.main = subprocess.Popen([str(chrome), '-c', 'sleep 60; :'])
        time.sleep(0.1)  # a different start time (clock ticks) from the main process
        self.child = subprocess.Popen([str(chrome), '-c', 'sleep 60; :', 'x', '--type=renderer'])
        self.flattened = subprocess.Popen([str(chrome), '-c', 'sleep 60; :', 'headless_shell --type=utility --lang=en'])
        for p in (self.main, self.child, self.flattened):
            self.addCleanup(p.wait)
            self.addCleanup(lambda p=p: p.poll() is None and p.kill())
        time.sleep(0.2)

    def snap(self):
        r = subprocess.run(['/bin/sh', '-c', lw2.B1_SNAP], capture_output=True, text=True)
        self.assertEqual(r.stdout.splitlines()[-1], 'snapshot=complete')
        return [l for l in r.stdout.splitlines() if l.startswith('browser=')]

    def test_snapshot_lists_only_the_main_process_and_kill_checks_identity(self):
        found = self.snap()
        mine = [l for l in found if l.startswith('browser=%d:' % self.main.pid)]
        self.assertEqual(len(mine), 1, found)
        self.assertFalse([l for l in found if l.startswith('browser=%d:' % self.child.pid)])
        self.assertFalse([l for l in found if l.startswith('browser=%d:' % self.flattened.pid)])
        pid, start = mine[0][len('browser='):].split(':')
        kill = lambda *a: subprocess.run(['/bin/sh', '-c', lw2.B1_KILL, 'sh', *a], capture_output=True, text=True)
        self.assertEqual(kill(pid, str(int(start) + 1)).stdout, 'refused: start time differs\n')
        self.assertEqual(kill(str(self.child.pid), start).stdout, 'refused: start time differs\n')
        self.assertEqual(kill(pid, 'x').stdout, 'refused: identity\n')
        for child in (self.child, self.flattened):
            ticks = Path('/proc/%d/stat' % child.pid).read_text().rsplit(')', 1)[1].split()[19]
            self.assertEqual(kill(str(child.pid), ticks).stdout, 'refused: not a browser main process\n')
            self.assertIsNone(child.poll())
        self.assertIsNone(self.main.poll())
        self.assertEqual(kill(pid, start).stdout, 'killed\n')
        self.assertEqual(self.main.wait(5), -signal.SIGKILL)
        self.assertIsNone(self.child.poll())
        self.assertFalse([l for l in self.snap() if l.startswith('browser=%d:' % self.main.pid)])


if __name__ == '__main__':
    unittest.main()
