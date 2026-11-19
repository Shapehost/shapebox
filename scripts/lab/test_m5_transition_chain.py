"""Tests of the M5 transition chain driver (G14), against fakes.

  /usr/bin/python3 -B -m unittest discover -s scripts/lab -p test_m5_transition_chain.py

Mac-side, Python 3.9, no root, no network. Every end-to-end test runs the driver
as `python3 -I` in --dry-run mode against scripts/lab/testdata/m5_chain_fakes
(fake vmctl, QGA runner and upload tool sharing a fake clock file). The fake
QGA runner first runs each composed payload, the real deliver.sh or
observe-qualification.sh, under /bin/bash 3.2: it must reach the payload's own
root/host check, so every value the driver composes is validated by the real
payload. The fakes log each call, which proves that every step is attempted at
most once and that nothing is sent after a stop.
"""
import calendar
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

LAB = Path(__file__).resolve().parent
ROOT = LAB.parents[1]
DRIVER = LAB / 'm5_transition_chain.py'
FAKES = LAB / 'testdata' / 'm5_chain_fakes'
MAKE = runpy.run_path(str(FAKES / 'make_dry_run.py'))
build, IDS, T0 = MAKE['build'], MAKE['IDS'], MAKE['T0']
D = runpy.run_path(str(DRIVER), run_name='m5_transition_chain')
PY = sys.executable
FULL = ['checkpoint', 'observe', 'upload', 'evidence', 'prepare', 'accept', 'admit', 'command-hash', 'launch']


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='m5chain-'))
        self.addCleanup(shutil.rmtree, str(self.tmp), True)
        # Planted modules: a driver that imported from its cwd or script dir would fail.
        self.cwd = self.tmp / 'cwd'
        self.cwd.mkdir()
        for name in ('json', 'hashlib', 'subprocess', 'argparse'):
            (self.cwd / (name + '.py')).write_text('raise SystemExit("planted %s imported")\n' % name)
        self.n = 0

    def env(self, scenario=None, config=None, **kw):
        self.n += 1
        self.b = build(self.tmp / ('dr%d' % self.n), scenario=scenario, config=config, **kw)
        return self.b

    def drive(self, *args, gate='h6e', review=None, extra=()):
        b = self.b
        cmd = [PY, '-I', str(DRIVER)] + list(args)
        if args[0] in ('run', 'check'):
            cmd += ['--dry-run', '--config', str(b['config']), '--clock-file', str(b['clock'])]
        if args[0] == 'run':
            cmd += ['--work-root', str(b['work']), '--gate', gate]
            if review:
                cmd += ['--after-review', review]
        if args[0] == 'status':
            cmd += ['--work-root', str(b['work'])]
        cmd += list(extra)
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=120, cwd=str(self.cwd),
                           env={'PATH': '/usr/bin:/bin', 'HOME': str(self.tmp), 'LC_ALL': 'C'})
        self.assertEqual(p.stderr, '', p.stderr)
        out = {}
        for line in p.stdout.splitlines():
            if '=' in line and not line.startswith(' '):
                k, v = line.split('=', 1)
                out.setdefault(k, v)
        return p.returncode, out, p.stdout

    def calls(self):
        f = self.b['calls']
        return [json.loads(l) for l in f.read_text().splitlines()] if f.exists() else []

    def ops(self):
        return [c['op'] for c in self.calls()]

    def state(self, run='r1'):
        return json.loads((self.b['work'] / run / 'state.json').read_text())

    def set_clock(self, t):
        self.b['clock'].write_text(repr(t))

    def assert_stop(self, result, code, settlement, exit_code, ops):
        rc, out, text = result
        self.assertEqual((rc, out.get('stop'), out.get('settlement')), (exit_code, code, settlement), text)
        self.assertEqual(out.get('chain_exit'), str(exit_code))
        self.assertEqual(self.ops(), ops)
        s = self.state()
        self.assertEqual((s['phase'], s['stop'], s['settlement'], s['exit'], s['in_flight']), ('stopped', code, settlement, exit_code, None))
        self.assertIn(D['SETTLEMENT'][settlement][1], text)


class HappyPath(Base):
    def test_full_chain_once_with_values_from_previous_outputs(self):
        self.env()
        rc, out, text = self.drive('run')
        self.assertEqual(rc, 0, text)
        self.assertEqual(out['phase'], 'completed')
        self.assertEqual(self.ops(), FULL)
        calls = {c['op']: c for c in self.calls()}
        dt = self.b['scenario']['delivery_tool_sha256']
        for op, work in (('evidence', 'evidence-r1'), ('accept', 'accept-r1'), ('launch', 'launch-r1')):
            h = calls[op]['header']
            self.assertEqual((h['GATE'], h['MODE'], h['WORK'], h['TOOL8'], h['TOOL_SHA'], h['DAY']),
                             ('h6e', 'deliver', work, dt[:8], dt, '20261119'))
            self.assertEqual((h['NODE_SHA'], h['NODE_UNIT_SHA']), (MAKE['HELPER_B'], MAKE['NODE_UNIT_B']))
        self.assertEqual(calls['evidence']['header']['INPUT'], 'selectors-r1.json')
        self.assertEqual(calls['upload']['target'], '/opt/agents-cloud-lab/m5-delivery-%s-20261119/inputs/selectors-r1.json' % dt[:8])
        self.assertEqual((calls['accept']['header']['PREPARATION'], calls['accept']['header']['EVIDENCE_SHA']),
                         (IDS['preparation'], IDS['evidence_sha']))
        self.assertEqual((calls['launch']['header']['CHECKPOINT'], calls['launch']['header']['COMMAND_SHA']),
                         (IDS['checkpoint'], IDS['command_sha']))
        self.assertEqual(calls['observe']['header'], {'STATE': D['M5_STATE']})
        self.assertEqual((calls['prepare']['request'], calls['admit']['request']), ('m5-20261120-r1-prepare', 'm5-20261120-r1-transition'))
        run = self.b['work'] / 'r1'
        sel = json.loads((run / 'files' / 'selectors.json').read_text())
        self.assertEqual((sel['source_challenge_id'], sel['target_challenge_id']), (IDS['source_challenge'], IDS['target_challenge']))
        self.assertEqual(sel['node_id'], IDS['node'])
        self.assertEqual(sel['policy']['policy_id'], IDS['policy'])
        self.assertEqual(sel['prior_ownership']['phase'], 'resume_retryable')
        self.assertEqual(sel['manifest']['checkpoint_id'], IDS['checkpoint'])
        self.assertEqual((run / 'files' / 'selectors.json').read_bytes(),
                         (self.b['fakes'] / 'lab' / ('opt/agents-cloud-lab/m5-delivery-%s-20261119/inputs/selectors-r1.json' % dt[:8])).read_bytes())
        prep = json.loads((run / 'files' / 'prepare-input.json').read_text())
        self.assertEqual((prep['policy_id'], prep['artifact_policy_id']), (IDS['policy'], '0b' * 16))
        self.assertEqual(json.loads((run / 'files' / 'admit-input.json').read_text()), {'preparation_id': IDS['preparation']})
        s = self.state()
        self.assertEqual((s['phase'], s['exit'], s['admission_sent'], s['gate']), ('completed', 0, True, 'h6e'))
        self.assertEqual([x['step'] for x in s['sent']], ['upload', 'evidence', 'prepare', 'accept', 'admit', 'launch'])
        self.assertEqual(s['ids']['transition_command_sha256'], IDS['command_sha'])
        steps = sorted(p.name for p in (run / 'steps').iterdir())
        self.assertEqual(steps, ['01-preflight.json', '02-read-checkpoint.json', '03-select-target.json', '04-upload-selectors.json',
                                 '05-i2-evidence.json', '06-i3-prepare.json', '07-i3-accept.json', '08-i4-admit.json',
                                 '09-i4-command-hash.json', '10-i5-launch.json'])
        for name in steps[2:]:
            rec = json.loads((run / 'steps' / name).read_text())
            self.assertTrue(all(c['ok'] for c in rec.get('checks', [])), (name, rec.get('checks')))
            self.assertTrue(rec['dry_run'])
        index = json.loads((run / 'evidence-index.json').read_text())
        for p in run.rglob('*'):
            mode = p.stat().st_mode & 0o777
            if p.is_file() and p.parent.parent.name != 'qga':
                self.assertEqual(mode, 0o600, p)
                if p.name not in ('evidence-index.json', 'state.json'):
                    self.assertEqual(index[str(p.relative_to(run))], hashlib.sha256(p.read_bytes()).hexdigest())
            elif p.is_dir() and p.parent == run:
                self.assertEqual(mode, 0o700, p)

    def test_no_state_directory_content_reaches_the_evidence(self):
        self.env()
        secret = 'session-cookie-' + 'Zq9' * 10
        (Path(json.loads(self.b['config'].read_text())['admin_state_dir']) / 'session.json').write_text(secret)
        self.assertEqual(self.drive('run')[0], 0)
        for p in (self.b['work'] / 'r1').rglob('*'):
            if p.is_file():
                self.assertNotIn(secret, p.read_text(errors='replace'), p)

    def test_selection_takes_the_newest_acceptance_not_an_older_one(self):
        self.env(scenario={'observe': {'newest': IDS['older_challenge']}})
        # The fake reports the older (H.3) challenge as newest but the node holds the renewed one.
        self.assert_stop(self.drive('run'), 'target_qualification_invalid', 'none', 2, ['checkpoint', 'observe'])

    def test_check_is_read_only(self):
        self.env()
        rc, out, text = self.drive('check')
        self.assertEqual((rc, out['go'], out['check_exit']), (0, 'True', '0'), text)
        self.assertEqual(self.ops(), [])
        self.assertFalse(self.b['work'].exists())


class W5GoNoGo(Base):
    def test_three_deliveries_plus_launch_must_fit_in_ten_minutes(self):
        self.env(w3_wall_ms=(140000, 100000), launch_allowance_s=180)       # 3 x 140 + 180 = 600: go
        rc, out, text = self.drive('check')
        self.assertEqual((rc, out['three_deliveries_plus_launch_s'], out['go']), (0, '600.0', 'True'), text)
        self.env(w3_wall_ms=(140001, 100000), launch_allowance_s=180)       # 600.003: no-go
        for cmd in ('check', 'run'):
            rc, out, text = self.drive(cmd)
            self.assertEqual(rc, 2, text)
            self.assertIn('refused: w5_timing_no_go: 3 x 140.001 s + 180 s = 600.003 s > 600 s', text)
        self.assertEqual(self.ops(), [])
        self.assertFalse(self.b['work'].exists())

    def test_only_measured_passing_w3_deliveries_count(self):
        for body in ('delivery_wall_ms=2000\ndelivery_pass=false\ntool_exit=4\n', 'delivery_pass=true\ntool_exit=0\n',
                     'delivery_wall_ms=abc\ndelivery_pass=true\ntool_exit=0\n'):
            self.env()
            Path(json.loads(self.b['config'].read_text())['w3_delivery_outputs'][1]).write_text(body)
            rc, _, text = self.drive('run')
            self.assertEqual(rc, 2, text)
            self.assertIn('is not a measured passing delivery', text)
            self.assertEqual(self.ops(), [])

    def test_launch_allowance_is_bounded(self):
        for value in (59, 601):
            self.env(config={'launch_allowance_s': value})
            rc, _, text = self.drive('check')
            self.assertEqual(rc, 2)
            self.assertIn('launch_allowance_s must be 60..600', text)


class TargetSelection(Base):
    # The acceptance's age is measured when I.2 starts: the observation takes 4 s on the fake clock.
    def test_acceptance_at_most_two_minutes_old(self):
        self.env(scenario={'observe': {'age_s': 116}})                     # 120 s at I.2: allowed
        self.assertEqual(self.drive('run')[0], 0)
        self.env(scenario={'observe': {'age_s': 117}})                     # 121 s: stale
        self.assert_stop(self.drive('run'), 'target_qualification_stale', 'none', 2, ['checkpoint', 'observe'])

    def test_pending_renewal_at_node_or_cp_stops(self):
        for observe in ({'pending_node': True}, {'pending_cp': 1}):
            self.env(scenario={'observe': observe})
            self.assert_stop(self.drive('run'), 'target_qualification_pending', 'none', 2, ['checkpoint', 'observe'])

    def test_target_must_be_helper_b_and_the_node_current_acceptance(self):
        for observe in ({'lane_helper': MAKE['HELPER_A']}, {'node_exe': MAKE['HELPER_A']}, {'node_accepted': IDS['older_challenge']},
                        {'ready': 'false'}, {'newest': IDS['source_challenge']}, {'no_newest': True}):
            self.env(scenario={'observe': observe})
            self.assert_stop(self.drive('run'), 'target_qualification_invalid', 'none', 2, ['checkpoint', 'observe'])

    def test_clock_skew_and_boot_change_stop_before_sending(self):
        self.env(scenario={'observe': {'guest_offset_s': 7}})
        self.assert_stop(self.drive('run'), 'clock_skew', 'none', 2, ['checkpoint', 'observe'])
        self.env(scenario={'observe': {'boot_id': '0' * 8 + '-0000-0000-0000-' + '0' * 12}})
        self.assert_stop(self.drive('run'), 'boot_changed', 'none', 2, ['checkpoint', 'observe'])

    def test_checkpoint_must_be_the_retired_resume_retryable_one(self):
        self.env(scenario={'behave': {'checkpoint': 'wrong_phase'}})
        self.assert_stop(self.drive('run'), 'checkpoint_unusable', 'none', 2, ['checkpoint'])

    def test_renewal_timing_fits_the_chain_or_stops_before_i2(self):
        # need(evidence) = upload 60 + 3 deliveries + 2 vmctl 90 + hash 15 + launch allowance 180 + margin 120,
        # with the delivery cost before any chain delivery = W3 max 2.99 s + the 4 s observation = 6.99 s.
        # I.2 starts 34 s after the acceptance; vary its validity around the boundary.
        need = 60 + 3 * 6.99 + 90 + 15 + 180 + 120
        self.env(scenario={'observe': {'validity_s': int(34 + need + 1)}})
        self.assertEqual(self.drive('run')[0], 0)
        self.env(scenario={'observe': {'validity_s': int(34 + need)}})
        self.assert_stop(self.drive('run'), 'deadline_evidence', 'none', 2, ['checkpoint', 'observe'])


class Deadlines(Base):
    def test_evidence_overrun_stops_before_prepare(self):
        self.env(scenario={'durations': {'evidence': 600}})
        self.assert_stop(self.drive('run'), 'deadline_prepare', 'before_admission', 3, ['checkpoint', 'observe', 'upload', 'evidence'])

    def test_prepare_overrun_stops_before_acceptance_at_seven_minutes(self):
        # The acceptance must finish (one delivery cost, 9 s) by prepare + 420 s.
        self.env(scenario={'durations': {'prepare': 411}, 'observe': {'validity_s': 3000}})
        self.assertEqual(self.drive('run')[0], 0)
        self.env(scenario={'durations': {'prepare': 412}, 'observe': {'validity_s': 3000}})
        self.assert_stop(self.drive('run'), 'deadline_accept', 'before_admission', 3,
                         ['checkpoint', 'observe', 'upload', 'evidence', 'prepare'])

    def test_acceptance_overrun_stops_before_admission_at_seven_minutes(self):
        self.env(scenario={'durations': {'accept': 419}, 'observe': {'validity_s': 3000}})
        self.assertEqual(self.drive('run')[0], 0)
        self.env(scenario={'durations': {'accept': 420}, 'observe': {'validity_s': 3000}})
        self.assert_stop(self.drive('run'), 'deadline_admit', 'before_admission', 3,
                         ['checkpoint', 'observe', 'upload', 'evidence', 'prepare', 'accept'])
        self.assertFalse(self.state()['admission_sent'])

    def test_admission_is_sent_only_if_the_launch_still_fits(self):
        # A slow acceptance (its wall time becomes the delivery cost) leaves no room for I.5: stop before I.4.
        self.env(scenario={'durations': {'accept': 300}})
        self.assert_stop(self.drive('run'), 'deadline_admit', 'before_admission', 3,
                         ['checkpoint', 'observe', 'upload', 'evidence', 'prepare', 'accept'])

    def test_stop_between_admission_and_launch_then_settlement_only(self):
        # The admission returns, but the clock jumped past its bound (only a clock anomaly can do this).
        self.env(scenario={'durations': {'admit': 600}})
        result = self.drive('run')
        self.assert_stop(result, 'deadline_launch', 'admitted_not_launched', 3,
                         ['checkpoint', 'observe', 'upload', 'evidence', 'prepare', 'accept', 'admit', 'command-hash'])
        s = self.state()
        self.assertTrue(s['admission_sent'])
        self.assertEqual((s['ids']['transition_operation_id'], s['ids']['transition_command_sha256']), (IDS['operation'], IDS['command_sha']))
        # After the target acceptance expired: status still names the settlement and its IDs; no chain step runs.
        self.set_clock(T0 + 3600)
        rc, out, text = self.drive('status')
        self.assertEqual(rc, 0)
        self.assertIn('run=r1 phase=stopped admission_sent=true in_flight=None stop=deadline_launch settlement=admitted_not_launched', text)
        self.assertIn('  transition_operation_id=%s' % IDS['operation'], text)
        self.assertIn('  next_run=never; typed settlement only', text)
        for review in (None, 'reviewed: retry'):
            rc, _, text = self.drive('run', review=review)
            self.assertEqual(rc, 2, text)
            self.assertIn('run r1 sent an admission (admitted_not_launched); only its typed settlement may follow', text)
        self.assertEqual(self.ops()[-1], 'command-hash')

    def test_launch_finishing_after_valid_until_fails_the_chain(self):
        self.env(scenario={'durations': {'launch': 900}})
        self.assert_stop(self.drive('run'), 'launch_after_valid_until', 'launched_check_failed', 3, FULL)
        # valid_until is T0 + 871 and the launch starts at T0 + 27; each clock alone decides, within the 5 s skew.
        self.env(scenario={'durations': {'launch': 846}, 'observe': {'guest_offset_s': -4}})   # Mac late, guest early
        self.assert_stop(self.drive('run'), 'launch_after_valid_until', 'launched_check_failed', 3, FULL)
        self.env(scenario={'durations': {'launch': 842}, 'observe': {'guest_offset_s': 4}})    # guest late, Mac early
        self.assert_stop(self.drive('run'), 'launch_after_valid_until', 'launched_check_failed', 3, FULL)
        self.env(scenario={'durations': {'launch': 843}})                                       # finishes 1 s before
        self.assertEqual(self.drive('run')[0], 0)


class GateTimeBoundaries(unittest.TestCase):
    """In-process boundaries of every deadline rule (fast; the same method the CLI runs)."""

    def driver(self, now, **kw):
        d = object.__new__(D['Driver'])
        d.clock = type('C', (), {'now': lambda self: now})()
        d.cfg = {'launch_allowance_s': 180}
        d.rec = {'w3_max_s': 3.0}
        d.observe_wall, d.delivery_walls = 2.0, kw.pop('walls', [])
        d.accepted_at, d.valid_until = kw.pop('accepted_at', 1000.0), kw.pop('valid_until', 1900.0)
        d.prepare_sent, d.preparation_expires = kw.pop('prepare_sent', 0.0), kw.pop('preparation_expires', 1e9)
        return d

    def gate(self, d, step):
        checks = []
        try:
            d.gate_time(step, 'x', checks)
            return 'ok', checks
        except D['Stop'] as s:
            return s.code, checks

    def test_need_per_step(self):
        d = self.driver(0)
        c = 5.0
        self.assertEqual(d.need('launch'), c + 180 + 120)
        self.assertEqual(d.need('admit'), 45 + 15 + c + 180 + 120)
        self.assertEqual(d.need('accept'), c + 45 + 15 + c + 180 + 120)
        self.assertEqual(d.need('prepare'), 45 + c + 45 + 15 + c + 180 + 120)
        self.assertEqual(d.need('evidence'), 60 + c + 45 + c + 45 + 15 + c + 180 + 120)
        self.assertEqual(self.driver(0, walls=[4.0, 30.0]).delivery_cost(), 30.0)

    def test_valid_until_boundary_for_each_step(self):
        for step in ('prepare', 'accept', 'admit', 'launch'):
            need = self.driver(0).need(step)
            self.assertEqual(self.gate(self.driver(1900.0 - need, prepare_sent=1900.0 - need), step)[0], 'ok', step)
            self.assertEqual(self.gate(self.driver(1900.0 - need + 0.001, prepare_sent=1900.0 - need), step)[0], 'deadline_' + step)

    def test_acceptance_age_boundary(self):
        self.assertEqual(self.gate(self.driver(1120.0), 'evidence')[0], 'ok')
        self.assertEqual(self.gate(self.driver(1120.001), 'evidence')[0], 'target_qualification_stale')
        self.assertEqual(self.gate(self.driver(994.0), 'evidence')[0], 'target_qualification_stale')   # 6 s in the future

    def test_seven_minutes_after_prepare(self):
        far = dict(valid_until=1e6, prepare_sent=0.0)
        self.assertEqual(self.gate(self.driver(420.0, **far), 'admit')[0], 'ok')
        self.assertEqual(self.gate(self.driver(420.001, **far), 'admit')[0], 'deadline_admit')
        self.assertEqual(self.gate(self.driver(415.0, **far), 'accept')[0], 'ok')        # + 5 s delivery cost
        self.assertEqual(self.gate(self.driver(415.001, **far), 'accept')[0], 'deadline_accept')

    def test_preparation_expiry_room(self):
        far = dict(valid_until=1e6, prepare_sent=100.0, preparation_expires=200.0)
        self.assertEqual(self.gate(self.driver(155.0, **far), 'admit')[0], 'ok')
        self.assertEqual(self.gate(self.driver(155.001, **far), 'admit')[0], 'deadline_admit')
        self.assertEqual(self.gate(self.driver(150.0, **far), 'accept')[0], 'ok')
        self.assertEqual(self.gate(self.driver(150.001, **far), 'accept')[0], 'deadline_accept')


class Refusals(Base):
    PRE = ['checkpoint', 'observe', 'upload']

    def test_refused_delivery_at_each_step(self):
        self.env(scenario={'behave': {'evidence': 'refused'}})
        self.assert_stop(self.drive('run'), 'delivery_refused', 'before_admission', 3, self.PRE + ['evidence'])
        self.env(scenario={'behave': {'accept': 'refused'}})
        self.assert_stop(self.drive('run'), 'delivery_refused', 'before_admission', 3, self.PRE + ['evidence', 'prepare', 'accept'])
        self.env(scenario={'behave': {'launch': 'refused'}})
        self.assert_stop(self.drive('run'), 'delivery_refused', 'admitted_not_launched', 3, FULL)

    def test_failed_or_uncertain_deliveries(self):
        self.env(scenario={'behave': {'evidence': 'exit4'}})
        self.assert_stop(self.drive('run'), 'delivery_failed', 'before_admission', 3, self.PRE + ['evidence'])
        self.env(scenario={'behave': {'evidence': 'transport'}})
        self.assert_stop(self.drive('run'), 'delivery_uncertain', 'delivery_uncertain_before_admission', 4, self.PRE + ['evidence'])
        self.env(scenario={'behave': {'accept': 'exit3'}})
        self.assert_stop(self.drive('run'), 'delivery_uncertain', 'delivery_uncertain_before_admission', 4,
                         self.PRE + ['evidence', 'prepare', 'accept'])
        for mode, code in (('exit4', 'delivery_failed'), ('exit3', 'delivery_uncertain'), ('transport', 'delivery_uncertain')):
            self.env(scenario={'behave': {'launch': mode}})
            self.assert_stop(self.drive('run'), code, 'launch_uncertain', 4, FULL)

    def test_hung_delivery_is_uncertain_never_retried(self):
        self.env(scenario={'behave': {'evidence': 'hang'}, 'hang_s': 5})
        self.assert_stop(self.drive('run', extra=['--dry-run-timeout', '1']), 'delivery_uncertain',
                         'delivery_uncertain_before_admission', 4, self.PRE + ['evidence'])

    def test_receipts_that_do_not_answer_the_request(self):
        self.env(scenario={'behave': {'evidence': 'mismatch'}})        # node_receipt mismatch: tool_exit 4
        self.assert_stop(self.drive('run'), 'delivery_failed', 'before_admission', 3, self.PRE + ['evidence'])
        self.env(scenario={'behave': {'accept': 'truncated'}})      # typed at lab02, garbled on the way back
        self.assert_stop(self.drive('run'), 'accept_check_failed', 'before_admission', 3,
                         self.PRE + ['evidence', 'prepare', 'accept'])
        self.env(scenario={'provenance': {IDS['source_challenge']: '0f' * 32, IDS['target_challenge']: 'f2' * 32,
                                          IDS['older_challenge']: 'f3' * 32}})
        self.assert_stop(self.drive('run'), 'evidence_check_failed', 'before_admission', 3, self.PRE + ['evidence'])
        self.env(scenario={'evidence_target_provenance': 'f3' * 32})    # evidence bound another target capture
        self.assert_stop(self.drive('run'), 'evidence_check_failed', 'before_admission', 3, self.PRE + ['evidence'])
        self.env(scenario={'behave': {'evidence': 'trailing'}})         # tool_exit=0, but not the last line
        self.assert_stop(self.drive('run'), 'delivery_uncertain', 'delivery_uncertain_before_admission', 4, self.PRE + ['evidence'])

    def test_cp_refusals(self):
        self.env(scenario={'behave': {'upload': 'exit1'}})
        self.assert_stop(self.drive('run'), 'upload_failed', 'before_admission', 3, self.PRE)
        self.env(scenario={'behave': {'prepare': 'exit1'}})
        self.assert_stop(self.drive('run'), 'cp_refused', 'before_admission', 3, self.PRE + ['evidence', 'prepare'])
        self.env(scenario={'cp_offset_s': 30})
        self.assert_stop(self.drive('run'), 'clock_skew', 'before_admission', 3, self.PRE + ['evidence', 'prepare'])
        for mode in ('exit1', 'garbage'):
            self.env(scenario={'behave': {'admit': mode}})
            self.assert_stop(self.drive('run'), 'admission_uncertain', 'admission_uncertain', 4, FULL[:-2])
        self.env(scenario={'behave': {'admit': 'replayed'}})
        self.assert_stop(self.drive('run'), 'admission_check_failed', 'admitted_not_launched', 3, FULL[:-2])
        self.env(scenario={'behave': {'hash': 'exit1'}})
        self.assert_stop(self.drive('run'), 'command_hash_failed', 'admitted_not_launched', 3, FULL[:-1])

    def test_a_driver_killed_during_admission_leaves_it_recorded(self):
        self.env(scenario={'behave': {'admit': 'kill_driver'}})
        rc, _, _ = self.drive('run')
        self.assertEqual(rc, -9)
        s = self.state()
        self.assertEqual((s['admission_sent'], s['in_flight'], s['phase']), (True, 'admit', 'accepted'))
        rc, _, text = self.drive('run', review='x')
        self.assertEqual(rc, 2)
        self.assertIn('run r1 sent an admission (accepted)', text)
        self.assertIn('settlement_row=unknown: the run did not finish (in_flight=admit)', self.drive('status')[2])
        self.assertEqual(self.ops(), FULL[:-2])

    def test_admission_is_journaled_before_it_is_sent(self):
        self.env(scenario={'behave': {'admit': 'hang'}, 'hang_s': 5})
        self.assert_stop(self.drive('run', extra=['--dry-run-timeout', '1']), 'admission_uncertain', 'admission_uncertain', 4, FULL[:-2])
        self.assertEqual(self.state()['stopped_during'], 'admit')


class Reruns(Base):
    def test_rerun_after_a_stop_before_admission_needs_review_and_new_names(self):
        self.env(scenario={'behave': {'accept': 'refused'}})
        self.assertEqual(self.drive('run')[0], 3)
        rc, _, text = self.drive('run')
        self.assertEqual(rc, 2)
        self.assertIn('run(s) r1 stopped after sending; a new run needs --after-review', text)
        sc = json.loads((self.b['fakes'] / 'scenario.json').read_text())
        sc['behave'] = {}
        (self.b['fakes'] / 'scenario.json').write_text(json.dumps(sc))
        rc, out, text = self.drive('run', review='coordinator 11-20: new preparation approved')
        self.assertEqual((rc, out['run'].split()[0]), (0, 'r2'), text)
        calls = self.calls()
        self.assertEqual([c['request'] for c in calls if c['op'] in ('prepare', 'admit')],
                         ['m5-20261120-r1-prepare', 'm5-20261120-r2-prepare', 'm5-20261120-r2-transition'])
        self.assertEqual([c['header']['WORK'] for c in calls if c['op'] in ('evidence', 'accept', 'launch')],
                         ['evidence-r1', 'accept-r1', 'evidence-r2', 'accept-r2', 'launch-r2'])
        s2 = self.state('r2')
        self.assertEqual((s2['after_review'], s2['reviewed_runs']), ('coordinator 11-20: new preparation approved', ['r1']))

    def test_a_request_name_used_by_the_profile_is_refused(self):
        self.env()
        state = Path(json.loads(self.b['config'].read_text())['admin_state_dir'])
        (state / 'request-operator-m5-20261120-r1-transition.json').write_text('{}')
        rc, _, text = self.drive('run')
        self.assertEqual(rc, 2)
        self.assertIn('refused: request name m5-20261120-r1-transition was already used by this vmctl profile', text)
        self.assertEqual(self.ops(), [])
        self.assertFalse((self.b['work'] / 'r1').exists())

    def test_a_stop_with_nothing_sent_allows_a_new_run(self):
        self.env(scenario={'observe': {'pending_node': True}})
        self.assertEqual(self.drive('run')[0], 2)
        sc = json.loads((self.b['fakes'] / 'scenario.json').read_text())
        sc['observe'] = {'age_s': 30}
        (self.b['fakes'] / 'scenario.json').write_text(json.dumps(sc))
        rc, out, _ = self.drive('run')
        self.assertEqual((rc, out['run'].split()[0]), (0, 'r2'))

    def test_completed_or_crashed_runs(self):
        self.env()
        self.assertEqual(self.drive('run')[0], 0)
        rc, _, text = self.drive('run', review='x')
        self.assertEqual(rc, 2)
        self.assertIn('run r1 completed a transition', text)
        # A run that died mid-step (no final state).
        self.env()
        crashed = self.b['work'] / 'r1'
        crashed.mkdir(parents=True, mode=0o700)
        os.chmod(str(self.b['work']), 0o700)
        (crashed / 'state.json').write_text(json.dumps({'run': 'r1', 'phase': 'selectors_uploaded', 'in_flight': 'evidence',
                                                        'admission_sent': False, 'settlement': None}))
        self.assertIn('needs --after-review', self.drive('run')[2])
        rc, out, text = self.drive('status')
        self.assertIn('settlement_row=unknown: the run did not finish (in_flight=evidence)', text)
        (crashed / 'state.json').write_text(json.dumps({'run': 'r1', 'phase': 'accepted', 'in_flight': 'admit',
                                                        'admission_sent': True, 'settlement': None}))
        rc, _, text = self.drive('run', review='x')
        self.assertEqual(rc, 2)
        self.assertIn('run r1 sent an admission', text)
        self.assertEqual(self.ops(), [])


class Safety(Base):
    def test_gate_token_is_required_before_anything(self):
        self.env()
        for gate in ('h6d', 'H6E', 'go', ''):
            rc, _, text = self.drive('run', gate=gate)
            self.assertEqual(rc, 2)
            self.assertIn('refused: --gate must be the M5-H6(e) go-ahead token h6e', text)
        self.assertEqual(self.ops(), [])
        self.assertFalse(self.b['work'].exists())

    def test_dry_run_and_real_mode_are_kept_apart(self):
        self.env(config={'origin': 'https://127.0.0.1:18443'})
        rc, _, text = self.drive('check')
        self.assertIn('refused: a dry run needs a CP origin whose host ends in .invalid', text)
        self.env()
        cfg = str(self.b['config'])
        for extra, want in (([], 'refused: a .invalid CP origin is for --dry-run only'),
                            (['--clock-file', str(self.b['clock'])], 'refused: --clock-file and --dry-run-timeout are for --dry-run only')):
            p = subprocess.run([PY, '-I', str(DRIVER), 'check', '--config', cfg] + extra, capture_output=True, text=True, cwd=str(self.cwd))
            self.assertEqual((p.returncode, p.stdout.strip()), (2, want))
        c = json.loads(self.b['config'].read_text())
        c['origin'] = 'https://127.0.0.1:18443'
        self.b['config'].write_text(json.dumps(c))
        p = subprocess.run([PY, '-I', str(DRIVER), 'check', '--config', cfg], capture_output=True, text=True, cwd=str(self.cwd))
        self.assertEqual(p.stdout.strip(), 'refused: qga is not the pinned lab02 tool (47478b0b...)')

    def test_tool_and_payload_pins(self):
        self.env()
        c = json.loads(self.b['config'].read_text())
        c['vmctl_sha256'] = '0' * 64
        self.b['config'].write_text(json.dumps(c))
        rc, _, text = self.drive('check')
        self.assertEqual(text.strip(), 'refused: vmctl hash differs from vmctl_sha256')
        d = object.__new__(D['Driver'])
        d.cfg, d.dry, d.lab = json.loads(self.b['config'].read_text()), True, LAB
        d.cfg['vmctl_sha256'] = hashlib.sha256(Path(d.cfg['vmctl']).read_bytes()).hexdigest()
        g = D['Driver'].tool_pins.__globals__
        old = g['REAL_QGA_PREFIX']
        g['REAL_QGA_PREFIX'] = d.cfg['qga_sha256'][:8]
        try:
            with self.assertRaisesRegex(D['Refused'], 'a dry run refuses the real lab02 qga'):
                d.tool_pins()
        finally:
            g['REAL_QGA_PREFIX'] = old
        self.assertEqual(hashlib.sha256((LAB / 'm5_lab02' / 'deliver.sh').read_bytes()).hexdigest(), D['DELIVER_SHA256'])
        self.assertEqual(hashlib.sha256((LAB / 'm5_lab02' / 'observe-qualification.sh').read_bytes()).hexdigest(),
                         D['OBSERVE_QUALIFICATION_SHA256'])

    def test_recorded_inputs_must_be_the_passing_earlier_outputs(self):
        cases = [('handoff_run_output', 'receipt_stage=recovered\nnode_unit_sha256=%s\ntool_exit=0\n' % MAKE['NODE_UNIT_B'], 'H.2 output'),
                 ('handoff_run_output', 'receipt_stage=completed\nnode_unit_sha256=%s\ntool_exit=0\n' % ('9' * 64), 'H.2 output'),
                 ('handoff_stage_output', 'validate_exit=1\ntarget_node_unit_sha256=%s\n' % MAKE['NODE_UNIT_B'], 'H.1 output'),
                 ('source_selection_output', 'source_challenge_id=none\n', 'E.4 output'),
                 ('policy_response', json.dumps({'policy_id': '0' * 32, 'policy_sha256': 'e5' * 32, 'execution_authorized': False}), 'I.1 response')]
        for key, body, want in cases:
            self.env()
            Path(json.loads(self.b['config'].read_text())[key]).write_text(body)
            rc, _, text = self.drive('check')
            self.assertEqual(rc, 2, text)
            self.assertIn(want, text)
        self.env(config={'unexpected': 1})
        self.assertIn("unknown ['unexpected']", self.drive('check')[2])

    def test_policy_window_must_cover_the_chain(self):
        self.env()
        self.set_clock(T0 + 7200 - 899)
        rc, _, text = self.drive('check')
        self.assertEqual(rc, 2)
        self.assertIn('policy_window', text)


class Parsing(unittest.TestCase):
    def test_go_times(self):
        pt = D['parse_time']
        base = calendar.timegm((2026, 11, 20, 10, 0, 0))
        self.assertEqual(pt('2026-11-20T10:00:00Z'), base)
        self.assertAlmostEqual(pt('2026-11-20T10:00:00.123456789Z'), base + 0.123456789)
        self.assertEqual(pt('2026-11-20T12:00:00+02:00'), base)
        for bad in ('2026-11-20 10:00:00Z', '2026-11-20T10:00:00', None, ''):
            with self.assertRaises(ValueError):
                pt(bad)

    def test_output_json_is_checked_against_its_printed_hash(self):
        data = json.dumps({'version': 1}) + '\n'
        h = hashlib.sha256(data.encode()).hexdigest()
        text = 'x=1\n== output.json (sha256 %s, first 64 KiB)\n%s\nnode_receipt=typed\n' % (h, data)
        self.assertEqual(D['output_json'](text), {'version': 1})
        with self.assertRaisesRegex(ValueError, 'printed SHA-256'):
            D['output_json'](text.replace('"version": 1', '"version": 2'))
        with self.assertRaisesRegex(ValueError, 'no output.json'):
            D['output_json']('tool_exit=0\n')


class Runbook(unittest.TestCase):
    def test_runbook_calls_the_driver_and_lists_its_pins(self):
        rb = (ROOT / 'docs/runbooks/m5-lab02-installed-transition.md').read_text()
        section = rb[rb.index('### I. Transition (window W5, part 1)'):rb.index('### J. Continuity')]
        for cmd in ('m5_transition_chain.py" check --config', 'm5_transition_chain.py" run --config', 'm5_transition_chain.py" status'):
            self.assertIn(cmd, section)
        self.assertIn('--gate h6e', section)
        table = rb[rb.index('## Pins of the committed M5 files'):]
        for name in ('scripts/lab/m5_transition_chain.py', 'scripts/lab/test_m5_transition_chain.py', 'scripts/lab/testdata/m5_chain_fakes/'):
            self.assertIn('`%s' % name, table)

    def test_timing_constants_are_the_runbook_clocks(self):
        self.assertEqual((D['ACCEPTANCE_MAX_AGE_S'], D['PREPARE_TO_ADMIT_MAX_S'], D['PREPARATION_LIFETIME_S'], D['LAUNCH_MARGIN_S'],
                          D['W5_BUDGET_S'], D['QUALIFICATION_LIFETIME_S']), (120, 420, 540, 120, 600, 900))


if __name__ == '__main__':
    unittest.main()
