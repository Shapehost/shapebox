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

    def drive(self, *args, gate='h6e', review=None, extra=(), env=None):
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
                           env=dict({'PATH': '/usr/bin:/bin', 'HOME': str(self.tmp), 'LC_ALL': 'C'}, **(env or {})))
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
        for body in ('delivery_wall_ms=2000\ndelivery_pass=false\ntool_exit=4\n', 'delivery_wall_ms=2000\ndelivery_pass=false\ntool_exit=0\n',
                     'delivery_pass=true\ntool_exit=0\n',
                     'delivery_wall_ms=abc\ndelivery_pass=true\ntool_exit=0\n',
                     not_pending_output('retirement').replace('tool_exit=1', 'tool_exit=4')):
            self.env()
            Path(json.loads(self.b['config'].read_text())['w3_delivery_outputs'][1]).write_text(body)
            rc, _, text = self.drive('run')
            self.assertEqual(rc, 2, text)
            self.assertIn('deliver-dispose.txt is not a measured passing or F.5 not-pending delivery', text)
            self.assertEqual(self.ops(), [])

    def test_w3_not_pending_outputs_are_measured(self):
        # W3' (REV_S2): the node daemon executed F.4 and F.5 before the wrapper ran; both outputs are the
        # exact "not pending" form. They count with their wall times, the go record names their form, and
        # the chain runs as with passing outputs.
        self.env()
        paths = json.loads(self.b['config'].read_text())['w3_delivery_outputs']
        Path(paths[0]).write_text(not_pending_output('retirement', wall=3255))
        Path(paths[1]).write_text(not_pending_output('disposal', wall=3206))
        rc, _, text = self.drive('check')
        self.assertEqual(rc, 0, text)
        self.assertEqual(self.ops(), [])
        rc, _, text = self.drive('run')
        self.assertEqual(rc, 0, text)
        go = json.loads((self.b['work'] / 'r1' / 'steps' / '01-preflight.json').read_text())['w5_go_no_go']
        self.assertEqual(go['w3_delivery_wall_ms'], [3255, 3206])
        self.assertEqual(go['w3_delivery_forms'], ['not_pending', 'not_pending'])

    def test_each_not_pending_form_is_bound_to_its_own_step(self):
        # #576 review gap: F.4's output may carry only the retirement refusal and F.5's only the disposal one.
        for first, second, bad in (('disposal', 'disposal', 'deliver-retire.txt is not a measured passing or F.4 not-pending'),
                                   ('retirement', 'retirement', 'deliver-dispose.txt is not a measured passing or F.5 not-pending'),
                                   ('disposal', 'retirement', 'deliver-retire.txt is not a measured passing or F.4 not-pending')):
            self.env()
            paths = json.loads(self.b['config'].read_text())['w3_delivery_outputs']
            Path(paths[0]).write_text(not_pending_output(first, wall=3255))
            Path(paths[1]).write_text(not_pending_output(second, wall=3206))
            for cmd in ('check', 'run'):
                rc, _, text = self.drive(cmd)
                self.assertEqual(rc, 2, text)
                self.assertIn(bad, text, (first, second))
            self.assertEqual(self.ops(), [])
            self.assertFalse(self.b['work'].exists())
        # One not-pending and one passing output: each in its own step's form.
        self.env()
        paths = json.loads(self.b['config'].read_text())['w3_delivery_outputs']
        Path(paths[1]).write_text(not_pending_output('disposal', wall=3206))
        self.assertEqual(self.drive('check')[0], 0)

    def test_exactly_the_f4_and_f5_outputs(self):
        self.env()
        paths = json.loads(self.b['config'].read_text())['w3_delivery_outputs']
        extra = str(Path(paths[0]).parent / 'deliver-extra.txt')
        Path(extra).write_text('delivery_wall_ms=100\nnode_receipt=typed\ndelivery_pass=true\ntool_exit=0\n')
        for outputs in ([paths[0]], paths + [extra], [paths[0], paths[0]], [paths[0], paths[1] + '/'],
                        [paths[0], str(Path(paths[1]).parent) + '/./deliver-dispose.txt'], [paths[0], 'deliver-dispose.txt']):
            self.env(config={'w3_delivery_outputs': outputs})
            rc, _, text = self.drive('check')
            self.assertEqual(rc, 2, (outputs, text))
            self.assertIn('config w3_delivery_outputs must list exactly the F.4 and then the F.5 delivery output', text)
        # The same output under two names is not two deliveries.
        self.env()
        paths = json.loads(self.b['config'].read_text())['w3_delivery_outputs']
        Path(paths[1]).write_text(Path(paths[0]).read_text())
        rc, _, text = self.drive('check')
        self.assertEqual(rc, 2, text)
        self.assertIn('deliver-dispose.txt is the same output as F.4; each step needs its own delivery', text)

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
                        {'newest': IDS['source_challenge']}, {'no_newest': True},
                        {'newest': IDS['source_challenge'], 'node_accepted': IDS['source_challenge']},
                        # The CP node row (===NODE): Ready on the newest acceptance, this node, not revoked.
                        {'inventory_state': 'Validating'}, {'inventory_state': 'Revoked'}, {'readiness_scope': 'none'},
                        {'cp_qualification': IDS['older_challenge']}, {'cp_node': '0' * 32}, {'revoked': True}):
            self.env(scenario={'observe': observe})
            self.assert_stop(self.drive('run'), 'target_qualification_invalid', 'none', 2, ['checkpoint', 'observe'])

    def test_the_acceptance_ready_flag_is_not_readiness(self):
        # The CP writes ready=false into every acceptance (internal/enrollment/qualification.go); every real
        # observe-qualification.sh output of W2-W3c prints it. Readiness is the CP node row, so either value passes.
        for ready in ('false', 'true'):
            self.env(scenario={'observe': {'ready': ready}})
            self.assertEqual(self.drive('run')[0], 0, ready)

    def test_valid_until_is_at_most_fifteen_minutes_after_acceptance(self):
        # The CP sets valid_until = accepted_at + 15 min; a later one would loosen every deadline.
        self.env(scenario={'observe': {'validity_s': 901}})
        self.assertEqual(self.drive('run')[0], 0)
        for validity in (902, 3000, 0):
            self.env(scenario={'observe': {'validity_s': validity}})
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
        # The acceptance must finish (one delivery cost, 9 s) by prepare + 420 s (the real 15-minute validity).
        self.env(scenario={'durations': {'prepare': 411}})
        self.assertEqual(self.drive('run')[0], 0)
        self.env(scenario={'durations': {'prepare': 412}})
        self.assert_stop(self.drive('run'), 'deadline_accept', 'before_admission', 3,
                         ['checkpoint', 'observe', 'upload', 'evidence', 'prepare'])

    def test_acceptance_overrun_stops_before_admission_at_seven_minutes(self):
        # The acceptance passes its own gate (prepare + 9 s cost <= 420 s) but takes 15 s: I.4 at prepare + 420 s
        # is still sent, one second later it is not (the real 15-minute validity leaves room for I.5 either way).
        self.env(scenario={'durations': {'prepare': 405, 'accept': 15}})
        self.assertEqual(self.drive('run')[0], 0)
        self.env(scenario={'durations': {'prepare': 406, 'accept': 15}})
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
        gate = json.loads((self.b['work'] / 'r1' / 'steps' / '10-gate-launch.json').read_text())
        self.assertEqual((gate['outcome'], gate['settlement']), ('deadline_launch', 'admitted_not_launched'))
        self.assertEqual([(c['check'], c['ok']) for c in gate['checks']],
                         [('clock_drift_s<=5', True), ('valid_until_left_s>=need_s', False)])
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


class ClockAnomalies(Base):
    """A Mac sleep or wall-clock step: the fakes move the wall clock without the monotonic one."""

    def test_a_sleep_before_the_admission_stops_before_it(self):
        self.env(scenario={'jumps': {'accept': 30}})
        self.assert_stop(self.drive('run'), 'clock_anomaly', 'before_admission', 3,
                         ['checkpoint', 'observe', 'upload', 'evidence', 'prepare', 'accept'])
        self.assertFalse(self.state()['admission_sent'])
        self.env(scenario={'jumps': {'evidence': -30}})                # a step back during I.2
        self.assert_stop(self.drive('run'), 'clock_anomaly', 'before_admission', 3, ['checkpoint', 'observe', 'upload', 'evidence'])
        self.env(scenario={'jumps': {'observe': -30}})                 # during S1 it is the lab02 bracket that fails
        self.assert_stop(self.drive('run'), 'clock_skew', 'none', 2, ['checkpoint', 'observe'])

    def test_a_clock_step_back_never_extends_a_deadline(self):
        # I.4 takes 600 s, but the wall clock is stepped back by 600 s meanwhile: by the wall clock alone the
        # launch would start at once; the monotonic time shows the launch no longer fits.
        self.env(scenario={'durations': {'admit': 600}, 'jumps': {'admit': -600}})
        self.assert_stop(self.drive('run'), 'deadline_launch', 'admitted_not_launched', 3, FULL[:-1])
        self.assertTrue(self.state()['admission_sent'])

    def test_a_sleep_between_admission_and_launch_with_time_left_still_launches(self):
        # A stop at I.5 has no settlement (G18): a recorded anomaly alone does not stop the launch.
        self.env(scenario={'jumps': {'hash': 30}})
        rc, out, text = self.drive('run')
        self.assertEqual(rc, 0, text)
        self.assertEqual(self.ops(), FULL)
        checks = json.loads((self.b['work'] / 'r1' / 'steps' / '10-i5-launch.json').read_text())['checks']
        drift = [c for c in checks if c['check'].startswith('clock_drift_s')]
        self.assertEqual((drift[0]['value'], drift[0]['ok']), (30.0, False))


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
        if 'mono' in kw:      # wall `now`, monotonic `mono`, both anchored at 0
            mono = kw.pop('mono')
            d.clock.mono = lambda: mono
            d.anchor = (0.0, 0.0)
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

    def test_clock_drift_boundary_and_pessimistic_time(self):
        far = dict(valid_until=1e6, prepare_sent=0.0)
        self.assertEqual(self.gate(self.driver(100.0, mono=95.0, **far), 'admit')[0], 'ok')              # 5 s
        self.assertEqual(self.gate(self.driver(100.0, mono=94.999, **far), 'admit')[0], 'clock_anomaly')
        self.assertEqual(self.gate(self.driver(100.0, mono=105.001, **far), 'prepare')[0], 'clock_anomaly')
        self.assertEqual(self.gate(self.driver(100.0, mono=50.0, **far), 'launch')[0], 'ok')             # recorded only
        # The larger elapsed time decides: a wall clock 300 s behind its monotonic one cannot open the launch.
        need = self.driver(0).need('launch')
        self.assertEqual(self.gate(self.driver(1900.0 - need, mono=1900.0 - need), 'launch')[0], 'ok')
        self.assertEqual(self.gate(self.driver(1900.0 - need - 300, mono=1900.0 - need + 0.001), 'launch')[0], 'deadline_launch')
        self.assertEqual(self.driver(10.0, mono=40.0).now(), 40.0)
        self.assertEqual(self.driver(40.0, mono=10.0).now(), 40.0)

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
        self.env(scenario={'behave': {'prepare': 'replayed'}})       # an earlier preparation under this name
        self.assert_stop(self.drive('run'), 'cp_check_failed', 'before_admission', 3, self.PRE + ['evidence', 'prepare'])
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

    def test_an_admission_under_another_work_root_ends_the_chains(self):
        # R4 (G12 review): after any admission, also one settled by a G18 cancel, no new chain runs in this
        # M5 run; a new work root or day does not get around it, because the vmctl profile keeps the request.
        self.env()
        state = Path(json.loads(self.b['config'].read_text())['admin_state_dir'])
        (state / 'request-operator-m5-20261119-r1-prepare.json').write_text('{}')    # a preparation alone does not
        (state / 'request-operator-m5-20261119-r3-transition.json').write_text('{}')
        for review in (None, 'reviewed: canceled, retry'):
            rc, _, text = self.drive('run', review=review)
            self.assertEqual(rc, 2, text)
            self.assertIn('refused: this vmctl profile already sent an M5 transition admission (m5-20261119-r3-transition); '
                          'only its typed settlement may follow, never another chain, under any work root', text)
        self.assertEqual(self.ops(), [])
        self.assertFalse((self.b['work'] / 'r1').exists())
        os.unlink(str(state / 'request-operator-m5-20261119-r3-transition.json'))
        rc, out, text = self.drive('run')
        self.assertEqual((rc, out['run'].split()[0]), (0, 'r1'), text)

    def test_a_stop_with_nothing_sent_allows_a_new_run(self):
        self.env(scenario={'observe': {'pending_node': True}})
        self.assertEqual(self.drive('run')[0], 2)
        sc = json.loads((self.b['fakes'] / 'scenario.json').read_text())
        sc['observe'] = {'age_s': 30}
        (self.b['fakes'] / 'scenario.json').write_text(json.dumps(sc))
        rc, out, _ = self.drive('run')
        self.assertEqual((rc, out['run'].split()[0]), (0, 'r2'))

    def test_an_unreadable_earlier_run_is_refused(self):
        self.env()
        run = self.b['work'] / 'r1'
        run.mkdir(parents=True, mode=0o700)
        os.chmod(str(self.b['work']), 0o700)
        (run / 'state.json').write_text('{"run": "r1", "admission_')     # cut mid-write by hand or a disk error
        for review in (None, 'reviewed'):
            rc, _, text = self.drive('run', review=review)
            self.assertEqual(rc, 2, text)
            self.assertIn('refused: run r1 has no readable state.json; whether it sent an admission is unknown', text)
        self.assertIn('run=r1 phase=unreadable', self.drive('status')[2])
        self.assertEqual(self.ops(), [])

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

    def test_qga_and_upload_tools_run_isolated(self):
        # The driver starts the QGA runner and the upload tool as `python3 -I`: a PYTHONPATH module that
        # shadows the standard library never reaches them.
        self.env()
        planted = self.tmp / 'pythonpath'
        planted.mkdir()
        for name in ('json', 'runpy', 'pathlib', 'subprocess'):
            (planted / (name + '.py')).write_text('raise SystemExit("planted %s imported")\n' % name)
        rc, out, text = self.drive('run', env={'PYTHONPATH': str(planted)})
        self.assertEqual(rc, 0, text)
        self.assertEqual(self.ops(), FULL)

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
        # A payload changed without the driver: refused at the preflight, and again when it is composed.
        lab = self.tmp / 'lab'
        (lab / 'm5_lab02').mkdir(parents=True)
        for name in ('deliver.sh', 'observe-qualification.sh'):
            shutil.copyfile(str(LAB / 'm5_lab02' / name), str(lab / 'm5_lab02' / name))
        d.lab = lab
        d.tool_pins()
        d.state = {'admission_sent': False, 'sent': []}
        for name in ('deliver.sh', 'observe-qualification.sh'):
            original = (LAB / 'm5_lab02' / name).read_bytes()
            (lab / 'm5_lab02' / name).write_bytes(original + b'# changed\n')
            with self.assertRaisesRegex(D['Refused'], 'scripts/lab/m5_lab02/%s differs from its pin' % name):
                d.tool_pins()
            with self.assertRaises(D['Stop']) as stop:
                d.compose('x', name, [])
            self.assertEqual((stop.exception.code, stop.exception.settlement), ('payload_pin', 'none'))
            (lab / 'm5_lab02' / name).write_bytes(original)
        self.assertEqual(hashlib.sha256((LAB / 'm5_lab02' / 'deliver.sh').read_bytes()).hexdigest(), D['DELIVER_SHA256'])
        self.assertEqual(hashlib.sha256((LAB / 'm5_lab02' / 'observe-qualification.sh').read_bytes()).hexdigest(),
                         D['OBSERVE_QUALIFICATION_SHA256'])

    def test_recorded_inputs_must_be_the_passing_earlier_outputs(self):
        cases = [('handoff_run_output', 'receipt_stage=recovered\nnode_unit_sha256=%s\ntool_exit=0\n' % MAKE['NODE_UNIT_B'], 'H.2 output'),
                 ('handoff_run_output', 'receipt_stage=completed\nnode_unit_sha256=%s\ntool_exit=0\n' % ('9' * 64), 'H.2 output'),
                 ('handoff_stage_output', 'validate_exit=1\ntarget_node_unit_sha256=%s\n' % MAKE['NODE_UNIT_B'], 'H.1 output'),
                 ('source_selection_output', 'source_challenge_id=none\n', 'E.4 output'),
                 ('source_selection_output', 'E4_REFUSED', 'fail-closed observation'),
                 ('source_selection_output', 'E4_OTHER_CHECKPOINT', 'not a selection for this checkpoint'),
                 ('source_selection_output', 'E4_ROOT_STORE', 'not a selection for this checkpoint'),
                 ('source_selection_output', 'E4_ROOT_LAYOUT', 'not a selection for this checkpoint'),
                 ('source_selection_output', 'E4_OWNER_MISMATCH', "manifest is not this checkpoint's"),
                 ('source_selection_output', 'E4_MANIFEST_MISMATCH', "manifest is not this checkpoint's"),
                 ('source_selection_output', 'E4_NO_STORE_LINE', 'not a selection for this checkpoint'),
                 ('policy_response', json.dumps({'policy_id': '0' * 32, 'policy_sha256': 'e5' * 32, 'execution_authorized': False}), 'I.1 response')]
        for key, body, want in cases:
            self.env()
            path = Path(json.loads(self.b['config'].read_text())[key])
            if body.startswith('E4_'):
                good = path.read_text()
                body = {'E4_REFUSED': good + 'observation=refused node_id=unreadable\n',
                        'E4_OTHER_CHECKPOINT': good.replace('checkpoint=%s ' % IDS['checkpoint'], 'checkpoint=%s ' % ('0' * 32)),
                        'E4_ROOT_STORE': good.replace('owner=%s layout=fleet' % IDS['owner'], 'owner=none layout=root'),
                        'E4_ROOT_LAYOUT': good.replace(' layout=fleet ', ' layout=root '),
                        'E4_OWNER_MISMATCH': good.replace('store_owner_matches=yes', 'store_owner_matches=no'),
                        'E4_MANIFEST_MISMATCH': good.replace('manifest checkpoint_matches=yes', 'manifest checkpoint_matches=no'),
                        'E4_NO_STORE_LINE': ''.join(l for l in good.splitlines(True) if not l.startswith('checkpoint_store '))}[body]
                self.assertNotEqual(body, good)
            path.write_text(body)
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


def not_pending_output(what, wall=3255):
    """A deliver.sh output.txt of the W3' form (F.4/F.5 on lab02, 22 November): the wrapper ran and restored the
    daemon, the CLI exited 1 with an empty stdout and the node's "not pending" refusal (lines as deliver.sh prints
    them; the receipt and unit dumps are shortened)."""
    err = ('node agent failed: requested %s is not pending\n' % what).encode()
    return ('delivery_config_sha256=%s\ndelivery_started_at=2026-11-22T16:39:48.547Z\ndelivery_finished_at=2026-11-22T16:39:51.804Z\n'
            'delivery_wall_ms=%d\n== wrapper stderr (last 4 KiB)\nRuntimeError: CLI failed; actual exit retained separately from daemon restoration\n'
            '== receipt.json\n{\n  "version": 1\n}\nreceipt_stage=restored\ncommand_exit=1\ncommand_result=exit-code\ndaemon_restored=true\n'
            '== output.json (sha256 %s, first 64 KiB)\n\n== error.txt (sha256 %s, first 64 KiB)\n%s\n'
            'node_receipt=absent\ndelivery_pass=false\nMainPID=214353\nNRestarts=0\nActiveState=active\n\ntool_exit=1\n'
            % ('e' * 64, wall, hashlib.sha256(b'').hexdigest(), hashlib.sha256(err).hexdigest(), err.decode()))


class W3DeliveryForm(unittest.TestCase):
    def test_pass_and_not_pending_forms(self):
        form = D['w3_delivery_form']
        for step in ('F.4', 'F.5'):
            self.assertEqual(form('delivery_wall_ms=2000\nnode_receipt=typed\ndelivery_pass=true\ntool_exit=0\n', step), 'pass')
        self.assertEqual(form(not_pending_output('retirement'), 'F.4'), 'not_pending')
        self.assertEqual(form(not_pending_output('disposal'), 'F.5'), 'not_pending')

    def test_not_pending_form_is_its_own_steps(self):
        # #576 review gap: each step's not-pending form carries only that step's refusal.
        form = D['w3_delivery_form']
        self.assertIsNone(form(not_pending_output('disposal'), 'F.4'))
        self.assertIsNone(form(not_pending_output('retirement'), 'F.5'))
        self.assertEqual(D['W3_STEPS'], (('F.4', D['W3_NOT_PENDING_ERRORS'][0]), ('F.5', D['W3_NOT_PENDING_ERRORS'][1])))
        self.assertIn(b'retirement', D['W3_STEPS'][0][1])
        self.assertIn(b'disposal', D['W3_STEPS'][1][1])
        passing = 'delivery_wall_ms=2000\nnode_receipt=typed\ndelivery_pass=true\ntool_exit=0\n'
        for step in ('F.3', 'I.2', '', None, 'f.4'):
            self.assertIsNone(form(passing, step), step)
            self.assertIsNone(form(not_pending_output('retirement'), step), step)

    def test_the_real_w3p_error_hashes(self):
        # error.txt hashes of W3' deliver-retire / deliver-dispose (report PR #575).
        self.assertEqual(hashlib.sha256(D['W3_NOT_PENDING_ERRORS'][0]).hexdigest(), '65d1faf56ea43e9e0a43fed868b02042c64090d1e3e5e0d7cb822771ee796c8f')
        self.assertEqual(hashlib.sha256(D['W3_NOT_PENDING_ERRORS'][1]).hexdigest(), '383513e7246765cd48a999ee247e23ea6d4fcdf2c589fe69a2270f136fdfb190')

    def test_the_node_cli_still_prints_the_not_pending_errors(self):
        src = (ROOT / 'internal/nodeclient/checkpoint_recovery_delivery.go').read_text()
        for line in D['W3_NOT_PENDING_ERRORS']:
            message = line.decode().rstrip('\n').split('node agent failed: ', 1)[1]
            self.assertIn('errors.New("%s")' % message, src)
        main = (ROOT / 'cmd/node-agent/main.go').read_text()
        self.assertIn('fmt.Fprintln(stderr, "node agent failed:", err)', main)

    def test_every_other_not_pending_variant_is_refused(self):
        form, good = D['w3_delivery_form'], not_pending_output('retirement')
        empty = hashlib.sha256(b'').hexdigest()
        bad = [
            good.replace('tool_exit=1', 'tool_exit=3'),
            good.replace('delivery_pass=false', 'delivery_pass=true'),
            good.replace('node_receipt=absent', 'node_receipt=mismatch: phase'),
            good.replace('receipt_stage=restored', 'receipt_stage=node_cli_intent'),
            good.replace('daemon_restored=true', 'daemon_restored=false'),
            good.replace('command_exit=1', 'command_exit=unknown'),
            good.replace('command_result=exit-code', 'command_result=signal'),
            good.replace('delivery_wall_ms=3255', 'delivery_wall_ms=x'),
            good.replace('requested retirement is not pending', 'requested retirement is not pendinG'),   # hash mismatch
            good.replace('== error.txt', '== error.text'),                                           # no error.txt
            good.replace('== output.json (sha256 %s' % empty, '== output.json (sha256 %s' % ('0' * 64)),
        ]
        # A non-empty stdout, printed with its true hash.
        stdout = b'{"version": 1}\n'
        bad.append(good.replace('== output.json (sha256 %s, first 64 KiB)\n\n' % empty,
                                '== output.json (sha256 %s, first 64 KiB)\n%s\n' % (hashlib.sha256(stdout).hexdigest(), stdout.decode())))
        # Another CLI error, printed with its true hash.
        other = b'node agent failed: helper probe rejected\n'
        bad.append(good.replace(hashlib.sha256(D['W3_NOT_PENDING_ERRORS'][0]).hexdigest(), hashlib.sha256(other).hexdigest())
                       .replace(D['W3_NOT_PENDING_ERRORS'][0].decode(), other.decode()))
        for i, text in enumerate(bad):
            self.assertIsNone(form(text, 'F.4'), i)
        self.assertEqual(form(good, 'F.4'), 'not_pending')

    def test_only_the_f4_f5_refusals_and_only_for_w3_inputs(self):
        # #576 review: the node CLI's other "not pending" refusals (ordinary recovery/cleanup/disposal deliveries)
        # are never the W3' form, and the form is read only for the W3 inputs, never for a chain delivery.
        form, good = D['w3_delivery_form'], not_pending_output('retirement')
        line = D['W3_NOT_PENDING_ERRORS'][0]
        for what in ('ordinary recovery', 'ordinary cleanup', 'ordinary disposal'):
            other = ('node agent failed: requested %s is not pending\n' % what).encode()
            text = good.replace(hashlib.sha256(line).hexdigest(), hashlib.sha256(other).hexdigest()).replace(line.decode(), other.decode())
            self.assertIn(other.decode(), text)
            for step in ('F.4', 'F.5'):
                self.assertIsNone(form(text, step), what)
        src = DRIVER.read_text()
        self.assertEqual(src.count('w3_delivery_form('), 2, 'definition and recorded_inputs only')
        start = src.index('def recorded_inputs(')
        call = src.index('form = w3_delivery_form(text, step)')
        self.assertTrue(start < call < src.index('\ndef ', start + 1))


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

    def test_cp_node_row_parses_the_real_node_section(self):
        # Verbatim from W3c qual-g/output.txt (lab02, 22 November): header, one row, revoked_at empty.
        real = ('===CP\n===NODE\n' + D['NODE_HEADER'] + '\n'
                'd4d897aca240313ebe2c3c7a0cba4947 Ready Validating linux_microvm t t 1 97d5c1aad4302c0a2d5cec7a484495b9 '
                '2026-11-22 06:55:56.391904+00 deea4855037f121f9cb3c16d077a9f41ea59bfd9cecb9e1a2f663657a059da42 '
                '2026-11-22 06:50:15.830445+00 \n===QUALIFICATIONS\nchallenge epoch\n')
        row = D['cp_node_row'](real)
        self.assertEqual(row, {'node': 'd4d897aca240313ebe2c3c7a0cba4947', 'inventory_state': 'Ready', 'readiness_scope': 'linux_microvm',
                               'linux_smoke_current': 't', 'artifact_policy_approved': 't',
                               'qualification_id': '97d5c1aad4302c0a2d5cec7a484495b9'})
        revoked = real.replace('06:50:15.830445+00 \n', '06:50:15.830445+00 2026-11-22 06:51:00+00\n')
        no_validity = real.replace('2026-11-22 06:55:56.391904+00 ', '')
        for bad in (revoked, no_validity, real.replace(D['NODE_HEADER'], 'node inventory_state'), real.replace('\n===QUALIFICATIONS', '\nx\n===QUALIFICATIONS'),
                    real.replace('===NODE', '===NODES')):
            self.assertIsNone(D['cp_node_row'](bad))

    def test_node_header_and_ready_flag_are_the_product_source(self):
        # The header is the payload's own SELECT column names, in order; the acceptance's ready flag is always false.
        payload = (LAB / 'm5_lab02' / 'observe-qualification.sh').read_text()
        select = payload[payload.index('\\echo ===NODE\nSELECT ') + len('\\echo ===NODE\nSELECT '):]
        select = select[:select.index(' FROM node_inventory v')]
        names = [col.strip().rsplit(' AS ', 1)[-1].split('.')[-1] for col in select.split(',')]
        self.assertEqual(' '.join(names), D['NODE_HEADER'])
        qual = (ROOT / 'internal/enrollment/qualification.go').read_text()
        self.assertIn('Scope: "linux_smoke_only", Ready: false}', qual)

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

    def test_payload_pins_equal_the_pin_table_once_filled(self):
        # The driver pins deliver.sh and observe-qualification.sh itself. When the pins PR (G11b) fills the
        # table, a drifted constant (or a payload changed without the driver) fails here.
        rb = (ROOT / 'docs/runbooks/m5-lab02-installed-transition.md').read_text()
        table = rb[rb.index('## Pins of the committed M5 files'):]
        table = table[:table.index('\n## ', 1)]
        for name, pin in (('deliver.sh', D['DELIVER_SHA256']), ('observe-qualification.sh', D['OBSERVE_QUALIFICATION_SHA256'])):
            rows = [l for l in table.splitlines() if l.startswith('| `scripts/lab/m5_lab02/%s`' % name)]
            self.assertEqual(len(rows), 1, name)
            cell = rows[0].rstrip(' |').rsplit('|', 1)[1].strip().strip('`')
            self.assertTrue(cell == '<pinned at merge>' or cell == pin, (name, cell))

    def test_clocks_are_the_control_plane_source(self):
        prep = (ROOT / 'internal/machines/checkpoint_transition_preparation.go').read_text()
        self.assertIn('ExpiresAt: now.UTC().Add(9 * time.Minute)}', prep)
        self.assertEqual(D['PREPARATION_LIFETIME_S'], 9 * 60)
        qual = (ROOT / 'internal/enrollment/qualification.go').read_text()
        self.assertIn("accepted_at=clock_timestamp(),valid_until=clock_timestamp()+interval '15 minutes'", qual)
        self.assertEqual(D['QUALIFICATION_LIFETIME_S'], 15 * 60)

    def test_settlement_rows_never_send_an_undelivered_admission_to_never_launched(self):
        # G18: an admission whose launch never obtained a grant settles only through the CP cancellation.
        rows = D['SETTLEMENT']
        for key in ('admitted_not_launched', 'admission_uncertain', 'launch_uncertain'):
            self.assertIn('G18', rows[key][1], key)
            self.assertIn('checkpoint-transition-cancel', rows[key][1], key)
            self.assertNotIn('no settlement exists', rows[key][1], key)
        row = rows['admitted_not_launched'][1]
        self.assertIn('Do NOT request checkpoint-transition-terminal never_launched', row)
        for text in ('"acknowledge_closed_unrun": true', 'command_sha256', 'transition_launch_authorized', 'Do not reboot lab02'):
            self.assertIn(text, row)
        self.assertIn('transition_launch_authorized', rows['launch_uncertain'][1])
        rb = (ROOT / 'docs/runbooks/m5-lab02-installed-transition.md').read_text()
        self.assertIn('| **G18** |', rb)
        stop = rb[rb.index('## Settlement and stop table'):]
        row = [l for l in stop.splitlines() if '(`admitted_not_launched`)' in l]
        self.assertEqual(len(row), 1)
        self.assertNotIn('Blocked (G18)', row[0])
        self.assertIn('checkpoint-transition-cancel', row[0])
        self.assertIn('acknowledge_closed_unrun', row[0])

    def test_cancel_path_is_one_rule_in_driver_runbook_and_r4(self):
        # G12 conditions R2, R3, R4, O1, O3: the driver's settlement texts, the runbook (timing note, driver
        # table, stop table, M.0) and r4 say the same thing about what follows a G18 cancellation.
        rows = D['SETTLEMENT']
        row = rows['admitted_not_launched'][1]
        for text in ('launch_preparation_expires_at', 'canceled_at + 9 min', 'discard delivery of the canceled hash',
                     'tool_exit=1', 'receipt_stage=restored', 'daemon_restored=true', 'command_exit=1',
                     'admitted transition was canceled by the control plane',
                     'it is not authority', 'No new chain in this M5 run', 'r4 refuses a database with a cancellation'):
            self.assertIn(text, row)
        self.assertIn('wait and discard delivery', rows['launch_uncertain'][1])
        self.assertIn('not authority', rows['admission_uncertain'][1])
        self.assertNotIn('admitted_not_launched', D['RERUN_FREE'] | D['RERUN_AFTER_REVIEW'])
        doc = (ROOT / 'scripts/lab/m5_transition_chain.py').read_text()
        self.assertNotIn('fresh chain', doc)
        self.assertIn('no new chain follows in this M5 run', doc)
        # The node CLI's message for a canceled command (the discard delivery's pass) and the CP's 9 minutes.
        node = (ROOT / 'internal/nodeclient/checkpoint_transition_resume.go').read_text()
        self.assertIn('errors.New("admitted transition was canceled by the control plane before any launch authority; '
                      'nothing was launched and the local delivery journal is discarded")', node)
        self.assertIn('ExpiresAt: now.Add(9 * time.Minute)}', (ROOT / 'internal/machines/checkpoint_transition_delivery.go').read_text())
        r4 = (ROOT / 'internal/m3teardown/m5_host.go').read_text()
        self.assertIn('teardown after checkpoint-transition-cancel is outside r4: stop and escalate', r4)
        rb = (ROOT / 'docs/runbooks/m5-lab02-installed-transition.md').read_text()
        self.assertNotIn('a new chain then starts again', rb)
        self.assertNotIn('and a fresh chain (G18)', rb)
        self.assertNotIn('any new transition is a new chain from I.2', rb)
        stop = rb[rb.index('## Settlement and stop table'):rb.index('## Gap list')]
        cancel = [l for l in stop.splitlines() if '(`admitted_not_launched`)' in l][0]
        for text in ('launch_preparation_expires_at', 'discard delivery', 'tool_exit=1', 'not authority',
                     'no new chain in this M5 run', 'outside r4'):
            self.assertIn(text, cancel)
        # The discard's pass is a failed CLI: the wrapper raises after restoring the daemon (exit 1), and
        # deliver.sh turns only a wrapper exit 0 without a typed receipt into 4 (#516 review).
        self.assertNotIn('tool_exit=4', row)
        self.assertNotIn('tool_exit=4', cancel)
        steps = rb[rb.index('#### After a G18 cancellation'):rb.index('### J. Continuity')]
        self.assertIn('**Pass:** `tool_exit=1`', steps)
        wrapper = (ROOT / 'scripts/lab/checkpoint_transition_delivery.py').read_text()
        self.assertIn("require(delivery.run(load_config(args.config)), 'CLI failed; actual exit retained separately from daemon restoration')", wrapper)
        self.assertIn("raise RuntimeError(message)", wrapper)
        self.assertIn('CLI failed; actual exit retained separately from daemon restoration', steps)
        self.assertIn('*) [ "$rc" = 0 ] && rc=4 ;; esac', (ROOT / 'scripts/lab/m5_lab02/deliver.sh').read_text())
        self.assertEqual(len([l for l in stop.splitlines() if '`discard_failed`' in l]), 1)
        m0 = rb[rb.index('### M.0 r4 as built (G10)'):rb.index('#### M.1 Build the r4 binary')]
        self.assertIn('transition_cancellations', m0)
        self.assertIn('outside r4', m0)
        timing = rb[rb.index('#### Timing of I.2'):rb.index('#### The G14 driver')]
        self.assertIn('no new chain', timing)

    def test_cancel_reasons_match_the_go_source(self):
        # The settlement texts name typed CP refusal reasons; they must exist in the CP.
        go = (ROOT / 'internal/machines/checkpoint_transition_cancel.go').read_text()
        self.assertIn('TransitionCancelLaunchAuthorized        = "transition_launch_authorized"', go)
        self.assertIn('const TransitionCancelAcknowledgement = "closed_unrun"', go)
        self.assertIn('`json:"acknowledge_closed_unrun"`', go)
        route = (ROOT / 'internal/httpapi/checkpoint_transition_recovery_request.go').read_text()
        self.assertIn('case "checkpoint-transition-cancel":', route)

    def test_timing_constants_are_the_runbook_clocks(self):
        self.assertEqual((D['ACCEPTANCE_MAX_AGE_S'], D['PREPARE_TO_ADMIT_MAX_S'], D['PREPARATION_LIFETIME_S'], D['LAUNCH_MARGIN_S'],
                          D['W5_BUDGET_S'], D['QUALIFICATION_LIFETIME_S']), (120, 420, 540, 120, 600, 900))


if __name__ == '__main__':
    unittest.main()
