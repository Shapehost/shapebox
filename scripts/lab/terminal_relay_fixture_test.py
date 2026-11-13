import unittest
from unittest.mock import patch
import terminal_relay_fixture as fixture


class GatewayCrashMetadataTests(unittest.TestCase):
    def receipt(self, outcome='exactly_once'):
        confirmed = outcome == 'exactly_once'
        return dict(stage='gateway_recovery', completed=True, outcome=outcome,
                    same_epoch=True, same_shell=confirmed, exact_replay_once=True,
                    no_replacement=True, marker_exactly_once=confirmed)

    def test_mode_opt_in_and_exact_receipt(self):
        r = self.receipt()
        with self.assertRaises(RuntimeError):
            fixture._validate_metadata(r)
        self.assertEqual(fixture._validate_metadata(r, True), r)
        for key, value in [('same_epoch', False), ('no_replacement', False),
                           ('exact_replay_once', False), ('payload', 'private')]:
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                fixture._validate_metadata(dict(r, **{key: value}), True)

    def test_unknown_cannot_claim_execution_or_shell_proof(self):
        r = self.receipt('unknown')
        self.assertEqual(fixture._validate_metadata(r, True), r)
        for key in ['same_shell', 'marker_exactly_once']:
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                fixture._validate_metadata(dict(r, **{key: True}), True)
        with self.assertRaises(RuntimeError):
            fixture._validate_metadata(dict(self.receipt(), outcome='automatic_retry'), True)

    def test_phase_markers_and_cold_restart_strict(self):
        self.assertEqual(fixture._validate_metadata(dict(stage='mutation_sent_unacknowledged', completed=True), True)['stage'], 'mutation_sent_unacknowledged')
        for r in [dict(stage='mutation_sent_unacknowledged', completed=True, same_shell=True),
                  dict(stage='after_restart', completed=True, old_incarnation_denied=False),
                  dict(stage='gateway_exact_replay', completed=True),
                  dict(stage='gateway_recovery', completed=False, error='private failure')]:
            with self.subTest(r=r), self.assertRaises(RuntimeError):
                fixture._validate_metadata(r, True)

    def test_owned_gateway_restart_evidence(self):
        r = dict(old_pid=100, new_pid=200, old_exit_code=-9,
                 **{key: True for key in ['old_process_killed','replacement_ready','same_config','node_process_preserved','helper_process_preserved','guest_boots_preserved','peer_data_preserved']})
        self.assertEqual(fixture._validate_gateway_restart(r), r)
        for key, value in [('new_pid',100),('old_pid',True),('old_exit_code',0),('same_config',False),('credential','private')]:
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                fixture._validate_gateway_restart(dict(r, **{key:value}))

    def test_bounded_lease_wait_and_parent_deadline(self):
        now = [10.0]
        with patch.object(fixture.time, 'monotonic', side_effect=lambda: now[0]), patch.object(fixture.time, 'sleep', side_effect=lambda value: now.__setitem__(0, now[0]+value)):
            with self.assertRaises(RuntimeError):
                fixture._wait_gateway_attachment(75)
            elapsed = fixture._wait_gateway_attachment(76)
            self.assertEqual(elapsed,65)
            self.assertEqual(now[0],75)


class NodeCrashMetadataTests(unittest.TestCase):
    def receipt(self, outcome='exactly_once'):
        return dict(stage='node_recovery', completed=True, outcome=outcome,
                    same_epoch=True, same_shell=outcome == 'exactly_once', exact_replay_once=True,
                    no_replacement=True, marker_exactly_once=outcome == 'exactly_once')

    def test_mode_scoping_and_unknown_honesty(self):
        for outcome in ['exactly_once', 'unknown']:
            value = self.receipt(outcome)
            self.assertEqual(fixture._validate_metadata(value, node_crash=True), value)
            with self.assertRaises(RuntimeError):
                fixture._validate_metadata(value, gateway_crash=True)
            with self.assertRaises(RuntimeError):
                fixture._validate_metadata(value)
        with self.assertRaises(RuntimeError):
            fixture._validate_metadata(dict(self.receipt('unknown'), marker_exactly_once=True), node_crash=True)
        with self.assertRaises(RuntimeError):
            fixture._validate_metadata(self.receipt(), gateway_crash=True, node_crash=True)

    def test_node_failure_stages_and_cold_proof(self):
        for suffix in ['create','setup','send','wait_restart','reconnect','exact_replay','marker','wait_cold','cold_incarnation']:
            value = dict(stage='node_'+suffix, completed=False, error='assertion_failed')
            self.assertEqual(fixture._validate_metadata(value, node_crash=True), value)
            with self.assertRaises(RuntimeError):
                fixture._validate_metadata(value, gateway_crash=True)
        value = dict(stage='after_restart', completed=True, old_incarnation_denied=True)
        self.assertEqual(fixture._validate_metadata(value, node_crash=True), value)
        with self.assertRaises(RuntimeError):
            fixture._validate_metadata(dict(value, old_incarnation_denied=False), node_crash=True)

    def test_run_requires_callback_and_excludes_modes_before_side_effects(self):
        kwargs = dict(work=None, origin=None, ca_file=None, password=None, project_id=None,
                      machine_id=None, progress={}, parent_deadline=0, sql=lambda _: self.fail('unexpected SQL'))
        with self.assertRaisesRegex(RuntimeError, 'mutually exclusive'):
            fixture.run(**kwargs, gateway_crash=True, node_crash=True)
        with self.assertRaisesRegex(RuntimeError, 'owned restart callback'):
            fixture.run(**kwargs, node_crash=True)

    def test_node_restart_requires_exact_sigkill_and_single_automatic_restart(self):
        flags = ['old_process_killed','replacement_ready','automatic_restart','same_config',
                 'gateway_process_preserved','helper_process_preserved','unprivileged_identity_preserved',
                 'guest_boots_preserved','peer_data_preserved']
        value = dict(old_pid=100, new_pid=200, old_exec_main_code=2, old_exec_main_status=9,
                     restarts_before=3, restarts_after=4, **{key: True for key in flags})
        self.assertEqual(fixture._validate_node_restart(value), value)
        changes = [('old_exec_main_code',1),('old_exec_main_status',15),('restarts_before',-1),
                   ('restarts_after',5),('new_pid',100),('old_pid',True),('restarts_after',True),
                   ('automatic_restart',False),('unprivileged_identity_preserved',False),('secret','private')]
        for key, changed in changes:
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                fixture._validate_node_restart(dict(value, **{key:changed}))



class GuestCrashMetadataTests(unittest.TestCase):
    def test_probe_path_is_exact_owned_guest_basename(self):
        path = '/data/guest-crash-' + 'a'*32 + '.pid'
        value = dict(stage='guest_ready', completed=True, shell_probe_path=path)
        self.assertEqual(fixture._validate_metadata(value, guest_crash=True), value)
        for bad in [path+'/extra', path+'\n', '/data/../etc/passwd', '/tmp/guest-crash-'+'a'*32+'.pid', path.replace('a','A'), None]:
            with self.subTest(path=bad), self.assertRaises(RuntimeError):
                fixture._validate_metadata(dict(value, shell_probe_path=bad), guest_crash=True)
        with self.assertRaises(RuntimeError):
            fixture._validate_metadata(value, node_crash=True)

    def test_recovery_cannot_claim_exact_input_replay(self):
        value = dict(stage='guest_recovery', completed=True, fresh_epoch=True,
                     old_terminal_denied=True, explicit_new_terminal=True, no_old_replay=True)
        self.assertEqual(fixture._validate_metadata(value, guest_crash=True), value)
        for key, changed in [('fresh_epoch',False),('old_terminal_denied',False),('no_old_replay',False),('outcome','exactly_once'),('same_shell',True)]:
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                fixture._validate_metadata(dict(value, **{key:changed}), guest_crash=True)
        for mode in ['gateway_crash','node_crash']:
            with self.assertRaises(RuntimeError):
                fixture._validate_metadata(value, **{mode:True})

    def test_owned_guest_restart_schema(self):
        flags = ['old_process_killed','automatic_restart','guest_boots_preserved','peer_data_preserved','old_shell_gone','host_processes_preserved']
        value = dict(old_pid=100,new_pid=200,restarts_before=0,restarts_after=1,**{k:True for k in flags})
        self.assertEqual(fixture._validate_guest_restart(value),value)
        for key, changed in [('old_pid',True),('new_pid',100),('restarts_after',2),('old_shell_gone',False),('host_processes_preserved',False),('payload','private')]:
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                fixture._validate_guest_restart(dict(value, **{key:changed}))

    def test_guest_exclusive_callback_failure_and_cold_stages(self):
        kwargs = dict(work=None,origin=None,ca_file=None,password=None,project_id=None,machine_id=None,progress={},parent_deadline=0,sql=lambda _:self.fail('unexpected SQL'))
        with self.assertRaisesRegex(RuntimeError,'owned restart callback'):
            fixture.run(**kwargs,guest_crash=True)
        for mode in ['gateway_crash','node_crash']:
            with self.assertRaisesRegex(RuntimeError,'mutually exclusive'):
                fixture.run(**kwargs,guest_crash=True,**{mode:True})
        for suffix in ['create','setup','wait_restart','old_terminal','new_terminal','new_shell','wait_cold','cold_incarnation']:
            value=dict(stage='guest_'+suffix,completed=False,error='assertion_failed')
            self.assertEqual(fixture._validate_metadata(value,guest_crash=True),value)
        value=dict(stage='after_restart',completed=True,old_incarnation_denied=True)
        self.assertEqual(fixture._validate_metadata(value,guest_crash=True),value)

if __name__ == '__main__':
    unittest.main()
