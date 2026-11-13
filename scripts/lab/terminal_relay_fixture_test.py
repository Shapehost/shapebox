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

if __name__ == '__main__':
    unittest.main()
