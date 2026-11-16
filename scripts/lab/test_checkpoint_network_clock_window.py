import copy
import datetime
import unittest

from checkpoint_network_clock_window import bounds_near_gate
from checkpoint_network_witness_observer import stable_clock_bounds


def stamp(value):
    return datetime.datetime.fromtimestamp(value, datetime.timezone.utc).isoformat()


def window(start, lab=(-.025, .025), witness=(-.05, .05)):
    return dict(version=1, started=start, completed=start+.3,
                mono_started=start-100, mono_completed=start-99.7,
                witness=witness, lab=lab)


class GateClockWindows(unittest.TestCase):
    def fixture(self):
        return [window(1000), window(1010), window(1020), window(1030)], {
            'held_start_utc': stamp(1014), 'released_utc': stamp(1016.2)}

    def test_nearby_measurements_survive_unrelated_late_run_drift(self):
        rows, gate = self.fixture()
        rows.append(window(1900, lab=(.04, .09)))
        with self.assertRaisesRegex(ValueError, 'do not overlap'):
            stable_clock_bounds(rows[0]['lab'], rows[-1]['lab'])
        result = bounds_near_gate(rows, gate)
        self.assertEqual((result['before_index'], result['after_index']), (1, 2))
        self.assertEqual(result['lab'], (-.025, .025))

    def test_no_global_fallback_for_bad_gate_measurements(self):
        rows, gate = self.fixture()
        rows[2]['lab'] = (.04, .09)
        with self.assertRaisesRegex(ValueError, 'do not overlap'):
            bounds_near_gate(rows, gate)

    def test_missing_distant_and_overlapping_batches_refused(self):
        rows, gate = self.fixture()
        for modified in [rows[:2], rows[2:], [window(900), window(1100)],
                         [window(1013.9), window(1016.1)]]:
            with self.subTest(modified=modified), self.assertRaises(ValueError):
                bounds_near_gate(modified, gate)

    def test_clock_jump_and_wide_uncertainty_refused(self):
        rows, gate = self.fixture()
        for fault in ('jump', 'regression', 'wide', 'nonfinite', 'slow'):
            changed=copy.deepcopy(rows)
            if fault=='jump': changed[2]['mono_started']-=.2; changed[2]['mono_completed']-=.2
            if fault=='regression': changed[2]=copy.deepcopy(changed[0])
            if fault=='wide': changed[2]['lab']=(-.3,.3)
            if fault=='nonfinite': changed[2]['started']=float('nan')
            if fault=='slow': changed[2]['completed']+=6; changed[2]['mono_completed']+=6
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                bounds_near_gate(changed, gate)

    def test_combined_offset_must_still_bracket_gate(self):
        gate={'held_start_utc':stamp(100),'released_utc':stamp(102.2)}
        cases=[
            [window(99.49,lab=(0,.2)),window(103,lab=(.1,.3))],
            [window(99,lab=(-.1,.1)),window(102.25,lab=(0,.2))],
        ]
        for rows in cases:
            with self.subTest(rows=rows), self.assertRaisesRegex(ValueError,'Combined clock uncertainty'):
                bounds_near_gate(rows,gate)


if __name__=='__main__': unittest.main()
