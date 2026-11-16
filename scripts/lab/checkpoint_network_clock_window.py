"""Bound the held gate with nearby measurements, not whole-run clock stability."""
import math
import time

from checkpoint_network_witness_observer import stable_clock_bounds, utc

MAX_WINDOWS = 4096
MAX_GATE_WINDOW = 45


def require(ok, message):
    if not ok:
        raise ValueError(message)


def capture_clock_window(witness, lab, measure):
    started, mono_started = time.time(), time.monotonic()
    bounds = dict(witness=measure(witness.clock), lab=measure(lab.clock))
    completed, mono_completed = time.time(), time.monotonic()
    require(0 <= mono_completed-mono_started <= 5 and
            abs((completed-started)-(mono_completed-mono_started)) <= .05,
            'Clock measurement window jumped or exceeded budget')
    return dict(version=1, started=started, completed=completed,
                mono_started=mono_started, mono_completed=mono_completed, **bounds)


def bounds_near_gate(windows, gate):
    require(type(windows) is list and 2 <= len(windows) <= MAX_WINDOWS,
            'Missing or excessive clock windows')
    previous = None
    for row in windows:
        require(type(row) is dict and set(row) == {
            'version', 'started', 'completed', 'mono_started', 'mono_completed', 'witness', 'lab'
        } and type(row['version']) is int and row['version'] == 1, 'Invalid clock window')
        require(all(type(row[k]) in (int, float) and math.isfinite(row[k])
                    for k in ('started', 'completed', 'mono_started', 'mono_completed')),
                'Invalid clock timestamps')
        elapsed = row['mono_completed']-row['mono_started']
        require(0 <= elapsed <= 5 and abs(row['completed']-row['started']-elapsed) <= .05,
                'Clock measurement window jumped or exceeded budget')
        for name in ('witness', 'lab'):
            stable_clock_bounds(row[name], row[name])
        if previous is not None:
            elapsed = row['mono_started']-previous['mono_completed']
            require(elapsed >= 0 and row['started'] >= previous['completed'] and
                    abs(row['started']-previous['completed']-elapsed) <= .05,
                    'Controller clock jumped between measurements')
        previous = row
    start, release = utc(gate['held_start_utc']), utc(gate['released_utc'])
    # Entire measurement batches must lie outside the gate, including RTT
    # uncertainty. Never choose a probe taken during the held interval.
    before = [r for r in windows if r['completed'] < start-r['lab'][1]]
    after = [r for r in windows if r['started'] > release-r['lab'][0]]
    require(before and after, 'Clock windows do not bracket the held gate')
    left, right = before[-1], after[0]
    require(0 < right['completed']-left['started'] <= MAX_GATE_WINDOW,
            'Gate clock measurements too far apart')
    # Keep the existing overlap and 500ms uncertainty requirements, scoped to
    # the interval whose cross-host event order is actually being proved.
    witness = stable_clock_bounds(left['witness'], right['witness'])
    lab = stable_clock_bounds(left['lab'], right['lab'])
    require(left['completed'] < start-lab[1] and right['started'] > release-lab[0],
            'Combined clock uncertainty overlaps gate measurement batches')
    return dict(witness=witness, lab=lab,
                before_index=windows.index(left), after_index=windows.index(right))
