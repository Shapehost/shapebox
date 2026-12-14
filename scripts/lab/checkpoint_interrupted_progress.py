"""Offline sampling diagnostic for unfinished runs. Never awards cycle credit.

Read saved checkpoint_disk_progress.py progress lines from stdin, excluding
terminal records. Use --legacy-monitor for the November managed-loop JSONL.
Only elapsed spans between saved samples are known. No machine is contacted.
"""
from datetime import datetime
import json
import re
import sys


def require(condition):
    if not condition:
        raise ValueError()


def unique(pairs):
    result = dict(pairs)
    require(len(pairs) == len(result))
    return result


def count(value):
    require(type(value) is int and 0 <= value < 2**63)
    return value


def sample(row, legacy):
    run = row['run']
    require(re.fullmatch('service-split-[0-9a-f]{12}', run))
    stage = row['stage']
    if legacy:
        require(row['completed'] is False)
        instant = datetime.fromisoformat(row['observed_at'])
        require(instant.utcoffset() is not None)
        total = count(row['requested_cycles'])
        cycles = count(row['cycles'])
        boot = writers = None
    else:
        require(row['status'] == 'progress')
        boot = row['boot']
        require(re.fullmatch('[a-f0-9]{64}', boot))
        instant = count(row['observed_monotonic_ns'])
        total = count(row['requested'])
        cycles = count(row['verified_cycles'])
        writers = count(row['writer_cycles'])
        require(cycles <= writers <= min(total, cycles + 1))
    require(2 <= total <= 100 and cycles <= total)
    if legacy:
        require(cycles < total and stage in (f'suspend_{cycles+1}', f'resume_{cycles+1}'))
    elif writers != cycles:
        require(stage == f'resume_{writers}' or (cycles > 0 and stage == f'collect_{cycles}'))
    else:
        require((cycles > 0 and stage == 'cycle_verified') or
                (cycles < total and stage in (f'suspend_{cycles+1}', f'resume_{cycles+1}')) or
                (cycles == total and stage in ('stop_and_checkpoint_delete', 'complete')))
    return (run, boot, total), instant, (cycles, writers, stage)


def summarize(source, legacy=False):
    data = source.read((1 << 20) + 1)
    require(0 < len(data) <= 1 << 20)
    rows = data.splitlines()
    require(rows)
    previous = None
    largest_gap = trailing_span = 0
    repeats = 1
    for line in rows:
        binding, now, progress = sample(json.loads(line, object_pairs_hook=unique), legacy)
        if previous is not None:
            require(binding == prior_binding and progress[0] >= previous[0])
            require(legacy or progress[1] >= previous[1])
            require(now > prior_time)
            delta = now - prior_time
            if legacy:
                delta = ((delta.days * 86400 + delta.seconds) * 1000000 + delta.microseconds) * 1000
            largest_gap = max(largest_gap, delta)
            if previous == progress:
                trailing_span += delta
                repeats += 1
            else:
                trailing_span = 0
                repeats = 1
        previous, prior_time, prior_binding = progress, now, binding
    # The current stop stage spans both primary deletion and peer cleanup.
    # Neither a full count nor an inner "complete" proves fixture teardown.
    return dict(status='samples_only', clock='wall' if legacy else 'monotonic',
                observations=len(rows), requested=binding[2], last_sample_cycles=progress[0],
                last_stage=progress[2], trailing_matching_samples=repeats,
                trailing_matching_span_ns=trailing_span, largest_sample_gap_ns=largest_gap)


def main(args):
    try:
        require(args in ([], ['--legacy-monitor']))
        print(json.dumps(summarize(sys.stdin.buffer, bool(args)), sort_keys=True))
    except (ValueError, KeyError, TypeError, RecursionError, OverflowError, OSError):
        print('{"status":"invalid_or_missing_samples"}')
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
