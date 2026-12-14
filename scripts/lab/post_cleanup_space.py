"""Summarize a one-minute post-cleanup statvfs trace from stdin, offline.

Run python3 -IB scripts/lab/post_cleanup_space.py [--sha256 PIN] < samples.csv
with the separately retained SHA-256 of the original CSV if available. The
collector takes 31 samples two seconds apart. A complete trace starts within
one second, has gaps of 2 to 3 seconds, and has UTC and monotonic offsets
agreeing within one second. These are replay checks, not a cleanup deadline.

Offsets are relative to the collector start, not deletion. A change was
observed between two samples. Exact equality says nothing about intervening
writes. Keep mount identity, cleanup receipts and start time separately.
"""
import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
import re
import sys

HEADER = 'utc,elapsed_ms,available_bytes,free_bytes,free_inodes'
COUNT = 31
MAX_BYTES = 4096


def number(field):
    if not re.fullmatch(r'0|[1-9][0-9]{0,18}', field) or int(field) >= 1 << 63:
        raise ValueError('invalid unsigned counter')
    return int(field)


def samples(data):
    # The collector writes plain ASCII fields, LF terminators and no quoting.
    if len(data) > MAX_BYTES or not data.endswith(b'\n'):
        raise ValueError('oversized or truncated trace')
    lines = data.decode('ascii')[:-1].split('\n')
    if len(lines) != COUNT + 1 or lines[0] != HEADER:
        raise ValueError('unexpected header or sample count')
    result = []
    for line in lines[1:]:
        stamp, elapsed, available, free, inodes = line.split(',')
        utc = datetime.fromisoformat(stamp)
        if utc.tzinfo != timezone.utc or utc.isoformat() != stamp:
            raise ValueError('expected canonical UTC timestamp')
        elapsed = number(elapsed)
        counters = number(available), number(free), number(inodes)
        if counters[0] > counters[1]:
            raise ValueError('available exceeds free space')
        if not result:
            if elapsed >= 1000:
                raise ValueError('missing initial sample')
        else:
            if not 2000 <= elapsed - result[-1][1] <= 3000 or utc <= result[-1][0]:
                raise ValueError('unexpected cadence')
            offset = timedelta(milliseconds=elapsed - result[0][1])
            if abs(utc - result[0][0] - offset) > timedelta(seconds=1):
                raise ValueError('inconsistent clock offsets')
        result.append((utc, elapsed, counters))
    return result


def summarize(data, pin=None):
    digest = hashlib.sha256(data).hexdigest()
    if pin is not None and digest != pin:
        raise ValueError('CSV digest mismatch')
    rows = samples(data)
    metrics = {}
    for index, name in enumerate(HEADER.split(',')[2:]):
        values = [counters[index] for _, _, counters in rows]
        changes = []
        last = 0
        for i in range(1, COUNT):
            if values[i] != values[i-1]:
                last = i
                changes.append(dict(after_ms=rows[i-1][1], by_ms=rows[i][1],
                                    delta=values[i] - values[i-1]))
        metrics[name] = dict(first=values[0], final=values[-1], changes=changes,
                             unchanged_across_samples=not changes,
                             final_equal_samples=COUNT-last,
                             final_equal_span_ms=rows[-1][1]-rows[last][1])
    return dict(scope='sampled_counters_only', mount_verified=False,
                cleanup_verified=False, csv_sha256=digest, pin_verified=pin is not None,
                first_utc=rows[0][0].isoformat(), last_utc=rows[-1][0].isoformat(),
                samples=len(rows), observed_ms=rows[-1][1]-rows[0][1], counters=metrics)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sha256', help='independently retained lowercase CSV digest')
    args = parser.parse_args()
    try:
        report = summarize(sys.stdin.buffer.read(MAX_BYTES + 1), args.sha256)
    except (ValueError, OSError):
        # Parsing errors can contain arbitrary input. Never echo the trace.
        print('Invalid post-cleanup trace or digest', file=sys.stderr)
        return 2
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
