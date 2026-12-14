"""Summarize ordered six-field parent exports locally, without authorizing work."""
import argparse
import hashlib
import json
import os
import stat
import sys
from datetime import timezone

from observe_network_d03_absence import parent_document, receipt_time


LIMIT = 1 << 20


def read_snapshot(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError('regular files required')
        return f.read(LIMIT + 1)


def instant(value):
    dt, ns = receipt_time(value)
    return dt.astimezone(timezone.utc), ns


def summarize(pin, snapshots):
    rows = []
    longest = 0
    for raw in snapshots:
        if len(rows) >= 512 or not 0 < len(raw) <= LIMIT:
            raise ValueError('snapshot limit')
        digest = hashlib.sha256(raw).hexdigest()
        if not rows and digest != pin:
            raise ValueError('baseline mismatch')
        try:
            doc = parent_document(raw)
        except RuntimeError as err:
            # The shared strict JSON decoder uses RuntimeError for duplicate keys.
            raise ValueError('invalid parent observation') from err
        if not doc['firewall_normalization'].strip():
            raise ValueError('missing normalization')
        for key in ('containers', 'services'):
            items = doc[key]
            if len(set(items)) != len(items) or any(not item.strip() for item in items):
                raise ValueError('ambiguous inventory')
        at, ns = instant(doc['observed_at'])
        if not rows:
            baseline = doc
        else:
            delta = at - previous
            gap = ((delta.days * 86400 + delta.seconds) * 1000000 + delta.microseconds) * 1000 + ns - previous_ns
            if gap <= 0:
                raise ValueError('unordered observations')
            longest = max(longest, gap)
        previous, previous_ns = at, ns
        changes = {}
        for key in ('containers', 'services'):
            base, current = set(baseline[key]), set(doc[key])
            if base != current:
                changes[key] = dict(added=len(current - base), removed=len(base - current))
        for key in ('firewall_sha256', 'firewall_normalization'):
            if doc[key] != baseline[key]:
                changes[key] = True
        rows.append(dict(observed_at=doc['observed_at'], sha256=digest, changes=changes))
    if len(rows) < 2:
        raise ValueError('no comparison')
    return dict(observations=rows, longest_gap_ns=longest,
                all_samples_match=not any(row['changes'] for row in rows),
                final_matches=not rows[-1]['changes'])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline-sha256', required=True)
    parser.add_argument('snapshots', nargs='+')
    args = parser.parse_args(argv)
    try:
        result = summarize(args.baseline_sha256, map(read_snapshot, args.snapshots))
    except (OSError, ValueError, TypeError, RecursionError, OverflowError):
        print('Parent observations unreadable, incomplete or inconsistent.', file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0 if result['all_samples_match'] else 1


if __name__ == '__main__':
    sys.exit(main())
