"""Read-only app RAM/durable observation validation; never launches or resets an app."""
import json
import re
IDENTITY = ('run_id', 'boot_id', 'pid', 'start_ticks', 'canary')
MAX_SEQUENCE = 200000


def unique(pairs):
    value = {}
    for k, v in pairs:
        if k in value: raise ValueError('duplicate counter field')
        value[k] = v
    return value


def parse(raw, memory=False):
    if not isinstance(raw, str) or len(raw.encode()) > 1024: raise ValueError('counter receipt bound')
    value = json.loads(raw, object_pairs_hook=unique)
    counters = ('ram_sequence', 'durable_sequence') if memory else ('sequence',)
    if not isinstance(value, dict) or set(value) != {'version', *IDENTITY, *counters} or type(value['version']) is not int or value['version'] != 1:
        raise ValueError('counter schema')
    for k, pattern in [('run_id', '[0-9a-f]{32}'), ('canary', '[0-9a-f]{64}'),
                       ('boot_id', '[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}')]:
        if not isinstance(value[k], str) or not re.fullmatch(pattern, value[k]): raise ValueError('counter identity')
    for k in ('pid', 'start_ticks', *counters):
        if type(value[k]) is not int or value[k] < (2 if k == 'pid' else 1 if k == 'start_ticks' else 0):
            raise ValueError('counter number')
    if any(value[k] > MAX_SEQUENCE for k in counters): raise ValueError('counter cap')
    if memory and not 0 <= value['ram_sequence'] - value['durable_sequence'] <= 1:
        raise ValueError('uncommitted write fence')
    return value


def observe(before, durable, after, *, run_id, process):
    """Caller samples dumpsys RAM, private disk receipt, then dumpsys RAM again.

    process is independent PID/startticks/guest-boot evidence, not receipt fields.
    """
    b, d, a = parse(before, True), parse(durable), parse(after, True)
    if any(b[k] != d[k] or b[k] != a[k] for k in IDENTITY) or a['run_id'] != run_id:
        raise ValueError('app identity changed')
    if any(a[k] != process.get(k) for k in ('pid', 'start_ticks', 'boot_id')):
        raise ValueError('app process evidence differs')
    if a['ram_sequence'] < b['ram_sequence'] or a['durable_sequence'] < b['durable_sequence']:
        raise ValueError('app RAM regressed')
    if not max(1, b['durable_sequence']) <= d['sequence'] <= a['ram_sequence']:
        raise ValueError('disk not enclosed by RAM observation')
    return dict(a, observed_disk_sequence=d['sequence'])


def warm_progress(before, after):
    if any(before[k] != after[k] for k in IDENTITY): raise ValueError('warm restore lost app process/RAM identity')
    if any(after[k] <= before[k] for k in ('ram_sequence', 'durable_sequence', 'observed_disk_sequence')):
        raise ValueError('app progress not confirmed')
