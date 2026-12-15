"""Offline R8 single-node heartbeat review before registration or across reboot."""
from datetime import datetime, timezone
import json
import re
import sys


SECOND = 10**9
FRESH = 120 * SECOND
MAX_LINE = 128 * 1024
MAX_SAMPLES = 4096


class SequenceGap(ValueError):
    """A later sample skipped one or more heartbeat sequences."""


def require(condition):
    if not condition:
        raise ValueError('incomplete heartbeat evidence')


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs))
    return result


def invalid_number(_):
    raise ValueError('nonfinite number')


def stamp(value):
    # Go emits RFC3339Nano. Preserve even a one-nanosecond boundary.
    match = re.fullmatch(
        r'([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})'
        r'(?:\.([0-9]{1,9}))?(Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])', value)
    require(match and match[3] != '-00:00')
    dt = datetime.fromisoformat(match[1] + match[3].replace('Z', '+00:00'))
    delta = dt - datetime(1970, 1, 1, tzinfo=timezone.utc)
    return (delta.days * 86400 + delta.seconds) * SECOND + int((match[2] or '').ljust(9, '0'))


def parse_sample(line, node):
    timestamp, payload = line.split(b' ', 1)
    require(re.fullmatch(rb'[1-9][0-9]{0,18}', timestamp))
    now = int(timestamp)
    result = json.loads(payload.decode('utf-8'), object_pairs_hook=unique, parse_constant=invalid_number)
    require(isinstance(result, dict) and set(result) == {'nodes'})
    nodes = result['nodes']
    require(type(nodes) is list and len(nodes) == 1 and isinstance(nodes[0], dict))
    n = nodes[0]
    require(set(n) == {'id', 'pool', 'state', 'sequence', 'last_heartbeat', 'capabilities',
                       'readiness_scope', 'certificate_expires_at', 'linux_smoke_current',
                       'artifact_policy_approved'})
    caps = n['capabilities']
    require(type(caps) is dict and sum(k.casefold() == 'host_generation_sha256' for k in caps) == 1)
    require(n['id'] == node and n['pool'] == 'lab' and n['state'] == 'Ready')
    require(n['readiness_scope'] == 'linux_microvm' and n['linux_smoke_current'] is True
            and n['artifact_policy_approved'] is True)
    generation = caps['host_generation_sha256']
    require(re.fullmatch('[a-f0-9]{64}', generation))
    seq = n['sequence']
    require(type(seq) is int and 0 < seq < 2**63)
    beat = stamp(n['last_heartbeat'])
    require(0 <= now - beat < FRESH and now < stamp(n['certificate_expires_at']))
    return now, seq, beat, generation


def review_reboot(stream, node):
    """Compare two independently collected Linux boot and inventory records."""
    require(re.fullmatch('[0-9a-f]{32}', node))

    def read():
        line = stream.readline(MAX_LINE + 1)
        require(len(line) <= MAX_LINE and line.endswith(b'\n'))
        boot, seconds, sample = line.split(b' ', 2)
        require(re.fullmatch(rb'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}', boot))
        require(boot != b'00000000-0000-0000-0000-000000000000')
        require(re.fullmatch(rb'[1-9][0-9]{0,9}', seconds))
        start = int(seconds) * SECOND
        now, seq, beat, generation = parse_sample(sample, node)
        # /proc/stat btime has whole-second precision. Do not infer the
        # order of events within that second.
        require(beat >= start + SECOND)
        return boot, start, now, seq, generation, now - beat

    old_boot, _, before, prior, old_generation, _ = read()
    new_boot, start, _, current, generation, age = read()
    require(stream.read(1) == b'')
    require(new_boot != old_boot and start > before)
    require(current > prior and generation != old_generation)
    return dict(boot_changed=True, generation_changed=True, sequence_delta=current-prior,
                post_reboot_age_ns=age)


def review(stream, node):
    require(re.fullmatch('[0-9a-f]{32}', node))
    previous = None
    samples = advances = max_age = max_spacing = 0
    while line := stream.readline(MAX_LINE + 1):
        samples += 1
        require(samples <= MAX_SAMPLES and len(line) <= MAX_LINE and line.endswith(b'\n'))
        now, seq, beat, generation = parse_sample(line, node)
        max_age = max(max_age, now - beat)
        if previous is not None:
            last, prior_seq, prior_beat, prior_generation = previous
            require(generation == prior_generation)
            require(0 < now - last < FRESH)
            if seq == prior_seq:
                require(beat == prior_beat)
            else:
                if seq > prior_seq + 1:
                    raise SequenceGap
                require(seq == prior_seq + 1 and 0 < beat - prior_beat < FRESH)
                max_spacing = max(max_spacing, beat - prior_beat)
                advances += 1
        previous = now, seq, beat, generation
    require(advances >= 2)
    return dict(samples=samples, sequence_advances=advances, max_age_ns=max_age,
                max_heartbeat_spacing_ns=max_spacing)


def main(argv, stream):
    try:
        if len(argv) == 2 and argv[0] == '--reboot':
            report = review_reboot(stream, argv[1])
        else:
            require(len(argv) == 1)
            report = review(stream, argv[0])
    except SequenceGap:
        print('R8 heartbeat sequence gap. Preserve the full series and stop before registration.',
              file=sys.stderr)
        return 1
    except (ValueError, KeyError, TypeError, OverflowError, RecursionError, OSError):
        print('Incomplete R8 heartbeat evidence. Preserve and review the private samples.', file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:], sys.stdin.buffer))
