"""Replay the write section of a verbose M0-05 XFS fixture log offline."""
import argparse
from functools import lru_cache
import hashlib
import json
from pathlib import Path
import re


HISTORICAL = 'fdad1e9664e29e23eebbb3c44ded96854559c5f41ff9c5a0553501c6805525bb'
NAME = 'TestLocalCheckpointRestorePrivatePayload/xfs_measure'
PREFIX = r'    checkpoint_xfs_measure_linux_test\.go:[0-9]+: XFS_'
STEP = 4 << 20


@lru_cache(maxsize=16)
def expected_disk(disk, generation):
    # Reconstruct each round independently. An unwritten extent still holds
    # the original A (root) or B (data) seed from measureXFSRestore.
    digest = hashlib.sha256()
    for extent in range(1, 9):
        value = (16 * extent if extent <= generation else ord('A')) + disk
        digest.update(bytes([value]) * STEP)
    return digest.hexdigest()


def replay(raw):
    historical = hashlib.sha256(raw).hexdigest() == HISTORICAL
    lines = raw.decode('ascii').splitlines()
    starts = [i for i, line in enumerate(lines) if line == '=== RUN   ' + NAME]
    ends = [i for i, line in enumerate(lines) if line.startswith('    --- PASS: ' + NAME + ' (')]
    if len(starts) != 1 or len(ends) != 1 or starts[0] >= ends[0]:
        raise ValueError('expected one passing xfs_measure run')
    start, end = starts[0], ends[0]
    if not re.fullmatch(r'    --- PASS: ' + re.escape(NAME) + r' \([0-9]+\.[0-9]{2}s\)', lines[end]):
        raise ValueError('malformed xfs_measure pass record')
    rows = iter(lines[start + 1:end])

    def read(kind, pattern):
        match = re.fullmatch(PREFIX + kind + ' ' + pattern, next(rows, ''))
        if not match:
            raise ValueError(f'missing or malformed XFS_{kind}')
        return tuple(map(int, match.groups()))

    def sample(phase):
        elapsed, available, free, inodes, used = read(
            'SAMPLE', f'phase={phase} ' + r'elapsed_us=(\d+) available_bytes=(\d+) '
            r'free_bytes=(\d+) free_inodes=(\d+) delta_used_bytes=(-?\d+)')
        # The producer bounds byte counters to signed int64. Ffree is uint64.
        if not ((256 << 20) <= available <= free < (1 << 63) and 128 <= inodes < (1 << 64)):
            raise ValueError(f'invalid headroom at {phase}')
        return elapsed, available, used

    prev_us, baseline, used = sample('baseline')
    if baseline < 512 << 20 or used:
        raise ValueError('invalid baseline')

    def advance(phase):
        nonlocal prev_us, previous
        elapsed, available, used = sample(phase)
        if elapsed <= prev_us or used != baseline - available:
            raise ValueError(f'inconsistent sample at {phase}')
        gap, delta = elapsed - prev_us, previous - available
        prev_us, previous = elapsed, available
        return gap, delta

    previous = baseline
    advance('before_clone')
    clone_gap, clone_delta = advance('after_clone')
    copy_gap, copy_delta = advance('after_full_copy')
    clone_us, copy_us = read('COPY', rf'guarded_restore_us=(\d+) clone_delta_bytes={clone_delta} '
                             rf'dense_control_us=(\d+) dense_delta_bytes={copy_delta}')
    if not (0 < clone_us <= clone_gap and 0 < copy_us <= copy_gap):
        raise ValueError('inconsistent copy times')

    writes = []
    for generation in range(1, 9):
        offset = (generation - 1) * STEP
        for disk in range(2):
            gap, delta = advance(f'write_{generation}_disk_{disk}')
            duration = None
            if not historical:
                duration, = read('WRITE', f'generation={generation} disk={disk} offset_bytes={offset} '
                                 rf'length_bytes={STEP} synced_write_us=(\d+) mount_delta_bytes={delta}')
                if not 0 < duration <= gap:
                    raise ValueError('write time outside sample interval')
            writes.append(dict(generation=generation, disk=disk, offset_bytes=offset,
                               length_bytes=STEP, synced_write_us=duration, mount_delta_bytes=delta))
        read('PAIR', f'generation={generation} bytes_written_per_disk={generation * STEP} '
             f'root_sha256={expected_disk(0, generation)} data_sha256={expected_disk(1, generation)}')
    advance('before_cleanup')
    # Settlement has its own post_cleanup samples. No other sample or
    # clone, dense copy, write or pair record may occur outside the sequence.
    extra = re.compile(r'XFS_(?:WRITE|PAIR|COPY|SAMPLE(?! phase=post_cleanup_[0-9]+ ))')
    if any(extra.search(line) for line in [*lines[:start], *rows, *lines[end:]]):
        raise ValueError('unexpected measurement outside write section')
    return writes


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('log', type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(replay(args.log.read_bytes())))
    except (OSError, ValueError) as error:
        parser.error(str(error))
