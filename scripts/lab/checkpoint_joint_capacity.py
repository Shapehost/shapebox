"""Offline estimate of simultaneous guest disk and network checkpoint file growth.

Inputs describe separate guest filesystems before network uploads. Never reads
a guest, starts a workload, changes a limit or grants permission to run.
"""
import argparse
import json
from pathlib import Path
import re
import sys

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from checkpoint_io_reliability_fixture import MAX_RECORDS, RECORD_BYTES
from checkpoint_network_cycle_count import MAX_NETWORK_LEDGER_BYTES

RESERVE = 32 << 20
# The client is streamed to /data/workspace. The bundle's larger per-file
# limit does not apply to this upload (guestfilestream.MaxFileBytes).
MAX_CLIENT = 64 << 20
MAX_KEY = 65

# GNU stat reports available blocks in fundamental filesystem units (%S).
# The first upload can create the workspace. An existing dangling symlink
# must never count as absence.
def _probe_script(require_workspace):
    return 'require_workspace=' + ('1' if require_workspace else '0') + '\n' + r"""set -eu
export LC_ALL=C
test -d /var/lib
test -d /data
root=$(/usr/bin/stat -L -c '%d' /var/lib)
data=$(/usr/bin/stat -L -c '%d' /data)
test "$root" != "$data"
test ! -L /data/workspace
if test "$require_workspace" = 1 || test -e /data/workspace; then
    test -d /data/workspace
    workspace=$(/usr/bin/stat -L -c '%d' /data/workspace)
    test "$data" = "$workspace"
fi
r=$(/usr/bin/stat -f -c '%a %S' /var/lib)
d=$(/usr/bin/stat -f -c '%a %S' /data)
printf '%s %s\n' "$root" "$r" "$data" "$d"
"""


BEFORE_PROBE_SCRIPT = _probe_script(False)
PROBE_SCRIPT = _probe_script(True)


def allocated(size, block):
    return ((size + block - 1) // block) * block


def budget(available, block, uploads):
    if type(available) is not int or not 0 <= available < 1 << 63:
        raise ValueError('expected nonnegative available bytes below 2^63')
    if type(block) is not int or block not in (1024, 2048, 4096, 8192, 16384, 32768, 65536):
        raise ValueError('expected an ext4 allocation unit in bytes')
    upload = sum(allocated(size, block) for size in uploads)
    fixed = allocated(MAX_NETWORK_LEDGER_BYTES, block) + RESERVE + upload
    writer = max(0, (available - fixed) // block) * block
    required = fixed + allocated(MAX_RECORDS * RECORD_BYTES, block)
    return dict(available_bytes=available, block_bytes=block, upload_bytes=upload,
                minimum_before_writer_bytes=fixed, full_writer_required_bytes=required,
                full_writer_margin_bytes=available - required,
                record_ceiling=min(MAX_RECORDS, writer // RECORD_BYTES))


def estimate(root_bytes, data_bytes, root_block, data_block, client_bytes):
    if type(client_bytes) is not int or not 0 < client_bytes <= MAX_CLIENT:
        raise ValueError('expected positive client size up to 64 MiB expressed in bytes')
    root = budget(root_bytes, root_block, ())
    data = budget(data_bytes, data_block, (client_bytes, MAX_KEY))
    ceiling = min(root['record_ceiling'], data['record_ceiling'])
    return dict(scope='offline file growth estimate only', root=root, data=data,
                ledger_bytes_per_filesystem=MAX_NETWORK_LEDGER_BYTES,
                reserve_bytes_per_filesystem=RESERVE, writer_record_bytes=RECORD_BYTES,
                client_bytes=client_bytes, writer_default_records=MAX_RECORDS,
                joint_record_ceiling=ceiling,
                # The writer can be one record ahead of its last acknowledgment.
                max_ack_with_one_record_left=max(0, ceiling - 1))


def _validate_snapshot(sample):
    if type(sample) is not dict or sample.keys() != {'root', 'data'}:
        raise ValueError('expected both guest filesystems')
    for row in sample.values():
        if type(row) is not dict or row.keys() != {'device', 'available_bytes', 'block_bytes'}:
            raise ValueError('invalid guest filesystem observation')
        if type(row['device']) is not int or not 0 < row['device'] < 1 << 64:
            raise ValueError('invalid guest device')
        budget(row['available_bytes'], row['block_bytes'], ())
        if row['available_bytes'] % row['block_bytes']:
            raise ValueError('partial guest block count')
    if sample['root']['device'] == sample['data']['device']:
        raise ValueError('guest filesystems must be distinct')


def parse_probe(text):
    if type(text) is not str or len(text) > 128:
        raise ValueError('invalid guest probe')
    lines = text.removesuffix('\n').split('\n')
    if len(lines) != 2:
        raise ValueError('expected two guest probe lines')
    sample = {}
    for name, line in zip(('root', 'data'), lines):
        if not re.fullmatch(r'[1-9][0-9]{0,19} (0|[1-9][0-9]{0,18}) [1-9][0-9]{0,4}', line):
            raise ValueError('invalid guest probe fields')
        device, blocks, unit = map(int, line.split(' '))
        sample[name] = dict(device=device, available_bytes=blocks * unit, block_bytes=unit)
    _validate_snapshot(sample)
    return sample


def joint_limit(before, after, client_bytes):
    """Recompute a conservative ceiling from both observations, pricing uploads twice."""
    for sample in (before, after):
        _validate_snapshot(sample)
    for name in ('root', 'data'):
        for field in ('device', 'block_bytes'):
            if before[name][field] != after[name][field]:
                raise ValueError('guest filesystem changed')
    limit = min(estimate(sample['root']['available_bytes'], sample['data']['available_bytes'],
                         sample['root']['block_bytes'], sample['data']['block_bytes'],
                         client_bytes)['joint_record_ceiling'] for sample in (before, after))
    if limit < 2:
        raise ValueError('insufficient joint writer capacity')
    return limit


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ('root-bytes', 'data-bytes', 'root-block', 'data-block', 'client-bytes'):
        parser.add_argument('--' + name, type=int, required=True)
    args = parser.parse_args(argv)
    try:
        result = estimate(**vars(args))
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0 if result['joint_record_ceiling'] == MAX_RECORDS else 1


if __name__ == '__main__':
    sys.exit(main())
