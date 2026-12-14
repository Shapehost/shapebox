"""Offline estimate of transfer matrix loads from a complete sequence CSV.

Read matrix,sequence,seconds from stdin. Leave unknown seconds blank.
This calls only the chunk script's groups and args commands, never go test.
"""
import csv
from decimal import Decimal
from pathlib import Path
import re
import subprocess
import sys

CHUNKS = Path(__file__).with_name('hostruntime-chunks.sh')
MATRICES = {'io': 'TestHostruntimeTransferIOErrorInjectionAtEveryDurableBoundary',
            'death': 'TestHostruntimeTransferProcessDeathAtEveryDurableOperation'}


def groups():
    def read(*args):
        return subprocess.check_output(['bash', str(CHUNKS), *args], text=True, timeout=10).splitlines()

    result = {}
    for group in read('groups'):
        if group.startswith(('io-', 'death-')):
            flags = read('args', group)
            if flags[::2] not in (['-run'], ['-run', '-skip']):
                raise ValueError('unsupported group flags')
            result[group] = tuple(flags[1::2])
    return result


def selects(pattern, test, sequence):
    # The runner uses anchored matrix names and one level of subtests.
    parent, separator, child = pattern.partition('/')
    return re.fullmatch(parent, test) and (not separator or re.fullmatch(child, sequence))


def loads(source, selectors):
    reader = csv.reader(source)
    if next(reader, None) != ['matrix', 'sequence', 'seconds']:
        raise ValueError('expected matrix,sequence,seconds')
    results = {group: {} for group in selectors}
    seen = set()
    for matrix, sequence, seconds in reader:
        if matrix not in MATRICES or not re.fullmatch('[a-z0-9-]+', sequence):
            raise ValueError('invalid matrix or sequence')
        if (matrix, sequence) in seen:
            raise ValueError('duplicate sequence')
        seen.add((matrix, sequence))
        if seconds and not re.fullmatch(r'[0-9]+(?:\.[0-9]+)?', seconds):
            raise ValueError('invalid duration')
        test = MATRICES[matrix]
        selected = [group for group, flags in selectors.items()
                    if selects(flags[0], test, sequence) and
                    (len(flags) == 1 or not selects(flags[1], test, sequence))]
        if len(selected) != 1:
            raise ValueError(f'{matrix}/{sequence} selected by {len(selected)} groups')
        results[selected[0]][sequence] = Decimal(seconds) if seconds else None
    return results


def report(results, budget=Decimal(3600)):
    for group, rows in results.items():
        measured = [value for value in rows.values() if value is not None]
        if not rows or len(measured) != len(rows):
            yield f'{group} timed={len(measured)}/{len(rows)} incomplete'
            continue
        total = sum(measured)
        yield f'{group} timed={len(rows)}/{len(rows)} seconds={total} headroom={budget-total}'


if __name__ == '__main__':
    try:
        for line in report(loads(sys.stdin, groups())):
            print(line)
    except (ValueError, csv.Error, subprocess.SubprocessError) as error:
        sys.exit(f'hostruntime timing: {error}')
