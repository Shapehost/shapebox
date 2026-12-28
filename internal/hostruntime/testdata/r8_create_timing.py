"""Consume synthetic launchStageTimer logs from TestR8CreateTimingReview."""
import io
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'scripts/lab'))
import r8_create_review as reviewer
from test_r8_create_review import ROW, line


def check(event, accepted):
    try:
        report = reviewer.review(io.BytesIO(line(dict(ROW, artifact=event))))
    except ValueError:
        if accepted:
            raise
        return
    if not accepted or not report['complete'] or report['artifact'] != event:
        raise ValueError(f'unexpected R8 review for {event}')


def main():
    detailed = legacy = refused = 0
    for initrd in (False, True):
        steps = [pair for pair in reviewer.LAUNCH if initrd or pair[1] != 'initrd']
        for pattern in range(4):
            for step, item in steps:
                event = json.loads(sys.stdin.buffer.readline(), object_pairs_hook=reviewer.unique)
                del event['time'], event['level']
                if (event['step'], event['active_item']) != (step, item):
                    raise ValueError(f'wrong timer order at {initrd=}, {pattern=}, {step=}, {item=}')
                check(event, True)
                detailed += 1
                old = {k: v for k, v in event.items() if k not in reviewer.INTERVAL_FIELDS}
                check(old, True)
                legacy += 1
                if (step, item) == ('clone', 'root'):
                    # The optional initrd cannot be copied before either disk.
                    check(dict(event, longest_step='copy', longest_item='initrd'), False)
                    refused += 1
                if step == 'root_verify':
                    # Preserve the rounding residual while adding impossible later work.
                    check(dict(old, data_verify_ms=1, elapsed_ms=old['elapsed_ms'] + 1), False)
                    refused += 1
    if sys.stdin.buffer.read(1):
        raise ValueError('unexpected extra timing event')
    print(f'{detailed} detailed, {legacy} legacy, {refused} refused')


if __name__ == '__main__':
    main()
