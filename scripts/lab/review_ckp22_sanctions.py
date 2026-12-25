"""Compare ordered CKP-22 G2 receipts offline against independent review pins.

Supply a JSON array on stdin. The order is arm, unchanged and, for BK,
disarm, rearm. Matching receipts do not prove execution order, host identity,
heartbeat acceptance or authority to run the drill.
"""

import argparse
import datetime
import json
import re
import sys


LIMIT = 16 << 10
BOOT = r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}'
ZERO = '0001-01-01T00:00:00Z'


def require(ok):
    if not ok:
        raise ValueError('inconsistent sanction records')


def unique(items):
    result = dict(items)
    require(len(items) == len(result))
    return result


def sanctioned_at(entry):
    value = entry['receipt']['sanctioned_at']
    require(isinstance(value, str) and re.fullmatch(
        r'[2-9][0-9]{3}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z', value))
    datetime.datetime.strptime(value, '%Y-%m-%dT%H:%M:%SZ')
    return value


def review(stream, *, scope, run, data, node, plan_sha, stack_sha, boot_b,
           boot_disarm=None, boot_rearm=None):
    require(scope in ('B', 'BK'))
    require(re.fullmatch(r'ckp22-20[0-9]{6}-[a-z0-9]{1,12}', run))
    datetime.datetime.strptime(run.split('-')[1], '%Y%m%d')
    require(data in ('/var/lib/shapebox', '/var/lib/agents-cloud'))
    require(re.fullmatch(r'[0-9a-f]{32}', node))
    require(all(re.fullmatch(r'[0-9a-f]{64}', pin) for pin in (plan_sha, stack_sha)))
    phases = [('arm', boot_b), ('unchanged', boot_b)]
    if scope == 'B':
        require(boot_disarm is None and boot_rearm is None)
    else:
        require(boot_disarm and boot_rearm and len({boot_b, boot_disarm, boot_rearm}) == 3)
        phases.extend([('disarm', boot_disarm), ('rearm', boot_rearm)])
    require(all(re.fullmatch(BOOT, boot) and boot.strip('0-') for _, boot in phases))

    raw = stream.read(LIMIT + 1)
    require(len(raw) <= LIMIT)
    entries = json.loads(raw.decode('utf-8'), object_pairs_hook=unique,
                         parse_constant=lambda _: require(False))
    require(type(entries) is list and len(entries) == len(phases))
    armed_at = sanctioned_at(entries[0])
    for entry, (mode, boot) in zip(entries, phases):
        receipt = dict(version=1, baseline_path=data + '/service-agent/host-stack-baseline.json',
                       changed_fields=[], status='armed', stack_sha256=stack_sha,
                       sanctioned_at=armed_at)
        if mode == 'unchanged':
            receipt.update(status='unchanged', previous_stack_sha256=stack_sha)
        elif mode == 'disarm':
            receipt.update(status='disarmed', previous_stack_sha256=stack_sha,
                           stack_sha256='', sanctioned_at=ZERO)
        elif mode == 'rearm':
            # The clocks on the two boots are not an ordering witness.
            receipt['sanctioned_at'] = sanctioned_at(entry)
        require(type(entry['receipt']['version']) is int)
        require(entry == dict(run=run, mode=mode, node=node, boot_id=boot,
                              plan_file_sha256=plan_sha, receipt=receipt))


class Pins(argparse.ArgumentParser):
    def error(self, message):
        # Never echo supplied values in a diagnostic.
        raise ValueError('invalid review pins')


def main(argv, stream):
    parser = Pins(description=__doc__, allow_abbrev=False)
    for name in ('scope', 'run', 'data', 'node', 'plan-sha', 'stack-sha', 'boot-b',
                 'boot-disarm', 'boot-rearm'):
        parser.add_argument('--' + name, action='append', default=argparse.SUPPRESS,
                            required=name not in ('boot-disarm', 'boot-rearm'))
    try:
        args = vars(parser.parse_args(argv))
        require(all(len(values) == 1 for values in args.values()))
        review(stream, **{name: values[0] for name, values in args.items()})
    except (ValueError, KeyError, TypeError, RecursionError, OSError):
        print('CKP-22 offline receipt comparison refused', file=sys.stderr)
        return 1
    print('CKP-22 offline receipt comparison matched scope ' + args['scope'][0])
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:], sys.stdin.buffer))
