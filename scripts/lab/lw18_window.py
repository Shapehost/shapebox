"""Check one LW18 case against supplied deadlines offline. No admission authority."""
import argparse
import json


def seconds(text):
    if not text.isascii() or not text.isdecimal():
        raise argparse.ArgumentTypeError('expected unsigned decimal seconds')
    return int(text)


class Once(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            parser.error(f'repeated option {option_string}')
        setattr(namespace, self.dest, values)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for flag in ('--first-request', '--observed-now', '--rental-end', '--cost-end'):
        parser.add_argument(flag, required=True, action=Once, type=seconds, metavar='UNIX_SECONDS')
    for flag in ('--case-seconds', '--cleanup-seconds'):
        parser.add_argument(flag, required=True, action=Once, type=seconds, metavar='DURATION')
    args = parser.parse_args(argv)
    if args.observed_now < args.first_request:
        parser.error('observation precedes the first allocation request')
    if not args.case_seconds or not args.cleanup_seconds:
        parser.error('case and cleanup durations must be positive')

    cutoff = min(args.first_request + 24 * 3600, args.rental_end, args.cost_end)
    margin = cutoff - args.observed_now - args.case_seconds - args.cleanup_seconds
    print(json.dumps(dict(cutoff=cutoff, margin_seconds=margin, fits=margin >= 0, admission=False)))
    return 0 if margin >= 0 else 1


if __name__ == '__main__':
    raise SystemExit(main())
