"""Review control-plane file installation offline. Never writes or authorizes host changes.

Supply an absolute private fixture directory containing installer.json,
journal.json and observed.json, plus their independently retained pins.
The installer pin is its review_sha256. The other two pins cover the raw files.
"""
import argparse
import os
from pathlib import Path
import sys

LAB = Path(__file__).resolve().parent
sys.path.insert(0, str(LAB))
import r8_sweep_review as sweep  # noqa: E402
import release_n_lab02_install_v4 as installer  # noqa: E402
import release_n_stage as stage  # noqa: E402
from release_n_backup_plan import checked_installer, decode  # noqa: E402
from release_n_build import Refused, SHA_RE, record_text, require  # noqa: E402


def check_replay(cp, journal, observed):
    """Return the next path in a validated release layout without adopting files."""
    targets = {}
    for name in ('control-plane', 'control-plane-recovery', 'shapebox'):
        path = '/opt/shapebox/bin/' + name
        targets[path] = (cp['binaries'][path], 0o755)
    targets['/etc/systemd/system/shapebox-control-plane.service'] = (
        cp['packaging_sha256'][cp['unit']], 0o644)

    def inventory(record, label):
        installer.fields(record, {'machine_id_hash', 'config_sha256', 'account', 'files'}, label)
        for key in ('machine_id_hash', 'config_sha256'):
            require(isinstance(record[key], str) and SHA_RE.fullmatch(record[key]), 'invalid ' + key)
        account = record['account']
        installer.fields(account, {'name', 'group', 'uid', 'gid', 'home', 'shell'}, 'account')
        require(account['name'] == account['group'] == 'shapebox-cp'
                and account['home'] == '/nonexistent' and account['shell'] == '/usr/sbin/nologin',
                'unexpected control-plane account')
        # sysusers may allocate another system ID when 61003 is occupied.
        for key in ('uid', 'gid'):
            value = account[key]
            require(type(value) is int and 0 < value < 2**32 - 1 and value not in (65534, 65535),
                    'invalid account ' + key)

        files = record['files']
        require(isinstance(files, list) and len(files) <= len(targets), 'invalid managed inventory')
        by_path = {}
        identities = set()
        for item in files:
            installer.fields(item, {'path', 'sha256', 'uid', 'gid', 'mode', 'device', 'inode',
                                    'nlink', 'kind'}, 'managed file')
            path = item['path']
            require(isinstance(path, str) and path in targets and path not in by_path,
                    'unknown or repeated managed path')
            pin, mode = targets[path]
            require(item['kind'] == 'regular' and item['sha256'] == pin
                    and all(type(item[k]) is int for k in ('uid', 'gid', 'mode', 'nlink'))
                    and item['uid'] == item['gid'] == 0 and item['mode'] == mode and item['nlink'] == 1,
                    'managed file differs from approved content or metadata')
            identity = (item['device'], item['inode'])
            require(all(type(n) is int and 0 < n < 2**64 for n in identity)
                    and identity not in identities, 'invalid or repeated file identity')
            identities.add(identity)
            by_path[path] = item
        return by_path

    recorded = inventory(journal, 'journal')
    # Missing observations are not evidence of absence.
    observed = observed.copy()
    absent = observed.pop('absent')
    current = inventory(observed, 'observation')
    require(isinstance(absent, list) and all(isinstance(path, str) for path in absent)
            and len(absent) == len(set(absent)) and set(absent) == targets.keys() - current.keys(),
            'incomplete or contradictory observation')
    require(all(journal[k] == observed[k] for k in ('machine_id_hash', 'config_sha256', 'account')),
            'installation identity changed')
    paths = list(targets)
    completed = len(recorded)
    require(list(recorded) == paths[:completed], 'journal is not an installation prefix')
    # Even a byte-identical next file lacks a completed journal entry.
    require(current == recorded, 'managed inventory differs from journal')
    return dict(completed=completed, next_path=paths[completed] if completed < len(paths) else None)


def review(directory, review_pin, journal_pin, observed_pin):
    with stage.private_directory(directory, os.geteuid()) as fd:
        before = os.fstat(fd).st_ctime_ns
        require(set(os.listdir(fd)) == {'installer.json', 'journal.json', 'observed.json'},
                'unexpected files')
        plan = checked_installer(sweep.read(fd, 'installer.json', 1 << 20), review_pin)
        cp = plan['control_plane']
        require(cp['sysusers'] == 'share/sysusers.d/shapebox-control-plane.conf',
                'unexpected account definition')

        def bound_record(name, pin):
            raw = sweep.read(fd, name, 65536)
            require(installer.digest(raw) == pin, 'evidence changed')
            record = decode(raw)
            require(record.pop('review_sha256') == review_pin, 'different installer review')
            return record

        decision = check_replay(cp, bound_record('journal.json', journal_pin),
                                bound_record('observed.json', observed_pin))
        require(os.fstat(fd).st_ctime_ns == before, 'fixture changed')
    result = dict(scope='offline-control-plane-file-replay', applicable=False,
                  review_sha256=review_pin, journal_sha256=journal_pin,
                  observed_sha256=observed_pin, **decision)
    result['replay_sha256'] = installer.digest(record_text(result).encode())
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ('fixture', 'review-sha256', 'journal-sha256', 'observed-sha256'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--replay-sha256')
    args = parser.parse_args(argv)
    try:
        result = review(args.fixture, args.review_sha256, args.journal_sha256, args.observed_sha256)
        if args.replay_sha256 is not None:
            require(result['replay_sha256'] == args.replay_sha256, 'replay changed')
    except (Refused, stage.Refused, OSError, ValueError, KeyError, TypeError, RecursionError):
        print('offline control-plane replay refused', file=sys.stderr)
        return 2
    sys.stdout.write(record_text(result))
    return 0


if __name__ == '__main__':
    sys.exit(main())
