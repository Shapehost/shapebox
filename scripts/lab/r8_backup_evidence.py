"""Offline R8 step 4 cross-check of four private copies. Never read a backup or key."""
import calendar
import datetime
import json
import os
from pathlib import Path
import re
import sys

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from r8_sweep_review import DIRECTORY, directory, read, require


FILES = ('status.json', 'verification.json', 'shapebox_backup.prom', 'offsite-env-names.txt')
HOOK = {'SHAPEBOX_BACKUP_' + suffix for suffix in ('ENTRY', 'NAME', 'RECORD', 'SEALED')}


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs))
    return result


def timestamp(raw):
    # Go renders UTC times with up to nine fractional digits. Match the
    # seconds + nanoseconds/1e9 conversion in cprecovery.BackupMetrics.
    m = re.fullmatch(r'(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.([0-9]{1,9}))?Z', raw, re.ASCII)
    require(m)
    when = datetime.datetime.strptime(m[1], '%Y-%m-%dT%H:%M:%S')
    return calendar.timegm(when.timetuple()) + int((m[2] or '').ljust(9, '0')) / 1e9


def gauges(raw):
    result = {}
    for line in raw.splitlines():
        if line.startswith('#'):
            continue
        name, value = line.split()
        require(re.fullmatch('shapebox_backup_[a-z_]+', name) and name not in result)
        require(re.fullmatch(r'[0-9]+(?:\.[0-9]+)?(?:e[+-]?[0-9]+)?', value))
        result[name] = float(value)
    return result


def check(status, record, metrics, names):
    require(status['format'] == 'agents-cloud-control-plane-backup-status-v1')
    require(record['format'] == 'agents-cloud-control-plane-backup-verification-v1')
    require(status['success'] is True and not status.get('failed_stage'))
    require(status['encrypted'] is True and record['encrypted'] is True)
    require(re.fullmatch('[a-f0-9]{64}', status['manifest_sha256']))
    require(status['manifest_sha256'] == record['manifest_sha256'])
    require(re.fullmatch('[a-f0-9]{32}', record['encryption_key_id']))
    require(set(record['files']) == {'backup.sealed'})
    sealed = record['files']['backup.sealed']
    require(type(sealed['bytes']) is int and sealed['bytes'] > 0 and re.fullmatch('[a-f0-9]{64}', sealed['sha256']))
    restore = status['restore_check']
    require(restore['scratch_database_dropped'] is True and record['restore_check']['scratch_database_dropped'] is True)
    require(restore == record['restore_check'])
    require(re.fullmatch('ac_backup_verify_[0-9a-f]{32}', restore['scratch_database']))
    for number in (restore['duration_ms'], record['restore_check']['duration_ms'], record['inventory']['sequences']):
        require(type(number) is int and number >= 0)
    for key in ('tables', 'rows'):
        require(all(type(doc[key]) is int for doc in (restore, record['restore_check'], record['inventory'])))
        require(restore[key] >= 0 and restore[key] == record['inventory'][key])
    require(restore['tables'] > 0)
    started = timestamp(status['started_at'])
    name = 'cp-' + re.sub('[-:]', '', status['started_at'][:19]) + 'Z'
    retention = status['retention']
    require(name == status['backup'] == record['name'] == retention['newest_verified'])
    require(status['snapshot_at'] == record['snapshot_at'] == retention['newest_verified_snapshot_at'])
    snapshot = timestamp(status['snapshot_at'])
    hook = status['offsite']
    require(hook['configured'] is True and hook['result'] == 'succeeded' and 'exit_code' not in hook)
    copied = timestamp(hook['last_success_at'])
    require(started <= timestamp(record['created_at']) <= timestamp(record['verified_at'])
            <= copied <= timestamp(status['finished_at']))
    require(type(retention['verified']) is int and retention['verified'] > 0)
    for gauge, expected in {
        'last_run_timestamp_seconds': started,
        'last_run_success': 1,
        'last_verified_snapshot_timestamp_seconds': snapshot,
        'verified_backups': retention['verified'],
        'offsite_configured': 1,
        'offsite_last_success_timestamp_seconds': copied,
    }.items():
        require(metrics['shapebox_backup_' + gauge] == expected)
    require(all(re.fullmatch('[A-Za-z_][A-Za-z_0-9]*', n) for n in names))
    require(len(set(names)) == len(names) and {'PATH', 'LANG', 'LC_ALL'} <= set(names))
    require({n for n in names if 'BACKUP' in n.upper()} == HOOK)


def review(path):
    require(path.is_absolute() and '..' not in path.parts)
    parent = os.open('/', DIRECTORY)
    try:
        for name in path.parts[1:-1]:
            child = os.open(name, DIRECTORY, dir_fd=parent)
            os.close(parent)
            parent = child
        with directory(parent, path.name, FILES) as root:
            data = [read(root, name, 64 << 10).decode('utf-8') for name in FILES]
    finally:
        os.close(parent)
    status, record = (json.loads(raw, object_pairs_hook=unique) for raw in data[:2])
    check(status, record, gauges(data[2]), data[3].splitlines())


def main(args):
    try:
        require(len(args) == 1)
        review(Path(args[0]))
    except (ValueError, KeyError, TypeError, AttributeError, OSError, OverflowError, RecursionError):
        print('R8 backup evidence refused', file=sys.stderr)
        return 1
    print('R8 backup records, metrics and local hook agree')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
