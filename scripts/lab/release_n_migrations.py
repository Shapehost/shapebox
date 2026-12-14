#!/usr/bin/env python3
"""Migration-list assertion for LW1 (release N on lab02), Mac side, read-only.

Release-N runbook (docs/runbooks/release-n-lab02-install.md, "Source and tool
prerequisites", B.1, D.3b, D.3d, F.3): the release's embedded migration list is
recorded from the source of REV_N, a duplicated migration number stops B.1, and
the two `control-plane-recovery upgrade-check` outputs of D.3b (before the first
control-plane start) and D.3d (right after it) are compared with that list. The
runner and upgrade-check refuse a gap or a drifted name or checksum
(migrations/upgrade_check.go); this tool stops earlier, on the source, and keeps
the real list as evidence.

Subcommands (each prints one JSON object; exit 0 pass, 2 refused):
  list          --source SRC [--output FILE]
                every SRC/migrations/NNNN_<name>.sql, in order, with its SHA-256
                (the runner's checksum is sha256 of the embedded bytes,
                migrations/migrate.go apply()). Refuses: a duplicated number, a
                gap or a list not starting at 0001, an unexpected .sql name, and
                a list that differs from migrate.go's //go:embed lines, its
                migrationPlan() versions and names, its const Version (the file
                count) or a Version<N>SHA256 constant (the file's checksum); and a
                plan entry whose checksum constant (Version<N>SHA256, or the bare
                SHA256 the newest entry uses) or SQL variable is not its own file's.
  check-report  --list FILE --report JSON --phase before-start|after-start
                the upgrade-check JSON against the recorded list:
                before-start: applied_version 0, embedded_version = count,
                pending_migrations = the whole list (versions, names, sha256),
                exact fresh 0080 and 0101 registry and advice when present,
                prebuild_recommended false;
                after-start: applied_version = embedded_version = count,
                pending_migrations [] and slow_migrations [].
                The output records the applied list (the ledger holds exactly the
                first applied_version entries: upgrade-check refuses any drift).
  ledger        --list FILE --rows FILE
                rows read from schema_migrations as `version|name|sha256` (psql
                -XAt -F'|'); refuses duplicated or missing versions and any row
                that differs from the list, and records the applied list.

list_sha256 is sha256 over "<version> <name> <sha256>\\n" per migration, the same
form the release-N install tool pins (scripts/lab/release_n_lab02_install.py).
Pass --list-sha256 from the independently reviewed build record to check-report
and ledger for LW1. Without it these commands check consistency only and return
list_pin_verified false. A pin authenticates the list, never the database or
report origin.
Python 3.9, standard library only; run with `python3 -I`. Nothing is written
except --output (a new file, refused if it exists).
"""
import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path

FILE_RE = re.compile(r'^([0-9]{4})_([a-z0-9_]+)\.sql$')
SHA_RE = re.compile(r'^[0-9a-f]{64}$')
EMBED_RE = re.compile(r'^//go:embed ([^\s]+)$', re.M)
# //go:embed FILE immediately followed by the string variable it fills.
EMBED_VAR_RE = re.compile(r'^//go:embed ([^\s]+)\nvar ([A-Za-z_][A-Za-z0-9_]*) string$', re.M)
PLAN_ENTRY_RE = re.compile(r'\{([0-9]+), "([a-z0-9_]+)", ([A-Za-z_][A-Za-z0-9_]*), ([A-Za-z_][A-Za-z0-9_]*)\}')
PLAN_OPEN_RE = re.compile(r'\{[0-9]+,')
VERSION_RE = re.compile(r'^const Version int64 = ([0-9]+)$', re.M)
CHECKSUM_RE = re.compile(r'^const Version([0-9]+)SHA256 = "([0-9a-f]{64})"$', re.M)
# Every 64-hex string constant: VersionNSHA256 and the bare SHA256 the newest entry uses.
HASH_CONST_RE = re.compile(r'^const ([A-Za-z_][A-Za-z0-9_]*) = "([0-9a-f]{64})"$', re.M)
MAX_SQL_BYTES = 4 << 20
MAX_REPORT_BYTES = 4 << 20


class Refused(Exception):
    pass


def require(condition, message):
    if not condition:
        raise Refused(message)


def list_sha256(entries):
    text = ''.join('%d %s %s\n' % (e['version'], e['name'], e['sha256']) for e in entries)
    return hashlib.sha256(text.encode()).hexdigest()


def duplicates(numbers):
    seen, dup = set(), set()
    for n in numbers:
        (dup if n in seen else seen).add(n)
    return sorted(dup)


def migrate_go_identity(source):
    """(embedded file names, [(version, name, checksum constant, SQL variable)] of
    migrationPlan(), const Version, {version: VersionNSHA256}, {constant: hash},
    {SQL variable: embedded file}) from migrate.go."""
    path = Path(source) / 'migrations' / 'migrate.go'
    require(path.is_file() and not path.is_symlink(), 'migrations/migrate.go missing')
    text = path.read_text(encoding='utf-8')
    embeds = [m for m in EMBED_RE.findall(text) if m.endswith('.sql')]
    variables = {}
    for name, var in EMBED_VAR_RE.findall(text):
        require(var not in variables, 'migrate.go embeds into %s twice' % var)
        variables[var] = name
    require(sorted(variables.values()) == sorted(embeds), 'a migrate.go //go:embed line is not followed by its string variable')
    start = text.find('func migrationPlan() []migration {')
    require(start >= 0, 'migrationPlan() not found in migrations/migrate.go')
    end = text.find('\n}\n', start)
    require(end > start, 'migrationPlan() body not found')
    body = text[start:end]
    plan = [(int(v), n, c, q) for v, n, c, q in PLAN_ENTRY_RE.findall(body)]
    require(len(plan) == len(PLAN_OPEN_RE.findall(body)), 'a migrationPlan() entry is not {version, "name", checksum, sql}')
    versions = VERSION_RE.findall(text)
    require(len(versions) == 1, 'migrate.go must declare exactly one const Version int64')
    checksums = {}
    for v, h in CHECKSUM_RE.findall(text):
        require(int(v) not in checksums, 'migrate.go declares Version%sSHA256 twice' % v)
        checksums[int(v)] = h
    constants = {}
    for name, h in HASH_CONST_RE.findall(text):
        require(name not in constants, 'migrate.go declares %s twice' % name)
        constants[name] = h
    return embeds, plan, int(versions[0]), checksums, constants, variables


def source_list(source):
    directory = Path(source) / 'migrations'
    require(directory.is_dir() and not directory.is_symlink(), 'migrations directory missing under %s' % source)
    found, unexpected = [], []
    for name in sorted(os.listdir(directory)):
        if not name.endswith('.sql'):
            continue
        match = FILE_RE.match(name)
        if not match:
            unexpected.append(name)
            continue
        path = directory / name
        require(path.is_file() and not path.is_symlink(), 'migration is not a regular file: ' + name)
        data = path.read_bytes()
        require(len(data) <= MAX_SQL_BYTES, 'migration too large: ' + name)
        found.append({'version': int(match.group(1)), 'name': match.group(2), 'file': name,
                      'sha256': hashlib.sha256(data).hexdigest()})
    require(not unexpected, 'unexpected migration file names: ' + ','.join(unexpected))
    require(found, 'no migrations found')
    dup = duplicates(e['version'] for e in found)
    if dup:
        names = ['%s' % e['file'] for e in found if e['version'] in dup]
        raise Refused('duplicate migration numbers %s: %s; stop before B.1 and report'
                      % (','.join('%04d' % d for d in dup), ','.join(names)))
    found.sort(key=lambda e: e['version'])
    versions = [e['version'] for e in found]
    missing = sorted(set(range(1, versions[-1] + 1)) - set(versions))
    require(not missing, 'migration list is not contiguous from 0001; missing %s' % ','.join('%04d' % m for m in missing))
    embeds, plan, version, checksums, constants, variables = migrate_go_identity(source)
    require(version == len(found), 'migrate.go const Version %d differs from the %d migration files' % (version, len(found)))
    dup_embeds = duplicates(embeds)
    require(not dup_embeds, 'migrate.go embeds a file more than once: ' + ','.join(dup_embeds))
    require(sorted(embeds) == [e['file'] for e in found], 'migrate.go //go:embed files differ from migrations/*.sql')
    require(not duplicates(p[0] for p in plan), 'migrationPlan() repeats a version')
    require([p[:2] for p in plan] == [(e['version'], e['name']) for e in found], 'migrationPlan() versions or names differ from the files')
    drift = sorted(v for v, h in checksums.items() if v > len(found) or found[v - 1]['sha256'] != h)
    require(not drift, 'migrate.go Version<N>SHA256 differs from the file at %s' % ','.join('%04d' % d for d in drift))
    # apply(): each plan entry's checksum must be sha256 of its own SQL. Resolve the
    # entry's checksum constant (VersionNSHA256, or the bare SHA256 of the newest)
    # and its SQL variable's //go:embed file, as the Go compiler does.
    for (v, _, checksum, sql), e in zip(plan, found):
        require(variables.get(sql) == e['file'], 'migrationPlan() entry %04d uses %s, which does not embed %s' % (v, sql, e['file']))
        require(constants.get(checksum) == e['sha256'], 'migrationPlan() entry %04d checksum %s differs from the file' % (v, checksum))
    return found


def record(entries, source=None):
    out = {'count': len(entries), 'first': entries[0]['version'], 'last': entries[-1]['version'],
           'last_name': entries[-1]['name'], 'list_sha256': list_sha256(entries),
           'migrations': [{'version': e['version'], 'name': e['name'], 'sha256': e['sha256']} for e in entries]}
    if source is not None:
        out['source'] = str(source)
    return out


def load_list(path, expected_sha256=None):
    value = load_json(path)
    entries = value.get('migrations')
    require(isinstance(entries, list) and 1 <= len(entries) <= 9999, 'invalid list file migration count')
    for i, e in enumerate(entries):
        require(isinstance(e, dict) and set(e) == {'version', 'name', 'sha256'}
                and type(e['version']) is int and e['version'] == i + 1 and isinstance(e['name'], str)
                and re.fullmatch(r'[a-z0-9_]+', e['name']) and isinstance(e.get('sha256'), str) and SHA_RE.fullmatch(e['sha256']),
                'list file entry %d is malformed or out of order' % (i + 1))
    digest = list_sha256(entries)
    require(type(value.get('count')) is int and value['count'] == len(entries)
            and value.get('list_sha256') == digest, 'list file count or list_sha256 differs')
    require(type(value.get('first')) is int and type(value.get('last')) is int
            and ('source' not in value or isinstance(value['source'], str))
            and value == record(entries, value.get('source')), 'list file metadata differs')
    if expected_sha256 is not None:
        require(expected_sha256 == digest, 'list differs from the independent migration pin')
    return entries


def unique_object(pairs):
    value = {}
    for key, item in pairs:
        require(key not in value, 'duplicate JSON member')
        value[key] = item
    return value


def reject_number(_):
    raise Refused('expected only integer JSON numbers')


def json_integer(text):
    require(len(text) <= 20, 'oversized JSON integer')
    n = int(text)
    require(-(1 << 63) <= n < (1 << 63), 'JSON integer out of range')
    return n


def load_json(path):
    path = Path(path)
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= MAX_REPORT_BYTES, '%s must be a regular file' % path)
    try:
        value = json.loads(path.read_text(encoding='utf-8'), object_pairs_hook=unique_object,
                           parse_constant=reject_number, parse_float=reject_number, parse_int=json_integer)
        require(isinstance(value, dict), 'expected a JSON object')
        return value
    except (ValueError, RecursionError):
        raise Refused('%s is not JSON' % path)


def identities(items, label):
    require(isinstance(items, list), label + ' must be a list')
    out = []
    for item in items:
        require(isinstance(item, dict) and type(item.get('version')) is int and isinstance(item.get('name'), str)
                and isinstance(item.get('sha256'), str), label + ' entry malformed')
        out.append({'version': item['version'], 'name': item['name'], 'sha256': item['sha256']})
    dup = duplicates(e['version'] for e in out)
    require(not dup, '%s repeats migration numbers %s' % (label, ','.join('%04d' % d for d in dup)))
    return out


def check_report(entries, report, phase):
    require(isinstance(report, dict), 'upgrade-check output is not a JSON object')
    require('refused' not in report and 'error' not in report, 'upgrade-check refused; stop')
    require(phase in ('before-start', 'after-start'), 'unknown upgrade-check phase')
    require(set(report) == {'schema', 'applied_version', 'embedded_version', 'pending_migrations',
                            'slow_migrations', 'prebuild_recommended'}
            and isinstance(report['schema'], str) and report['schema'], 'invalid upgrade-check fields')
    count = len(entries)
    applied, embedded = report.get('applied_version'), report.get('embedded_version')
    require(type(applied) is int and type(embedded) is int, 'applied_version/embedded_version missing')
    require(embedded == count, 'embedded_version %d differs from the B.1 count %d; stop' % (embedded, count))
    pending = identities(report.get('pending_migrations'), 'pending_migrations')
    require(pending == report['pending_migrations'], 'unexpected pending migration fields')
    slow = report.get('slow_migrations')
    require(isinstance(slow, list), 'slow_migrations missing')
    require(report.get('prebuild_recommended') is False, 'prebuild_recommended is not false; stop')
    if phase == 'before-start':
        require(applied == 0, 'applied_version %d on a fresh database; stop' % applied)
        require(pending == entries, 'pending_migrations differ from the B.1 list')
        # LW1 D.3b pins the reviewed registry. A future registry change
        # requires a matching review before this procedure can be reused.
        registry = [
            (80, 'operation_scan_indexes', 'control-plane',
             [('operations', 2_000_000), ('operation_transitions', 10_000_000)],
             ('operations_action_status', 'operations_created', 'operation_transitions_created')),
            (101, 'outbox_runtime_age', 'runtime-event-age-index-0101',
             [('outbox_events', 1_000_000)], ('outbox_runtime_age',)),
        ]
        reviewed = [entry for entry in registry if entry[0] <= count]
        require(len(slow) == len(reviewed), 'unexpected slow migration inventory')
        for item, (version, migration, anchor, expected, names) in zip(slow, reviewed):
            require(isinstance(item, dict) and type(item.get('version')) is int
                    and item['version'] == version and item.get('name') == entries[version-1]['name'] == migration
                    and set(item) == {'version', 'name', 'doc', 'advice', 'tables', 'indexes', 'prebuild_recommended'}
                    and item['prebuild_recommended'] is False
                    and item['doc'] == f'docs/operator/upgrade.md#{anchor} (migration {version:04d})'
                    and item['advice'] == (f'tables are below the threshold; migration {version:04d} is expected '
                                           'to fit its transaction ceiling'),
                    'wrong slow migration or prebuild advice')
            tables = item.get('tables')
            require(isinstance(tables, list) and len(tables) == len(expected)
                    and all(isinstance(t, dict) and set(t) == {'name', 'estimated_rows', 'row_threshold', 'over_threshold'}
                            and t['name'] == name
                            and type(t.get('row_threshold')) is int and t['row_threshold'] == limit
                            and type(t.get('estimated_rows')) is int and t['estimated_rows'] == 0
                            and t.get('over_threshold') is False
                            for t, (name, limit) in zip(tables, expected)),
                    'incomplete or nonempty slow migration tables')
            require(item.get('indexes') == [dict(name=name, state='absent') for name in names],
                    'incomplete or existing slow migration indexes')
    else:
        require(applied == embedded, 'applied_version %d != embedded_version %d after the first start; stop' % (applied, embedded))
        require(pending == [] and slow == [], 'pending or slow migrations remain after the first start; stop')
    applied_list = entries[:applied]
    return {'phase': phase, 'check': 'pass', 'applied_version': applied, 'embedded_version': embedded,
            'pending_count': len(pending), 'pending_versions': [e['version'] for e in pending],
            'slow_versions': [s.get('version') for s in slow],
            'applied_list_sha256': list_sha256(applied_list) if applied_list else None,
            'applied': [{'version': e['version'], 'name': e['name'], 'sha256': e['sha256']} for e in applied_list]}


def parse_rows(text):
    rows = []
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        parts = line.split('|')
        require(len(parts) == 3 and re.fullmatch(r'[1-9][0-9]{0,3}', parts[0]) and SHA_RE.fullmatch(parts[2]),
                'ledger row %d malformed (want version|name|sha256)' % number)
        rows.append({'version': int(parts[0]), 'name': parts[1], 'sha256': parts[2]})
    return rows


def check_ledger(entries, rows):
    require(rows, 'ledger is empty')
    dup = duplicates(r['version'] for r in rows)
    require(not dup, 'ledger repeats migration numbers %s; stop' % ','.join('%04d' % d for d in dup))
    versions = [r['version'] for r in rows]
    require(versions == list(range(1, len(rows) + 1)), 'ledger is not contiguous from 1 in order; stop')
    require(len(rows) <= len(entries), 'ledger holds a migration this release does not know (newer database); stop')
    drift = [r['version'] for r, e in zip(rows, entries) if r != {'version': e['version'], 'name': e['name'], 'sha256': e['sha256']}]
    require(not drift, 'ledger name or checksum differs at %s; stop' % ','.join('%04d' % d for d in drift))
    return {'check': 'pass', 'applied_version': len(rows), 'embedded_version': len(entries),
            'fully_applied': len(rows) == len(entries), 'applied_list_sha256': list_sha256(rows), 'applied': rows}


def write_new(path, text):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, text.encode())
    finally:
        os.close(fd)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest='command', required=True)
    p = sub.add_parser('list')
    p.add_argument('--source', required=True)
    p.add_argument('--output')
    p = sub.add_parser('check-report')
    p.add_argument('--list', required=True)
    p.add_argument('--list-sha256', help='independently reviewed migration list digest for LW1')
    p.add_argument('--report', required=True)
    p.add_argument('--phase', required=True, choices=('before-start', 'after-start'))
    p = sub.add_parser('ledger')
    p.add_argument('--list', required=True)
    p.add_argument('--list-sha256', help='independently reviewed migration list digest for LW1')
    p.add_argument('--rows', required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == 'list':
            out = record(source_list(args.source), args.source)
            text = json.dumps(out, indent=2, sort_keys=True) + '\n'
            if args.output:
                write_new(args.output, text)
        elif args.command == 'check-report':
            out = check_report(load_list(args.list, args.list_sha256), load_json(args.report), args.phase)
        else:
            rows = Path(args.rows)
            require(rows.is_file() and not rows.is_symlink() and rows.stat().st_size <= MAX_REPORT_BYTES, 'rows must be a regular file')
            out = check_ledger(load_list(args.list, args.list_sha256), parse_rows(rows.read_text(encoding='utf-8')))
        if args.command != 'list':
            out['list_pin_verified'] = args.list_sha256 is not None
    except (Refused, OSError, UnicodeError) as error:
        print(json.dumps({'refused': str(error), 'command': args.command}), file=sys.stderr)
        return 2
    print(json.dumps(out, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
