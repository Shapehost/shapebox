"""Compare CI payloads after each runner has verified its own signed release."""
import hashlib
import json
import os
import re
import sys


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError
    return obj


def checked(row, commit):
    if not isinstance(row, dict) or row.keys() != {'commit', 'archive', 'companion', 'key_id'}:
        raise ValueError
    for field, value in row.items():
        size = 40 if field == 'commit' else 64
        if not re.fullmatch('[0-9a-f]{%d}' % size, value) or value == '0' * size:
            raise ValueError
    if row['commit'] != commit:
        raise ValueError
    return row


def digest(path):
    sha = hashlib.sha256()
    with open(path, 'rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            sha.update(chunk)
    return sha.hexdigest()


def record(base, commit):
    with open(base + '.manifest.json', encoding='utf-8') as stream:
        manifest = json.load(stream, object_pairs_hook=unique)
    row = checked(dict(commit=manifest['source_commit'], archive=digest(base + '.tar.gz'),
                       companion=digest(base + '.shapebox'), key_id=manifest['key_id']), commit)
    companions = [f['sha256'] for f in manifest['files'] if f['path'] == 'bin/shapebox']
    if manifest['archive']['sha256'] != row['archive'] or companions != [row['companion']]:
        raise ValueError
    print(json.dumps(row, separators=(',', ':')))


def compare():
    first, second = [checked(json.loads(os.environ[key], object_pairs_hook=unique), os.environ['GITHUB_SHA'])
                     for key in ('FIRST_RECORD', 'SECOND_RECORD')]
    if first.pop('key_id') == second.pop('key_id') or first != second:
        raise ValueError
    print('Release payloads match archive={archive} companion={companion}'.format(**first))


if __name__ == '__main__':
    try:
        if sys.argv[1:] == ['compare']:
            compare()
        elif len(sys.argv) == 4 and sys.argv[1] == 'record':
            record(*sys.argv[2:])
        else:
            raise ValueError
    except (ValueError, KeyError, TypeError, RecursionError, OSError):
        sys.exit('Release reproduction refused')
