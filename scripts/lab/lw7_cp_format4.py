"""Derive the read-only LW7 database observer offline. Print only its digest."""

import hashlib
from pathlib import Path

SOURCE = Path(__file__).resolve().parent / 'lw_lab02/lw7-cp-vmm-exit.sh'
PIN = '30813ccfa9a8ef131ef04199fecfcc3e6180e2f42e44e1904cc26adb0ed83adb'


def derive(source):
    if hashlib.sha256(source).hexdigest() != PIN:
        raise ValueError('unreviewed LW7 database observer')
    text = source.decode('utf-8')
    text = text.replace('# and every machine_vmm_exits row', '# and up to 16 latest machine_vmm_exits rows')
    text = text.replace('if [ -n "${DB+set}" ]; then', '''IFS=, read -r -a ids <<< "$MACHINES"
seen=,
for id in "${ids[@]}"; do
  [[ $seen != *",$id,"* ]] || refuse 'duplicate machine ID'
  seen+="$id,"
done
if [ -n "${DB+set}" ]; then''', 1)
    # Keep both psql diagnostics out of the evidence and the result out of argv.
    text = text.replace('< /dev/null)', '< /dev/null 2>/dev/null)')
    text = text.replace("<<'SQL' 2>&1", "<<'SQL' 2>/dev/null")
    text = text.replace('python3 -I - ', """printf '%s' "$rows" | python3 -I - """)
    text = text.replace('"$status" "$rows" <<', '"$status" 3<&0 <<')
    text = text.replace('machines, db, status, rows =', 'machines, db, status =')
    text = text.replace('int(sys.argv[3]), sys.argv[4]', 'int(sys.argv[3])')
    start = text.index('lines = [l for l in rows')
    end = text.index("doc['problems'] = problems")
    text = text[:start] + '''
import datetime, re


def timestamp(value):
    if not isinstance(value, str) or not value.endswith(('Z', '+00:00')):
        raise ValueError('expected UTC timestamp')
    # PostgreSQL trims trailing fractional zeros. Python 3.9 fromisoformat
    # accepts only three or six fractional digits.
    fmt = '%Y-%m-%dT%H:%M:%S' + ('.%f' if '.' in value else '') + '%z'
    return datetime.datetime.strptime(value, fmt)


def unique_object(items):
    obj = dict(items)
    if len(obj) != len(items):
        raise ValueError('duplicate key')
    return obj


problems = []
if status:
    problems.append('query failed (psql exit %d)' % status)
else:
    try:
        with open(3, 'r', encoding='utf-8') as stream:
            got = json.load(stream, object_pairs_hook=unique_object)
        timestamp(got['now'])
        rows = got['machines']
        if (not isinstance(rows, list) or len(rows) != len(machines)
                or {row['id'] for row in rows} != set(machines)):
            raise ValueError('unexpected machine set')
        for row in rows:
            exits = row['vmm_exits']
            if not isinstance(exits, list):
                raise ValueError('invalid exits')
            for event in exits:
                if (not isinstance(event, dict) or not re.fullmatch('[a-f0-9]{32}', event['operation_id'])
                        or event['class'] not in ('oom_killed_own_limit', 'oom_killed_ancestor', 'requested_stop',
                                                  'signaled', 'exited', 'unknown')
                        or timestamp(event['recorded_at']) < timestamp(event['first_recorded_at'])):
                    raise ValueError('invalid exit record')
            row['vmm_exits'], row['vmm_exits_count'] = exits[-16:], len(exits)
        doc['now'], doc['machines'] = got['now'], rows
    except (ValueError, KeyError, TypeError, RecursionError, OSError):
        problems.append('invalid query result or machine set')
''' + text[end:]
    return text.encode('utf-8')


if __name__ == '__main__':
    print(SOURCE.name, hashlib.sha256(derive(SOURCE.read_bytes())).hexdigest())
