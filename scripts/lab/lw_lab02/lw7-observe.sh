# lab02 QGA payload (read-only): the LW7 read set (docs/runbooks/lw7-oom-drill.md,
# "Names and reads", A.4 fence inputs, A.5 swap pre-check), run before and after
# every case. Prepend:
#   OPS=<32 hex>[,<32 hex>...]      the operation IDs of the fixture machines whose
#        leaves $H/persistent/<OP> are read (1 to 4; VA, VB, VC)
#   CASE_START='YYYY-MM-DD HH:MM:SS' the UTC start of the case; journals are read
#        from it; 0..86400 s before lab02's clock
#
# $H is /sys/fs/cgroup/system.slice/agents-cloud-helper.service. It prints ONE JSON
# document:
# - cgroups: for $H, supervisor, persistent, smoke, every OPS leaf, and
#   /sys/fs/cgroup/system.slice: memory.max, memory.current, memory.swap.max,
#   memory.peak (if the kernel has it), every memory.events counter, memory.stat
#   anon/file/shmem, and the process count of cgroup.procs; the leaves found
#   under persistent (names only);
# - swap: the active /proc/swaps devices, and per leaf whether a lowered
#   memory.max can be swapped instead of killed (an active device and no
#   memory.swap.max of 0 on the leaf or any ancestor up to system.slice); the
#   verdict "kill_reachable" or "not_reached_swap_available" (A.5: then B and C
#   are recorded as not reached; nothing writes memory.swap.max or runs swapoff);
# - targets: per leaf, and for persistent, anon - 64 MiB rounded down to a page
#   (the B.2 and C.2 values lw7-memory-max.sh computes again itself);
# - units: `systemctl show` of the helper and node units; `systemctl --version`;
#   uname -r; /proc/vmstat oom_kill;
# - journal since CASE_START: the helper's persistent_vmm_exit events (#701: class,
#   oom, oom_kill, oom_group_kill per operation), the node's
#   persistent_vmm_exit_observed and persistent_vmm_exit_report lines (#713:
#   operation, class, outcome, status), and the kernel's OOM lines;
# - observation: "complete", or "refused" with the reasons; then exit 3.
# It writes nothing. Output is bounded (64 entries per list, 300 characters per
# string).
set -u
refuse() { echo "refused: $*"; exit 2; }
[[ ${OPS-} =~ ^[0-9a-f]{32}(,[0-9a-f]{32}){0,3}$ ]] || refuse 'OPS must be prepended as 1 to 4 comma-separated 32-hex operation IDs'
[[ ${CASE_START-} =~ ^20[0-9]{2}-[01][0-9]-[0-3][0-9]\ [0-2][0-9]:[0-5][0-9]:[0-5][0-9]$ ]] || refuse 'CASE_START must be prepended as UTC YYYY-MM-DD HH:MM:SS'
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr '[:upper:]' '[:lower:]' < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
python3 -I - "$OPS" "$CASE_START" <<'PY'
import calendar, json, os, re, subprocess, sys, time

ops, case_start = sys.argv[1].split(','), sys.argv[2]
SLICE = '/sys/fs/cgroup/system.slice'
H = SLICE + '/agents-cloud-helper.service'
HELPER, NODE = 'agents-cloud-helper.service', 'agents-cloud-node.service'
HELPER_PROPS = ('MainPID', 'ActiveState', 'SubState', 'Result', 'NRestarts', 'OOMPolicy', 'MemoryMax', 'ExecMainCode',
                'ExecMainStatus', 'InvocationID')
NODE_PROPS = ('MainPID', 'ActiveState', 'SubState', 'NRestarts')
CLASSES = ('oom_killed_own_limit', 'oom_killed_ancestor', 'requested_stop', 'signaled', 'exited', 'unknown')
OUTCOMES = ('recorded', 'not_recorded', 'retry', 'unsupported', 'invalid')
MARGIN, PAGE = 64 << 20, 4096
TIMEOUT_S, LIST_MAX, STR_MAX, OUT_MAX = 20, 64, 300, 96 * 1024
OP = re.compile(r'[0-9a-f]{32}')
problems = []
if len(set(ops)) != len(ops):
    print('refused: OPS names an operation twice')
    sys.exit(2)
try:
    age = time.time() - calendar.timegm(time.strptime(case_start, '%Y-%m-%d %H:%M:%S'))
except ValueError:
    age = -1
if not 0 <= age <= 86400:
    print('refused: CASE_START must lie 0..86400 s before lab02\'s clock')
    sys.exit(2)


def clean(s):
    s = ''.join(c if ' ' <= c <= '~' else '?' for c in str(s))
    return s if len(s) <= STR_MAX else s[:STR_MAX] + '...(+%d)' % (len(s) - STR_MAX)


def capped(items):
    items = list(items)
    return {'count': len(items), 'items': items[:LIST_MAX], 'truncated': len(items) > LIST_MAX}


def read(path, limit=1 << 16):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        return os.read(fd, limit).decode('utf-8', 'replace')
    finally:
        os.close(fd)


def value(path, label, optional=False):
    try:
        v = read(path).strip()
    except FileNotFoundError:
        if not optional:
            problems.append('%s: absent' % label)
        return None
    except OSError as e:
        problems.append('%s: %s' % (label, type(e).__name__))
        return None
    return v if re.fullmatch(r'max|[0-9]{1,20}', v) else clean(v)


def keyed(path, label, keys=None):
    try:
        raw = read(path, 1 << 20)
    except OSError as e:
        problems.append('%s: %s' % (label, type(e).__name__))
        return None
    out = {}
    for line in raw.splitlines():
        k, _, v = line.partition(' ')
        if re.fullmatch(r'[a-z_]{1,48}', k) and re.fullmatch(r'[0-9]{1,20}', v) and (keys is None or k in keys):
            out[k] = int(v)
    return out


def cgroup(path, label):
    if not os.path.isdir(path) or os.path.islink(path):
        problems.append('%s: no cgroup %s' % (label, path))
        return {'path': path, 'present': False}
    c = {'path': path, 'present': True}
    for f in ('memory.max', 'memory.current', 'memory.swap.max'):
        c[f] = value(os.path.join(path, f), '%s %s' % (label, f))
    c['memory.peak'] = value(os.path.join(path, 'memory.peak'), '%s memory.peak' % label, optional=True)
    c['memory.events'] = keyed(os.path.join(path, 'memory.events'), '%s memory.events' % label)
    c['memory.stat'] = keyed(os.path.join(path, 'memory.stat'), '%s memory.stat' % label, ('anon', 'file', 'shmem'))
    try:
        c['procs'] = len([p for p in read(os.path.join(path, 'cgroup.procs'), 1 << 20).split() if p.isdigit()])
    except OSError as e:
        problems.append('%s cgroup.procs: %s' % (label, type(e).__name__))
        c['procs'] = None
    return c


def target(c):
    anon = (c.get('memory.stat') or {}).get('anon')
    if anon is None:
        return None
    t = (anon - MARGIN) // PAGE * PAGE
    return t if t > 0 else None


def run(argv, label):
    try:
        r = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=TIMEOUT_S)
    except Exception as e:
        problems.append('%s: %s' % (label, type(e).__name__))
        return None
    if r.returncode != 0:
        problems.append('%s: exit %d' % (label, r.returncode))
        return None
    return r.stdout[:8 << 20].decode('utf-8', 'replace')


def show(unit, props):
    out = run(['systemctl', 'show', '-p', ','.join(props), unit], 'systemctl show %s' % unit)
    got = {}
    for line in (out or '').splitlines():
        k, sep, v = line.partition('=')
        if sep and k in props and k not in got:
            got[k] = clean(v)
    return got


def fields(line):
    """The key/value pairs of a slog JSON or text line."""
    i = line.find('{')
    if i >= 0:
        try:
            d = json.loads(line[i:])
            if isinstance(d, dict):
                return d
        except ValueError:
            pass
    return dict(re.findall(r'\b([a-z_]{1,32})=("[^"]{0,200}"|[^\s"]{0,200})', line))


def enum(v, allowed):
    v = str(v).strip('"')
    return v if v in allowed else '<unlisted>'


def opid(v):
    v = str(v).strip('"')
    return v if OP.fullmatch(v) else 'invalid'


def num(v):
    return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else None


doc = {'payload': 'lw7-observe', 'version': 1, 'utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), 'ops': ops,
       'case_start': case_start}
try:
    doc['boot_id'] = read('/proc/sys/kernel/random/boot_id').strip()
except OSError:
    doc['boot_id'] = None
    problems.append('boot_id unreadable')
groups = {'system.slice': cgroup(SLICE, 'system.slice'), 'helper': cgroup(H, 'helper'),
          'supervisor': cgroup(H + '/supervisor', 'supervisor'), 'persistent': cgroup(H + '/persistent', 'persistent'),
          'smoke': cgroup(H + '/smoke', 'smoke')}
for op in ops:
    groups['leaf ' + op] = cgroup(H + '/persistent/' + op, 'leaf ' + op)
doc['cgroups'] = groups
try:
    doc['persistent_leaves'] = capped(sorted(n for n in os.listdir(H + '/persistent') if os.path.isdir(os.path.join(H, 'persistent', n))))
except OSError as e:
    problems.append('persistent listing: %s' % type(e).__name__)
    doc['persistent_leaves'] = None

swaps = []
try:
    for line in read('/proc/swaps').splitlines()[1:]:
        p = line.split()
        if len(p) >= 4:
            swaps.append({'name': clean(p[0]), 'type': clean(p[1]), 'size_kib': p[2], 'used_kib': p[3]})
    swaps_ok = True
except OSError as e:
    problems.append('/proc/swaps: %s' % type(e).__name__)
    swaps_ok = False
swap = {'devices': capped(swaps), 'leaves': {}}
ancestors = [groups[k].get('memory.swap.max') for k in ('system.slice', 'helper', 'persistent')]
for op in ops:
    chain = ancestors + [groups['leaf ' + op].get('memory.swap.max')]
    if not swaps_ok or None in chain:
        verdict = 'unknown'
    elif swaps and '0' not in chain:
        verdict = 'not_reached_swap_available'
    else:
        verdict = 'kill_reachable'
    swap['leaves'][op] = {'swap_max_chain': chain, 'verdict': verdict}
doc['swap'] = swap
doc['targets'] = {'persistent': target(groups['persistent'])}
doc['targets'].update({op: target(groups['leaf ' + op]) for op in ops})

doc['units'] = {'helper': show(HELPER, HELPER_PROPS), 'node': show(NODE, NODE_PROPS)}
doc['systemd_version'] = clean(((run(['systemctl', '--version'], 'systemctl --version') or '').splitlines() or [''])[0])
doc['uname_r'] = clean((run(['uname', '-r'], 'uname -r') or '').strip())
vmstat = keyed('/proc/vmstat', '/proc/vmstat', ('oom_kill',))
doc['vmstat_oom_kill'] = vmstat.get('oom_kill') if vmstat else None

since = case_start + ' UTC'
helper_events = []
out = run(['journalctl', '-u', HELPER, '-o', 'cat', '--no-pager', '--since', since], 'helper journal')
for line in (out or '').splitlines():
    if '"persistent_vmm_exit"' not in line:
        continue
    f = fields(line)
    if f.get('event') != 'persistent_vmm_exit':
        continue
    helper_events.append({'operation_id': opid(f.get('operation_id')), 'class': enum(f.get('class'), CLASSES),
                          'memory_events_read': f.get('memory_events_read') is True,
                          'oom': num(f.get('oom')), 'oom_kill': num(f.get('oom_kill')), 'oom_group_kill': num(f.get('oom_group_kill'))})
node_events = []
out = run(['journalctl', '-u', NODE, '-o', 'cat', '--no-pager', '--since', since], 'node journal')
for line in (out or '').splitlines():
    m = re.search(r'persistent_vmm_exit_(observed|report)\b', line)
    if not m:
        continue
    f = fields(line)
    e = {'event': m.group(0), 'operation_id': opid(f.get('operation_id')), 'class': enum(f.get('class'), CLASSES)}
    if m.group(1) == 'report':
        e['outcome'] = enum(f.get('outcome'), OUTCOMES)
        s = str(f.get('status', '')).strip('"')
        e['status'] = int(s) if re.fullmatch(r'[1-5][0-9]{2}', s) else None
    node_events.append(e)
kernel = []
out = run(['journalctl', '-k', '-o', 'short-iso', '--no-pager', '--since', since], 'kernel journal')
for line in (out or '').splitlines():
    if re.search(r'(?i)oom|killed process', line):
        kernel.append(clean(line))
doc['journal'] = {'helper_persistent_vmm_exit': capped(helper_events), 'node_vmm_exit': capped(node_events),
                  'kernel_oom': capped(kernel)}

doc['problems'] = capped(clean(p) for p in problems)
doc['observation'] = 'refused' if problems else 'complete'
text = json.dumps(doc, sort_keys=True, separators=(',', ':'))
if len(text) > OUT_MAX:
    doc['journal']['kernel_oom']['items'] = []
    doc['output_reduced'] = True
    text = json.dumps(doc, sort_keys=True, separators=(',', ':'))
if len(text) > OUT_MAX:
    problems.append('output over %d bytes' % OUT_MAX)
    text = json.dumps({'payload': doc['payload'], 'version': 1, 'utc': doc['utc'], 'observation': 'refused',
                       'problems': capped(problems)}, sort_keys=True, separators=(',', ':'))
print(text)
sys.exit(3 if problems else 0)
PY
