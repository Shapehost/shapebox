# lab02 QGA payload (read-only): runtime ownership on lab02 for the M5 installed
# transition (docs/runbooks/m5-lab02-installed-transition.md, E.4, F.3, G, H.2,
# J.1 and K.3). Nothing is required. Optional prepended value:
#   OPERATION=<32 hex>   list only the runtime journals whose name starts with this
#        operation ID (default: every journal, bounded), and print this
#        operation's resume events (below)
#
# It prints:
# - the helper, node and network units: state, MainPID, NRestarts, start time and
#   control group, the main process's executable path and SHA-256, and the unit
#   cgroup's inode (H.2 records the helper cgroup inode before and after the handoff);
# - the helper's delegated cgroup tree (/sys/fs/cgroup/system.slice/
#   agents-cloud-helper.service, three levels, 48 cgroups): inode and process count;
# - every jailer and firecracker process: PID, PPID, real and effective UID/GID,
#   start ticks, cgroup and that cgroup's inode, /dev/kvm descriptor count and the
#   arguments, reduced to the helper's known jailer/Firecracker flags and values of
#   a fixed form (anything else prints as --<other> or <value>); its environment
#   is never read;
# - every process holding a /dev/kvm descriptor, and every process whose UID is in
#   the helper's runtime UID range (runtime_capacity.uid_base .. +1023);
# - the root workspace's fleet routing entries, and the runtime journals
#   (persistent-ownership/*.prepared.json, *.launched.json and the rest of that
#   directory) of the unowned root workspace and of every fleet owner workspace
#   <workspace>/fleet/<owner> (the installed helper's persistent fleet keeps each
#   machine's journals there, internal/hostruntime/fleet.go PersistentFleet.manager;
#   at most 64 owners): names, owner, mode and size, never contents; then
#   persistent_ownership_total with the prepared and launched counts over all of
#   them (selected by OPERATION when it is given);
# - with OPERATION only (F.3's clear gate, runbook "F.3 clear gate"), before the
#   cgroup, process and journal scans: ===RESUME-EVENTS, this boot's
#   checkpoint_resume_failure events of the helper unit for that operation
#   (internal/localhelper/checkpoint_resume_diagnostic.go: logged by the helper's
#   resume handler after manager.Resume returned, so the call has ended) and the
#   node unit's helper_call lines for it (cmd/node-agent/telemetry.go), from the
#   newest 20000 journal lines of each unit; only fixed-form fields are printed
#   (IDs, digests, stage, class, call, outcome, duration), then the counts; each
#   event line prints stage, class and outcome only as the enums below (else
#   <unlisted>), as the summary does. Journal entries are split at '\n' only, and
#   an event is a whole message (log date and time, then the JSON object or the
#   helper_call record), never one embedded in another message.
#   Only the first 32 events of each unit print one line each; the counts and a
#   bounded summary cover all of them: one resume_summary line per distinct
#   (bucket, stage, class, probe) of the helper's events and per outcome of the
#   node's calls, with count and first/last timestamp, most frequent first (at
#   most 24 helper and 8 node groups, then resume_summary_total with groups=,
#   shown= and truncated=). The summary prints the stage, class, probe and
#   outcome only as the enums the helper and node emit
#   (checkpoint_resume_diagnostic.go, telemetry.go callOutcomes); any other
#   value prints as <unlisted>, an event outside the fixed form as <unprintable>.
# Output is bounded. It writes nothing.
set -u
refuse() { echo "refused: $*"; exit 2; }
if [ -n "${OPERATION+set}" ]; then
  [[ $OPERATION =~ ^[0-9a-f]{32}$ ]] || refuse 'OPERATION must be prepended as 32 lowercase hex'
fi
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
date -u +%FT%TZ
echo "boot_id=$(cat /proc/sys/kernel/random/boot_id)"
echo ===UNITS
for u in agents-cloud-helper.service agents-cloud-node.service agents-cloud-network.service; do
  systemctl show -p Id,ActiveState,SubState,MainPID,NRestarts,ExecMainStartTimestamp,ControlGroup "$u" | grep -v '^$' | cut -c1-300 | head -n 8 | paste -s -d ' ' -
done
python3 -I - /etc/agents-cloud-services/helper.json /etc/agents-cloud-services/smoke-profile.json "${OPERATION:--}" <<'PY' 2>&1 | cut -c1-700 | awk 'NR<=320{print} END{if(NR>320)print "output_truncated="NR-320}'
import hashlib, json, os, re, stat, subprocess, sys
helper_path, profile_path, operation = sys.argv[1:4]
CG = '/sys/fs/cgroup/'
PROC = '/proc/'
DELEGATED = 'system.slice/agents-cloud-helper.service'
PATH = re.compile(r'/[A-Za-z0-9._/@:+-]{0,254}')


def read(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size < 1 or st.st_size > limit:
            raise ValueError('not_a_bounded_regular_file')
        return os.read(fd, limit + 1)[:limit]
    finally:
        os.close(fd)


def text(path, limit=4096):
    with open(path, 'rb') as f:
        return f.read(limit).decode('utf-8', 'replace')


def cgroup_of(pid):
    try:
        for line in text(PROC + '%s/cgroup' % pid).splitlines():
            if line.startswith('0::'):
                return line[3:]
    except OSError:
        pass
    return None


def cgroup_inode(path):
    if not path or not PATH.fullmatch(path) or '/..' in path:
        return 'invalid'
    try:
        return str(os.stat(CG + path.lstrip('/')).st_ino)
    except OSError:
        return 'absent'


def status(pid):
    out = {}
    for line in text(PROC + '%s/status' % pid).splitlines():
        k, _, rest = line.partition(':')
        if k in ('Name', 'PPid', 'Uid', 'Gid'):
            out[k] = rest.split()
    return out


def start_ticks(pid):
    s = text(PROC + '%s/stat' % pid)
    return s[s.rindex(')') + 2:].split()[19]


def kvm_fds(pid):
    n = 0
    try:
        for fd in os.listdir(PROC + '%s/fd' % pid)[:65536]:
            try:
                if os.readlink(PROC + '%s/fd/%s' % (pid, fd)) == '/dev/kvm':
                    n += 1
            except OSError:
                pass
    except OSError:
        return 'unreadable'
    return n


def exe_sha256(pid):
    h = hashlib.sha256()
    with open(PROC + '%s/exe' % pid, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def shown(path):
    return path if isinstance(path, str) and PATH.fullmatch(path) else 'unprintable'


# The jailer and Firecracker flags the helper passes (internal/hostruntime
# persistent_linux.go, runner_linux.go) and the jailer forwards, each with the one
# value form it takes (None: no value). Any other flag prints as --<other>; a value
# prints only after its flag and only in that flag's form, otherwise as <value>.
P_PATH = r'/[A-Za-z0-9._/@:+-]{0,200}'
FLAGS = {'--id': r'[a-z0-9][a-z0-9-]{0,63}', '--uid': r'[0-9]{1,10}', '--gid': r'[0-9]{1,10}', '--exec-file': P_PATH,
         '--chroot-base-dir': P_PATH, '--netns': P_PATH, '--api-sock': P_PATH, '--parent-cgroup': P_PATH, '--cgroup-version': r'[12]',
         '--cgroup': r'[a-z0-9_.]{1,40}=[A-Za-z0-9._/-]{1,64}', '--resource-limit': r'[a-z-]{1,32}=[0-9]{1,20}',
         '--seccomp-level': r'[0-2]', '--level': r'(Error|Warning|Info|Debug|Trace|Off)', '--': None, '--new-pid-ns': None, '--daemonize': None}


def arguments(raw):
    out, form = [], None
    for i, a in enumerate(raw.split('\x00')[:64]):
        if i == 0:
            out.append(a if a in ('jailer', 'firecracker') or a.endswith(('/jailer', '/firecracker')) and PATH.fullmatch(a) else '<argv0>')
            continue
        if a.startswith('-'):
            name, eq, value = a.partition('=')
            known = name in FLAGS
            ok = known and FLAGS[name] is not None and re.fullmatch(FLAGS[name], value)
            out.append((name if known else '--<other>') + ('=' + (value if ok else '<value>') if eq else ''))
            form = FLAGS[name] if known and not eq else None
        elif a:
            out.append(a if form is not None and re.fullmatch(form, a) else '<value>')
            form = None
    return ' '.join(out)[:400]


JOURNAL_LINES = 20000
JTIME = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}(Z|[+-][0-9]{2}:?[0-9]{2})')
HEX32, HEX64, WORD = re.compile(r'[0-9a-f]{32}'), re.compile(r'[0-9a-f]{64}'), re.compile(r'[a-z][a-z0-9_]{0,39}')
# Each event is a whole journal message as the helper and node log it (Go's log/slog default logger: date and
# time, then the record), never a record embedded in another message.
LOG_PREFIX = r'[0-9]{4}/[0-9]{2}/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} '
HELPER_EVENT = re.compile(LOG_PREFIX + r'(\{.*\})')
NODE_CALL = re.compile(LOG_PREFIX + r'INFO helper_call operation_id=([0-9a-f]{32}) (?:[a-z_]{1,32}=[^ ]{0,80} ){0,8}call=([a-z_]{1,40}) outcome=([a-z]{1,16}) duration_ms=([0-9]{1,12})')


def journal(unit):
    """This boot's newest JOURNAL_LINES lines of one unit: (timestamp, message) pairs, or None."""
    try:
        r = subprocess.run(['journalctl', '-u', unit, '-b', '-n', str(JOURNAL_LINES), '-o', 'short-iso-precise', '--no-pager', '-q'],
                           capture_output=True, timeout=60)
    except Exception as e:
        print('journal unit=%s unreadable %s' % (unit, type(e).__name__))
        return None
    # One journal entry per '\n' only: str.splitlines() would also break a message at U+2028, U+2029,
    # U+0085, \r, \v, \f or \x1c-\x1e and make its tail look like an entry of its own.
    lines = r.stdout.decode('utf-8', 'replace').split('\n')
    if lines and lines[-1] == '':
        lines.pop()
    lines = lines[-JOURNAL_LINES:]
    out = []
    for line in lines:
        at, _, rest = line.partition(' ')
        _, sep, message = rest.partition(']: ')
        if JTIME.fullmatch(at) and sep:
            out.append((at, message))
    print('journal unit=%s rc=%d lines=%d parsed=%d oldest=%s' % (unit, r.returncode, len(lines), len(out), out[0][0] if out else 'none'))
    return out if r.returncode == 0 else None


# The values logCheckpointResumeFailure can log (internal/localhelper/checkpoint_resume_diagnostic.go
# and internal/hostruntime/checkpoint_resume_diagnostic.go) and the node's call outcomes
# (cmd/node-agent/telemetry.go callOutcomes). The summary prints only these.
STAGES = frozenset((
    'unknown', 'response_validation',
    'fleet_validation', 'fleet_source', 'fleet_lookup', 'fleet_profile', 'fleet_entries', 'fleet_capacity', 'fleet_runtime', 'fleet_alias', 'fleet_activity',
    'manager_validation', 'manager_profile', 'manager_open', 'manager_receipt', 'manager_source', 'manager_projection', 'manager_compatibility',
    'manager_store', 'manager_ownership', 'manager_fence', 'manager_claim', 'manager_intent', 'backend_start', 'backend_contract', 'manager_inspect',
    'runtime_identity', 'result_validation', 'ownership_running', 'resume_receipt',
    'runtime_cgroup', 'runtime_workspace', 'runtime_artifacts', 'runtime_network', 'runtime_preparation', 'runtime_spawn', 'runtime_api',
    'runtime_launch_receipt', 'snapshot_load', 'guest_ready', 'clock_sync', 'guest_identity', 'network_rebind', 'block_probe', 'network_probe',
    'runtime_inspect'))
CLASSES = frozenset(('unknown', 'invalid_result', 'deadline_exceeded', 'canceled', 'recovery_required', 'busy', 'profile_conflict', 'invalid',
                     'not_found', 'permission'))
PROBES = frozenset(('gateway-mac-observation', 'net-config', 'dns-allow', 'http-allow', 'tcp443-allow', 'private-deny', 'metadata-deny',
                    'gateway-deny', 'port-deny', 'inter-vm-deny', 'spoof-ip-config', 'spoof-ip-deny', 'ipv6-config', 'ipv6-deny', 'restore-ip',
                    'spoof-mac-deny', 'restore-network'))
OUTCOMES = frozenset(('success', 'failure', 'canceled'))
SUMMARY_GROUPS = {'helper': 24, 'node': 8}


def listed(value, allowed):
    return value if isinstance(value, str) and value in allowed else '<unlisted>'


def tally(groups, key, at):
    g = groups.get(key)
    if g is None:
        groups[key] = [1, at, at]
    else:
        g[0] += 1
        g[2] = at


def summary(source, groups, complete, extra=''):
    """All of one unit's events for the operation, grouped: bounded, most frequent first."""
    names = ('bucket', 'stage', 'class', 'probe') if source == 'helper' else ('call', 'outcome')
    ordered = sorted(groups.items(), key=lambda kv: (-kv[1][0], kv[0]))
    cap = SUMMARY_GROUPS[source]
    for key, (n, first, last) in ordered[:cap]:
        print('resume_summary source=%s count=%d %s first=%s last=%s' % (source, n, ' '.join('%s=%s' % kv for kv in zip(names, key)), first, last))
    hidden = ordered[cap:]
    print('resume_summary_total source=%s complete=%s events=%d groups=%d shown=%d truncated=%d truncated_events=%d%s' % (
        source, 'yes' if complete else 'no', sum(g[0] for g in groups.values()), len(ordered), len(ordered) - len(hidden), len(hidden),
        sum(g[0] for _, g in hidden), extra))


def resume_events(op):
    """F.3's clear gate: the helper's resume failure events and the node's helper calls for op."""
    print('===RESUME-EVENTS')
    helper_groups, node_groups, checkpoints, commands = {}, {}, set(), set()
    counts = {'helper': 0, 'helper_backend_start': 0, 'helper_manager_claim': 0, 'helper_other': 0, 'helper_unprintable': 0,
              'node': 0, 'node_failure': 0, 'node_success': 0, 'node_other': 0}
    helper = journal('agents-cloud-helper.service')
    for at, message in helper or []:
        whole = HELPER_EVENT.fullmatch(message) if '"checkpoint_resume_failure"' in message and op in message else None
        if not whole:
            continue
        try:
            ev = json.loads(whole.group(1))
        except ValueError:
            ev = None
        if not isinstance(ev, dict) or ev.get('event') != 'checkpoint_resume_failure' or ev.get('operation_id') != op:
            continue
        counts['helper'] += 1
        fields = (ev.get('checkpoint_id'), ev.get('command_sha256'), ev.get('stage'), ev.get('class'))
        if not (ev.get('version') == 1 and isinstance(fields[0], str) and HEX32.fullmatch(fields[0]) and isinstance(fields[1], str) and HEX64.fullmatch(fields[1])
                and all(isinstance(f, str) and WORD.fullmatch(f) for f in fields[2:])):
            counts['helper_unprintable'] += 1
            tally(helper_groups, ('unprintable', '<unprintable>', '<unprintable>', '<unprintable>'), at)
            if counts['helper'] <= 32:
                print('resume_event source=helper at=%s operation=%s unprintable' % (at, op))
            continue
        stage = fields[2]
        bucket = 'backend_start' if stage == 'backend_start' else 'manager_claim' if stage == 'manager_claim' else 'other'
        counts['helper_' + bucket] += 1
        probe = 'none' if 'probe' not in ev else listed(ev['probe'], PROBES)
        tally(helper_groups, (bucket, listed(stage, STAGES), listed(fields[3], CLASSES), probe), at)
        checkpoints.add(fields[0])
        commands.add(fields[1])
        if counts['helper'] <= 32:
            print('resume_event source=helper at=%s checkpoint=%s operation=%s command_sha256=%s stage=%s class=%s'
                  % (at, fields[0], op, fields[1], listed(stage, STAGES), listed(fields[3], CLASSES)))
    node = journal('agents-cloud-node.service')
    for at, message in node or []:
        m = NODE_CALL.fullmatch(message)
        if not m or m.group(1) != op or m.group(2) != 'checkpoint_resume':
            continue
        counts['node'] += 1
        outcome = m.group(3)
        counts['node_' + outcome if outcome in ('failure', 'success') else 'node_other'] += 1
        tally(node_groups, (m.group(2), listed(outcome, OUTCOMES)), at)
        if counts['node'] <= 32:
            print('resume_event source=node at=%s operation=%s call=%s outcome=%s duration_ms=%s' % (at, op, m.group(2), listed(outcome, OUTCOMES), m.group(4)))
    print('resume_events_complete=%s' % ('yes' if helper is not None and node is not None else 'no'))
    print('resume_events ' + ' '.join('%s=%d' % kv for kv in counts.items()))
    summary('helper', helper_groups, helper is not None, ' checkpoints=%d commands=%d' % (len(checkpoints), len(commands)))
    summary('node', node_groups, node is not None)


print('===UNIT-PROCESSES')
for unit in ('agents-cloud-helper.service', 'agents-cloud-node.service', 'agents-cloud-network.service'):
    name = unit.split('.')[0].replace('agents-cloud-', '')
    try:
        out = subprocess.run(['systemctl', 'show', '-p', 'MainPID', '-p', 'ControlGroup', unit], capture_output=True, text=True, timeout=15).stdout
        values = dict(line.split('=', 1) for line in out.splitlines() if '=' in line)
        cg, pid = values.get('ControlGroup', ''), values.get('MainPID', '')
        line = '%s control_group=%s cgroup_inode=%s' % (name, shown(cg) if cg else 'none', cgroup_inode(cg) if cg else 'none')
        if re.fullmatch(r'[1-9][0-9]{0,9}', pid) and pid != '1':
            line += ' main_pid=%s exe=%s exe_sha256=%s proc_cgroup=%s' % (pid, shown(os.readlink(PROC + '%s/exe' % pid)), exe_sha256(pid), shown(cgroup_of(pid)))
        else:
            line += ' main_pid=none'
        print(line)
    except Exception as e:
        print('%s unreadable %s' % (name, type(e).__name__))

if operation != '-':
    resume_events(operation)

print('===HELPER-CGROUPS')
root = CG + DELEGATED
count = 0
for base, dirs, _ in os.walk(root):
    dirs.sort()
    depth = base[len(root):].count('/')
    if depth >= 3:
        dirs[:] = []
    count += 1
    if count > 48:
        continue
    try:
        procs = text(base + '/cgroup.procs', 1 << 16).split()
        print('cgroup=/%s%s inode=%d procs=%d' % (DELEGATED, shown(base[len(root):]) if base != root else '', os.stat(base).st_ino, len(procs)))
    except OSError as e:
        print('cgroup=/%s%s unreadable %s' % (DELEGATED, shown(base[len(root):]), type(e).__name__))
if count == 0:
    print('helper_cgroup=absent')
elif count > 48:
    print('cgroups_truncated=%d' % (count - 48))

uid_base = None
try:
    cap = json.loads(read(helper_path, 1 << 20).decode('utf-8')).get('runtime_capacity')
    if isinstance(cap, dict) and type(cap.get('uid_base')) is int:
        uid_base = cap['uid_base']
except Exception as e:
    print('helper_config=unreadable %s' % type(e).__name__)
print('runtime_uid_base=%s' % (uid_base if uid_base is not None else 'none'))

print('===PROCESSES')
pids = sorted((int(p) for p in os.listdir(PROC) if p.isdigit()))
vmm, kvm, runtime_uid = [], [], []
for pid in pids:
    try:
        st = status(pid)
        name = (st.get('Name') or ['?'])[0]
        uids = [int(x) for x in st.get('Uid', [])[:2]]
        if name in ('jailer', 'firecracker'):
            vmm.append(pid)
        if uid_base is not None and any(uid_base <= u < uid_base + 1024 for u in uids):
            runtime_uid.append((pid, name, uids))
        n = kvm_fds(pid)
        if n not in (0, 'unreadable'):
            kvm.append((pid, name, n))
    except (OSError, ValueError, IndexError):
        continue
for pid in vmm[:16]:
    try:
        st = status(pid)
        cg = cgroup_of(pid)
        args = arguments(text(PROC + '%d/cmdline' % pid, 4096).rstrip('\x00'))
        print('vmm pid=%d name=%s ppid=%s uid=%s gid=%s start_ticks=%s cgroup=%s cgroup_inode=%s kvm_fds=%s' % (
            pid, st['Name'][0], st['PPid'][0], ','.join(st['Uid'][:2]), ','.join(st['Gid'][:2]), start_ticks(pid),
            shown(cg), cgroup_inode(cg), kvm_fds(pid)))
        print('  args=%s' % args)
    except Exception as e:
        print('vmm pid=%d unreadable %s' % (pid, type(e).__name__))
print('vmm_processes=%d%s' % (len(vmm), ' (16 shown)' if len(vmm) > 16 else ''))
for pid, name, n in kvm[:16]:
    print('kvm_holder pid=%d name=%s kvm_fds=%d' % (pid, re.sub(r'[^A-Za-z0-9._-]', '?', name)[:32], n))
print('kvm_holders=%d' % len(kvm))
for pid, name, uids in runtime_uid[:16]:
    print('runtime_uid_process pid=%d name=%s uid=%s' % (pid, re.sub(r'[^A-Za-z0-9._-]', '?', name)[:32], ','.join(map(str, uids))))
print('runtime_uid_processes=%d' % len(runtime_uid))

print('===WORKSPACE')
try:
    ws = json.loads(read(profile_path, 1 << 20).decode('utf-8')).get('workspace')
except Exception as e:
    ws = None
    print('smoke_profile=unreadable %s' % type(e).__name__)
if not (isinstance(ws, str) and PATH.fullmatch(ws) and os.path.normpath(ws) == ws and '/..' not in ws and ws != '/'):
    print('workspace=invalid')
    sys.exit(0)
print('workspace=%s' % ws)
ID = re.compile(r'[0-9a-f]{32}')
NAME = re.compile(r'[0-9a-f]{32}(\.[a-z0-9-]{1,48})*')
owners = []
try:
    for o in sorted(os.listdir(os.path.join(ws, 'fleet'))):
        if ID.fullmatch(o) and stat.S_ISDIR(os.lstat(os.path.join(ws, 'fleet', o)).st_mode):
            owners.append(o)
    print('fleet_owners=%d%s' % (len(owners), ' (64 listed)' if len(owners) > 64 else ''))
except FileNotFoundError:
    print('fleet_owners=absent')
except OSError as e:
    print('fleet_owners=unreadable %s' % type(e).__name__)
listing = []
for sub in ['fleet', 'persistent-ownership'] + ['fleet/%s/persistent-ownership' % o for o in owners[:64]]:
    try:
        names = sorted(os.listdir(os.path.join(ws, sub)))
    except FileNotFoundError:
        names = None
    except OSError as e:
        names = type(e).__name__
    listing.append((sub, names))
# The total first, so the output bound never hides it.
journals = [names for sub, names in listing if sub != 'fleet' and isinstance(names, list)]
chosen_all = [n for names in journals for n in names if operation == '-' or n.startswith(operation)]
print('persistent_ownership_total directories=%d unreadable=%d entries=%d selected=%d prepared=%d launched=%d' % (
    len(journals), sum(isinstance(names, str) for sub, names in listing if sub != 'fleet'), sum(map(len, journals)), len(chosen_all),
    sum(1 for n in chosen_all if ID.fullmatch(n[:32]) and n[32:] == '.prepared.json'),
    sum(1 for n in chosen_all if ID.fullmatch(n[:32]) and n[32:] == '.launched.json')))
for sub, names in listing:
    if names is None:
        if not sub.startswith('fleet/'):
            print('%s=absent' % sub)
        continue
    if isinstance(names, str):
        print('%s=unreadable %s' % (sub, names))
        continue
    d = os.path.join(ws, sub)
    chosen = [n for n in names if operation == '-' or n.startswith(operation)]
    kinds = {}
    for n in names:
        m = NAME.fullmatch(n)
        k = m.group(0)[32:] if m else '<unprintable>'
        kinds[k] = kinds.get(k, 0) + 1
    print('%s entries=%d selected=%d by_suffix=%s' % (sub, len(names), len(chosen), ','.join('%s:%d' % kv for kv in sorted(kinds.items())) or 'none'))
    for n in chosen[:40]:
        try:
            st = os.lstat(os.path.join(d, n))
            print('  %s name=%s uid=%d mode=%o size=%d' % (sub, n if NAME.fullmatch(n) else '<unprintable>', st.st_uid, stat.S_IMODE(st.st_mode), st.st_size))
        except OSError as e:
            print('  %s name=<unreadable> %s' % (sub, type(e).__name__))
    if len(chosen) > 40:
        print('  %s_shown=40' % sub)
PY
date -u +%FT%TZ
