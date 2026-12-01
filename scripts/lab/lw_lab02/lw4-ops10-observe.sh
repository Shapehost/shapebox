# lab02 QGA payload (read-only): the LW4 OPS-10 real-node check
# (docs/runbooks/lw4-create-family-kills.md, section O). It reads the node
# agent's loopback metrics twice and, between the two reads, the values the
# node exports from /proc, the helper's cgroup and statfs, and compares them.
# Prepend:
#   METRICS=127.0.0.1:<port>         the node's metrics_listen (loopback only)
#   FILESYSTEMS=<name>=/<path>[,...] the node's metrics_filesystems, plus
#                                    state=<node state directory>; names from
#                                    state, runtime, checkpoint, snapshot,
#                                    publication, scratch
#
# Reads: GET http://<METRICS>/metrics (bounded, twice, 35 s apart); systemctl show of the
# helper's MainPID; /proc/<MainPID>/fd (a listing) and /proc/<MainPID>/limits;
# the helper cgroup's pids.current, memory.current and memory.events;
# /proc/vmstat; statvfs of each FILESYSTEMS path. It writes nothing.
# The node caches these values and refreshes them at most every 30 s (helper
# poll and cgroup reads), so a scrape can lag the host. The payload reads the
# host (H1), waits 35 s, scrapes (B: refreshed at least once after H1) and
# reads the host again (H2). A node value of B matches when it is within the
# row's tolerance of H1 or H2. The first scrape (A) is printed for evidence
# only. Comparisons:
#   helper_process_metrics_up                  == 1
#   helper_max_fds    == soft "Max open files"           (exact)
#   helper_open_fds   ~ entries of /proc/<pid>/fd        (8 or 10 %)
#   helper_goroutines                          > 0 (not comparable on the host)
#   helper_cgroup_pids ~ pids.current                    (4 or 10 %)
#   helper_cgroup_memory_bytes ~ memory.current          (64 MiB or 10 %)
#   helper_cgroup_oom_events_total, _oom_kills_total == memory.events oom, oom_kill
#   host_oom_kills_total == /proc/vmstat oom_kill        (exact)
#   filesystem_size_bytes == f_blocks*f_bsize            (exact)
#   filesystem_free_bytes ~ f_bavail*f_bsize             (256 MiB or 1 %)
#   filesystem_free_inodes ~ f_ffree                     (1000 or 1 %)
# It also prints, without judging them, every launch-stage, launch-outcome and
# relay series, for the runbook's before/after deltas.
# Exit: 0 observation complete ("all_match" says whether every row matched);
# 2 refused (bad values, not lab02); 3 a read failed ("observation":"refused").
set -u
refuse() { echo "refused: $*"; exit 2; }
[[ ${METRICS-} =~ ^127\.0\.0\.1:[1-9][0-9]{0,4}$ ]] && [ "${METRICS##*:}" -le 65535 ] || refuse 'METRICS must be 127.0.0.1:<port>'
[[ ${FILESYSTEMS-} =~ ^(state|runtime|checkpoint|snapshot|publication|scratch)=/[A-Za-z0-9._/-]{0,255}(,(state|runtime|checkpoint|snapshot|publication|scratch)=/[A-Za-z0-9._/-]{0,255}){0,5}$ ]] && [[ $FILESYSTEMS != *..* ]] && [[ $FILESYSTEMS == state=* || $FILESYSTEMS == *,state=* ]] || refuse 'FILESYSTEMS must be <name>=/<path>,... with state= and names from the closed set'
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr '[:upper:]' '[:lower:]' < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
python3 -I - "$METRICS" "$FILESYSTEMS" <<'PY'
import json, math, os, re, subprocess, sys, time, urllib.request

metrics_addr, fs_arg = sys.argv[1], sys.argv[2]
H = '/sys/fs/cgroup/system.slice/agents-cloud-helper.service'
MIB = 1 << 20
SCRAPE_MAX = 4 << 20
REFRESH_S = 35
LINE = re.compile(r'^([a-zA-Z_:][a-zA-Z0-9_:]*)(\{[^}]*\})? ([^ ]+)(?: [0-9]+)?$')
KEEP = re.compile(r'^agents_cloud_node_(helper_|filesystem_|host_oom_kills_total|relay_)')
filesystems = []
for item in fs_arg.split(','):
    name, path = item.split('=', 1)
    filesystems.append((name, path))
doc = {'payload': 'lw4-ops10-observe', 'version': 1, 'utc_start': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}


def finish(code, observation):
    doc['observation'], doc['exit'] = observation, code
    doc['utc_end'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    print(json.dumps(doc, sort_keys=True, separators=(',', ':')))
    sys.exit(code)


def scrape():
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open('http://%s/metrics' % metrics_addr, timeout=5) as r:
        if r.status != 200:
            raise OSError('metrics answered %d' % r.status)
        body = r.read(SCRAPE_MAX + 1)
    if len(body) > SCRAPE_MAX:
        raise OSError('metrics exceed %d bytes' % SCRAPE_MAX)
    out = {}
    for line in body.decode('utf-8', 'replace').splitlines():
        m = LINE.match(line)
        if not m or not KEEP.match(m.group(1)):
            continue
        try:
            out[m.group(1) + (m.group(2) or '')] = float(m.group(3))
        except ValueError:
            continue
    return out


def read(path, limit=1 << 16):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        return os.read(fd, limit).decode('utf-8', 'replace')
    finally:
        os.close(fd)


def keyed(path):
    out = {}
    for line in read(path, 1 << 20).splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].isdigit():
            out[parts[0]] = int(parts[1])
    return out


def host():
    out = subprocess.run(['systemctl', 'show', 'agents-cloud-helper.service', '-pMainPID', '--value'], capture_output=True, text=True, timeout=10)
    pid = out.stdout.strip()
    if out.returncode != 0 or not pid.isdigit() or pid == '0':
        raise OSError('the helper has no MainPID')
    v = {'helper_pid': int(pid), 'open_fds': len(os.listdir('/proc/%s/fd' % pid))}
    for line in read('/proc/%s/limits' % pid).splitlines():
        if line.startswith('Max open files'):
            v['max_fds'] = int(line.split()[3])
    if 'max_fds' not in v:
        raise OSError('no Max open files line')
    v['cgroup_pids'] = int(read(H + '/pids.current').strip())
    v['cgroup_memory'] = int(read(H + '/memory.current').strip())
    ev = keyed(H + '/memory.events')
    v['cgroup_oom'], v['cgroup_oom_kill'] = ev['oom'], ev['oom_kill']
    v['host_oom_kill'] = keyed('/proc/vmstat')['oom_kill']
    for name, path in filesystems:
        st = os.statvfs(path)
        v['fs_size_' + name] = st.f_blocks * st.f_bsize
        v['fs_free_' + name] = st.f_bavail * st.f_bsize
        v['fs_inodes_' + name] = st.f_ffree
    return v


def tol(absolute, fraction):
    return lambda h: max(absolute, abs(h) * fraction)


def compare(b, h1, h2):
    rows = []

    def row(label, series, key, tolerance=None, check=None):
        x = b.get(series)
        hv = [h1.get(key), h2.get(key)] if key else None
        if x is None:
            result = 'missing'
        elif math.isnan(x):
            result = 'nan'
        elif check is not None:
            result = 'match' if check(x) else 'differs'
        else:
            result = 'match' if any(abs(x - v) <= (tolerance(v) if tolerance else 0) for v in hv) else 'differs'
        rows.append({'check': label, 'series': series, 'node': x, 'host': hv, 'result': result})

    row('helper poll up', 'agents_cloud_node_helper_process_metrics_up', None, check=lambda x: x == 1)
    row('helper max fds', 'agents_cloud_node_helper_max_fds', 'max_fds')
    row('helper open fds', 'agents_cloud_node_helper_open_fds', 'open_fds', tol(8, 0.10))
    row('helper goroutines', 'agents_cloud_node_helper_goroutines', None, check=lambda x: x > 0)
    row('helper cgroup pids', 'agents_cloud_node_helper_cgroup_pids', 'cgroup_pids', tol(4, 0.10))
    row('helper cgroup memory', 'agents_cloud_node_helper_cgroup_memory_bytes', 'cgroup_memory', tol(64 * MIB, 0.10))
    row('helper cgroup oom events', 'agents_cloud_node_helper_cgroup_oom_events_total', 'cgroup_oom')
    row('helper cgroup oom kills', 'agents_cloud_node_helper_cgroup_oom_kills_total', 'cgroup_oom_kill')
    row('host oom kills', 'agents_cloud_node_host_oom_kills_total', 'host_oom_kill')
    for name, _ in filesystems:
        label = '{volume="%s"}' % name
        row('fs size ' + name, 'agents_cloud_node_filesystem_size_bytes' + label, 'fs_size_' + name)
        row('fs free ' + name, 'agents_cloud_node_filesystem_free_bytes' + label, 'fs_free_' + name, tol(256 * MIB, 0.01))
        row('fs inodes ' + name, 'agents_cloud_node_filesystem_free_inodes' + label, 'fs_inodes_' + name, tol(1000, 0.01))
    return rows


try:
    first = scrape()
    h1 = host()
    time.sleep(REFRESH_S)
    second = scrape()
    h2 = host()
except (OSError, ValueError, KeyError, subprocess.SubprocessError) as e:
    doc['failure'] = '%s: %s' % (type(e).__name__, str(e)[:200])
    finish(3, 'refused')
doc['host'], doc['host_after'] = h1, h2
doc['first_scrape'] = {k: v for k, v in sorted(first.items()) if not k.startswith('agents_cloud_node_relay_')}
doc['comparisons'] = rows = compare(second, h1, h2)
doc['mismatches'] = sum(1 for r in rows if r['result'] != 'match')
doc['all_match'] = doc['mismatches'] == 0
doc['launch'] = {k: v for k, v in sorted(second.items())
                 if k.startswith(('agents_cloud_node_helper_launch_stage_seconds_count', 'agents_cloud_node_helper_launch_stage_failures_total',
                                  'agents_cloud_node_helper_launches_total'))}
doc['relay'] = {k: v for k, v in sorted(second.items()) if k.startswith('agents_cloud_node_relay_')}
finish(0, 'complete')
PY
