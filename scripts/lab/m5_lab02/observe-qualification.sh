# lab02 QGA payload (read-only): the node's qualification state for the M5
# installed transition (docs/runbooks/m5-lab02-installed-transition.md, D.8, E.3,
# E.4, F.2, H.2, H.3 and I.2). Optional prepended values:
#   DB=ac_m3_<12 hex> | ac_m5_<12 hex>   the product database (the cp-prepare
#        receipt's database.name). Without DB the host must hold exactly one
#        ac_m3_/ac_m5_ database; with DB that database must exist.
#   CHECKPOINT=<32 hex>   also select the source capture for that checkpoint (E.4):
#        the newest capture whose lane generation equals the manifest's
#        source.node_generation_sha256, completed no later than its created_at,
#        and accepted no later than created_at + 5 s.
#   OWNER=<32 hex>   only with CHECKPOINT: the fleet owner, the manifest's
#        source.disk_owner_operation_id and the name of its <workspace>/fleet/<OWNER>
#        directory. The installed helper runs the persistent fleet
#        (internal/localhelper/server.go), whose manager for a machine works in
#        <workspace>/fleet/<owner> (internal/hostruntime/fleet.go
#        PersistentFleet.manager), so the checkpoint's manifest is
#        <workspace>/fleet/<owner>/checkpoint-artifacts/<CHECKPOINT>/manifest.json.
#        Without OWNER the payload uses the one store that holds this checkpoint
#        (its ownership record or manifest directory, as observe-ownership.sh
#        decides) among every <workspace>/fleet/<owner>/checkpoint-artifacts and
#        the unowned <workspace>/checkpoint-artifacts, and refuses the selection
#        when none or more than one does. A fleet store's manifest must name that
#        owner as its source.disk_owner_operation_id.
#   STATE=<node state directory>   exactly one of
#          /var/lib/agents-cloud/service-agent  (default: installer data_dir
#             /var/lib/agents-cloud, the M3 installation)
#          /var/lib/agents-cloud/m5-desktop-runtime/service-agent  (the M5
#             installation: installer data_dir /var/lib/agents-cloud/m5-desktop-runtime)
#
# It prints, as key=value lines:
# - the helper configuration's retirement policy, resource policy presence,
#   qualification reserve and runtime capacity, and the running helper's and node
#   daemon's executable SHA-256 (from /proc/<MainPID>/exe);
# - the root workspace (the smoke profile's `workspace`) and its free space;
# - from the node state's identity.json only: node_id and the persisted
#   qualification progress (challenge ID, epoch, times, accepted scope, provenance
#   digest). Never the node key, CSR, certificate, request key or retirement key;
# - every capture and acceptance record in <workspace>/qualification-provenance/
#   (newest 48 by capture completion): challenge ID, file owner/mode/links, root and
#   lane helper SHA-256, resource envelope presence, lane generation, the typed
#   provenance digest (sha256 of "agents-cloud/qualification-provenance/v1\0" and
#   the file bytes, which is the helper's SHA256() for a valid canonical capture),
#   and each acceptance's epoch, accepted_at, valid_until, age and remaining time.
#   Never the receipt body or the acceptance grant;
# - per readable capture, its root and lane preflight digests
#   (HostGeneration.preflight_policy_sha256, internal/hostruntime/generation.go:
#   `  root_preflight=<64 hex|none|invalid> lane_preflight=<…> preflight_root_equals_lane=yes|no`;
#   none: the key is absent; yes only for one and the same 64-hex value), then
#   `preflight_digests distinct=<n> newest_accepted_lane=<…>` over the printed
#   captures and, with CHECKPOINT, `source_preflight=<…>` after the
#   `source_challenge_id=` line (runbook "REV_S3 G5 change"; W3″ E.4, W4″ H.3 and
#   W5″ before I.2 compare them);
# - `retention_incomplete lines=<n> shown=<m> last_at=… last_prune=… last_outcome=… last_class=…
#   last_consecutive_incomplete=… last_non_deferred=…`, then one
#   `  retention_event n= at= prune= outcome= class= consecutive_incomplete= non_deferred=`
#   line for each of the newest 16: this boot's helper journal events
#   `YYYY/MM/DD HH:MM:SS {"event":"qualification_retention_incomplete",…}`
#   (internal/localhelper/qualification_retention_log.go, log.Printf with the
#   standard flags) among its newest 20000 lines, fixed words and counts only
#   (runbook "REV_S3 time bound"). A completed prune logs nothing and resets the
#   helper's consecutive_incomplete, which also counts deferrals, so `last_` is
#   the newest incomplete prune of the boot, not the current state, and
#   non_deferred counts the streak's prunes that were not deferrals (unknown
#   when the streak's start is not seen);
#   `retention_incomplete=unreadable <reason>` when the journal cannot be read;
# - `newest_acceptance` and `pending_at_node` / CP `===PENDING` (the I.2 rule:
#   newest acceptance at most 2 minutes old and no pending challenge);
# - the CP node row and its newest 40 qualification rows (IDs, epochs, generation,
#   times; no request key, receipt or retirement key) in one READ ONLY transaction
#   as the postgres OS user (peer authentication; no password or URL).
# Every printed value is checked against a fixed pattern and printed as `invalid`
# otherwise. Output is bounded. It writes nothing.
#
# Exit: 2 refused before anything was read (one `refused:` line); 3 observed but
# fail-closed: the node identity was unreadable (wrong or default STATE, or no
# 32-hex node_id: `pending_at_node=unreadable`, never `none`), or a CHECKPOINT
# selection could not be made from one complete, bound store (no `source_` line
# then, and `source_selection=refused <reason>`). The last line is then
# `observation=refused <reasons>`. 0 otherwise, including `source_challenge_id=none`
# (no capture qualifies: a stop of E, not a refusal).
set -u
refuse() { echo "refused: $*"; exit 2; }
if [ -n "${DB+set}" ]; then
  [[ $DB =~ ^ac_m[35]_[0-9a-f]{12}$ ]] || refuse 'DB must be prepended as ac_m3_ or ac_m5_ and 12 lowercase hex'
fi
if [ -n "${CHECKPOINT+set}" ]; then
  [[ $CHECKPOINT =~ ^[0-9a-f]{32}$ ]] || refuse 'CHECKPOINT must be prepended as 32 lowercase hex'
fi
if [ -n "${OWNER+set}" ]; then
  [[ $OWNER =~ ^[0-9a-f]{32}$ ]] || refuse 'OWNER must be prepended as 32 lowercase hex'
  [ -n "${CHECKPOINT+set}" ] || refuse 'OWNER must be prepended only with CHECKPOINT'
fi
[ -n "${STATE+set}" ] || STATE=/var/lib/agents-cloud/service-agent
case $STATE in
  /var/lib/agents-cloud/service-agent) S=/var/lib/agents-cloud/service-agent ;;
  /var/lib/agents-cloud/m5-desktop-runtime/service-agent) S=/var/lib/agents-cloud/m5-desktop-runtime/service-agent ;;
  *) refuse 'STATE must be prepended as /var/lib/agents-cloud/service-agent or /var/lib/agents-cloud/m5-desktop-runtime/service-agent' ;;
esac
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
dbs=$(runuser -u postgres -- psql -XAtq -d postgres -c "SELECT datname FROM pg_database WHERE datname LIKE 'ac\_m3\_%' OR datname LIKE 'ac\_m5\_%'") || refuse 'database list unreadable'
if [ -n "${DB+set}" ]; then
  [ "$(printf '%s\n' "$dbs" | grep -cxF "$DB")" -eq 1 ] || refuse "database $DB not found"
  db=$DB
else
  [ "$(printf '%s\n' "$dbs" | grep -c .)" -eq 1 ] && printf '%s\n' "$dbs" | grep -Eqx 'ac_m[35]_[0-9a-f]{12}' || refuse 'expected exactly one ac_m3_/ac_m5_ database (prepend DB=<cp-prepare database.name> to select one)'
  db=$dbs
fi
date -u +%FT%TZ
echo "boot_id=$(cat /proc/sys/kernel/random/boot_id)"
echo "database=$db"
echo "state=$S"
C=/etc/agents-cloud-services
echo ===FILES
python3 -I - "$S/identity.json" "$C/helper.json" "$C/smoke-profile.json" "${CHECKPOINT:--}" "${OWNER:--}" <<'PY' 2>&1 | cut -c1-700 | awk 'NR<=320{print} END{if(NR>320)print "files_truncated="NR-320}'
import calendar, hashlib, json, os, re, stat, subprocess, sys, time
identity_path, helper_path, profile_path, checkpoint, owner_id = sys.argv[1:6]
NOW = time.time()
REFUSED = []  # fail-closed reasons: exit 3
P = {
    'id': re.compile(r'[0-9a-f]{32}'), 'hex': re.compile(r'[0-9a-f]{64}'),
    'time': re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})'),
    'word': re.compile(r'[a-z][a-z0-9_]{0,39}'), 'contract': re.compile(r'[a-z0-9][a-z0-9-]{0,79}'),
    'path': re.compile(r'/[A-Za-z0-9._/-]{0,254}'), 'boot': re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'),
}


def v(value, kind):
    """A printable value: checked against a fixed pattern, else `invalid`."""
    if value is None:
        return 'none'
    if kind == 'bool':
        return {True: 'true', False: 'false'}.get(value, 'invalid') if isinstance(value, bool) else 'invalid'
    if kind == 'int':
        return str(value) if type(value) is int and -2**63 <= value < 2**63 else 'invalid'
    if kind == 'hex_or_empty' and value == '':
        return 'empty'
    if kind == 'hex_or_empty':
        kind = 'hex'
    return value if isinstance(value, str) and P[kind].fullmatch(value) else 'invalid'


def epoch(text):
    """RFC 3339 (Go's nanosecond form) to seconds, or None."""
    if not isinstance(text, str) or not P['time'].fullmatch(text):
        return None
    m = re.fullmatch(r'(.{19})(\.[0-9]+)?(Z|([+-])([0-9]{2}):([0-9]{2}))', text)
    s = calendar.timegm(time.strptime(m.group(1), '%Y-%m-%dT%H:%M:%S')) + float(m.group(2) or 0)
    if m.group(4):
        s -= (1 if m.group(4) == '+' else -1) * (int(m.group(5)) * 3600 + int(m.group(6)) * 60)
    return s


def read(path, limit):
    """(stat, bytes) of one regular file opened without following a final symlink."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError('not_a_regular_file')
        if st.st_size < 1 or st.st_size > limit:
            raise ValueError('size_out_of_bounds')
        data = b''
        while len(data) <= limit:
            chunk = os.read(fd, limit + 1 - len(data))
            if not chunk:
                break
            data += chunk
        if len(data) > limit:
            raise ValueError('size_out_of_bounds')
        return st, data
    finally:
        os.close(fd)


def meta(st):
    return 'uid=%d mode=%o nlink=%d size=%d' % (st.st_uid, stat.S_IMODE(st.st_mode), st.st_nlink, st.st_size)


def load(label, path, limit=65536):
    try:
        st, raw = read(path, limit)
        doc = json.loads(raw.decode('utf-8'))
        if not isinstance(doc, dict):
            raise ValueError('not_an_object')
    except Exception as e:
        print('%s=unreadable %s' % (label, e.args[0] if isinstance(e, ValueError) and e.args and P['word'].fullmatch(str(e.args[0])) else type(e).__name__))
        return None, None, None
    print('%s %s' % (label, meta(st)))
    return st, raw, doc


def canonical(raw, doc):
    """Go's json.Marshal form for these records: compact, fields in file order."""
    return json.dumps(doc, separators=(',', ':'), ensure_ascii=False).encode('utf-8') == raw


def g(doc, *keys):
    for k in keys:
        if not isinstance(doc, dict):
            return None
        doc = doc.get(k)
    return doc


def preflight(generation):
    """A HostGeneration's preflight_policy_sha256: 64 hex, none (key absent, Go's omitempty) or invalid."""
    if 'preflight_policy_sha256' not in generation:
        return 'none'
    value = generation['preflight_policy_sha256']
    return value if isinstance(value, str) and P['hex'].fullmatch(value) else 'invalid'


# --- helper configuration (policies and capacities only; no paths beyond the retained helper)
_, _, helper = load('helper_config', helper_path)
if helper is not None:
    policy = helper.get('resume_retirement_policy')
    if isinstance(policy, dict):
        print('resume_retirement_policy version=%s historical_helper_sha256=%s historical_provenance_sha256=%s historical_helper_path=%s contract=%s'
              % (v(policy.get('version'), 'int'), v(policy.get('historical_helper_sha256'), 'hex'),
                 v(policy.get('historical_provenance_sha256'), 'hex_or_empty'), v(policy.get('historical_helper_path'), 'path'),
                 v(policy.get('contract'), 'contract')))
    else:
        print('resume_retirement_policy=absent')
    print('resource_policy=%s' % ('present' if isinstance(helper.get('resource_policy'), dict) else 'absent'))
    for key in ('qualification_reserve', 'runtime_capacity'):
        section = helper.get(key)
        if isinstance(section, dict):
            fields = ('uid_base', 'gid_base', 'vcpus', 'memory_mib', 'disk_mib') if key == 'runtime_capacity' else ('vcpus', 'memory_mib', 'disk_mib')
            print('%s %s' % (key, ' '.join('%s=%s' % (f, v(section.get(f), 'int')) for f in fields)))
        else:
            print('%s=absent' % key)

# --- running helper and node daemon executables
for unit in ('agents-cloud-helper.service', 'agents-cloud-node.service'):
    name = unit.split('.')[0].replace('agents-cloud-', '')
    try:
        pid = subprocess.run(['systemctl', 'show', '-p', 'MainPID', '--value', unit], capture_output=True, text=True, timeout=15).stdout.strip()
        if not re.fullmatch(r'[1-9][0-9]{0,9}', pid) or pid == '1':
            print('%s_main_pid=none' % name)
            continue
        h = hashlib.sha256()
        with open('/proc/%s/exe' % pid, 'rb') as f:
            for chunk in iter(lambda: f.read(1 << 20), b''):
                h.update(chunk)
        link = os.readlink('/proc/%s/exe' % pid)
        print('%s_main_pid=%s exe=%s exe_sha256=%s' % (name, pid, v(link, 'path'), h.hexdigest()))
    except Exception as e:
        print('%s_exe=unreadable %s' % (name, type(e).__name__))

# --- workspace (the smoke profile's root workspace; captures live under it)
_, _, profile = load('smoke_profile', profile_path)
ws = profile.get('workspace') if profile is not None else None
if not (isinstance(ws, str) and P['path'].fullmatch(ws) and os.path.normpath(ws) == ws and '/..' not in ws and ws != '/'):
    print('workspace=invalid')
    ws = None
else:
    try:
        st = os.lstat(ws)
        fs = os.statvfs(ws)
        print('workspace=%s kind=%s uid=%d mode=%o dev=%d ino=%d free_mib=%d' % (ws, 'dir' if stat.S_ISDIR(st.st_mode) else 'not_a_directory', st.st_uid,
              stat.S_IMODE(st.st_mode), st.st_dev, st.st_ino, fs.f_bavail * fs.f_frsize // (1 << 20)))
    except OSError as e:
        print('workspace=%s unreadable %s' % (ws, type(e).__name__))

# --- node state: allowlisted fields of identity.json (it also holds the node key)
_, _, ident = load('identity', identity_path, 1 << 20)
pending_node = None
if ident is not None:
    print('node_id=%s' % v(ident.get('node_id'), 'id'))
    q = ident.get('qualification')
    if not isinstance(q, dict):
        print('node_qualification=absent')
    else:
        print('node_qualification generation=%s started=%s receipt=%s provenance_sha256=%s provenance_unavailable=%s fence=%s retirement=%s'
              % (v(q.get('generation'), 'hex'), v(q.get('started'), 'bool'), 'present' if q.get('receipt') is not None else 'absent',
                 v(q.get('provenance_sha256'), 'hex'), v(q.get('provenance_unavailable', False), 'bool'),
                 'present' if q.get('fence') is not None else 'absent', 'present' if q.get('retirement') is not None else 'absent'))
        c = q.get('challenge')
        if isinstance(c, dict):
            print('node_challenge id=%s epoch=%s generation=%s issued_at=%s expires_at=%s' % (v(c.get('id'), 'id'), v(c.get('epoch'), 'int'),
                  v(c.get('generation_sha256'), 'hex'), v(c.get('issued_at'), 'time'), v(c.get('expires_at'), 'time')))
        a = q.get('accepted')
        if isinstance(a, dict):
            print('node_accepted challenge=%s epoch=%s scope=%s ready=%s accepted_at=%s valid_until=%s' % (v(a.get('challenge_id'), 'id'),
                  v(a.get('epoch'), 'int'), v(a.get('scope'), 'word'), v(a.get('ready'), 'bool'), v(a.get('accepted_at'), 'time'), v(a.get('valid_until'), 'time')))
        if isinstance(c, dict) and not isinstance(a, dict):
            pending_node = v(c.get('id'), 'id')
if ident is None or not (isinstance(ident.get('node_id'), str) and P['id'].fullmatch(ident['node_id'])):
    # Without the node's own identity there is no observation of its challenge: never `none`.
    print('pending_at_node=unreadable')
    REFUSED.append('identity_unreadable')
else:
    print('pending_at_node=%s' % (pending_node or 'none'))

# --- qualification retention prunes that did not complete (helper journal, this boot)
JOURNAL_LINES, RETENTION_SHOWN = 20000, 16
JTIME = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}(Z|[+-][0-9]{2}:?[0-9]{2})')
# The helper's log.Printf("%s", raw) with the standard flags: date, time, one JSON object, nothing else.
LOGGED_JSON = re.compile(r'[0-9]{4}/[0-9]{2}/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} (\{.*\})')
# internal/hostruntime/qualification_retention_report.go: the prune names, the reported outcomes
# (completed is never reported) and each outcome's classes.
RETENTION = {'prune': frozenset(('provenance', 'history')), 'outcome': frozenset(('deferred', 'busy', 'not_run', 'failed')),
             'class': frozenset(('in_flight_session', 'lane_lock', 'pool_lock', 'capture_prune_incomplete', 'canceled', 'deadline',
                                 'recovery_required', 'io'))}


def retention():
    unit = 'agents-cloud-helper.service'
    try:
        r = subprocess.run(['journalctl', '-u', unit, '-b', '-n', str(JOURNAL_LINES), '-o', 'short-iso-precise', '--no-pager', '-q'],
                           capture_output=True, timeout=60)
    except Exception as e:
        print('retention_incomplete=unreadable %s' % type(e).__name__)
        return
    if r.returncode != 0:
        print('retention_incomplete=unreadable journalctl_exit_%d' % min(max(r.returncode, 0), 255))
        return
    # One journal entry per '\n': a message's own U+2028/U+0085 never starts a new entry.
    events = []
    for line in r.stdout.decode('utf-8', 'replace').split('\n')[-JOURNAL_LINES - 1:]:
        at, _, rest = line.partition(' ')
        _, sep, message = rest.partition(']: ')
        m = LOGGED_JSON.fullmatch(message) if JTIME.fullmatch(at) and sep and '"qualification_retention_incomplete"' in message else None
        if not m:
            continue
        try:
            ev = json.loads(m.group(1))
        except ValueError:
            continue
        if isinstance(ev, dict) and ev.get('event') == 'qualification_retention_incomplete':
            events.append((at, ev))
    # Per prune, a streak of incomplete prunes. The helper's consecutive_incomplete counts every
    # incomplete outcome, deferred included, and a completed prune resets it to 0 without a line
    # (qualification_retention_report.go record), as does a helper restart. So an event continues its
    # prune's streak only when its count is the previous event's + 1, and starts one at 1; non_deferred
    # is the streak's incomplete prunes that were not deferrals, this one included.
    streaks, rows = {}, []
    for at, ev in events:
        word = lambda k: ev.get(k) if isinstance(ev.get(k), str) and ev.get(k) in RETENTION[k] else 'invalid'
        prune, outcome, klass, n = word('prune'), word('outcome'), word('class'), ev.get('consecutive_incomplete')
        n = n if type(n) is int and 1 <= n < 2**63 else None
        prev = streaks.get(prune)
        base = 0 if n == 1 else prev[1] if prev is not None and n is not None and n == prev[0] + 1 else None
        nd = None if base is None or prune == 'invalid' or outcome == 'invalid' else base + (outcome != 'deferred')
        if prune != 'invalid':
            streaks[prune] = None if nd is None else (n, nd)
        rows.append((at, prune, outcome, klass, 'invalid' if n is None else str(n), 'unknown' if nd is None else str(nd)))
    shown = rows[-RETENTION_SHOWN:]
    if not rows:
        print('retention_incomplete lines=0 shown=0 last_at=none last_prune=none last_outcome=none last_class=none '
              'last_consecutive_incomplete=none last_non_deferred=none')
        return
    print('retention_incomplete lines=%d shown=%d last_at=%s last_prune=%s last_outcome=%s last_class=%s last_consecutive_incomplete=%s '
          'last_non_deferred=%s' % ((len(rows), len(shown)) + rows[-1]))
    for i, row in enumerate(shown, len(rows) - len(shown) + 1):
        print('  retention_event n=%d at=%s prune=%s outcome=%s class=%s consecutive_incomplete=%s non_deferred=%s' % ((i,) + row))

retention()

# --- protected captures and acceptances
records = {}
provenance_complete = False
if ws is not None:
    d = os.path.join(ws, 'qualification-provenance')
    try:
        st = os.lstat(d)
        print('provenance_dir uid=%d mode=%o kind=%s' % (st.st_uid, stat.S_IMODE(st.st_mode), 'dir' if stat.S_ISDIR(st.st_mode) else 'not_a_directory'))
        names = sorted(os.listdir(d)) if stat.S_ISDIR(st.st_mode) else []
        provenance_complete = stat.S_ISDIR(st.st_mode) and len(names) <= 1024
    except OSError as e:
        print('provenance_dir=unreadable %s' % type(e).__name__)
        names = []
    unexpected = 0
    for name in names[:1024]:
        m = re.fullmatch(r'([0-9a-f]{32})\.(capture|accepted)\.json', name)
        if not m:
            unexpected += 1
            continue
        records.setdefault(m.group(1), {})[m.group(2)] = os.path.join(d, name)
    print('provenance_entries=%d unexpected_names=%d' % (len(names), unexpected + max(0, len(names) - 1024)))
rows = []
for cid, files in records.items():
    r = {'id': cid}
    if 'capture' in files:
        try:
            st, raw = read(files['capture'], 65536)
            doc = json.loads(raw.decode('utf-8'))
            lane = doc.get('lane') if isinstance(doc.get('lane'), dict) else {}
            root = doc.get('root') if isinstance(doc.get('root'), dict) else {}
            lane_hash = hashlib.sha256(json.dumps(lane, separators=(',', ':'), ensure_ascii=False).encode('utf-8')).hexdigest()
            r.update(meta=meta(st), completed=epoch(doc.get('completed_at')), completed_at=v(doc.get('completed_at'), 'time'),
                     version=v(doc.get('version'), 'int'), receipt_op=g(doc, 'receipt', 'operation_id'),
                     generation=v(g(doc, 'receipt', 'generation_sha256'), 'hex'), lane_hash=lane_hash,
                     root_helper=v(root.get('helper_sha256'), 'hex'), lane_helper=v(lane.get('helper_sha256'), 'hex'),
                     root_envelope='present' if isinstance(root.get('resource_envelope'), dict) else 'absent',
                     lane_envelope='present' if isinstance(lane.get('resource_envelope'), dict) else 'absent',
                     root_boot=v(root.get('boot_id'), 'boot'), scope=v(g(doc, 'receipt', 'scope'), 'word'),
                     root_preflight=preflight(doc['root']) if isinstance(doc.get('root'), dict) else 'invalid',
                     lane_preflight=preflight(doc['lane']) if isinstance(doc.get('lane'), dict) else 'invalid',
                     receipt_sha=v(doc.get('receipt_sha256'), 'hex'), canonical=canonical(raw, doc),
                     provenance=hashlib.sha256(b'agents-cloud/qualification-provenance/v1\x00' + raw).hexdigest())
        except Exception as e:
            r['capture_error'] = type(e).__name__
    if 'accepted' in files:
        try:
            st, raw = read(files['accepted'], 65536)
            doc = json.loads(raw.decode('utf-8'))
            a = doc.get('acceptance') if isinstance(doc.get('acceptance'), dict) else {}
            r.update(a_meta=meta(st), a_version=v(doc.get('version'), 'int'), a_challenge=v(a.get('challenge_id'), 'id'),
                     a_node=v(a.get('node_id'), 'id'), epoch=v(a.get('epoch'), 'int'), accepted=epoch(a.get('accepted_at')),
                     valid=epoch(a.get('valid_until')), accepted_at=v(a.get('accepted_at'), 'time'), valid_until=v(a.get('valid_until'), 'time'),
                     a_generation=v(a.get('generation_sha256'), 'hex'), a_receipt=v(a.get('receipt_sha256'), 'hex'),
                     a_provenance=v(a.get('provenance_sha256'), 'hex'), grant='present' if isinstance(doc.get('grant'), dict) else 'absent')
        except Exception as e:
            r['accepted_error'] = type(e).__name__
    rows.append(r)
rows.sort(key=lambda r: (r.get('completed') or 0, r['id']))
yn = lambda b: 'yes' if b else 'no'
print('captures_total=%d accepted_total=%d captures_without_acceptance=%d acceptances_without_capture=%d unreadable=%d'
      % (sum('capture' in records[r['id']] for r in rows), sum('accepted' in records[r['id']] for r in rows),
         sum('capture' in records[r['id']] and 'accepted' not in records[r['id']] for r in rows),
         sum('accepted' in records[r['id']] and 'capture' not in records[r['id']] for r in rows),
         sum(('capture_error' in r) + ('accepted_error' in r) for r in rows)))
if len(rows) > 48:
    print('captures_omitted_oldest=%d' % (len(rows) - 48))
for r in rows[-48:]:
    if 'capture_error' in r:
        print('capture challenge=%s unreadable %s' % (r['id'], r['capture_error']))
    elif 'meta' in r:
        print('capture challenge=%s %s version=%s completed_at=%s receipt_operation_matches=%s scope=%s canonical=%s root_helper=%s lane_helper=%s root_envelope=%s lane_envelope=%s root_boot_id=%s'
              % (r['id'], r['meta'], r['version'], r['completed_at'], yn(r['receipt_op'] == r['id']), r['scope'], yn(r['canonical']),
                 r['root_helper'], r['lane_helper'], r['root_envelope'], r['lane_envelope'], r['root_boot']))
        print('  lane_generation=%s lane_hash_matches_receipt=%s receipt_sha256=%s provenance_sha256=%s'
              % (r['generation'], yn(r['lane_hash'] == r['generation']), r['receipt_sha'], r['provenance']))
        print('  root_preflight=%s lane_preflight=%s preflight_root_equals_lane=%s'
              % (r['root_preflight'], r['lane_preflight'], yn(P['hex'].fullmatch(r['lane_preflight']) and r['root_preflight'] == r['lane_preflight'])))
    if 'accepted_error' in r:
        print('accepted challenge=%s unreadable %s' % (r['id'], r['accepted_error']))
    elif 'a_meta' in r:
        age = '%d' % (NOW - r['accepted']) if r['accepted'] is not None else 'invalid'
        left = '%d' % (r['valid'] - NOW) if r['valid'] is not None else 'invalid'
        same = lambda k, other: yn('meta' in r and r[k] == r[other])
        print('accepted challenge=%s %s version=%s challenge_matches=%s epoch=%s accepted_at=%s valid_until=%s age_s=%s remaining_s=%s grant=%s'
              % (r['id'], r['a_meta'], r['a_version'], yn(r['a_challenge'] == r['id']), r['epoch'], r['accepted_at'], r['valid_until'], age, left, r['grant']))
        print('  node=%s generation_matches_capture=%s receipt_matches_capture=%s provenance_matches_capture=%s'
              % (r['a_node'], same('a_generation', 'generation'), same('a_receipt', 'receipt_sha'), same('a_provenance', 'provenance')))
accepted = [r for r in rows if r.get('accepted') is not None and 'meta' in r]
if accepted:
    n = max(accepted, key=lambda r: (r['accepted'], r['id']))
    print('newest_acceptance challenge=%s epoch=%s accepted_at=%s valid_until=%s age_s=%d remaining_s=%s provenance_sha256=%s lane_helper=%s'
          % (n['id'], n['epoch'], n['accepted_at'], n['valid_until'], NOW - n['accepted'], '%d' % (n['valid'] - NOW) if n['valid'] else 'invalid',
             n['provenance'], n['lane_helper']))
else:
    n = None
    print('newest_acceptance=none')
shown = [r for r in rows[-48:] if 'meta' in r]
print('preflight_digests distinct=%d newest_accepted_lane=%s' % (len({r['lane_preflight'] for r in shown}), n['lane_preflight'] if n else 'none'))

# --- source capture selection for one checkpoint (E.4)
def real_dir(path):
    try:
        return stat.S_ISDIR(os.lstat(path).st_mode)
    except OSError:
        return False


def holds(base):
    """Whether <base>/checkpoint-artifacts has this checkpoint's record or manifest directory (observe-ownership.sh)."""
    for name in (checkpoint + '.ownership.json', checkpoint):
        try:
            os.lstat(os.path.join(base, 'checkpoint-artifacts', name))
            return True
        except OSError:
            pass
    return False


def select_source():
    """The checkpoint's store, its manifest, then the selection; a reason string when refused."""
    if owner_id != '-':
        owner, how = owner_id, 'prepended'
    else:
        candidates = ['root'] if holds(ws) else []
        try:
            owners = sorted(os.listdir(os.path.join(ws, 'fleet')))
        except FileNotFoundError:
            owners = []
        except OSError as e:
            print('fleet=unreadable %s' % type(e).__name__)
            return 'fleet_unreadable'
        if len(owners) > 2048:
            return 'fleet_too_many_entries'
        for o in owners:
            if P['id'].fullmatch(o) and real_dir(os.path.join(ws, 'fleet', o)) and holds(os.path.join(ws, 'fleet', o)):
                candidates.append(o)
        if len(candidates) != 1:
            kind = 'none' if not candidates else 'ambiguous'
            print('checkpoint_store=%s checkpoint=%s candidates=%s' % (kind, checkpoint, ','.join(candidates[:16]) or 'none'))
            return 'checkpoint_store_' + kind
        owner, how = ('-' if candidates[0] == 'root' else candidates[0]), 'discovered'
    if owner == '-':
        print('checkpoint_store checkpoint=%s owner=none layout=root source=%s' % (checkpoint, how))
        parts = ['checkpoint-artifacts', checkpoint]
    else:
        print('checkpoint_store checkpoint=%s owner=%s layout=fleet source=%s' % (checkpoint, owner, how))
        parts = ['fleet', owner, 'checkpoint-artifacts', checkpoint]
    for i in range(len(parts)):
        if not real_dir(os.path.join(ws, *parts[:i + 1])):
            print('manifest=unreadable not_a_directory %s' % '/'.join(parts[:i + 1]))
            return 'manifest_unreadable'
    _, mraw, manifest = load('manifest', os.path.join(ws, *parts + ['manifest.json']))
    if manifest is None:
        return 'manifest_unreadable'
    gen, created = v(g(manifest, 'source', 'node_generation_sha256'), 'hex'), epoch(manifest.get('created_at'))
    print('manifest checkpoint_matches=%s sha256=%s created_at=%s source_node_generation=%s' % (yn(manifest.get('checkpoint_id') == checkpoint),
          hashlib.sha256(mraw).hexdigest(), v(manifest.get('created_at'), 'time'), gen))
    disk_owner = g(manifest, 'source', 'disk_owner_operation_id')
    print('manifest_owner disk_owner_operation_id=%s store_owner_matches=%s'
          % (v(disk_owner, 'id'), 'root_store' if owner == '-' else yn(disk_owner == owner)))
    if manifest.get('checkpoint_id') != checkpoint:
        return 'manifest_checkpoint_mismatch'
    if owner != '-' and disk_owner != owner:
        return 'manifest_owner_mismatch'
    if created is None or gen == 'invalid' or gen == 'none':
        return 'manifest_source_invalid'
    if not provenance_complete:
        return 'provenance_incomplete'
    if any('capture_error' in r or 'accepted_error' in r for r in rows):
        return 'provenance_unreadable_record'
    found = [r for r in accepted if r['generation'] == gen and r['lane_hash'] == gen and r['completed'] is not None
             and r['completed'] <= created and r['accepted'] <= created + 5]
    print('source_candidates=%d' % len(found))
    if found:
        s = max(found, key=lambda r: (r['completed'], r['id']))
        print('source_challenge_id=%s source_provenance_sha256=%s completed_at=%s accepted_at=%s lane_helper=%s'
              % (s['id'], s['provenance'], s['completed_at'], s['accepted_at'], s['lane_helper']))
        print('source_preflight=%s' % s['lane_preflight'])
    else:
        print('source_challenge_id=none')
        print('source_preflight=none')
    return None


if checkpoint != '-' and ws is not None:
    why = select_source()
    if why:
        print('source_selection=refused %s' % why)
        REFUSED.append('source_' + why)
elif checkpoint != '-':
    REFUSED.append('source_workspace_invalid')
if REFUSED:
    print('files_refused=%s' % ','.join(REFUSED))
    sys.exit(3)
PY
files_rc=${PIPESTATUS[0]}
node=$(python3 -I -c 'import json,os,re,stat,sys
n=None
try:
    fd=os.open(sys.argv[1],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        st=os.fstat(fd)
        if stat.S_ISREG(st.st_mode) and 0<st.st_size<=1<<20:
            raw=b""
            while len(raw)<=1<<20:
                c=os.read(fd,(1<<20)+1-len(raw))
                if not c:
                    break
                raw+=c
            d=json.loads(raw.decode("utf-8")) if len(raw)<=1<<20 else None
            n=d.get("node_id") if isinstance(d,dict) else None
    finally:
        os.close(fd)
except Exception:
    n=None
print(n if isinstance(n,str) and re.fullmatch("[0-9a-f]{32}",n) else "")' "$S/identity.json" 2>/dev/null)
echo ===CP
if [ -z "$node" ]; then
  echo "cp_rows=skipped (node_id unreadable)"
else
runuser -u postgres -- psql -XAq -F ' ' -v ON_ERROR_STOP=1 -v node="$node" -d "$db" <<'SQL' 2>&1 | cut -c1-400 | awk 'NR<=120{print} END{if(NR>120)print "rows_truncated="NR-120}'
\pset footer off
BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL statement_timeout = '15s';
SET LOCAL lock_timeout = '1s';
SET LOCAL TIME ZONE 'UTC';
\echo ===NODE
SELECT v.id AS node, v.state AS inventory_state, n.state AS stored_state, v.readiness_scope, v.linux_smoke_current, v.artifact_policy_approved, n.qualification_epoch, n.qualification_id, n.qualification_valid_until, n.reported_generation, n.last_heartbeat_at, n.revoked_at FROM node_inventory v JOIN nodes n ON n.id = v.id WHERE v.id = :'node';
\echo ===QUALIFICATIONS
SELECT q.id AS challenge, q.epoch, q.generation_sha256, q.issued_at, q.expires_at, q.accepted_at, q.valid_until, q.retired_at, q.id = n.qualification_id AS current FROM node_qualifications q JOIN nodes n ON n.id = q.node_id WHERE q.node_id = :'node' ORDER BY q.issued_at DESC LIMIT 40;
\echo ===PENDING
SELECT q.id AS challenge, q.epoch, q.issued_at, q.expires_at, now() AS observed_at FROM node_qualifications q WHERE q.node_id = :'node' AND q.accepted_at IS NULL AND q.retired_at IS NULL AND q.expires_at > now() ORDER BY q.issued_at LIMIT 8;
COMMIT;
SQL
echo "rows_rc=${PIPESTATUS[0]}"
fi
date -u +%FT%TZ
if [ "$files_rc" != 0 ] || [ -z "$node" ]; then
  why=
  [ "$files_rc" = 0 ] || why="files_exit=$files_rc"
  [ -n "$node" ] || why="${why:+$why }node_id=unreadable"
  echo "observation=refused $why"
  exit 3
fi
