# lab02 QGA payload (read-only): one checkpoint's protected ownership record and
# manifest for the M5 installed transition
# (docs/runbooks/m5-lab02-installed-transition.md, F.1, F.3, F.4 and I.2).
# Prepend:
#   CHECKPOINT=<32 hex>   the checkpoint ID from E.4
# Optional:
#   OWNER=<32 hex>   the fleet owner (the machine's owner operation ID, the name of
#        its <workspace>/fleet/<OWNER> directory). Without it the payload uses the
#        one store that holds this checkpoint (its ownership record or manifest
#        directory) among <workspace>/fleet/<owner>/checkpoint-artifacts and the
#        unowned <workspace>/checkpoint-artifacts, and prints none or every
#        candidate (and nothing else) when there is not exactly one.
#
# The workspace is the root workspace of the installed smoke profile
# (/etc/agents-cloud-services/smoke-profile.json `workspace`). The installed helper
# runs the persistent fleet (internal/localhelper/server.go), whose manager for a
# machine works in <workspace>/fleet/<owner> (internal/hostruntime/fleet.go
# PersistentFleet.manager): its checkpoint store, persistent-checkpoints and
# persistent-ownership are there, not in the root workspace. <store> below is
# that owner's checkpoint-artifacts. It prints:
# - <store>/<CHECKPOINT>.ownership.json: owner, mode,
#   links and size; the version, revision, phase, resume operation, runtime and
#   resume-exit presence and each retired attempt (version 2), or the transition
#   proof's IDs (version 3); the file's SHA-256 and its typed digest (the helper's
#   OwnershipSHA256 for versions 1 and 2, TransitionOwnership.SHA256 for version 3,
#   both over the canonical bytes without the trailing newline); and the record
#   itself as one `ownership_json=` line, exactly as stored (without the trailing
#   newline), which is what F.4's `expected_ownership` copies. The record is printed
#   only if every key is a lowercase name and every value is a number, boolean,
#   null or a string of a fixed identifier, digest, boot-ID, time or phase form
#   (it holds IDs, digests, PIDs, start ticks, cgroup inodes, phases and times);
#   otherwise `ownership_json=withheld`;
# - <store>/<CHECKPOINT>/manifest.json: its SHA-256 (the
#   manifest digest for a canonical manifest), whether it equals the ownership's
#   manifest_sha256, and its source, compatibility boot, resources and artifact
#   sizes;
# - every entry one level below each directory of the owner workspace and of the
#   root workspace (which holds the fleet routing records) whose name starts with
#   the checkpoint ID, the owner or an operation or transition ID that the
#   ownership or manifest names: directory, name, kind, owner, mode and size,
#   never contents. This shows the resume intent and any prepared or
#   launched journal of an attempt (F.3: none may exist).
# It never prints a receipt, command or journal body. Output is bounded. It writes
# nothing.
set -u
refuse() { echo "refused: $*"; exit 2; }
[[ ${CHECKPOINT-} =~ ^[0-9a-f]{32}$ ]] || refuse 'CHECKPOINT must be prepended as 32 lowercase hex'
if [ -n "${OWNER+set}" ]; then
  [[ $OWNER =~ ^[0-9a-f]{32}$ ]] || refuse 'OWNER must be prepended as 32 lowercase hex'
fi
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
date -u +%FT%TZ
echo "boot_id=$(cat /proc/sys/kernel/random/boot_id)"
echo "checkpoint=$CHECKPOINT"
python3 -I - /etc/agents-cloud-services/smoke-profile.json "$CHECKPOINT" "$(cat /proc/sys/kernel/random/boot_id)" "${OWNER:--}" <<'PY' 2>&1 | cut -c1-66000 | awk 'NR<=200{print} END{if(NR>200)print "output_truncated="NR-200}'
import hashlib, json, os, re, stat, sys
profile_path, checkpoint, boot, owner_id = sys.argv[1:5]
P = {
    'id': re.compile(r'[0-9a-f]{32}'), 'hex': re.compile(r'[0-9a-f]{64}'),
    'time': re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})'),
    'word': re.compile(r'[a-z][a-z0-9_]{0,39}'), 'path': re.compile(r'/[A-Za-z0-9._/-]{0,254}'),
    'boot': re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'),
    'policy': re.compile(r'[A-Za-z0-9][A-Za-z0-9._:-]{0,127}'),
}
LEAF = [P['id'], P['hex'], P['time'], P['word'], P['boot']]
KEY = re.compile(r'[a-z][a-z0-9_]{0,63}')


def v(value, kind):
    if value is None:
        return 'none'
    if kind == 'int':
        return str(value) if type(value) is int and -2**63 <= value < 2**63 else 'invalid'
    return value if isinstance(value, str) and P[kind].fullmatch(value) else 'invalid'


def read(path, limit):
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


def reason(e):
    return e.args[0] if isinstance(e, ValueError) and e.args and P['word'].fullmatch(str(e.args[0])) else type(e).__name__


def meta(st):
    return 'uid=%d mode=%o nlink=%d size=%d' % (st.st_uid, stat.S_IMODE(st.st_mode), st.st_nlink, st.st_size)


def printable(doc, depth=0):
    """Only lowercase keys and fixed-form leaves; the record is printed verbatim only then."""
    if depth > 12:
        return False
    if isinstance(doc, dict):
        return all(isinstance(k, str) and KEY.fullmatch(k) and printable(x, depth + 1) for k, x in doc.items())
    if isinstance(doc, list):
        return len(doc) <= 64 and all(printable(x, depth + 1) for x in doc)
    if doc is None or isinstance(doc, bool):
        return True
    if type(doc) is int:
        return -2**63 <= doc < 2**63
    return isinstance(doc, str) and any(p.fullmatch(doc) for p in LEAF)


def ids(doc, out, depth=0):
    """Operation, transition and checkpoint IDs named anywhere in a record."""
    if depth > 12 or len(out) >= 32:
        return
    if isinstance(doc, dict):
        for k, x in doc.items():
            if isinstance(x, str) and P['id'].fullmatch(x) and (k.endswith('operation_id') or k in ('transition_id', 'checkpoint_id')):
                out.add(x)
            ids(x, out, depth + 1)
    elif isinstance(doc, list):
        for x in doc:
            ids(x, out, depth + 1)


g = lambda d, *ks: d if not ks else (g(d.get(ks[0]), *ks[1:]) if isinstance(d, dict) else None)
yn = lambda b: 'yes' if b else 'no'
try:
    _, raw = read(profile_path, 1 << 20)
    ws = json.loads(raw.decode('utf-8')).get('workspace')
except Exception as e:
    print('smoke_profile=unreadable %s' % reason(e))
    sys.exit(0)
if not (isinstance(ws, str) and P['path'].fullmatch(ws) and os.path.normpath(ws) == ws and '/..' not in ws and ws != '/'):
    print('workspace=invalid')
    sys.exit(0)
print('workspace=%s' % ws)


def holds(base):
    """Whether <base>/checkpoint-artifacts has this checkpoint's record or manifest directory."""
    for name in (checkpoint + '.ownership.json', checkpoint):
        try:
            os.lstat(os.path.join(base, 'checkpoint-artifacts', name))
            return True
        except OSError:
            pass
    return False


# --- which store: the fleet owner's (prepended or the one holding it) or the unowned root store
if owner_id != '-':
    print('owner=%s source=prepended' % owner_id)
    base = os.path.join(ws, 'fleet', owner_id)
else:
    candidates = ['root'] if holds(ws) else []
    try:
        owners = sorted(os.listdir(os.path.join(ws, 'fleet')))
    except FileNotFoundError:
        owners = []
    except OSError as e:
        print('fleet=unreadable %s' % type(e).__name__)
        owners = []
    for o in owners[:2048]:
        try:
            owned = P['id'].fullmatch(o) and stat.S_ISDIR(os.lstat(os.path.join(ws, 'fleet', o)).st_mode) and holds(os.path.join(ws, 'fleet', o))
        except OSError:
            owned = False
        if owned:
            candidates.append(o)
    if len(candidates) != 1:
        print('owner=%s candidates=%s' % ('none' if not candidates else 'ambiguous', ','.join(candidates[:16]) or 'none'))
        sys.exit(0)
    owner_id = '-' if candidates[0] == 'root' else candidates[0]
    print('owner=%s source=discovered' % ('none layout=root' if owner_id == '-' else owner_id))
    base = ws if owner_id == '-' else os.path.join(ws, 'fleet', owner_id)
store = os.path.join(base, 'checkpoint-artifacts')
named = {checkpoint} | ({owner_id} if owner_id != '-' else set())

# --- ownership
owner = None
try:
    st, raw = read(os.path.join(store, checkpoint + '.ownership.json'), 65536)
    body = raw[:-1] if raw.endswith(b'\n') else raw
    owner = json.loads(body.decode('utf-8'))
    if not isinstance(owner, dict):
        raise ValueError('not_an_object')
    canonical = json.dumps(owner, separators=(',', ':'), ensure_ascii=False).encode('utf-8') == body
    version = owner.get('version')
    domain = b'agents-cloud/checkpoint-transition-ownership/v3' if version == 3 else b'agents-cloud/checkpoint-prior-ownership/v1'
    print('ownership %s trailing_newline=%s canonical=%s file_sha256=%s' % (meta(st), yn(raw.endswith(b'\n')), yn(canonical), hashlib.sha256(raw).hexdigest()))
    print('ownership_typed_sha256=%s domain=%s' % (hashlib.sha256(domain + b'\x00' + body).hexdigest(), domain.decode()))
    print('ownership version=%s revision=%s phase=%s checkpoint_matches=%s manifest_sha256=%s' % (v(version, 'int'), v(owner.get('revision'), 'int'),
          v(owner.get('phase'), 'word'), yn(owner.get('checkpoint_id') == checkpoint), v(owner.get('manifest_sha256'), 'hex')))
    resume = owner.get('resume')
    print('ownership resume=%s resume_machine_generation=%s runtime=%s resume_exit=%s source_exit=%s' % (
          v(g(resume, 'operation_id'), 'id') if isinstance(resume, dict) else 'absent', v(g(resume, 'machine_generation'), 'int'),
          'present' if owner.get('runtime') is not None else 'absent', 'present' if owner.get('resume_exit') is not None else 'absent',
          'present' if owner.get('source_exit') is not None else 'absent'))
    attempts = owner.get('retired_attempts') if version != 3 else g(owner, 'prior_ownership', 'retired_attempts')
    attempts = attempts if isinstance(attempts, list) else []
    print('retired_attempts=%d' % len(attempts))
    for i, a in enumerate(attempts[:16]):
        print('retired_attempt index=%d resume_operation=%s machine_generation=%s retained_disk_mib=%s retired_at=%s'
              % (i, v(g(a, 'resume', 'operation_id'), 'id'), v(g(a, 'resume', 'machine_generation'), 'int'),
                 v(g(a, 'retained_disk_mib'), 'int'), v(g(a, 'retired_at'), 'time')))
    if version == 3:
        t = owner.get('transition') if isinstance(owner.get('transition'), dict) else {}
        print('transition id=%s operation=%s policy_sha256=%s evidence_sha256=%s target_generation=%s prior_phase=%s prior_revision=%s'
              % (v(t.get('transition_id'), 'id'), v(t.get('operation_id'), 'id'), v(t.get('policy_sha256'), 'hex'), v(t.get('evidence_sha256'), 'hex'),
                 v(t.get('target_node_generation_sha256'), 'hex'), v(g(owner, 'prior_ownership', 'phase'), 'word'), v(t.get('prior_revision'), 'int')))
        print('transition unlaunched_retirement=%s ambiguous_retirement=%s prior_disposals=%d transition_disposal=%s' % (
              'present' if owner.get('unlaunched_retirement') is not None else 'absent', 'present' if owner.get('ambiguous_retirement') is not None else 'absent',
              len(owner['prior_disposals']) if isinstance(owner.get('prior_disposals'), list) else 0, 'present' if owner.get('transition_disposal') is not None else 'absent'))
    if printable(owner) and len(body) <= 65536:
        print('ownership_json=' + body.decode('utf-8'))
    else:
        print('ownership_json=withheld (a key or value outside the fixed forms)')
    ids(owner, named)
except FileNotFoundError:
    print('ownership=absent')
except Exception as e:
    print('ownership=unreadable %s' % reason(e))

# --- manifest
try:
    st, raw = read(os.path.join(store, checkpoint, 'manifest.json'), 65536)
    m = json.loads(raw.decode('utf-8'))
    if not isinstance(m, dict):
        raise ValueError('not_an_object')
    digest = hashlib.sha256(raw).hexdigest()
    canonical = json.dumps(m, separators=(',', ':'), ensure_ascii=False).encode('utf-8') == raw
    print('manifest %s canonical=%s sha256=%s matches_ownership=%s checkpoint_matches=%s' % (meta(st), yn(canonical), digest,
          yn(owner is not None and owner.get('manifest_sha256') == digest), yn(m.get('checkpoint_id') == checkpoint)))
    s = m.get('source') if isinstance(m.get('source'), dict) else {}
    print('manifest_source machine=%s project=%s node=%s generation=%s assignment=%s start_operation=%s suspend_operation=%s disk_owner_operation=%s'
          % tuple(v(s.get(k), 'int' if k == 'generation' else 'id') for k in ('machine_id', 'project_id', 'node_id', 'generation', 'assignment_id',
                                                                          'start_operation_id', 'suspend_operation_id', 'disk_owner_operation_id')))
    print('manifest_source node_generation=%s helper_profile_sha256=%s artifact_policy=%s network_mode=%s'
          % (v(s.get('node_generation_sha256'), 'hex'), v(s.get('profile_sha256'), 'hex'), v(s.get('artifact_policy_id'), 'policy'), v(s.get('network_mode'), 'word')))
    hb = g(m, 'compatibility', 'host_boot_id')
    print('manifest created_at=%s host_boot_id=%s host_boot_is_current=%s kind=%s' % (v(m.get('created_at'), 'time'), v(hb, 'boot'), yn(hb == boot), v(m.get('kind'), 'word')))
    res = m.get('resources') if isinstance(m.get('resources'), dict) else {}
    print('manifest_resources %s' % ' '.join('%s=%s' % (k, v(res.get(k), 'int')) for k in ('vcpus', 'memory_mib', 'overhead_mib', 'disk_mib', 'snapshot_mib')))
    print('manifest_artifact_bytes %s' % ' '.join('%s=%s' % (k, v(g(m, 'artifacts', k, 'bytes'), 'int')) for k in ('root', 'data', 'memory', 'state')))
    ids({'source': s}, named)
except FileNotFoundError:
    print('manifest=absent')
except Exception as e:
    print('manifest=unreadable %s' % reason(e))

# --- workspace entries named by these IDs (names and metadata only): the owner
# workspace's directories, then the root workspace's (fleet routing records)
named = sorted(named)[:32]
print('named_ids=%s' % ','.join(named))
lines, scanned = 0, 0
tops = []
for label, root in ([('', ws)] if base == ws else [('fleet/%s/' % owner_id, base), ('', ws)]):
    try:
        tops += [(label + top, os.path.join(root, top)) for top in sorted(os.listdir(root))[:96]]
    except OSError as e:
        print('workspace=unreadable %s%s' % (label, type(e).__name__))
for top, d in tops:
    try:
        if not re.fullmatch(r'(fleet/[0-9a-f]{32}/)?[a-z0-9][a-z0-9-]{0,63}', top) or not stat.S_ISDIR(os.lstat(d).st_mode):
            continue
        names = os.listdir(d)
    except OSError:
        print('entry_dir=%s unreadable' % top)
        continue
    scanned += 1
    for name in sorted(names[:8192]):
        if name[:32] not in named or (len(name) > 32 and name[32] != '.'):
            continue
        lines += 1
        if lines > 80:
            continue
        try:
            st = os.lstat(os.path.join(d, name))
            kind = 'dir' if stat.S_ISDIR(st.st_mode) else 'file' if stat.S_ISREG(st.st_mode) else 'link' if stat.S_ISLNK(st.st_mode) else 'other'
            shown = name if re.fullmatch(r'[0-9a-f]{32}(\.[a-z0-9-]{1,48}){0,3}', name) else name[:32] + '.<unprintable>'
            print('entry dir=%s name=%s kind=%s %s' % (top, shown, kind, meta(st)))
        except OSError as e:
            print('entry dir=%s name=%s unreadable %s' % (top, name[:32], type(e).__name__))
print('entries=%d shown=%d directories_scanned=%d' % (lines, min(lines, 80), scanned))
PY
date -u +%FT%TZ
