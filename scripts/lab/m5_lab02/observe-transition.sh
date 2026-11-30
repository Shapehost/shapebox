# lab02 QGA payload (read-only): what a transition launch that refused in its
# spawn guard left behind on lab02, for M-D.1 before the revoke (the W5‴ I.5
# stop; docs/runbooks/m5-lab02-installed-transition.md, "M-D: abandon teardown
# of the W5‴-stuck installation"; diagnosis docs/reports/m5-w5ppp-i5-diagnosis-
# 2026-11-30.md §2.4 items 1-3). r4's plan binds the same objects, but only
# after M5-H7; this lets the operator stop before the revoke.
# Prepend:
#   OWNER=<32 hex>       the fleet owner (the machine's source operation)
#   CHECKPOINT=<32 hex>  the checkpoint
#   OPERATION=<32 hex>   the transition's operation (TRANSITION_OP; not OWNER)
# Optional:
#   DB=ac_m3_<12 hex> | ac_m5_<12 hex>   the product database (the cp-prepare
#        receipt's database.name), as in observe-holds.sh. Without DB the host must
#        hold exactly one ac_m3_/ac_m5_ database; with DB that database must exist.
#
# Paths, all from REV_S4 1931f0d5 (release A4/B4). The workspace is the G3 one,
# /var/lib/agents-cloud/m5-desktop-runtime/workspace, and must equal the
# installed smoke profile's `workspace`, as in observe-suspend.sh. W is
# <workspace>/fleet/<OWNER> (fleet.go). It prints names, sizes, modes, owners,
# SHA-256 digests and the named identity fields below, never other contents:
# - fleet entries=<name,…>: the direct entries of <workspace>/fleet (32-hex
#   names, with `.json`, else <unprintable>);
# - route present= size= mode= uid= sha256=: <workspace>/fleet/<OPERATION>.json
#   (checkpoint_transition_launch_linux.go writeExclusive(f.dir, …));
# - ownership_records entries=<name:size,…>: W/persistent-ownership;
# - prepared present= size= mode= uid= sha256= operation_matches= boot_id=
#   prepared_at_utc= helper_pid= helper_start_ticks= cgroup_device= cgroup_inode=
#   namespace_device= namespace_inode= network_claim_sha256=, from
#   W/persistent-ownership/<OPERATION>.prepared.json (persistent_ownership_linux.go
#   prepareOwnership; PersistentOwnership in persistent_ownership.go): only these
#   identity fields are parsed and printed;
# - launched present=: W/persistent-ownership/<OPERATION>.launched.json, lstat only;
# - transition_records entries=<name:size:sha256,…>: every entry of
#   W/persistent-checkpoints whose name contains OPERATION
#   (checkpoint_transition_launch_linux.go: .transition-execution.json,
#   .transition-resume-intent.json; .transition-resumed.json would be a launch);
# - request present= size= sha256= version= manifest_sha256= stage_operation_matches=
#   stage_claim_sha256= claim_matches_prepared=: W/checkpoint-network/<OPERATION>.request.json
#   (checkpoint_network_linux.go prepareCheckpointNetwork; checkpointNetworkIntent
#   in checkpoint_network_journal.go); only those fields are parsed;
#   network_records entries=: every entry of W/checkpoint-network naming OPERATION;
# - target_work present= entries=<name:kind:size,…>: W/persistent-disks/<OPERATION>
#   and, below jails/firecracker/<OPERATION>/root, every entry (names and sizes
#   only, never contents; specials print their kind);
# - pool records=<suffix:size:sha256,…> slot= host_ifindex= inner_ifindex=
#   tap_ifindex= namespace_device= namespace_inode= other_unreleased=: the
#   workspace's persistent-network/<OPERATION>.* records (network_pool_linux.go
#   writePool) and the identity fields of its staged record (poolClaim); the
#   count of other allocations without a released record;
# - netns name= present= device= inode= matches_prepared= matches_staged=
#   other_managed=: /run/netns/ac-persistent-<OPERATION> (stat) and the other
#   ac- names there;
# - host_link name= present= ifindex= operstate= up= alias_matches= matches_staged=:
#   /sys/class/net/acpo<OPERATION[:10]>/{ifindex,operstate,flags,ifalias};
# - nft_table name= present= other_pool_tables=: `nft -j list tables` (table
#   names and families only; no rule is read);
# - runtime_cgroup present= inode= procs= children= matches_prepared=:
#   /sys/fs/cgroup/system.slice/agents-cloud-helper.service/persistent/<OPERATION>;
# - command_receipt database= present= assignment= node= machine= command_sha256=
#   received_at=: the node's receipt of the transition command, the one
#   machine_command_receipts row whose primary key is OPERATION (migrations/0010;
#   inserted by checkpoint_transition_delivery.go when the node takes the command),
#   which r4's abandon snapshot binds. One SELECT in one REPEATABLE READ READ ONLY
#   transaction as the postgres OS user (peer authentication, no password or URL),
#   OPERATION only as a psql variable; only the three IDs, the digest and the time
#   are selected, and a reply of any other form prints present=unreadable.
# Expected on the W5‴ evidence and the diagnosis: route 575 B, prepared 975 B,
# launched present=no, the two transition records, the request present with
# claim_matches_prepared=yes, the pool records intent and staged only,
# other_unreleased=0, the netns, link (DOWN, alias yes) and table present and
# matching, other_managed=0, other_pool_tables=0, the cgroup inode 24035 with
# procs=0 children=0 and matches_prepared=yes, and the receipt present with
# assignment fdb0cbae…, the node, the machine and command e776c0d9….
#
# Directories are opened without following a symlink, each relative to its
# verified parent; the helper's own directories must be root-owned and not
# group- or other-writable, its records root-owned 0600 regular files of at
# most 65536 bytes (journal.go). A missing path prints present=no: an answer.
# Exit: 2 refused before anything was read (one `refused:` line; also when the
# database cannot be selected, as in observe-holds.sh); 3 observed but
# fail-closed (an unsafe path, a workspace that is not the G3 one, an
# unreadable record or receipt reply); the last line is then
# `observation=refused …`. 0 otherwise. Output is bounded. It opens no socket
# but psql's local PostgreSQL one, enters no namespace, changes nothing and
# writes nothing.
set -u
refuse() { echo "refused: $*"; exit 2; }
[[ ${OWNER-} =~ ^[0-9a-f]{32}$ ]] || refuse 'OWNER must be prepended as 32 lowercase hex'
[[ ${CHECKPOINT-} =~ ^[0-9a-f]{32}$ ]] || refuse 'CHECKPOINT must be prepended as 32 lowercase hex'
[[ ${OPERATION-} =~ ^[0-9a-f]{32}$ ]] || refuse 'OPERATION must be prepended as 32 lowercase hex'
[ "$OPERATION" != "$OWNER" ] || refuse 'OPERATION must be prepended as an operation other than OWNER'
if [ -n "${DB+set}" ]; then
  [[ $DB =~ ^ac_m[35]_[0-9a-f]{12}$ ]] || refuse 'DB must be prepended as ac_m3_ or ac_m5_ and 12 lowercase hex'
fi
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
echo "owner=$OWNER checkpoint=$CHECKPOINT operation=$OPERATION"
tables=$(nft -j list tables 2>/dev/null | head -c 262144) || tables=unreadable
python3 -I -B - /etc/agents-cloud-services/smoke-profile.json "$OWNER" "$CHECKPOINT" "$OPERATION" "$tables" <<'PY' 2>&1 | cut -c1-900 | awk 'NR<=64{print} END{if(NR>64)print "output_truncated="NR-64}'
import hashlib, json, os, re, stat, sys
profile_path, owner, checkpoint, op, tables = sys.argv[1:6]
G3_WORKSPACE = '/var/lib/agents-cloud/m5-desktop-runtime/workspace'
NETNS = '/run/netns/'
SYSNET = '/sys/class/net/'
CGROUP = '/sys/fs/cgroup/system.slice/agents-cloud-helper.service/persistent/'
ROOT_UID = 0
JOURNAL_LIMIT = 65536
DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
ID = re.compile(r'[0-9a-f]{32}')
HEX = re.compile(r'[0-9a-f]{64}')
TIME = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})')
ENTRY = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,95}')
REFUSED = []
yn = lambda b: 'yes' if b else 'no'
LINK, TABLE, NS = 'acpo' + op[:10], 'acpn_' + op[:12], 'ac-persistent-' + op


class Unsafe(Exception):
    pass


def protected(st):
    return st.st_uid == ROOT_UID and not st.st_mode & 0o022


def opendir(parent, name, root_owned=True):
    try:
        st = os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(st.st_mode):
        raise Unsafe('symlink')
    if not stat.S_ISDIR(st.st_mode):
        raise Unsafe('not_a_directory')
    if root_owned and not protected(st):
        raise Unsafe('owner_or_mode')
    fd = os.open(name, DIR, dir_fd=parent)
    now = os.fstat(fd)
    if (now.st_dev, now.st_ino) != (st.st_dev, st.st_ino):
        os.close(fd)
        raise Unsafe('replaced')
    return fd


def walk(parent, names, root_owned=True):
    fd = parent
    for name in names:
        try:
            nxt = opendir(fd, name, root_owned)
        finally:
            if fd != parent:
                os.close(fd)
        if nxt is None:
            return None
        fd = nxt
    return fd


def close(fd):
    if fd is not None:
        os.close(fd)


def entry(parent, name):
    try:
        return os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return None


def printable(name):
    return name if ENTRY.fullmatch(name) else '<unprintable>'


def record(parent, name):
    """(stat, bytes) of a helper journal record (root 0600, <= 64 KiB), None when absent; Unsafe otherwise."""
    st = entry(parent, name)
    if st is None:
        return None, None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise Unsafe('not_a_regular_file')
    if st.st_uid != ROOT_UID or stat.S_IMODE(st.st_mode) != 0o600 or st.st_size > JOURNAL_LIMIT:
        raise Unsafe('owner_mode_or_size')
    fd = os.open(name, FILE, dir_fd=parent)
    try:
        now = os.fstat(fd)
        if (now.st_dev, now.st_ino) != (st.st_dev, st.st_ino):
            raise Unsafe('replaced')
        raw = os.read(fd, JOURNAL_LIMIT + 1)
    finally:
        os.close(fd)
    if len(raw) != st.st_size:
        raise Unsafe('changed_while_reading')
    return st, raw


def meta(st, raw):
    return 'size=%d mode=%o uid=%d sha256=%s' % (st.st_size, stat.S_IMODE(st.st_mode), st.st_uid, hashlib.sha256(raw).hexdigest())


def fail(line, what, e):
    why = e.args[0] if isinstance(e, Unsafe) else type(e).__name__
    print('%s present=unsafe reason=%s' % (line, why))
    REFUSED.append('%s_%s' % (what, why))


def num(v):
    return str(v) if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else 'invalid'


def ident(v):
    return v if isinstance(v, str) and (HEX.fullmatch(v) or ID.fullmatch(v)) else 'invalid'


def obj(d, key):
    v = d.get(key) if isinstance(d, dict) else None
    return v if isinstance(v, dict) else {}


def doc(raw):
    try:
        v = json.loads(raw.decode('utf-8'))
    except (ValueError, UnicodeDecodeError):
        raise Unsafe('not_json')
    if not isinstance(v, dict):
        raise Unsafe('not_an_object')
    return v


# --- the workspace: the G3 one, and the smoke profile's
try:
    fd = os.open(profile_path, FILE)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or not 0 < st.st_size <= 1 << 20:
            raise ValueError
        ws = json.loads(os.read(fd, (1 << 20) + 1).decode('utf-8')).get('workspace')
    finally:
        os.close(fd)
except Exception as e:
    print('smoke_profile=unreadable %s' % type(e).__name__)
    print('files_refused=smoke_profile')
    sys.exit(3)
if ws != G3_WORKSPACE:
    print('workspace=unexpected (not the G3 workspace)')
    print('files_refused=workspace')
    sys.exit(3)
print('workspace=%s' % ws)
WS = fleet = W = None
try:
    WS = walk(None, [ws])
    fleet = walk(WS, ['fleet']) if WS is not None else None
    W = walk(fleet, [owner]) if fleet is not None else None
except (Unsafe, OSError) as e:
    fail('owner_workspace', 'owner_workspace', e)

# --- the fleet and the transition's route
if fleet is not None:
    names = sorted(os.listdir(fleet))
    print('fleet entries=%s' % (','.join(n if re.fullmatch(r'[0-9a-f]{32}(\.json)?', n) else '<unprintable>' for n in names[:16]) or 'none'))
    try:
        st, raw = record(fleet, op + '.json')
        print('route present=no' if st is None else 'route present=yes %s' % meta(st, raw))
    except (Unsafe, OSError) as e:
        fail('route', 'route', e)
else:
    print('fleet entries=absent')

prepared = {}
if W is not None:
    # --- the ownership records and the prepared record (persistent_ownership_linux.go)
    own = None
    try:
        own = walk(W, ['persistent-ownership'])
        if own is None:
            print('ownership_records entries=absent')
        else:
            shown = []
            for n in sorted(os.listdir(own))[:16]:
                s = entry(own, n)
                shown.append('%s:%s' % (printable(n), s.st_size if s is not None and stat.S_ISREG(s.st_mode) else 'other'))
            print('ownership_records entries=%s' % (','.join(shown) or 'none'))
            st, raw = record(own, op + '.prepared.json')
            if st is None:
                print('prepared present=no')
            else:
                d = doc(raw)
                prepared = d
                h, cg, ns = obj(d, 'helper'), obj(d, 'cgroup'), obj(d, 'namespace')
                at = d.get('prepared_at_utc')
                boot = d.get('boot_id')
                print('prepared present=yes %s operation_matches=%s boot_id=%s prepared_at_utc=%s helper_pid=%s helper_start_ticks=%s cgroup_device=%s cgroup_inode=%s namespace_device=%s namespace_inode=%s network_claim_sha256=%s' % (
                    meta(st, raw), yn(d.get('operation_id') == op),
                    boot if isinstance(boot, str) and re.fullmatch(r'[0-9a-f-]{36}', boot) else 'invalid',
                    at if isinstance(at, str) and TIME.fullmatch(at) else 'invalid',
                    num(h.get('pid')), num(h.get('start_ticks')), num(cg.get('device')), num(cg.get('inode')),
                    num(ns.get('device')), num(ns.get('inode')), ident(d.get('network_claim_sha256'))))
            print('launched present=%s' % yn(entry(own, op + '.launched.json') is not None))
    except (Unsafe, OSError) as e:
        fail('prepared', 'prepared', e)
    finally:
        close(own)

    # --- the transition's checkpoint records (checkpoint_transition_launch_linux.go)
    jr = None
    try:
        jr = walk(W, ['persistent-checkpoints'])
        shown = []
        for n in sorted(os.listdir(jr) if jr is not None else []):
            if op not in n:
                continue
            st, raw = record(jr, n)
            shown.append('%s:%d:%s' % (printable(n), st.st_size, hashlib.sha256(raw).hexdigest()))
        print('transition_records entries=%s' % (','.join(shown[:16]) or 'none'))
    except (Unsafe, OSError) as e:
        fail('transition_records', 'transition_records', e)
    finally:
        close(jr)

    # --- the network rebind request (checkpoint_network_linux.go)
    nw = None
    try:
        nw = walk(W, ['checkpoint-network'])
        names = [n for n in sorted(os.listdir(nw)) if op in n] if nw is not None else []
        print('network_records entries=%s' % (','.join(printable(n) for n in names[:16]) or 'none'))
        st, raw = record(nw, op + '.request.json') if nw is not None else (None, None)
        if st is None:
            print('request present=no')
        else:
            d = doc(raw)
            stage = obj(d, 'stage')
            claim = ident(stage.get('claim_sha256'))
            print('request present=yes %s version=%s manifest_sha256=%s stage_operation_matches=%s stage_claim_sha256=%s claim_matches_prepared=%s' % (
                meta(st, raw), num(d.get('version')), ident(d.get('manifest_sha256')), yn(stage.get('operation_id') == op), claim,
                yn(claim != 'invalid' and claim == prepared.get('network_claim_sha256'))))
    except (Unsafe, OSError) as e:
        fail('request', 'request', e)
    finally:
        close(nw)

    # --- the transition's work directory (checkpoint_backend_linux.go copyCheckpointPayloadAndBoot)
    work = jail = None
    try:
        work = walk(W, ['persistent-disks', op])
        if work is None:
            print('target_work present=no')
        else:
            top = []
            for n in sorted(os.listdir(work))[:16]:
                s = entry(work, n)
                top.append('%s:%s' % (printable(n), 'dir' if stat.S_ISDIR(s.st_mode) else s.st_size if stat.S_ISREG(s.st_mode) else 'other'))
            # Below the work directory the jail is the runtime's: directories only, no symlink.
            jail = walk(work, ['jails', 'firecracker', op, 'root'], root_owned=False)
            inner = []
            for n in sorted(os.listdir(jail))[:32] if jail is not None else []:
                s = entry(jail, n)
                kind = s.st_size if stat.S_ISREG(s.st_mode) else 'dir' if stat.S_ISDIR(s.st_mode) else 'link' if stat.S_ISLNK(s.st_mode) \
                    else 'sock' if stat.S_ISSOCK(s.st_mode) else 'device' if stat.S_ISCHR(s.st_mode) or stat.S_ISBLK(s.st_mode) else 'other'
                inner.append('%s:%s' % (printable(n), kind))
            print('target_work present=yes entries=%s jail_entries=%s' % (','.join(top) or 'none', ','.join(inner) or ('none' if jail is not None else 'absent')))
    except (Unsafe, OSError) as e:
        fail('target_work', 'target_work', e)
    finally:
        close(jail)
        close(work)

# --- the workspace's pool records (network_pool_linux.go readPoolRecords)
staged = {}
pool = None
try:
    pool = walk(WS, ['persistent-network']) if WS is not None else None
    names = sorted(os.listdir(pool)) if pool is not None else []
    mine, ids, released = [], set(), set()
    for n in names:
        m = re.fullmatch(r'([0-9a-f]{32})(\.intent|\.staged|\.activation-intent|\.active|\.released)\.json', n)
        if not m:
            raise Unsafe('unexpected_pool_entry')
        ids.add(m.group(1))
        if m.group(2) == '.released':
            released.add(m.group(1))
        if m.group(1) == op:
            st, raw = record(pool, n)
            mine.append('%s:%d:%s' % (m.group(2)[1:], st.st_size, hashlib.sha256(raw).hexdigest()))
            if m.group(2) == '.staged':
                staged = doc(raw)
    print('pool records=%s slot=%s host_ifindex=%s inner_ifindex=%s tap_ifindex=%s namespace_device=%s namespace_inode=%s other_unreleased=%d' % (
        ','.join(mine) or 'none', num(staged.get('slot')), num(staged.get('host_ifindex')), num(staged.get('inner_ifindex')), num(staged.get('tap_ifindex')),
        num(staged.get('namespace_device')), num(staged.get('namespace_inode')), len(ids - released - {op})))
except (Unsafe, OSError) as e:
    fail('pool', 'pool', e)
finally:
    close(pool)
close(W)
close(fleet)
close(WS)

# --- the namespace (/run/netns), the host end (sysfs), the pool tables (nft) and the runtime cgroup
pns = obj(prepared, 'namespace')
try:
    others = [n for n in os.listdir(NETNS) if n.startswith('ac') and n != NS] if os.path.isdir(NETNS) else []
    try:
        st = os.stat(NETNS + NS)
    except FileNotFoundError:
        st = None
    if st is None:
        print('netns name=%s present=no other_managed=%d' % (NS, len(others)))
    else:
        print('netns name=%s present=yes device=%d inode=%d matches_prepared=%s matches_staged=%s other_managed=%d' % (
            NS, st.st_dev, st.st_ino, yn((pns.get('device'), pns.get('inode')) == (st.st_dev, st.st_ino)),
            yn((staged.get('namespace_device'), staged.get('namespace_inode')) == (st.st_dev, st.st_ino)), len(others)))
except OSError as e:
    fail('netns', 'netns', e)


def sysfs(name):
    fd = os.open(SYSNET + LINK + '/' + name, FILE)
    try:
        return os.read(fd, 512).decode('utf-8', 'replace').strip()
    finally:
        os.close(fd)


try:
    if not os.path.lexists(SYSNET + LINK):
        print('host_link name=%s present=no' % LINK)
    else:
        ifindex = sysfs('ifindex')
        flags = int(sysfs('flags'), 16)
        print('host_link name=%s present=yes ifindex=%s operstate=%s up=%s alias_matches=%s matches_staged=%s' % (
            LINK, ifindex if ifindex.isdigit() else 'invalid', re.sub(r'[^a-z]', '', sysfs('operstate'))[:16], yn(flags & 1),
            yn(sysfs('ifalias') == 'agents-cloud:' + op), yn(ifindex.isdigit() and int(ifindex) == staged.get('host_ifindex'))))
except (OSError, ValueError) as e:
    fail('host_link', 'host_link', e)

try:
    names = [(t.get('table') or {}) for t in json.loads(tables).get('nftables', []) if isinstance(t, dict) and isinstance(t.get('table'), dict)]
    pool_tables = [(t.get('family'), t.get('name')) for t in names if isinstance(t.get('name'), str) and t['name'].startswith('acpn_')]
    print('nft_table name=%s present=%s other_pool_tables=%d' % (TABLE, yn(('inet', TABLE) in pool_tables), len([t for t in pool_tables if t != ('inet', TABLE)])))
except (ValueError, AttributeError) as e:
    print('nft_table name=%s present=unreadable' % TABLE)
    REFUSED.append('nft_tables')

pcg = obj(prepared, 'cgroup')
try:
    st = os.stat(CGROUP + op, follow_symlinks=False)
    if not stat.S_ISDIR(st.st_mode):
        raise Unsafe('not_a_directory')
    fd = os.open(CGROUP + op + '/cgroup.procs', FILE)
    try:
        procs = len([l for l in os.read(fd, 65536).decode('utf-8', 'replace').split('\n') if l.strip()])
    finally:
        os.close(fd)
    children = len([n for n in os.listdir(CGROUP + op) if os.path.isdir(CGROUP + op + '/' + n) and not os.path.islink(CGROUP + op + '/' + n)])
    print('runtime_cgroup present=yes inode=%d procs=%d children=%d matches_prepared=%s' % (
        st.st_ino, procs, children, yn((pcg.get('device'), pcg.get('inode')) == (st.st_dev, st.st_ino))))
except FileNotFoundError:
    print('runtime_cgroup present=no')
except (Unsafe, OSError) as e:
    fail('runtime_cgroup', 'runtime_cgroup', e)
if REFUSED:
    print('files_refused=%s' % ','.join(REFUSED))
    sys.exit(3)
PY
files_rc=${PIPESTATUS[0]}
# The transition's command receipt (r4's abandon snapshot binds it): IDs, digest, time.
receipt_rows() {
  runuser -u postgres -- psql -XAtq -F ' ' -v ON_ERROR_STOP=1 -v op="$OPERATION" -d "$db" <<'SQL'
BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL statement_timeout = '15s';
SET LOCAL lock_timeout = '1s';
SET LOCAL TIME ZONE 'UTC';
SELECT r.assignment_id, r.node_id, r.machine_id, r.command_sha256, to_char(r.received_at, 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') FROM machine_command_receipts r WHERE r.operation_id = :'op';
COMMIT;
SQL
}
receipt_rc=0
receipt=$(receipt_rows 2>/dev/null) || receipt=unreadable
receipt_shape='^[0-9a-f]{32} [0-9a-f]{32} [0-9a-f]{32} [0-9a-f]{64} [0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z$'
if [ "$receipt" = unreadable ]; then
  echo "command_receipt database=$db present=unreadable"
  receipt_rc=3
elif [ -z "$receipt" ]; then
  echo "command_receipt database=$db present=no"
elif [[ $receipt =~ $receipt_shape ]]; then
  set -- $receipt
  echo "command_receipt database=$db present=yes assignment=$1 node=$2 machine=$3 command_sha256=$4 received_at=$5"
else
  echo "command_receipt database=$db present=unreadable"
  receipt_rc=3
fi
date -u +%FT%TZ
if [ "$files_rc" != 0 ] || [ "$receipt_rc" != 0 ]; then
  echo "observation=refused files_exit=$files_rc receipt_exit=$receipt_rc"
  exit 3
fi
