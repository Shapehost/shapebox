# lab02 QGA payload (read-only): the state a checkpoint suspend left behind on
# lab02, for the W3″ E.4 stop (docs/runbooks/m5-lab02-installed-transition.md,
# E.4; the diagnosis of draft PR #784: Firecracker's PUT /snapshot/create cut by
# the session client's 2 s per-call bound after Pause, so the guest stays paused
# with a retained suspend intent and no receipt).
# Prepend:
#   OWNER=<32 hex>        the fleet owner: the machine's source (first start)
#        operation ID, the name of <workspace>/fleet/<OWNER> and of its session
#   CHECKPOINT=<32 hex>   the checkpoint ID from E.4
#   SUSPEND_OP=<32 hex>   the suspend operation ID from E.4 (not OWNER)
#
# Paths, all from the source of REV_S3 3cadf7d1 (release A3). The workspace is the
# G3 installation's DATA/workspace, /var/lib/agents-cloud/m5-desktop-runtime/workspace
# (scripts/lab/m5_lab02_install.py:100,125,127), and must equal the installed smoke
# profile's `workspace` (/etc/agents-cloud-services/smoke-profile.json), as in
# observe-ownership.sh and observe-runtime.sh. The installed helper's persistent
# fleet runs the machine's manager in W=<workspace>/fleet/<OWNER>
# (internal/hostruntime/fleet.go:89,207). The session ID is the start operation
# (internal/hostruntime/persistent.go:195), which on a first start is OWNER.
# It prints, in this order:
# - suspend_intent present= size= mode= uid= checkpoint_matches= start_op_matches=
#   issued_at=, from W/persistent-checkpoints/<SUSPEND_OP>.suspend-intent.json
#   (persistent_checkpoint_manager.go:54,175; the SuspendCommand of
#   persistent_checkpoint.go:12-21, written by journal.go writeExclusive). Only
#   checkpoint_id, source.start_operation_id and issued_at are parsed; the first
#   two print only as yes/no against CHECKPOINT and OWNER, issued_at only in the
#   RFC 3339 form (else `invalid`), and no other field is printed;
# - suspend_receipt present=, for W/persistent-checkpoints/<SUSPEND_OP>.suspended.json
#   (persistent_checkpoint_manager.go:58): metadata only, never opened;
# - capture_dir present= entries=<name:size,…>, for W/checkpoint-captures/<CHECKPOINT>
#   (checkpoint_backend_linux.go:136-147): names and sizes of at most 16 entries
#   (`none` when empty), never contents;
# - jail_snapshot memory_bytes= state_bytes=, the sizes of
#   W/persistent-disks/<OWNER>/jails/firecracker/<OWNER>/root/checkpoint-<CHECKPOINT>-{memory,state}.bin
#   (persistent_linux.go:129,200-201; checkpoint_backend_linux.go:169-176), lstat
#   only (`absent` when missing). Nothing else in the jail is looked at: never
#   api.socket, vsock.sock or any other socket;
# - vmm_paused pid= vcpu_threads= utime_stime_delta=: the session's Firecracker,
#   found as observe-runtime.sh finds VMMs (/proc/<pid>/status Name), and only the
#   one in the session cgroup /system.slice/agents-cloud-helper.service/persistent/<OWNER>
#   (cgroup.go:3,6; persistent_linux.go:127,265,270) with `--id <OWNER>` in its
#   arguments (the jailer's, persistent_linux.go:256, which it passes on at exec);
#   then two reads 5 s apart of /proc/<pid>/task/*/stat for its `fc_vcpu N`
#   threads: their count and the sum of utime+stime ticks gained between the reads
#   (0 for a paused guest; threads_changed when the vCPU threads differ). After the
#   second read the PID must still be that Firecracker with the same start ticks,
#   else utime_stime_delta=pid_changed. pid=none or pid=ambiguous otherwise;
# - artifact_store ck_present= ownership_present=, for W/checkpoint-artifacts/<CHECKPOINT>
#   and <CHECKPOINT>.ownership.json (persistent_checkpoint_manager.go:166;
#   internal/checkpoint/store.go:392,397): lstat only.
# Expected after the #784 diagnosis: intent present, no receipt, capture directory
# present and empty, memory_bytes=536870912, utime_stime_delta=0, ck_present=no.
#
# Every directory on these paths is opened without following a symlink, relative
# to its verified parent. The workspace, fleet, W, persistent-checkpoints,
# checkpoint-captures and its <CHECKPOINT>, checkpoint-artifacts, persistent-disks
# and persistent-disks/<OWNER> must be root-owned directories that are not group-
# or other-writable (profile.go trusted; checkpointDirectory 0700); the intent and
# the receipt root-owned regular files of mode 0600 and at most 65536 bytes (the
# helper's own read rule, journal.go:153). A missing path prints present=no (or
# `absent`): that is an answer, not a failure.
#
# Exit: 2 refused before anything was read (one `refused:` line); 3 observed but
# fail-closed: the smoke profile's workspace is not the G3 one, or a path above is
# a symlink, not the expected kind, or has the wrong owner or mode (the line then
# says `present=unsafe reason=<why>`); the last line is then
# `observation=refused <reasons>`. 0 otherwise. Output is bounded. It opens no
# socket and writes nothing.
set -u
refuse() { echo "refused: $*"; exit 2; }
[[ ${OWNER-} =~ ^[0-9a-f]{32}$ ]] || refuse 'OWNER must be prepended as 32 lowercase hex'
[[ ${CHECKPOINT-} =~ ^[0-9a-f]{32}$ ]] || refuse 'CHECKPOINT must be prepended as 32 lowercase hex'
[[ ${SUSPEND_OP-} =~ ^[0-9a-f]{32}$ ]] || refuse 'SUSPEND_OP must be prepended as 32 lowercase hex'
[ "$SUSPEND_OP" != "$OWNER" ] || refuse 'SUSPEND_OP must be prepended as an operation other than OWNER'
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
date -u +%FT%TZ
echo "boot_id=$(cat /proc/sys/kernel/random/boot_id)"
echo "owner=$OWNER checkpoint=$CHECKPOINT suspend_op=$SUSPEND_OP"
python3 -I -B - /etc/agents-cloud-services/smoke-profile.json "$OWNER" "$CHECKPOINT" "$SUSPEND_OP" <<'PY' 2>&1 | cut -c1-700 | awk 'NR<=64{print} END{if(NR>64)print "output_truncated="NR-64}'
import json, os, re, stat, sys, time
profile_path, owner, checkpoint, suspend_op = sys.argv[1:5]
G3_WORKSPACE = '/var/lib/agents-cloud/m5-desktop-runtime/workspace'
PROC = '/proc/'
SESSION_CGROUP = '/system.slice/agents-cloud-helper.service/persistent/' + owner
ROOT_UID = 0
SAMPLE_SECONDS = 5
JOURNAL_LIMIT = 65536
DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
TIME = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})')
ENTRY = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}')
VCPU = re.compile(r'fc_vcpu ?[0-9]{1,3}')
REFUSED = []  # fail-closed reasons: exit 3
yn = lambda b: 'yes' if b else 'no'


class Unsafe(Exception):
    """A path that exists but is not what the helper itself would accept."""


def protected(st):
    return st.st_uid == ROOT_UID and not st.st_mode & 0o022


def opendir(parent, name, root_owned):
    """The directory `name` below fd `parent` (or absolute), or None when absent; never through a symlink."""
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
    """fd of parent/names[0]/…, or None when one is absent. Closes every intermediate fd."""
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


def entry(parent, name):
    """lstat of one name below fd `parent`, or None when absent."""
    try:
        return os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return None


def journal_meta(st):
    """Why a journal record fails the helper's read rule (journal.go:153), or None."""
    if stat.S_ISLNK(st.st_mode):
        return 'symlink'
    if not stat.S_ISREG(st.st_mode):
        return 'not_a_regular_file'
    if st.st_uid != ROOT_UID or stat.S_IMODE(st.st_mode) != 0o600:
        return 'owner_or_mode'
    if st.st_size > JOURNAL_LIMIT:
        return 'size_out_of_bounds'
    return None


def meta(st):
    return 'size=%d mode=%o uid=%d' % (st.st_size, stat.S_IMODE(st.st_mode), st.st_uid)


def refused(line, what, why):
    print('%s present=unsafe reason=%s' % (line, why))
    REFUSED.append('%s_%s' % (what, why))


def close(fd):
    if fd is not None:
        os.close(fd)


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
try:
    W = walk(None, [ws, 'fleet', owner])
except (Unsafe, OSError) as e:
    W = None
    print('owner_workspace present=unsafe reason=%s' % (e.args[0] if isinstance(e, Unsafe) else type(e).__name__))
    REFUSED.append('owner_workspace')
if W is None and not REFUSED:
    print('owner_workspace present=no')

# --- suspend intent and receipt (persistent_checkpoint_manager.go:54,58,175)
journal = None
try:
    journal = walk(W, ['persistent-checkpoints']) if W is not None else None
except (Unsafe, OSError) as e:
    refused('suspend_intent', 'persistent_checkpoints', e.args[0] if isinstance(e, Unsafe) else type(e).__name__)
    print('suspend_receipt present=unknown')
else:
    st = entry(journal, suspend_op + '.suspend-intent.json') if journal is not None else None
    why = journal_meta(st) if st is not None else None
    if st is None:
        print('suspend_intent present=no')
    elif why:
        print('suspend_intent present=unsafe reason=%s %s' % (why, meta(st)))
        REFUSED.append('suspend_intent_' + why)
    else:
        found = {'checkpoint': 'unreadable', 'start': 'unreadable', 'issued_at': 'unreadable'}
        try:
            fd = os.open(suspend_op + '.suspend-intent.json', FILE, dir_fd=journal)
            try:
                now = os.fstat(fd)
                if (now.st_dev, now.st_ino) != (st.st_dev, st.st_ino):
                    raise ValueError
                raw = os.read(fd, JOURNAL_LIMIT + 1)
            finally:
                os.close(fd)
            doc = json.loads(raw.decode('utf-8')) if 0 < len(raw) <= JOURNAL_LIMIT else None
            if isinstance(doc, dict):
                source = doc.get('source') if isinstance(doc.get('source'), dict) else {}
                at = doc.get('issued_at')
                found = {'checkpoint': yn(doc.get('checkpoint_id') == checkpoint), 'start': yn(source.get('start_operation_id') == owner),
                         'issued_at': at if isinstance(at, str) and TIME.fullmatch(at) else 'invalid'}
        except (OSError, ValueError):
            pass
        print('suspend_intent present=yes %s checkpoint_matches=%s start_op_matches=%s issued_at=%s'
              % (meta(st), found['checkpoint'], found['start'], found['issued_at']))
    st = entry(journal, suspend_op + '.suspended.json') if journal is not None else None
    why = journal_meta(st) if st is not None else None
    if why:
        refused('suspend_receipt', 'suspend_receipt', why)
    else:
        print('suspend_receipt present=%s' % yn(st is not None))
finally:
    close(journal)

# --- capture staging (checkpoint_backend_linux.go:136-147)
capture = None
try:
    capture = walk(W, ['checkpoint-captures', checkpoint]) if W is not None else None
    if capture is None:
        print('capture_dir present=no entries=none')
    else:
        names = sorted(os.listdir(capture))
        shown = []
        for name in names[:16]:
            st = entry(capture, name)
            kind = 'absent' if st is None else str(st.st_size) if stat.S_ISREG(st.st_mode) else 'dir' if stat.S_ISDIR(st.st_mode) \
                else 'link' if stat.S_ISLNK(st.st_mode) else 'other'
            shown.append('%s:%s' % (name if ENTRY.fullmatch(name) else '<unprintable>', kind))
        print('capture_dir present=yes entries=%s%s' % (','.join(shown) or 'none', ' more=%d' % (len(names) - 16) if len(names) > 16 else ''))
except (Unsafe, OSError) as e:
    refused('capture_dir', 'capture_dir', e.args[0] if isinstance(e, Unsafe) else type(e).__name__)
finally:
    close(capture)

# --- the jail's snapshot outputs (persistent_linux.go:129,200-201; checkpoint_backend_linux.go:169-176)
jail = disks = None
try:
    disks = walk(W, ['persistent-disks', owner]) if W is not None else None
    # Below persistent-disks/<OWNER> the jailer owns the tree: no symlink, directories only.
    jail = walk(disks, ['jails', 'firecracker', owner, 'root'], root_owned=False) if disks is not None else None
    sizes = []
    for kind in ('memory', 'state'):
        st = entry(jail, 'checkpoint-%s-%s.bin' % (checkpoint, kind)) if jail is not None else None
        if st is not None and not stat.S_ISREG(st.st_mode):
            REFUSED.append('jail_%s_not_a_regular_file' % kind)
        sizes.append('absent' if st is None else str(st.st_size) if stat.S_ISREG(st.st_mode) else 'unsafe')
    print('jail_snapshot memory_bytes=%s state_bytes=%s' % tuple(sizes))
except (Unsafe, OSError) as e:
    print('jail_snapshot memory_bytes=unsafe state_bytes=unsafe reason=%s' % (e.args[0] if isinstance(e, Unsafe) else type(e).__name__))
    REFUSED.append('jail')
finally:
    close(jail)
    close(disks)


# --- the session's Firecracker and its vCPU threads (observe-runtime.sh's VMM scan)
def text(path, limit=4096):
    fd = os.open(path, FILE)
    try:
        return os.read(fd, limit).decode('utf-8', 'replace')
    finally:
        os.close(fd)


def session_vmm(pid):
    name = cgroup = None
    for line in text(PROC + '%s/status' % pid).splitlines():
        if line.startswith('Name:'):
            name = line[5:].strip()
    if name != 'firecracker':
        return False
    for line in text(PROC + '%s/cgroup' % pid).splitlines():
        if line.startswith('0::'):
            cgroup = line[3:]
    args = text(PROC + '%s/cmdline' % pid).split('\x00')
    return cgroup == SESSION_CGROUP and any(a == '--id' and b == owner for a, b in zip(args, args[1:]))


def start_ticks(pid):
    s = text(PROC + '%s/stat' % pid)
    return s[s.rindex(')') + 2:].split()[19]


def vcpu_ticks(pid):
    """{tid: utime+stime} of every fc_vcpu thread."""
    out = {}
    for tid in sorted(os.listdir(PROC + '%s/task' % pid))[:256]:
        if not tid.isdigit():
            continue
        s = text(PROC + '%s/task/%s/stat' % (pid, tid))
        comm, rest = s[s.index('(') + 1:s.rindex(')')], s[s.rindex(')') + 2:].split()
        if VCPU.fullmatch(comm):
            out[tid] = int(rest[11]) + int(rest[12])
    return out


pids = []
for p in sorted((p for p in os.listdir(PROC) if p.isdigit()), key=int):
    try:
        if session_vmm(p):
            pids.append(p)
    except (OSError, ValueError, IndexError):
        continue
if len(pids) != 1:
    print('vmm_paused pid=%s vcpu_threads=0 utime_stime_delta=none' % ('none' if not pids else 'ambiguous'))
else:
    try:
        born = start_ticks(pids[0])
        first = vcpu_ticks(pids[0])
        time.sleep(SAMPLE_SECONDS)
        second = vcpu_ticks(pids[0])
        delta = 'none' if not first and not second else sum(second.values()) - sum(first.values()) if set(first) == set(second) else 'threads_changed'
        if start_ticks(pids[0]) != born or not session_vmm(pids[0]):
            delta = 'pid_changed'   # not the process selected: never report its threads as the session's
        print('vmm_paused pid=%s vcpu_threads=%d utime_stime_delta=%s' % (pids[0], len(second), delta))
    except (OSError, ValueError, IndexError) as e:
        print('vmm_paused pid=%s vcpu_threads=unreadable utime_stime_delta=unreadable %s' % (pids[0], type(e).__name__))

# --- the checkpoint store (persistent_checkpoint_manager.go:166; store.go:392,397)
store = None
try:
    store = walk(W, ['checkpoint-artifacts']) if W is not None else None
    print('artifact_store ck_present=%s ownership_present=%s' % (
        yn(store is not None and entry(store, checkpoint) is not None), yn(store is not None and entry(store, checkpoint + '.ownership.json') is not None)))
except (Unsafe, OSError) as e:
    refused('artifact_store', 'artifact_store', e.args[0] if isinstance(e, Unsafe) else type(e).__name__)
finally:
    close(store)
close(W)
if REFUSED:
    print('files_refused=%s' % ','.join(REFUSED))
    sys.exit(3)
PY
files_rc=${PIPESTATUS[0]}
date -u +%FT%TZ
if [ "$files_rc" != 0 ]; then
  echo "observation=refused files_exit=$files_rc"
  exit 3
fi
