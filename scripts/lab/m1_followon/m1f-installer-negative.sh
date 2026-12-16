# lab02 QGA payload (MUTATING attempt, expected to be refused): the M1 follow-on R3
# installer negatives on release N, install A (docs/runbooks/m1-follow-on-release-n.md,
# R3). Prepend:
#   BOOT_ID=<lowercase boot UUID>          the boot the window runs in
#   RUN=m1f-<YYYYMMDD>-<1..12 [a-z0-9]>    the follow-on's run ID
#   CASE=apply-digest|preflight-unmounted
#   SHAPEBOX_CLI_SHA=<64 hex>   release N's bin/shapebox, installed at /opt/shapebox/bin/shapebox
#   PLAN_SHA=<64 hex>    sha256 of /root/service-plan.json as reviewed in D
#   LAB_CONFIRM=--lab-confirm=<CASE>:<RUN>
#
# apply-digest (G2 negative): `shapebox node service-apply` with a plan whose digest
#   differs from the completed one, then the control. The changed plan is the
#   installed plan with only `created_at` one second later and `plan_sha256`
#   recomputed: what any re-plan of the same configuration produces. The payload
#   first recomputes the installed plan's own digest the way Go's planHash does
#   (json.Marshal of the plan with an empty digest) and refuses, sending nothing,
#   unless that equals the recorded `plan_sha256`. It writes the changed plan to
#   /run/agents-cloud-lab/m1f/<RUN>/service-plan-changed.json (root 0600, O_EXCL)
#   and sends it once. Expected: a non-zero exit with "split service installation
#   requires explicit recovery" (internal/serviceinstall ErrRecoveryRequired, the
#   replay digest check). Control, right after: the installed plan itself, which
#   must replay (`replayed: true`, `SplitServicesRunning`, the recorded digest),
#   as LW1 D.8 did. The changed plan file is removed at the end.
# preflight-unmounted (G5 negative): `shapebox node install --preflight` with the
#   installed preflight configuration whose data_dir is a new empty directory
#   /run/agents-cloud-lab/m1f/<RUN>/unmounted-data (root 0700), which is on no XFS
#   mount. Expected: a non-zero exit and the finding `storage.filesystem` Blocked
#   ("no format or mount attempted"). Clean up only after confirming the table
#   and temporary objects are unchanged and the target is unmounted and empty.
#
# Both refuse (exit 2, nothing sent) unless: the values match their forms and
# LAB_CONFIRM; root on lab02 in BOOT_ID; the installed shapebox and plan have the
# prepended hashes; no VMM process, persistent leaf, smoke leaf or smoke process
# exists (R3 runs after R2's delete and settle); and no run of CASE is recorded for RUN
# (/run/agents-cloud-lab/m1f/<RUN>/<CASE>.json, O_EXCL, before anything is sent).
# Each takes a before and an after snapshot of what an apply could change: the
# CP, node, helper and network units (state, main PID, invocation, NRestarts);
# the data directory's service-install journal, service-agent and service-network;
# /etc/shapebox-services, /opt/shapebox-services, the unit files and drop-in
# directories, /var/lib/shapebox-node, the installed plan and shapebox (type, mode,
# owner, group, inode, size and an internal SHA-256 of regular files; a directory
# is compared without its times; service-agent only by its own identity, since the
# agent writes in it). The SHA-256s are compared, never printed. preflight-unmounted
# also compares `lsblk` and the mount table. A failed or incomplete observation
# stops before dispatch or leaves temporary objects for review on a final read.
# Pass (apply-digest): refused with the recovery-required error, the control
# replayed, and both snapshots equal. Pass (preflight-unmounted): a non-zero exit
# with `storage.filesystem` Blocked, the block devices and mounts unchanged, the
# directory still empty, and both snapshots equal. A refusal for another reason,
# or a failed control, is `inconclusive`.
# Output: one JSON document. Exit 0 pass, 1 fail or inconclusive, 2 refused,
# 4 observer error. It prints no file content, key, ticket or hash of a secret.
set -u
refuse() { echo "refused: $*"; exit 2; }
[[ ${BOOT_ID-} =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] || refuse 'BOOT_ID must be prepended as the lowercase boot UUID'
[[ ${RUN-} =~ ^m1f-20[0-9]{6}-[a-z0-9]{1,12}$ ]] || refuse 'RUN must be prepended as m1f-<YYYYMMDD>-<1..12 [a-z0-9]>'
[[ ${CASE-} =~ ^(apply-digest|preflight-unmounted)$ ]] || refuse 'CASE must be apply-digest or preflight-unmounted'
[[ ${SHAPEBOX_CLI_SHA-} =~ ^[0-9a-f]{64}$ ]] || refuse 'SHAPEBOX_CLI_SHA must be prepended as 64 lowercase hex digits'
[[ ${PLAN_SHA-} =~ ^[0-9a-f]{64}$ ]] || refuse 'PLAN_SHA must be prepended as 64 lowercase hex digits'
[ "${LAB_CONFIRM-}" = "--lab-confirm=$CASE:$RUN" ] || refuse 'LAB_CONFIRM must be exactly --lab-confirm=<CASE>:<RUN>'
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr '[:upper:]' '[:lower:]' < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
[ "$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)" = "$BOOT_ID" ] || refuse 'not the boot BOOT_ID names (lab02 rebooted?)'
python3 -I - "$RUN" "$CASE" "$SHAPEBOX_CLI_SHA" "$PLAN_SHA" "$BOOT_ID" <<'PY'
import calendar, datetime, hashlib, json, os, re, shutil, stat, subprocess, sys, time

run_id, case, shapebox_sha, plan_sha, boot = sys.argv[1:6]
PLAN = '/root/service-plan.json'
PREFLIGHT = '/etc/shapebox-input/preflight.json'
SHAPEBOX_CLI = '/opt/shapebox/bin/shapebox'
STATE = '/run/agents-cloud-lab/m1f'
HELPER_CG = '/sys/fs/cgroup/system.slice/shapebox-helper.service'
PROC = '/proc'
MOUNTINFO = '/proc/self/mountinfo'
UNITS = ('shapebox-control-plane.service', 'shapebox-node.service', 'shapebox-helper.service',
         'shapebox-network.service')
UNIT_PROPS = ('LoadState', 'ActiveState', 'SubState', 'MainPID', 'InvocationID', 'NRestarts')
RECOVERY = 'split service installation requires explicit recovery'
VALUE = re.compile(r'[A-Za-z0-9 :._+/@=-]{0,120}')
TEXT = re.compile(r'[A-Za-z0-9 :;,._/()\'"=+-]{0,300}')
doc = {'payload': 'm1f-installer-negative', 'version': 1, 'run': run_id, 'case': case, 'boot_id': boot,
       'utc_start': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}


def finish(code, verdict):
    doc['verdict'], doc['exit'] = verdict, code
    doc['utc_end'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    print(json.dumps(doc, sort_keys=True, separators=(',', ':')))
    sys.exit(code)


def refuse(why):
    doc['refused'] = why
    finish(2, 'refused')


def read(path, limit=1 << 20):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
            raise OSError('not a bounded regular file')
        return os.read(fd, limit + 1)
    finally:
        os.close(fd)


def sha(path, limit=1 << 30):
    h = hashlib.sha256()
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError('not a regular file')
        total = 0
        while True:
            b = os.read(fd, 1 << 20)
            if not b:
                return h.hexdigest()
            total += len(b)
            if total > limit:
                raise OSError('too large')
            h.update(b)
    finally:
        os.close(fd)


# --- plan digest (begin): Go's planHash, sha256(json.Marshal(plan with plan_sha256 "")).
# Numbers keep their source text; strings use encoding/json's escapes (HTML-safe
# <, >, &, U+2028/U+2029, \b and \f short forms since Go 1.22).
class Num(str):
    pass


def go_string(s):
    out = ['"']
    for ch in s:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == '\\':
            out.append('\\\\')
        elif ch in '\n\r\t\b\f':
            out.append({'\n': '\\n', '\r': '\\r', '\t': '\\t', '\b': '\\b', '\f': '\\f'}[ch])
        elif o < 0x20 or ch in '<>&' or o in (0x2028, 0x2029):
            out.append('\\u%04x' % o)
        else:
            out.append(ch)
    out.append('"')
    return ''.join(out)


def go_compact(v):
    if isinstance(v, Num):
        return str(v)
    if v is True:
        return 'true'
    if v is False:
        return 'false'
    if v is None:
        return 'null'
    if isinstance(v, str):
        return go_string(v)
    if isinstance(v, list):
        return '[' + ','.join(go_compact(x) for x in v) + ']'
    if isinstance(v, dict):
        return '{' + ','.join(go_string(k) + ':' + go_compact(x) for k, x in v.items()) + '}'
    raise ValueError('unexpected JSON value')


def go_load(b):
    def bad(_):
        raise ValueError('non-finite number')
    return json.loads(b.decode('utf-8'), parse_int=Num, parse_float=Num, parse_constant=bad)


def plan_digest(plan):
    p = dict(plan)
    p['plan_sha256'] = ''
    return hashlib.sha256(go_compact(p).encode('utf-8')).hexdigest()


CREATED = re.compile(r'([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(\.[0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})')


def one_second_later(text):
    m = CREATED.fullmatch(text)
    if not m:
        raise ValueError('created_at is not an RFC 3339 time')
    t = datetime.datetime.strptime(m.group(1), '%Y-%m-%dT%H:%M:%S') + datetime.timedelta(seconds=1)
    return t.strftime('%Y-%m-%dT%H:%M:%S') + (m.group(2) or '') + m.group(3)
# --- plan digest (end)


def show(unit):
    # Equal command failures or omitted properties are not observations.
    r = subprocess.run(['systemctl', 'show', '--all', '-p', ','.join(UNIT_PROPS), unit],
                       capture_output=True, timeout=30, check=True)
    got = {}
    for line in r.stdout.decode('ascii').splitlines():
        k, sep, v = line.partition('=')
        if not sep or k not in UNIT_PROPS or k in got or not VALUE.fullmatch(v):
            raise ValueError('malformed service observation')
        got[k] = v
    if (got.keys() != set(UNIT_PROPS) or not got['MainPID'].isdigit() or not got['NRestarts'].isdigit()
            or not got['ActiveState'] or not got['SubState']):
        raise ValueError('incomplete service observation')
    # Only the managed forwarding unit is optional.
    if unit == 'shapebox-network.service' and got['LoadState'] == 'not-found':
        if (got['ActiveState'], got['SubState'], got['MainPID'], got['NRestarts'], got['InvocationID']) == (
                'inactive', 'dead', '0', '0', ''):
            return got
    if got['LoadState'] != 'loaded' or not re.fullmatch(r'[0-9a-f]{32}', got['InvocationID']):
        raise ValueError('missing installed service identity')
    return got


def entry(path, content=True):
    """Identity of one path: type, mode, owner, group, inode, size and (files) an internal digest."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return {'absent': True}
    e = {'type': 'dir' if stat.S_ISDIR(st.st_mode) else 'file' if stat.S_ISREG(st.st_mode) else 'link' if stat.S_ISLNK(st.st_mode) else 'other',
         'mode': '%04o' % stat.S_IMODE(st.st_mode), 'uid': st.st_uid, 'gid': st.st_gid, 'ino': st.st_ino}
    if e['type'] == 'file' and content:
        e['size'] = st.st_size
        e['digest'] = sha(path)
    return e


def tree(root, limit=400):
    """Only compare complete bounded trees. A failed scan must stop the observer."""
    out = {root: entry(root)}
    pending = [root] if out[root].get('type') == 'dir' else []
    while pending:
        with os.scandir(pending.pop()) as children:
            for child in children:
                if len(out) >= limit or child.path in out:
                    raise ValueError('incomplete tree observation')
                item = entry(child.path)
                if item.get('absent'):
                    raise ValueError('entry disappeared during scan')
                out[child.path] = item
                if item['type'] == 'dir':
                    pending.append(child.path)
    return out


def snapshot(d):
    files = {}
    for root in (d + '/service-install', d + '/service-network', '/etc/shapebox-services', '/opt/shapebox-services'):
        files.update(tree(root))
    for p in (d + '/service-agent', '/var/lib/shapebox-node'):
        files[p] = entry(p, content=False)
    for u in ('node', 'helper', 'network'):
        p = '/etc/systemd/system/shapebox-%s.service' % u
        files[p] = entry(p)
        files.update(tree(p + '.d'))
    files[PLAN] = entry(PLAN)
    files[SHAPEBOX_CLI] = entry(SHAPEBOX_CLI)
    units = {u: show(u) for u in UNITS}
    if units['shapebox-network.service']['LoadState'] == 'not-found':
        plan = go_load(read(PLAN))
        if plan.get('forwarding') is not None or plan['config'].get('managed_ipv4_forwarding'):
            raise ValueError('missing managed forwarding unit')
    return {'units': units, 'files': files}


def compare(a, b):
    changed = sorted(set(k for k in set(a['files']) | set(b['files']) if a['files'].get(k) != b['files'].get(k)))
    units = sorted(u for u in UNITS if a['units'].get(u) != b['units'].get(u))
    return {'files_compared': len(a['files']), 'files_changed': changed[:40], 'files_changed_count': len(changed),
            'units_changed': units}


def quiet():
    """No VMM process, no persistent leaf, no smoke leaf or process."""
    vmm = []
    for name in os.listdir(PROC):
        if name.isdigit():
            try:
                if read('%s/%s/comm' % (PROC, name), 256).decode('utf-8', 'replace').strip() in ('firecracker', 'jailer'):
                    vmm.append(int(name))
            except OSError:
                pass
    try:
        leaves = [n for n in os.listdir(HELPER_CG + '/persistent') if os.path.isdir(os.path.join(HELPER_CG, 'persistent', n))]
    except FileNotFoundError:
        leaves = []
    # A smoke run lives in a leaf smoke/<operation>: any leaf counts, with or without a process.
    try:
        smoke = ['leaf:' + n for n in sorted(os.listdir(HELPER_CG + '/smoke')) if os.path.isdir(os.path.join(HELPER_CG, 'smoke', n))]
    except FileNotFoundError:
        smoke = []
    try:
        smoke += [p for p in read(HELPER_CG + '/smoke/cgroup.procs').decode().split() if p.isdigit()]
    except FileNotFoundError:
        pass
    return sorted(vmm)[:16], sorted(leaves)[:16], smoke[:16]


def private_dirs():
    rdir = STATE + '/' + run_id
    for path in (os.path.dirname(STATE), STATE, rdir):
        try:
            os.mkdir(path, 0o700)
        except FileExistsError:
            pass
        st = os.lstat(path)
        if not (stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and st.st_mode & 0o077 == 0):
            refuse('%s is not a private directory of this user' % path)
    return rdir


def exclusive(path, data, mode=0o600):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, 'wb') as f:
        f.write(data)


def shapebox(args, timeout):
    try:
        r = subprocess.run([SHAPEBOX_CLI] + args, capture_output=True, timeout=timeout)
    except Exception as e:
        return 'error_' + type(e).__name__, b'', b''
    return r.returncode, r.stdout[:1 << 20], r.stderr[:1 << 16]


def last_line(b):
    lines = [x for x in b.decode('utf-8', 'replace').splitlines() if x.strip()]
    if not lines:
        return ''
    return lines[-1][:300] if TEXT.fullmatch(lines[-1][:300]) else '<unprintable>'


def lsblk():
    fields = 'NAME,KNAME,TYPE,SIZE,FSTYPE,UUID,LABEL,MOUNTPOINTS'
    r = subprocess.run(['lsblk', '-J', '-b', '-o', fields], capture_output=True, timeout=30, check=True)
    table = json.loads(r.stdout)
    rows = table.get('blockdevices') if isinstance(table, dict) else None
    if not isinstance(rows, list) or not rows:
        raise ValueError('missing block device observation')
    required = set(fields.lower().split(','))
    pending = list(rows)
    while pending:
        row = pending.pop()
        if (not isinstance(row, dict) or not required.issubset(row)
                or not all(isinstance(row[k], str) and row[k] for k in ('name', 'kname', 'type'))
                or not isinstance(row.get('children', []), list)):
            raise ValueError('incomplete block device observation')
        size = row['size']
        if not ((type(size) is int and size >= 0) or (isinstance(size, str) and re.fullmatch(r'[0-9]+', size))):
            raise ValueError('invalid block device size')
        if (not isinstance(row['mountpoints'], list)
                or any(v is not None and not isinstance(v, str) for v in row['mountpoints'])
                or any(row[k] is not None and not isinstance(row[k], str) for k in ('fstype', 'uuid', 'label'))):
            raise ValueError('invalid block device metadata')
        pending.extend(row.get('children', []))
    return r.stdout


def mounts():
    limit = 4 << 20
    # procfs may return short reads even when more records follow.
    with os.fdopen(os.open(MOUNTINFO, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise OSError('expected regular mountinfo')
        raw = f.read(limit + 1)
    if len(raw) > limit or not raw.endswith(b'\n'):
        raise ValueError('incomplete mountinfo')
    targets = set()
    records = raw[:-1].split(b'\n')
    # Only LF and ASCII space delimit records and fields. Keep path bytes intact.
    for line in records:
        head, sep, tail = line.partition(b' - ')
        left = head.split(b' ')
        right = tail.split(b' ', 2)
        if (not sep or b'\x00' in line or b'\t' in line or len(left) < 6 or b'' in left
                or not left[0].isdigit() or not left[1].isdigit() or not re.fullmatch(rb'\d+:\d+', left[2])
                or not left[3].startswith(b'/') or not left[4].startswith(b'/')
                or left[5].split(b',', 1)[0] not in (b'ro', b'rw')
                or len(right) != 3 or b'' in right):
            raise ValueError('malformed mountinfo')
        targets.add(left[4])
    return sorted(records), targets


def apply_digest(d, rdir):
    raw = read(PLAN)
    plan = go_load(raw)
    recorded = plan.get('plan_sha256')
    if not (isinstance(recorded, str) and re.fullmatch(r'[0-9a-f]{64}', recorded)):
        refuse('the installed plan has no plan_sha256')
    if plan_digest(plan) != recorded:
        refuse('cannot reproduce the installed plan digest (Go planHash); nothing sent')
    try:
        done = json.loads(read(d + '/service-install/complete.json').decode('utf-8')).get('plan_sha256')
    except (OSError, ValueError, AttributeError):
        done = None
    if done != recorded:
        refuse('the completed installation does not record this plan digest; nothing sent')
    changed = dict(plan)
    changed['created_at'] = one_second_later(plan.get('created_at', ''))
    changed['plan_sha256'] = ''
    changed['plan_sha256'] = plan_digest(changed)
    if changed['plan_sha256'] == recorded:
        refuse('the changed plan has the same digest; nothing sent')
    doc['plan'] = {'recorded_digest': recorded, 'created_at': plan.get('created_at'), 'changed_created_at': changed['created_at'],
                   'changed_digest': changed['plan_sha256']}
    path = rdir + '/service-plan-changed.json'
    before = snapshot(d)
    exclusive(path, (go_compact(changed) + '\n').encode('utf-8'))
    rc, out, err = shapebox(['node', 'service-apply', '--plan', path], 240)
    doc['changed_apply'] = {'rc': rc, 'stdout_bytes': len(out), 'stderr_last': last_line(err)}
    refused_recovery = rc not in (0,) and isinstance(rc, int) and RECOVERY in err.decode('utf-8', 'replace')
    rc2, out2, err2 = shapebox(['node', 'service-apply', '--plan', PLAN], 240)
    try:
        res = json.loads(out2.decode('utf-8')) if rc2 == 0 else {}
    except ValueError:
        res = {}
    control = {'rc': rc2, 'status': res.get('status'), 'replayed': res.get('replayed'), 'plan_sha256': res.get('plan_sha256')}
    if rc2 != 0:
        control['stderr_last'] = last_line(err2)
    doc['control_replay'] = control
    after = snapshot(d)
    doc['compare'] = compare(before, after)
    try:
        os.unlink(path)
        doc['changed_plan_removed'] = True
    except OSError:
        doc['changed_plan_removed'] = False
    unchanged = not doc['compare']['files_changed'] and not doc['compare']['units_changed']
    control_ok = rc2 == 0 and control['status'] == 'SplitServicesRunning' and control['replayed'] is True and control['plan_sha256'] == recorded
    checks = {'refused_recovery_required': refused_recovery, 'control_replayed': control_ok, 'unchanged': unchanged,
              'cleaned': doc['changed_plan_removed']}
    doc['checks'] = checks
    if rc == 0 or not unchanged:
        finish(1, 'fail')
    if not (refused_recovery and control_ok):
        finish(1, 'inconclusive')
    finish(0 if all(checks.values()) else 1, 'pass' if all(checks.values()) else 'fail')


def identity(st):
    return st.st_dev, st.st_ino, st.st_mode, st.st_ctime_ns


def cleanup_preflight(rdir, path, target, original):
    # Anchor both removals to the verified private run directory.
    fd = os.open(rdir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        config_name, target_name = os.path.basename(path), os.path.basename(target)
        current = (identity(os.fstat(fd)), identity(os.lstat(config_name, dir_fd=fd)),
                   identity(os.lstat(target_name, dir_fd=fd)))
        if current != original:
            return
        tfd = os.open(target_name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
        try:
            if identity(os.fstat(tfd)) != original[2]:
                return
            doc['target_empty'] = os.listdir(tfd) == []
        finally:
            os.close(tfd)
        if not doc['target_empty'] or identity(os.lstat(target_name, dir_fd=fd)) != original[2]:
            return
        os.rmdir(target_name, dir_fd=fd)
        doc['target_removed'] = True
        if identity(os.lstat(config_name, dir_fd=fd)) != original[1]:
            return
        os.unlink(config_name, dir_fd=fd)
        doc['config_removed'] = True
        doc['cleaned'] = True
    finally:
        os.close(fd)


def preflight_unmounted(d, rdir):
    try:
        cfg = go_load(read(PREFLIGHT))
    except (OSError, ValueError):
        refuse('the installed preflight configuration is missing or unreadable')
    if not isinstance(cfg, dict) or 'data_dir' not in cfg:
        refuse('the preflight configuration has no data_dir')
    target = rdir + '/unmounted-data'
    mnt, targets = mounts()
    if os.fsencode(target) in targets:
        refuse('preflight target already mounted')
    doc['mounted_at_target'] = doc['target_empty'] = None
    doc['config_removed'] = doc['target_removed'] = doc['cleaned'] = False
    doc['data_dir_tried'] = target
    before, blk = snapshot(d), lsblk()
    os.mkdir(target, 0o700)
    cfg['data_dir'] = target
    path = rdir + '/preflight-unmounted-config.json'
    exclusive(path, (go_compact(cfg) + '\n').encode('utf-8'))
    original = tuple(identity(os.lstat(p)) for p in (rdir, path, target))
    rc, out, err = shapebox(['node', 'install', '--preflight', '--config', path], 120)
    try:
        snap = json.loads(out.decode('utf-8'))
    except ValueError:
        snap = {}
    findings = [{'code': f.get('code'), 'status': f.get('status')} for f in (snap.get('findings') or []) if isinstance(f, dict)][:40]
    blocked = any(f['code'] == 'storage.filesystem' and f['status'] == 'Blocked' for f in findings)
    doc['preflight'] = {'rc': rc, 'status': snap.get('status'), 'filesystem': snap.get('filesystem'), 'findings': findings,
                        'stderr_last': last_line(err)}
    after, blk2 = snapshot(d), lsblk()
    mnt2, targets2 = mounts()
    doc['compare'] = compare(before, after)
    doc['block_devices_unchanged'] = blk == blk2
    doc['mounts_unchanged'] = mnt == mnt2
    doc['mounted_at_target'] = os.fsencode(target) in targets2
    unchanged = not doc['compare']['files_changed'] and not doc['compare']['units_changed']
    if (unchanged and doc['mounts_unchanged'] and not doc['mounted_at_target']
            and doc['block_devices_unchanged'] and isinstance(rc, int)):
        cleanup_preflight(rdir, path, target, original)
    checks = {'refused': isinstance(rc, int) and rc != 0, 'storage_filesystem_blocked': blocked,
              'block_devices_unchanged': doc['block_devices_unchanged'], 'mounts_unchanged': doc['mounts_unchanged'],
              'not_mounted': not doc['mounted_at_target'], 'target_empty': doc['target_empty'] is True,
              'unchanged': unchanged, 'cleaned': doc['cleaned']}
    doc['checks'] = checks
    if rc == 0 or not all(checks[k] for k in ('block_devices_unchanged', 'mounts_unchanged', 'not_mounted', 'target_empty', 'unchanged')):
        finish(1, 'fail')
    finish(0 if all(checks.values()) else 1, 'pass' if all(checks.values()) else 'inconclusive')


def main():
    try:
        got_shapebox, got_plan = sha(SHAPEBOX_CLI), sha(PLAN)
    except OSError:
        refuse('the installed shapebox or service plan is missing')
    if got_shapebox != shapebox_sha or got_plan != plan_sha:
        refuse('the installed shapebox or service plan differs from SHAPEBOX_CLI_SHA/PLAN_SHA')
    try:
        d = go_load(read(PLAN))['config']['installer']['data_dir']
    except (OSError, ValueError, KeyError, TypeError):
        refuse('the installed service plan is unreadable')
    if not isinstance(d, str) or not re.fullmatch(r'(/[A-Za-z0-9_.-]+)+', d) or '/..' in d or '/./' in d + '/':
        refuse('the service plan data directory is not a clean absolute path')
    doc['data_dir'] = str(d)
    vmm, leaves, smoke = quiet()
    doc['quiet'] = {'vmm': vmm, 'persistent_leaves': leaves, 'smoke_procs': smoke}
    if vmm or leaves or smoke:
        refuse('a VMM, a persistent leaf, a smoke leaf or a smoke process exists: run R3 after R2 delete and settle')
    rdir = private_dirs()
    try:
        exclusive(rdir + '/%s.json' % case, (json.dumps({'run': run_id, 'case': case, 'boot_id': boot,
                                                          'utc': doc['utc_start']}, sort_keys=True) + '\n').encode())
    except FileExistsError:
        refuse('a %s run is already recorded for this RUN; it never runs again' % case)
    if case == 'apply-digest':
        apply_digest(str(d), rdir)
    else:
        preflight_unmounted(str(d), rdir)


try:
    main()
except SystemExit:
    raise
except Exception as e:
    doc['observer_error'] = type(e).__name__
    finish(4, 'observer-error')
PY
