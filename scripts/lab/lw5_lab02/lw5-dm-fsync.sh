# lab02 payload (MUTATING, lab fault injection): the LW5 device-mapper
# fsync-error target (docs/runbooks/checkpoint-fault-gates.md "fsync errors on
# a real disk", CKP-03). It builds ONE device of its own and switches it between
# healthy and failing writes; it never touches another block device, mapping,
# loop device or mount. Prepend:
#   BOOT_ID=<lowercase boot UUID>   the boot the window runs in
#   RUN=lw5-<YYYYMMDD>-<1..12 [a-z0-9]>   the window's run ID
#   MODE=create|arm|disarm|probe|status|remove
#   SIZE_MIB=<64..4096>   create only: the size of the backing file
#   LAB_CONFIRM=--lab-confirm=dm-fsync:<MODE>:<RUN>
#
# Its own target, all named from RUN:
#   backing file  /var/lib/agents-cloud-lab/lw5/<RUN>/fsync.img (a new sparse-free file)
#   loop device   the one losetup attaches to that file (recorded)
#   mapping       lw5fsync-<RUN> with DM UUID LW5-FSYNC-<RUN>
#   filesystem    ext4 made on the mapping at create
#   mount         /run/agents-cloud-lab/lw5/<RUN>/fsync-mnt
#   record        /run/agents-cloud-lab/lw5/<RUN>/dm-fsync.json (O_EXCL at create)
# Tables (whole device, <dev> = the recorded loop device major:minor):
#   healthy  0 <sectors> linear <dev> 0
#   failing  0 <sectors> flakey <dev> 0 0 1 1 error_writes
#            (always "down"; every write and flush fails with EIO, reads pass:
#            an fsync of dirty data on the mount returns EIO)
#
# MODE=create refuses (exit 2, nothing made) unless the values match their forms
# and LAB_CONFIRM, root on lab02 in BOOT_ID, the record, the backing file, the
# mapping and the mount point do not exist, the kernel lists the flakey target
# (`dmsetup targets`; loading dm-flakey is the operator's decision), and the
# backing filesystem keeps at least 10 GiB free after SIZE_MIB. It records the
# plan first, then allocates the file, attaches the loop device, creates the
# mapping healthy, makes ext4 and mounts it.
# Every other mode first proves the target is its own: the record exists; the
# mapping has the recorded name and UUID; its table is one linear or flakey
# line on the recorded loop device; the loop device's backing file is the
# recorded file; for arm, disarm and probe the mount is the mapping. Any
# mismatch: refused, nothing changed.
#   arm     healthy -> failing (dmsetup suspend --nolockfs, load, resume)
#   disarm  failing -> healthy (the same)
#   probe   creates <mount>/probe-<n> exclusively, writes 4 KiB and fsyncs it;
#           prints ok or the errno name (EIO while armed is the expected fault)
#   status  read-only
#   remove  unmounts, removes the mapping, detaches the loop device and
#           deletes the backing file (refuses while the mount is busy)
# Output: one JSON document (each step with its exit status and the table read
# back). Exit 0: done and verified; 2: refused; 4: a step failed after
# something was changed (a stop: the target stays for a reviewed remove).
set -u
refuse() { echo "refused: $*"; exit 2; }
[[ ${BOOT_ID-} =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] || refuse 'BOOT_ID must be prepended as the lowercase boot UUID'
[[ ${RUN-} =~ ^lw5-20[0-9]{6}-[a-z0-9]{1,12}$ ]] || refuse 'RUN must be prepended as lw5-<YYYYMMDD>-<1..12 [a-z0-9]>'
[[ ${MODE-} =~ ^(create|arm|disarm|probe|status|remove)$ ]] || refuse 'MODE must be create, arm, disarm, probe, status or remove'
if [ "$MODE" = create ]; then
  [[ ${SIZE_MIB-} =~ ^[1-9][0-9]{1,3}$ ]] && [ "$SIZE_MIB" -ge 64 ] && [ "$SIZE_MIB" -le 4096 ] || refuse 'SIZE_MIB must be 64..4096 for MODE=create'
else
  [ -z "${SIZE_MIB+set}" ] || refuse 'SIZE_MIB is only for MODE=create'
fi
[ "${LAB_CONFIRM-}" = "--lab-confirm=dm-fsync:$MODE:$RUN" ] || refuse 'LAB_CONFIRM must be exactly --lab-confirm=dm-fsync:<MODE>:<RUN>'
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr '[:upper:]' '[:lower:]' < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
[ "$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)" = "$BOOT_ID" ] || refuse 'not the boot BOOT_ID names (lab02 rebooted?)'
python3 -I - "$RUN" "$MODE" "${SIZE_MIB:-0}" <<'PY'
import errno, json, os, re, subprocess, sys, time

run_id, mode, size_mib = sys.argv[1], sys.argv[2], int(sys.argv[3])
BASE = '/var/lib/agents-cloud-lab/lw5'
STATE = '/run/agents-cloud-lab/lw5'
NAME = 'lw5fsync-' + run_id
UUID = 'LW5-FSYNC-' + run_id
BACKING = os.path.join(BASE, run_id, 'fsync.img')
MOUNT = os.path.join(STATE, run_id, 'fsync-mnt')
RECORD = os.path.join(STATE, run_id, 'dm-fsync.json')
DEVICE = '/dev/mapper/' + NAME
MIB, FREE_MARGIN = 1 << 20, 10 << 30
doc = {'payload': 'lw5-dm-fsync', 'version': 1, 'run': run_id, 'mode': mode, 'name': NAME, 'uuid': UUID,
       'backing': BACKING, 'mount': MOUNT,
       'injected_fault': 'LW5 lab fault injection: write and flush errors on the own device-mapper target %s only' % NAME,
       'utc_start': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}
changed = {'any': False}


def finish(code, verdict):
    doc['verdict'], doc['exit'] = verdict, code
    doc['utc_end'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    print(json.dumps(doc, sort_keys=True, separators=(',', ':')))
    sys.exit(code)


def refuse(why):
    doc['refused'] = why
    finish(2, 'refused')


def stop(why):
    doc['stop'] = why
    finish(4, 'STOP')


def run(*argv, check=True, quiet=False):
    r = subprocess.run(list(argv), stdin=subprocess.DEVNULL, capture_output=True, timeout=120)
    if not quiet:
        doc.setdefault('steps', []).append({'argv': list(argv)[:8], 'exit': r.returncode,
                                            'stderr': r.stderr.decode('utf-8', 'replace')[-200:]})
    if check and r.returncode != 0:
        raise RuntimeError('%s exited %d' % (argv[0], r.returncode))
    return r.stdout.decode('utf-8', 'replace')


def healthy(sectors, dev):
    return '0 %d linear %s 0' % (sectors, dev)


def failing(sectors, dev):
    return '0 %d flakey %s 0 0 1 1 error_writes' % (sectors, dev)


def table():
    """The mapping's one table line, normalized: (target, sectors, dev, line)."""
    lines = [l for l in run('dmsetup', 'table', NAME, quiet=True).splitlines() if l.strip()]
    if len(lines) != 1:
        raise ValueError('the mapping has %d table lines' % len(lines))
    f = lines[0].split()
    if len(f) < 5 or f[0] != '0' or f[2] not in ('linear', 'flakey'):
        raise ValueError('unexpected table %r' % lines[0][:120])
    return f[2], int(f[1]), f[3], ' '.join(f)


def save(rec):
    tmp = RECORD + '.tmp'
    with open(tmp, 'x') as f:
        json.dump(rec, f, sort_keys=True)
        f.write('\n')
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, RECORD)


def mounted_source():
    r = subprocess.run(['findmnt', '-n', '-o', 'SOURCE,MAJ:MIN', '--mountpoint', MOUNT], stdin=subprocess.DEVNULL,
                       capture_output=True, timeout=10)
    return r.stdout.decode().split() if r.returncode == 0 else None


def own():
    """Prove that the mapping, loop device and mount are this run's; return the record."""
    try:
        with open(RECORD) as f:
            rec = json.load(f)
    except (OSError, ValueError):
        refuse('no target is recorded for this RUN')
    if (rec.get('name'), rec.get('uuid'), rec.get('backing'), rec.get('run')) != (NAME, UUID, BACKING, run_id):
        refuse('the record names another target')
    if not rec.get('created'):
        if mode != 'remove':
            refuse('the recorded create did not complete (stage %s): only MODE=remove' % rec.get('stage'))
        return rec, None
    info = run('dmsetup', 'info', '-c', '--noheadings', '--separator', '|', '-o', 'name,uuid,major,minor', NAME, check=False, quiet=True).strip()
    if info.split('|')[:2] != [NAME, UUID]:
        refuse('the mapping %s does not carry the recorded name and UUID' % NAME)
    target, sectors, dev, line = table()
    if dev != rec['loop_majmin'] or sectors != rec['sectors']:
        refuse('the mapping does not map the recorded loop device')
    loop = run('losetup', '--list', '--noheadings', '--raw', '-O', 'NAME,BACK-FILE,MAJ:MIN', rec['loop'], check=False, quiet=True).split()
    if loop != [rec['loop'], BACKING, rec['loop_majmin']]:
        refuse('the loop device %s is not attached to the recorded file' % rec['loop'])
    doc['table_before'] = line
    doc['loop'] = rec['loop']
    return rec, target


try:
    if mode == 'create':
        for p, what in ((RECORD, 'record'), (BACKING, 'backing file'), (MOUNT, 'mount point')):
            if os.path.lexists(p):
                refuse('the %s already exists (%s)' % (what, p))
        if subprocess.run(['dmsetup', 'info', NAME], stdin=subprocess.DEVNULL, capture_output=True, timeout=30).returncode == 0:
            refuse('a mapping named %s already exists' % NAME)
        if not re.search(r'^flakey\s', run('dmsetup', 'targets', quiet=True), re.M):
            refuse('the kernel lists no flakey target (dm-flakey is not loaded)')
        os.makedirs(os.path.dirname(BACKING), 0o700, exist_ok=True)
        st = os.statvfs(os.path.dirname(BACKING))
        free = st.f_bavail * st.f_frsize
        doc['free_bytes_before'] = free
        if free - size_mib * MIB < FREE_MARGIN:
            refuse('the backing filesystem would keep less than 10 GiB free')
        os.makedirs(os.path.dirname(RECORD), 0o700, exist_ok=True)
        rec = {'run': run_id, 'name': NAME, 'uuid': UUID, 'backing': BACKING, 'mount': MOUNT, 'size_mib': size_mib,
               'sectors': size_mib * MIB // 512, 'created': False, 'stage': 'planned', 'utc': doc['utc_start']}
        fd = os.open(RECORD, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        os.write(fd, (json.dumps(rec, sort_keys=True) + '\n').encode())
        os.fsync(fd)
        os.close(fd)
        changed['any'] = True
        fd = os.open(BACKING, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            os.ftruncate(fd, size_mib * MIB)
            if hasattr(os, 'posix_fallocate'):
                os.posix_fallocate(fd, 0, size_mib * MIB)
            os.fsync(fd)
        finally:
            os.close(fd)
        rec['stage'] = 'file'
        save(rec)
        loop = run('losetup', '--find', '--show', BACKING).strip()
        if not re.fullmatch(r'/dev/loop[0-9]{1,4}', loop):
            raise RuntimeError('unexpected loop device %r' % loop[:40])
        majmin = run('losetup', '--list', '--noheadings', '--raw', '-O', 'MAJ:MIN', loop, quiet=True).strip()
        if not re.fullmatch(r'[0-9]{1,4}:[0-9]{1,7}', majmin):
            raise RuntimeError('unexpected loop MAJ:MIN %r' % majmin[:40])
        rec.update(loop=loop, loop_majmin=majmin, stage='loop')
        save(rec)
        run('dmsetup', 'create', NAME, '--uuid', UUID, '--table', healthy(rec['sectors'], majmin))
        run('dmsetup', 'mknodes', NAME)  # the /dev/mapper node where no udev makes it (a no-op under udev)
        rec['stage'] = 'mapping'
        save(rec)
        run('mkfs.ext4', '-q', '-F', '-L', 'lw5fsync', DEVICE)
        os.makedirs(MOUNT, 0o700)
        run('mount', '-t', 'ext4', '-o', 'noatime', DEVICE, MOUNT)
        rec.update(created=True, stage='mounted')
        save(rec)
        doc.update(loop=loop, loop_majmin=majmin, table_after=table()[3], mounted=mounted_source())
        finish(0, 'created')

    rec, target = own()
    doc['target_before'] = target
    if mode == 'status':
        doc['mounted'] = mounted_source()
        finish(0, 'status')
    if mode in ('arm', 'disarm', 'probe'):
        m = mounted_source()
        if not m or m[0] != DEVICE:
            refuse('the mount %s is not the mapping' % MOUNT)
    if mode in ('arm', 'disarm'):
        want_from, want_to = ('linear', 'flakey') if mode == 'arm' else ('flakey', 'linear')
        if target != want_from:
            refuse('the target is %s; %s needs %s' % (target, mode, want_from))
        line = (failing if mode == 'arm' else healthy)(rec['sectors'], rec['loop_majmin'])
        changed['any'] = True
        run('dmsetup', 'suspend', '--nolockfs', NAME)
        try:
            run('dmsetup', 'load', NAME, '--table', line)
        finally:
            run('dmsetup', 'resume', NAME)
        after = table()
        doc['table_after'] = after[3]
        if after[0] != want_to or after[3] != line:
            stop('the table read back is not the %s table' % ('failing' if mode == 'arm' else 'healthy'))
        finish(0, 'armed' if mode == 'arm' else 'disarmed')
    if mode == 'probe':
        n = len([x for x in os.listdir(MOUNT) if x.startswith('probe-')]) + 1
        path = os.path.join(MOUNT, 'probe-%d' % n)
        changed['any'] = True
        result = {'path': path, 'target': target}
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except OSError as e:
            result['open'] = errno.errorcode.get(e.errno, str(e.errno))
        else:
            try:
                os.write(fd, b'L' * 4096)
                result['write'] = 'ok'
                try:
                    os.fsync(fd)
                    result['fsync'] = 'ok'
                except OSError as e:
                    result['fsync'] = errno.errorcode.get(e.errno, str(e.errno))
            except OSError as e:
                result['write'] = errno.errorcode.get(e.errno, str(e.errno))
            finally:
                try:
                    os.close(fd)
                except OSError as e:
                    result['close'] = errno.errorcode.get(e.errno, str(e.errno))
        doc['probe'] = result
        finish(0, 'probed')
    # remove
    m = mounted_source()
    if m:
        if m[0] != DEVICE:
            refuse('something else is mounted at %s' % MOUNT)
        r = subprocess.run(['umount', MOUNT], stdin=subprocess.DEVNULL, capture_output=True, timeout=120)
        doc.setdefault('steps', []).append({'argv': ['umount', MOUNT], 'exit': r.returncode, 'stderr': r.stderr.decode('utf-8', 'replace')[-200:]})
        if r.returncode != 0:
            refuse('the mount is busy or cannot be unmounted; nothing removed')
    changed['any'] = True
    if target is not None or rec.get('stage') in ('loop', 'mapping'):  # 'loop': create may have made the mapping
        info = run('dmsetup', 'info', '-c', '--noheadings', '--separator', '|', '-o', 'name,uuid', NAME, check=False, quiet=True).strip()
        if info.split('|')[:2] == [NAME, UUID]:
            run('dmsetup', 'remove', NAME)
    if rec.get('loop'):
        loop = run('losetup', '--list', '--noheadings', '--raw', '-O', 'NAME,BACK-FILE', rec['loop'], check=False, quiet=True).split()
        if loop == [rec['loop'], BACKING]:
            run('losetup', '--detach', rec['loop'])
    if os.path.lexists(BACKING):
        os.unlink(BACKING)
    if os.path.isdir(MOUNT) and not os.path.islink(MOUNT):
        os.rmdir(MOUNT)
    os.rename(RECORD, RECORD + '.removed')
    finish(0, 'removed')
except SystemExit:
    raise
except Exception as e:
    doc['error'] = '%s %s' % (type(e).__name__, str(e)[:200])
    if changed['any']:
        stop('a step failed after the target was changed')
    refuse('a pre-check failed')
PY
