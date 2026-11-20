# Lab parent payload (read-only): parent free space against the thin growth of the
# lab VM disks, for the M5 W2 and W3 pre-checks
# (docs/runbooks/m5-lab02-installed-transition.md, "Parent capacity pre-check").
#
# Sent once per check by scripts/lab/m5_parent_capacity.sh over the same strict SSH
# path as parent-observe.py (root@192.168.50.141, BatchMode, StrictHostKeyChecking)
# and run there as `python3 -I -B - <threshold_bytes>` with this file on stdin. It
# is a separate observer: parent-observe.py and its output are unchanged.
#
# It reads only:
# - `virsh -r -c qemu:///system` (a read-only libvirt connection, which refuses
#   every mutating API): pool-list, pool-dumpxml, dumpxml, domstate --reason,
#   domblkerror. Domains are named by UUID (lab01 and lab02, pinned below) and
#   their XML name and UUID must match;
# - `qemu-img info -U -f <driver type> --output=json` (force-share: opens the
#   image read-only and takes no lock, so it works while the domains run; the
#   format comes from the domain's <driver type>, raw or qcow2, so qemu-img never
#   probes guest-written bytes for a format);
# - `df -B1 --output=...` and os.stat (metadata only).
# It writes nothing on the parent, starts no service and changes no domain.
#
# Secrets: the domain XML is parsed in memory and never printed. From each disk it
# prints only the device, bus target, source file path, the <readonly/> flag and
# these <driver> attributes: name, type, cache, io, discard, detect_zeroes,
# error_policy, rerror_policy. No graphics, auth, secret, encryption, seclabel,
# serial, metadata or other element is printed. Every printed value is checked
# against a fixed form (otherwise `invalid`), values are at most 255 characters,
# a line over 600 characters is cut and fails the check (`line_truncated`), and
# the counts of pools and disks are bounded.
#
# Arithmetic (bytes):
# - allocated = st_blocks * 512 of the image file (what it holds on the parent);
# - raw: remaining growth = max(0, virtual - allocated), where virtual = st_size;
# - qcow2 with no backing file and no internal snapshot: remaining growth =
#   max(0, virtual + metadata allowance - allocated), with the allowance
#   roundup(clusters * l2_entry, cluster) + roundup(clusters * 8, cluster) +
#   8 * cluster (l2_entry 8, or 16 with extended L2), an upper bound on L2
#   tables, refcount blocks (up to 64-bit refcounts), the L1 and refcount tables
#   and the header; a backing chain, internal snapshot, external data file,
#   persistent bitmap or corrupt image is not modelled (refused);
# - a <transient/> disk (its writes go to an overlay elsewhere) is refused;
# - a cdrom or <readonly/> disk grows by 0;
# - per filesystem: margin = df avail - sum of the remaining growth of the
#   writable images on it; `margin_bytes` is the smallest such margin over every
#   filesystem holding a pool or an image.
# parent_capacity_ok=true only when every input was observed and modelled, no
# domain is paused on an I/O error or reports a disk error, lab02 is running, and
# margin_bytes >= threshold_bytes. The last line is always parent_capacity_ok=.
#
# Python 3.6+ (the parent's python3), standard library only.
import datetime
import json
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET

VERSION = 1
URI = 'qemu:///system'
DOMAINS = (
    ('lab01', 'agents-cloud-m0-01', '7d884427-4524-4109-a73b-fc847229a72d'),
    ('lab02', 'agents-cloud-m0-02', 'cb9d447f-5fc1-4e42-9358-4db0d7925d83'),
)
TIMEOUT_S = 30
MAX_OUT = 1 << 20
MAX_POOLS = 16
MAX_DISKS = 16
MAX_LINE = 600
MAX_VALUE = 255
GIB = 1 << 30
MAX_THRESHOLD = 1 << 50

PATH_RE = re.compile(r'^/(?:[A-Za-z0-9._+-]+/)*[A-Za-z0-9._+-]+$')
NAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$')
ATTR_RE = re.compile(r'^[A-Za-z0-9_.-]{1,32}$')
WORD_RE = re.compile(r'^[a-z][a-z0-9_ -]{0,40}$')
DRIVER_ATTRS = ('name', 'type', 'cache', 'io', 'discard', 'detect_zeroes', 'error_policy', 'rerror_policy')
# libvirt's enumerations for the printed <driver> attributes; `type` is checked
# against ATTR_RE and then against qemu-img's format. Anything else prints `invalid`.
DRIVER_VALUES = {
    'name': ('qemu',),
    'cache': ('default', 'none', 'writethrough', 'writeback', 'directsync', 'unsafe'),
    'io': ('default', 'threads', 'native', 'io_uring'),
    'discard': ('default', 'ignore', 'unmap'),
    'detect_zeroes': ('default', 'off', 'on', 'unmap'),
    'error_policy': ('stop', 'report', 'ignore', 'enospc'),
    'rerror_policy': ('stop', 'report', 'ignore'),
}
# What QEMU does on a failed write or read for each libvirt policy. With no
# attribute libvirt passes nothing, and QEMU's block backend defaults apply:
# writes `enospc` (pause the VM on ENOSPC, report any other error), reads `report`
# (QEMU 10.2.1 block/block-backend.c:368-369, applied through
# hw/block/block.c:245). libvirt passes an unset rerror_policy as the
# error_policy value unless error_policy is `enospc` (libvirt 12.0.0
# src/qemu/qemu_command.c:1533-1541), so the effective read policy is
# rerror_policy, else error_policy when it is stop, report or ignore, else unset.
WRITE_ACTION = {'unset': 'pause_on_enospc', 'enospc': 'pause_on_enospc', 'stop': 'pause_on_any_error',
                'report': 'guest_io_error', 'ignore': 'ignored'}
READ_ACTION = {'unset': 'guest_io_error', 'report': 'guest_io_error', 'stop': 'pause_on_any_error',
               'ignore': 'ignored'}

lines = []
problems = []


def out(text):
    if len(text) > MAX_LINE:
        problem('line_truncated')
    lines.append(text[:MAX_LINE])


def problem(token):
    if token not in problems:
        problems.append(token)


def clean(value, pattern):
    if isinstance(value, str) and len(value) <= MAX_VALUE and pattern.match(value) and '..' not in value.split('/'):
        return value
    return 'invalid'


ENV = dict(os.environ, LC_ALL='C', LANG='C')  # untranslated virsh output


def run(argv):
    """Run one read-only command; return its stdout or None (and record why)."""
    try:
        r = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, timeout=TIMEOUT_S, env=ENV)
    except subprocess.TimeoutExpired:
        problem('timeout_' + os.path.basename(argv[0]))
        return None
    except OSError:
        problem('missing_' + os.path.basename(argv[0]))
        return None
    if len(r.stdout) > MAX_OUT:
        problem('oversize_' + os.path.basename(argv[0]))
        return None
    if r.returncode != 0:
        return None
    try:
        return r.stdout.decode('utf-8')
    except UnicodeDecodeError:
        problem('undecodable_' + os.path.basename(argv[0]))
        return None


def virsh(*args):
    return run(['virsh', '-r', '-c', URI] + list(args))


def parse_xml(text, tag, token):
    if text is None:
        problem(token + '_unreadable')
        return None
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        problem(token + '_unparseable')
        return None
    if root.tag != tag:
        problem(token + '_unexpected_root')
        return None
    return root


def devname(st_dev):
    return '%d:%d' % (os.major(st_dev), os.minor(st_dev))


def roundup(value, unit):
    return -(-value // unit) * unit


def gib(value):
    return '%.1f' % (value / float(GIB))


def main(argv):
    if len(argv) != 2 or not re.match(r'^[1-9][0-9]{0,15}$', argv[1]) or int(argv[1]) > MAX_THRESHOLD:
        print('refused: threshold_bytes must be one decimal integer in 1..2^50')
        print('parent_capacity_ok=false')
        return 2
    threshold = int(argv[1])
    out('parent_capacity_version=%d' % VERSION)
    out('observed_at=%s' % datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'))
    out('threshold_bytes=%d threshold_gib=%s' % (threshold, gib(threshold)))

    devs = {}  # st_dev -> first path seen on it

    # Pools: every pool libvirt knows, and the filesystem holding its target.
    names = virsh('pool-list', '--all', '--name')
    pools = [] if names is None else [n.strip() for n in names.splitlines() if n.strip()]
    if names is None:
        problem('pool_list_unreadable')
    elif not pools:
        problem('no_pools')
    if len(pools) > MAX_POOLS:
        problem('too_many_pools')
        pools = pools[:MAX_POOLS]
    out('pools=%d' % len(pools))
    for name in pools:
        if clean(name, NAME_RE) == 'invalid':
            problem('invalid_pool_name')
            out('pool name=invalid')
            continue
        root = parse_xml(virsh('pool-dumpxml', name), 'pool', 'pool')
        if root is None:
            out('pool name=%s unreadable' % name)
            continue
        path = clean((root.findtext('./target/path') or '').strip(), PATH_RE)
        ptype = clean(root.get('type', ''), ATTR_RE)
        dev = 'invalid'
        if path == 'invalid':
            problem('invalid_pool_path')
        else:
            try:
                st = os.stat(path)
                dev = devname(st.st_dev)
                devs.setdefault(st.st_dev, path)
            except OSError:
                problem('pool_path_missing')
                dev = 'missing'
        out('pool name=%s type=%s dev=%s path=%s' % (name, ptype, dev, path))

    # Domains and their disks.
    images = []  # (dev, growth) of writable images
    lab02_running = False
    for role, want_name, uuid in DOMAINS:
        root = parse_xml(virsh('dumpxml', uuid), 'domain', role + '_domain')
        if root is None:
            out('domain role=%s uuid=%s unreadable' % (role, uuid))
            continue
        got_name = (root.findtext('name') or '').strip()
        got_uuid = (root.findtext('uuid') or '').strip().lower()
        if got_name != want_name or got_uuid != uuid:
            problem(role + '_identity_mismatch')
            out('domain role=%s identity_mismatch name=%s uuid=%s' % (
                role, clean(got_name, NAME_RE), clean(got_uuid, re.compile(r'^[0-9a-f-]{36}$'))))
            continue
        state_text = virsh('domstate', '--reason', uuid)
        state, reason = 'unreadable', 'unreadable'
        if state_text is None:
            problem(role + '_state_unreadable')
        else:
            m = re.match(r'^([a-z ]+?)(?: \(([^()]*)\))?$', state_text.strip())
            if m:
                state = clean(m.group(1), WORD_RE)
                # libvirt prints e.g. "paused (I/O error)"; keep it as "io error".
                reason = clean((m.group(2) or 'none').lower().replace('/', ''), WORD_RE)
            else:
                state, reason = 'invalid', 'invalid'
                problem(role + '_state_invalid')
        if state == 'paused' and reason in ('io error', 'invalid'):
            problem(role + '_paused_on_io_error')
        if role == 'lab02':
            lab02_running = state == 'running'
        blk = virsh('domblkerror', uuid)
        if blk is None:
            blkerror = 'unreadable'
            problem(role + '_blkerror_unreadable')
        elif blk.strip() == 'No errors found':
            blkerror = 'none'
        else:
            blkerror = 'present'
            problem(role + '_disk_error')
        out('domain role=%s name=%s uuid=%s state=%s reason=%s blkerror=%s' % (
            role, want_name, uuid, state.replace(' ', '_'), reason.replace(' ', '_'), blkerror))
        if blkerror == 'present':
            for row in blk.strip().splitlines()[:MAX_DISKS]:
                m = re.match(r'^([a-z]{2,8}[0-9]{0,3}): ([A-Za-z ]{1,40})$', row.strip())
                out('domain_blkerror role=%s %s' % (role, ('target=%s error=%s' % (m.group(1), m.group(2).replace(' ', '_'))) if m else 'invalid'))

        disks = root.findall('./devices/disk')
        if len(disks) > MAX_DISKS:
            problem(role + '_too_many_disks')
            disks = disks[:MAX_DISKS]
        out('domain_disks role=%s count=%d' % (role, len(disks)))
        for disk in disks:
            images.extend(observe_disk(role, disk, devs))

    # Filesystems: df of each one holding a pool or an image.
    margins = []
    total_growth = 0
    for st_dev in sorted(devs):
        path = devs[st_dev]
        text = run(['df', '-B1', '--output=source,fstype,size,used,avail,target', path])
        rows = [] if text is None else text.strip().splitlines()
        fields = rows[1].split() if len(rows) == 2 else []
        growth = sum(g for d, g in images if d == st_dev)
        total_growth += growth
        if len(fields) != 6 or not all(re.match(r'^[0-9]{1,20}$', f) for f in fields[2:5]):
            problem('df_unreadable')
            out('fs dev=%s unreadable' % devname(st_dev))
            continue
        source, fstype, size, used, avail, target = fields
        target = clean(target, PATH_RE) if target != '/' else '/'
        try:
            if target == 'invalid' or os.stat(target).st_dev != st_dev:
                problem('df_mount_mismatch')
        except OSError:
            problem('df_mount_mismatch')
        avail = int(avail)
        out('fs dev=%s source=%s fstype=%s size_bytes=%s used_bytes=%s avail_bytes=%d avail_gib=%s mount=%s' % (
            devname(st_dev), clean(source, PATH_RE), clean(fstype, ATTR_RE), size, used, avail, gib(avail), target))
        margin = avail - growth
        margins.append(margin)
        out('fs_margin dev=%s avail_bytes=%d remaining_growth_bytes=%d margin_bytes=%d margin_gib=%s' % (
            devname(st_dev), avail, growth, margin, gib(margin)))
    if not margins:
        problem('no_filesystem_observed')
    if not lab02_running:
        problem('lab02_not_running')

    out('remaining_growth_bytes=%d remaining_growth_gib=%s' % (total_growth, gib(total_growth)))
    if margins:
        margin = min(margins)
        out('margin_bytes=%d margin_gib=%s' % (margin, gib(margin)))
        if margin < threshold:
            problem('margin_below_threshold')
    else:
        out('margin_bytes=unknown')
    out('problems=%s' % (','.join(problems) if problems else 'none'))
    ok = not problems
    for line in lines:
        print(line)
    print('parent_capacity_ok=%s' % ('true' if ok else 'false'))
    return 0


def observe_disk(role, disk, devs):
    """Print one disk; return [(st_dev, remaining growth)] for a writable image."""
    device = clean(disk.get('device', 'disk'), ATTR_RE)
    dtype = clean(disk.get('type', ''), ATTR_RE)
    target_el = disk.find('target')
    target = clean(target_el.get('dev', '') if target_el is not None else '', ATTR_RE)
    driver_el = disk.find('driver')
    driver = {}
    for attr in DRIVER_ATTRS:
        value = driver_el.get(attr) if driver_el is not None else None
        if value is None:
            driver[attr] = 'unset'
        elif attr in DRIVER_VALUES:
            driver[attr] = value if value in DRIVER_VALUES[attr] else 'invalid'
        else:
            driver[attr] = clean(value, ATTR_RE)
    readonly = disk.find('readonly') is not None or device == 'cdrom'
    source_el = disk.find('source')
    raw_path = source_el.get('file') if source_el is not None else None
    head = 'disk role=%s target=%s device=%s type=%s' % (role, target, device, dtype)
    out('driver role=%s target=%s %s' % (role, target, ' '.join('%s=%s' % (a, driver[a]) for a in DRIVER_ATTRS)))
    if role == 'lab02' and device == 'disk':
        ep, rp = driver['error_policy'], driver['rerror_policy']
        rp_effective = ep if rp == 'unset' and ep in ('stop', 'report', 'ignore', 'invalid') else rp
        out('lab02_disk_error_policy target=%s error_policy=%s write_error_action=%s rerror_policy=%s read_error_action=%s' % (
            target, ep, WRITE_ACTION.get(ep, 'invalid'), rp, READ_ACTION.get(rp_effective, 'invalid')))
    if device not in ('disk', 'cdrom'):
        problem(role + '_unmodeled_device')
        out(head + ' unmodeled')
        return []
    if raw_path is None and device == 'cdrom':
        out(head + ' source=empty')
        return []
    if dtype != 'file':
        problem(role + '_unmodeled_disk_type')
        out(head + ' unmodeled')
        return []
    if disk.find('transient') is not None and not readonly:
        problem(role + '_transient_disk')
        out(head + ' unmodeled_transient')
        return []
    path = clean(raw_path or '', PATH_RE)
    if path == 'invalid':
        problem(role + '_invalid_disk_path')
        out(head + ' path=invalid')
        return []
    try:
        st = os.stat(path)
        link = os.path.islink(path)
    except OSError:
        problem(role + '_disk_missing')
        out(head + ' missing path=%s' % path)
        return []
    devs.setdefault(st.st_dev, path)
    allocated = st.st_blocks * 512
    apparent = st.st_size
    # The format is the domain's, never probed from the (guest-written) contents.
    if driver['type'] not in ('raw', 'qcow2'):
        if readonly:
            out(head + ' format=%s readonly=yes allocated_bytes=%d apparent_bytes=%d remaining_growth_bytes=0 '
                'model=readonly qemu_img=skipped dev=%s path=%s' % (driver['type'], allocated, apparent, devname(st.st_dev), path))
            return []
        problem(role + '_unmodeled_format')
        out(head + ' format=%s model=unmodeled_format path=%s' % (driver['type'], path))
        return []
    info_text = run(['qemu-img', 'info', '-U', '-f', driver['type'], '--output=json', path])
    info = None
    if info_text is not None:
        try:
            info = json.loads(info_text)
        except ValueError:
            info = None
    if not isinstance(info, dict):
        problem(role + '_qemu_img_unreadable')
        out(head + ' allocated_bytes=%d apparent_bytes=%d qemu_img=unreadable path=%s' % (allocated, apparent, path))
        return []
    fmt = clean(info.get('format', ''), ATTR_RE)
    virtual = info.get('virtual-size')
    cluster = info.get('cluster-size')
    snapshots = info.get('snapshots') or []
    backing = info.get('backing-filename') or info.get('full-backing-filename')
    if type(virtual) is not int or virtual < 0 or not isinstance(snapshots, list):
        problem(role + '_qemu_img_invalid')
        virtual = -1
    growth = 0
    model = 'readonly' if readonly else fmt
    if driver['type'] != fmt:
        problem(role + '_format_mismatch')
    if virtual < 0:
        model = 'invalid'
    elif readonly:
        growth = 0
    elif fmt == 'raw':
        if virtual != apparent:
            problem(role + '_raw_size_mismatch')
        growth = max(0, virtual - allocated)
    elif fmt == 'qcow2':
        spec = info.get('format-specific')
        data = spec.get('data') if isinstance(spec, dict) and spec.get('type') == 'qcow2' else None
        if not isinstance(data, dict):
            data = {}
            problem(role + '_qcow2_info_invalid')
            model = 'invalid'
        refcount_bits = data.get('refcount-bits')
        extended_l2 = data.get('extended-l2', False)
        if (type(refcount_bits) is not int or refcount_bits < 1 or refcount_bits > 64
                or refcount_bits & (refcount_bits - 1) or extended_l2 not in (True, False)):
            problem(role + '_qcow2_info_invalid')
            model = 'invalid'
        if data.get('data-file') is not None:
            problem(role + '_qcow2_external_data_file')
            model = 'unmodeled_data_file'
        if data.get('bitmaps'):
            problem(role + '_qcow2_bitmaps')
            model = 'unmodeled_bitmaps'
        if data.get('corrupt') is True:
            problem(role + '_qcow2_corrupt')
            model = 'invalid'
        if backing:
            problem(role + '_backing_chain')
            model = 'unmodeled_backing_chain'
        if snapshots:
            problem(role + '_internal_snapshots')
            model = 'unmodeled_snapshots'
        if type(cluster) is not int or cluster < 512 or cluster & (cluster - 1):
            problem(role + '_qcow2_cluster_invalid')
            model = 'invalid'
        else:
            clusters = -(-virtual // cluster)
            l2_entry = 16 if extended_l2 is True else 8
            allowance = roundup(clusters * l2_entry, cluster) + roundup(clusters * 8, cluster) + 8 * cluster
            growth = max(0, virtual + allowance - allocated)
    else:
        problem(role + '_unmodeled_format')
        model = 'unmodeled_format'
    out('%s format=%s readonly=%s virtual_bytes=%d allocated_bytes=%d apparent_bytes=%d remaining_growth_bytes=%d '
        'remaining_growth_gib=%s snapshots=%d backing=%s model=%s dev=%s symlink=%s path=%s' % (
            head, fmt, 'yes' if readonly else 'no', virtual, allocated, apparent, growth, gib(growth),
            len(snapshots), 'yes' if backing else 'none', model, devname(st.st_dev), 'yes' if link else 'no', path))
    return [] if readonly else [(st.st_dev, growth)]


if __name__ == '__main__':
    try:
        code = main(sys.argv)
    except Exception as exc:  # never end without the verdict line
        print('problems=exception_%s' % clean(type(exc).__name__, ATTR_RE))
        print('parent_capacity_ok=false')
        code = 3
    sys.exit(code)
