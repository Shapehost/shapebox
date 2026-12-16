"""Derive read-only CKP-22 observer candidates offline. No transport or execution."""

import hashlib
from pathlib import Path
import sys

LAB = Path(__file__).resolve().parent
sys.path.insert(0, str(LAB))
import release_n_lab02_install_v4 as install  # noqa: E402

SOURCE = LAB / 'ckp22_lab02' / 'ckp22-observe.sh'
SOURCE_SHA256 = '9f970fdcecac21efe84e0118aa3f208c886b8be792ae34187be7253ebb422de0'


def derive(original, data_dir):
    """Bind the candidate to one data root. No detection, fallback or M5 shape."""
    if hashlib.sha256(original).hexdigest() != SOURCE_SHA256:
        raise ValueError('unreviewed observer')
    if data_dir not in (install.DATA, install.LAB_DATA):
        raise ValueError('unsupported data directory')
    state = data_dir + '/service-agent'
    previous = install.LAB_DATA.rsplit('/', 1)[1]
    helper, node = 'shapebox-helper.service', 'shapebox-node.service'
    profile = '/etc/shapebox-services/smoke-profile.json'
    old = install.LAB_DATA + '/service-agent'
    m5 = install.LAB_DATA + '/m5-desktop-runtime/service-agent'
    changes = (
        (f'#        {old} (H-N2 data-xfs shape) or\n#        {m5} (lab-image shape)',
         f'#        {state} (format 4, selected data mount only)'),
        (f'  {old}|{m5}) ;;', f'  {state}) ;;'),
        (f'STATE must be prepended as {old} or {m5}', f'STATE must be prepended as {state}'),
        (profile.replace('shapebox', previous), profile),
        (helper.replace('shapebox', previous), helper),
        (node.replace('shapebox', previous), node),
        # Only absence at the initial lstat means unbaselined. The node
        # treats disappearance during open or read as an observation error.
        ("os.open(bview['path'], os.O_RDONLY | os.O_NOFOLLOW)",
         "os.open(bview['path'], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)"),
        ("        raw = os.read(fd, 4097)", """        raw = bytearray()
        while len(raw) < 4097:
            part = os.read(fd, 4097 - len(raw))
            if not part:
                break
            raw.extend(part)"""),
        ("except FileNotFoundError:\n    bview['present'] = False", """except FileNotFoundError:
    if bview.get('present'):
        baseline_error = bview['error'] = 'host stack baseline disappeared'
    else:
        bview['present'] = False"""),
        # A matching timestamp shape alone cannot validate a calendar date.
        # TIME already constrains the year, fractional seconds and UTC offset.
        ('import hashlib, json, os, re, stat, subprocess, sys, time',
         'import datetime, hashlib, json, os, re, stat, subprocess, sys, time'),
        ('    baseline = b\n', """    datetime.datetime.fromisoformat(b['sanctioned_at'][:19])
    baseline = b
"""),
        # PostgreSQL encodes both SQL NULL and a stored JSON null as null in
        # json_build_object. Only the former means no reported capability.
        ("'host_stack', n.capabilities->'host_stack',",
         "'host_stack', n.capabilities->'host_stack',\n   'host_stack_present', (n.capabilities->'host_stack') IS NOT NULL,"),
        ("            hs = n.get('host_stack')", """            hs = n.get('host_stack')
            present = n.get('host_stack_present')
            if not isinstance(present, bool) or 'host_stack' not in n or (not present and hs is not None):
                raise ValueError('inconsistent host stack presence')"""),
        ("'reported': hs is not None})\n            if hs is not None:", "'reported': present})\n            if present:"),
        # Parse mountinfo before decoding paths. A Unicode line separator or
        # carriage return can occur in a bind root or target.
        ("raw = read_bounded(MOUNTINFO, 4 << 20, follow=True).decode('utf-8', 'replace')",
         "return parse_mount_points(read_bounded(MOUNTINFO, 4 << 20, follow=True))"),
        ("""    points = set()
    for line in raw.splitlines():
        parts = line.split(' ')
        if len(parts) > 4:
            # No octal escape to decode: PATH admits none of the characters mountinfo escapes.
            points.add(parts[4])
    return points""", r"""

def parse_mount_points(raw):
    if not raw.endswith(b'\n'):
        raise ValueError('incomplete mountinfo')
    points = set()
    for line in raw[:-1].split(b'\n'):
        head, sep, tail = line.partition(b' - ')
        left = head.split(b' ')
        right = tail.split(b' ', 2)
        if (not sep or b'\x00' in line or b'\t' in line or len(left) < 6 or b'' in left
                or not left[0].isdigit() or not left[1].isdigit() or not re.fullmatch(rb'\d+:\d+', left[2])
                or not left[3].startswith(b'/') or not left[4].startswith(b'/')
                or left[5].split(b',', 1)[0] not in (b'ro', b'rw')
                or len(right) != 3 or b'' in right):
            raise ValueError('malformed mountinfo')
        # PATH excludes every character escaped by mountinfo.
        points.add(os.fsdecode(left[4]))
    return points"""),
        # Keep database diagnostics private. A missing unit must not look
        # like a complete observation even when systemctl exits zero.
        ("    doc['psql_tail'] = clean(rows[-300:])\n", ''),
        ("'show', unit, '-p', 'ActiveState'", "'show', unit, '-p', 'LoadState', '-p', 'ActiveState'"),
        ("if k in ('ActiveState',", "if k in ('LoadState', 'ActiveState',"),
        ('        units[unit] = props', """        if r.returncode or props.get('LoadState') != 'loaded' or not all(
                props.get(k) for k in ('ActiveState', 'SubState', 'MainPID', 'NRestarts')):
            problems.append('incomplete unit observation: ' + unit)
        units[unit] = props"""),
        ("        units[unit] = {'error': type(e).__name__}",
         "        problems.append('unit observation failed: ' + unit)\n        units[unit] = {'error': type(e).__name__}"),
    )
    text = original.decode('ascii')
    for before, after in changes:
        if text.count(before) != 1:
            raise ValueError('unexpected observer layout')
        text = text.replace(before, after)
    return text.encode('ascii')


if __name__ == '__main__':
    source = SOURCE.read_bytes()
    for name, data in [('default', install.DATA), ('lab-xfs', install.LAB_DATA)]:
        print(name, hashlib.sha256(derive(source, data)).hexdigest())
