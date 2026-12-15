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
