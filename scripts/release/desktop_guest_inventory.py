"""Build unsigned SPDX 2.3 from the desktop comparison and digest-matched package records."""
import argparse
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from guest_inventory import BASE, REQUESTED, SNAPSHOT, checksums, decode, installed_packages, read, require, sha
from guest_spdx import document


DESKTOP = REQUESTED + (
    'xfce4-session xfce4-panel xfce4-settings xfdesktop4 xfwm4 xfce4-terminal thunar '
    'tigervnc-standalone-server dbus-x11 fonts-dejavu-core libgtk-3-0t64 libdbus-glib-1-2 '
    'libasound2t64 libxt6t64 libx11-xcb1 libnss3 libnspr4 libxcomposite1 libxdamage1 '
    'libxrandr2 libgbm1 x11-utils xauth').split()
SHARED = ('root.ext4', 'data.ext4', 'base.tar.gz', 'guest-agent', 'busybox', 'firefox.tar.xz',
          'packages.tsv', 'requested-package-pins.txt', 'firefox-version.txt', 'apt-inputs.sha256')
PINS = ('root.ext4', 'data.ext4', 'build-manifest.json', 'SHA256SUMS')


def verifier(raw):
    # The reviewed verifier emits a Python mapping. Match the fixed profile
    # without evaluating it or treating any text in it as a filename.
    profile = dict(version=1,
                   base_url='https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release/ubuntu-base-24.04.5-base-amd64.tar.gz',
                   snapshot_url=SNAPSHOT, source_date_epoch=1794355200, root_bytes=4 << 30,
                   template='linux-desktop', desktop_policy='rfb3.8-raw-v1', firefox_version='160.0',
                   data_bytes=1 << 30, qualified=False, reproducibility_verified=False)
    before, marker, after = raw.partition(b'== pins for the install-tool pin PR\n')
    require(marker and before.splitlines() == [
        b'check_ok builder_exit_0', b'check_ok root_0700', b'check_ok no_builder_unit_or_mount',
        b'check_ok sha256sums_all', b'check_ok sums_agent_row', b'check_ok embedded_agent',
        b'check_ok manifest', b'check_ok file_stream_enabled', b'apt_snapshot_index_files=15',
        b'check_ok apt_indexes_kept', b'check_ok hello_listed', b'check_ok hello_absent'],
        'incomplete desktop verification')
    lines = after.splitlines(keepends=True)
    require(lines[5:] == [(repr(profile) + '\n').encode(), b'CANDIDATE_OK\n'], 'unexpected desktop profile')
    pins = checksums(b''.join(lines[:5]))
    require(set(pins) == set(PINS) | {'build.log'}, 'unexpected verification pins')
    return tuple(pins[key] for key in PINS)


def inventory(builds, records):
    for directory in (builds, records):
        require(directory.is_dir() and not directory.is_symlink(), 'invalid evidence directory')
    raw = read(builds / 'desktop-comparison.json')
    report = decode(raw)
    candidates = report['candidates']
    require(isinstance(candidates, dict) and len(candidates) == 2 and report['qualified'] is False
            and all(report[key] == [] for key in ('apt_differences', 'image_differences', 'input_differences')),
            'expected two matching desktop builds')
    left, right = candidates.values()
    for key in SHARED:
        require(left[key] == right[key] and re.fullmatch('[a-f0-9]{64}', left[key]), 'inconsistent candidate digests')
    checks = {verifier(read(builds / name, 8192)) for name in ('check-a.txt', 'check-b.txt')}
    require(len(checks) == 2 and checks == {tuple(row[key] for key in PINS) for row in (left, right)}
            and left['base.tar.gz'] == BASE, 'desktop checks disagree with comparison')

    def matched(name):
        data = read(records / ('image-' + name))
        require(sha(data) == left[name], 'package evidence digest mismatch')
        return data

    require(matched('firefox-version.txt') == b'Mozilla Firefox 160.0\n', 'unexpected browser version')
    installed = installed_packages(matched('packages.tsv'), matched('requested-package-pins.txt'), DESKTOP)
    return document('desktop', left, installed, sha(raw))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('builds', type=Path)
    parser.add_argument('records', type=Path)
    args = parser.parse_args()
    try:
        doc = inventory(args.builds, args.records)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        parser.error('inconsistent or unreadable desktop evidence')
    print(json.dumps(doc, sort_keys=True, indent=2))
