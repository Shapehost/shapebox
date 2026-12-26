#!/usr/bin/env python3
"""Offline G-DR1 review for a fresh format-4 lab install. Never applies a plan.

Use Python 3.12 -I -B. Give --fixture an absolute physical, private 0700
directory with no other writers and exactly two 0400 or 0600 files:

* installer.json is the exact stdout of release_n_lab02_install_v4.py after
  its successful release check. Supply the independently retained review_sha256
  field as --review-sha256. This planner does not execute the verifier again.
* budget.json binds rev and record_sha256 from the approved release to
  retention (all five schedule fields), entry_bytes, staging_bytes, free_bytes
  and reserve_bytes. Supply the independent file hash as --budget-sha256.
  See test_release_n_backup_plan.py for a complete synthetic budget.

Use conservative upper bounds for either copy of one entry including metadata and
for the peak additional working space during one run including plaintext
and sealed copies. Supply available bytes on the empty backup filesystem
and the headroom to preserve. Account for other users, failed entries and
scratch database space separately. No host measurements are made here.
Only the nested schedule is input to cprecovery.LoadSchedule. A successful
comparison grants no authority to provision a role, key, file or service.
"""
import argparse
import json
import os
from pathlib import Path
import sys

LAB = Path(__file__).resolve().parent
sys.path.insert(0, str(LAB))
import r8_sweep_review as sweep  # noqa: E402
import release_n_lab02_install_v4 as installer  # noqa: E402
import release_n_stage as stage  # noqa: E402
from release_n_build import FORMAT4_UNIT_PINS, REV_RE, SHA_RE, Refused, record_text, require  # noqa: E402
from release_n_migrations import reject_number  # noqa: E402


def decode(raw):
    obj = json.loads(raw.decode('utf-8'), object_pairs_hook=installer.unique,
                     parse_float=reject_number, parse_constant=reject_number,
                     parse_int=installer.service_integer)
    require(isinstance(obj, dict), 'expected object')
    return obj


def check_capacity(budget):
    sizes = {'entry_bytes', 'staging_bytes', 'free_bytes', 'reserve_bytes'}
    installer.fields(budget, sizes | {'rev', 'record_sha256', 'retention'}, 'budget')
    bounds = dict(daily=(2, 366), weekly=(0, 520), max_total_bytes=(1 << 30, (1 << 63) - 1),
                  max_deletions_per_run=(1, 1024), keep_failed_attempts=(1, 32))
    policy = budget['retention']
    installer.fields(policy, set(bounds), 'retention')
    for key, (low, high) in bounds.items():
        require(type(policy[key]) is int and low <= policy[key] <= high, 'invalid retention')
    require(all(type(budget[k]) is int and 0 < budget[k] < 1 << 63 for k in sizes), 'invalid size')
    cap = policy['max_total_bytes']
    require(cap >= 2 * budget['entry_bytes'], 'two entries exceed cap')
    # Sealing writes the entire encrypted copy before removing plaintext.
    # Both coexist with the retained set until the verification step ends.
    require(budget['staging_bytes'] >= 2 * budget['entry_bytes'], 'staging too small')
    required = cap + budget['staging_bytes'] + budget['reserve_bytes']
    require(required <= budget['free_bytes'], 'insufficient backup headroom')
    return {**{k: budget[k] for k in sizes}, 'required_free_bytes': required}


def checked_installer(raw, review_pin):
    """Check the exact installation review shared by offline consumers."""
    plan = decode(raw)
    require(raw == record_text(plan).encode() and plan.pop('review_sha256') == review_pin
            and installer.digest(record_text(plan).encode()) == review_pin, 'installer review differs')
    require(plan['scope'] == 'offline-fresh-install-review' and plan['applicable'] is False
            and REV_RE.fullmatch(plan['rev'])
            and SHA_RE.fullmatch(plan['record_sha256'])
            and SHA_RE.fullmatch(plan['approval_sha256']) and SHA_RE.fullmatch(plan['archive_sha256']),
            'wrong review or release')
    cp = plan['control_plane']
    programs = cp['binaries']
    installer.fields(programs, {'/opt/shapebox/bin/' + name for name in
                                 ('control-plane', 'control-plane-recovery', 'shapebox')}, 'programs')
    require(all(SHA_RE.fullmatch(v) for v in programs.values()) and cp['account'] == 'shapebox-cp'
            and cp['unit'] == 'share/systemd/shapebox-control-plane.service'
            and cp['packaging_sha256'] == FORMAT4_UNIT_PINS, 'unexpected release layout')
    return plan


def review(directory, review_pin, budget_pin):
    with stage.private_directory(directory, os.geteuid()) as fd:
        require(set(os.listdir(fd)) == {'installer.json', 'budget.json'}, 'unexpected files')
        raw = sweep.read(fd, 'budget.json', 4096)
        require(installer.digest(raw) == budget_pin, 'budget changed')
        budget = decode(raw)
        capacity = check_capacity(budget)
        raw = sweep.read(fd, 'installer.json', 1 << 20)
    plan = checked_installer(raw, review_pin)
    require(plan['rev'] == budget['rev'] and plan['record_sha256'] == budget['record_sha256'],
            'wrong budget release')
    cp = plan['control_plane']
    programs = cp['binaries']
    schedule = dict(version=1, server_config='/etc/shapebox/control-plane.json',
                    backup_root='/var/lib/shapebox-backup', postgres_bin='/usr/lib/postgresql/16/bin',
                    verify_database_url_file='/etc/shapebox/backup-verify.url',
                    encryption_key_file='/etc/shapebox/backup.key',
                    metrics_textfile='/var/lib/shapebox-backup-metrics/shapebox_backup.prom',
                    timeout='1h', retention=budget['retention'])
    return dict(scope='offline-format4-backup-plan', applicable=False, rev=plan['rev'],
                review_sha256=review_pin, record_sha256=plan['record_sha256'], budget_sha256=budget_pin,
                archive_sha256=plan['archive_sha256'], binaries=programs, account=cp['account'],
                packaging_sha256=cp['packaging_sha256'], capacity=capacity,
                schedule_path='/etc/shapebox/backup.json', schedule=schedule,
                schedule_sha256=installer.digest(record_text(schedule).encode()),
                outstanding=['verify installed binaries and units against the approved release',
                             'review storage headroom, scratch role, protected URL and separate sealing key custody',
                             'review installation, rollback, timer activation and service results',
                             'confirm two retained verified entries with distinct database snapshot_at UTC dates'])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in ('fixture', 'review-sha256', 'budget-sha256'):
        parser.add_argument('--' + name, required=True)
    args = parser.parse_args(argv)
    try:
        plan = review(args.fixture, args.review_sha256, args.budget_sha256)
    except (Refused, stage.Refused, OSError, ValueError, KeyError, TypeError, RecursionError):
        print('offline backup plan refused', file=sys.stderr)
        return 2
    sys.stdout.write(record_text(plan))
    return 0


if __name__ == '__main__':
    sys.exit(main())
