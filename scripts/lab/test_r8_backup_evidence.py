"""Private copies of R8 backup evidence, including stale data from another run."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import r8_backup_evidence as review


class BackupEvidence(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        name = 'cp-20260101T000000Z'
        snapshot = '2026-01-01T00:00:01.123456Z'
        restore = dict(tables=127, rows=0, scratch_database_dropped=True,
                       scratch_database='ac_backup_verify_'+'0'*32, duration_ms=100)
        shared = dict(snapshot_at=snapshot, encrypted=True, restore_check=restore, manifest_sha256='a'*64)
        self.status = dict(shared, format='agents-cloud-control-plane-backup-status-v1',
                           success=True, backup=name, started_at='2026-01-01T00:00:00.123456789Z',
                           finished_at='2026-01-01T00:00:05Z',
                           retention=dict(verified=2, newest_verified=name, newest_verified_snapshot_at=snapshot),
                           offsite=dict(configured=True, result='succeeded', last_success_at='2026-01-01T00:00:04Z'))
        self.record = dict(shared, format='agents-cloud-control-plane-backup-verification-v1',
                           name=name, created_at='2026-01-01T00:00:01Z', verified_at='2026-01-01T00:00:03Z',
                           encryption_key_id='c'*32, inventory=dict(tables=127, rows=0, sequences=0),
                           files={'backup.sealed': dict(bytes=1024, sha256='b'*64)})
        self.metrics = ('# HELP shapebox_backup_last_run_success Backup status\n'
                        'shapebox_backup_last_run_success 1\n'
                        'shapebox_backup_last_run_timestamp_seconds 1.7672256001234567e+09\n'
                        'shapebox_backup_last_verified_snapshot_timestamp_seconds 1767225601.123456\n'
                        'shapebox_backup_verified_backups 2\n'
                        'shapebox_backup_offsite_configured 1\n'
                        'shapebox_backup_offsite_last_success_timestamp_seconds 1767225604\n')
        self.names = 'PATH\nLANG\nLC_ALL\nPWD\n' + ''.join(n+'\n' for n in sorted(review.HOOK))
        for filename, raw in zip(review.FILES, [json.dumps(self.status), json.dumps(self.record),
                                                self.metrics, self.names]):
            path = self.root / filename
            path.write_text(raw)
            path.chmod(0o600)

    def invoke(self, good=False):
        result = subprocess.run([sys.executable, '-IB', review.__file__, self.root],
                                capture_output=True, timeout=10)
        expected = ((0, b'R8 backup records, metrics and local hook agree\n', b'') if good
                    else (1, b'', b'R8 backup evidence refused\n'))
        self.assertEqual((result.returncode, result.stdout, result.stderr), expected)

    def test_paired(self):
        self.invoke(True)

    def test_failed_or_stale_hook_with_successful_local_backup(self):
        for update in (dict(result='failed', exit_code=12), dict(result='timed_out'), dict(exit_code=1), dict(exit_code=False),
                       dict(configured=False), dict(last_success_at='2025-12-31T23:59:59Z')):
            hook = dict(self.status['offsite'], **update)
            (self.root / 'status.json').write_text(json.dumps(dict(self.status, offsite=hook)))
            self.invoke()

    def test_mismatched_entry(self):
        for update in (dict(name='cp-20251231T000000Z'), dict(manifest_sha256='c'*64),
                       dict(snapshot_at='2025-12-31T00:00:01Z'), dict(encrypted=False),
                       dict(files={}), dict(restore_check=dict(self.record['restore_check'], scratch_database_dropped=False)),
                       dict(inventory=dict(tables=127, rows=False, sequences=0)), dict(restore_check=None),
                       dict(restore_check=dict(self.record['restore_check'], rows=False)),
                       dict(inventory=dict(tables=127, rows=111, sequences=0)), dict(verified_at='2026-01-01T00:00:06Z')):
            (self.root / 'verification.json').write_text(json.dumps(dict(self.record, **update)))
            self.invoke()

    def test_stale_metrics_or_duplicate(self):
        for old in ('1.7672256001234567e+09', '1767225601.123456', '1767225604', 'success 1', 'backups 2', 'configured 1'):
            (self.root / 'shapebox_backup.prom').write_text(self.metrics.replace(old, old[:-1] + '0' if ' ' in old else '0'))
            self.invoke()
        (self.root / 'shapebox_backup.prom').write_text(self.metrics * 2)
        self.invoke()

    def test_missing_extra_or_duplicate_name(self):
        for raw in (self.names + 'OTHER_BACKUP_NAME\n', self.names + 'SHAPEBOX_BACKUP_ENTRY\n',
                    self.names + 'EXAMPLE=private-example\n', self.names.replace('SHAPEBOX_BACKUP_SEALED\n', '')):
            (self.root / 'offsite-env-names.txt').write_text(raw)
            self.invoke()

    def test_unexpected_files_and_bad_json_are_private(self):
        path = self.root / 'private-example'
        path.touch()
        self.invoke()
        path.unlink()
        doc = self.root / 'status.json'
        doc.chmod(0o644)
        self.invoke()
        doc.chmod(0o600)
        doc.write_text('{"private-example": true, "success": true,' + json.dumps(self.status)[1:])
        self.invoke()
        doc.unlink()
        doc.symlink_to(self.root / 'verification.json')
        self.invoke()
