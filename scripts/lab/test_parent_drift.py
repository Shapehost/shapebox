import contextlib
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest

import parent_drift as drift
from observe_network_d03_absence import PARENT_VM


def sample(at='2026-11-16T00:00:00Z', **values):
    doc = dict(observed_at=at, containers=['private-container'], services=['private-service'],
               firewall_sha256='1' * 64, firewall_normalization='private-rule', vm_uuid=PARENT_VM)
    return json.dumps(dict(doc, **values)).encode()


BASE = sample()
PIN = hashlib.sha256(BASE).hexdigest()
MIDDLE = '2026-11-16T00:00:00.000000001Z'
FINAL = sample('2026-11-16T01:00:01+01:00')


class ParentDrift(unittest.TestCase):
    def test_return_to_baseline_does_not_clear_drift(self):
        middle = sample(MIDDLE, services=['changed'], containers=[], firewall_sha256='2' * 64)
        report = drift.summarize(PIN, [BASE, middle, FINAL])
        self.assertTrue(report['final_matches'])
        self.assertFalse(report['all_samples_match'])
        self.assertEqual(report['longest_gap_ns'], 999999999)
        self.assertEqual(report['observations'][1]['changes'], dict(
            services=dict(added=1, removed=1), containers=dict(added=0, removed=1),
            firewall_sha256=True))
        self.assertNotIn('private', json.dumps(report))

    def test_normalization_change_counts_even_with_same_digest(self):
        report = drift.summarize(PIN, [BASE, sample(MIDDLE, firewall_normalization='other')])
        self.assertFalse(report['final_matches'])
        self.assertEqual(report['observations'][1]['changes'], {'firewall_normalization': True})

    def test_malformed_or_reordered_evidence(self):
        for bad in (sample(MIDDLE, services=['x', 'x']), sample(MIDDLE, containers=['']),
                    sample(MIDDLE, services=['b', 'a']), sample(MIDDLE, vm_uuid='other'),
                    sample(MIDDLE, extra=True), sample('2026-11-16T01:00:00+01:00'),
                    sample(MIDDLE).replace(b'{', b'{"services":[],'), BASE, b' ' * (drift.LIMIT + 1)):
            with self.subTest(length=len(bad)), self.assertRaises(ValueError):
                drift.summarize(PIN, [BASE, bad, FINAL])
        for series in ([], [BASE], [BASE, FINAL, sample(MIDDLE)]):
            with self.assertRaises(ValueError):
                drift.summarize(PIN, series)
        with self.assertRaises(ValueError):
            drift.summarize('0' * 64, [BASE, FINAL])

    def test_command_exit_codes_and_redaction(self):
        with tempfile.TemporaryDirectory() as root:
            a, b = Path(root) / 'a', Path(root) / 'private'
            a.write_bytes(BASE)
            for raw, status in ((FINAL, 0), (sample(MIDDLE, containers=[]), 1),
                                (b'private', 2), (None, 2)):
                if raw is None:
                    b.unlink()
                    b.symlink_to(a)
                else:
                    b.write_bytes(raw)
                output, errors = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
                    self.assertEqual(drift.main(['--baseline-sha256', PIN, str(a), str(b)]), status)
                self.assertNotIn('private', output.getvalue() + errors.getvalue())
                self.assertEqual(bool(output.getvalue()), status != 2)

    def test_retained_exports(self):
        root = Path(__file__).resolve().parents[2] / 'docs/reports/evidence/retained-13345-retirement'
        series = [drift.read_snapshot(root / ('parent-' + suffix + '.json'))
                  for suffix in ('before', 'after', 'after-disposal')]
        report = drift.summarize('7916f4d5ea9da64dd0b212bf63c2e578c3a3fc2e2387579bc23a4c9a8b4e0a3d', series)
        self.assertEqual(report['observations'][1]['changes'], {})
        self.assertEqual(report['observations'][2]['changes'], dict(
            containers=dict(added=2, removed=0), services=dict(added=1, removed=0), firewall_sha256=True))

    def test_retirement_across_staging_and_certificate_exports(self):
        evidence = Path(__file__).resolve().parents[2] / 'docs/reports/evidence'
        root = evidence / 'retained-13345-retirement'
        paths = [root / 'parent-before.json',
                 evidence / 'recovery-8136090/parent-after-staging.json',
                 evidence / 'retained-13345-certificate-preparation/parent-after.json',
                 root / 'parent-after.json', root / 'parent-after-disposal.json']
        self.assertEqual(paths[0].read_bytes(), (paths[1].parent / 'parent-before.json').read_bytes())
        report = drift.summarize('7916f4d5ea9da64dd0b212bf63c2e578c3a3fc2e2387579bc23a4c9a8b4e0a3d',
                                 map(drift.read_snapshot, paths))
        rows = report['observations']
        self.assertEqual([row['changes'] for row in rows[:-1]], [{}] * 4)
        self.assertEqual(report['longest_gap_ns'], 14613148278000)
        delta = json.loads((root / 'parent-final-delta.json').read_bytes())
        self.assertEqual(delta['before_observed_at'], rows[0]['observed_at'])
        self.assertEqual(delta['after_observed_at'], rows[-1]['observed_at'])
        self.assertTrue(delta['vm_uuid_unchanged'])
        self.assertEqual(rows[-1]['changes'], dict(
            firewall_sha256=not delta['firewall_sha256_unchanged'],
            **{key: dict(added=len(delta['added_' + key]), removed=len(delta['removed_' + key]))
               for key in ('containers', 'services')}))

    def test_guest_exec_compares_run_separately_from_original_baseline(self):
        # These earlier exports have no VM identity or normalization metadata.
        root = Path(__file__).resolve().parents[2] / 'docs/reports/evidence/m3-guest-exec-helper'
        before, after, service = (json.loads((root / ('parent-' + suffix + '.json')).read_bytes())
                                  for suffix in ('before', 'after', 'service-observation'))
        self.assertEqual(before['containers'], after['containers'])
        self.assertEqual(before['firewall_sha256'], after['firewall_sha256'])
        self.assertEqual(set(before['services']) - set(after['services']), {service['service']})
        self.assertFalse(set(after['services']) - set(before['services']))
        self.assertIn(service['service'], before['new_running_services'])
        self.assertEqual((service['result'], service['exec_main_status']), ('exit-code', 1))
        for row in (before, after):
            self.assertEqual(row['baseline_services_still_running'], 53)
            self.assertFalse(row['normalized_firewall_preserved'])
            self.assertEqual(len(row['missing_container_pairs']), 1)


if __name__ == '__main__':
    unittest.main()
