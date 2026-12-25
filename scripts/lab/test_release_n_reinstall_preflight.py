"""Synthetic baseline observations only. No account or service probes."""
import ast
import copy
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

LAB = Path(__file__).resolve().parent
sys.path.insert(0, str(LAB))
import release_n_reinstall_preflight as check  # noqa: E402
import service_split_smoke as smoke  # noqa: E402


def baseline():
    account = dict.fromkeys(check.LOOKUPS)
    account.update(initgroups=None, home_absent=True, numeric_records_match=None)
    return dict(version=1, account=account, paths=dict.fromkeys(check.PATHS, 'absent'),
                units={u: dict(load_state='not-found', active_state='inactive', main_pid=0,
                               fragment_path='', drop_ins=[], unit_file_state='') for u in check.UNITS},
                storage=dict(free_bytes=64 << 30, protected_data_reports_runs=True),
                teardown=dict(archive_anchor_present=False, journal_present=False, verification=None))


def baseline_v2(system=0, data=0, journal=False, rc=0):
    markers = dict(system_anchors=system, data_anchors=data, teardown_journal_present=journal)
    return dict(baseline(), version=2, teardown=dict(marker_rc=rc, markers=markers, verification=None))


def retained():
    doc = baseline()
    doc['account'].update(shapebox_user=check.USER.copy(), uid_61002=check.USER.copy(),
                          shapebox_group=check.GROUP.copy(), gid_61002=check.GROUP.copy(),
                          initgroups=[61002], numeric_records_match=True)
    doc['teardown'].update(archive_anchor_present=True, journal_present=True,
                           verification=dict(status='verified', checked=18, problems=[]))
    return doc


def assess(doc):
    return check.assess(json.dumps(doc).encode())


RETAINED_REVIEW = {
    'installation_attribution': 'not_verified',
    'two_admin_approval_per_installation': 'not_verified',
    'archive_changes_authorized': False,
}


class DefaultMountTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.approval = Path(tmp.name) / 'approval.json'
        self.target = dict(machine_id_hash='a'*64, boot_id='11111111-2222-3333-4444-555555555555',
                           filesystem_uuid='aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
                           mount_id='74', data_device=2049, data_inode=128)
        self.approve(target=self.target)

    def approve(self, **fields):
        raw = json.dumps(fields).encode()
        self.approval.write_bytes(raw)
        self.approval.chmod(0o600)
        self.pin = hashlib.sha256(raw).hexdigest()

    def observation(self, **counts):
        o = baseline_v2(**counts)
        data = '/var/lib/shapebox'
        o['version'] = 3
        o['paths'] = {path.replace(check.DATA + '/', data + '/'): 'absent' for path in check.PATHS}
        for path in (check.DATA, data + '/service-upgrade', data + '/workspace', data + '/recovery-registry', data + '/release-n-runtime'):
            o['paths'][path] = 'absent'
        o['storage'].update(data_dir=data, target=self.target.copy())
        prior = o['teardown']
        prior['markers'] = dict(version=3, data_dir=data, target=self.target.copy(),
                                legacy_root_absent=True, counts=prior['markers'])
        return o

    def review(self, o):
        return check.assess(json.dumps(o).encode(), default_approval=(self.approval, self.pin))

    def test_default_mount_requires_explicit_mode_and_matching_private_approval(self):
        o = self.observation()
        self.assertEqual(self.review(o), dict(assess(baseline_v2()), scope='offline-default-mount-baseline-v3'))
        for old in (baseline(), baseline_v2()):
            with self.assertRaises(ValueError):
                self.review(old)
        with self.assertRaises(ValueError):
            assess(o)
        self.approve(data_dir='/var/lib/shapebox', target=self.target)
        for pin, mode, accepted in ((self.pin, 0o600, True), ('0'*64, 0o600, False),
                                    (self.pin, 0o644, False)):
            self.approval.chmod(mode)
            proc = subprocess.run([sys.executable, '-IB', check.__file__, '--require-v3', str(self.approval), pin],
                                  input=json.dumps(o).encode(), capture_output=True, timeout=5)
            self.assertNotIn(self.target['boot_id'].encode(), proc.stdout + proc.stderr)
            self.assertEqual(proc.returncode, 0 if accepted else 2)
            if accepted:
                self.assertFalse(json.loads(proc.stdout)['applicable'])
            else:
                self.assertEqual(proc.stdout, b'')

    def test_default_mount_refuses_legacy_or_ambiguous_evidence(self):
        for value in (False, None, 1, 'true'):
            o = self.observation()
            o['teardown']['markers']['legacy_root_absent'] = value
            with self.assertRaises(ValueError):
                self.review(o)
        for spelling in (check.DATA, '/var/lib/shapebox/', '/var/lib//shapebox', None):
            self.approve(data_dir=spelling, target=self.target)
            with self.assertRaises(ValueError):
                self.review(self.observation())
        self.approve(target=self.target)
        for path in (check.DATA, '/var/lib/shapebox/service-upgrade', '/var/lib/shapebox/service-agent', '/var/lib/shapebox/recovery-registry',
                     '/var/lib/shapebox/release-n-runtime', '/var/lib/shapebox/workspace'):
            o = self.observation()
            for state in ('present', 'dangling_link'):
                o['paths'][path] = state
                self.assertEqual(self.review(o)['blockers'], [path])
            del o['paths'][path]
            with self.assertRaises(ValueError):
                self.review(o)
        o = self.observation()
        o['paths'] = baseline_v2()['paths']
        with self.assertRaises(ValueError):
            self.review(o)

    def test_marker_and_storage_bind_same_host_boot_and_device(self):
        for field in ('storage', 'markers'):
            for key, changed in dict(machine_id_hash='b'*64, boot_id=self.target['filesystem_uuid'],
                                     filesystem_uuid=self.target['boot_id'], mount_id='75', data_device=2050,
                                     data_inode=129).items():
                o = self.observation()
                section = o['storage'] if field == 'storage' else o['teardown']['markers']
                section['target'][key] = changed
                with self.subTest(field=field, key=key), self.assertRaises(ValueError):
                    self.review(o)
            section['target'] = self.target.copy()
            section['target']['data_device'] = 2049.0
            with self.assertRaises(ValueError):
                self.review(o)
            section['target'] = self.target.copy()
            section['data_dir'] = check.DATA
            with self.assertRaises(ValueError):
                self.review(o)
        o = self.observation()
        o['teardown']['markers']['version'] = 3.0
        with self.assertRaises(ValueError):
            self.review(o)

    def test_target_approval_and_receipt_do_not_verify_installation_ownership(self):
        self.assertNotIn('retained_review', self.review(self.observation()))
        doc = self.observation(system=3, data=1, journal=True, rc=1)
        doc['teardown']['verification'] = retained()['teardown']['verification']
        result = self.review(doc)
        self.assertEqual(result['retained_review'], RETAINED_REVIEW)
        self.assertEqual(result['blockers'], ['previous_teardown_requires_review'])
        self.assertFalse(result['applicable'])

    def test_marker_counts_are_mandatory_and_still_block(self):
        for o in (self.observation(system=24, data=8, rc=1), self.observation(journal=True, rc=1)):
            self.assertIn('previous_teardown_requires_review', self.review(o)['blockers'])
        o = self.observation()
        o['teardown'] = baseline_v2()['teardown']
        for bad in (o, self.observation(rc=2), self.observation(data=1), self.observation(system=-1, rc=1)):
            with self.assertRaises(ValueError):
                self.review(bad)


class MarkerTests(unittest.TestCase):
    def test_wire_fields_and_limits_match_go_observer(self):
        package = LAB.parents[1] / 'internal/nodeteardown'
        source = (package / 'markers.go').read_text()
        fields = source.split('type RetainedMarkers struct {', 1)[1].split('}', 1)[0]
        self.assertEqual(set(re.findall(r'json:"(\w+)"', fields)), baseline_v2()['teardown']['markers'].keys())
        self.assertIn('return []string{"/etc", "/opt", "/var/lib"}', source)
        self.assertRegex((package / 'planner_linux.go').read_text(), rf'\bmaxListing\s*=\s*{check.MAX_LISTING}\b')
        self.assertIn('dirNames(fd, maxListing)', (package / 'markers_linux.go').read_text())
        observer = (LAB / 'teardown-baseline/main_linux.go').read_text()
        self.assertIn(f'ObserveRetainedMarkers("{check.DATA}")', observer)

    def test_any_marker_blocks_including_observed_lab02_counts(self):
        self.assertEqual(assess(baseline_v2()), assess(baseline()))
        for counts in [(24, 8, False), (1, 0, False), (0, 1, False), (0, 0, True),
                       (196607, 65536, False), (196607, 65535, True)]:
            with self.subTest(counts=counts):
                result = assess(baseline_v2(*counts, rc=1))
                self.assertIn('previous_teardown_requires_review', result['blockers'])
                self.assertIn('missing_verification', result['blockers'])
                self.assertFalse(result['applicable'])

    def test_verification_never_clears_markers(self):
        doc = baseline_v2(3, 1, True, 1)
        doc['teardown']['verification'] = retained()['teardown']['verification']
        self.assertEqual(assess(doc)['blockers'], ['previous_teardown_requires_review'])
        doc['teardown']['verification']['status'] = 'failed'
        self.assertIn('failed_verification', assess(doc)['blockers'])
        doc = baseline_v2()
        doc['teardown']['verification'] = retained()['teardown']['verification']
        self.assertIn('incomplete_teardown_evidence', assess(doc)['blockers'])

    def test_prior_history_reports_limits_even_without_matching_markers(self):
        for clean in (baseline(), baseline_v2()):
            self.assertNotIn('retained_review', assess(clean))
        orphan = baseline_v2()
        orphan['teardown']['verification'] = retained()['teardown']['verification']
        for doc in (retained(), orphan, baseline_v2(24, 8, False, 1), baseline_v2(journal=True, rc=1)):
            with self.subTest(teardown=doc['teardown']):
                result = assess(doc)
                self.assertEqual(result['retained_review'], RETAINED_REVIEW)
                self.assertFalse(result['applicable'])
                self.assertIn('previous_teardown_requires_review', result['blockers'])

    def test_retained_review_is_output_only(self):
        for location in ((), ('teardown',), ('teardown', 'verification')):
            with self.subTest(location=location):
                doc = retained()
                part = doc
                for field in location:
                    part = part[field]
                part['retained_review'] = dict(RETAINED_REVIEW, archive_changes_authorized=True)
                with self.assertRaises(ValueError):
                    assess(doc)

    def test_invalid_or_inconsistent_marker_evidence_refused(self):
        for bad in (baseline_v2(rc=1), baseline_v2(rc=2), baseline_v2(rc=False), baseline_v2(rc=0.0),
                    baseline_v2(1), baseline_v2(data=1), baseline_v2(journal=True), baseline_v2(1, rc=2),
                    baseline_v2(196608, rc=1), baseline_v2(0, 65537, rc=1), baseline_v2(0, 65536, True, 1),
                    baseline_v2(journal=0), dict(baseline(), version=2), dict(baseline_v2(), version=1)):
            with self.subTest(teardown=bad['teardown']), self.assertRaises(ValueError):
                assess(bad)
        for key in ('system_anchors', 'data_anchors'):
            for value in (False, None, '0', 0.0, -1):
                doc = baseline_v2()
                doc['teardown']['markers'][key] = value
                with self.assertRaises(ValueError):
                    assess(doc)
        for nested in (False, True):
            doc = baseline_v2()
            section = doc['teardown']['markers'] if nested else doc['teardown']
            for key in list(section):
                saved = section.pop(key)
                with self.assertRaises(ValueError):
                    assess(doc)
                section[key] = saved
            section['extra'] = 1
            with self.assertRaises(ValueError):
                assess(doc)
        duplicate = json.dumps(baseline_v2()).replace('"system_anchors": 0', '"system_anchors": 24, "system_anchors": 0')
        with self.assertRaises(ValueError):
            check.assess(duplicate.encode())

    def test_strict_cli_rejects_v1_or_failed_observer(self):
        for doc, rc, valid in ((baseline_v2(), 0, True), (baseline_v2(24, 8, False, 1), 2, True),
                               (baseline(), 2, False), (baseline_v2(rc=2), 2, False)):
            proc = subprocess.run([sys.executable, '-I', '-B', check.__file__, '--require-v2'],
                                  input=json.dumps(doc).encode(), capture_output=True, timeout=5)
            self.assertEqual(proc.returncode, rc)
            if valid:
                self.assertFalse(json.loads(proc.stdout)['applicable'])
            else:
                self.assertEqual(proc.stdout, b'')


class ReinstallTests(unittest.TestCase):
    def test_exact_fresh_fixture_probe_set(self):
        # Record probes from the existing fresh-run check without contacting
        # systemd, NSS or the host filesystem. Include its caller's owned paths.
        source = ast.parse((LAB / 'service_split_smoke.py').read_text())
        paths, units = set(), set()
        owned, = [node.value for node in ast.walk(source) if isinstance(node, ast.Assign)
                  and any(isinstance(t, ast.Name) and t.id == 'owned_paths' for t in node.targets)]
        self.assertIsInstance(owned, ast.List)
        args = []
        for item in owned.elts:
            self.assertEqual(item.func.id, 'Path')
            args.append(Path(ast.literal_eval(item.args[0])))

        def absent(path):
            paths.add(str(path))
            raise FileNotFoundError

        def show(argv, **kwargs):
            self.assertEqual(argv[:2], ['systemctl', 'show'])
            units.add(argv[2])
            return SimpleNamespace(returncode=4, stdout=b'not-found')

        with patch.object(Path, 'lstat', absent), patch.object(smoke.subprocess, 'run', side_effect=show), \
                patch('pwd.getpwuid', side_effect=KeyError), patch('pwd.getpwnam', side_effect=KeyError), \
                patch('grp.getgrgid', side_effect=KeyError), patch('grp.getgrnam', side_effect=KeyError):
            smoke.require_empty_installation(args)
            with patch('pwd.getpwuid', return_value=object()), self.assertRaisesRegex(RuntimeError, 'account'):
                smoke.require_empty_installation(args)
        self.assertEqual(check.PATHS, paths)
        self.assertEqual(check.UNITS, units)

    def test_retained_identity_and_teardown_are_independent_blockers(self):
        doc = retained()
        result = assess(doc)
        self.assertFalse(result['applicable'])
        self.assertEqual(result['account'], 'matches_preprovisioned')
        self.assertEqual(result['blockers'], ['dedicated_account', 'previous_teardown_requires_review'])
        doc['account'] = baseline()['account']
        self.assertEqual(assess(doc)['blockers'], ['previous_teardown_requires_review'])
        doc['teardown'] = baseline()['teardown']
        self.assertEqual(assess(doc)['blockers'], [])

    def test_account_alias_missing_mapping_and_privilege_changes(self):
        for field in check.LOOKUPS:
            doc = retained()
            doc['account'][field] = {} if field.startswith('legacy') else None
            self.assertEqual(assess(doc)['account'], 'refuse')
        for field, value in [('initgroups', []), ('initgroups', [61002, 0]), ('numeric_records_match', False),
                             ('home_absent', False), ('initgroups', [61002.0])]:
            doc = retained()
            doc['account'][field] = value
            self.assertEqual(assess(doc)['account'], 'refuse')
        for field, value in [('uid', 61002.0), ('gid', 0), ('home', '/srv/shapebox'),
                             ('shell', '/bin/sh'), ('name', 'other')]:
            doc = retained()
            for row in ('shapebox_user', 'uid_61002'):
                doc['account'][row][field] = value
            self.assertEqual(assess(doc)['account'], 'refuse')
        doc = retained()
        doc['account']['shapebox_group']['members'] = ['other']
        self.assertEqual(assess(doc)['account'], 'refuse')

    def test_each_path_and_unit_blocks(self):
        for path in check.PATHS:
            doc = baseline()
            doc['paths'][path] = 'dangling_link'
            self.assertEqual(assess(doc)['blockers'], [path])
        for unit in check.UNITS:
            for field, value in [('load_state', 'loaded'), ('main_pid', False), ('main_pid', 17),
                                 ('active_state', 'activating'), ('fragment_path', '/unit'),
                                 ('drop_ins', ['override']), ('unit_file_state', 'masked')]:
                doc = baseline()
                doc['units'][unit][field] = value
                self.assertEqual(assess(doc)['blockers'], [unit])

    def test_storage_and_teardown_evidence(self):
        for field, value in [('free_bytes', (64 << 30) - 1), ('protected_data_reports_runs', False)]:
            doc = baseline()
            doc['storage'][field] = value
            self.assertEqual(assess(doc)['blockers'], ['storage'])
        for field, value in [('checked', True), ('checked', 0), ('problems', ['private-detail']), ('status', 'failed')]:
            doc = retained()
            doc['teardown']['verification'][field] = value
            self.assertIn('failed_verification', assess(doc)['blockers'])
            self.assertNotIn('private-detail', str(assess(doc)))
        doc = retained()
        doc['teardown'].update(verification=None, journal_present=False)
        self.assertIn('missing_verification', assess(doc)['blockers'])
        self.assertIn('incomplete_teardown_evidence', assess(doc)['blockers'])

    def test_missing_unknown_and_unbounded_input_refused(self):
        doc = baseline()
        for section in doc:
            if isinstance(doc[section], dict):
                broken = copy.deepcopy(doc)
                broken[section].popitem()
                with self.assertRaises(ValueError):
                    assess(broken)
        for raw in (b'{"version":1,"version":1}', b'{}', b' ' * (check.LIMIT + 1), b'\xff'):
            with self.assertRaises(ValueError):
                check.assess(raw)

    def test_cli_redacts_errors_and_never_grants_apply(self):
        for raw, status in [(json.dumps(baseline()).encode(), 0), (json.dumps(retained()).encode(), 2),
                            (b'{"private-detail":true}', 2), (b'[' * 5000, 2)]:
            proc = subprocess.run([sys.executable, '-I', '-B', check.__file__], input=raw,
                                  capture_output=True, timeout=5)
            self.assertEqual(proc.returncode, status)
            self.assertNotIn(b'private-detail', proc.stderr + proc.stdout)
            if proc.stdout:
                result = json.loads(proc.stdout)
                self.assertFalse(result['applicable'])
                if status == 2:
                    self.assertEqual(result['retained_review'], RETAINED_REVIEW)


if __name__ == '__main__':
    unittest.main()
