"""Synthetic account facts only. No account or filesystem probes."""
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_n_account_review as review  # noqa: E402


ROOT = '/var/lib/agents-cloud/.shapebox-l08d-369368dfb1a4'
AGENT = ROOT + '/service-agent'
OLD = '/etc/.agents-cloud-recovery-old0'
FILE = OLD + '/group-only'


def fixture():
    roots = sorted(review.NEW_ROOTS) + ['/etc/.agents-cloud-recovery-old%d' % i for i in range(32)]
    archives = {path: dict(device=3, inode=i+1, kind='directory', mode=0o700, uid=0, gid=0,
                           metadata_sha256='a'*64) for i, path in enumerate(roots)}
    owned = {
        AGENT: dict(device=3, inode=41, kind='directory', mode=0o700, uid=61002, gid=61002,
                    archive=ROOT, links=2),
        FILE: dict(device=3, inode=42, kind='file', mode=0o640, uid=0, gid=61002,
                   archive=OLD, links=1),
        AGENT + '/state': dict(device=3, inode=43, kind='file', mode=0o600, uid=61002,
                              gid=0, archive=ROOT, links=1),
    }
    trees = {}
    for i, (path, gid, count) in enumerate(((review.WORKSPACE, 0, 1016), (review.HELPER, 61002, 17))):
        trees[path] = dict(device=3, inode=60+i, kind='directory', mode=0o700, uid=0, gid=gid,
                           metadata_sha256='e'*64)
        for n in range(count):
            owned[path+'/state-'+str(n)] = dict(device=3, inode=1000+i*2000+n, kind='file', mode=0o600,
                                                uid=0, gid=61002, archive=path, links=1)
    runtime = {path: dict(device=7, inode=i+1, kind=kind, mode=0o700 if kind=='directory' else 0o600,
                          uid=0, gid=61002, links=2 if kind=='directory' else 1, empty=True, in_use=False)
               for i, (path, kind) in enumerate(review.RUNTIME.items())}
    return dict(runtime=runtime, retained_trees=trees, version=1, run_id='service-split-369368dfb1a4', boot_id='12345678-4321-1234-1234-123456789abc',
                host_sha256='b'*64, retained_manifest_sha256='c'*64, archive_receipt_sha256='d'*64,
                account=review.ACCOUNT.copy(), checks=review.CHECKS.copy(), archives=archives,
                archived_service_agent=AGENT, owned_count=len(owned), owned=owned)


def same_principal_fixture():
    obj = fixture()
    machine = '1'*32
    for row in obj['runtime'].values():
        row['device'] = 25
    journals = {}
    for i in range(6):
        suffix = '' if not i else f'@{i:032x}-{i:016x}-{i:016x}'
        journals[f'/var/log/journal/{machine}/user-61002{suffix}.journal'] = dict(
            device=3, inode=5000+i, uid=0, gid=999, mode=0o640, kind='file', links=1,
            acl=[[1, 6, 4294967295], [2, 4, 61002], [4, 5, 4294967295], [8, 5, 4],
                 [16, 4, 4294967295], [32, 0, 4294967295]])
    return obj | dict(version=2, host_sha256=hashlib.sha256(machine.encode()).hexdigest(),
                      checks=dict(review.CHECKS, acl_references=6, mount_aliases=1),
                      exceptions=dict(principal=review.ACCOUNT.copy(), journal_group='systemd-journal',
                                      machine_id=machine, journals=journals, run_mounts=review.RUN_MOUNTS.copy()))


class AccountReviewTests(unittest.TestCase):
    def refused(self, obj):
        with self.assertRaises(ValueError):
            review.review(review.canonical(obj))

    def test_exact_pinned_observation_and_redaction(self):
        obj = fixture()
        pin = hashlib.sha256(review.canonical(obj)).hexdigest()
        result = review.validate(json.dumps(obj, indent=2).encode(), pin)
        self.assertEqual(result, dict(scope='offline-retained-account-review', run_id=review.RUN,
                                      applicable=False, archives=36, protected_entries=1040))
        for field in ('host_sha256', 'retained_manifest_sha256', 'archive_receipt_sha256'):
            with self.subTest(field=field), self.assertRaises(ValueError):
                review.validate(review.canonical(obj | {field: 'e'*64}), pin)
        obj['owned'][FILE]['inode'] += 10
        with self.assertRaises(ValueError):
            review.validate(review.canonical(obj), pin)

    def test_only_empty_root_private_runtime_entries(self):
        for path in review.RUNTIME:
            for field, value in [('empty', False), ('in_use', True), ('uid', 61002), ('mode', 0o640), ('links', 3)]:
                obj = fixture()
                obj['runtime'][path][field] = value
                self.refused(obj)
        obj = fixture()
        del obj['runtime']['/run/netns']
        self.refused(obj)

    def test_same_principal_exceptions_are_pinned_and_redacted(self):
        obj = same_principal_fixture()
        raw = review.canonical(obj)
        pin = hashlib.sha256(raw).hexdigest()
        result = review.validate(raw, pin)
        self.assertEqual(result['principal_scope'], 'shapebox_only')
        self.assertEqual(result['preserved_journal_acls'], 6)
        self.assertIs(result['applicable'], False)
        self.assertNotIn(obj['exceptions']['machine_id'], json.dumps(result))
        row = next(iter(obj['exceptions']['journals'].values()))
        row['inode'] = 6000
        with self.assertRaises(ValueError):
            review.validate(review.canonical(obj), pin)
        for key in ('name', 'group', 'uid', 'gid'):
            obj = same_principal_fixture()
            obj['exceptions']['principal'][key] = 'other' if key in ('name', 'group') else 61003
            self.refused(obj)
        self.refused(same_principal_fixture() | dict(version=1))
        self.refused(same_principal_fixture() | dict(checks=review.CHECKS))
        self.refused(same_principal_fixture() | dict(host_sha256='e'*64))

    def test_journal_identity_and_read_only_acl(self):
        for change in (dict(uid=61002), dict(gid=4), dict(mode=0o660), dict(kind='symlink'),
                       dict(links=2), dict(links=True), dict(inode=5001)):
            obj = same_principal_fixture()
            next(iter(obj['exceptions']['journals'].values())).update(change)
            self.refused(obj)
        for entry in ([2, 6, 61002], [8, 4, 61002], [2, 4, 61003], [2, 4.0, 61002]):
            obj = same_principal_fixture()
            next(iter(obj['exceptions']['journals'].values()))['acl'][1] = entry
            self.refused(obj)
        for target in ('system.journal', 'user-61003.journal', 'user-61002.journal~',
                       'user-61002@other.journal', '../user-61002.journal', None):
            obj = same_principal_fixture()
            journals = obj['exceptions']['journals']
            path = next(iter(journals))
            value = journals.pop(path)
            if target:
                journals[path.rpartition('/')[0] + '/' + target] = value
            self.refused(obj)

    def test_only_exact_netns_self_bind(self):
        run, netns = review.RUN_MOUNTS
        for mounts in ([run], [run, netns, netns], [run, netns.replace('/netns ', '/other ')],
                       [run, netns.replace('55 28', '55 29')], [run, netns.replace('0:25', '0:26')],
                       [run, netns.replace('tmpfs', 'ext4')], [run, netns.replace('/run/netns', '/tmp/other')]):
            obj = same_principal_fixture()
            obj['exceptions']['run_mounts'] = mounts
            self.refused(obj)
        obj = same_principal_fixture()
        obj['runtime']['/run/netns']['device'] = 26
        self.refused(obj)

    def test_pre_archive_binding(self):
        from test_release_n_retained_manifest import fixture as previous, pin
        prior = previous()
        raw = review.canonical(prior)
        obj = fixture()
        obj.update(host_sha256=prior['host_sha256'], boot_id=prior['boot_id'],
                   retained_manifest_sha256=pin(prior))
        obj['archives'] = {path: obj['archives'][path] for path in review.NEW_ROOTS}
        obj['archives'].update(prior['preserve_anchors'])
        obj['owned'][AGENT]['inode'] = prior['installation'][review.DATA+'/service-agent']['inode']
        old = next(iter(prior['preserve_anchors']))
        obj['owned'][old+'/state'] = obj['owned'].pop(FILE) | dict(archive=old)
        review.validate(review.canonical(obj), pin(obj), retained_raw=raw)
        for row, key, value in ((obj, 'host_sha256', '0'*63+'1'), (obj, 'retained_manifest_sha256', 'd'*64),
                                (obj['owned'][AGENT], 'inode', 300), (obj['archives'][old], 'inode', 400)):
            original = row[key]
            row[key] = value
            with self.assertRaises(ValueError):
                review.validate(review.canonical(obj), pin(obj), retained_raw=raw)
            row[key] = original

    def test_incomplete_or_changed_identity(self):
        for field, change in (('version', True), ('run_id', 'service-split-000000000000'),
                              ('boot_id', '0'*36), ('owned_count', 2), ('archived_service_agent', FILE)):
            self.refused(fixture() | {field: change})
        for section in ('account', 'checks'):
            for key, value in fixture()[section].items():
                with self.subTest(section=section, key=key):
                    obj = fixture()
                    obj[section][key] = {bool: 1, str: 'changed', int: False, list: ['extra']}[type(value)]
                    self.refused(obj)
                    del obj[section][key]
                    self.refused(obj)

    def test_reused_id_exposure_outside_archives(self):
        for path in ('/var/lib/agents-cloud/reports/left', '/tmp/owned', OLD + '-other/group-only',
                     OLD + '/../../escaped', OLD + '/./state', OLD + '//state', OLD + '/state\x00',
                     OLD + '/state/', OLD + '/' + 'a'*256):
            with self.subTest(path=path):
                obj = fixture()
                obj['owned'][path] = obj['owned'].pop(FILE)
                self.refused(obj)
        for change in (dict(links=2), dict(links=True), dict(device=4), dict(inode=41), dict(inode=1),
                       dict(kind='symlink'), dict(kind='fifo'), dict(mode=0o4640), dict(gid=0),
                       dict(archive=ROOT), dict(uid=False)):
            with self.subTest(change=change):
                obj = fixture()
                obj['owned'][FILE].update(change)
                self.refused(obj)

    def test_only_exact_retained_trees_are_private_and_unchanged(self):
        for root in (review.WORKSPACE, review.HELPER):
            for change in (dict(uid=61002), dict(gid=1), dict(mode=0o710), dict(kind='symlink')):
                obj = fixture()
                obj['retained_trees'][root].update(change)
                self.refused(obj)
            obj = fixture()
            del obj['owned'][root+'/state-0']
            obj['owned_count'] -= 1
            self.refused(obj)
            obj = fixture()
            obj['owned'][root+'-other/state-0'] = obj['owned'].pop(root+'/state-0')
            self.refused(obj)
            obj = fixture()
            pin = hashlib.sha256(review.canonical(obj)).hexdigest()
            obj['retained_trees'][root]['metadata_sha256'] = 'f'*64
            with self.assertRaises(ValueError):
                review.validate(review.canonical(obj), pin)
        obj = fixture()
        obj['retained_trees']['/var/lib/other'] = obj['retained_trees'][review.HELPER]
        self.refused(obj)

    def test_archive_root_boundaries(self):
        for change in (dict(uid=61002), dict(gid=61002), dict(mode=0o750), dict(kind='symlink'),
                       dict(metadata_sha256='0'*64)):
            obj = fixture()
            obj['archives'][ROOT].update(change)
            self.refused(obj)
        for path in ('/tmp/.agents-cloud-recovery-test', '/etc/.shapebox-l08d-other', '/etc/../private'):
            obj = fixture()
            obj['archives'][path] = obj['archives'].pop(OLD)
            obj['owned'][path+'/group-only'] = obj['owned'].pop(FILE) | dict(archive=path)
            self.refused(obj)
        obj = fixture()
        del obj['archives']['/opt/.shapebox-l08d-369368dfb1a4']
        self.refused(obj)
        obj = fixture()
        obj['owned'][ROOT+'/unrelated'] = obj['owned'].pop(FILE) | dict(archive=ROOT)
        self.refused(obj)

    def test_duplicate_keys_size_limits_and_private_errors(self):
        data = review.canonical(fixture())
        for raw in (b'{"version":1,'+data[1:], b' '*(review.LIMIT+1), b'\xff'):
            with self.assertRaises(ValueError):
                review.review(raw)
        with patch.object(review, 'MAX_ENTRIES', 2):
            self.refused(fixture())
        out, err = io.StringIO(), io.StringIO()
        with patch.object(sys, 'argv', ['review', 'e'*64]), \
                patch.object(sys, 'stdin', io.TextIOWrapper(io.BytesIO(data))), \
                redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(review.main(), 2)
        self.assertEqual(out.getvalue(), '')
        self.assertEqual(err.getvalue(), 'account review refused\n')


if __name__ == '__main__':
    unittest.main()
