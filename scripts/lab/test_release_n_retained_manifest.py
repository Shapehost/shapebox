"""Offline retained archive scope regression tests with synthetic facts only."""
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_n_retained_manifest as tool  # noqa: E402


def pin(obj):
    return hashlib.sha256(tool.canonical(obj)).hexdigest()


def fixture():
    boot = '12345678-9abc-4def-b012-3456789abcde'
    plan = 'a' * 64
    paths = {}
    for i, (path, status) in enumerate(tool.UNITS.items(), 1):
        paths[path] = dict(device=3, inode=i, uid=0, gid=0, mode=0o644, kind='file', links=1,
                           sha256=pin(path), plan_unit_sha256=pin(path), unit_file_state=status,
                           active_state='inactive', main_pid=0, drop_ins=[], pending_jobs=[], cgroup_empty=True)

    def directory(i, path, owner=0, mode=0o700):
        return dict(device=3, inode=i, uid=owner, gid=owner, mode=mode, kind='directory',
                    metadata_sha256=pin(path))

    for i, (path, (owner, mode)) in enumerate(tool.DIRECTORIES.items(), 10):
        paths[path] = directory(i, path, owner, mode)
    anchors = {}
    for root in ('/etc', '/opt', '/var/lib', tool.DATA):
        for number in range(8):
            prefix = '.recovery-' if root == tool.DATA else '.agents-cloud-recovery-'
            path = root + '/' + prefix + 'older-' + str(number)
            anchors[path] = directory(100 + len(anchors), path)
    return dict(version=1, run_id=tool.RUN, failed=True, host_sha256='e' * 64, boot_id=boot,
                node_id='a' * 32, schema='node_smoke_0123456789ab', plan_sha256=plan,
                intent_plan_sha256=plan, complete_plan_sha256=plan, result_sha256='c' * 64,
                cleanup_receipt_sha256='d' * 64, agent_sha256=tool.AGENT,
                network=dict(boot_id=boot, original_sha256='f' * 64, current_sha256='f' * 64,
                             journal_files=['complete.json', 'intent.json', 'rollback.json', 'rolled-back.json']),
                account=copy.deepcopy(tool.ACCOUNT), cleanup=tool.CLEANUP.copy(),
                installation=paths, preserve_anchors=anchors)


class ManifestTests(unittest.TestCase):
    def setUp(self):
        self.baseline = fixture()
        self.pin = pin(self.baseline)

    def refused(self, changes, *, repin=True):
        obj = copy.deepcopy(self.baseline)
        changes(obj)
        with self.assertRaises(ValueError):
            tool.validate(tool.canonical(obj), pin(obj) if repin else self.pin)

    def test_fresh_comparison_discloses_only_scope(self):
        value = tool.validate(json.dumps(self.baseline, indent=2).encode(), self.pin)
        self.assertEqual(value, dict(scope='offline-retained-archive-review', run_id='service-split-369368dfb1a4',
                                     applicable=False, installation_objects=9, preserved_anchors=32))
        self.assertEqual(set(self.baseline['installation']), {
            '/etc/systemd/system/shapebox-node.service', '/etc/systemd/system/shapebox-helper.service',
            '/etc/systemd/system/shapebox-network.service', '/etc/shapebox-services', '/opt/shapebox-services',
            '/var/lib/shapebox-node', '/var/lib/agents-cloud/service-network',
            '/var/lib/agents-cloud/service-agent', '/var/lib/agents-cloud/service-install'})

    def test_foreign_run_rebinding_and_network_drift(self):
        for field, value in [('run_id', 'service-split-b4af20725e26'), ('failed', False),
                             ('version', True), ('agent_sha256', '1' * 64), ('complete_plan_sha256', '2' * 64),
                             ('intent_plan_sha256', '3' * 64), ('boot_id', 'not-an-id'), ('schema', 'public')]:
            self.refused(lambda o: o.update({field: value}))
        for field, value in [('boot_id', '00000000-0000-4000-8000-000000000001'),
                             ('current_sha256', '1' * 64), ('journal_files', ['intent.json'])]:
            self.refused(lambda o: o['network'].update({field: value}))
        for field, value in [('host_sha256', 'f' * 64), ('node_id', 'f' * 32), ('schema', 'node_smoke_abcdefabcdef')]:
            self.refused(lambda o: o.update({field: value}), repin=False)

        def reboot(o):
            o['boot_id'] = o['network']['boot_id'] = '00000000-0000-4000-8000-000000000001'
        self.refused(reboot, repin=False)

    def test_each_cleanup_and_account_fact_is_required(self):
        for section in ('account', 'cleanup'):
            for field, value in self.baseline[section].items():
                with self.subTest(section=section, field=field):
                    self.refused(lambda o: o[section].pop(field))
                    bad = (not value if type(value) is bool else value + 1 if type(value) is int else 'unexpected')
                    self.refused(lambda o: o[section].update({field: bad}))
        for field, value in [('machine_holds', False), ('retired', 20.0), ('deleted', 1), ('machines', 3)]:
            self.refused(lambda o: o['cleanup'].update({field: value}))

    def test_scope_cannot_expand(self):
        for name in ('/etc', tool.DATA, tool.DATA + '/runs/managed-' + tool.RUN + '/runtime',
                     tool.DATA + '/service-agent/../service-install', '/etc/shapebox-services/ticket',
                     next(iter(self.baseline['preserve_anchors']))):
            self.refused(lambda o: o['installation'].update({name: {}}))
        for name in self.baseline['installation']:
            self.refused(lambda o: o['installation'].pop(name))
        self.refused(lambda o: o.update(target='/archive'))
        self.refused(lambda o: o['installation']['/etc/shapebox-services'].update(ticket_sha256='9' * 64))

    def test_unit_aliases_or_activation_refused(self):
        for name in tool.UNITS:
            for field, value in [('active_state', 'active'), ('unit_file_state', 'enabled'), ('links', 2),
                                 ('main_pid', False), ('pending_jobs', [1]), ('drop_ins', ['override.conf']),
                                 ('cgroup_empty', False), ('kind', 'symlink'), ('plan_unit_sha256', '1' * 64)]:
                self.refused(lambda o: o['installation'][name].update({field: value}))

    def test_all_anchors_are_preserved(self):
        anchors = self.baseline['preserve_anchors']
        for name in anchors:
            self.refused(lambda o: o['preserve_anchors'][name].update(metadata_sha256='9' * 64), repin=False)
        name = next(iter(anchors))
        self.refused(lambda o: o['preserve_anchors'].pop(name))
        self.refused(lambda o: o['preserve_anchors'].update({'/opt/.agents-cloud-recovery-extra': {}}))
        for replacement in ('/etc/.agents-cloud-recovery-../escape', '/etc/.recovery-foreign',
                            tool.DATA + '/runs', '/var/lib/shapebox-node', '/opt//.agents-cloud-recovery-old'):
            self.refused(lambda o: o['preserve_anchors'].update({replacement: o['preserve_anchors'].pop(name)}))

    def test_identity_change_and_cross_inventory_alias(self):
        anchor = next(iter(self.baseline['preserve_anchors']))
        for section, name in [('preserve_anchors', anchor), ('installation', tool.DATA + '/service-agent')]:
            for field, value in [('inode', True), ('device', 0), ('uid', 42), ('mode', 0o777), ('kind', 'symlink')]:
                self.refused(lambda o: o[section][name].update({field: value}))
            self.refused(lambda o: o[section][name].update(inode=999), repin=False)
        self.refused(lambda o: o['preserve_anchors'][anchor].update(inode=1))

    def test_duplicate_extra_errors_and_cli_bounds_are_redacted(self):
        good = tool.canonical(self.baseline)
        for raw in (b'{"failed":true,' + good[1:], b'{"private-sample":0}', good + b'{}',
                    b'[' * 5000, b'\xff', b' ' * (tool.LIMIT + 1) + good, good):
            supplied = '1' * 64 if raw == good else self.pin
            p = subprocess.run([sys.executable, '-I', '-B', tool.__file__, supplied],
                               input=raw, capture_output=True, timeout=5)
            self.assertEqual((p.returncode, p.stdout, p.stderr), (2, b'', b'retained manifest refused\n'))


if __name__ == '__main__':
    unittest.main()
