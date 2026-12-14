import contextlib
import copy
from datetime import datetime, timedelta, timezone
import io
import json
import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import call, patch

import observe_network_d03_absence as o
import plan_network_d03_retirement as p
from network_endpoint_transition import json_bytes

NOW = datetime(2026, 11, 17, 19, tzinfo=timezone.utc)
SELF = 900
EMPTY = {'/usr/sbin/nft list ruleset': '', '/usr/sbin/iptables-save': '# Generated\n*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n',
         '/usr/sbin/ip6tables-save': '*filter\nCOMMIT\n'}


class FakeHost(o.Host):
    """A temporary root. Ownership is overridden per logical path; commands are canned."""
    def __init__(self, root):
        super().__init__(root); self.ids = {}; self.commands = dict(EMPTY); self.nss = dict(user_name=False, user_id=False, group_name=False, group_id=False)
        self.show = {u: dict(o.NOT_FOUND) for u in o.UNITS}
    def lstat(self, value):
        info = os.lstat(self.path(value)); uid, gid = self.ids.get(value, (0, 0))
        return SimpleNamespace(st_mode=info.st_mode, st_uid=uid, st_gid=gid)
    def self_pid(self): return SELF
    def resolves(self): return dict(self.nss)
    def command(self, *args):
        if args[0] == '/usr/bin/systemctl':
            return ''.join(k + '=' + v + '\n' for k, v in self.show[args[2]].items()) + 'Id=' + args[2] + '\n'
        out = self.commands.get(' '.join(args)); o.require(out is not None); return out

    def write(self, value, data=b'', mode=0o644):
        path = self.path(value); path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data if type(data) is bytes else data.encode()); path.chmod(mode)
    def mkdir(self, value, ids=None):
        self.path(value).mkdir(parents=True, exist_ok=True)
        if ids: self.ids[value] = ids
    def process(self, pid, uid=0, gid=0, groups='', ppid=1, exe='/usr/bin/true', cmdline=b'true\0', cgroup='/system.slice/x.service', threads=()):
        base = '/proc/' + str(pid)
        def task(prefix, uid, gid, groups, exe, cgroup):
            self.write(prefix + '/status', 'Name:\tx\nPPid:\t%d\nUid:\t%d\t%d\t%d\t%d\nGid:\t%d\t%d\t%d\t%d\nGroups:\t%s\n' % (ppid, uid, uid, uid, uid, gid, gid, gid, gid, groups))
            self.write(prefix + '/cgroup', '0::' + cgroup + '\n')
            if exe: os.symlink(exe, self.path(prefix + '/exe'))
        task(base, uid, gid, groups, exe, cgroup); self.write(base + '/cmdline', cmdline); self.mkdir(base + '/task/' + str(pid))
        for tid, change in threads:  # non-leader threads with their own credentials, executable or cgroup
            task(base + '/task/' + str(tid), **dict(dict(uid=uid, gid=gid, groups=groups, exe=exe, cgroup=cgroup), **change))


def clean_host(root):
    h = FakeHost(root)
    h.write('/proc/sys/kernel/hostname', o.HOSTNAME + '\n'); h.write('/proc/sys/kernel/random/boot_id', p.BOOT + '\n')
    h.write('/sys/class/dmi/id/product_uuid', p.VM.upper() + '\n')
    h.write('/proc/self/mountinfo', '22 1 252:1 / / rw,relatime - ext4 /dev/vda1 rw\n30 22 0:25 / /run rw - tmpfs tmpfs rw\n')
    for path in o.FORWARDING: h.write(path, '0\n')
    for binary in ('/usr/sbin/iptables-save', '/usr/sbin/ip6tables-save'): h.write(binary, b'', 0o755)
    h.process(1, exe='/usr/lib/systemd/systemd', cgroup='/init.scope')
    for pid in ('self', '1'):
        h.mkdir('/proc/%s/ns' % pid)
        for ns in o.NAMESPACES: os.symlink('%s:[40265%d]' % (ns, len(ns)), h.path('/proc/%s/ns/%s' % (pid, ns)))
    h.process(SELF, ppid=850, exe='/usr/bin/python3.12', cmdline=b'python3\0observe\0--output\0/opt/agents-cloud-lab/service-split-3577d3e36f91-x\0', cgroup='/system.slice/qemu-guest-agent.service')
    h.process(850, ppid=1, exe='/usr/bin/bash', cmdline=b'bash\0-c\0ls /etc/agents-cloud-services\0', cgroup='/system.slice/qemu-guest-agent.service')
    h.process(1011, exe='/usr/local/bin/object-store', cgroup='/system.slice/agents-cloud-local-object-store.service')
    h.write('/sys/fs/cgroup/cgroup.controllers', 'cpu memory\n')
    h.mkdir('/sys/fs/cgroup/system.slice/agents-cloud-local-object-store.service')
    for name in o.LINKS: h.mkdir('/sys/class/net/' + name)
    h.write('/etc/passwd', 'root:x:0:0:root:/root:/bin/bash\npostgres:x:113:121::/var/lib/postgresql:/bin/bash\n')
    h.write('/etc/group', 'root:x:0:\npostgres:x:121:\n'); h.write('/etc/shadow', 'root:$6$secret-hash:20000:0:99999:7:::\n', 0o600)
    h.write('/etc/gshadow', 'root:*::\n', 0o600); h.write('/etc/subuid', 'ubuntu:100000:65536\n'); h.write('/etc/subgid', 'ubuntu:100000:65536\n')
    h.mkdir('/etc/systemd/system/multi-user.target.wants')
    os.symlink('/usr/lib/systemd/system/agents-cloud-local-object-store.service', h.path('/etc/systemd/system/multi-user.target.wants/agents-cloud-local-object-store.service'))
    h.write('/usr/lib/systemd/system/ssh.service', '[Unit]\n'); h.mkdir('/run/systemd/system')
    # The coordinator-reviewed residue: root-owned entries with the dangling GID.
    h.mkdir('/run/netns', (0, o.SERVICE_ID))
    for lock in ('/run/agents-cloud-helper-network.lock', '/run/agents-cloud-fleet-identity.lock'):
        h.write(lock, b'', 0o640); h.ids[lock] = (0, o.SERVICE_ID)
    for anchor in o.ANCHORS: h.mkdir(anchor); h.path(anchor).chmod(0o700)
    # Archived installation inside a root-only anchor keeps 61002 owners.
    h.mkdir(o.DATA_ROOT + '/.recovery-d03d/service-agent', (o.SERVICE_ID, o.SERVICE_ID))
    h.write(o.DATA_ROOT + '/.recovery-d03d/service-agent/state.json', b'{}'); h.ids[o.DATA_ROOT + '/.recovery-d03d/service-agent/state.json'] = (o.SERVICE_ID, o.SERVICE_ID)
    h.mkdir('/opt/agents-cloud-lab/recovery-a0432516-20261117/private')
    return h


def raw_observation(h): return json_bytes(o.observe(h, NOW))


class ObserveTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.root = Path(self.tmp.name).resolve()
    def tearDown(self): self.tmp.cleanup()

    def test_clean_host_derives_every_field_and_lists_dangling_gid_residue(self):
        raw = o.observe(clean_host(self.root), NOW)
        self.assertEqual(raw['derived'], {k: True for k in o.DERIVED})
        self.assertEqual(raw['residual_dangling_gid_paths'], ['/run/agents-cloud-fleet-identity.lock', '/run/agents-cloud-helper-network.lock', '/run/netns'])
        self.assertEqual(raw['filesystem_61002']['violation_count'], 0)
        self.assertEqual(set(raw), o.RAW_FIELDS); o.validate_observation(json.loads(json_bytes(raw)))
        self.assertEqual(raw['vm_uuid'], p.VM)
        self.assertNotIn('secret-hash', json.dumps(raw)); self.assertNotIn('bash', json.dumps(raw['processes']['flagged']))

    def test_each_absence_condition_fails_its_field(self):
        def proc(pid, **kw): return lambda h: h.process(pid, **kw)
        def show(unit, **kw): return lambda h: h.show[unit].update(kw)
        def write(path, data='', ids=None):
            def f(h):
                h.write(path, data)
                if ids: h.ids[path] = ids
            return f
        def link(path, target): return lambda h: (h.path(path).parent.mkdir(parents=True, exist_ok=True), os.symlink(target, h.path(path)))
        def cmd(name, out): return lambda h: h.commands.__setitem__(name, out)
        def nss(key): return lambda h: h.nss.__setitem__(key, True)
        def chmod(path, mode): return lambda h: h.path(path).chmod(mode)
        cases = {
            'controller_exited': [proc(o.CONTROLLER_QGA_PID), lambda h: h.mkdir('/proc/1/task/4268') or os.symlink('1/task/4268', h.path('/proc/4268'))],
            'all_owned_lineages_absent': [proc(o.HELPER_PID), proc(4462), proc(17967), proc(3000, uid=200005), proc(3001, gid=200099),
                                          proc(3002, exe='/usr/local/bin/firecracker'), proc(3003, exe='/srv/jailer'),
                                          proc(3004, exe='/usr/local/bin/node-agent'), proc(3005, exe='/usr/bin/vmctl'), proc(3006, exe='/x/control-plane (deleted)'),
                                          proc(3007, exe='/opt/agents-cloud-services/releases/x/helper'), proc(3008, exe=o.STAGE + '/bin/tool'),
                                          proc(3009, cgroup='/system.slice/agents-cloud-node.service'), proc(3010, cgroup='/agents-cloud-m0/vm1'),
                                          proc(3011, cmdline=b'sh\0-c\0cat /var/lib/agents-cloud/service-network/x\0'), proc(3012, groups='4 200050'),
                                          # Thread-level credentials, executable and cgroup; a zombie leader with a live VMM thread.
                                          proc(3013, threads=[(3014, dict(uid=200001))]), proc(3015, exe='', cmdline=b'', threads=[(3016, dict(exe='/usr/bin/firecracker'))]),
                                          proc(3017, threads=[(3018, dict(cgroup='/agents-cloud-m0/vm1'))]),
                                          # A pinned number reused as a thread ID: /proc/<n> resolves but is not listed.
                                          lambda h: h.mkdir('/proc/1/task/' + str(o.HELPER_PID)) or os.symlink('1/task/' + str(o.HELPER_PID), h.path('/proc/' + str(o.HELPER_PID)))],
            'owned_cgroups_absent': [lambda h, cg=cg: h.mkdir('/sys/fs/cgroup' + cg) for cg in o.OWNED_CGROUPS] + [lambda h: h.mkdir('/sys/fs/cgroup/firecracker/vm1'),
                                     lambda h: h.mkdir('/sys/fs/cgroup/system.slice/renamed.service', (o.SERVICE_ID, o.SERVICE_ID)),
                                     lambda h: h.mkdir('/sys/fs/cgroup/delegated/vm', (0, 200042))],
            'owned_namespaces_absent': [lambda h: h.write('/run/netns/ns1'), lambda h: h.mkdir('/sys/class/net/tap0')],
            'services_absent': [show(u, LoadState='loaded') for u in o.UNITS] + [show(o.HELPER_UNIT, ActiveState='active'), show(o.CP_UNIT, MainPID='12'),
                                show(o.NODE_UNIT, FragmentPath='/etc/systemd/system/agents-cloud-node.service'), show(o.NETWORK_UNIT, DropInPaths='/run/x.conf'),
                                write('/run/systemd/system/agents-cloud-helper.service'), write('/usr/lib/systemd/system/agents-cloud-network.service.d/a.conf'),
                                link('/etc/systemd/system/default.target.wants/renamed', '/opt/agents-cloud-services/agents-cloud-node.service')],
            'install_paths_absent': [lambda h, s=s: h.mkdir(s) for s in o.SOURCES] + [lambda h: h.mkdir(o.HELPER_RUNTIME_DIR),
                                     lambda h: h.write('/proc/self/mountinfo', '22 1 252:1 / / rw - ext4 /dev/vda1 rw\n40 22 0:30 / /var/lib/agents-cloud-node/sub\\040x rw - tmpfs t rw\n')],
            'account_absent': [write('/etc/passwd', 'agents-cloud:x:61002:61002::/nonexistent:/usr/sbin/nologin\n'), write('/etc/passwd', 'other:x:61002:100::/:/bin/sh\n'),
                               write('/etc/passwd', 'other:x:1000:61002::/:/bin/sh\n'), write('/etc/group', 'agents-cloud:x:61002:\n'), write('/etc/group', 'kvm:x:108:agents-cloud\n'),
                               write('/etc/group', 'renamed:x:61002:\n'), write('/etc/shadow', 'agents-cloud:!:20000::::::\n'), write('/etc/gshadow', 'kvm:!:agents-cloud:\n'),
                               write('/etc/subuid', 'agents-cloud:200000:100\n'), write('/etc/subgid', '61002:200000:100\n'),
                               nss('user_name'), nss('user_id'), nss('group_name'), nss('group_id'),
                               proc(3100, uid=o.SERVICE_ID), proc(3101, gid=o.SERVICE_ID),
                               write('/tmp/left', ids=(o.SERVICE_ID, 0)), write('/var/tmp/left', ids=(1000, o.SERVICE_ID)),
                               write('/run/agents-cloud-left.lock', ids=(o.SERVICE_ID, o.SERVICE_ID)),
                               lambda h: (h.write('/usr/local/bin/sg', b'x'), h.path('/usr/local/bin/sg').chmod(0o2755), h.ids.__setitem__('/usr/local/bin/sg', (0, o.SERVICE_ID))),
                               chmod(o.DATA_ROOT + '/.recovery-d03d', 0o755), lambda h: h.ids.__setitem__(o.ANCHORS[0], (1000, 0)),
                               *[lambda h, f=f: os.unlink(h.path(f)) for f in o.REQUIRED_ACCOUNT_FILES],
                               lambda h: [(h.write('/run/r%03d' % i), h.ids.__setitem__('/run/r%03d' % i, (0, o.SERVICE_ID))) for i in range(o.MAX_LISTED)]],
            'forwarding_removed': [write(path, '1\n') for path in o.FORWARDING] + [cmd('/usr/sbin/nft list ruleset', 'table inet filter {\n}\n'),
                                   cmd('/usr/sbin/iptables-save', '*nat\n-A POSTROUTING -j MASQUERADE\nCOMMIT\n'), cmd('/usr/sbin/ip6tables-save', '-A FORWARD -j ACCEPT\n')],
        }
        self.assertEqual(set(cases), set(o.DERIVED))
        for field, changes in cases.items():
            for n, change in enumerate(changes):
                with self.subTest(field=field, n=n), tempfile.TemporaryDirectory() as d:
                    h = clean_host(Path(d).resolve())
                    change(h); raw = o.observe(h, NOW)
                    self.assertFalse(raw['derived'][field], field)
                    o.validate_observation(json.loads(json_bytes(raw)))

    def test_lineage_scan_excludes_only_the_observers_own_command_line(self):
        h = clean_host(self.root)
        raw = o.observe(h, NOW)
        self.assertEqual(raw['processes']['observer_and_ancestors'], [850, SELF])
        h.process(3200, ppid=SELF, cmdline=b'cat\0/etc/agents-cloud-services/x\0')
        self.assertFalse(o.observe(h, NOW)['derived']['all_owned_lineages_absent'])

    def test_root_owned_dangling_gid_does_not_fail_account_but_is_listed(self):
        h = clean_host(self.root); h.write('/var/lib/extra', b'', 0o660); h.ids['/var/lib/extra'] = (0, o.SERVICE_ID)
        raw = o.observe(h, NOW)
        self.assertTrue(raw['derived']['account_absent']); self.assertIn('/var/lib/extra', raw['residual_dangling_gid_paths'])
        self.assertEqual({e['path']: e['mode'] for e in raw['filesystem_61002']['residual']}['/var/lib/extra'], 0o660)

    def test_archive_anchor_contents_are_not_scanned_but_anchor_must_stay_closed(self):
        h = clean_host(self.root)
        self.assertTrue(o.observe(h, NOW)['derived']['account_absent'])
        h.ids[o.ANCHORS[3]] = (0, o.SERVICE_ID)
        raw = o.observe(h, NOW); self.assertFalse(raw['derived']['account_absent'])

    def test_wrong_host_or_boot_refuses_without_evidence(self):
        for path, value in (('/proc/sys/kernel/random/boot_id', 'other'), ('/sys/class/dmi/id/product_uuid', 'other'), ('/proc/sys/kernel/hostname', 'lab01')):
            with self.subTest(path=path), tempfile.TemporaryDirectory() as d:
                h = clean_host(Path(d).resolve()); h.write(path, value)
                with self.assertRaises(ValueError): o.observe(h, NOW)

    def test_private_namespace_refuses_without_evidence(self):
        for ns in o.NAMESPACES:
            with self.subTest(ns=ns), tempfile.TemporaryDirectory() as d:
                h = clean_host(Path(d).resolve()); link = h.path('/proc/self/ns/' + ns); os.unlink(link); os.symlink(ns + ':[1]', link)
                with self.assertRaises(ValueError): o.observe(h, NOW)

    def test_partial_evidence_refuses(self):
        for change in ('cgroup_v1', 'command_failure', 'missing_proc', 'unreadable_account'):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as d:
                h = clean_host(Path(d).resolve())
                if change == 'cgroup_v1': os.unlink(h.path('/sys/fs/cgroup/cgroup.controllers'))
                if change == 'command_failure': h.commands.pop('/usr/sbin/nft list ruleset')
                if change == 'missing_proc': h.write('/proc/1/status', 'Name:\tx\n')
                if change == 'unreadable_account': os.unlink(h.path('/etc/shadow')); os.symlink('/etc/passwd', h.path('/etc/shadow'))
                with self.assertRaises((ValueError, KeyError, OSError)): o.observe(h, NOW)

    def test_validation_rejects_edited_or_partial_observations(self):
        raw = json.loads(raw_observation(clean_host(self.root)))
        o.validate_observation(copy.deepcopy(raw))
        edits = {
            'flip_derived': lambda r: r['derived'].__setitem__('account_absent', False),
            'hide_violation': lambda r: r['filesystem_61002'].__setitem__('violation_count', 1),
            'drop_residual': lambda r: r['residual_dangling_gid_paths'].pop(),
            'missing_section': lambda r: r.pop('forwarding'),
            'extra_field': lambda r: r.__setitem__('credential', 'x'),
            'missing_evidence': lambda r: r['account'].pop('resolves'),
            'boot': lambda r: r.__setitem__('vm_boot_id', 'other'),
            'scope': lambda r: r.__setitem__('scope', 'other'),
        }
        for name, edit in edits.items():
            bad = copy.deepcopy(raw); edit(bad)
            with self.subTest(name=name), self.assertRaises(ValueError): o.validate_observation(bad)


def private(directory, name, data, mode=0o600):
    path = directory / name; path.write_bytes(data); path.chmod(mode); return path


def rebind(i, drop=None, **changes):
    """A changed CP snapshot with an acceptance correctly re-bound to its hash."""
    cp = dict(json.loads(i['cp']), **changes)
    if drop: cp.pop(drop)
    raw = json.dumps(cp).encode()
    return dict(i, cp=raw, acceptance=json.dumps(dict(json.loads(i['acceptance']), observation_sha256=p.digest(raw))).encode())


class ComposeTests(unittest.TestCase):
    def inputs(self, root):
        report = json.dumps(dict(id=p.REPORT, passed=False, cleanup_verified=False, retained_for_recovery=True, plan_sha256=o.INSTALLATION_PLAN_SHA256,
                                 linux_product_candidate=dict(checkpoint_network=dict(run_id=p.RUN)))).encode()
        absence = raw_observation(clean_host(root))
        parent = dict(observed_at='2026-11-17T17:27:15.123456789Z', containers=['a', 'b'], services=['x.service', 'y.service'],
                      firewall_sha256='2d9b4f10afab0d1e019a250450da8215df4f5342c5acdbb8aca8bf4e597713c3', firewall_normalization='iptables-save-v1', vm_uuid=o.PARENT_VM)
        baseline = json.dumps(parent).encode(); fresh = json.dumps(dict(parent, observed_at='2026-11-17T18:59:40Z')).encode()
        operator = json_bytes(o.operator_observation(baseline, p.digest(baseline), fresh, NOW, absent=lambda pid: True))
        machine = dict(desired_state='deleted', observed_state='deleted', reservation_released=True, compute_released=True, checkpoints_not_retired=0)
        cp = json.dumps(dict(version=1, scope=o.CP_SCOPE, observed_at='2026-11-17T18:59:50.000001Z', transaction_read_only='on', transaction_isolation='repeatable read',
                             in_recovery=False, cleanup=dict(operation_id='b' * 32), peer_deletion=dict(operation_id='c' * 32, receipt_sha256='d' * 64),
                             machines=[dict(machine, id='m1'), dict(machine, id='m2')], unreleased_machine_reservations=0, unreleased_checkpoint_reservations=0)).encode()
        acceptance = json.dumps(dict(observation_sha256=p.digest(cp), cleanup_operation_id='b' * 32, cleanup_sha256='d' * 64, peer_delete_operation_id='c' * 32,
                                     peer_delete_sha256='d' * 64, primary_deleted=True, peer_deleted=True, remaining_machine_holds=0, remaining_checkpoint_holds=0)).encode()
        return dict(report=report, absence=absence, operator=operator, cp=cp, acceptance=acceptance, baseline=baseline, fresh=fresh)

    def compose(self, i, now=NOW):
        with patch.object(p, 'REPORT_SHA', p.digest(i['report'])):
            return o.compose(i['report'], i['absence'], i['operator'], i['cp'], i['acceptance'], now)

    def test_schema_is_exactly_what_the_collector_and_planner_accept(self):
        import collect_network_d03_terminal as collector
        from test_network_d03_retirement import D03Tests
        with tempfile.TemporaryDirectory() as d:
            i = self.inputs(Path(d).resolve()); observation = self.compose(i)
        self.assertEqual(set(observation), {'observed_at', 'vm_uuid', 'vm_boot_id', 'cp_acceptance', 'absence'})
        self.assertEqual(set(observation['absence']), p.ABSENCE | {'observation_sha256', 'installation_plan_sha256', 'controller_qga_pid'})
        self.assertEqual(observation['absence']['observation_sha256'], p.digest(i['absence']))
        self.assertEqual(observation['observed_at'], '2026-11-17T18:59:40.000000Z')  # earliest of the four times
        r, t, e, _ = D03Tests().fixture()
        report = i['report']; proof = dict(t['typed_receipts'], cleanup_completed_at='2026-11-17T15:00:00Z', peer_deleted_at='2026-11-17T15:01:00Z')
        with patch.object(p, 'REPORT_SHA', p.digest(report)), patch.object(collector, 'receipt_proof', return_value=proof):
            terminal = collector.assemble(report, b'receipts', json_bytes(observation), Path('/reviewed/validator'), '2' * 64, NOW)
            e = dict(e, observed_at='2026-11-17T18:59:55Z')
            result = p.plan(report, json_bytes(terminal), json.dumps(e).encode(), NOW)
        self.assertFalse(result['execution_allowed']); self.assertEqual(terminal['absence'], observation['absence'])

    def test_refuses_any_false_field_stale_input_or_unbound_acceptance(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve(); base = self.inputs(root)
            h = clean_host(root / 'dirty'); h.process(o.CONTROLLER_QGA_PID)
            dirty = raw_observation(h)
            cases = {
                'lab02_field': dict(absence=dirty),
                'parent_changed': dict(operator=json_bytes(o.operator_observation(base['baseline'], p.digest(base['baseline']),
                                       json.dumps(dict(json.loads(base['fresh']), services=['z.service'])).encode(), NOW, absent=lambda pid: True))),
                'operator_pid': dict(operator=json_bytes(o.operator_observation(base['baseline'], p.digest(base['baseline']), base['fresh'], NOW, absent=lambda pid: pid != 48189))),
            }
            for name, change in cases.items():
                with self.subTest(name=name), self.assertRaises(o.AbsenceNotEstablished) as caught: self.compose(dict(base, **change))
                expected = {'lab02_field': ['controller_exited'], 'parent_changed': ['parent_baseline_preserved'], 'operator_pid': ['controller_exited']}[name]
                self.assertEqual(caught.exception.fields, expected)
            rejects = {
                'stale': lambda i: self.compose(i, NOW + timedelta(minutes=6)),
                'future': lambda i: self.compose(i, NOW - timedelta(minutes=1)),
                'acceptance_unbound': lambda i: self.compose(dict(i, acceptance=i['acceptance'].replace(p.digest(i['cp']).encode(), b'0' * 64))),
                'acceptance_extra': lambda i: self.compose(dict(i, acceptance=json.dumps(dict(json.loads(i['acceptance']), dsn='x')).encode())),
                'cp_scope': lambda i: self.compose(dict(i, cp=i['cp'].replace(o.CP_SCOPE.encode(), b'other'))),
                # A rebound acceptance whose snapshot names another chain or still holds a reservation.
                **{'cp_' + k: (lambda i, k=k, v=v: self.compose(rebind(i, **{k: v}))) for k, v in dict(
                    transaction_read_only='off', transaction_isolation='read committed', cleanup=dict(operation_id='e' * 32),
                    peer_deletion=dict(operation_id='c' * 32, receipt_sha256='e' * 64), unreleased_machine_reservations=1,
                    unreleased_checkpoint_reservations=1, machines=[]).items()},
                'cp_missing_machines': lambda i: self.compose(rebind(i, machines=None, drop='machines')),
                'report': lambda i: o.compose(i['report'], i['absence'], i['operator'], i['cp'], i['acceptance'], NOW),
                'absence_edited': lambda i: self.compose(dict(i, absence=i['absence'].replace(b'"controller_exited":true', b'"controller_exited":false'))),
                'operator_extra': lambda i: self.compose(dict(i, operator=json.dumps(dict(json.loads(i['operator']), note='x')).encode())),
                'duplicate_key': lambda i: self.compose(dict(i, operator=i['operator'][:-2] + b',"version":1}\n')),
            }
            for name, run in rejects.items():
                with self.subTest(name=name), self.assertRaises((ValueError, RuntimeError)): run(base)

    def test_operator_mode_pins_baseline_and_requires_later_parent_observation(self):
        with tempfile.TemporaryDirectory() as d:
            i = self.inputs(Path(d).resolve())
        with self.assertRaises(ValueError): o.operator_observation(i['baseline'], '0' * 64, i['fresh'], NOW)
        with self.assertRaises(ValueError): o.operator_observation(i['fresh'], p.digest(i['fresh']), i['baseline'], NOW)
        other = json.dumps(dict(json.loads(i['fresh']), vm_uuid='0' * 8)).encode()
        with self.assertRaises(ValueError): o.operator_observation(i['baseline'], p.digest(i['baseline']), other, NOW)
        unsorted = json.dumps(dict(json.loads(i['fresh']), services=['y.service', 'x.service'])).encode()
        with self.assertRaises(ValueError): o.operator_observation(i['baseline'], p.digest(i['baseline']), unsorted, NOW)
        self.assertTrue(o.pid_absent(2 ** 22 + 12345)); self.assertFalse(o.pid_absent(os.getpid()))


class MainTests(unittest.TestCase):
    def setUp(self):
        self.stdout = io.StringIO(); quiet = contextlib.redirect_stdout(self.stdout); quiet.__enter__(); self.addCleanup(quiet.__exit__, None, None, None)

    def test_observe_requires_root_and_writes_one_exclusive_private_file(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve(); out = root / 'out'; out.mkdir(mode=0o700); h = clean_host(root / 'host')
            with patch.object(o, 'is_root', return_value=False), self.assertRaises(ValueError):  # refusal even when the runner is root
                o.main(['observe', '--output', str(out / 'a.json')], h)
            self.assertEqual(list(out.iterdir()), [])
            with patch.object(o, 'is_root', return_value=True):
                self.assertEqual(o.main(['observe', '--output', str(out / 'a.json')], h), 0)
                info = (out / 'a.json').stat(); self.assertEqual(stat.S_IMODE(info.st_mode), 0o600)
                self.assertEqual([x.name for x in out.iterdir()], ['a.json'])
                o.validate_observation(json.loads((out / 'a.json').read_bytes()))
                before = (out / 'a.json').read_bytes()
                with self.assertRaises(ValueError): o.main(['observe', '--output', str(out / 'a.json')], h)  # never overwrites
                self.assertEqual((out / 'a.json').read_bytes(), before)
                shared = root / 'shared'; shared.mkdir(); shared.chmod(0o755)
                with self.assertRaises(RuntimeError): o.main(['observe', '--output', str(shared / 'a.json')], h)
                self.assertEqual(list(shared.iterdir()), [])
                with self.assertRaises(ValueError): o.main(['observe', '--output', 'relative.json'], h)
                h.process(o.CONTROLLER_QGA_PID)
                self.assertEqual(o.main(['observe', '--output', str(out / 'b.json')], h), 3)  # evidence retained, not absent

    def test_unreadable_path_fails_account_closed(self):
        with tempfile.TemporaryDirectory() as d:
            h = clean_host(Path(d).resolve()); real = h.lstat
            def lstat(value):
                if value == '/run/user/1000/gvfs': raise PermissionError(value)
                return real(value)
            h.mkdir('/run/user/1000/gvfs'); h.lstat = lstat
            raw = o.observe(h, NOW)
            self.assertFalse(raw['derived']['account_absent']); self.assertEqual(raw['filesystem_61002']['unreadable'], ['/run/user/1000/gvfs'])

    def test_operator_mode_writes_private_parent_and_pid_evidence(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve(); i = ComposeTests().inputs(root / 'h'); work = root / 'work'; work.mkdir(mode=0o700)
            base = private(work, 'parent-after.json', i['baseline'], 0o400); fresh = private(work, 'parent-now.json', i['fresh'], 0o600)
            argv = ['operator', '--parent-baseline', str(base), '--parent-baseline-sha256', p.digest(i['baseline']), '--parent-observation', str(fresh), '--output', str(work / 'operator.json')]
            # operator_observation binds pid_absent at definition time.
            # Stub its OS probe so PID reuse on the runner cannot affect the result.
            with patch.object(o.os, 'kill', side_effect=ProcessLookupError) as probe:
                self.assertEqual(o.main(argv), 0)
                self.assertEqual(probe.call_args_list, [call(48179, 0), call(48189, 0)])
            for name, result in [('present', None), ('inaccessible', PermissionError())]:
                path = work / (name + '.json')
                with patch.object(o.os, 'kill', side_effect=[ProcessLookupError(), result]):
                    self.assertEqual(o.main(argv[:-1] + [str(path)]), 3)
                refused = o.validate_operator(json.loads(path.read_bytes()))
                self.assertEqual(refused['operator_pids_absent'], {'48179': True, '48189': False})
            value = o.validate_operator(json.loads((work / 'operator.json').read_bytes()))
            self.assertTrue(value['parent_baseline_preserved']); self.assertEqual(value['operator_pids_absent'], {'48179': True, '48189': True})
            self.assertEqual(stat.S_IMODE((work / 'operator.json').stat().st_mode), 0o600)
            with self.assertRaises(ValueError): o.main(argv[:4] + ['0' * 64] + argv[5:-1] + [str(work / 'other.json')])
            self.assertFalse((work / 'other.json').exists())

    def test_observation_mode_writes_collector_input(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve(); i = ComposeTests().inputs(root / 'h'); work = root / 'work'; work.mkdir(mode=0o700)
            names = dict(report='report.json', absence='absence.json', operator='operator.json', cp='cp-observation.json', acceptance='cp-acceptance.json')
            files = {k: private(work, v, i[k], 0o400) for k, v in names.items()}
            argv = ['observation', '--report', str(files['report']), '--absence-observation', str(files['absence']), '--operator-observation', str(files['operator']),
                    '--cp-observation', str(files['cp']), '--cp-acceptance', str(files['acceptance']), '--output', str(work / 'observation.json')]
            class Clock(datetime):
                @classmethod
                def now(cls, tz=None): return NOW
            with patch.object(p, 'REPORT_SHA', p.digest(i['report'])), patch.object(o, 'datetime', Clock):
                self.assertEqual(o.main(argv), 0)
            data = (work / 'observation.json').read_bytes(); self.assertEqual(stat.S_IMODE((work / 'observation.json').stat().st_mode), 0o600)
            self.assertEqual(json.loads(data)['absence']['observation_sha256'], p.digest(i['absence']))
            from plan_failed_network_witness_retirement import private_input
            self.assertEqual(private_input(work / 'observation.json', 65536), data)


if __name__ == '__main__': unittest.main()
