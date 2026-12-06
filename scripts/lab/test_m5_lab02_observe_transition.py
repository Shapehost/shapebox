"""Tests for scripts/lab/m5_lab02/observe-transition.sh (read-only M-D.1 observer of the W5‴ I.5 state).

Run from the repository root under the Mac interpreters (/bin/bash 3.2; the payload
runs under /usr/bin/python3 3.9 whatever runs the tests):
  /usr/bin/python3 -B -m unittest discover -s scripts/lab -p test_m5_lab02_observe_transition.py

The payload runs past the host check on the G5 relocated root
(test_m5_lab02_observe.Relocated: lab02's identity files and fakes for id) with the
owner workspace, the pool, /run/netns, /sys/class/net and the runtime cgroup laid
out as the REV_S4 helper leaves them after a transition launch whose spawn guard
refused (the W5‴ I.5 stop), a fake `nft` that prints a table list, and a fake `runuser` that answers the
database list and the receipt SELECT (the W5‴ receipt row by default). One
constant is rewritten in the sent copy only, besides the path relocation: ROOT_UID
(the files here belong to the test user); test_shipped_constants pins it.
"""
import hashlib
import json
import os
import re
import shlex
import subprocess
import unittest
from pathlib import Path

import test_m5_lab02_observe as g5

NAME = 'observe-transition.sh'
PAYLOAD = g5.M5 / NAME
OWNER = '4e17ad4dd623897b8245f42335ccc7c9'
CK = '85953374cbc838f3298516bfaba61ff1'
OP = '8f6031a36244d5309715b25455eb6fdf'
RESUME = '620316c82f3392c70a8b6dadf280feee'
VALUES = {'OWNER': OWNER, 'CHECKPOINT': CK, 'OPERATION': OP}
G3_WORKSPACE = '/var/lib/agents-cloud/m5-desktop-runtime/workspace'
CLAIM = '3c' * 32
MANIFEST = '614ff7074d0e493df894eb9cfa942bd0e0f3bdacedd0996cbc86e9a763976704'
BOOT = 'c1613882-bc6d-4db9-8b52-352ee9565fe3'
PREPARED_AT = '2026-11-30T17:23:24.884019Z'
DB = 'ac_m5_fb8193ae1888'
ASSIGNMENT = 'fdb0cbae6ab1f2d6dbc02327f990ef2e'
NODE = 'e316599210fc843bb25cb386148ce1d0'
MACHINE = '32e8d6cd553ac6d373f776401257c321'
COMMAND = 'e776c0d94a797674959c3d9df94d0d4d6e808c9255a32ab5d2959dba2763823a'
RECEIVED = '2026-11-30T17:23:20.512345Z'
RECEIPT_ROW = '%s %s %s %s %s\n' % (ASSIGNMENT, NODE, MACHINE, COMMAND, RECEIVED)
# The database list, then the receipt SELECT (its stdin kept in $FAKE_LOG.sql).
FAKE_RUNUSER = r"""#!/bin/sh
echo "runuser $*" >> "$FAKE_LOG"
case "$*" in
  *pg_database*) [ -z "${FAKE_DBLIST_FAIL-}" ] || exit 2; printf '%s\n' "${FAKE_DBS-ac_m5_fb8193ae1888}" ;;
  *) cat > "$FAKE_LOG.sql"; [ -z "${FAKE_RECEIPT_FAIL-}" ] || exit 3; printf '%s' "$FAKE_RECEIPT" ;;
esac
"""
RECEIPT_SQL = ['BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;', "SET LOCAL statement_timeout = '15s';", "SET LOCAL lock_timeout = '1s';",
               "SET LOCAL TIME ZONE 'UTC';",
               "SELECT r.assignment_id, r.node_id, r.machine_id, r.command_sha256, to_char(r.received_at, 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') "
               "FROM machine_command_receipts r WHERE r.operation_id = :'op';", 'COMMIT;']
FAKE_NFT = '#!/bin/sh\n[ "$*" = "-j list tables" ] || { echo "unexpected nft $*" >&2; exit 9; }\necho "nft $*" >> "$FAKE_LOG"\ncat "$FAKE_NFT_JSON"\n'
FIELDS = ('fleet', 'route', 'ownership_records', 'prepared', 'launched', 'transition_records', 'network_records', 'request', 'target_work', 'pool',
          'netns', 'host_link', 'nft_table', 'runtime_cgroup', 'command_receipt')


def sha(b):
    return hashlib.sha256(b).hexdigest()


class Transition(g5.Relocated):
    """The W5‴ I.5 state: the transition prepared, its spawn guard refused, nothing launched."""

    def setUp(self):
        super().setUp()
        self.write(self.bin / 'nft', FAKE_NFT, 0o755)
        self.write(self.bin / 'runuser', FAKE_RUNUSER, 0o755)
        self.ws = self.at(G3_WORKSPACE)
        self.write(self.at('/etc/agents-cloud-services/smoke-profile.json'),
                   json.dumps({'version': 1, 'workspace': str(self.ws), 'uid': 61010, 'restricted_network': True}))
        self.ws.parent.mkdir(parents=True, exist_ok=True)
        self.fleet = self.ws / 'fleet'
        self.W = self.fleet / OWNER
        for d in (self.ws, self.fleet, self.W):
            self.mkdir(d)
        for op in (OWNER, RESUME):
            self.write(self.fleet / (op + '.json'), json.dumps({'owner': OWNER, 'operation_id': op}))
        self.route = self.write(self.fleet / (OP + '.json'), json.dumps({'owner': OWNER, 'operation_id': OP, 'command_sha256': '7' * 64}))
        # The namespace and the runtime cgroup first: their identities go into the records.
        self.netns = self.write(self.at('/run/netns/ac-persistent-' + OP), '', 0o444)
        self.cgroup = self.mkdir(self.at('/sys/fs/cgroup/system.slice/agents-cloud-helper.service/persistent/' + OP), 0o755)
        self.write(self.cgroup / 'cgroup.procs', '', 0o644)
        ns, cg = os.stat(str(self.netns)), os.stat(str(self.cgroup))
        self.own = self.mkdir(self.W / 'persistent-ownership')
        for n in (OWNER + '.launched.json', OWNER + '.prepared.json'):
            self.write(self.own / n, '{}')
        self.prepared_doc = {'version': 3, 'scope': g5.SECRET, 'operation_id': OP, 'command_sha256': '7' * 64, 'network_mode': 'restricted_ipv4_egress',
                             'network_claim_sha256': CLAIM, 'runtime_uid': 200000, 'boot_id': BOOT, 'helper': {'pid': 54105, 'start_ticks': 1234567},
                             'cgroup': {'device': cg.st_dev, 'inode': cg.st_ino}, 'namespace': {'device': ns.st_dev, 'inode': ns.st_ino},
                             'work': {'device': 1, 'inode': 2}, 'prepared_at_utc': PREPARED_AT}
        self.prepared = self.write(self.own / (OP + '.prepared.json'), g5.go_json(self.prepared_doc))
        self.journal = self.mkdir(self.W / 'persistent-checkpoints')
        self.records = {}
        for suffix in ('.transition-execution.json', '.transition-resume-intent.json'):
            self.records[suffix] = self.write(self.journal / (OP + suffix), json.dumps({'operation_id': OP, 'secret': g5.SECRET}))
        self.write(self.journal / (RESUME + '.resume-intent.json'), '{}')
        self.network = self.mkdir(self.W / 'checkpoint-network')
        self.request_doc = {'version': 1, 'manifest_sha256': MANIFEST, 'stage': {'version': 1, 'operation_id': OP, 'claim_sha256': CLAIM, 'config': {'mac': g5.SECRET}},
                            'request': {'agent_epoch': g5.SECRET}}
        self.request = self.write(self.network / (OP + '.request.json'), g5.go_json(self.request_doc))
        work = self.mkdir(self.mkdir(self.W / 'persistent-disks') / OP)
        self.write(work / 'firecracker', 'fc', 0o555)
        self.write(work / 'jailer', 'jailer', 0o555)
        d = work
        for part in ('jails', 'firecracker', OP, 'root'):
            d = self.mkdir(d / part)
        self.jail = d
        for n in ('root.ext4', 'data.ext4', 'checkpoint-memory.bin', 'checkpoint-state.bin', 'vmlinux'):
            self.write(self.jail / n, g5.SECRET + n)
        self.pool = self.mkdir(self.ws / 'persistent-network')
        base = {'version': 1, 'id': OP, 'namespace': 'ac-persistent-' + OP, 'slot': 2, 'owner': g5.SECRET, 'uplink': 'eth0'}
        self.write(self.pool / (OP + '.intent.json'), json.dumps(base))
        self.staged_doc = dict(base, host_ifindex=31, inner_ifindex=3, tap_ifindex=4, namespace_device=ns.st_dev, namespace_inode=ns.st_ino, limits={'x': g5.SECRET})
        self.staged = self.write(self.pool / (OP + '.staged.json'), json.dumps(self.staged_doc))
        for suffix in ('.intent.json', '.active.json', '.released.json'):
            self.write(self.pool / (OWNER + suffix), '{}')
        link = self.at('/sys/class/net/acpo' + OP[:10])
        for name, text in (('ifindex', '31\n'), ('operstate', 'down\n'), ('flags', '0x1002\n'), ('ifalias', 'agents-cloud:%s\n' % OP)):
            self.write(link / name, text, 0o644)
        self.link = link
        self.nft = self.write(self.root.parent / 'nft.json', json.dumps({'nftables': [{'metainfo': {'json_schema_version': 1}},
                                                                                  {'table': {'family': 'inet', 'name': 'acpn_' + OP[:12], 'handle': 7}},
                                                                                  {'table': {'family': 'ip', 'name': 'docker', 'handle': 1}}]}))

    def sock(self, directory, name):
        """A Unix socket file, bound by a relative name (macOS caps socket paths at 104 bytes)."""
        import socket
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        here = os.getcwd()
        try:
            os.chdir(str(directory))
            s.bind(name)
        finally:
            os.chdir(here)
        s.close()

    @staticmethod
    def mkdir(path, mode=0o700):
        path = Path(path)
        path.mkdir(parents=True, exist_ok=True)
        os.chmod(str(path), mode)
        return path

    def text(self):
        text = PAYLOAD.read_text().replace('\nROOT_UID = 0\n', '\nROOT_UID = %d\n' % os.getuid())
        return g5.PATH_RE.sub(lambda m: str(self.root) + m.group(0), text)

    def run_payload(self, values=None, uid='0', **fake):
        values = VALUES if values is None else values
        header = ''.join('%s=%s\n' % (k, shlex.quote(v)) for k, v in values.items())
        env = {'PATH': '%s:/usr/bin:/bin:/usr/sbin:/sbin' % self.bin, 'HOME': str(self.root), 'LC_ALL': 'C', 'FAKE_LOG': str(self.log),
               'FAKE_NFT_JSON': str(self.nft), 'FAKE_UID': uid, 'FAKE_RECEIPT': RECEIPT_ROW}
        env.update(fake)
        return subprocess.run([g5.BASH, '-c', header + self.text()], capture_output=True, text=True, env=env, timeout=60)

    def lines(self, r=None):
        r = r or self.run_payload()
        return {line.split(' ', 1)[0].split('=', 1)[0]: line for line in r.stdout.splitlines()}

    def expected(self):
        ns, cg = os.stat(str(self.netns)), os.stat(str(self.cgroup))
        p, q, s = self.prepared.read_bytes(), self.request.read_bytes(), self.staged.read_bytes()
        rec = ','.join('%s:%d:%s' % (OP + suf, len(self.records[suf].read_bytes()), sha(self.records[suf].read_bytes()))
                       for suf in sorted(self.records, key=lambda x: OP + x))
        intent = (self.pool / (OP + '.intent.json')).read_bytes()
        uid = os.getuid()
        return {
            'fleet': 'fleet entries=%s' % ','.join(sorted([OWNER, OWNER + '.json', RESUME + '.json', OP + '.json'])),
            'route': 'route present=yes size=%d mode=600 uid=%d sha256=%s' % (len(self.route.read_bytes()), uid, sha(self.route.read_bytes())),
            'ownership_records': 'ownership_records entries=%s' % ','.join('%s:%d' % (n, os.stat(str(self.own / n)).st_size) for n in sorted(os.listdir(str(self.own)))),
            'prepared': 'prepared present=yes size=%d mode=600 uid=%d sha256=%s operation_matches=yes boot_id=%s prepared_at_utc=%s helper_pid=54105 helper_start_ticks=1234567 '
                        'cgroup_device=%d cgroup_inode=%d namespace_device=%d namespace_inode=%d network_claim_sha256=%s'
                        % (len(p), uid, sha(p), BOOT, PREPARED_AT, cg.st_dev, cg.st_ino, ns.st_dev, ns.st_ino, CLAIM),
            'launched': 'launched present=no',
            'transition_records': 'transition_records entries=' + rec,
            'network_records': 'network_records entries=%s.request.json' % OP,
            'request': 'request present=yes size=%d mode=600 uid=%d sha256=%s version=1 manifest_sha256=%s stage_operation_matches=yes stage_claim_sha256=%s claim_matches_prepared=yes'
                       % (len(q), uid, sha(q), MANIFEST, CLAIM),
            'target_work': 'target_work present=yes entries=firecracker:2,jailer:6,jails:dir jail_entries=%s' % ','.join(
                '%s:%d' % (n, len(g5.SECRET + n)) for n in sorted(['root.ext4', 'data.ext4', 'checkpoint-memory.bin', 'checkpoint-state.bin', 'vmlinux'])),
            'pool': 'pool records=intent:%d:%s,staged:%d:%s slot=2 host_ifindex=31 inner_ifindex=3 tap_ifindex=4 namespace_device=%d namespace_inode=%d other_unreleased=0'
                    % (len(intent), sha(intent), len(s), sha(s), ns.st_dev, ns.st_ino),
            'netns': 'netns name=ac-persistent-%s present=yes device=%d inode=%d matches_prepared=yes matches_staged=yes other_managed=0' % (OP, ns.st_dev, ns.st_ino),
            'host_link': 'host_link name=acpo%s present=yes ifindex=31 operstate=down up=no alias_matches=yes matches_staged=yes' % OP[:10],
            'nft_table': 'nft_table name=acpn_%s present=yes other_pool_tables=0' % OP[:12],
            'runtime_cgroup': 'runtime_cgroup present=yes inode=%d procs=0 children=0 matches_prepared=yes' % cg.st_ino,
            'command_receipt': 'command_receipt database=%s present=yes assignment=%s node=%s machine=%s command_sha256=%s received_at=%s'
                               % (DB, ASSIGNMENT, NODE, MACHINE, COMMAND, RECEIVED),
        }

    def check(self, code=0, **changed):
        r = self.run_payload()
        self.assertEqual(r.returncode, code, r.stdout + r.stderr)
        got, want = self.lines(r), self.expected()
        want.update(changed)
        for field in FIELDS:
            if want.get(field) is None:
                continue
            self.assertEqual(got.get(field), want[field], field)
        self.assertNotIn(g5.SECRET, r.stdout + r.stderr)
        return r

    def test_the_w5ppp_state(self):
        r = self.check()
        out = r.stdout.splitlines()
        self.assertTrue(re.fullmatch(r'[0-9TZ:-]+', out[0]), out[0])
        self.assertEqual(out[1:4], ['boot_id=' + g5.LAB02_BOOT, 'owner=%s checkpoint=%s operation=%s' % (OWNER, CK, OP), 'workspace=' + str(self.ws)])
        self.assertEqual(Path(str(self.log)).read_text().count('nft -j list tables'), 1)

    def test_shipped_constants(self):
        text = PAYLOAD.read_text()
        self.assertIn("\nROOT_UID = 0\n", text)
        self.assertIn("\nG3_WORKSPACE = '%s'\n" % G3_WORKSPACE, text)
        self.assertIn("\nCGROUP = '/sys/fs/cgroup/system.slice/agents-cloud-helper.service/persistent/'\n", text)

    def test_another_family_of_the_name_is_another_table(self):
        # The ARP guard lives in the namespace; on the host only the inet table is the allocation's.
        self.write(self.nft, json.dumps({'nftables': [{'table': {'family': 'inet', 'name': 'acpn_' + OP[:12]}}, {'table': {'family': 'arp', 'name': 'acpn_' + OP[:12]}}]}))
        self.check(nft_table='nft_table name=acpn_%s present=yes other_pool_tables=1' % OP[:12])

    def test_drifts_show_in_their_line(self):
        cases = {
            'launched': (lambda: self.write(self.own / (OP + '.launched.json'), '{}'), 'launched', 'launched present=yes'),
            'link up': (lambda: self.write(self.link / 'flags', '0x1003\n', 0o644), 'host_link',
                        'host_link name=acpo%s present=yes ifindex=31 operstate=down up=yes alias_matches=yes matches_staged=yes' % OP[:10]),
            'alias': (lambda: self.write(self.link / 'ifalias', 'agents-cloud:other\n', 0o644), 'host_link',
                      'host_link name=acpo%s present=yes ifindex=31 operstate=down up=no alias_matches=no matches_staged=yes' % OP[:10]),
            'ifindex': (lambda: self.write(self.link / 'ifindex', '32\n', 0o644), 'host_link',
                        'host_link name=acpo%s present=yes ifindex=32 operstate=down up=no alias_matches=yes matches_staged=no' % OP[:10]),
            'no link': (lambda: [os.remove(str(self.link / n)) for n in os.listdir(str(self.link))] and os.rmdir(str(self.link)), 'host_link',
                        'host_link name=acpo%s present=no' % OP[:10]),
            'no table': (lambda: self.write(self.nft, json.dumps({'nftables': []})), 'nft_table', 'nft_table name=acpn_%s present=no other_pool_tables=0' % OP[:12]),
            'other table': (lambda: self.write(self.nft, json.dumps({'nftables': [{'table': {'family': 'inet', 'name': 'acpn_' + OP[:12]}},
                                                                                   {'table': {'family': 'inet', 'name': 'acpn_eeeeeeeeeeee'}}]})),
                            'nft_table', 'nft_table name=acpn_%s present=yes other_pool_tables=1' % OP[:12]),
            'proc in cgroup': (lambda: self.write(self.cgroup / 'cgroup.procs', '4242\n', 0o644), 'runtime_cgroup', None),
            'child cgroup': (lambda: self.mkdir(self.cgroup / 'x', 0o755), 'runtime_cgroup', None),
            'no cgroup': (lambda: [os.remove(str(self.cgroup / 'cgroup.procs')), os.rmdir(str(self.cgroup))], 'runtime_cgroup', 'runtime_cgroup present=no'),
            'resumed record': (lambda: self.write(self.journal / (OP + '.transition-resumed.json'), '{}'), 'transition_records', None),
            'ack record': (lambda: self.write(self.network / (OP + '.ack.json'), '{}'), 'network_records',
                           'network_records entries=%s.ack.json,%s.request.json' % (OP, OP)),
            'activation intent': (lambda: self.write(self.pool / (OP + '.activation-intent.json'), '{}'), 'pool', None),
            'another unreleased': (lambda: self.write(self.pool / (('e' * 32) + '.intent.json'), '{}'), 'pool', None),
            'another namespace': (lambda: self.write(self.at('/run/netns/ac-persistent-' + 'e' * 32), '', 0o444), 'netns', None),
            'no namespace': (lambda: os.remove(str(self.netns)), 'netns', 'netns name=ac-persistent-%s present=no other_managed=0' % OP),
            'claim mismatch': (lambda: self.write(self.request, g5.go_json(dict(self.request_doc, stage=dict(self.request_doc['stage'], claim_sha256='4d' * 32)))), 'request',
                               lambda: self.expected()['request'].replace('stage_claim_sha256=' + CLAIM, 'stage_claim_sha256=' + '4d' * 32).replace('claim_matches_prepared=yes', 'claim_matches_prepared=no')),
            'stage of another op': (lambda: self.write(self.request, g5.go_json(dict(self.request_doc, stage=dict(self.request_doc['stage'], operation_id='e' * 32)))), 'request',
                                    lambda: self.expected()['request'].replace('stage_operation_matches=yes', 'stage_operation_matches=no')),
            'a socket in the jail': (lambda: self.sock(self.jail, 'api.socket'), 'target_work',
                                     lambda: self.expected()['target_work'].replace('jail_entries=', 'jail_entries=api.socket:sock,')),
            'prepared namespace differs': (lambda: self.write(self.prepared, g5.go_json(dict(self.prepared_doc, namespace={'device': 1, 'inode': 2}))), 'netns',
                                           lambda: self.expected()['netns'].replace('matches_prepared=yes', 'matches_prepared=no')),
            'staged namespace differs': (lambda: self.write(self.staged, json.dumps(dict(self.staged_doc, namespace_inode=self.staged_doc['namespace_inode'] + 1))), 'netns',
                                         lambda: self.expected()['netns'].replace('matches_staged=yes', 'matches_staged=no')),
            'prepared cgroup differs': (lambda: self.write(self.prepared, g5.go_json(dict(self.prepared_doc, cgroup={'device': 1, 'inode': 2}))), 'runtime_cgroup',
                                        lambda: self.expected()['runtime_cgroup'].replace('matches_prepared=yes', 'matches_prepared=no')),
            'only the arp table': (lambda: self.write(self.nft, json.dumps({'nftables': [{'table': {'family': 'arp', 'name': 'acpn_' + OP[:12]}}]})), 'nft_table',
                                   'nft_table name=acpn_%s present=no other_pool_tables=1' % OP[:12]),
            'no request': (lambda: os.remove(str(self.request)), 'request', 'request present=no'),
            'prepared for another op': (lambda: self.write(self.prepared, g5.go_json(dict(self.prepared_doc, operation_id='e' * 32))), 'prepared',
                                        lambda: self.expected()['prepared'].replace('operation_matches=yes', 'operation_matches=no')),
            'a pid file in the jail': (lambda: self.write(self.jail / 'firecracker.pid', '1'), 'target_work', None),
        }
        for name, (edit, field, line) in cases.items():
            with self.subTest(name):
                self.setUp()
                try:
                    before = self.lines()[field]
                    edit()
                    r = self.run_payload()
                    self.assertEqual(r.returncode, 0, name + r.stdout + r.stderr)
                    got = self.lines(r).get(field)
                    self.assertNotEqual(got, before, name)
                    if callable(line):
                        line = line()
                    if line is not None:
                        self.assertEqual(got, line, name)
                    self.assertNotIn(g5.SECRET, r.stdout + r.stderr)
                finally:
                    self.tearDown()

    def test_unsafe_paths_refuse(self):
        cases = {
            'route symlink': lambda: (os.remove(str(self.route)), os.symlink('/etc/hostname', str(self.route))),
            'route mode': lambda: os.chmod(str(self.route), 0o644),
            'route a fifo': lambda: (os.remove(str(self.route)), os.mkfifo(str(self.route), 0o600), os.chmod(str(self.route), 0o600)),
            'prepared mode': lambda: os.chmod(str(self.prepared), 0o640),
            'prepared not json': lambda: self.write(self.prepared, 'x'),
            'record symlink': lambda: (os.remove(str(self.records['.transition-execution.json'])),
                                       os.symlink(str(self.prepared), str(self.records['.transition-execution.json']))),
            'writable journal': lambda: os.chmod(str(self.journal), 0o777),
            'pool entry': lambda: self.write(self.pool / 'garbage', '{}'),
            'staged mode': lambda: os.chmod(str(self.staged), 0o644),
            'request not an object': lambda: self.write(self.request, '[1]'),
            'nft unreadable': lambda: self.write(self.nft, 'not json'),
        }
        for name, edit in cases.items():
            with self.subTest(name):
                self.setUp()
                try:
                    edit()
                    r = self.run_payload()
                    self.assertEqual(r.returncode, 3, name + r.stdout + r.stderr)
                    self.assertTrue(r.stdout.rstrip().endswith('observation=refused files_exit=3 receipt_exit=0'), name + r.stdout)
                    self.assertIn('files_refused=', r.stdout)
                    self.assertNotIn(g5.SECRET, r.stdout + r.stderr)
                finally:
                    self.tearDown()

    def test_another_workspace_refuses(self):
        self.write(self.at('/etc/agents-cloud-services/smoke-profile.json'), json.dumps({'workspace': '/tmp/x'}))
        r = self.run_payload()
        self.assertEqual(r.returncode, 3, r.stdout)
        self.assertIn('workspace=unexpected', r.stdout)

    def test_values_refused_before_anything(self):
        for values, text in (({}, 'OWNER must be prepended'), (dict(VALUES, OWNER=OWNER.upper()), 'OWNER must be prepended'),
                             (dict(VALUES, CHECKPOINT=CK[:31]), 'CHECKPOINT must be prepended'), (dict(VALUES, OPERATION=OP + 'x'), 'OPERATION must be prepended'),
                             (dict(VALUES, OPERATION="%s'; id" % OP[:20]), 'OPERATION must be prepended'), (dict(VALUES, OPERATION=OWNER), 'other than OWNER')):
            with self.subTest(text):
                r = self.run_payload(values)
                self.assertEqual(r.returncode, 2, r.stdout)
                self.assertTrue(r.stdout.startswith('refused: ') and r.stdout.count('\n') == 1, r.stdout)
                self.assertIn(text, r.stdout)
                self.assertFalse(Path(str(self.log)).exists() and 'nft' in Path(str(self.log)).read_text())
        r = self.run_payload(uid='1000')
        self.assertEqual((r.returncode, r.stdout), (2, 'refused: run as root\n'))
        self.write(self.at('/etc/hostname'), 'other\n')
        self.assertEqual(self.run_payload().stdout, 'refused: not lab02 (hostname)\n')

    def test_read_only_text(self):
        text = PAYLOAD.read_text()
        body = '\n'.join(l for l in text.splitlines() if not l.startswith('#'))
        for verb in ('ip netns exec', 'netns delete', 'nft delete', 'nft add', 'nft flush', 'nft -f', 'systemctl', 'rm ', 'mkdir', 'mv ', 'chmod', 'chown',
                     'AF_UNIX', 'connect(', 'O_WRONLY', 'O_RDWR', 'O_CREAT', 'shutil', 'subprocess', 'curl', '/private'):
            self.assertNotIn(verb, body, verb)
        # psql twice: the database list and the receipt SELECT, both as the postgres OS user.
        self.assertEqual(body.count('psql'), 2)
        self.assertEqual(body.count('runuser -u postgres -- psql -XAtq '), 2)
        sql = body[body.index("<<'SQL'\n") + 8:body.index('\nSQL\n')]
        self.assertEqual(sql.splitlines(), RECEIPT_SQL)
        self.assertIsNone(re.search(r'(?<![.\w])open\(', body), 'a builtin open')
        self.assertEqual(body.count('nft '), 1)
        self.assertIn('nft -j list tables', body)


    def test_receipt_sql_and_variable(self):
        self.check()
        self.assertEqual(Path(str(self.log) + '.sql').read_text().splitlines(), RECEIPT_SQL)
        calls = Path(str(self.log)).read_text()
        self.assertIn('-v ON_ERROR_STOP=1 -v op=%s -d %s' % (OP, DB), calls)
        self.assertNotIn(OP, Path(str(self.log) + '.sql').read_text())

    def test_receipt_forms(self):
        # No row, or another row, is an answer (a stop at M-D.1); anything but one well-formed row refuses.
        r = self.run_payload(FAKE_RECEIPT='')
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertEqual(self.lines(r)['command_receipt'], 'command_receipt database=%s present=no' % DB)
        r = self.run_payload(FAKE_RECEIPT=RECEIPT_ROW.replace(COMMAND, '0' * 64))
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertEqual(self.lines(r)['command_receipt'], self.expected()['command_receipt'].replace(COMMAND, '0' * 64))
        for name, fake in (('two rows', {'FAKE_RECEIPT': RECEIPT_ROW * 2}), ('a secret', {'FAKE_RECEIPT': RECEIPT_ROW.replace(RECEIVED, g5.SECRET)}),
                           ('uppercase', {'FAKE_RECEIPT': RECEIPT_ROW.upper()}), ('extra column', {'FAKE_RECEIPT': RECEIPT_ROW.rstrip() + ' x\n'}),
                           ('psql failed', {'FAKE_RECEIPT_FAIL': '1'})):
            with self.subTest(name):
                r = self.run_payload(**fake)
                self.assertEqual(r.returncode, 3, name + r.stdout)
                self.assertEqual(self.lines(r)['command_receipt'], 'command_receipt database=%s present=unreadable' % DB)
                self.assertTrue(r.stdout.rstrip().endswith('observation=refused files_exit=0 receipt_exit=3'), r.stdout)
                self.assertNotIn(g5.SECRET, r.stdout + r.stderr)
                self.assertEqual(self.lines(r)['runtime_cgroup'], self.expected()['runtime_cgroup'])

    def test_database_selection_refuses_before_anything(self):
        many = 'expected exactly one ac_m3_/ac_m5_ database (prepend DB=<cp-prepare database.name> to select one)'
        for fake, text in (({'FAKE_DBLIST_FAIL': '1'}, 'database list unreadable'), ({'FAKE_DBS': ''}, many),
                           ({'FAKE_DBS': DB + '\nac_m3_0123456789ab'}, many), ({'FAKE_DBS': 'ac_m5_FB8193AE1888'}, many)):
            with self.subTest(text, fake=fake):
                if self.log.exists():
                    self.log.unlink()
                r = self.run_payload(**fake)
                self.assertEqual((r.returncode, r.stdout), (2, 'refused: %s\n' % text))
                self.assertNotIn('nft', Path(str(self.log)).read_text())
                self.assertFalse(Path(str(self.log) + '.sql').exists())
        r = self.run_payload(dict(VALUES, DB=DB), FAKE_DBS=DB + '\nac_m3_0123456789ab')
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertEqual(self.lines(r)['command_receipt'], self.expected()['command_receipt'])
        self.assertIn('-d %s' % DB, Path(str(self.log)).read_text())
        r = self.run_payload(dict(VALUES, DB='ac_m3_aaaaaaaaaaaa'), FAKE_DBS=DB)
        self.assertEqual((r.returncode, r.stdout), (2, 'refused: database ac_m3_aaaaaaaaaaaa not found\n'))
        # Only a whole name selects: a listed name that merely contains DB does not.
        r = self.run_payload(dict(VALUES, DB=DB), FAKE_DBS=DB + '_old')
        self.assertEqual((r.returncode, r.stdout), (2, 'refused: database %s not found\n' % DB))


if __name__ == '__main__':
    unittest.main()
