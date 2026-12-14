"""Tests for the LW9 F-6 store-partition payload, scripts/lab/lw9_lab02/lw9-store-partition.sh.

Run from the repository root (Mac /bin/bash 3.2, python3 3.9+, or Linux):
  python3 -B -m unittest discover -s scripts/lab -p 'test_lw9_lab02*.py'

Nothing here reaches a lab host or touches a packet filter. The payload runs
past its lab02 checks on a relocated temporary root (etc, sys, proc, run) with
fake id, systemctl, systemd-run, ss, journalctl and nft, and a fake resolver.
The fake nft keeps its one table in a file, refuses `create table` when the
table exists (as nft does), and lists it in the JSON shapes of nftables'
own fixtures (tests/py: `meta skuid` numeric, an address set as {"set": [...]},
`{"reject": {"type": "tcp reset"}}`, the rule comment on the rule object, and
optionally the `meta l4proto` dependency nft may list for a tcp reset). The
fake systemd-run records the dead-man timer as a file; a test fires it by
running the timer's own command. The pin row is checked by
test_lw9_lab02_pins.py.
"""
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

LAB = Path(__file__).resolve().parent
PAYLOAD = LAB / 'lw9_lab02' / 'lw9-store-partition.sh'
BASH = '/bin/bash'
LAB02_UUID = 'cb9d447f-5fc1-4e42-9358-4db0d7925d83'
BOOT = 'd7a1d856-0f6c-4926-9782-064907e41b68'
RUN = 'lw9-20261206-a8b'
PATH_RE = re.compile(r'(?<![\w.$/-])/(?:etc|sys|proc|run)(?=/)')
DEADMAN = 'agents-cloud-drill-f6-%s' % RUN
COMMENT = 'agents-cloud-lw9-f6 %s' % RUN
STORE, CP = '192.0.2.10', '192.0.2.20'


def write(path, content, mode=0o644):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    os.chmod(str(path), mode)


def doc_of(out):
    lines = [l for l in out.splitlines() if l.startswith('{')]
    assert len(lines) == 1, out
    return json.loads(lines[0])


def plain(values):
    header = ''.join('%s=%s\n' % (k, shlex.quote(v)) for k, v in values.items())
    env = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': tempfile.gettempdir(), 'LC_ALL': 'C'}
    return subprocess.run([BASH, '-c', header + PAYLOAD.read_text()], capture_output=True, text=True, timeout=30, env=env)


FAKE_NFT = r'''#!/usr/bin/python3
import json, os, re, sys
fake = os.environ['FAKE']
st = os.path.join(fake, 'table.json')

# The signal test polls concurrently. Publish only complete snapshots.
def publish(table):
    tmp = st + '.' + str(os.getpid())
    with open(tmp, 'w') as stream:
        json.dump(table, stream)
    os.replace(tmp, st)

with open(os.path.join(fake, 'calls.log'), 'a') as f:
    f.write('nft ' + ' '.join(sys.argv[1:]) + '\n')
a = sys.argv[1:]
RULE = re.compile(r'^add rule inet agents_cloud_drill node_to_store meta skuid (\d+) (ip6?) daddr (\{ [^}]+ \}|\S+) '
                  r'tcp dport (\d+) counter reject with tcp reset comment "([^"]*)"$')
if a == ['-f', '-']:
    text = sys.stdin.read()
    with open(os.path.join(fake, 'ruleset.txt'), 'a') as f:
        f.write(text)
    lines = text.splitlines()
    if os.path.exists(st):
        sys.stderr.write('Error: Could not process rule: File exists\n'); sys.exit(1)
    if os.environ.get('NFT_FAIL_ADD'):
        sys.exit(1)
    if lines[0] != 'create table inet agents_cloud_drill' or lines[1] != (
            'add chain inet agents_cloud_drill node_to_store { type filter hook output priority 0; policy accept; }'):
        sys.stderr.write('unexpected ruleset head\n'); sys.exit(1)
    rules = []
    for l in lines[2:]:
        m = RULE.match(l)
        if not m:
            sys.stderr.write('unexpected rule\n'); sys.exit(1)
        uid, fam, daddr, port, comment = m.groups()
        addrs = [x.strip() for x in daddr.strip('{} ').split(',')] if daddr.startswith('{') else daddr
        rules.append({'uid': int(uid), 'family': fam, 'daddr': addrs, 'port': int(port), 'comment': comment})
    publish({'rules': rules, 'packets': 0}); sys.exit(0)
if a == ['-j', 'list', 'table', 'inet', 'agents_cloud_drill']:
    if os.path.exists(os.path.join(fake, 'garbled')):
        print('{not json'); sys.exit(0)
    if not os.path.exists(st):
        sys.stderr.write('Error: No such file or directory\n'); sys.exit(1)
    s = json.load(open(st)); s['packets'] += 3; publish(s)
    mut = os.environ.get('NFT_MUTATE', '')
    items = [{'metainfo': {'version': '1.1.3', 'json_schema_version': 1}},
             {'table': {'family': 'inet', 'name': 'agents_cloud_drill', 'handle': 1}},
             {'chain': {'family': 'inet', 'table': 'agents_cloud_drill', 'name': s.get('chain', 'node_to_store'), 'handle': 1,
                        'type': 'filter', 'hook': 'output', 'prio': 0, 'policy': 'drop' if mut == 'policy' else 'accept'}}]
    for i, r in enumerate(s['rules']):
        if 'raw' in r:
            items.append({'rule': r['raw']}); continue
        right = {'set': r['daddr']} if isinstance(r['daddr'], list) else r['daddr']
        expr = []
        if os.environ.get('NFT_L4PROTO'):
            expr.append({'match': {'op': '==', 'left': {'meta': {'key': 'l4proto'}}, 'right': 6}})
        if os.environ.get('NFT_NFPROTO'):
            expr.append({'match': {'op': '==', 'left': {'meta': {'key': 'nfproto'}}, 'right': os.environ['NFT_NFPROTO']}})
        expr += [{'match': {'op': '==', 'left': {'meta': {'key': 'skuid'}}, 'right': r['uid'] + (1 if mut == 'uid' else 0)}},
                 {'match': {'op': '==', 'left': {'payload': {'protocol': r['family'], 'field': 'daddr'}}, 'right': right}},
                 {'match': {'op': '==', 'left': {'payload': {'protocol': 'tcp', 'field': 'dport'}}, 'right': r['port'] + (1 if mut == 'port' else 0)}},
                 {'counter': {'packets': s['packets'], 'bytes': 60 * s['packets']}},
                 {'accept': None} if mut == 'verdict' else {'reject': {'type': 'tcp reset'}}]
        rule = {'family': 'inet', 'table': 'agents_cloud_drill', 'chain': 'node_to_store', 'handle': 4 + i, 'expr': expr}
        if mut != 'comment':
            rule['comment'] = r['comment']
        items.append({'rule': rule})
    if mut == 'extra':
        items.append({'rule': dict(items[-1]['rule'], handle=99)})
    print(json.dumps({'nftables': items})); sys.exit(0)
if a == ['delete', 'table', 'inet', 'agents_cloud_drill']:
    if os.environ.get('NFT_FAIL_DELETE'):
        sys.exit(1)
    if not os.path.exists(st):
        sys.stderr.write('Error: No such file or directory\n'); sys.exit(1)
    if os.environ.get('NFT_GARBLE_AFTER_DELETE'):
        open(os.path.join(fake, 'garbled'), 'w').close()
    os.unlink(st); sys.exit(0)
sys.stderr.write('unexpected nft call\n'); sys.exit(9)
'''

# Units: a file per loaded transient timer under $FAKE/units; `stop` unloads it.
FAKE_SYSTEMCTL = r'''#!/bin/sh
echo "$*" >> "$FAKE/calls.log"
case "$1" in
stop) rm -f "$FAKE/units/$2"; [ -n "${SYSTEMCTL_STOP_FAIL-}" ] && exit 5; exit 0;;
is-active) if [ -e "$FAKE/units/$2" ]; then echo active; else echo inactive; exit 3; fi; exit 0;;
list-units) [ -n "${LIST_UNITS_FAIL-}" ] && exit 1; ls "$FAKE/units" 2>/dev/null | while read -r u; do echo "$u loaded active waiting x"; done; exit 0;;
show) printf 'MainPID=%s\nActiveState=%s\nSubState=%s\nNRestarts=0\n' "${NODE_PID:-700}" "${NODE_STATE:-active}" "${NODE_SUB:-running}";;
*) echo "unexpected systemctl $*" >&2; exit 9;;
esac
'''

FAKE_SYSTEMD_RUN = r'''#!/bin/sh
echo "systemd-run $*" >> "$FAKE/calls.log"
[ -n "${SYSTEMD_RUN_FAIL-}" ] && { echo 'Failed to start transient timer unit' >&2; exit 1; }
unit=${1#--unit=}
mkdir -p "$FAKE/units"
shift 5
printf '%s\n' "$*" > "$FAKE/units/$unit.timer"
exit 0
'''

FAKE_JOURNALCTL = r'''#!/bin/sh
echo "journalctl $*" >> "$FAKE/calls.log"
[ -e "$FAKE/deadman_ran" ] && cat "$FAKE/deadman_ran"
exit 0
'''

# The node agent's store connection is reset once the table exists (unless SS_STICKY).
FAKE_SS = r'''#!/bin/sh
echo "ss $*" >> "$FAKE/calls.log"
if [ ! -e "$FAKE/table.json" ] || [ -n "${SS_STICKY-}" ]; then
  printf '0 0 10.0.0.2:41000 %s:%s users:(("node-agent",pid=%s,fd=9))\n' "${SS_PEER:-192.0.2.10}" "${SS_PORT:-9000}" "${NODE_PID:-700}"
fi
printf '0 0 10.0.0.2:41001 192.0.2.20:8443 users:(("node-agent",pid=%s,fd=10))\n' "${NODE_PID:-700}"
printf '0 0 10.0.0.2:41002 192.0.2.10:9000 users:(("python3",pid=4321,fd=3))\n'
printf '0 0 10.0.0.2:41003 198.51.100.7:9000 users:(("node-agent",pid=%s,fd=11))\n' "${NODE_PID:-700}"
'''

FAKE_RESOLVER = '''def GETADDRINFO(host, port, *rest):
    names = json.loads(os.environ['FAKE_DNS'])
    if host not in names:
        raise socket.gaierror(-2, 'Name or service not known')
    return [(socket.AF_INET6 if ':' in a else socket.AF_INET, socket.SOCK_STREAM, 6, '', (a, port)) for a in names[host]]
'''


class StorePartition(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix='f6', dir='/tmp'))
        self.addCleanup(shutil.rmtree, str(self.dir), True)
        self.root, self.bin, self.fake = self.dir / 'r', self.dir / 'b', self.dir / 'f'
        for d in (self.root, self.bin, self.fake):
            d.mkdir()
        write(self.root / 'etc/hostname', 'agents-cloud-m0-02\n')
        write(self.root / 'sys/class/dmi/id/product_uuid', LAB02_UUID.upper() + '\n')
        write(self.root / 'proc/sys/kernel/random/boot_id', BOOT + '\n')
        write(self.bin / 'id', '#!/bin/sh\necho "${FAKE_UID:-0}"\n', 0o755)
        write(self.bin / 'nft', FAKE_NFT, 0o755)
        write(self.bin / 'systemctl', FAKE_SYSTEMCTL, 0o755)
        write(self.bin / 'systemd-run', FAKE_SYSTEMD_RUN, 0o755)
        write(self.bin / 'journalctl', FAKE_JOURNALCTL, 0o755)
        write(self.bin / 'ss', FAKE_SS, 0o755)
        self.proc(700, 61002, 'agents-cloud-node.service')
        self.proc(701, 61002, 'agents-cloud-node.service/child')
        self.proc(88, 0, 'ssh.service')
        self.creds = self.root / 'run/credentials/agents-cloud-node.service'
        self.node_config()
        self.backend('https://store.lab:9000')
        self.dns = {'store.lab': [STORE], 'cp.lab': [CP]}
        self.env = {'PATH': '%s:/usr/bin:/bin:/usr/sbin:/sbin' % self.bin, 'HOME': str(self.dir), 'LC_ALL': 'C', 'FAKE': str(self.fake)}
        self.values = self.vals()

    # ------------------------------------------------------------- helpers
    def vals(self, mode='drop', addrs=STORE, endpoint='https://store.lab:9000', port='9000', uid='61002', run=RUN, hold='7200'):
        v = {'BOOT_ID': BOOT, 'RUN': run, 'MODE': mode, 'NODE_UID': uid, 'ENDPOINT': endpoint, 'STORE_ADDRS': addrs,
             'LAB_CONFIRM': '--lab-confirm=f6:%s:%s:%s:%s' % (uid, addrs, port, run)}
        if mode == 'drop':
            v['HOLD_S'] = hold
        return v

    def proc(self, pid, uid, unit):
        write(self.root / ('proc/%d/status' % pid), 'Name:\tx\nUid:\t%d\t%d\t%d\t%d\n' % (uid, uid, uid, uid))
        write(self.root / ('proc/%d/cgroup' % pid), '0::/system.slice/%s\n' % unit)

    def node_config(self, **over):
        cfg = {'server_url': 'https://cp.lab:8443', 'publication_backend_file': str(self.creds / 'publication-backend.json'),
               'publication_reconciliation': True, 'state_directory': '/var/lib/agents-cloud-node'}
        cfg.update(over)
        write(self.creds / 'node.json', json.dumps(cfg), 0o600)

    def backend(self, endpoint):
        write(self.creds / 'publication-backend.json', json.dumps({
            'destination': {'version': 1, 'id': 'lab', 'scope': 'independent_unqualified', 'endpoint': endpoint, 'bucket': 'pub',
                            'prefix': 'agents/lab02', 'region': 'lab-1', 'allow_loopback_http': False, 'contract': 's3-conditional-sha256-v1'},
            'credentials_file': '/run/credentials/agents-cloud-node.service/publication-credentials.json'}), 0o600)

    def compose(self, values):
        t = PATH_RE.sub(lambda m: str(self.root) + m.group(0), PAYLOAD.read_text())
        t = t.replace("NFT = '/usr/sbin/nft'", 'NFT = %r' % str(self.bin / 'nft'))
        t = t.replace('SAMPLE_S, SETTLE_S = 5, 60', 'SAMPLE_S, SETTLE_S = %s' % getattr(self, 'timing', '0.05, 0.5'))
        assert 'GETADDRINFO = socket.getaddrinfo\n' in t
        t = t.replace('GETADDRINFO = socket.getaddrinfo\n', FAKE_RESOLVER)
        return ''.join('%s=%s\n' % (k, shlex.quote(v)) for k, v in values.items()) + t

    def popen(self, values=None, extra=None):
        env = dict(self.env, FAKE_DNS=json.dumps(self.dns), **(extra or {}))
        return subprocess.Popen([BASH, '-c', self.compose(values or self.values)], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, env=env)

    def run_payload(self, values=None, extra=None):
        p = self.popen(values, extra)
        out, err = p.communicate(timeout=60)
        return p.returncode, out, err

    def ok(self, values=None, extra=None, verdict='held'):
        code, out, err = self.run_payload(values, extra)
        d = doc_of(out)
        self.assertEqual((code, d['verdict']), (0, verdict), (out, err))
        return d

    def refused(self, why, values=None, extra=None):
        code, out, err = self.run_payload(values, extra)
        self.assertEqual(code, 2, (out, err))
        if out.startswith('refused: '):
            self.assertIn(why, out)
            return out
        d = doc_of(out)
        self.assertEqual(d['verdict'], 'refused')
        self.assertIn(why, d['refused'])
        return d

    def calls(self):
        p = self.fake / 'calls.log'
        return p.read_text().splitlines() if p.exists() else []

    def mutating_calls(self):
        return [c for c in self.calls() if c.startswith(('nft -f', 'nft delete', 'systemd-run', 'stop '))]

    def state(self, name):
        p = self.root / 'run/agents-cloud-lab/lw9' / RUN / name
        return json.loads(p.read_text()) if p.exists() else None

    def table(self):
        p = self.fake / 'table.json'
        return json.loads(p.read_text()) if p.exists() else None

    def timer_loaded(self):
        return (self.fake / 'units' / (DEADMAN + '.timer')).exists()

    def fire_deadman(self):
        """Run what the dead-man timer runs, as systemd would, and journal it."""
        argv = (self.fake / 'units' / (DEADMAN + '.timer')).read_text().split()
        self.assertEqual(argv, [str(self.bin / 'nft'), 'delete', 'table', 'inet', 'agents_cloud_drill'])
        subprocess.run(argv, env=self.env, check=True)
        (self.fake / 'units' / (DEADMAN + '.timer')).unlink()
        write(self.fake / 'deadman_ran', json.dumps({'__REALTIME_TIMESTAMP': '1796544000000000', 'MESSAGE': 'x'}) + '\n')

    def foreign_table(self):
        write(self.fake / 'table.json', json.dumps({'packets': 0, 'chain': 'node_to_cp', 'rules': [{'raw': {
            'family': 'inet', 'table': 'agents_cloud_drill', 'chain': 'node_to_cp', 'handle': 4, 'expr': [
                {'match': {'op': '==', 'left': {'meta': {'key': 'skuid'}}, 'right': 61002}},
                {'match': {'op': '==', 'left': {'payload': {'protocol': 'ip', 'field': 'daddr'}}, 'right': CP}},
                {'match': {'op': '==', 'left': {'payload': {'protocol': 'tcp', 'field': 'dport'}}, 'right': 8443}},
                {'counter': {'packets': 0, 'bytes': 0}}, {'drop': None}]}}]}))

    # --------------------------------------------------------------- tests
    def test_parses_and_refuses_bad_values_before_anything_runs(self):
        self.assertEqual(subprocess.run([BASH, '-n', str(PAYLOAD)]).returncode, 0)
        bad = [('BOOT_ID', BOOT.upper()), ('RUN', 'lw2-20261206-a8b'), ('RUN', 'lw9-2026-x'), ('MODE', 'lift'), ('NODE_UID', '0'),
               ('NODE_UID', '-1'), ('ENDPOINT', 'http://store.lab:9000'), ('ENDPOINT', 'https://store.lab:9000/bucket'),
               ('ENDPOINT', 'https://*.lab:9000'), ('ENDPOINT', ''), ('ENDPOINT', 'https://user@store.lab:9000'),
               ('STORE_ADDRS', ''), ('STORE_ADDRS', '*'), ('STORE_ADDRS', '192.0.2.0/24'), ('STORE_ADDRS', 'store.lab'),
               ('STORE_ADDRS', '192.0.2.1,192.0.2.2,192.0.2.3,192.0.2.4,192.0.2.5'), ('STORE_ADDRS', '192.0.2.10 '),
               ('HOLD_S', '59'), ('HOLD_S', '10801'), ('HOLD_S', '100000'), ('HOLD_S', '0'), ('HOLD_S', ''),
               ('LAB_CONFIRM', '--lab-confirm=f6:61002:%s:9000:lw9-20261206-x' % STORE), ('LAB_CONFIRM', '--lab-confirm=f6:61002:%s:443:%s' % (STORE, RUN)),
               ('LAB_CONFIRM', '--lab-confirm=n1:61002:%s:9000:%s' % (STORE, RUN)), ('DRY_RUN', '2'), ('DRY_RUN', 'yes')]
        for key, value in bad:
            with self.subTest(key=key, value=value):
                v = dict(self.values, **{key: value})
                if key in ('STORE_ADDRS', 'NODE_UID') and value:
                    v['LAB_CONFIRM'] = '--lab-confirm=f6:%s:%s:9000:%s' % (v['NODE_UID'], v['STORE_ADDRS'], RUN)
                r = plain(v)
                self.assertEqual(r.returncode, 2, r.stdout)
                self.assertTrue(r.stdout.startswith('refused: '), r.stdout)
        for port in ('22', '70000'):
            r = plain(self.vals(endpoint='https://store.lab:%s' % port, port=port))
            self.assertEqual((r.returncode, r.stdout.strip()), (2, 'refused: ENDPOINT port must be 1..65535 and not 22'))
        r = plain(dict(self.vals(mode='remove'), HOLD_S='60'))
        self.assertIn('HOLD_S is only for MODE=drop', r.stdout)
        # No port in ENDPOINT means 443, and the confirmation must name it.
        r = plain(self.vals(endpoint='https://store.lab', port='9000'))
        self.assertIn('LAB_CONFIRM must be exactly', r.stdout)

    def test_wrong_host_boot_or_user_is_refused(self):
        for path, value, why in (('proc/sys/kernel/random/boot_id', '1' * 8 + BOOT[8:] + '\n', 'not the boot BOOT_ID names'),
                                 ('etc/hostname', 'agents-cloud-m0-01\n', 'not lab02 (hostname)'),
                                 ('sys/class/dmi/id/product_uuid', 'CB9D447F-0000-4E42-9358-4DB0D7925D83\n', 'not lab02 (SMBIOS UUID)')):
            with self.subTest(why=why):
                old = (self.root / path).read_text()
                write(self.root / path, value)
                self.refused(why)
                write(self.root / path, old)
        self.refused('run as root', extra={'FAKE_UID': '1000'})
        self.assertEqual(self.calls(), [])

    def test_targets_must_be_canonical_unicast_addresses(self):
        for addr, why in (('0.0.0.0', 'canonical unicast'), ('::', 'canonical unicast'), ('224.0.0.1', 'canonical unicast'),
                          ('fe80::1', 'canonical unicast'), ('240.0.0.1', 'canonical unicast'), ('::ffff:192.0.2.10', 'canonical unicast'),
                          ('::ffff:c000:20a', 'canonical unicast'),
                          ('0:0:0:0:0:0:0:1', 'canonical unicast'), ('192.0.2.010', 'not an IP address'), ('300.1.1.1', 'not an IP address'),
                          ('192.0.2.10,192.0.2.10', 'names an address twice')):
            with self.subTest(addr=addr):
                self.refused(why, self.vals(addrs=addr))
                self.assertEqual(self.calls(), [])
                self.assertFalse((self.root / 'run/agents-cloud-lab').exists())

    def test_drop_arms_the_deadman_then_adds_one_owned_table_and_returns(self):
        d = self.ok()
        rules = (self.fake / 'ruleset.txt').read_text()
        self.assertEqual(rules, 'create table inet agents_cloud_drill\n'
                                'add chain inet agents_cloud_drill node_to_store { type filter hook output priority 0; policy accept; }\n'
                                'add rule inet agents_cloud_drill node_to_store meta skuid 61002 ip daddr 192.0.2.10 tcp dport 9000 '
                                'counter reject with tcp reset comment "%s"\n' % COMMENT)
        calls = self.calls()
        arm = [i for i, c in enumerate(calls) if c.startswith('systemd-run ')]
        self.assertEqual(len(arm), 1)
        self.assertLess(arm[0], calls.index('nft -f -'))
        self.assertEqual(calls[arm[0]], 'systemd-run --unit=%s --collect --quiet --on-active=7200s --timer-property=AccuracySec=1s '
                                        '%s delete table inet agents_cloud_drill' % (DEADMAN, self.bin / 'nft'))
        self.assertTrue(self.timer_loaded())  # the hold goes on after the payload returns
        self.assertFalse([c for c in calls if c.startswith(('stop ', 'nft delete'))])
        self.assertIsNotNone(self.table())
        self.assertEqual(d['rule_handles'], [4])
        self.assertEqual(d['store_addrs'], [STORE])
        self.assertEqual(d['store_resolved'], [STORE])
        self.assertEqual(d['cp'], {'port': 8443, 'addrs': [CP]})
        self.assertEqual((d['store_connections_before'], d['store_connections_elsewhere_before']), (1, 1))
        self.assertEqual(d['store_connections_after'], 0)
        self.assertTrue(d['table_listed_after'])
        self.assertEqual(d['deadman']['unit'], DEADMAN + '.timer')
        self.assertEqual((d['deadman']['after_s'], d['deadman']['arm_exit']), (7200, 0))
        drop, held = self.state('f6-drop.json'), self.state('f6-held.json')
        self.assertEqual({k: drop[k] for k in ('run', 'node_uid', 'endpoint', 'store_addrs', 'store_port', 'hold_s')},
                         {'run': RUN, 'node_uid': 61002, 'endpoint': 'https://store.lab:9000', 'store_addrs': [STORE], 'store_port': 9000, 'hold_s': 7200})
        self.assertEqual(drop['deadman']['due_utc'], held['deadman_due_utc'])
        self.assertEqual(held['rule_handles'], [4])
        mode = os.stat(str(self.root / 'run/agents-cloud-lab/lw9' / RUN)).st_mode & 0o777
        self.assertEqual(mode, 0o700)

    def test_the_rule_is_scoped_to_the_node_uid_and_the_store(self):
        body = PAYLOAD.read_text()
        self.assertIn("'meta skuid %d %s daddr %s tcp dport %d counter reject with tcp reset comment \"%s\"' % (uid, family, daddr, port, COMMENT)", body)
        self.assertIn("FAMILY, TABLE, CHAIN = 'inet', 'agents_cloud_drill', 'node_to_store'", body)
        self.assertIn('type filter hook output priority 0; policy accept;', body)
        for word in ('flush', 'iptables', 'sysctl', 'policy drop', 'hook input', 'hook forward', 'hook prerouting', 'publication-credentials',
                     'secret_access_key'):
            self.assertNotIn(word, body)

    def test_dual_stack_store_gets_one_rule_per_family(self):
        self.dns['store.lab'] = ['2001:db8::2', STORE, '2001:db8::1']
        addrs = '%s,2001:db8::1,2001:db8::2' % STORE
        d = self.ok(self.vals(addrs=addrs))
        rules = (self.fake / 'ruleset.txt').read_text().splitlines()
        self.assertEqual(rules[2:], [
            'add rule inet agents_cloud_drill node_to_store meta skuid 61002 ip daddr 192.0.2.10 tcp dport 9000 counter reject with tcp reset comment "%s"' % COMMENT,
            'add rule inet agents_cloud_drill node_to_store meta skuid 61002 ip6 daddr { 2001:db8::1, 2001:db8::2 } tcp dport 9000 counter reject with tcp reset comment "%s"' % COMMENT])
        self.assertEqual(d['rule_handles'], [4, 5])
        self.assertEqual(d['store_addrs'], [STORE, '2001:db8::1', '2001:db8::2'])

    def test_store_addrs_must_be_exactly_what_the_store_host_resolves_to(self):
        self.dns['store.lab'] = [STORE, '192.0.2.11']
        self.refused('exactly the addresses the store host resolves to (192.0.2.10,192.0.2.11)')
        self.dns['store.lab'] = ['192.0.2.11']
        self.refused('exactly the addresses')
        self.dns['store.lab'] = [STORE]
        self.refused('exactly the addresses the store host resolves to (192.0.2.10)', self.vals(addrs='%s,192.0.2.11' % STORE))
        del self.dns['store.lab']
        self.refused('the store host does not resolve')
        self.assertEqual(self.mutating_calls(), [])
        self.assertFalse((self.root / 'run/agents-cloud-lab').exists())

    def test_endpoint_comes_from_the_running_node_configuration(self):
        cases = [(lambda: self.backend(''), 'the node publication endpoint is empty'),
                 (lambda: self.backend('https://other.lab:9000'), 'ENDPOINT is not the running node publication endpoint'),
                 (lambda: self.backend('https://store.lab:9001'), 'ENDPOINT is not the running node publication endpoint'),
                 (lambda: self.backend('http://127.0.0.1:9000'), 'not an https origin'),
                 (lambda: self.backend('https://store.lab:9000/x'), 'not an https origin'),
                 (lambda: self.node_config(publication_backend_file='/etc/agents-cloud-services/publication-backend.json'), 'no publication backend file'),
                 (lambda: self.node_config(publication_backend_file=str(self.creds / '../x/publication-backend.json')), 'no publication backend file'),
                 (lambda: self.node_config(publication_backend_file=None), 'no publication backend file'),
                 (lambda: (self.node_config(publication_backend_file=str(self.creds / 'sub/publication-backend.json')),
                           write(self.creds / 'sub/publication-backend.json', (self.creds / 'publication-backend.json').read_text())),
                  'no publication backend file'),
                 (lambda: (self.creds / 'node.json').unlink(), 'a pre-check failed: FileNotFoundError'),
                 (lambda: write(self.creds / 'node.json', '{"server_url": '), 'a pre-check failed')]
        for change, why in cases:
            with self.subTest(why=why):
                self.node_config()
                self.backend('https://store.lab:9000')
                change()
                self.refused(why)
                self.assertEqual(self.mutating_calls(), [])
        # A trailing slash in the node's endpoint is the same origin.
        self.node_config()
        self.backend('https://store.lab:9000/')
        self.ok()

    def test_the_control_plane_path_is_never_a_target(self):
        self.dns['cp.lab'] = [STORE]
        self.node_config(server_url='https://cp.lab:9000')
        self.refused('would cut the CP path')
        self.node_config(server_url='https://cp.lab')
        self.dns['cp.lab'] = []
        self.refused('the control plane host resolves to no address')
        self.node_config(server_url='https://cp.lab:8443')
        self.dns['cp.lab'] = ['0.0.0.0']
        self.refused('the control plane resolves to a wildcard address')
        self.node_config(server_url='')
        self.refused('the node server_url is empty')
        self.assertEqual(self.mutating_calls(), [])
        # The same address on another port is not the CP path.
        self.dns['cp.lab'] = [STORE]
        self.node_config(server_url='https://cp.lab:8443')
        self.ok()

    def test_node_unit_checks_refuse_and_write_nothing(self):
        cases = [({'NODE_PID': '0'}, 'not active/running'), ({'NODE_STATE': 'inactive'}, 'not active/running'),
                 ({'NODE_SUB': 'reloading'}, 'not active/running'), ({'NODE_PID': '7x'}, 'not active/running')]
        for extra, why in cases:
            with self.subTest(why=why):
                self.refused(why, extra=extra)
        self.refused('not the real UID', self.vals(uid='61003'))
        self.proc(900, 61002, 'user@1000.service')
        self.refused('outside the node unit (pid 900)')
        self.assertEqual(self.mutating_calls(), [])
        self.assertFalse((self.root / 'run/agents-cloud-lab').exists())

    def test_another_drivers_table_or_timer_is_refused(self):
        self.foreign_table()
        self.refused("already exists (another driver's rule)")
        self.assertEqual(self.mutating_calls(), [])
        self.assertEqual(self.table()['chain'], 'node_to_cp')
        (self.fake / 'table.json').unlink()
        write(self.fake / 'units/agents-cloud-drill-n1-lw2-20261206-x.timer', 'x')
        self.refused('another agents-cloud-drill unit is loaded (agents-cloud-drill-n1-lw2-20261206-x.timer)')
        (self.fake / 'units/agents-cloud-drill-n1-lw2-20261206-x.timer').unlink()
        self.refused('systemctl list-units failed', extra={'LIST_UNITS_FAIL': '1'})
        self.assertEqual(self.mutating_calls(), [])
        self.assertFalse((self.root / 'run/agents-cloud-lab').exists())

    def test_dry_run_checks_everything_and_changes_nothing(self):
        d = self.ok(dict(self.values, DRY_RUN='1'), verdict='dry_run')
        self.assertIn('create table inet agents_cloud_drill\n', d['plan']['ruleset'])
        self.assertIn('--on-active=7200s', d['plan']['deadman'])
        self.assertEqual(self.mutating_calls(), [])
        self.assertFalse((self.root / 'run/agents-cloud-lab').exists())
        # A dry run refuses what the real run refuses.
        self.node_config(server_url='https://cp.lab:9000')
        self.dns['cp.lab'] = [STORE]
        self.refused('would cut the CP path', dict(self.values, DRY_RUN='1'))
        self.node_config()
        self.dns['cp.lab'] = [CP]
        self.ok()
        rm = dict(self.vals(mode='remove'), DRY_RUN='1')
        before = len(self.mutating_calls())
        d = self.ok(rm, verdict='dry_run')
        self.assertEqual((d['table_listed'], d['table_owned'], d['deadman_state']), (True, True, 'active'))
        self.assertEqual(len(self.mutating_calls()), before)
        self.assertIsNotNone(self.table())
        self.assertIsNone(self.state('f6-remove.json'))

    def test_drop_is_idempotent_for_its_run(self):
        self.ok()
        n = len(self.mutating_calls())
        d = self.ok(verdict='already_held')
        self.assertEqual(len(self.mutating_calls()), n)
        self.assertEqual((d['deadman_state'], d['rule_handles']), ('active', [4]))
        # Other values under the same RUN are refused; the held table is untouched.
        self.dns['store.lab'] = ['192.0.2.11']
        self.backend('https://store.lab:9000')
        self.refused('an F-6 drop with other values is recorded for this RUN', self.vals(addrs='192.0.2.11'))
        self.dns['store.lab'] = [STORE]
        # A held table whose timer is gone is a stop: lift it now.
        (self.fake / 'units' / (DEADMAN + '.timer')).unlink()
        code, out, _ = self.run_payload()
        self.assertEqual((code, doc_of(out)['verdict']), (4, 'deadman_MISSING'))
        self.assertIsNotNone(self.table())

    def test_remove_lifts_records_and_is_idempotent(self):
        self.ok()
        rm = self.vals(mode='remove')
        d = self.ok(rm, verdict='removed')
        self.assertIsNone(self.table())
        self.assertFalse(self.timer_loaded())
        calls = self.calls()
        self.assertLess(calls.index('nft delete table inet agents_cloud_drill'), calls.index('stop %s.timer' % DEADMAN))
        self.assertEqual((d['removed'], d['deadman_before_disarm'], d['deadman_after_disarm'], d['deadman_disarm_exit']),
                         ('verified', 'active', 'inactive', 0))
        lift = self.state('f6-remove.json')
        self.assertEqual((lift['how'], lift['deadman_ran_utc']), ('verified', None))
        self.assertGreater(lift['rejected_packets'], 0)
        self.assertEqual(lift['lifted_utc'], d['lifted_utc'])
        d2 = self.ok(rm, verdict='already_removed')
        self.assertEqual((d2['removed'], d2['first_lift']), ('already_absent', lift))
        self.assertEqual(sum(1 for c in self.calls() if c.startswith('nft delete')), 1)
        # A lifted RUN is never applied again.
        self.refused('was lifted; a RUN is never re-applied')
        self.assertEqual(sum(1 for c in self.calls() if c.startswith('nft -f')), 1)

    def test_remove_after_the_deadman_fired_records_it(self):
        self.ok()
        self.fire_deadman()
        self.assertIsNone(self.table())
        self.refused('its table is absent')
        d = self.ok(self.vals(mode='remove'), verdict='removed')
        self.assertEqual((d['removed'], d['deadman_ran_utc']), ('already_absent', '2026-12-06T08:00:00Z'))
        self.assertEqual(self.state('f6-remove.json')['how'], 'already_absent')

    def test_remove_refuses_without_its_drop_or_with_other_values(self):
        rm = self.vals(mode='remove')
        self.refused('no F-6 drop recorded for this RUN', rm)
        self.ok()
        self.refused('another UID, endpoint, address or port', self.vals(mode='remove', addrs='192.0.2.11'))
        self.refused('another UID, endpoint, address or port', self.vals(mode='remove', port='9001', endpoint='https://store.lab:9001'))
        self.refused('another UID, endpoint, address or port', self.vals(mode='remove', uid='61003'))
        self.assertIsNotNone(self.table())
        self.assertTrue(self.timer_loaded())

    def test_remove_never_deletes_another_drivers_table(self):
        self.ok()
        self.fire_deadman()
        self.foreign_table()
        self.refused("is not this RUN's partition; left in place", self.vals(mode='remove'))
        self.assertEqual(self.table()['chain'], 'node_to_cp')
        self.assertFalse([c for c in self.calls() if c.startswith('nft delete')][1:])

    def test_ownership_needs_the_exact_rule(self):
        for mut in ('uid', 'port', 'comment', 'verdict', 'extra', 'policy'):
            with self.subTest(mut=mut):
                shutil.rmtree(str(self.root / 'run/agents-cloud-lab'), True)
                shutil.rmtree(str(self.fake / 'units'), True)
                code, out, err = self.run_payload(extra={'NFT_MUTATE': mut})
                d = doc_of(out)
                self.assertEqual((code, d['verdict'], d['removed']), (4, 'add_FAILED', 'verified'), (out, err))
                self.assertIsNone(self.table())
                self.assertFalse(self.timer_loaded())
        for extra in ({'NFT_L4PROTO': '1'}, {'NFT_NFPROTO': 'ipv4'}, {'NFT_L4PROTO': '1', 'NFT_NFPROTO': 'ipv4'}):
            with self.subTest(extra=extra):
                shutil.rmtree(str(self.root / 'run/agents-cloud-lab'), True)
                shutil.rmtree(str(self.fake / 'units'), True)
                (self.fake / 'table.json').unlink() if self.table() else None
                self.ok(extra=extra)
        shutil.rmtree(str(self.root / 'run/agents-cloud-lab'), True)
        shutil.rmtree(str(self.fake / 'units'), True)
        (self.fake / 'table.json').unlink()
        code, out, _ = self.run_payload(extra={'NFT_NFPROTO': 'ipv6'})
        self.assertEqual((code, doc_of(out)['verdict']), (4, 'add_FAILED'))

    def test_deadman_that_cannot_be_armed_adds_nothing(self):
        code, out, _ = self.run_payload(extra={'SYSTEMD_RUN_FAIL': '1'})
        d = doc_of(out)
        self.assertEqual((code, d['verdict'], d['deadman']['arm_exit']), (4, 'deadman_FAILED', 1))
        self.assertIn('transient timer', d['deadman']['error'])
        self.assertFalse([c for c in self.calls() if c.startswith('nft -f')])
        self.assertIsNone(self.table())
        self.assertIsNotNone(self.state('f6-drop.json'))

    def test_failed_add_leaves_no_table_and_no_timer(self):
        code, out, _ = self.run_payload(extra={'NFT_FAIL_ADD': '1'})
        d = doc_of(out)
        self.assertEqual((code, d['verdict'], d['removed']), (4, 'add_FAILED', 'verified'))
        self.assertFalse(self.timer_loaded())
        self.assertIsNone(self.table())

    def test_a_table_that_appears_between_check_and_add_is_not_merged_or_deleted(self):
        # The fake systemd-run creates another driver's table as the timer is armed.
        write(self.bin / 'systemd-run', FAKE_SYSTEMD_RUN.replace('exit 0\n', 'cp "$FAKE/foreign.json" "$FAKE/table.json"\nexit 0\n'), 0o755)
        self.foreign_table()
        shutil.move(str(self.fake / 'table.json'), str(self.fake / 'foreign.json'))
        code, out, _ = self.run_payload()
        d = doc_of(out)
        self.assertEqual((code, d['verdict'], d['removed']), (4, 'add_FAILED', 'not_owned'))
        self.assertIn('File exists', d['add_error'])
        self.assertEqual(self.table()['chain'], 'node_to_cp')
        self.assertFalse([c for c in self.calls() if c.startswith('nft delete')])
        self.assertFalse(self.timer_loaded())  # its timer would have deleted the other driver's table

    def test_failed_delete_is_a_stop_and_keeps_the_deadman(self):
        self.ok()
        code, out, _ = self.run_payload(self.vals(mode='remove'), extra={'NFT_FAIL_DELETE': '1'})
        d = doc_of(out)
        self.assertEqual((code, d['verdict'], d['removed']), (4, 'remove_FAILED', 'still_present'))
        self.assertTrue(self.timer_loaded())
        self.assertIsNone(self.state('f6-remove.json'))
        code, out, _ = self.run_payload(self.vals(mode='remove'), extra={'NFT_GARBLE_AFTER_DELETE': '1'})
        d = doc_of(out)
        self.assertEqual((code, d['verdict'], d['removed']), (4, 'remove_FAILED', 'remove_failed JSONDecodeError'))
        self.assertTrue(self.timer_loaded())

    def test_a_failed_disarm_still_records_the_lift(self):
        self.ok()
        d = self.ok(self.vals(mode='remove'), extra={'SYSTEMCTL_STOP_FAIL': '1'}, verdict='removed')
        self.assertEqual(d['deadman_disarm_exit'], 5)

    def test_signals_never_cut_the_receipt(self):
        self.timing = '0.2, 3'
        p = self.popen(extra={'SS_STICKY': '1'})
        for _ in range(200):
            if self.table() is not None:
                break
            time.sleep(0.05)
        time.sleep(0.3)
        kids = [l.split()[0] for l in subprocess.run(['ps', '-o', 'pid=,ppid=', '-A'], capture_output=True, text=True).stdout.splitlines()
                if l.split()[1:2] == [str(p.pid)]]
        for pid in kids:
            os.kill(int(pid), signal.SIGTERM)
        out, err = p.communicate(timeout=60)
        d = doc_of(out)
        self.assertEqual((p.returncode, d['verdict']), (0, 'held'), (out, err))
        self.assertEqual(d['store_connections_after'], 1)  # still established after the settle window: recorded, not hidden
        self.assertGreater(len(d['samples']), 1)

    def test_records_are_private_and_never_follow_links(self):
        d = self.root / 'run/agents-cloud-lab/lw9' / RUN
        d.mkdir(parents=True)
        os.chmod(str(d), 0o755)
        self.refused('is not a private directory of this user')
        self.assertFalse([c for c in self.calls() if c.startswith(('nft -f', 'systemd-run'))])


if __name__ == '__main__':
    unittest.main()
