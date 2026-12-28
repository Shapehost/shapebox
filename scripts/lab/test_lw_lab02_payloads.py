"""Tests for the LW6 and LW7 lab02 payloads in scripts/lab/lw_lab02/.

Run from the repository root under the Mac interpreters (/bin/bash 3.2,
/usr/bin/python3 3.9):
  /usr/bin/python3 -B -m unittest discover -s scripts/lab -p test_lw_lab02_payloads.py

The payloads need root on lab02. These tests check their text (the LW6 read
runs `nft` only with `list`/`--version`; every mutating LW7 write goes through
one function and names one fixed cgroup file), that a missing or malformed
prepended value, a wrong host or a wrong confirmation is refused before
anything runs, and then run them past the host check on a relocated temporary
root with fakes for id, uname, ip, nft, systemctl, journalctl, runuser and a
fake cgroup tree: the JSON they print, the refusal paths, the bounded output,
and for the LW7 writes the one write, the automatic restore and the restore
path. The pin rows are checked by test_lw_lab02_pins.py, a separate file, so
filling them changes neither pinned file.
"""
import json
import os
import re
import shlex
import shutil
import signal
import stat
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path

LAB = Path(__file__).resolve().parent
DIR = LAB / 'lw_lab02'
BASH = '/bin/bash'
PY = '/usr/bin/python3'
LAB02_UUID = 'cb9d447f-5fc1-4e42-9358-4db0d7925d83'
BOOT = 'd7a1d856-0f6c-4926-9782-064907e41b68'
PATH_RE = re.compile(r'(?<![\w.$/-])/(?:etc|opt|var|sys|proc|run)(?=/)')
ID1, ID2 = '1' * 8 + 'a' * 24, '2' * 8 + 'b' * 24


def text(name):
    return (DIR / name).read_text()


def python_body(name):
    t = text(name)
    return t[t.index("<<'PY'"):].split('\n', 1)[1].rsplit('\nPY\n', 1)[0]


def write(path, content, mode=0o644):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    os.chmod(str(path), mode)


FAKE_IP = r'''#!/usr/bin/python3
import json, os, sys
fake = os.environ['FAKE']
with open(os.path.join(fake, 'calls.log'), 'a') as f:
    f.write('ip ' + ' '.join(sys.argv[1:]) + '\n')
a = sys.argv[1:]
if a[:2] == ['netns', 'exec']:
    ns, rest = a[2], a[3:]
    if not os.path.isdir(os.path.join(fake, 'ns', ns)):
        sys.stderr.write('Cannot open network namespace "%s"\n' % ns); sys.exit(1)
    os.environ['FAKE_NS'] = ns
    if rest[0] == 'cat':
        p = os.path.join(fake, 'ns', ns, os.path.basename(rest[1]))
        sys.stdout.write(open(p).read()); sys.exit(0)
    os.execv(rest[0], rest)
ns = 'host'
if a[0] == '-n':
    ns, a = a[1], a[2:]
key = '_'.join(x for x in a if x not in ('-j',)).replace('-', '')
p = os.path.join(fake, 'ns', ns, 'ip_' + key + '.json')
if ns != 'host' and not os.path.isdir(os.path.join(fake, 'ns', ns)):
    sys.stderr.write('Cannot open network namespace\n'); sys.exit(1)
if not os.path.exists(p):
    sys.stderr.write('fake ip: no %s\n' % p); sys.exit(1)
sys.stdout.write(open(p).read())
'''

FAKE_NFT = r'''#!/usr/bin/python3
import os, sys
fake = os.environ['FAKE']
ns = os.environ.get('FAKE_NS', 'host')
with open(os.path.join(fake, 'calls.log'), 'a') as f:
    f.write('nft[%s] %s\n' % (ns, ' '.join(sys.argv[1:])))
a = sys.argv[1:]
if a == ['--version']:
    print('nftables v1.0.6 (Lester Gooch #5)'); sys.exit(0)
if a[:3] == ['-j', 'list', 'table']:
    p = os.path.join(fake, 'ns', ns, 'nft_%s_%s.json' % (a[3], a[4]))
elif a[:3] == ['-a', 'list', 'chain']:
    p = os.path.join(fake, 'ns', ns, 'nft_chain_%s.txt' % a[5])
else:
    sys.stderr.write('unexpected\n'); sys.exit(9)
if not os.path.exists(p):
    sys.stderr.write('Error: No such file or directory\n'); sys.exit(1)
sys.stdout.write(open(p).read())
'''


HOST_COUNTERS = dict.fromkeys(('private_drops', 'host_drops', 'other_drops', 'ip_spoof_drops', 'mac_spoof_drops', 'ipv6_drops'), 0)
VM_COUNTERS = dict(HOST_COUNTERS, mac_spoof_ipv4_drops=0, egress_rate_drops=0, egress_packet_drops=0,
                   conn_rate_drops=0, conn_limit_drops=0, ingress_rate_drops=0, other_drops=3, private_drops=1)


def nft_table(family, table, counters, anon=()):
    items = [{'metainfo': {'version': '1.0.6', 'json_schema_version': 1}},
             {'table': {'family': family, 'name': table, 'handle': 3}},
             {'chain': {'family': family, 'table': table, 'name': 'ingress_guard', 'handle': 1, 'type': 'filter',
                        'hook': 'prerouting', 'prio': -300, 'policy': 'accept'}}]
    if family == 'inet':
        items.append({'set': {'family': family, 'table': table, 'name': 'denied4', 'type': 'ipv4_addr', 'elem': ['10.0.0.0/8']}})
    for i, (name, packets) in enumerate(sorted(counters.items())):
        items.append({'counter': {'family': family, 'name': name, 'table': table, 'handle': 10 + i, 'packets': packets,
                                  'bytes': packets * 60}})
        items.append({'rule': {'family': family, 'table': table, 'chain': 'ingress_guard', 'handle': 40 + i,
                               'expr': [{'match': {'op': '==', 'left': {'meta': {'key': 'iifname'}}, 'right': 'tap0'}},
                                        {'counter': name}, {'drop': None}]}})
    for i, (what, packets) in enumerate(anon):
        field = {'payload': {'protocol': 'ip', 'field': what}}
        left = {'&': [field, 0x3fff]} if what == 'frag-off' else field
        items.append({'rule': {'family': family, 'table': table, 'chain': 'ingress_guard', 'handle': 80 + i,
                               'expr': [{'match': {'op': '!=', 'left': left, 'right': 0 if what == 'frag-off' else 5}},
                                        {'counter': {'packets': packets, 'bytes': packets * 80}}, {'drop': None}]}})
    return json.dumps({'nftables': items})


class Fixture:
    """A relocated root (etc, sys, proc, var, run) and fake binaries."""

    def __init__(self, test):
        self.dir = Path(tempfile.mkdtemp(prefix='lwp-'))
        test.addCleanup(shutil.rmtree, str(self.dir), True)
        self.root, self.fake, self.bin = self.dir / 'root', self.dir / 'fake', self.dir / 'bin'
        for d in (self.root, self.fake / 'ns' / 'host', self.bin):
            d.mkdir(parents=True)
        write(self.root / 'etc/hostname', 'agents-cloud-m0-02\n')
        write(self.root / 'sys/class/dmi/id/product_uuid', LAB02_UUID.upper() + '\n')
        write(self.root / 'proc/sys/kernel/random/boot_id', BOOT + '\n')
        write(self.bin / 'id', '#!/bin/sh\necho "${FAKE_UID:-0}"\n', 0o755)
        write(self.bin / 'uname', '#!/bin/sh\necho 6.12.57+deb13-amd64\n', 0o755)
        write(self.bin / 'ip', FAKE_IP, 0o755)
        write(self.bin / 'nft', FAKE_NFT, 0o755)
        self.env = {'PATH': '%s:/usr/bin:/bin:/usr/sbin:/sbin' % self.bin, 'HOME': str(self.dir), 'LC_ALL': 'C',
                    'FAKE': str(self.fake)}

    def compose(self, name, values):
        t = PATH_RE.sub(lambda m: str(self.root) + m.group(0), text(name))
        t = t.replace("NFT = '/usr/sbin/nft'", "NFT = %r" % str(self.bin / 'nft'))
        return ''.join('%s=%s\n' % (k, shlex.quote(v)) for k, v in values.items()) + t

    def run(self, name, values, extra_env=None, timeout=60, prefix=()):
        env = dict(self.env, **(extra_env or {}))
        return subprocess.run(list(prefix) + [BASH, '-c', self.compose(name, values)], capture_output=True, text=True, timeout=timeout, env=env)

    def calls(self):
        p = self.fake / 'calls.log'
        return p.read_text().splitlines() if p.exists() else []


def plain(name, values, env=None):
    header = ''.join('%s=%s\n' % (k, shlex.quote(v)) for k, v in values.items())
    e = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': tempfile.gettempdir(), 'LC_ALL': 'C'}
    e.update(env or {})
    return subprocess.run([BASH, '-c', header + text(name)], capture_output=True, text=True, timeout=30, env=e)


# ---------------------------------------------------------------- LW6 ----------
# Golden values from hostruntime.canonicalPoolObjects and poolObjectsDigest
# on the nft_table fixtures. Host inet alone, then namespace inet + arp.
POLICY_DIGESTS = {
    ID1: ('bc17eeb625ede2e5454042a051cac0a19ac1c8a3ad2a109cab4f153e02449b2e',
          '737455024176337deb00fbabb411e3fc387def8023eefd99cb9ec5d8165aa646'),
    ID2: ('204c849027cac4bf584351d7bd3b8018a0cb1a3ee1ba5735b8201530f11e836f',
          '8ac90ee029835df3532c2421945760b40f926af91bfc5ddd33caee1909a6511c'),
}


class LW6Fixture(Fixture):
    def __init__(self, test, ids=(ID1, ID2)):
        super().__init__(test)
        ws = self.root / 'var/lib/agents-cloud/runtime'
        write(self.root / 'etc/agents-cloud-services/smoke-profile.json', json.dumps({'version': 1, 'workspace': str(ws)}))
        (ws / 'persistent-network').mkdir(parents=True)
        host = self.fake / 'ns' / 'host'
        write(self.root / 'proc/sys/net/netfilter/nf_conntrack_count', '17\n')
        write(self.root / 'proc/sys/net/netfilter/nf_conntrack_max', '262144\n')
        for n, v in ((1, 128), (2, 512), (3, 1024)):
            write(self.root / ('proc/sys/net/ipv4/neigh/default/gc_thresh%d' % n), '%d\n' % v)
        write(host / 'ip_netns_list.json', json.dumps([{'name': 'ac-persistent-' + i} for i in ids] + [{'name': 'other'}]))
        write(host / 'ip_link_show.json', json.dumps(
            [{'ifname': 'lo', 'ifindex': 1}] + [{'ifname': 'acpo' + i[:10], 'ifindex': 20 + n, 'operstate': 'UP', 'link_netnsid': n,
                                                 'address': '0a:00:00:00:00:%02x' % n} for n, i in enumerate(ids)]))
        for slot, i in enumerate(ids, 1):
            ns = self.fake / 'ns' / ('ac-persistent-' + i)
            ns.mkdir(parents=True)
            t = 'acpn_' + i[:12]
            write(ws / 'persistent-network' / (i + '.active.json'), json.dumps(
                {'version': 1, 'id': i, 'namespace': 'ac-persistent-' + i, 'slot': slot, 'owner': 'x', 'uplink': 'enp1s0',
                 'limits': {'egress_bits_per_second': 50000000, 'max_concurrent_flows': 1024, 'nested': {'x': 1}},
                 'namespace_policy_sha256': POLICY_DIGESTS[i][1], 'host_policy_sha256': POLICY_DIGESTS[i][0], 'tap_mac': '06:00:fc:00:%02x:01' % slot}))
            write(ws / 'persistent-network' / (i + '.intent.json'), '{}')
            write(ns / ('nft_inet_%s.json' % t), nft_table('inet', t, VM_COUNTERS, [('frag-off', 2), ('hdrlength', 1)]))
            write(ns / ('nft_arp_%s.json' % t), nft_table('arp', t, {'arp_spoof_drops': 5, 'arp_malformed_drops': 0}))
            write(host / ('nft_inet_%s.json' % t), nft_table('inet', t, HOST_COUNTERS, [('frag-off', 0), ('hdrlength', 0)]))
            write(ns / 'nft_chain_ingress_guard.txt', 'table inet %s {\n\tchain ingress_guard { # handle 1\n'
                  '\t\tip frag-off & 0x3fff != 0 counter packets 2 bytes 160 drop # handle 80\n\t}\n}\n' % t)
            write(ns / 'ip_neigh_show_dev_tap0.json', json.dumps([{'dst': '10.252.0.%d' % (4 * slot + 2), 'dev': 'tap0',
                                                                    'lladdr': '06:00:fc:00:%02x:02' % slot, 'state': ['PERMANENT']}]))
            write(ns / 'ip_6_neigh_show_dev_tap0.json', '[]')
            write(ns / 'ip_neigh_show.json', json.dumps([{'dst': '10.253.0.%d' % (4 * slot + 1), 'dev': 'acpi' + i[:10],
                                                          'lladdr': 'aa:bb:cc:dd:ee:ff', 'state': ['REACHABLE']}] * 2))
            write(ns / 'ip_6_neigh_show.json', '[]')
            write(ns / 'ip_link_show_dev_tap0.json', json.dumps([{'ifname': 'tap0', 'ifindex': 3, 'mtu': 1500, 'operstate': 'UP',
                                                                   'address': '06:00:fc:00:%02x:01' % slot}]))
            write(ns / 'ip_6_addr_show_dev_tap0.json', json.dumps([{'ifname': 'tap0', 'addr_info': [
                {'family': 'inet6', 'local': 'fe80::400:fcff:fe00:%x01' % slot, 'prefixlen': 64, 'scope': 'link'}]}]))
            write(ns / 'ip_6_route_show.json', json.dumps([{'dst': 'fe80::/64', 'dev': 'tap0', 'protocol': 'kernel', 'metric': 256}]))
            write(ns / 'nf_conntrack_count', '%d\n' % (5 * slot))


class LW6Text(unittest.TestCase):
    def test_parses(self):
        self.assertEqual(subprocess.run([BASH, '-n', str(DIR / 'lw6-net-observe.sh')]).returncode, 0)
        compile(python_body('lw6-net-observe.sh'), 'lw6', 'exec')

    def test_nft_is_only_listed_and_nothing_is_written(self):
        body = text('lw6-net-observe.sh')
        for m in re.finditer(r'\[NFT, ([^\]]*)\]', body):
            self.assertRegex(m.group(1), r"^'(-j|-a|--version)'(, 'list')?", m.group(0))
        for word in ("'add'", "'delete'", "'flush'", "'reset'", "'set'", "'del'", 'sysctl -w', "open(profile_path, 'w", "'w')",
                     'os.O_WRONLY', 'os.O_RDWR', 'O_CREAT', 'echo >', 'tee '):
            self.assertNotIn(word, body)
        # Every ip call is a show/list (or netns exec of nft list or cat).
        for m in re.finditer(r"\['ip', ([^\]]*)\]", body):
            self.assertRegex(m.group(1), r"(show|list|'exec', ns)", m.group(0))

    def test_refuses_bad_ids_before_anything_runs(self):
        for bad in ('', 'x', ID1.upper(), ID1[:-1], ID1 + ',', ID1 + ',' + ID1, ID1 + ',' + ID2 + ',' + ID1, ID1 + ' ' + ID2,
                    "%s'; id" % ID1, ID1 + '\n' + ID2):
            r = plain('lw6-net-observe.sh', {'IDS': bad})
            self.assertEqual(r.returncode, 2, bad)
            self.assertTrue(r.stdout.startswith('refused: IDS'), (bad, r.stdout))
        r = subprocess.run([BASH, '-c', text('lw6-net-observe.sh')], capture_output=True, text=True,
                           env={'PATH': '/usr/bin:/bin'})
        self.assertEqual((r.returncode, r.stdout.split(':')[0]), (2, 'refused'))

    def test_refuses_off_lab02_and_non_root(self):
        r = plain('lw6-net-observe.sh', {'IDS': ID1})  # this Mac is not lab02 (and usually not root)
        self.assertEqual(r.returncode, 2)
        self.assertIn('refused:', r.stdout)
        f = LW6Fixture(self)
        r = f.run('lw6-net-observe.sh', {'IDS': ID1}, {'FAKE_UID': '501'})
        self.assertEqual((r.returncode, r.stdout.strip()), (2, 'refused: run as root'))
        write(f.root / 'etc/hostname', 'agents-cloud-m0-01\n')
        self.assertIn('not lab02 (hostname)', f.run('lw6-net-observe.sh', {'IDS': ID1}).stdout)
        write(f.root / 'etc/hostname', 'agents-cloud-m0-02\n')
        write(f.root / 'sys/class/dmi/id/product_uuid', LAB02_UUID.replace('c', 'd', 1))
        self.assertIn('not lab02 (SMBIOS UUID)', f.run('lw6-net-observe.sh', {'IDS': ID1}).stdout)
        self.assertEqual(f.calls(), [])


class LW6Run(unittest.TestCase):
    def observe(self, f, ids, code=0):
        r = f.run('lw6-net-observe.sh', {'IDS': ','.join(ids)})
        self.assertEqual(r.returncode, code, r.stdout + r.stderr)
        lines = r.stdout.splitlines()
        self.assertEqual(len(lines), 1, r.stdout)
        return json.loads(lines[0])

    def test_two_claims_complete(self):
        f = LW6Fixture(self)
        d = self.observe(f, (ID1, ID2))
        self.assertEqual(d['observation'], 'complete', d['problems'])
        self.assertEqual(d['boot_id'], BOOT)
        self.assertEqual(d['host']['gc_thresh3'], '1024')
        self.assertEqual((d['host']['nf_conntrack_count'], d['host']['nf_conntrack_max']), ('17', '262144'))
        self.assertEqual(d['host']['uname_r'], '6.12.57+deb13-amd64')
        self.assertTrue(d['host']['nft_version'].startswith('nftables v1.0.6'))
        self.assertEqual(d['listing']['netns']['items'], sorted('ac-persistent-' + i for i in (ID1, ID2)))
        self.assertEqual(d['listing']['netns_other'], 1)
        self.assertEqual([v['ifname'] for v in d['listing']['veth']['items']], sorted('acpo' + i[:10] for i in (ID1, ID2)))
        self.assertEqual(d['listing']['claim_files']['count'], 4)
        c1, c2 = d['claims']
        self.assertEqual(c1['table'], 'acpn_' + ID1[:12])
        self.assertEqual(c1['claim']['file'], ID1 + '.active.json')
        self.assertEqual(c1['claim']['slot'], 1)
        self.assertEqual(c1['claim']['limits'], {'egress_bits_per_second': 50000000, 'max_concurrent_flows': 1024})
        self.assertEqual(c1['claim']['namespace_policy_sha256'], POLICY_DIGESTS[ID1][1])
        self.assertEqual(c1['vm_inet']['named']['other_drops'], {'packets': 3, 'bytes': 180})
        self.assertEqual(c1['vm_arp']['named']['arp_spoof_drops']['packets'], 5)
        self.assertEqual(c1['host_inet']['named'], {k: {'packets': 0, 'bytes': 0} for k in HOST_COUNTERS})
        self.assertEqual([(a['handle'], a['packets']) for a in c1['vm_inet']['anonymous']['items']], [(80, 2), (81, 1)])
        self.assertIn('frag-off', c1['vm_inet']['anonymous']['items'][0]['match'])
        self.assertTrue(any('counter packets 2' in l for l in c1['ingress_guard']['items']))
        self.assertEqual(c1['tap0']['gateway_mac'], '06:00:fc:00:01:01')
        self.assertEqual(c2['tap0']['gateway_mac'], '06:00:fc:00:02:01')
        self.assertEqual(c1['neigh_tap0_v4']['items'][0]['lladdr'], '06:00:fc:00:01:02')
        self.assertEqual(c1['neigh_all_v4']['count'], 2)
        self.assertEqual(c1['tap0_ipv6']['items'][0]['scope'], 'link')
        self.assertEqual(c1['ipv6_routes']['items'][0]['dst'], 'fe80::/64')
        self.assertEqual((c1['nf_conntrack_count'], c2['nf_conntrack_count']), ('5', '10'))
        for line in f.calls():
            if line.startswith('nft'):
                self.assertRegex(line, r'^nft\[[^\]]+\] (-j list table (inet|arp) acpn_[0-9a-f]{12}|-a list chain inet acpn_[0-9a-f]{12} ingress_guard|--version)$')

    def test_digest_tracks_rules_chains_and_sets_but_ignores_handles_and_counter_values(self):
        f = LW6Fixture(self, ids=(ID1,))
        first = self.observe(f, (ID1,))['claims'][0]['vm_inet']
        path = f.fake / 'ns' / ('ac-persistent-' + ID1) / ('nft_inet_acpn_%s.json' % ID1[:12])
        doc = json.loads(path.read_text())
        for item in doc['nftables']:
            obj = next(iter(item.values()))
            if 'handle' in obj:
                obj['handle'] += 500
            if 'counter' in item:
                obj.update(packets=999, bytes=9999)
            for e in obj.get('expr', []):
                if isinstance(e.get('counter'), dict):
                    e['counter'].update(packets=42, bytes=420)
        write(path, json.dumps(doc))
        changed = self.observe(f, (ID1,))['claims'][0]['vm_inet']
        for field in ('rules_sha256', 'table_sha256'):
            self.assertEqual(changed[field], first[field])
        for kind, field, value in [('chain', 'policy', 'drop'), ('set', 'elem', []), ('rule', 'chain', 'forward_guard')]:
            with self.subTest(kind=kind):
                obj = next(i[kind] for i in doc['nftables'] if kind in i)
                before = obj[field]
                obj[field] = value
                write(path, json.dumps(doc))
                obj[field] = before
                d = self.observe(f, (ID1,), code=3)
                self.assertIn('namespace_policy_sha256 mismatch', str(d['problems']))
                changed = d['claims'][0]['vm_inet']
                self.assertNotEqual(changed['table_sha256'], first['table_sha256'])
                if kind == 'rule':
                    self.assertNotEqual(changed['rules_sha256'], first['rules_sha256'])

    def test_active_claim_must_match_host_namespace_and_arp(self):
        f = LW6Fixture(self, ids=(ID1,))
        path = f.root / 'var/lib/agents-cloud/runtime/persistent-network' / (ID1 + '.active.json')
        claim = json.loads(path.read_text())
        for key, value in [('id', ID2), ('namespace', 'ac-persistent-' + ID2), ('slot', True),
                           ('host_policy_sha256', POLICY_DIGESTS[ID2][0])]:
            with self.subTest(key=key):
                write(path, json.dumps(dict(claim, **{key: value})))
                d = self.observe(f, (ID1,), code=3)
                self.assertIn('host_policy_sha256 mismatch' if key == 'host_policy_sha256' else 'active identity', str(d['problems']))
        write(path, json.dumps(claim))
        arp = f.fake / 'ns' / ('ac-persistent-' + ID1) / ('nft_arp_acpn_%s.json' % ID1[:12])
        write(arp, arp.read_text().replace('tap0', 'tap1'))
        self.assertIn('namespace_policy_sha256 mismatch', str(self.observe(f, (ID1,), code=3)['problems']))
        path.unlink()
        self.assertIn('active identity', str(self.observe(f, (ID1,), code=3)['problems']))

    def test_incomplete_or_ambiguous_nft_evidence_is_refused(self):
        f = LW6Fixture(self, ids=(ID1,))
        ns = f.fake / 'ns' / ('ac-persistent-' + ID1)
        path = ns / ('nft_inet_acpn_%s.json' % ID1[:12])
        original = path.read_text()
        for case in ('empty', 'wrong table', 'missing limiter', 'duplicate', 'negative', 'bool', 'missing anonymous', 'bad bytes'):
            with self.subTest(case=case):
                doc = json.loads(original)
                items = doc['nftables']
                counter = next(i for i in items if i.get('counter', {}).get('name') == 'conn_rate_drops')
                if case == 'empty':
                    items.clear()
                elif case == 'wrong table':
                    items[1]['table']['name'] = 'another'
                elif case == 'missing limiter':
                    items.remove(counter)
                elif case == 'duplicate':
                    items.append(counter)
                elif case == 'negative':
                    counter['counter']['packets'] = -1
                elif case == 'bool':
                    counter['counter']['packets'] = True
                elif case == 'missing anonymous':
                    items.pop()
                else:
                    del items[-1]['rule']['expr'][1]['counter']['bytes']
                write(path, json.dumps(doc))
                d = self.observe(f, (ID1,), code=3)
                self.assertEqual(d['observation'], 'refused')
                self.assertTrue(any('ac-persistent-%s inet' % ID1 in p for p in d['problems']['items']))

    def test_a_missing_namespace_or_table_is_refused_with_exit_3(self):
        f = LW6Fixture(self, ids=(ID1,))
        d = self.observe(f, (ID1, ID2), code=3)
        self.assertEqual(d['observation'], 'refused')
        self.assertFalse(d['claims'][1]['namespace_present'])
        self.assertTrue(any('ac-persistent-%s: namespace absent' % ID2 in p for p in d['problems']['items']))
        os.remove(str(f.fake / 'ns' / ('ac-persistent-' + ID1) / ('nft_arp_acpn_%s.json' % ID1[:12])))
        d = self.observe(f, (ID1,), code=3)
        self.assertIsNone(d['claims'][0]['vm_arp'])
        self.assertTrue(any(' arp: exit 1' in p for p in d['problems']['items']), d['problems'])

    def test_an_unreadable_profile_or_claim_is_refused(self):
        f = LW6Fixture(self, ids=(ID1,))
        write(f.root / 'etc/agents-cloud-services/smoke-profile.json', json.dumps({'workspace': 'relative/path'}))
        d = self.observe(f, (ID1,), code=3)
        self.assertIsNone(d['listing']['workspace'])
        self.assertIsNone(d['claims'][0]['claim'])

    def test_output_is_bounded(self):
        f = LW6Fixture(self, ids=(ID1,))
        ns = f.fake / 'ns' / ('ac-persistent-' + ID1)
        write(ns / 'ip_neigh_show.json', json.dumps([{'dst': '10.9.%d.%d' % (n // 250, n % 250), 'lladdr': 'x' * 400,
                                                       'state': ['STALE']} for n in range(3000)]))
        d = self.observe(f, (ID1,))
        n = d['claims'][0]['neigh_all_v4']
        self.assertEqual((n['count'], len(n['items']), n['truncated']), (3000, 64, True))
        self.assertTrue(all(len(e['lladdr']) <= 320 for e in n['items']))


# ---------------------------------------------------------------- LW7 ----------
OPA, OPB, OPC = 'a' * 32, 'b' * 32, 'c' * 32
RUN = 'lw7-20261127-t1'
MIB = 1 << 20
HELPER_UNIT = 'agents-cloud-helper.service'
RUNNING = {'MainPID': '4100', 'ExecMainPID': '4100', 'ExecMainCode': '0', 'ExecMainStatus': '0', 'ActiveState': 'active',
           'SubState': 'running', 'Result': 'success', 'NRestarts': '0', 'InvocationID': 'e' * 32, 'OOMPolicy': 'continue',
           'MemoryMax': 'infinity'}
KILLED = dict(RUNNING, MainPID='0', ExecMainCode='2', ExecMainStatus='9', ActiveState='activating', SubState='auto-restart',
              Result='oom-kill')
RESTARTED = dict(RUNNING, MainPID='4200', ExecMainPID='4200', NRestarts='1', InvocationID='f' * 32)

FAKE_SYSTEMCTL = r'''#!/usr/bin/python3
import json, os, sys
fake = os.environ['FAKE']
with open(os.path.join(fake, 'calls.log'), 'a') as f:
    f.write('systemctl ' + ' '.join(sys.argv[1:]) + '\n')
a = sys.argv[1:]
if a == ['--version']:
    print('systemd 257 (257.9-1~deb13u1)'); print('+PAM +AUDIT'); sys.exit(0)
if len(a) != 4 or a[0] != 'show' or a[1] != '-p':
    sys.exit(9)
p = os.path.join(fake, 'unit_' + a[3] + '.json')
state = json.load(open(p)) if os.path.exists(p) else {}
scenario = os.path.join(fake, 'restart.json')
if os.path.exists(scenario):
    with open(scenario) as stream:
        restart = json.load(stream)
    assert a[3] == restart['unit']
    group, removed = restart['group'], os.path.join(fake, 'removed')
    phase = restart.get('phase', 'running')
    if phase == 'running':
        restart['phase'] = 'kill'
    elif phase == 'kill':
        with open(os.path.join(group, 'memory.max')) as limit:
            assert limit.read().strip() != 'max'
        if restart['gone']:
            os.rename(group, removed)
        state = restart['killed']
        restart['phase'] = 'restart'
    else:
        if restart['gone']:
            os.rename(os.path.join(fake, 'replacement'), group)
        state = restart['restarted']
    if phase == 'restart':
        os.unlink(scenario)
    else:
        with open(scenario, 'w') as stream:
            json.dump(restart, stream)
for k in a[2].split(','):
    if k in state:
        print('%s=%s' % (k, state[k]))
'''

FAKE_JOURNALCTL = r'''#!/usr/bin/python3
import os, sys
fake = os.environ['FAKE']
with open(os.path.join(fake, 'calls.log'), 'a') as f:
    f.write('journalctl ' + ' '.join(sys.argv[1:]) + '\n')
a = sys.argv[1:]
name = 'journal_kernel.txt' if '-k' in a else 'journal_' + a[a.index('-u') + 1] + '.txt'
p = os.path.join(fake, name)
if os.path.exists(p):
    sys.stdout.write(open(p).read())
'''

FAKE_RUNUSER = r'''#!/usr/bin/python3
import os, sys
fake = os.environ['FAKE']
a = sys.argv[1:]
stdin = '' if '-c' in a else sys.stdin.read()
with open(os.path.join(fake, 'calls.log'), 'a') as f:
    f.write('runuser ' + ' '.join(a) + '\n')
if stdin:
    open(os.path.join(fake, 'sql.txt'), 'w').write(stdin)
if '-c' in a:
    sys.stdout.write(open(os.path.join(fake, 'dbs.txt')).read()); sys.exit(0)
p = os.path.join(fake, 'rows.txt')
if not os.path.exists(p):
    sys.stderr.write('ERROR: relation "machine_vmm_exits" does not exist\n'); sys.exit(3)
sys.stdout.write(open(p).read())
'''


class LW7Fixture(Fixture):
    def __init__(self, test, leaves=(OPA, OPB)):
        super().__init__(test)
        write(self.bin / 'systemctl', FAKE_SYSTEMCTL, 0o755)
        write(self.bin / 'journalctl', FAKE_JOURNALCTL, 0o755)
        write(self.bin / 'runuser', FAKE_RUNUSER, 0o755)
        self.slice = self.root / 'sys/fs/cgroup/system.slice'
        self.h = self.slice / 'agents-cloud-helper.service'
        self.group(self.slice, 'max', 900 * MIB, anon=800 * MIB)
        self.group(self.h, 'max', 700 * MIB, anon=600 * MIB)
        self.group(self.h / 'supervisor', 'max', 40 * MIB, anon=30 * MIB, procs='4100\n')
        self.group(self.h / 'smoke', 'max', 0, anon=0, procs='')
        self.group(self.h / 'persistent', 'max', 650 * MIB, anon=560 * MIB, procs='')
        for n, op in enumerate(leaves):
            self.group(self.h / 'persistent' / op, str(1152 * MIB), (300 + n) * MIB, anon=(280 + n) * MIB, procs='%d\n' % (5000 + n))
        write(self.root / 'proc/swaps', 'Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n')
        write(self.root / 'proc/vmstat', 'nr_free_pages 1\noom_kill 0\n')
        self.unit(HELPER_UNIT, RUNNING)
        self.unit('agents-cloud-node.service', {'MainPID': '4300', 'ActiveState': 'active', 'SubState': 'running', 'NRestarts': '0'})

    def group(self, d, limit, current, anon, procs='', swap='max'):
        write(d / 'memory.max', limit + '\n')
        write(d / 'memory.current', '%d\n' % current)
        write(d / 'memory.swap.max', swap + '\n')
        write(d / 'memory.events', 'low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\noom_group_kill 0\n')
        write(d / 'memory.stat', 'anon %d\nfile %d\nkernel 1\nshmem %d\n' % (anon, 12 * MIB, MIB))
        write(d / 'cgroup.procs', procs)

    def unit(self, name, state):
        tmp = self.fake / ('.unit_%s.tmp' % name)
        tmp.write_text(json.dumps(state))
        os.replace(str(tmp), str(self.fake / ('unit_%s.json' % name)))

    def tree(self):
        out = {}
        for p in sorted((self.root / 'sys').rglob('*')):
            if p.is_file():
                out[str(p.relative_to(self.root))] = p.read_text().strip()  # cgroupfs reads end in a newline either way
        return out

    def compose(self, name, values):
        t = super().compose(name, values)
        t = t.replace('KILL_WAIT_S, POLL_S = 30, 0.2', 'KILL_WAIT_S, POLL_S = 2, 0.02')
        t = t.replace('SUPERVISOR_POLL_S, RESTART_SEC, RESTART_WAIT_S = 0.1, 10, 60', 'SUPERVISOR_POLL_S, RESTART_SEC, RESTART_WAIT_S = 0.02, 10, 3')
        t = t.replace('while time.monotonic() - t0 < hold_s:', 'while time.monotonic() - t0 < hold_s / 30.0:')
        t = t.replace('            time.sleep(1)\n', '            time.sleep(0.05)\n')
        return t


def confirm(case, vm=OPA, run=RUN):
    return '--lab-confirm=%s:%s:%s' % (case, vm, run)


def values(case, mode='lower', vm=OPA, vms=(OPA, OPB), **extra):
    v = {'BOOT_ID': BOOT, 'RUN': RUN, 'CASE': case, 'MODE': mode, 'VM': vm, 'VMS': ','.join(vms), 'LAB_CONFIRM': confirm(case, vm)}
    v.update(extra)
    return v


class Watcher(threading.Thread):
    """Calls action() once when path's content changes from its start value."""

    def __init__(self, path, action):
        super().__init__(daemon=True)
        self.path, self.action, self.start_value, self.fired = Path(path), action, Path(path).read_text(), False
        self.stop = threading.Event()

    def run(self):
        while not self.stop.is_set():
            try:
                if self.path.read_text() != self.start_value:
                    self.fired = True
                    self.action()
                    return
            except OSError:
                pass
            time.sleep(0.005)


SETPRIV = '/usr/bin/setpriv'


def mode_bits_bind(test):
    """Returns the argv prefix under which a 0444 file refuses the payload's write.

    The non-root run needs none. Root bypasses file mode bits through
    CAP_DAC_OVERRIDE, so a chmod 0444 fault would be no fault at all (the
    labci runner runs these tests as root in a container). There the payload
    runs under setpriv without CAP_DAC_OVERRIDE, in the bounding and the
    inheritable sets, so the fixture's root-owned 0444 file refuses its write
    with EACCES exactly as for a non-root owner. A probe shows that the drop
    takes effect; if it cannot, the test skips with the reason.
    """
    if os.geteuid() != 0:
        return ()
    if not os.access(SETPRIV, os.X_OK):
        test.skipTest('running as root, and %s is missing: a 0444 file cannot refuse a root write' % SETPRIV)
    prefix = (SETPRIV, '--inh-caps=-dac_override', '--bounding-set=-dac_override', '--')
    d = tempfile.mkdtemp(prefix='lwp-probe-')
    test.addCleanup(shutil.rmtree, d, True)
    probe = os.path.join(d, 'ro')
    write(Path(probe), 'x\n', 0o444)
    r = subprocess.run(list(prefix) + [BASH, '-c', 'echo y > "$1"', 'probe', probe], capture_output=True, text=True)
    if r.returncode == 0 or 'Permission denied' not in r.stderr:
        test.skipTest('running as root, and dropping CAP_DAC_OVERRIDE did not make a 0444 file refuse a write: rc %d %s'
                      % (r.returncode, r.stderr.strip()))
    return prefix


class LW7MemoryMax(unittest.TestCase):
    def go(self, f, vals, watcher=None, code=0, prefix=()):
        if watcher:
            watcher.start()
        try:
            r = f.run('lw7-memory-max.sh', vals, prefix=prefix)
        finally:
            if watcher:
                watcher.stop.set()
        lines = r.stdout.splitlines()
        self.assertEqual(r.returncode, code, r.stdout + r.stderr)
        if r.stdout.startswith('refused:'):
            return {'shell_refused': r.stdout.strip()}
        self.assertEqual(len(lines), 1, r.stdout + r.stderr)
        return json.loads(lines[0])

    def state(self, f):
        d = f.root / 'run/agents-cloud-lab/lw7' / RUN
        return sorted(p.name for p in d.iterdir()) if d.exists() else []

    def test_text_one_write_function_and_fixed_paths(self):
        body = python_body('lw7-memory-max.sh')
        compile(body, 'lw7-memory-max', 'exec')
        self.assertEqual(subprocess.run([BASH, '-n', str(DIR / 'lw7-memory-max.sh')]).returncode, 0)
        self.assertEqual(body.count('os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW)'), 1)  # write_limit only (no O_CREAT)
        self.assertEqual(body.count('os.O_CREAT | os.O_EXCL'), 1)        # the state records only
        self.assertEqual(len(re.findall(r'\bwrite_limit\(', body)), 3)    # def, the lowering, restore, nothing else
        self.assertIn("if path != FILE", body)
        for word in ('swapoff', 'set-property', 'daemon-reload', "'restart'", "'stop'", 'memory.swap.max\', \'w',
                     'shutil', 'rmtree', 'os.remove', 'os.unlink', 'os.rmdir', 'kill('):
            self.assertNotIn(word, body)
        self.assertIn('LW7 lab fault injection', body)

    def test_shell_refusals_write_nothing(self):
        f = LW7Fixture(self)
        before = f.tree()
        good = values('leaf')
        cases = [dict(good, BOOT_ID=BOOT.upper()), dict(good, BOOT_ID='d' * 36), dict(good, RUN='lw6-20261127-x'),
                 dict(good, RUN='lw7-20261127-'), dict(good, RUN='lw7-20261127-ABC'), dict(good, CASE='slice'),
                 dict(good, MODE='lowerx'), dict(good, VM=OPA[:-1]), dict(good, VMS=''), dict(good, VMS=','.join([OPA] * 5)),
                 dict(good, LAB_CONFIRM='--lab-confirm'), dict(good, LAB_CONFIRM=confirm('persistent')),
                 dict(good, LAB_CONFIRM=confirm('leaf', vm=OPB)), dict(good, LAB_CONFIRM=confirm('leaf', run='lw7-20261127-t2')),
                 dict(good, LAB_CONFIRM=confirm('leaf') + ' '), dict(good, VALUE=str(64 * MIB)),
                 dict(values('helper'), HOLD_S='60'), dict(values('helper'), VALUE='4096'),
                 dict(values('helper'), VALUE='4096', HOLD_S='29'), dict(values('helper'), VALUE='4096', HOLD_S='301'),
                 dict(values('helper', mode='restore'), VALUE='4096', HOLD_S='60')]
        for k in good:
            cases.append({x: y for x, y in good.items() if x != k})
        for vals in cases:
            r = f.run('lw7-memory-max.sh', vals)
            self.assertEqual(r.returncode, 2, vals)
            self.assertTrue(r.stdout.startswith('refused: '), (vals, r.stdout))
        write(f.root / 'proc/sys/kernel/random/boot_id', BOOT.replace('d', 'e', 1) + '\n')
        r = f.run('lw7-memory-max.sh', good)
        self.assertIn('not the boot BOOT_ID names', r.stdout)
        self.assertEqual(f.tree(), before)
        self.assertEqual(self.state(f), [])
        self.assertEqual(f.calls(), [])
        self.assertIn('refused:', plain('lw7-memory-max.sh', good).stdout)  # this Mac is not lab02

    def test_leaf_lowering_kill_and_automatic_restore(self):
        f = LW7Fixture(self)
        leaf = f.h / 'persistent' / OPA
        before = f.tree()
        w = Watcher(leaf / 'memory.max', lambda: write(leaf / 'memory.events', 'low 0\nhigh 0\nmax 9\noom 1\noom_kill 1\noom_group_kill 0\n'))
        d = self.go(f, values('leaf'), w)
        self.assertTrue(w.fired)
        self.assertEqual(d['verdict'], 'restored')
        self.assertEqual(d['file'], str(leaf / 'memory.max'))
        self.assertEqual((d['before'], d['anon']), (str(1152 * MIB), 280 * MIB))
        self.assertEqual(d['target'], str(216 * MIB))
        self.assertEqual([x['value'] for x in d['writes']], [str(216 * MIB), str(1152 * MIB)])
        self.assertEqual(d['lowered_readback'], str(216 * MIB))
        self.assertTrue(d['kill_observed'])
        self.assertEqual(d['events_after']['oom_kill'], 1)
        self.assertEqual((d['restore'], d['restored_readback']), ('verified', str(1152 * MIB)))
        self.assertEqual(d['outcome'], 'killed')
        self.assertIn('lab fault injection', d['injected_fault'])
        after = f.tree()
        changed = sorted(k for k in after if after[k] != before[k])
        self.assertEqual(changed, ['sys/fs/cgroup/system.slice/agents-cloud-helper.service/persistent/%s/memory.events' % OPA])
        self.assertEqual(self.state(f), ['leaf.lower.json', 'leaf.result.json'])
        rec = json.loads((f.root / 'run/agents-cloud-lab/lw7' / RUN / 'leaf.lower.json').read_text())
        self.assertEqual((rec['before'], rec['vm'], rec['file']), (str(1152 * MIB), OPA, str(leaf / 'memory.max')))
        self.assertEqual(stat.S_IMODE((f.root / 'run/agents-cloud-lab/lw7' / RUN / 'leaf.lower.json').stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE((f.root / 'run/agents-cloud-lab/lw7' / RUN).stat().st_mode), 0o700)
        self.assertTrue(all(c.startswith('systemctl show -p ') for c in f.calls()), f.calls())

    def test_leaf_without_a_kill_is_restored_after_the_window_and_never_lowered_twice(self):
        f = LW7Fixture(self)
        d = self.go(f, values('leaf'))
        self.assertEqual((d['kill_observed'], d['outcome'], d['restore']), (False, 'not_killed_within_2s', 'verified'))
        self.assertEqual((f.h / 'persistent' / OPA / 'memory.max').read_text().strip(), str(1152 * MIB))
        before = f.tree()
        d = self.go(f, values('leaf'), code=2)
        self.assertIn('already recorded', d['refused'])
        self.assertNotIn('writes', d)
        self.assertEqual(f.tree(), before)

    def test_swap_gate(self):
        f = LW7Fixture(self)
        write(f.root / 'proc/swaps', 'Filename\tType\tSize\tUsed\tPriority\n/dev/vda3 partition 4194300 0 -2\n')
        before = f.tree()
        d = self.go(f, values('leaf'), code=2)
        self.assertIn('not_reached_swap_available', d['refused'])
        d = self.go(f, values('persistent'), code=2)
        self.assertIn('not_reached_swap_available', d['refused'])
        self.assertEqual(f.tree(), before)
        self.assertEqual(self.state(f), [])
        write(f.h / 'persistent' / OPA / 'memory.swap.max', '0\n')
        d = self.go(f, values('leaf'))
        self.assertEqual(d['swap'], {'devices': 1, 'swap_max_chain': ['max', 'max', 'max', '0']})
        self.assertEqual(d['verdict'], 'restored')

    def test_precheck_refusals_write_nothing(self):
        def check(f, vals, why):
            before = f.tree()
            d = self.go(f, vals, code=2)
            self.assertIn(why, d['refused'])
            self.assertEqual(f.tree(), before)
            self.assertEqual(self.state(f), [])
        f = LW7Fixture(self)
        check(f, values('leaf', vms=(OPA,)), 'not VMS')
        check(f, values('leaf', vms=(OPA, OPB, OPC)), 'not VMS')
        check(f, values('leaf', vm=OPC, vms=(OPA, OPB)), 'VM must be one of VMS')
        check(f, values('leaf', vms=(OPA, OPA)), 'VM must be one of VMS')
        write(f.h / 'persistent' / OPB / 'cgroup.procs', '')
        check(f, values('leaf'), 'holds no process')
        write(f.h / 'persistent' / OPB / 'cgroup.procs', '5001\n')
        f.unit(HELPER_UNIT, dict(RUNNING, ActiveState='activating', SubState='auto-restart'))
        check(f, values('leaf'), 'not active/running')
        f.unit(HELPER_UNIT, RUNNING)
        write(f.h / 'persistent' / OPA / 'memory.stat', 'anon %d\nfile 1\n' % (64 * MIB))
        check(f, values('leaf'), 'not below')
        write(f.h / 'persistent' / OPA / 'memory.stat', 'anon %d\n' % (2000 * MIB))
        check(f, values('leaf'), 'not below')
        write(f.h / 'persistent' / OPA / 'memory.stat', 'file 1\n')
        check(f, values('leaf'), 'pre-check read failed')
        write(f.h / 'persistent' / OPA / 'memory.stat', 'anon %d\n' % (280 * MIB))
        write(f.h / 'persistent' / OPA / 'memory.max', 'garbage\n')
        check(f, values('leaf'), 'pre-check read failed')
        write(f.h / 'supervisor' / 'cgroup.procs', '4100\n4101\n')
        check(f, values('supervisor'), 'exactly the helper MainPID')
        check(f, values('helper', VALUE=str(600 * MIB), HOLD_S='30'), 'at least memory.current + 64 MiB')
        check(f, values('helper', VALUE=str(732 * MIB), HOLD_S='30'), 'at least memory.current + 64 MiB')  # above current, inside the margin
        check(f, values('helper', VALUE=str(764 * MIB + 1), HOLD_S='30'), 'multiple of 4096')

    def test_persistent_case_writes_only_the_persistent_file(self):
        f = LW7Fixture(self)
        p = f.h / 'persistent'
        before = f.tree()
        w = Watcher(p / 'memory.max', lambda: (write(p / 'memory.events', 'oom 1\noom_kill 1\n'),
                                               write(p / OPA / 'memory.events', 'oom 0\noom_kill 1\n')))
        d = self.go(f, values('persistent'), w)
        self.assertEqual((d['file'], d['before'], d['target']), (str(p / 'memory.max'), 'max', str(496 * MIB)))
        self.assertEqual([x['value'] for x in d['writes']], [str(496 * MIB), 'max'])
        self.assertEqual((d['outcome'], d['restore']), ('killed', 'verified'))
        after = f.tree()
        self.assertEqual(sorted(k for k in after if after[k] != before[k]),
                         sorted('sys/fs/cgroup/system.slice/agents-cloud-helper.service/persistent/%smemory.events' % s
                                for s in ('', OPA + '/')))

    def test_helper_fence_hold_and_restore(self):
        f = LW7Fixture(self)
        w = Watcher(f.h / 'memory.max', lambda: (f.h / 'persistent' / OPC).mkdir())
        d = self.go(f, values('helper', vm=OPB, VALUE=str(764 * MIB), HOLD_S='30'), w)
        self.assertEqual((d['before'], d['target'], d['current']), ('max', str(764 * MIB), 700 * MIB))
        self.assertEqual([x['value'] for x in d['writes']], [str(764 * MIB), 'max'])
        self.assertEqual((d['outcome'], d['kill_observed'], d['new_leaves']), ('held', False, [OPC]))
        self.assertGreaterEqual(d['held_s'], 0.9)
        self.assertEqual((f.h / 'memory.max').read_text().strip(), 'max')

    def test_helper_hold_stops_early_on_an_oom_kill(self):
        f = LW7Fixture(self)
        w = Watcher(f.h / 'memory.max', lambda: write(f.h / 'memory.events', 'oom 1\noom_kill 1\n'))
        d = self.go(f, values('helper', VALUE=str(764 * MIB), HOLD_S='300'), w)
        self.assertEqual((d['outcome'], d['restore']), ('oom_kill_during_hold_STOP', 'verified'))
        self.assertLess(d['held_s'], 5)

    def kill_and_restart(self, f, gone=False):
        # The first show sees a running unit. Only after the payload has
        # read back the lowered limit can show report a kill. The next
        # show follows restore, so restart cannot race that observation.
        if gone:
            f.group(f.fake / 'replacement', 'max', 20 * MIB, anon=10 * MIB, procs='4200\n')
        write(f.fake / 'restart.json', json.dumps(dict(unit=HELPER_UNIT, group=str(f.h / 'supervisor'),
                                                       gone=gone, killed=KILLED, restarted=RESTARTED)))
        return self.go(f, values('supervisor'))

    def test_supervisor_restore_inside_restart_sec_then_restart(self):
        f = LW7Fixture(self)
        d = self.kill_and_restart(f)
        self.assertEqual((d['before'], d['target'], d['supervisor_procs']), ('max', str(36 * MIB), [4100]))
        self.assertTrue(d['kill_proof'])
        self.assertEqual(d['unit_at_proof']['ExecMainStatus'], '9')
        self.assertTrue(d['restore_within_restart_sec'])
        self.assertLess(d['restore_after_proof_s'], 1)
        self.assertEqual((d['restore'], d['after_restart_value'], d['outcome']), ('verified', 'max', 'killed_and_restarted'))
        self.assertEqual(d['unit_after']['MainPID'], '4200')
        self.assertEqual(d['verdict'], 'restored')

    def test_supervisor_cgroup_gone_and_recreated(self):
        f = LW7Fixture(self)
        d = self.kill_and_restart(f, gone=True)
        self.assertEqual((d['restore'], d['after_restart_value'], d['verdict']), ('not_needed_cgroup_gone', 'max', 'restored'))
        self.assertEqual(len(d['writes']), 1)

    def test_supervisor_still_lowered_after_restart_is_a_stop(self):
        f = LW7Fixture(self)
        sup = f.h / 'supervisor'
        def act():
            f.unit(HELPER_UNIT, KILLED)
            def later():
                time.sleep(0.3)
                write(sup / 'memory.max', '%d\n' % (36 * MIB))  # something lowered it again
                f.unit(HELPER_UNIT, RESTARTED)
            threading.Thread(target=later, daemon=True).start()
        d = self.go(f, values('supervisor'), Watcher(sup / 'memory.max', act), code=4)
        self.assertEqual((d['after_restart_value'], d['verdict']), (str(36 * MIB), 'restore_FAILED'))

    def test_supervisor_without_a_kill_proof_is_restored(self):
        f = LW7Fixture(self)
        d = self.go(f, values('supervisor'))
        self.assertEqual((d['kill_proof'], d['outcome'], d['restore']), (False, 'no_kill_proof_within_2s', 'verified'))
        self.assertEqual((f.h / 'supervisor' / 'memory.max').read_text().strip(), 'max')

    def test_a_failed_lowering_or_restore_exits_4(self):
        prefix = mode_bits_bind(self)  # as root, a 0444 file refuses only without CAP_DAC_OVERRIDE
        f = LW7Fixture(self)
        os.chmod(str(f.h / 'persistent' / OPA / 'memory.max'), 0o444)
        d = self.go(f, values('leaf'), code=4, prefix=prefix)
        self.assertEqual(d['verdict'], 'lower_FAILED')
        self.assertTrue(d['lower'].startswith('write_failed'))
        f = LW7Fixture(self)
        leaf = f.h / 'persistent' / OPA / 'memory.max'
        d = self.go(f, values('leaf'), Watcher(leaf, lambda: os.chmod(str(leaf), 0o444)), code=4, prefix=prefix)
        self.assertEqual((d['verdict'], d['restore']), ('restore_FAILED', 'write_failed PermissionError'))
        self.assertEqual(self.state(f), ['leaf.lower.json', 'leaf.result.json'])

    def test_an_unexpected_window_error_restores_and_exits_4(self):
        # A non-numeric oom_kill during the window (with the loop's own ValueError guard removed) is an
        # unexpected error: the payload must still restore and report, never leave the leaf lowered.
        self.assertIn("finish(4, 'window_FAILED')", python_body('lw7-memory-max.sh'))
        f2 = LW7Fixture(self)
        def corrupt():
            os.remove(str(f2.h / 'persistent' / OPA / 'memory.events'))
            write(f2.h / 'persistent' / OPA / 'memory.events', 'oom_kill notanumber\n')
        c = f2.compose('lw7-memory-max.sh', values('leaf')).replace(
            "            except (OSError, ValueError):\n                break\n", "            except OSError:\n                break\n", 1)
        w = Watcher(f2.h / 'persistent' / OPA / 'memory.max', corrupt)
        w.start()
        try:
            r = subprocess.run([BASH, '-c', c], capture_output=True, text=True, timeout=60, env=f2.env)
        finally:
            w.stop.set()
        d = json.loads(r.stdout)
        self.assertEqual((r.returncode, d['verdict'], d['restore']), (4, 'window_FAILED', 'verified'))
        self.assertEqual(d['outcome'], 'window_error ValueError')
        self.assertEqual((f2.h / 'persistent' / OPA / 'memory.max').read_text().strip(), str(1152 * MIB))

    def test_a_signal_in_the_window_restores_reports_and_exits_4(self):
        # SIGTERM (a runner timeout) or SIGHUP/SIGINT during the hold must not leave the lowered value behind.
        body = python_body('lw7-memory-max.sh')
        self.assertIn('signal.signal(s, on_signal)', body)
        self.assertIn('signal.signal(s, signal.SIG_IGN)', body)  # the once-only restore path is never cut short
        for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
            f = LW7Fixture(self)
            proc = subprocess.Popen([BASH, '-c', f.compose('lw7-memory-max.sh', values('helper', VALUE=str(764 * MIB), HOLD_S='300'))],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=f.env)
            def term(sig=sig, proc=proc):
                child = subprocess.run(['pgrep', '-P', str(proc.pid)], capture_output=True, text=True).stdout.split()
                os.kill(int(child[0]), sig)
            w = Watcher(f.h / 'memory.max', term)
            w.start()
            try:
                out, err = proc.communicate(timeout=60)
            finally:
                w.stop.set()
            self.assertTrue(w.fired)
            d = json.loads(out)
            self.assertEqual((proc.returncode, d['verdict'], d['restore']), (4, 'window_FAILED', 'verified'), err)
            self.assertEqual((d['outcome'], d['signal']), ('interrupted ' + sig.name, sig.name))
            self.assertEqual([x['value'] for x in d['writes']], [str(764 * MIB), 'max'])
            self.assertLess(d.get('held_s', 0), 5)
            self.assertEqual((f.h / 'memory.max').read_text().strip(), 'max')
            self.assertEqual(self.state(f), ['helper.lower.json', 'helper.result.json'])

    def test_a_signal_during_the_restore_is_deferred_not_lost(self):
        f = LW7Fixture(self)
        c = f.compose('lw7-memory-max.sh', values('leaf'))
        a = '        ok = restore_once(before)\n'
        self.assertEqual(c.count(a), 1)
        c = c.replace(a, '        os.kill(os.getpid(), signal.SIGTERM)\n' + a)
        r = subprocess.run([BASH, '-c', c], capture_output=True, text=True, timeout=60, env=f.env)
        d = json.loads(r.stdout)
        self.assertEqual((r.returncode, d['verdict'], d['restore'], d['signal']), (4, 'window_FAILED', 'verified', 'SIGTERM'), r.stderr)
        self.assertEqual(d['outcome'], 'interrupted SIGTERM')
        self.assertEqual((f.h / 'persistent' / OPA / 'memory.max').read_text().strip(), str(1152 * MIB))

    def test_a_process_under_smoke_is_refused(self):
        f = LW7Fixture(self)
        write(f.h / 'smoke' / ('s' + OPC[1:]) / 'cgroup.procs', '')
        write(f.h / 'smoke' / ('s' + OPC[1:]) / 'inner' / 'cgroup.procs', '6100\n')
        before = f.tree()
        for case in ('leaf', 'persistent', 'supervisor'):
            d = self.go(f, values(case), code=2)
            self.assertIn('a process runs under smoke/', d['refused'])
        self.assertEqual((f.tree(), self.state(f)), (before, []))
        write(f.h / 'smoke' / ('s' + OPC[1:]) / 'inner' / 'cgroup.procs', '')
        d = self.go(f, values('supervisor'))
        self.assertEqual(d['verdict'], 'restored')

    def test_restore_path(self):
        f = LW7Fixture(self)
        leaf = f.h / 'persistent' / OPA / 'memory.max'
        d = self.go(f, values('leaf', mode='restore'), code=2)
        self.assertIn('no lowering of this CASE recorded', d['refused'])
        # An interrupted lowering: the record exists and the file still holds the lowered value.
        st = f.root / 'run/agents-cloud-lab/lw7' / RUN
        st.mkdir(parents=True)
        write(st / 'leaf.lower.json', json.dumps({'run': RUN, 'case': 'leaf', 'vm': OPA, 'file': str(leaf), 'before': str(1152 * MIB)}))
        write(leaf, '%d\n' % (216 * MIB))
        d = self.go(f, values('leaf', mode='restore', vm=OPB), code=2)
        self.assertIn('another VM', d['refused'])
        self.assertEqual(leaf.read_text().strip(), str(216 * MIB))
        d = self.go(f, values('leaf', mode='restore'))
        self.assertEqual((d['current'], d['restore'], d['restored_readback']), (str(216 * MIB), 'verified', str(1152 * MIB)))
        self.assertEqual(leaf.read_text().strip(), str(1152 * MIB))
        d = self.go(f, values('leaf', mode='restore'), code=2)
        self.assertIn('already ran', d['refused'])
        # A restore when the leaf is gone (the VM was stopped) writes nothing.
        write(st / 'persistent.lower.json', json.dumps({'run': RUN, 'case': 'persistent', 'vm': OPA,
                                                         'file': str(f.h / 'persistent/memory.max'), 'before': 'max'}))
        d = self.go(f, values('persistent', mode='restore'))
        self.assertEqual((d['restore'], 'writes' in d), ('verified', False))


LEAF_EVENT = json.dumps({'version': 1, 'event': 'persistent_vmm_exit', 'operation_id': OPA, 'class': 'oom_killed_own_limit',
                         'memory_events_read': True, 'oom': 1, 'oom_kill': 1, 'oom_group_kill': 0})


class LW7Observe(unittest.TestCase):
    def observe(self, f, ops=(OPA, OPB), start=None, code=0):
        start = start or time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(time.time() - 60))
        r = f.run('lw7-observe.sh', {'OPS': ','.join(ops), 'CASE_START': start})
        self.assertEqual(r.returncode, code, r.stdout + r.stderr)
        if code == 2:
            return r.stdout
        return json.loads(r.stdout)

    def test_refusals(self):
        f = LW7Fixture(self)
        now = time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime())
        for ops, start in (('', now), (OPA.upper(), now), (','.join([OPA] * 5), now), (OPA, ''), (OPA, now.replace(' ', 'T')),
                           (OPA, now + 'Z'), (OPA, "%s'; id" % now)):
            r = f.run('lw7-observe.sh', {'OPS': ops, 'CASE_START': start})
            self.assertEqual(r.returncode, 2, (ops, start, r.stdout))
            self.assertTrue(r.stdout.startswith('refused: '))
        self.assertIn('twice', self.observe(f, (OPA, OPA), code=2))
        self.assertIn('0..86400', self.observe(f, start='2026-01-01 00:00:00', code=2))
        self.assertIn('0..86400', self.observe(f, start=time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(time.time() + 3600)), code=2))
        self.assertFalse(any(not c.startswith('systemctl') for c in f.calls()) and f.calls())

    def test_read_set_targets_swap_and_journals(self):
        f = LW7Fixture(self)
        write(f.fake / ('journal_%s.txt' % HELPER_UNIT), 'noise\n%s\n%s\n' % (LEAF_EVENT, LEAF_EVENT.replace('oom_killed_own_limit', 'evil')))
        write(f.fake / 'journal_agents-cloud-node.service.txt',
              '{"time":"x","level":"INFO","msg":"persistent_vmm_exit_observed","operation_id":"%s","machine_id":"m","class":"oom_killed_own_limit"}\n'
              'time=x level=INFO msg=persistent_vmm_exit_report operation_id=%s class=oom_killed_own_limit outcome=recorded\n'
              'time=x level=INFO msg=persistent_vmm_exit_report operation_id=%s class=oom_killed_ancestor outcome=retry status=503\n' % (OPA, OPA, OPB))
        write(f.fake / 'journal_kernel.txt', 'kernel: Memory cgroup out of memory: Killed process 5000 (firecracker)\nkernel: other\n')
        before = f.tree()
        d = self.observe(f)
        self.assertEqual(d['observation'], 'complete', d['problems'])
        self.assertEqual(f.tree(), before)
        leaf = d['cgroups']['leaf ' + OPA]
        self.assertEqual((leaf['memory.max'], leaf['memory.current'], leaf['procs']), (str(1152 * MIB), str(300 * MIB), 1))
        self.assertEqual(leaf['memory.stat'], {'anon': 280 * MIB, 'file': 12 * MIB, 'shmem': MIB})
        self.assertEqual(leaf['memory.events']['oom_kill'], 0)
        self.assertIsNone(leaf['memory.peak'])
        self.assertEqual(d['cgroups']['persistent']['memory.max'], 'max')
        self.assertEqual(d['persistent_leaves']['items'], [OPA, OPB])
        self.assertEqual(d['targets'], {'persistent': 496 * MIB, OPA: 216 * MIB, OPB: 217 * MIB})
        self.assertEqual(d['swap']['leaves'][OPA]['verdict'], 'kill_reachable')
        self.assertEqual(d['units']['helper']['OOMPolicy'], 'continue')
        self.assertEqual(d['systemd_version'], 'systemd 257 (257.9-1~deb13u1)')
        self.assertEqual(d['vmstat_oom_kill'], 0)
        ev = d['journal']['helper_persistent_vmm_exit']['items']
        self.assertEqual([(e['operation_id'], e['class'], e['oom'], e['oom_kill']) for e in ev],
                         [(OPA, 'oom_killed_own_limit', 1, 1), (OPA, '<unlisted>', 1, 1)])
        node = d['journal']['node_vmm_exit']['items']
        self.assertEqual([(e['event'], e['operation_id'], e['class'], e.get('outcome'), e.get('status')) for e in node],
                         [('persistent_vmm_exit_observed', OPA, 'oom_killed_own_limit', None, None),
                          ('persistent_vmm_exit_report', OPA, 'oom_killed_own_limit', 'recorded', None),
                          ('persistent_vmm_exit_report', OPB, 'oom_killed_ancestor', 'retry', 503)])
        self.assertEqual(d['journal']['kernel_oom']['count'], 1)
        for c in f.calls():
            self.assertRegex(c, r'^(systemctl (show -p \S+ agents-cloud-(helper|node)\.service|--version)|journalctl (-u \S+ -o cat|-k -o short-iso) --no-pager --since \S+ \S+ UTC)$')

    def test_swap_verdicts_and_a_missing_leaf(self):
        f = LW7Fixture(self)
        write(f.root / 'proc/swaps', 'Filename\tType\tSize\tUsed\tPriority\n/swapfile file 1048572 0 -2\n')
        write(f.h / 'persistent' / OPB / 'memory.swap.max', '0\n')
        write(f.h / 'persistent' / OPA / 'memory.peak', '%d\n' % (310 * MIB))
        d = self.observe(f)
        self.assertEqual(d['swap']['devices']['items'][0]['name'], '/swapfile')
        self.assertEqual(d['swap']['leaves'][OPA]['verdict'], 'not_reached_swap_available')
        self.assertEqual(d['swap']['leaves'][OPB]['verdict'], 'kill_reachable')
        self.assertEqual(d['cgroups']['leaf ' + OPA]['memory.peak'], str(310 * MIB))
        write(f.h / 'persistent' / 'memory.swap.max', '0\n')
        self.assertEqual(self.observe(f)['swap']['leaves'][OPA]['verdict'], 'kill_reachable')
        d = self.observe(f, (OPA, OPC), code=3)
        self.assertEqual(d['observation'], 'refused')
        self.assertFalse(d['cgroups']['leaf ' + OPC]['present'])
        self.assertEqual(d['swap']['leaves'][OPC]['verdict'], 'unknown')


class LW7CP(unittest.TestCase):
    M1, M2 = '3' * 32, '4' * 32

    def test_refusals(self):
        f = LW7Fixture(self)
        for vals in ({'MACHINES': ''}, {'MACHINES': self.M1 + ','}, {'MACHINES': self.M1, 'DB': 'ac_m5_' + 'a' * 12},
                     {'MACHINES': self.M1, 'DB': 'ac_rn_x'}):
            r = f.run('lw7-cp-vmm-exit.sh', vals)
            self.assertEqual(r.returncode, 2, vals)
        write(f.fake / 'dbs.txt', 'ac_rn_%s\nac_rn_%s\n' % ('a' * 12, 'b' * 12))
        r = f.run('lw7-cp-vmm-exit.sh', {'MACHINES': self.M1})
        self.assertIn('expected exactly one ac_rn_ database', r.stdout)
        r = f.run('lw7-cp-vmm-exit.sh', {'MACHINES': self.M1, 'DB': 'ac_rn_' + 'c' * 12})
        self.assertIn('not found', r.stdout)

    def test_read_only_query_and_json(self):
        f = LW7Fixture(self)
        write(f.fake / 'dbs.txt', 'ac_rn_%s\n' % ('a' * 12))
        row = {'now': '2026-11-27T12:00:00Z', 'machines': [{'id': self.M1, 'observed_state': 'running', 'reservation': {'vcpus': 1},
                                                            'vmm_exits': [{'operation_id': OPA, 'class': 'oom_killed_own_limit'}] * 20}]}
        write(f.fake / 'rows.txt', json.dumps(row) + '\n')
        r = f.run('lw7-cp-vmm-exit.sh', {'MACHINES': '%s,%s' % (self.M1, self.M2)})
        self.assertEqual(r.returncode, 3, r.stdout)
        d = json.loads(r.stdout)
        self.assertEqual(d['problems'], ['machines not found: ' + self.M2])
        self.assertEqual((d['machines'][0]['vmm_exits_count'], len(d['machines'][0]['vmm_exits'])), (20, 16))
        sql = (f.fake / 'sql.txt').read_text()
        self.assertIn('REPEATABLE READ READ ONLY', sql)
        self.assertIn("ANY(:'machines'::text[])", sql)
        for word in ('INSERT', 'UPDATE ', 'DELETE', 'ALTER', 'DROP', 'TRUNCATE', self.M1):
            self.assertNotIn(word, sql)
        self.assertIn('machines={%s,%s}' % (self.M1, self.M2), f.calls()[-1])
        r = f.run('lw7-cp-vmm-exit.sh', {'MACHINES': self.M1})
        self.assertEqual((r.returncode, json.loads(r.stdout)['observation']), (0, 'complete'))
        os.remove(str(f.fake / 'rows.txt'))
        r = f.run('lw7-cp-vmm-exit.sh', {'MACHINES': self.M1})
        self.assertEqual(r.returncode, 3)
        self.assertIn('machine_vmm_exits', json.loads(r.stdout)['psql_tail'])


class LW7GuestFill(unittest.TestCase):
    def fill(self, *args):
        return subprocess.run([PY, '-I', str(DIR / 'lw7_guest_fill.py')] + list(args), capture_output=True, text=True)

    def test_bounds_and_job(self):
        for a in (('fill', '--fill-mib', '63', '--memory-mib', '1024'), ('fill', '--fill-mib', '922', '--memory-mib', '1024'),
                  ('fill', '--fill-mib', '100', '--memory-mib', '63')):
            r = self.fill(*a)
            self.assertEqual((r.returncode, r.stdout), (2, ''), a)
        r = self.fill('fill', '--fill-mib', '819', '--memory-mib', '1024')
        self.assertEqual(r.returncode, 0, r.stderr)
        job = json.loads(r.stdout)
        self.assertEqual(sorted(job), ['argv', 'cwd', 'env', 'max_runtime_ms', 'tail_bytes'])
        self.assertEqual(job['argv'][:3], ['/bin/busybox', 'sh', '-c'])
        s = job['argv'][3]
        self.assertIn('mount -t tmpfs -o size=819m lw7 /run/lw7', s)
        self.assertIn('dd if=/dev/urandom of=/run/lw7/fill bs=1M count=819', s)
        self.assertLess(s.index('already mounted'), s.index('mount -t'))
        self.assertNotIn('/dev/shm', s)
        rel = json.loads(self.fill('release').stdout)
        self.assertIn('umount /run/lw7', rel['argv'][3])


if __name__ == '__main__':
    unittest.main()
