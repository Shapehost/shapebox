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


def nft_table(family, table, counters, anon=()):
    items = [{'metainfo': {'version': '1.0.6', 'json_schema_version': 1}},
             {'table': {'family': family, 'name': table, 'handle': 3}},
             {'chain': {'family': family, 'table': table, 'name': 'ingress_guard', 'handle': 1, 'type': 'filter',
                        'hook': 'prerouting', 'prio': -300, 'policy': 'accept'}}]
    for i, (name, packets) in enumerate(sorted(counters.items())):
        items.append({'counter': {'family': family, 'name': name, 'table': table, 'handle': 10 + i, 'packets': packets,
                                  'bytes': packets * 60}})
        items.append({'rule': {'family': family, 'table': table, 'chain': 'ingress_guard', 'handle': 40 + i,
                               'expr': [{'match': {'op': '==', 'left': {'meta': {'key': 'iifname'}}, 'right': 'tap0'}},
                                        {'counter': name}, {'drop': None}]}})
    for i, (what, packets) in enumerate(anon):
        items.append({'rule': {'family': family, 'table': table, 'chain': 'ingress_guard', 'handle': 80 + i,
                               'expr': [{'match': {'op': '!=', 'left': {'payload': {'protocol': 'ip', 'field': what}}, 'right': 5}},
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

    def run(self, name, values, extra_env=None, timeout=60):
        env = dict(self.env, **(extra_env or {}))
        return subprocess.run([BASH, '-c', self.compose(name, values)], capture_output=True, text=True, timeout=timeout, env=env)

    def calls(self):
        p = self.fake / 'calls.log'
        return p.read_text().splitlines() if p.exists() else []


def plain(name, values, env=None):
    header = ''.join('%s=%s\n' % (k, shlex.quote(v)) for k, v in values.items())
    e = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': tempfile.gettempdir(), 'LC_ALL': 'C'}
    e.update(env or {})
    return subprocess.run([BASH, '-c', header + text(name)], capture_output=True, text=True, timeout=30, env=e)


# ---------------------------------------------------------------- LW6 ----------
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
                 'namespace_policy_sha256': 'c' * 64, 'host_policy_sha256': 'd' * 64, 'tap_mac': '06:00:fc:00:%02x:01' % slot}))
            write(ws / 'persistent-network' / (i + '.intent.json'), '{}')
            write(ns / ('nft_inet_%s.json' % t), nft_table('inet', t, {'other_drops': 3, 'private_drops': 1, 'ipv6_drops': 0,
                                                                     'conn_limit_drops': 0}, [('frag-off', 2), ('hdrlength', 1)]))
            write(ns / ('nft_arp_%s.json' % t), nft_table('arp', t, {'arp_spoof_drops': 5, 'arp_malformed_drops': 0}))
            write(host / ('nft_inet_%s.json' % t), nft_table('inet', t, {'other_drops': 0}))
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
        self.assertEqual(c1['claim']['namespace_policy_sha256'], 'c' * 64)
        self.assertEqual(c1['vm_inet']['named']['other_drops'], {'packets': 3, 'bytes': 180})
        self.assertEqual(c1['vm_arp']['named']['arp_spoof_drops']['packets'], 5)
        self.assertEqual(c1['host_inet']['named'], {'other_drops': {'packets': 0, 'bytes': 0}})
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

    def test_counter_values_do_not_move_the_rule_digest_but_a_rule_change_does(self):
        f = LW6Fixture(self, ids=(ID1,))
        first = self.observe(f, (ID1,))['claims'][0]['vm_inet']['rules_sha256']
        ns = f.fake / 'ns' / ('ac-persistent-' + ID1)
        t = 'acpn_' + ID1[:12]
        write(ns / ('nft_inet_%s.json' % t), nft_table('inet', t, {'other_drops': 999, 'private_drops': 7, 'ipv6_drops': 1,
                                                                 'conn_limit_drops': 3}, [('frag-off', 20), ('hdrlength', 10)]))
        self.assertEqual(self.observe(f, (ID1,))['claims'][0]['vm_inet']['rules_sha256'], first)
        write(ns / ('nft_inet_%s.json' % t), nft_table('inet', t, {'other_drops': 3, 'private_drops': 1, 'ipv6_drops': 0,
                                                                 'conn_limit_drops': 0}, [('frag-off', 2)]))
        self.assertNotEqual(self.observe(f, (ID1,))['claims'][0]['vm_inet']['rules_sha256'], first)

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


if __name__ == '__main__':
    unittest.main()
