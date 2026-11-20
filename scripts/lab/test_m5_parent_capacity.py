"""Tests for the read-only lab parent capacity observer (M5 W2/W3 pre-checks).

Run from the repository root under the Mac interpreters (/bin/bash 3.2,
/usr/bin/python3 3.9):
  /usr/bin/python3 -B -m unittest discover -s scripts/lab -p test_m5_parent_capacity.py

Nothing here reaches the lab. The Mac wrapper (scripts/lab/m5_parent_capacity.sh)
runs under /bin/bash with a fake `ssh` first on PATH. The fake checks the exact
strict SSH argv and remote command, then runs the payload it received on stdin
(scripts/lab/m5_parent_capacity/observe.py) as the parent would, with fake
`virsh`, `qemu-img` and `df` first on PATH. The fakes refuse any argv outside the
read-only forms (virsh -r -c qemu:///system with an allowlisted subcommand,
qemu-img info -U --output=json, df -B1 --output=...) and log every call. The disk
images are real sparse files in a temporary directory, so st_blocks and st_dev
come from the filesystem.
"""
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

LAB = Path(__file__).resolve().parent
WRAPPER = LAB / 'm5_parent_capacity.sh'
PAYLOAD = LAB / 'm5_parent_capacity' / 'observe.py'
BASH = '/bin/bash'
GIB = 1 << 30
LAB01 = ('agents-cloud-m0-01', '7d884427-4524-4109-a73b-fc847229a72d')
LAB02 = ('agents-cloud-m0-02', 'cb9d447f-5fc1-4e42-9358-4db0d7925d83')
SECRET = 'SECRET-MATERIAL-7f3a'
SSH_ARGV = ['-T', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', '-o', 'ConnectTimeout=10',
            '-o', 'ServerAliveInterval=10', '-o', 'ServerAliveCountMax=3', '-o', 'ForwardAgent=no',
            '-o', 'ForwardX11=no', '-o', 'ClearAllForwardings=yes', 'root@192.168.50.141']
VIRSH_COMMANDS = {'pool-list', 'pool-dumpxml', 'dumpxml', 'domstate', 'domblkerror'}


def sha(path):
    import hashlib
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


FAKE_VIRSH = r'''
import json, os, sys
cfg = json.load(open(os.environ['FAKE_PARENT']))
open(cfg['log'], 'a').write(json.dumps(['virsh'] + sys.argv[1:]) + '\n')
if os.environ.get('LC_ALL') != 'C':
    sys.exit(94)
a = sys.argv[1:]
if a[:3] != ['-r', '-c', 'qemu:///system'] or len(a) < 4:
    sys.exit(97)
cmd, rest = a[3], a[4:]
if cmd == 'pool-list' and rest == ['--all', '--name']:
    if cfg.get('pool_list_rc'):
        sys.exit(cfg['pool_list_rc'])
    print('\n'.join(cfg['pools']) + '\n')
elif cmd == 'pool-dumpxml' and len(rest) == 1 and rest[0] in cfg['pools']:
    print(cfg['pools'][rest[0]])
elif cmd in ('dumpxml', 'domblkerror') and len(rest) == 1 or cmd == 'domstate' and rest[:1] == ['--reason'] and len(rest) == 2:
    d = cfg['domains'].get(rest[-1])
    if d is None:
        sys.stderr.write('error: failed to get domain\n')
        sys.exit(1)
    print({'dumpxml': d['xml'], 'domstate': d['state'], 'domblkerror': d['blkerror']}[cmd])
else:
    sys.exit(98)
'''

FAKE_QEMU_IMG = r'''
import json, os, sys
cfg = json.load(open(os.environ['FAKE_PARENT']))
open(cfg['log'], 'a').write(json.dumps(['qemu-img'] + sys.argv[1:]) + '\n')
a = sys.argv[1:]
if os.environ.get('LC_ALL') != 'C':
    sys.exit(94)
if (a[:3] != ['info', '-U', '-f'] or a[3] not in ('raw', 'qcow2') or a[4] != '--output=json' or len(a) != 6
        or a[5] not in cfg['qemu']):
    sys.exit(98)
v = cfg['qemu'][a[5]]
if isinstance(v, str):
    sys.stdout.write(v)
else:
    print(json.dumps(v, indent=4))
'''

FAKE_DF = r'''
import json, os, sys
cfg = json.load(open(os.environ['FAKE_PARENT']))
open(cfg['log'], 'a').write(json.dumps(['df'] + sys.argv[1:]) + '\n')
a = sys.argv[1:]
if os.environ.get('LC_ALL') != 'C':
    sys.exit(94)
if a[:2] != ['-B1', '--output=source,fstype,size,used,avail,target'] or len(a) != 3:
    sys.exit(98)
d = cfg.get('df_by_path', {}).get(a[2], cfg['df'])
if d.get('rc'):
    sys.exit(d['rc'])
print('Filesystem              Type     1B-blocks         Used        Avail Mounted on')
print('%s %s %d %d %d %s' % (d['source'], d['fstype'], d['size'], d['used'], d['avail'], d['target']))
'''

FAKE_SSH = r'''
import json, os, shlex, sys, time
cfg = json.load(open(os.environ['FAKE_PARENT']))
argv = sys.argv[1:]
open(cfg['log'], 'a').write(json.dumps(['ssh'] + argv) + '\n')
if argv[:-1] != SSH_ARGV:
    sys.exit(96)
remote = shlex.split(argv[-1])
if remote[:4] != ['python3', '-I', '-B', '-'] or len(remote) != 5:
    sys.exit(95)
mode = cfg.get('ssh_mode', 'run')
if mode == 'fail':
    sys.stderr.write('ssh: connect to host 192.168.50.141 port 22: No route to host\n')
    sys.exit(255)
if mode == 'sleep':
    time.sleep(30)
    sys.exit(0)
if mode == 'canned':
    sys.stdout.write(cfg['canned'])
    sys.exit(cfg.get('canned_rc', 0))
payload = sys.stdin.buffer.read()
open(cfg['received'], 'wb').write(payload)
os.environ['PATH'] = cfg['fakes'] + ':/usr/bin:/bin'
# As if the Mac's ssh_config sent its locale (SendEnv LANG LC_*): the payload must
# run its tools under LC_ALL=C itself.
os.environ.pop('LC_ALL', None)
os.environ['LANG'] = 'de_DE.UTF-8'
r, w = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(w)
    os.dup2(r, 0)
    os.execv(sys.executable, [sys.executable] + remote[1:])
os.close(r)
os.write(w, payload)
os.close(w)
_, status = os.waitpid(pid, 0)
sys.exit(os.WEXITSTATUS(status) if os.WIFEXITED(status) else 1)
'''


def domain_xml(name, uuid, disks, extra=''):
    return '''<domain type='kvm' id='3'>
  <name>%s</name>
  <uuid>%s</uuid>
  <metadata><x:note xmlns:x='urn:x'>%s</x:note></metadata>
  <devices>
%s
    <graphics type='vnc' port='5900' passwd='%s'/>
    %s
  </devices>
  <seclabel type='dynamic' model='apparmor'><label>%s</label></seclabel>
</domain>''' % (name, uuid, SECRET, '\n'.join(disks), SECRET, extra, SECRET)


def disk_xml(target, path, dtype='raw', device='disk', driver_extra='', readonly=False, kind='file'):
    src = "<source %s='%s'/>" % ('file' if kind == 'file' else 'dev', path) if path else ''
    return '''    <disk type='%s' device='%s'>
      <driver name='qemu' type='%s' cache='none' io='native' iothread='%s'%s/>
      %s
      <backingStore/>
      <target dev='%s' bus='virtio'/>
      <serial>%s</serial>
      <encryption format='luks'><secret type='passphrase' uuid='%s'/></encryption>
      %s
    </disk>''' % (kind, device, dtype, SECRET, driver_extra, src, target, SECRET, SECRET, '<readonly/>' if readonly else '')


class Parent:
    """A fake parent: pools, two domains, real sparse images, fake tools."""

    def __init__(self, test):
        self.tmp = Path(os.path.realpath(tempfile.mkdtemp(prefix='pcap')))
        test.addCleanup(shutil.rmtree, str(self.tmp), True)
        self.fakes = self.tmp / 'fakes'
        self.fakes.mkdir()
        for name, body in (('virsh', FAKE_VIRSH), ('qemu-img', FAKE_QEMU_IMG), ('df', FAKE_DF),
                           ('ssh', FAKE_SSH.replace('SSH_ARGV', repr(SSH_ARGV)))):
            p = self.fakes / name
            p.write_text('#!%s -I\n%s' % (sys.executable, body))
            p.chmod(0o755)
        self.p1 = self.tmp / 'pools' / 'agents-cloud-m0'
        self.p2 = self.tmp / 'pools' / 'agents-cloud-m0-02'
        self.p1.mkdir(parents=True)
        self.p2.mkdir(parents=True)
        self.images = {}
        self.qemu = {}
        self.image('lab01_vda', self.p1 / 'noble-server-cloudimg-amd64.img', 'qcow2', 24 * GIB, 3 << 20)
        self.image('lab01_vdb', self.p1 / 'data.raw', 'raw', 160 * GIB, 2 << 20)
        self.image('lab01_sda', self.p1 / 'seed.iso', 'raw', 0, 1 << 16, exact=True)
        self.image('lab02_vda', self.p2 / 'os.qcow2', 'qcow2', 24 * GIB, 2 << 20)
        self.image('lab02_vdb', self.p2 / 'data.raw', 'raw', 96 * GIB, 4 << 20)
        self.image('lab02_sda', self.p2 / 'seed.iso', 'raw', 0, 1 << 16, exact=True)
        self.lab02_driver = ''
        self.lab02_extra_disks = []
        self.state = {LAB01[1]: 'running (booted)', LAB02[1]: 'running (booted)'}
        self.blkerror = {LAB01[1]: 'No errors found', LAB02[1]: 'No errors found'}
        self.avail = None  # None: the remaining growth + 100 GiB
        self.cfg_extra = {}
        self.xml_override = {}

    def image(self, key, path, fmt, virtual, written, exact=False):
        with open(str(path), 'wb') as f:
            f.write(b'\x01' * written)
            if fmt == 'raw' and not exact:
                f.truncate(virtual)
        if exact:
            virtual = written
        self.images[key] = path
        info = {'virtual-size': virtual, 'filename': str(path), 'format': fmt,
                'actual-size': os.stat(str(path)).st_blocks * 512, 'dirty-flag': False}
        if fmt == 'qcow2':
            info['cluster-size'] = 65536
            info['format-specific'] = {'type': 'qcow2', 'data': {'compat': '1.1', 'refcount-bits': 16}}
        self.qemu[str(path)] = info

    def growth(self, key):
        path = str(self.images[key])
        info = self.qemu[path]
        alloc = os.stat(path).st_blocks * 512
        if not isinstance(info, dict) or not isinstance(info.get('virtual-size'), int):
            return 0  # a malformed fake: the payload refuses it anyway
        v = info['virtual-size']
        if info['format'] == 'qcow2' and isinstance(info.get('cluster-size'), int) and info['cluster-size'] > 0:
            c = info['cluster-size']
            clusters = -(-v // c)
            l2 = 16 if info.get('format-specific', {}).get('data', {}).get('extended-l2') is True else 8
            return max(0, v + (-(-(clusters * l2) // c) * c) + (-(-(clusters * 8) // c) * c) + 8 * c - alloc)
        return max(0, v - alloc)

    def total_growth(self):
        return sum(self.growth(k) for k in ('lab01_vda', 'lab01_vdb', 'lab02_vda', 'lab02_vdb'))

    def avail_bytes(self):
        return self.total_growth() + 100 * GIB if self.avail is None else self.avail

    def write(self):
        lab01 = domain_xml(LAB01[0], LAB01[1], [
            disk_xml('vda', self.images['lab01_vda'], 'qcow2'),
            disk_xml('vdb', self.images['lab01_vdb']),
            disk_xml('sda', self.images['lab01_sda'], device='cdrom', readonly=True)])
        lab02 = domain_xml(LAB02[0], LAB02[1], [
            disk_xml('vda', self.images['lab02_vda'], 'qcow2'),
            disk_xml('vdb', self.images['lab02_vdb'], driver_extra=self.lab02_driver),
            disk_xml('sda', self.images['lab02_sda'], device='cdrom', readonly=True)] + self.lab02_extra_disks)
        xml = {LAB01[1]: lab01, LAB02[1]: lab02}
        xml.update(self.xml_override)
        domains = {u: {'xml': xml[u], 'state': self.state[u], 'blkerror': self.blkerror[u]}
                   for u in (LAB01[1], LAB02[1]) if xml[u] is not None}
        pools = {n: "<pool type='dir'><name>%s</name><uuid>%s</uuid><target><path>%s</path></target></pool>" % (n, SECRET, p)
                 for n, p in (('agents-cloud-m0', self.p1), ('agents-cloud-m0-02', self.p2))}
        cfg = {'log': str(self.tmp / 'calls.jsonl'), 'received': str(self.tmp / 'received.py'), 'fakes': str(self.fakes),
               'pools': pools, 'domains': domains, 'qemu': self.qemu,
               'df': {'source': '/dev/mapper/ubuntu--vg-ubuntu--lv', 'fstype': 'ext4', 'size': 980 * GIB,
                      'used': 700 * GIB, 'avail': self.avail_bytes(), 'target': str(self.tmp)}}
        cfg.update(self.cfg_extra)
        (self.tmp / 'parent.json').write_text(json.dumps(cfg))

    def env(self, **extra):
        env = {'PATH': '%s:/usr/bin:/bin:/usr/sbin:/sbin' % self.fakes, 'HOME': str(self.tmp), 'LC_ALL': 'C',
               'FAKE_PARENT': str(self.tmp / 'parent.json')}
        env.update(extra)
        return env

    def run(self, threshold=None, evidence=None, want=None, args=None, env=None, timeout=60):
        self.write()
        self.evidence = Path(evidence) if evidence else self.tmp / 'ev' / 'pcap-1'
        self.evidence.parent.mkdir(exist_ok=True)
        if args is None:
            args = [str(self.evidence), want or sha(PAYLOAD)] + ([] if threshold is None else [str(threshold)])
        r = subprocess.run([BASH, str(WRAPPER)] + args, capture_output=True, text=True, timeout=timeout,
                           env=self.env(**(env or {})), stdin=subprocess.DEVNULL)
        return r

    def calls(self):
        p = self.tmp / 'calls.jsonl'
        return [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []


def kv(stdout, prefix):
    rows = [x for x in stdout.splitlines() if x.startswith(prefix)]
    return rows


def field(line, key):
    m = re.search(r'(?:^| )%s=(\S+)' % re.escape(key), line)
    return m.group(1) if m else None


class Pass(unittest.TestCase):
    def test_pass_prints_capacity_and_verdict(self):
        p = Parent(self)
        r = p.run()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        out = r.stdout
        self.assertEqual(out.splitlines()[-1], 'parent_capacity_ok=true')
        self.assertIn('mac_check=pass', out)
        self.assertIn('payload_parent_capacity_ok=true', out)
        self.assertIn('problems=none', out)
        self.assertIn('threshold_bytes=%d threshold_gib=30.0' % (30 * GIB), out)
        pools = kv(out, 'pool ')
        self.assertEqual(len(pools), 2)
        self.assertIn('pool name=agents-cloud-m0 type=dir ', pools[0])
        self.assertTrue(pools[0].endswith(' path=%s' % p.p1), pools[0])
        growth = p.total_growth()
        fs = kv(out, 'fs ')
        self.assertEqual(len(fs), 1)
        avail = p.avail_bytes()
        self.assertIn('avail_bytes=%d' % avail, fs[0])
        self.assertIn('source=/dev/mapper/ubuntu--vg-ubuntu--lv fstype=ext4 ', fs[0])
        self.assertTrue(fs[0].endswith(' mount=%s' % p.tmp), fs[0])
        margin = kv(out, 'fs_margin ')[0]
        self.assertEqual(int(field(margin, 'remaining_growth_bytes')), growth)
        self.assertEqual(int(field(margin, 'margin_bytes')), 100 * GIB)
        self.assertIn('margin_bytes=%d margin_gib=100.0\n' % (100 * GIB), out)
        self.assertIn('remaining_growth_bytes=%d ' % growth, out)
        disks = kv(out, 'disk ')
        self.assertEqual(len(disks), 6)
        vdb = [d for d in disks if 'role=lab02 target=vdb' in d][0]
        alloc = os.stat(str(p.images['lab02_vdb'])).st_blocks * 512
        self.assertEqual(int(field(vdb, 'virtual_bytes')), 96 * GIB)
        self.assertEqual(int(field(vdb, 'allocated_bytes')), alloc)
        self.assertEqual(int(field(vdb, 'remaining_growth_bytes')), 96 * GIB - alloc)
        self.assertEqual(field(vdb, 'model'), 'raw')
        self.assertEqual(field(vdb, 'path'), str(p.images['lab02_vdb']))
        vda = [d for d in disks if 'role=lab02 target=vda' in d][0]
        self.assertEqual(field(vda, 'model'), 'qcow2')
        self.assertEqual(int(field(vda, 'remaining_growth_bytes')), p.growth('lab02_vda'))
        self.assertGreater(p.growth('lab02_vda'), 24 * GIB - (2 << 20))
        iso = [d for d in disks if 'role=lab02 target=sda' in d][0]
        self.assertEqual(field(iso, 'remaining_growth_bytes'), '0')
        self.assertEqual(field(iso, 'model'), 'readonly')
        pol = kv(out, 'lab02_disk_error_policy ')
        self.assertEqual(pol, ['lab02_disk_error_policy target=vda error_policy=unset write_error_action=pause_on_enospc '
                               'rerror_policy=unset read_error_action=guest_io_error',
                               'lab02_disk_error_policy target=vdb error_policy=unset write_error_action=pause_on_enospc '
                               'rerror_policy=unset read_error_action=guest_io_error'])
        doms = kv(out, 'domain role=')
        self.assertEqual(doms, ['domain role=lab01 name=%s uuid=%s state=running reason=booted blkerror=none' % LAB01,
                                'domain role=lab02 name=%s uuid=%s state=running reason=booted blkerror=none' % LAB02])

    def test_payload_sent_byte_for_byte_and_evidence_modes(self):
        p = Parent(self)
        r = p.run()
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertEqual((p.tmp / 'received.py').read_bytes(), PAYLOAD.read_bytes())
        self.assertEqual(stat.S_IMODE(os.stat(str(p.evidence)).st_mode), 0o700)
        names = sorted(os.listdir(str(p.evidence)))
        self.assertEqual(names, ['observe.py', 'parent-capacity.txt', 'request.txt', 'result.txt', 'ssh-stderr.txt'])
        self.assertEqual((p.evidence / 'observe.py').read_bytes(), PAYLOAD.read_bytes())
        for n in names:
            self.assertEqual(stat.S_IMODE(os.stat(str(p.evidence / n)).st_mode), 0o600, n)
        self.assertEqual((p.evidence / 'result.txt').read_text(), r.stdout)
        req = (p.evidence / 'request.txt').read_text()
        self.assertIn('remote_command=python3 -I -B - %d\n' % (30 * GIB), req)
        self.assertIn('payload_sha256=%s\n' % sha(PAYLOAD), req)
        raw = (p.evidence / 'parent-capacity.txt').read_text()
        self.assertEqual(raw.splitlines()[-1], 'parent_capacity_ok=true')

    def test_every_call_is_read_only_and_ssh_is_strict(self):
        p = Parent(self)
        r = p.run(threshold=7)
        self.assertEqual(r.returncode, 0, r.stdout)
        calls = p.calls()
        self.assertEqual(calls[0], ['ssh'] + SSH_ARGV + ['python3 -I -B - %d' % (7 * GIB)])
        self.assertEqual(sum(1 for c in calls if c[0] == 'ssh'), 1)
        seen = set()
        for c in calls[1:]:
            if c[0] == 'virsh':
                self.assertEqual(c[1:4], ['-r', '-c', 'qemu:///system'])
                self.assertIn(c[4], VIRSH_COMMANDS)
                seen.add(c[4])
            elif c[0] == 'qemu-img':
                # never a probe: the format is the domain's <driver type>
                want = 'qcow2' if c[-1] in (str(p.images['lab01_vda']), str(p.images['lab02_vda'])) else 'raw'
                self.assertEqual(c[1:], ['info', '-U', '-f', want, '--output=json', c[-1]])
            elif c[0] == 'df':
                self.assertEqual(c[1:3], ['-B1', '--output=source,fstype,size,used,avail,target'])
            else:
                self.fail(c)
        self.assertEqual(seen, VIRSH_COMMANDS)
        self.assertEqual(sum(1 for c in calls if c[0] == 'qemu-img'), 6)
        for c in calls:
            if c[0] == 'virsh' and c[4] in ('dumpxml', 'domstate', 'domblkerror'):
                self.assertIn(c[-1], (LAB01[1], LAB02[1]))

    def test_cdrom_without_readonly_element_grows_by_zero(self):
        p = Parent(self)
        p.lab02_extra_disks = [disk_xml('sdb', p.images['lab01_sda'], device='cdrom')]
        r = p.run()
        self.assertEqual(r.returncode, 0, r.stdout)
        sdb = [d for d in kv(r.stdout, 'disk ') if 'role=lab02 target=sdb' in d][0]
        self.assertEqual(field(sdb, 'readonly'), 'yes')
        self.assertEqual(field(sdb, 'remaining_growth_bytes'), '0')
        self.assertIn('margin_bytes=%d ' % (100 * GIB), r.stdout)

    def test_no_secret_and_bounded_lines(self):
        p = Parent(self)
        r = p.run()
        self.assertEqual(r.returncode, 0, r.stdout)
        raw = (p.evidence / 'parent-capacity.txt').read_text()
        for text in (r.stdout, raw):
            self.assertNotIn(SECRET, text)
            self.assertNotIn('passwd', text)
            self.assertNotIn('iothread', text)
            self.assertNotIn('serial', text)
            for line in text.splitlines():
                self.assertLessEqual(len(line), 600)
        self.assertLess(len(raw.splitlines()), 60)
        self.assertNotIn(SECRET, (p.evidence / 'request.txt').read_text())

    def test_payload_parses_on_python_36_syntax(self):
        src = PAYLOAD.read_text()
        compile(src, str(PAYLOAD), 'exec')
        self.assertNotIn(':=', src)
        self.assertNotIn('capture_output', src)
        self.assertNotIn('text=True', src)

    def test_wrapper_sends_the_rehashed_copy(self):
        # The bytes sent are the evidence copy whose hash was rechecked, never the
        # source file again (which could change between the check and the send; a
        # race a test cannot time, so the form is checked here).
        src = WRAPPER.read_text()
        self.assertEqual(src.count('<"$SENT" >"$E/parent-capacity.txt"'), 1)
        self.assertNotIn('<"$PAYLOAD"', src)
        copy = src.index('/bin/cp "$PAYLOAD" "$SENT"')
        rehash = src.index('GOT=$(/usr/bin/shasum -a 256 "$SENT"')
        check = src.index('[ "$GOT" = "$WANT" ]', rehash)
        self.assertLess(copy, rehash)
        self.assertLess(check, src.index('exec ssh'))

    def test_runbook_pin_rows_match_file_bytes(self):
        root = LAB.parent.parent
        runbook = (root / 'docs/runbooks/m5-lab02-installed-transition.md').read_text()
        section = runbook[runbook.index('## Pins of the committed M5 files'):]
        section = section[:section.index('\n## ', 5)]
        rows = dict(re.findall(r'^\| `(scripts/lab/m5_parent_capacity[^`]*|scripts/lab/test_m5_parent_capacity\.py)`'
                               r'[^|]*\| `([^`]+)` \|$', section, re.M))
        self.assertEqual(set(rows), {'scripts/lab/m5_parent_capacity.sh', 'scripts/lab/m5_parent_capacity/observe.py',
                                     'scripts/lab/m5_parent_capacity/README.md', 'scripts/lab/test_m5_parent_capacity.py'})
        for path, value in rows.items():
            if value != '<pinned at merge>':
                self.assertEqual(value, sha(root / path), path)

    def test_wrapper_parses_under_bash_32(self):
        r = subprocess.run([BASH, '-n', str(WRAPPER)], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        v = subprocess.run([BASH, '-c', 'echo $BASH_VERSION'], capture_output=True, text=True).stdout
        if sys.platform == 'darwin':
            self.assertTrue(v.startswith('3.2'), v)


class Threshold(unittest.TestCase):
    def boundary(self, gib_threshold, delta):
        p = Parent(self)
        p.avail = p.total_growth() + gib_threshold * GIB + delta
        return p.run(threshold=gib_threshold)

    def test_margin_equal_to_threshold_passes(self):
        r = self.boundary(30, 0)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn('margin_bytes=%d ' % (30 * GIB), r.stdout)

    def test_margin_one_byte_below_threshold_fails(self):
        r = self.boundary(30, -1)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn('problems=margin_below_threshold', r.stdout)
        self.assertEqual(r.stdout.splitlines()[-1], 'parent_capacity_ok=false')
        self.assertIn('mac_check=pass', r.stdout)

    def test_default_threshold_is_30_gib(self):
        p = Parent(self)
        p.avail = p.total_growth() + 30 * GIB - 1
        r = p.run()
        self.assertEqual(r.returncode, 1, r.stdout)
        p2 = Parent(self)
        p2.avail = p2.total_growth() + 30 * GIB
        self.assertEqual(p2.run().returncode, 0)

    def test_negative_margin(self):
        p = Parent(self)
        p.avail = 10 * GIB
        r = p.run(threshold=1)
        self.assertEqual(r.returncode, 1)
        self.assertIn('margin_bytes=%d ' % (10 * GIB - p.total_growth()), r.stdout)

    def test_other_threshold(self):
        p = Parent(self)
        p.avail = p.total_growth() + 100 * GIB
        self.assertEqual(p.run(threshold=100).returncode, 0)
        p = Parent(self)
        p.avail = p.total_growth() + 100 * GIB
        self.assertEqual(p.run(threshold=101).returncode, 1)


class Problems(unittest.TestCase):
    def fails(self, p, token, threshold=None):
        r = p.run(threshold=threshold)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertEqual(r.stdout.splitlines()[-1], 'parent_capacity_ok=false')
        line = [x for x in r.stdout.splitlines() if x.startswith('problems=')]
        self.assertEqual(len(line), 1, r.stdout)
        self.assertIn(token, line[0].split('=', 1)[1].split(','), r.stdout)
        self.assertNotIn(SECRET, r.stdout)
        return r

    def test_qcow2_backing_chain(self):
        p = Parent(self)
        p.qemu[str(p.images['lab02_vda'])]['backing-filename'] = 'base.img'
        r = self.fails(p, 'lab02_backing_chain')
        self.assertIn('model=unmodeled_backing_chain', r.stdout)

    def test_qcow2_internal_snapshot(self):
        p = Parent(self)
        p.qemu[str(p.images['lab01_vda'])]['snapshots'] = [{'id': '1', 'name': 's'}]
        self.fails(p, 'lab01_internal_snapshots')

    def test_qcow2_cluster_missing_or_odd(self):
        for value in (None, 1000, 256):
            p = Parent(self)
            info = p.qemu[str(p.images['lab02_vda'])]
            if value is None:
                del info['cluster-size']
            else:
                info['cluster-size'] = value
            self.fails(p, 'lab02_qcow2_cluster_invalid')

    def test_format_mismatch(self):
        p = Parent(self)
        p.qemu[str(p.images['lab02_vdb'])]['format'] = 'qcow2'
        self.fails(p, 'lab02_format_mismatch')

    def test_unmodeled_format(self):
        p = Parent(self)
        p.lab02_extra_disks = [disk_xml('vdc', p.images['lab01_sda'], 'vmdk')]
        r = self.fails(p, 'lab02_unmodeled_format')
        self.assertIn('target=vdc device=disk type=file format=vmdk model=unmodeled_format', r.stdout)
        self.assertNotIn(['qemu-img', 'info', '-U', '-f', 'vmdk'], [c[:5] for c in p.calls()])
        self.assertEqual([c for c in p.calls() if c[0] == 'qemu-img' and c[-1] == str(p.images['lab01_sda'])
                          and c[4] != 'raw'], [])

    def test_unset_driver_type_is_not_probed(self):
        p = Parent(self)
        p.lab02_extra_disks = [disk_xml('vdc', p.images['lab01_sda']).replace(" type='raw'", '')]
        r = self.fails(p, 'lab02_unmodeled_format')
        self.assertIn('target=vdc device=disk type=file format=unset model=unmodeled_format', r.stdout)
        self.assertEqual(sum(1 for c in p.calls() if c[0] == 'qemu-img'), 6)

    def test_readonly_other_format_skips_qemu_img(self):
        p = Parent(self)
        p.lab02_extra_disks = [disk_xml('sdb', p.images['lab01_sda'], 'iso', device='cdrom', readonly=True)]
        r = p.run()
        self.assertEqual(r.returncode, 0, r.stdout)
        sdb = [d for d in kv(r.stdout, 'disk ') if 'role=lab02 target=sdb' in d][0]
        self.assertEqual(field(sdb, 'qemu_img'), 'skipped')
        self.assertEqual(field(sdb, 'remaining_growth_bytes'), '0')
        self.assertEqual(sum(1 for c in p.calls() if c[0] == 'qemu-img'), 6)

    def test_transient_disk(self):
        p = Parent(self)
        p.lab02_extra_disks = [disk_xml('vdc', p.images['lab01_sda']).replace('<backingStore/>', '<transient/>')]
        r = self.fails(p, 'lab02_transient_disk')
        self.assertIn('target=vdc device=disk type=file unmodeled_transient', r.stdout)

    def test_qcow2_extended_l2_allowance(self):
        p = Parent(self)
        p.qemu[str(p.images['lab02_vda'])]['format-specific']['data']['extended-l2'] = True
        r = p.run()
        self.assertEqual(r.returncode, 0, r.stdout)
        vda = [d for d in kv(r.stdout, 'disk ') if 'role=lab02 target=vda' in d][0]
        clusters = (24 * GIB) // 65536
        alloc = os.stat(str(p.images['lab02_vda'])).st_blocks * 512
        want = 24 * GIB + clusters * 16 + clusters * 8 + 8 * 65536 - alloc
        self.assertEqual(int(field(vda, 'remaining_growth_bytes')), want)
        self.assertEqual(p.growth('lab02_vda'), want)

    def test_qcow2_unmodeled_features(self):
        cases = ((('data-file', 'data.bin'), 'lab02_qcow2_external_data_file'),
                 (('bitmaps', [{'name': 'b', 'granularity': 65536, 'flags': ['auto']}]), 'lab02_qcow2_bitmaps'),
                 (('corrupt', True), 'lab02_qcow2_corrupt'),
                 (('refcount-bits', 128), 'lab02_qcow2_info_invalid'),
                 (('refcount-bits', 3), 'lab02_qcow2_info_invalid'),
                 (('refcount-bits', True), 'lab02_qcow2_info_invalid'),
                 (('extended-l2', 'yes'), 'lab02_qcow2_info_invalid'))
        for (key, value), token in cases:
            p = Parent(self)
            p.qemu[str(p.images['lab02_vda'])]['format-specific']['data'][key] = value
            self.fails(p, token)
        p = Parent(self)
        del p.qemu[str(p.images['lab02_vda'])]['format-specific']
        self.fails(p, 'lab02_qcow2_info_invalid')
        p = Parent(self)
        p.qemu[str(p.images['lab02_vda'])]['format-specific']['type'] = 'raw'
        self.fails(p, 'lab02_qcow2_info_invalid')

    def test_raw_size_mismatch(self):
        p = Parent(self)
        p.qemu[str(p.images['lab02_vdb'])]['virtual-size'] = 100 * GIB
        self.fails(p, 'lab02_raw_size_mismatch')

    def test_qemu_img_unreadable_or_invalid(self):
        p = Parent(self)
        p.qemu[str(p.images['lab02_vdb'])] = 'not json'
        self.fails(p, 'lab02_qemu_img_unreadable')
        p = Parent(self)
        p.qemu[str(p.images['lab02_vdb'])]['virtual-size'] = '96G'
        self.fails(p, 'lab02_qemu_img_invalid')

    def test_disk_missing(self):
        p = Parent(self)
        p.lab02_extra_disks = [disk_xml('vdc', p.p2 / 'absent.raw')]
        self.fails(p, 'lab02_disk_missing')

    def test_invalid_disk_path_not_printed(self):
        p = Parent(self)
        p.lab02_extra_disks = [disk_xml('vdc', '/var/lib/x/../%s y.raw' % SECRET)]
        r = self.fails(p, 'lab02_invalid_disk_path')
        self.assertIn('disk role=lab02 target=vdc device=disk type=file path=invalid', r.stdout)
        for bad in ('relative/x.raw', '/var/lib/a b.raw', '/' + 'a' * 255, '/var/lib/./x.raw/'):
            p = Parent(self)
            p.lab02_extra_disks = [disk_xml('vdc', bad)]
            self.fails(p, 'lab02_invalid_disk_path')

    def test_block_disk_unmodeled(self):
        p = Parent(self)
        p.lab02_extra_disks = [disk_xml('vdc', '/dev/sdz', kind='block')]
        self.fails(p, 'lab02_unmodeled_disk_type')

    def test_too_many_disks(self):
        p = Parent(self)
        p.lab02_extra_disks = [disk_xml('vd%s' % chr(99 + i), p.images['lab02_sda'], device='cdrom', readonly=True)
                               for i in range(14)]
        self.fails(p, 'lab02_too_many_disks')

    def test_identity_mismatch(self):
        p = Parent(self)
        p.xml_override[LAB02[1]] = domain_xml('agents-cloud-m0-03', LAB02[1], [])
        r = self.fails(p, 'lab02_identity_mismatch')
        self.assertIn('domain role=lab02 identity_mismatch name=agents-cloud-m0-03', r.stdout)
        p = Parent(self)
        p.xml_override[LAB01[1]] = domain_xml(LAB01[0], LAB02[1], [])
        self.fails(p, 'lab01_identity_mismatch')

    def test_domain_absent(self):
        p = Parent(self)
        p.xml_override[LAB02[1]] = None
        r = self.fails(p, 'lab02_domain_unreadable')
        self.assertIn('lab02_not_running', r.stdout)

    def test_xml_unparseable_or_oversize(self):
        p = Parent(self)
        p.xml_override[LAB01[1]] = '<domain><name>'
        self.fails(p, 'lab01_domain_unparseable')
        p = Parent(self)
        p.xml_override[LAB01[1]] = domain_xml(LAB01[0], LAB01[1], [], extra='<!-- %s -->' % ('x' * (1 << 20)))
        self.fails(p, 'oversize_virsh')

    def test_lab02_paused_on_io_error(self):
        p = Parent(self)
        p.state[LAB02[1]] = 'paused (I/O error)'
        r = self.fails(p, 'lab02_paused_on_io_error')
        self.assertIn('state=paused reason=io_error', r.stdout)
        self.assertIn('lab02_not_running', r.stdout)

    def test_lab01_paused_on_io_error(self):
        p = Parent(self)
        p.state[LAB01[1]] = 'paused (I/O error)'
        self.fails(p, 'lab01_paused_on_io_error')

    def test_lab01_paused_by_user_is_not_a_problem(self):
        p = Parent(self)
        p.state[LAB01[1]] = 'paused (user)'
        r = p.run()
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn('state=paused reason=user', r.stdout)

    def test_lab02_shut_off(self):
        p = Parent(self)
        p.state[LAB02[1]] = 'shut off (shutdown)'
        r = self.fails(p, 'lab02_not_running')
        self.assertIn('state=shut_off reason=shutdown', r.stdout)

    def test_disk_error(self):
        p = Parent(self)
        p.blkerror[LAB02[1]] = 'vdb: no space'
        r = self.fails(p, 'lab02_disk_error')
        self.assertIn('domain_blkerror role=lab02 target=vdb error=no_space', r.stdout)
        p = Parent(self)
        p.blkerror[LAB02[1]] = '%s: \x1b[0m' % SECRET
        r = self.fails(p, 'lab02_disk_error')
        self.assertIn('domain_blkerror role=lab02 invalid', r.stdout)

    def test_pool_list_unreadable_and_empty(self):
        p = Parent(self)
        p.cfg_extra['pool_list_rc'] = 1
        self.fails(p, 'pool_list_unreadable')

    def test_pool_path_missing(self):
        p = Parent(self)
        p.write()
        p.cfg_extra['pools'] = {'agents-cloud-m0': "<pool type='dir'><target><path>%s/gone</path></target></pool>" % p.tmp}
        self.fails(p, 'pool_path_missing')

    def test_pool_name_invalid(self):
        p = Parent(self)
        p.cfg_extra['pools'] = {'-bad name': '<pool/>'}
        self.fails(p, 'invalid_pool_name')

    def test_smallest_filesystem_margin_decides(self):
        # A pool on a second filesystem (another st_dev than the temporary
        # directory; on the Mac the APFS Preboot volume) with little free space
        # and no image: its margin is the smallest and fails the threshold.
        p = Parent(self)
        p.write()
        cfg = json.loads((p.tmp / 'parent.json').read_text())
        pools = dict(cfg['pools'])
        other = '/System/Volumes/Preboot'
        if not os.path.isdir(other) or os.stat(other).st_dev == os.stat(str(p.tmp)).st_dev:
            self.skipTest('no second filesystem with a normal st_dev')
        pools['scratch'] = "<pool type='dir'><target><path>%s</path></target></pool>" % other
        p.cfg_extra['pools'] = pools
        p.cfg_extra['df_by_path'] = {other: {'source': '/dev/disk3s2', 'fstype': 'apfs', 'size': 20 * GIB,
                                             'used': 10 * GIB, 'avail': 10 * GIB, 'target': other}}
        r = self.fails(p, 'margin_below_threshold')
        self.assertEqual(len(kv(r.stdout, 'fs_margin ')), 2, r.stdout)
        self.assertIn('margin_bytes=%d margin_gib=10.0\n' % (10 * GIB), r.stdout)

    def test_dotdot_component_is_invalid(self):
        p = Parent(self)
        target = p.p2 / 'sub'
        target.mkdir()
        p.lab02_extra_disks = [disk_xml('vdc', '%s/sub/../data.raw' % p.p2)]
        r = self.fails(p, 'lab02_invalid_disk_path')
        self.assertIn('target=vdc device=disk type=file path=invalid', r.stdout)

    def test_overlong_line_is_cut_and_fails(self):
        # A read-only disk grows by 0 whatever its size, so an absurd virtual size
        # from qemu-img reaches the printed line: it is cut and fails the check.
        p = Parent(self)
        p.qemu[str(p.images['lab02_sda'])]['virtual-size'] = 10 ** 400
        r = self.fails(p, 'line_truncated')
        for line in r.stdout.splitlines():
            self.assertLessEqual(len(line), 600)

    def test_df_unreadable_and_mount_mismatch(self):
        p = Parent(self)
        p.write()
        p.cfg_extra['df'] = {'rc': 1}
        self.fails(p, 'df_unreadable')
        p = Parent(self)
        p.cfg_extra['df'] = {'source': '/dev/x', 'fstype': 'ext4', 'size': 1, 'used': 1, 'avail': 900 * GIB,
                             'target': '/dev'}
        self.fails(p, 'df_mount_mismatch')

    def test_error_policies(self):
        # An unset rerror_policy takes error_policy's value unless that is enospc
        # (libvirt 12.0.0 src/qemu/qemu_command.c:1533-1541).
        cases = {"error_policy='stop'": ('stop', 'pause_on_any_error', 'unset', 'pause_on_any_error'),
                 "error_policy='report'": ('report', 'guest_io_error', 'unset', 'guest_io_error'),
                 "error_policy='ignore'": ('ignore', 'ignored', 'unset', 'ignored'),
                 "error_policy='stop' rerror_policy='report'": ('stop', 'pause_on_any_error', 'report', 'guest_io_error'),
                 "error_policy='report' rerror_policy='stop'": ('report', 'guest_io_error', 'stop', 'pause_on_any_error'),
                 "error_policy='ignore' rerror_policy='ignore'": ('ignore', 'ignored', 'ignore', 'ignored'),
                 "error_policy='enospc'": ('enospc', 'pause_on_enospc', 'unset', 'guest_io_error'),
                 "error_policy='%s'" % SECRET: ('invalid', 'invalid', 'unset', 'invalid'),
                 "error_policy='weird' rerror_policy='enospc'": ('invalid', 'invalid', 'invalid', 'invalid'),
                 "discard='%s' detect_zeroes='unmap'" % SECRET: ('unset', 'pause_on_enospc', 'unset', 'guest_io_error')}
        for attrs, (ep, wa, rp, ra) in cases.items():
            p = Parent(self)
            p.lab02_driver = ' ' + attrs
            r = p.run()
            self.assertEqual(r.returncode, 0, r.stdout)
            self.assertIn('lab02_disk_error_policy target=vdb error_policy=%s write_error_action=%s rerror_policy=%s '
                          'read_error_action=%s' % (ep, wa, rp, ra), r.stdout)
            self.assertNotIn(SECRET, r.stdout)
        self.assertIn('target=vdb name=qemu type=raw cache=none io=native discard=invalid detect_zeroes=unmap ', r.stdout)

    def test_payload_refuses_bad_threshold_argument(self):
        for args in ([], ['0'], ['030'], ['-1'], ['1.5'], ['abc'], [str((1 << 50) + 1)], ['1', '2']):
            r = subprocess.run([sys.executable, '-I', '-B', '-'] + args, input=PAYLOAD.read_bytes(),
                               capture_output=True, timeout=30, env={'PATH': '/nonexistent'})
            self.assertEqual(r.returncode, 2, args)
            self.assertEqual(r.stdout.decode().splitlines()[-1], 'parent_capacity_ok=false')

    def test_payload_without_tools_fails_closed(self):
        r = subprocess.run([sys.executable, '-I', '-B', '-', str(GIB)], input=PAYLOAD.read_bytes(),
                           capture_output=True, timeout=30, env={'PATH': '/nonexistent'})
        out = r.stdout.decode()
        self.assertEqual(out.splitlines()[-1], 'parent_capacity_ok=false')
        self.assertIn('missing_virsh', out)
        self.assertIn('margin_bytes=unknown', out)


class Wrapper(unittest.TestCase):
    def refused(self, p, args, reason, env=None):
        r = p.run(args=args, env=env)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertTrue(r.stdout.startswith('refused: %s' % reason), r.stdout)
        self.assertEqual(r.stdout.splitlines()[-1], 'parent_capacity_ok=false')
        self.assertEqual([c for c in p.calls() if c[0] == 'ssh'], [])
        return r

    def test_refusals_send_nothing(self):
        p = Parent(self)
        ev = str(p.tmp / 'ev' / 'x')
        good = sha(PAYLOAD)
        self.refused(p, [], 'usage')
        self.refused(p, [ev], 'usage')
        self.refused(p, [ev, good, '30', 'x'], 'usage')
        self.refused(p, ['relative/dir', good], 'evidence_dir_not_absolute')
        self.refused(p, [str(p.tmp / 'ev' / 'a b'), good], 'evidence_dir_invalid')
        self.refused(p, [str(p.tmp / 'ev' / '..' / 'x'), good], 'evidence_dir_invalid')
        self.refused(p, [str(p.tmp / 'ev'), good], 'evidence_dir_exists')
        self.refused(p, [str(p.tmp / 'nope' / 'x'), good], 'evidence_parent_missing')
        for bad in ('', 'g' * 64, good[:63], good + '0', good.upper()):
            self.refused(p, [ev, bad], 'payload_sha256_invalid')
        self.refused(p, [ev, 'ab' * 32], 'payload_sha256_mismatch got=%s' % good)
        for bad in ('0', '030', '-1', '1.5', 'abc', '10000', ''):
            self.refused(p, [ev, good, bad], 'threshold_gib_invalid')
        for bad in ('0', '601', 'x', '1000'):
            self.refused(p, [ev, good], 'timeout_invalid', env={'PCAP_TIMEOUT_S': bad})
        self.assertFalse(os.path.exists(ev))

    def test_existing_symlink_refused(self):
        p = Parent(self)
        (p.tmp / 'ev').mkdir()
        os.symlink(str(p.tmp / 'missing'), str(p.tmp / 'ev' / 'link'))
        self.refused(p, [str(p.tmp / 'ev' / 'link'), sha(PAYLOAD)], 'evidence_dir_exists')

    def test_ssh_failure(self):
        p = Parent(self)
        p.cfg_extra['ssh_mode'] = 'fail'
        r = p.run()
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn('ssh_exit=255', r.stdout)
        self.assertIn('mac_check=fail:ssh_exit_255', r.stdout)
        self.assertEqual(r.stdout.splitlines()[-1], 'parent_capacity_ok=false')
        self.assertIn('No route to host', (p.evidence / 'ssh-stderr.txt').read_text())

    def test_timeout(self):
        p = Parent(self)
        p.cfg_extra['ssh_mode'] = 'sleep'
        t = time.monotonic()
        r = p.run(env={'PCAP_TIMEOUT_S': '2'}, timeout=25)
        self.assertLess(time.monotonic() - t, 20)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn('mac_check=fail:timeout', r.stdout)
        self.assertEqual(r.stdout.splitlines()[-1], 'parent_capacity_ok=false')

    def canned(self, text, rc=0, threshold=None):
        p = Parent(self)
        p.cfg_extra['ssh_mode'] = 'canned'
        p.cfg_extra['canned'] = text
        p.cfg_extra['canned_rc'] = rc
        return p.run(threshold=threshold)

    def good_lines(self, margin=40 * GIB, problems='none', ok='true', tb=30 * GIB):
        return ('parent_capacity_version=1\nthreshold_bytes=%d threshold_gib=30.0\nmargin_bytes=%s margin_gib=1.0\n'
                'problems=%s\nparent_capacity_ok=%s\n' % (tb, margin, problems, ok))

    def test_canned_good_passes(self):
        r = self.canned(self.good_lines())
        self.assertEqual(r.returncode, 0, r.stdout)

    def test_mac_rechecks_payload_true(self):
        cases = [(self.good_lines(margin=30 * GIB - 1), 'margin_below_threshold'),
                 (self.good_lines(margin=-5), 'margin_below_threshold'),
                 (self.good_lines(margin='unknown'), 'margin_unreadable'),
                 (self.good_lines(margin='12x'), 'margin_unreadable'),
                 (self.good_lines(problems='x'), 'problems_not_none'),
                 (self.good_lines(tb=31 * GIB), 'threshold_mismatch'),
                 (self.good_lines().replace('margin_bytes', 'margin_bytez'), 'margin_line_count'),
                 (self.good_lines() + 'parent_capacity_ok=true\n', 'verdict_line_count'),
                 (self.good_lines().replace('problems=', 'margin_bytes=1\nproblems='), 'margin_line_count'),
                 (self.good_lines().replace('parent_capacity_ok=true\n', 'parent_capacity_ok=true\nextra\n'), 'no_verdict_line'),
                 (self.good_lines().replace('parent_capacity_ok=true\n', 'parent_capacity_ok=yes\n'), 'no_verdict_line'),
                 ('', 'no_verdict_line')]
        for text, reason in cases:
            r = self.canned(text)
            self.assertEqual(r.returncode, 1, (text, r.stdout))
            self.assertIn('mac_check=fail:%s' % reason, r.stdout, text)
            self.assertEqual(r.stdout.splitlines()[-1], 'parent_capacity_ok=false')

    def test_payload_false_stays_false(self):
        r = self.canned(self.good_lines(ok='false', problems='margin_below_threshold'))
        self.assertEqual(r.returncode, 1)
        self.assertIn('mac_check=pass', r.stdout)
        self.assertIn('payload_parent_capacity_ok=false', r.stdout)

    def test_nonzero_remote_exit_is_false(self):
        r = self.canned(self.good_lines(), rc=3)
        self.assertEqual(r.returncode, 1)
        self.assertIn('mac_check=fail:ssh_exit_3', r.stdout)

    def test_oversize_output_not_echoed(self):
        r = self.canned('x' * 70000 + '\n' + self.good_lines())
        self.assertEqual(r.returncode, 1)
        self.assertIn('mac_check=fail:output_oversize', r.stdout)
        self.assertLess(len(r.stdout), 2000)
        r = self.canned('y\n' * 401 + self.good_lines())
        self.assertIn('mac_check=fail:output_oversize', r.stdout)

    def test_output_files_are_capped(self):
        r = self.canned('z' * (3 << 20) + '\n' + self.good_lines())
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertEqual(r.stdout.splitlines()[-1], 'parent_capacity_ok=false')
        self.assertIn('mac_check=fail:ssh_exit_', r.stdout)
        self.assertLess(len(r.stdout), 2000)
        ev = Path([x for x in r.stdout.splitlines() if x.startswith('evidence=')][0].split('=', 1)[1])
        self.assertLessEqual(os.stat(str(ev / 'parent-capacity.txt')).st_size, 1 << 20)

    def test_control_bytes_are_masked(self):
        r = self.canned('note=\x1b[31mred\x07\n' + self.good_lines())
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn('note=?[31mred?', r.stdout)
        self.assertNotIn('\x1b', r.stdout)


if __name__ == '__main__':
    unittest.main()
