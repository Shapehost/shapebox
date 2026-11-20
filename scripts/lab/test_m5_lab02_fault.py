"""Tests for the M5 G4 predecessor-fault payloads (scripts/lab/m5_lab02/fault-quota-*.sh).

Run under the interpreters the payloads meet on the Mac side (/bin/bash 3.2,
/usr/bin/python3 3.9):
  /usr/bin/python3 -B -m unittest discover -s scripts/lab -p test_m5_lab02_fault.py

The payloads need root on lab02. As in test_m3_lab02_fresh.py, the tests rewrite
every absolute /etc, /opt, /var, /sys, /proc and /run path to a temporary root
holding lab02's identity files, and put fakes first on PATH. Here the fakes
(stat -f, findmnt, losetup, xfs_io, xfs_quota) simulate one XFS with project
quota: statfs on a directory with PROJINHERIT and a project hard limit reports
that limit, as XFS does. RealXFS runs both payloads unchanged against a real
loop-mounted XFS with prjquota; it needs Linux, root, xfsprogs and
AGENTS_CLOUD_G4_REAL_XFS=1, and is skipped otherwise (the PR ran it in a
privileged golang:1.27.3 container).
"""
import hashlib
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

LAB = Path(__file__).resolve().parent
ROOT = LAB.parents[1]
M5 = LAB / 'm5_lab02'
BASH = '/bin/bash'
RUNBOOK = ROOT / 'docs/runbooks/m5-lab02-installed-transition.md'
NOTE = ROOT / 'docs/runbooks/m5-g4-predecessor-fault.md'
SET, CLEAR = 'fault-quota-set.sh', 'fault-quota-clear.sh'
CP, OWNER = 'c' * 32, 'd' * 32
VALID = {'CHECKPOINT': CP, 'OWNER': OWNER, 'MODE': 'apply'}
BAD = ['', 'X', 'c' * 31, 'C' * 32, 'c' * 33, 'c' * 31 + ';', '../' + 'c' * 29, 'applyx', 'verify;id']
MNT = '/var/lib/agents-cloud/m5-desktop-runtime'
WS = MNT + '/workspace'
IMAGE = '/var/lib/agents-cloud/lab-m5-workspace-fs/workspace.xfs'
STATE = '/opt/agents-cloud-lab/m5-g4-fault'
PROJECT = 46104
MEM, DISK = 2048, 6144
NEED = MEM + DISK + 64
LAB02_UUID = 'cb9d447f-5fc1-4e42-9358-4db0d7925d83'
PATH_RE = re.compile(r'(?<![\w.$/-])/(?:etc|opt|var|sys|proc|run)(?=/)')
PIN_PLACEHOLDER = '<pinned at merge>'


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def send_plain(name, values):
    header = ''.join("%s='%s'\n" % (k, v) for k, v in values.items())
    env = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': tempfile.gettempdir(), 'LC_ALL': 'C'}
    return subprocess.run([BASH, '-c', header + (M5 / name).read_text()], capture_output=True, text=True, timeout=30, env=env)


class Validation(unittest.TestCase):
    def test_both_payloads_parse(self):
        for name in (SET, CLEAR):
            result = subprocess.run([BASH, '-n', str(M5 / name)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, name + result.stderr)

    def test_missing_values_refuse_before_anything(self):
        for name in (SET, CLEAR):
            result = send_plain(name, {})
            self.assertEqual(result.returncode, 2, name)
            self.assertEqual(result.stdout.count('\n'), 1, name + result.stdout)
            self.assertTrue(result.stdout.startswith('refused: '), name + result.stdout)

    def test_each_malformed_value_is_refused_by_name(self):
        for name in (SET, CLEAR):
            for key in VALID:
                for bad in BAD:
                    result = send_plain(name, dict(VALID, **{key: bad}))
                    self.assertEqual(result.returncode, 2, (name, key, bad, result.stdout))
                    self.assertEqual(result.stdout.count('\n'), 1, (name, key, bad, result.stdout))
                    self.assertRegex(result.stdout, r'^refused: .*\b%s\b' % key, (name, key, bad))

    def test_well_formed_values_reach_only_the_identity_check(self):
        for name in (SET, CLEAR):
            for mode in ('apply', 'verify'):
                result = send_plain(name, dict(VALID, MODE=mode))
                self.assertEqual(result.returncode, 2, name)
                self.assertIn(result.stdout.strip(), ('refused: run as root', 'refused: not lab02 (hostname)'), name)

    def test_payloads_check_root_hostname_and_uuid_before_any_path(self):
        for name in (SET, CLEAR):
            text = (M5 / name).read_text()
            for check in ('[ "$(id -u)" = 0 ]', 'agents-cloud-m0-02', LAB02_UUID):
                self.assertIn(check, text, name)
            self.assertLess(text.index(LAB02_UUID), text.index('WS='), name)

    def test_constants_agree_with_each_other_and_the_note(self):
        note = NOTE.read_text()
        for name in (SET, CLEAR):
            text = (M5 / name).read_text()
            for line in ('MNT=' + MNT, 'WS=$MNT/workspace', 'IMAGE=' + IMAGE, 'STATE=' + STATE if name == CLEAR else 'STATE=$LAB/m5-g4-fault',
                         'PROJECT=%d' % PROJECT):
                self.assertIn('\n' + line + '\n', text, (name, line))
        for value in (MNT, WS, IMAGE, STATE, str(PROJECT), 'prjquota'):
            self.assertIn(value, note)

    def test_threshold_matches_the_cited_helper_code(self):
        backend = (ROOT / 'internal/hostruntime/checkpoint_backend_linux.go').read_text()
        self.assertIn('need := uint64(p.RuntimeShape().MemoryMiB+p.RuntimeShape().DiskMiB+64) << 20', backend)
        self.assertIn('fs.Bavail < uint64(need)/uint64(fs.Bsize)+1', backend)
        self.assertIn('unix.Statfs(p.Workspace, &fs)', backend)
        fleet = (ROOT / 'internal/hostruntime/fleet_linux.go').read_text()
        self.assertIn('st.Bavail*uint64(st.Bsize) < uint64(diskMiB+768)<<20', fleet)
        member = (ROOT / 'internal/hostruntime/fleet.go').read_text()
        self.assertIn('p.Workspace = filepath.Join(f.dir, v.Owner)', member)
        self.assertIn('checkpointDisk += shape.MemoryMiB + shape.DiskMiB + 64', member)
        resume = (ROOT / 'internal/hostruntime/fleet_checkpoint.go').read_text()
        self.assertIn('resources.DiskMiB += c.Manifest.Resources.MemoryMiB + c.Manifest.Resources.DiskMiB + 64', resume)
        self.assertLess(resume.index('stage = "fleet_capacity"'), resume.index('return m.resume(work, c, observe)'))
        manager = (ROOT / 'internal/hostruntime/persistent_checkpoint_manager.go').read_text()
        self.assertLess(manager.index('stage = "manager_claim"'), manager.index('stage = "backend_start"'))
        text = (M5 / SET).read_text()
        self.assertIn("print('need_mib=%d", text)
        self.assertIn('mem + disk + 64', text)
        self.assertIn('limit=$((need / 2))', text)
        self.assertIn('[ "$o_avail" -lt $((need * 1048576 / o_bsize + 1)) ]', text)
        self.assertIn('floor=$(((2 * need + 768) * 1048576))', text)

    def test_pin_rows_are_placeholders_or_match(self):
        text = RUNBOOK.read_text()
        for name in (SET, CLEAR):
            rows = re.findall(r'^\| `scripts/lab/m5_lab02/%s` \| `([^`]*)` \|$' % re.escape(name), text, re.M)
            self.assertEqual(len(rows), 1, name)
            self.assertIn(rows[0], (PIN_PLACEHOLDER, sha(M5 / name)), name)


# ---------- fakes: one simulated XFS with project quota ----------

FAKE_STAT = r"""#!/usr/bin/python3
import json, os, stat, sys
a = sys.argv[1:]
root_uid = int(os.environ['FAKE_ROOT_UID'])
if a[:1] == ['-f']:
    fmt, path = a[2], a[3]
    s = json.load(open(os.environ['FAKE_XFS']))
    attr = s['attrs'].get(os.path.realpath(path), {'projid': 0, 'xflags': 0})
    blocks, avail = s['blocks'], s['avail']
    limit = s['limits'].get(str(attr['projid']))
    if attr['xflags'] & 0x200 and limit:
        blocks = avail = limit * 256
    out = fmt
    for k, v in (('%T', s['fstype']), ('%s', '4096'), ('%S', '4096'), ('%a', str(avail)), ('%b', str(blocks))):
        out = out.replace(k, v)
    print(out)
    sys.exit(0)
if a[:1] != ['-c'] or len(a) < 3:
    sys.exit('fake stat: unsupported')
rc = 0
for p in a[2:]:
    try:
        st = os.lstat(p)
    except OSError:
        rc = 1
        continue
    uid = 0 if st.st_uid == root_uid else st.st_uid
    out = a[1]
    s = json.load(open(os.environ['FAKE_XFS']))
    # The device number follows the loop device's minor, as on Linux.
    dev = 1792 + int(s['mount']['source'].replace('/dev/loop', '') or 0) if s['mount']['source'].startswith('/dev/loop') else 2051
    for k, v in (('%u', str(uid)), ('%a', '%o' % stat.S_IMODE(st.st_mode)), ('%d', str(dev)), ('%i', str(st.st_ino)),
                 ('%W', str(int(getattr(st, 'st_birthtime', 0))))):
        out = out.replace(k, v)
    print(out)
sys.exit(rc)
"""

FAKE_FINDMNT = r"""#!/usr/bin/python3
import json, os, sys
a = sys.argv[1:]
s = json.load(open(os.environ['FAKE_XFS']))
m = s['mount']
if '--mountpoint' in a:
    if a[a.index('--mountpoint') + 1] == m['target']:
        print('%s %s %s %s' % (m['target'], s['fstype'], m['source'], m['options']))
        sys.exit(0)
    sys.exit(1)
if '-T' in a:
    p = os.path.realpath(a[a.index('-T') + 1])
    hits = [t for t in [m['target']] + s.get('submounts', []) if p == t or p.startswith(t + '/')]
    print(max(hits, key=len) if hits else '/')
    sys.exit(0)
sys.exit(1)
"""

FAKE_LOSETUP = r"""#!/usr/bin/python3
import json, os, sys
s = json.load(open(os.environ['FAKE_XFS']))
if sys.argv[-1] == s['mount']['source']:
    print(s['backing'])
    sys.exit(0)
sys.exit(1)
"""

FAKE_XFS_IO = r"""#!/usr/bin/python3
import json, os, sys
a = sys.argv[1:]
open(os.environ['FAKE_LOG'], 'a').write('xfs_io %s\n' % ' '.join(a))
state = os.environ['FAKE_XFS']
s = json.load(open(state))
path = os.path.realpath(a[-1])
if not os.path.exists(path):
    sys.exit('xfs_io: no such file')
attr = s['attrs'].setdefault(path, {'projid': 0, 'xflags': 0})
cmds = [a[i + 1] for i, x in enumerate(a) if x == '-c']
for c in cmds:
    if c == 'stat':
        print('fd.path = "%s"\nstat.type = directory\nfsxattr.xflags = 0x%x [%s]\nfsxattr.projid = %d\nfsxattr.extsize = 0'
              % (path, attr['xflags'], 'P' if attr['xflags'] & 0x200 else '-', attr['projid']))
    elif c.startswith('chproj '):
        if s.get('fail') == 'chproj':
            sys.exit('xfs_io: chproj failed')
        attr['projid'] = int(c.split()[1])
    elif c == 'chattr +P':
        attr['xflags'] |= 0x200
    elif c == 'chattr -P':
        attr['xflags'] &= ~0x200
    else:
        sys.exit('fake xfs_io: unsupported ' + c)
json.dump(s, open(state, 'w'))
"""

FAKE_XFS_QUOTA = r"""#!/usr/bin/python3
import json, os, re, sys
a = sys.argv[1:]
open(os.environ['FAKE_LOG'], 'a').write('xfs_quota %s\n' % ' '.join(a))
state = os.environ['FAKE_XFS']
s = json.load(open(state))
if a[:2] != ['-x', '-c'] or os.path.realpath(a[3]) != s['mount']['target']:
    sys.exit('fake xfs_quota: unsupported')
c = a[2]
if c == 'report -p -b -i -N -n':
    used = {}
    for attr in s['attrs'].values():
        used[attr['projid']] = used.get(attr['projid'], 0) + 1
    for p in sorted(set(used) | {int(k) for k, v in s['limits'].items() if v}):
        print('#%-6d %10d %10d %10d     00 [--------] %10d          0          0     00 [--------]'
              % (p, 0, 0, s['limits'].get(str(p), 0) * 1024, used.get(p, 0)))
    sys.exit(0)
m = re.fullmatch(r'limit -p (?:bsoft=0 )?bhard=(\d+)m? (\d+)', c)
if not m:
    sys.exit('fake xfs_quota: unsupported ' + c)
if s.get('fail') == 'limit' and m.group(1) != '0':
    sys.exit('xfs_quota: limit failed')
s['limits'][m.group(2)] = int(m.group(1))
json.dump(s, open(state, 'w'))
"""

FAKES = {
    'stat': FAKE_STAT, 'findmnt': FAKE_FINDMNT, 'losetup': FAKE_LOSETUP, 'xfs_io': FAKE_XFS_IO, 'xfs_quota': FAKE_XFS_QUOTA,
    'id': '#!/bin/sh\n[ "$1" = -u ] && { echo 0; exit 0; }\nexec /usr/bin/id "$@"\n',
}


class Relocated(unittest.TestCase):
    """A temporary lab02 root, a fleet machine directory with a source checkpoint, and the fakes."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(os.path.realpath(self.tmp.name))
        self.root, self.bin, self.log, self.xfs = base / 'root', base / 'bin', base / 'calls', base / 'xfs.json'
        for d in ('etc/agents-cloud-services', 'sys/class/dmi/id', 'proc/sys/kernel/random', 'var/lib/agents-cloud/lab-m5-workspace-fs',
                  'opt/agents-cloud-lab'):
            (self.root / d).mkdir(parents=True)
        (self.root / 'etc/hostname').write_text('agents-cloud-m0-02\n')
        (self.root / 'sys/class/dmi/id/product_uuid').write_text(LAB02_UUID.upper() + '\n')
        (self.root / 'proc/sys/kernel/random/boot_id').write_text('d7a1d856-0f6c-4926-9782-064907e41b68\n')
        self.mnt, self.ws = self.at(MNT), self.at(WS)
        (self.root / 'etc/agents-cloud-services/smoke-profile.json').write_text(json.dumps({'workspace': str(self.ws)}))
        self.owner = self.ws / 'fleet' / OWNER
        self.machine(self.owner, CP, OWNER)
        os.chmod(str(self.ws), 0o700)
        self.at(IMAGE).write_bytes(b'')
        self.bin.mkdir()
        for name, text in FAKES.items():
            (self.bin / name).write_text(text)
            os.chmod(str(self.bin / name), 0o755)
        self.save({'fstype': 'xfs', 'blocks': 64 << 18, 'avail': 40 << 18, 'limits': {}, 'attrs': {},
                   'mount': {'target': str(self.mnt), 'source': '/dev/loop7', 'options': 'rw,relatime,attr2,inode64,prjquota'},
                   'backing': str(self.at(IMAGE))})
        self.log.write_text('')

    def tearDown(self):
        self.tmp.cleanup()

    def at(self, lab_path):
        return self.root / lab_path.lstrip('/')

    def machine(self, owner_dir, checkpoint, owner, phase='source_exited', version=1, resume=None):
        for d in (owner_dir / 'checkpoint-artifacts' / checkpoint, owner_dir / 'persistent-checkpoints'):
            d.mkdir(parents=True, exist_ok=True)
        os.chmod(str(owner_dir), 0o700)
        record = {'version': version, 'checkpoint_id': checkpoint, 'manifest_sha256': 'e' * 64, 'revision': 1, 'phase': phase}
        if resume:
            record['resume'] = resume
        (owner_dir / 'checkpoint-artifacts' / (checkpoint + '.ownership.json')).write_text(json.dumps(record))
        manifest = {'checkpoint_id': checkpoint, 'resources': {'memory_mib': MEM, 'disk_mib': DISK},
                    'source': {'disk_owner_operation_id': owner}}
        (owner_dir / 'checkpoint-artifacts' / checkpoint / 'manifest.json').write_text(json.dumps(manifest))

    def load(self):
        return json.loads(self.xfs.read_text())

    def save(self, s):
        self.xfs.write_text(json.dumps(s))

    def edit(self, **changes):
        s = self.load()
        s.update(changes)
        self.save(s)

    def tag(self, path, projid, xflags):
        s = self.load()
        s['attrs'][os.path.realpath(str(path))] = {'projid': projid, 'xflags': xflags}
        self.save(s)

    def attr(self, path):
        return self.load()['attrs'].get(os.path.realpath(str(path)), {'projid': 0, 'xflags': 0})

    def send(self, name, **values):
        text = PATH_RE.sub(lambda m: str(self.root) + m.group(0), (M5 / name).read_text())
        header = ''.join("%s='%s'\n" % (k, v) for k, v in dict(VALID, **values).items())
        env = {'PATH': '%s:/usr/bin:/bin:/usr/sbin:/sbin' % self.bin, 'HOME': str(self.root), 'LC_ALL': 'C',
               'FAKE_ROOT_UID': str(os.getuid()), 'FAKE_LOG': str(self.log), 'FAKE_XFS': str(self.xfs)}
        return subprocess.run([BASH, '-c', header + text], capture_output=True, text=True, timeout=60, env=env)

    def mutations(self):
        return [l for l in self.log.read_text().splitlines() if not l.endswith(' stat ' + l.split()[-1]) and 'report' not in l]

    def assert_refused(self, result, text):
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn('refused: ', result.stdout)
        self.assertIn(text, result.stdout)
        self.assertEqual(self.mutations(), [], 'a refused payload mutated')

    def statfs(self, path):
        s = self.load()
        a = self.attr(path)
        limit = s['limits'].get(str(a['projid']))
        return (limit * 256, limit * 256) if a['xflags'] & 0x200 and limit else (s['blocks'], s['avail'])

    def rec(self):
        return self.at(STATE) / CP


class FakeSet(Relocated):
    def test_verify_checks_everything_and_writes_nothing(self):
        result = self.send(SET, MODE='verify')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('need_mib=%d version=1 phase=source_exited revision=1 resume=0' % NEED, result.stdout)
        self.assertIn('would_set owner=%s project=%d bhard_mib=%d' % (self.owner, PROJECT, NEED // 2), result.stdout)
        self.assertTrue(result.stdout.rstrip().endswith('fault_quota_set_verified'))
        self.assertFalse(self.at(STATE).exists())
        self.assertEqual(self.mutations(), [])

    def test_apply_sets_exactly_the_owner_and_both_predicates_hold(self):
        result = self.send(SET)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(result.stdout.rstrip().endswith('fault_quota_set'))
        self.assertEqual(self.attr(self.owner), {'projid': PROJECT, 'xflags': 0x200})
        for other in (self.ws, self.owner / 'checkpoint-artifacts', self.owner / 'persistent-checkpoints'):
            self.assertEqual(self.attr(other), {'projid': 0, 'xflags': 0}, other)
        self.assertEqual(self.load()['limits'], {str(PROJECT): NEED // 2})
        # post-claim checkpointSpace refuses on the owner directory; pre-claim fleet floor holds on the workspace
        _, owner_avail = self.statfs(self.owner)
        self.assertLess(owner_avail, NEED * 1048576 // 4096 + 1)
        _, ws_avail = self.statfs(self.ws)
        self.assertGreaterEqual(ws_avail * 4096, (2 * NEED + 768) << 20)
        self.assertEqual(self.mutations(), ['xfs_io -c chproj %d -c chattr +P %s' % (PROJECT, self.owner),
                                            'xfs_quota -x -c limit -p bhard=%dm %d %s' % (NEED // 2, PROJECT, self.mnt)])
        rec = self.rec()
        self.assertEqual(stat.S_IMODE(rec.stat().st_mode), 0o700)
        self.assertEqual(sorted(p.name for p in rec.iterdir()),
                         ['owner.children', 'owner.fsxattr', 'owner.stat', 'record', 'set.done', 'set.started'])
        self.assertEqual((rec / 'owner.fsxattr').read_text(), 'fsxattr.xflags = 0x0 [-]\nfsxattr.projid = 0\n')
        self.assertEqual((rec / 'owner.children').read_text(), 'checkpoint-artifacts\npersistent-checkpoints\n')
        self.assertIn('need_mib=%d\nlimit_mib=%d\n' % (NEED, NEED // 2), (rec / 'record').read_text())

    def test_rerun_refuses(self):
        self.assertEqual(self.send(SET).returncode, 0)
        self.log.write_text('')
        self.assert_refused(self.send(SET), 'already exists')
        self.assert_refused(self.send(SET, MODE='verify'), 'already exists')

    def test_another_uncleared_record_refuses(self):
        other = self.at(STATE) / ('f' * 32)
        other.mkdir(parents=True)
        os.chmod(str(self.at(STATE)), 0o700)
        self.assert_refused(self.send(SET), 'uncleared fault record')
        (other / 'cleared').write_text('')
        self.assertEqual(self.send(SET).returncode, 0)

    def test_filesystem_refusals(self):
        cases = [
            ('profile', lambda: self.at('/etc/agents-cloud-services/smoke-profile.json').write_text('{"workspace": "/var/lib/x"}'), 'smoke profile workspace'),
            ('not mounted', lambda: self.edit(mount=dict(self.load()['mount'], target='/elsewhere')), 'is not a mount point'),
            ('workspace is the mount point', lambda: self.edit(mount=dict(self.load()['mount'], target=str(self.ws))), 'is not a mount point'),
            ('workspace on its own mount', lambda: self.edit(submounts=[str(self.ws)]), 'it must be a directory on it, not its own mount'),
            ('owner on another mount', lambda: self.edit(submounts=[str(self.owner)]), 'is not on the'),
            ('mount root tagged', lambda: self.tag(self.mnt, PROJECT, 0x200), 'is not project 0 without PROJINHERIT'),
            ('ext4', lambda: self.edit(fstype='ext4'), 'is not an XFS mount'),
            ('ro', lambda: self.edit(mount=dict(self.load()['mount'], options='ro,prjquota')), 'is not mounted rw'),
            ('no enforcement', lambda: self.edit(mount=dict(self.load()['mount'], options='rw,pqnoenforce')), 'prjquota'),
            ('no quota', lambda: self.edit(mount=dict(self.load()['mount'], options='rw,relatime')), 'prjquota'),
            ('not loop', lambda: self.edit(mount=dict(self.load()['mount'], source='/dev/sda3')), 'not on a loop device'),
            ('other image', lambda: self.edit(backing='/var/lib/other.img'), 'is not backed by'),
            ('workspace tagged', lambda: self.tag(self.ws, 0, 0x200), 'is not project 0 without PROJINHERIT'),
            ('owner tagged', lambda: self.tag(self.owner, 7, 0), 'is not project 0 without PROJINHERIT'),
            ('artifacts tagged', lambda: self.tag(self.owner / 'checkpoint-artifacts', 5, 0), 'is not project 0'),
            ('project in use', lambda: self.edit(limits={str(PROJECT): 10}), 'already has usage or a limit'),
            ('fleet floor', lambda: self.edit(avail=((2 * NEED + 767) << 20) // 4096), 'fleet_capacity would refuse'),
        ]
        for label, breaker, text in cases:
            with self.subTest(label):
                self.tearDown()
                self.setUp()
                breaker()
                self.assert_refused(self.send(SET), text)
                self.assertFalse(self.at(STATE).exists(), label)

    def test_machine_refusals(self):
        def second_holder():
            self.machine(self.ws / 'fleet' / ('a' * 32), CP, 'a' * 32)
        def manifest_owner():
            self.machine(self.owner, CP, 'b' * 32)
        def claimed():
            self.machine(self.owner, CP, OWNER, phase='resume_claimed', resume={'operation_id': 'f' * 32})
        def retried():
            self.machine(self.owner, CP, OWNER, version=2)
        def loose_mode():
            os.chmod(str(self.owner), 0o755)
        def link():
            shutil.move(str(self.owner), str(self.ws / 'real'))
            os.symlink(str(self.ws / 'real'), str(self.owner))
        def no_journal():
            os.rmdir(str(self.owner / 'persistent-checkpoints'))
        cases = [(second_holder, 'not exactly by'), (manifest_owner, 'does not name this checkpoint and owner'),
                 (claimed, 'source_exited'), (retried, 'source_exited'), (loose_mode, 'root 0700 directory'),
                 (link, 'root 0700 directory'), (no_journal, 'persistent-checkpoints is not a directory')]
        for breaker, text in cases:
            with self.subTest(breaker.__name__):
                self.tearDown()
                self.setUp()
                breaker()
                self.assert_refused(self.send(SET), text)
        self.tearDown()
        self.setUp()
        self.assert_refused(self.send(SET, OWNER='a' * 32), 'root 0700 directory')

    def test_interrupted_set_is_recorded_and_cleared(self):
        self.edit(fail='limit')
        result = self.send(SET)
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue((self.rec() / 'set.started').exists())
        self.assertFalse((self.rec() / 'set.done').exists())
        self.assertEqual(self.attr(self.owner), {'projid': PROJECT, 'xflags': 0x200})
        self.edit(fail=None)
        result = self.send(CLEAR)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.attr(self.owner), {'projid': 0, 'xflags': 0})


class FakeClear(Relocated):
    def set_fault(self):
        result = self.send(SET)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.log.write_text('')

    def test_clear_restores_exactly_and_then_refuses(self):
        self.set_fault()
        # The helper claims and writes its intent inside existing subdirectories.
        (self.owner / 'persistent-checkpoints' / ('f' * 32 + '.resume-intent.json')).write_text('{}')
        self.machine(self.owner, CP, OWNER, phase='resume_claimed', resume={'operation_id': 'f' * 32})
        verify = self.send(CLEAR, MODE='verify')
        self.assertEqual(verify.returncode, 0, verify.stdout)
        self.assertIn('fault_quota_state=set_or_partial', verify.stdout)
        self.assertIn('owner_statfs=still_limited', verify.stdout)
        self.assertEqual(self.mutations(), [])
        result = self.send(CLEAR)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('ownership version=1 phase=resume_claimed revision=1 resume=1 runtime=0', result.stdout)
        for line in ('owner_fsxattr=restored', 'owner_children=unchanged', 'project_%d=absent' % PROJECT,
                     'owner_statfs=whole_filesystem'):
            self.assertIn(line, result.stdout)
        self.assertTrue(result.stdout.rstrip().endswith('fault_quota_cleared'))
        self.assertEqual(self.attr(self.owner), {'projid': 0, 'xflags': 0})
        self.assertEqual(self.load()['limits'], {str(PROJECT): 0})
        self.assertTrue((self.rec() / 'cleared').exists())
        self.log.write_text('')
        self.assert_refused(self.send(CLEAR), 'already cleared')
        verify = self.send(CLEAR, MODE='verify')
        self.assertIn('fault_quota_state=clear', verify.stdout)
        self.assertIn('record=cleared', verify.stdout)
        self.assertEqual(self.mutations(), [])
        self.assert_refused(self.send(SET), 'already exists')

    def test_residue_is_reported_and_clear_repeats_until_exact(self):
        self.set_fault()
        child = self.owner / 'persistent-disks'
        child.mkdir()
        self.tag(child, PROJECT, 0x200)  # a new direct child inherits the project
        result = self.send(CLEAR)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn('owner_child_added=persistent-disks fsxattr.xflags = 0x200 [P] fsxattr.projid = %d' % PROJECT, result.stdout)
        self.assertIn('project_%d=present' % PROJECT, result.stdout)
        self.assertIn('fault_quota_clear_incomplete', result.stdout)
        self.assertFalse((self.rec() / 'cleared').exists())
        self.assertEqual(self.attr(self.owner), {'projid': 0, 'xflags': 0})
        child.rmdir()
        s = self.load()
        del s['attrs'][str(child)]
        self.save(s)
        result = self.send(CLEAR)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertTrue((self.rec() / 'cleared').exists())

    def test_reattached_loop_device_still_clears(self):
        # After a reboot the same image may come back on another loop minor: the
        # record binds the inode number and birth time, not the device number.
        self.set_fault()
        st = os.lstat(str(self.owner))
        self.assertIn('owner_ino_birth=%d:%d\n' % (st.st_ino, int(getattr(st, 'st_birthtime', 0))), (self.rec() / 'record').read_text())
        self.edit(mount=dict(self.load()['mount'], source='/dev/loop3'))
        result = self.send(CLEAR)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(result.stdout.rstrip().endswith('fault_quota_cleared'))

    def test_removed_child_is_reported(self):
        self.set_fault()
        shutil.rmtree(str(self.owner / 'persistent-checkpoints'))
        result = self.send(CLEAR)
        self.assertEqual(result.returncode, 1)
        self.assertIn('owner_child_removed=persistent-checkpoints', result.stdout)

    def test_refusals(self):
        self.assert_refused(self.send(CLEAR), 'is not a root 0700 directory')
        self.set_fault()
        self.assert_refused(self.send(CLEAR, CHECKPOINT='a' * 32), 'no fault record')
        self.assert_refused(self.send(CLEAR, OWNER='a' * 32), 'names another checkpoint, owner or project')
        record = self.rec() / 'record'
        text = record.read_text()
        record.write_text(text.replace('project=%d' % PROJECT, 'project=1'))
        self.assert_refused(self.send(CLEAR), 'names another checkpoint, owner or project')
        record.write_text(text)
        self.edit(backing='/var/lib/other.img')
        self.assert_refused(self.send(CLEAR), 'is not the loop mount')
        self.edit(backing=str(self.at(IMAGE)))
        self.edit(mount=dict(self.load()['mount'], target=str(self.ws)))
        self.assert_refused(self.send(CLEAR), 'is not a mount point')
        self.edit(mount=dict(self.load()['mount'], target=str(self.mnt)), submounts=[str(self.ws)])
        self.assert_refused(self.send(CLEAR), 'is not on the')
        self.edit(submounts=[])
        shutil.move(str(self.owner), str(self.ws / 'moved'))
        shutil.copytree(str(self.ws / 'moved'), str(self.owner))
        os.chmod(str(self.owner), 0o700)
        self.assert_refused(self.send(CLEAR), 'is not the recorded inode')


@unittest.skipUnless(os.environ.get('AGENTS_CLOUD_G4_REAL_XFS') == '1' and platform.system() == 'Linux' and os.geteuid() == 0
                     and shutil.which('mkfs.xfs') and shutil.which('xfs_quota'), 'needs AGENTS_CLOUD_G4_REAL_XFS=1, Linux, root, xfsprogs')
class RealXFS(Relocated):
    """Both payloads, unchanged except for the relocated paths, on a real loop XFS mounted with prjquota."""

    MEM, DISK = 32, 48

    def setUp(self):
        super().setUp()
        for name in ('stat', 'findmnt', 'losetup', 'xfs_io', 'xfs_quota'):
            (self.bin / name).unlink()
        image = self.at(IMAGE)
        shutil.rmtree(str(self.mnt))
        self.mnt.mkdir()
        subprocess.run(['truncate', '-s', '1500M', str(image)], check=True)
        subprocess.run(['mkfs.xfs', '-q', str(image)], check=True)
        # As G3 installs it: the lab XFS at the installer data_dir, the workspace a directory on it.
        subprocess.run(['mount', '-o', 'loop,prjquota', str(image), str(self.mnt)], check=True)
        self.ws.mkdir(mode=0o700)
        os.chmod(str(self.ws), 0o700)
        self.machine(self.owner, CP, OWNER)
        for path in (self.owner / 'checkpoint-artifacts' / CP / 'manifest.json',):
            m = json.loads(path.read_text())
            m['resources'] = {'memory_mib': self.MEM, 'disk_mib': self.DISK}
            path.write_text(json.dumps(m))
        self.need = self.MEM + self.DISK + 64

    def tearDown(self):
        subprocess.run(['umount', str(self.mnt)], check=True)
        super().tearDown()

    def mutations(self):
        return []

    def xattr(self, path):
        out = subprocess.run(['xfs_io', '-r', '-c', 'stat', str(path)], capture_output=True, text=True, check=True).stdout
        return [l for l in out.splitlines() if l.startswith(('fsxattr.xflags', 'fsxattr.projid'))]

    def test_set_then_clear_on_real_xfs(self):
        before = self.xattr(self.owner)
        result = self.send(SET)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(result.stdout.rstrip().endswith('fault_quota_set'), result.stdout)
        owner, ws = os.statvfs(str(self.owner)), os.statvfs(str(self.ws))
        self.assertLess(owner.f_bavail, (self.need << 20) // owner.f_bsize + 1)  # checkpointSpace refuses
        self.assertGreaterEqual(ws.f_bavail * ws.f_bsize, (2 * self.need + 768) << 20)  # fleet floor
        # The claim (rename in checkpoint-artifacts) and intent stay untagged and unlimited.
        artifacts = self.owner / 'checkpoint-artifacts'
        tmp = artifacts / 'claim.tmp'
        tmp.write_bytes(b'x' * ((self.need // 2 + 8) << 20))
        os.rename(str(tmp), str(artifacts / (CP + '.ownership.json')))
        intent = self.owner / 'persistent-checkpoints' / ('f' * 32 + '.resume-intent.json')
        intent.write_text('{}')
        self.assertEqual(self.xattr(intent)[1], 'fsxattr.projid = 0')
        (artifacts / (CP + '.ownership.json')).write_text(json.dumps({'version': 1, 'checkpoint_id': CP, 'phase': 'resume_claimed', 'revision': 1, 'resume': {}}))
        self.assert_refused(self.send(SET), 'already exists')
        result = self.send(CLEAR)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(result.stdout.rstrip().endswith('fault_quota_cleared'), result.stdout)
        self.assertEqual(self.xattr(self.owner), before)
        owner, ws = os.statvfs(str(self.owner)), os.statvfs(str(self.ws))
        self.assertEqual(owner.f_blocks, ws.f_blocks)
        self.assert_refused(self.send(CLEAR), 'already cleared')

    def test_new_direct_child_is_residue_until_removed(self):
        self.assertEqual(self.send(SET).returncode, 0)
        child = self.owner / 'persistent-disks'
        child.mkdir()
        result = self.send(CLEAR)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn('owner_child_added=persistent-disks fsxattr.xflags = 0x200', result.stdout)
        self.assertIn('project_%d=present' % PROJECT, result.stdout)
        child.rmdir()
        result = self.send(CLEAR)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn('project_%d=absent' % PROJECT, result.stdout)


if __name__ == '__main__':
    unittest.main()
