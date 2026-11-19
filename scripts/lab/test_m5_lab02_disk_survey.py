"""Tests for the read-only lab02 disk survey payload scripts/lab/m5_lab02/disk-survey.sh.

Run from the repository root under the Mac interpreters (/bin/bash 3.2,
/usr/bin/python3 3.9):
  /usr/bin/python3 -B -m unittest discover -s scripts/lab -p test_m5_lab02_disk_survey.py

The payload needs root on lab02. These tests check its text (read-only commands
only, every du/find bounded to one filesystem, no here-document, every section
bounded), that it refuses before running anything off lab02, and then run it past
the host check on a relocated temporary root with fakes for id, df, findmnt,
lsblk, losetup, swapon, xfs_info, xfs_quota, journalctl, stat, renice, ionice,
timeout, du and find. The du and find fakes walk the temporary tree the way GNU du/find do for
the flags the payload uses and refuse any other flag, so the anchors, dumps,
sparse files, absent trees, name filtering, bounds, timeouts and the runtime
budget are exercised on real directory trees. No file content is read and nothing is written.
"""
import hashlib
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

LAB = Path(__file__).resolve().parent
ROOT = LAB.parents[1]
PAYLOAD = LAB / 'm5_lab02' / 'disk-survey.sh'
BASH = '/bin/bash'
LAB02_UUID = 'cb9d447f-5fc1-4e42-9358-4db0d7925d83'
LAB02_BOOT = 'd7a1d856-0f6c-4926-9782-064907e41b68'
PATH_RE = re.compile(r'(?<![\w.$/-])/(?:etc|opt|var|sys|proc|run|home|srv|root|tmp|usr|boot|snap|bin|lib|sbin|mnt|media|lost\+found)(?=[/\s;)]|$)', re.M)
SECRET = 'SECRET-MATERIAL-5b2e'
SECTIONS = ('===FILESYSTEMS', '===FILESYSTEMS-HUMAN', '===INODES', '===TMPFS', '===MOUNTS', '===BLOCK-DEVICES',
            '===LOOP-DEVICES', '===SWAP', '===XFS', '===JOURNAL', '===ROOT-FS-TOP', '===TREES', '===ANCHORS', '===DUMPS',
            '===LARGE-FILES', '===END')


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


LOG = r"""
import os, sys
def log(name):
    with open(os.environ['FAKE_LOG'], 'a') as f:
        f.write(name + ' ' + ' '.join(sys.argv[1:]) + '\n')
"""

# Canned read-only tools: log argv, refuse anything but the exact forms the payload uses.
FAKE_SIMPLE = '#!/usr/bin/python3\n' + LOG + r"""
name = os.path.basename(sys.argv[0])
log(name)
a = sys.argv[1:]
real = ['-x', 'tmpfs', '-x', 'devtmpfs', '-x', 'squashfs', '-x', 'overlay', '-x', 'efivarfs']
allowed = {
    'df': [['-B1', '-T'] + real, ['-hT'] + real, ['-iT'] + real, ['-B1', '-T', '-t', 'tmpfs', '-t', 'devtmpfs']],
    'lsblk': [['-b', '-o', 'NAME,SIZE,TYPE,FSTYPE,SERIAL,MOUNTPOINTS']],
    'losetup': [['-l', '-n', '-O', 'NAME,SIZELIMIT,OFFSET,BACK-FILE']],
    'swapon': [['--show', '--bytes']],
    'journalctl': [['--disk-usage']],
}
if name in allowed:
    if a not in allowed[name]:
        sys.exit('fake %s: unexpected arguments %r' % (name, a))
    flood = int(os.environ.get('FAKE_FLOOD', '0'))
    print('%s line for %s\x1b' % (name, ' '.join(a)))
    for i in range(flood):
        print('%s flood %d' % (name, i))
elif name == 'xfs_info':
    if len(a) != 1:
        sys.exit('fake xfs_info: one mount')
    print('meta-data=%s isize=512 agcount=4' % a[0])
    print('         =   reflink=1 bigtime=1')
    for i in range(int(os.environ.get('FAKE_FLOOD', '0'))):
        print('xfs_info flood %d' % i)
elif name == 'xfs_quota':
    if len(a) != 4 or a[0] != '-x' or a[1] != '-c' or a[2] not in ('state -p', 'report -p -n -b -N'):
        sys.exit('fake xfs_quota: unexpected arguments %r' % a)
    print('#0 %s used for %s' % (a[2], a[3]) if a[2].startswith('report') else 'Project quota state on %s' % a[3])
    for i in range(int(os.environ.get('FAKE_FLOOD', '0'))):
        print('xfs_quota flood %d' % i)
elif name in ('renice', 'ionice'):
    # Only the survey shell itself (the fake's parent), lowest CPU / idle I/O class.
    want = (['-n', '19'] if name == 'renice' else ['-c', '3']) + ['-p', str(os.getppid())]
    if a != want:
        sys.exit('fake %s: unexpected arguments %r' % (name, a))
    print('%s done' % name)
elif name == 'id':
    if a != ['-u']:
        sys.exit('fake id: only -u')
    print(os.environ.get('FAKE_UID', '0'))
elif name == 'stat':
    if len(a) != 3 or a[0] != '-c' or a[1] != '%a %U:%G':
        sys.exit('fake stat: unexpected arguments %r' % a)
    import pwd, grp
    st = os.lstat(a[2])
    print('%o %s:%s' % (st.st_mode & 0o7777, pwd.getpwuid(st.st_uid).pw_name, grp.getgrgid(st.st_gid).gr_name))
else:
    sys.exit('fake: unknown tool ' + name)
"""

FAKE_FINDMNT = '#!/usr/bin/python3\n' + LOG + r"""
log('findmnt')
a = sys.argv[1:]
xfs = [m for m in os.environ.get('FAKE_XFS', '').split(':') if m]
ext = [m for m in os.environ.get('FAKE_EXT', '').split(':') if m]
if a == ['-rn', '-o', 'TARGET,SOURCE,FSTYPE,OPTIONS', '-t', 'ext2,ext3,ext4,xfs,btrfs,vfat']:
    for m in ext:
        print('%s /dev/vda1 ext4 rw,relatime' % m)
    for m in xfs:
        print('%s /dev/vdb xfs rw,relatime,attr2,inode64,logbufs=8,logbsize=32k,prjquota' % m)
elif a == ['-rn', '-o', 'TARGET', '-t', 'xfs']:
    for m in xfs:
        print(m)
elif a == ['-rn', '-o', 'TARGET', '-t', 'ext2,ext3,ext4,xfs,btrfs']:
    for m in ext + xfs:
        print(m)
elif len(a) == 6 and a[:5] == ['-n', '-o', 'TARGET,FSTYPE', '-T', a[4]] and a[5] == a[4]:
    sys.exit('fake findmnt: bad -T form')
elif len(a) == 5 and a[:4] == ['-n', '-o', 'TARGET,FSTYPE', '-T']:
    best = max((m for m in xfs + ext if a[4] == m or a[4].startswith(m.rstrip('/') + '/')), key=len, default=None)
    if best is None:
        sys.exit(1)
    print('%s %s' % (best, 'xfs' if best in xfs else 'ext4'))
else:
    sys.exit('fake findmnt: unexpected arguments %r' % a)
"""

FAKE_TIMEOUT = '#!/usr/bin/python3\n' + LOG + r"""
import time
log('timeout')
a = sys.argv[1:]
if len(a) < 4 or a[:2] != ['-k', '10'] or not a[2].isdigit() or not 10 <= int(a[2]) <= 300 or a[3] not in ('du', 'find'):
    sys.exit('fake timeout: unexpected arguments %r' % a)
time.sleep(float(os.environ.get('FAKE_TIMEOUT_SLEEP', '0')))
status = os.environ.get('FAKE_TIMEOUT_STATUS')
if status:
    sys.exit(int(status))
os.execvp(a[3], a[3:])
"""

# GNU du for exactly: -x -k (-s | --max-depth=N) [--apparent-size] PATH.
FAKE_DU = '#!/usr/bin/python3\n' + LOG + r"""
import stat
log('du')
a = sys.argv[1:]
flags = [x for x in a if x.startswith('-')]
paths = [x for x in a if not x.startswith('-')]
depth = None
for f in flags:
    if f == '-s':
        depth = 0
    elif f.startswith('--max-depth='):
        depth = int(f.split('=', 1)[1])
    elif f not in ('-x', '-k', '--apparent-size'):
        sys.exit('fake du: unexpected flag ' + f)
if '-x' not in flags or '-k' not in flags or depth is None or depth > 3 or len(paths) != 1:
    sys.exit('fake du: unexpected arguments %r' % a)
apparent = '--apparent-size' in flags
top = paths[0]
dev = os.lstat(top).st_dev
out = []
def size(st):
    return st.st_size if apparent else st.st_blocks * 512
def walk(path, level):
    st = os.lstat(path)
    total = size(st)
    for name in sorted(os.listdir(path)):
        p = os.path.join(path, name)
        s = os.lstat(p)
        if s.st_dev != dev:
            continue
        if stat.S_ISDIR(s.st_mode):
            total += walk(p, level + 1)
        else:
            total += size(s)
    if level <= depth:
        out.append('%d\t%s' % ((total + 1023) // 1024, path))
    return total
walk(top, 0)
for line in out:
    print(line)
for i in range(int(os.environ.get('FAKE_DU_FLOOD', '0')) if depth else 0):
    print('1\t%s/flood-%d' % (top, i))
"""

# GNU find for exactly: ROOTS... -xdev [-maxdepth N] -type f (-name P | -size +NM) -printf FMT.
FAKE_FIND = '#!/usr/bin/python3\n' + LOG + r"""
import fnmatch, pwd, stat
log('find')
a = sys.argv[1:]
roots = []
while a and not a[0].startswith('-'):
    roots.append(a.pop(0))
opts = {}
while a:
    k = a.pop(0)
    if k == '-xdev':
        opts['xdev'] = True
    elif k in ('-maxdepth', '-type', '-name', '-size', '-printf'):
        opts[k] = a.pop(0)
    else:
        sys.exit('fake find: unexpected option ' + k)
if not roots or not opts.get('xdev') or opts.get('-type') != 'f' or '-printf' not in opts:
    sys.exit('fake find: unexpected form')
maxdepth = int(opts.get('-maxdepth', '1000'))
minimum = None
if '-size' in opts:
    m = re.fullmatch(r'\+([0-9]+)M', opts['-size'])
    if not m:
        sys.exit('fake find: size form')
    minimum = int(m.group(1))
def emit(path, st):
    fmt = opts['-printf']
    out = fmt.replace('%s', str(st.st_size)).replace('%b', str(st.st_blocks)).replace('%m', '%o' % (st.st_mode & 0o7777))
    out = out.replace('%u', pwd.getpwuid(st.st_uid).pw_name).replace('%p', path).replace('\\n', '\n')
    sys.stdout.write(out)
status = 0
for r in roots:
    try:
        dev = os.lstat(r).st_dev
    except OSError:
        status = 1
        continue
    def walk(path, level):
        for name in sorted(os.listdir(path)):
            p = os.path.join(path, name)
            s = os.lstat(p)
            if s.st_dev != dev:
                continue
            if stat.S_ISREG(s.st_mode) and level + 1 <= maxdepth:
                if '-name' in opts and not fnmatch.fnmatchcase(name, opts['-name']):
                    continue
                if minimum is not None and -(-s.st_size // (1 << 20)) <= minimum:
                    continue
                emit(p, s)
            elif stat.S_ISDIR(s.st_mode) and level + 1 < maxdepth:
                walk(p, level + 1)
    walk(r, 0)
sys.exit(status)
""".replace('import fnmatch, pwd, stat', 'import fnmatch, pwd, re, stat')

FAKES = {'df': FAKE_SIMPLE, 'lsblk': FAKE_SIMPLE, 'losetup': FAKE_SIMPLE, 'swapon': FAKE_SIMPLE, 'journalctl': FAKE_SIMPLE,
         'xfs_info': FAKE_SIMPLE, 'xfs_quota': FAKE_SIMPLE, 'id': FAKE_SIMPLE, 'stat': FAKE_SIMPLE,
         'renice': FAKE_SIMPLE, 'ionice': FAKE_SIMPLE,
         'findmnt': FAKE_FINDMNT, 'timeout': FAKE_TIMEOUT, 'du': FAKE_DU, 'find': FAKE_FIND}


def code_lines():
    """Non-comment payload lines with single-quoted strings blanked."""
    for n, line in enumerate(PAYLOAD.read_text().splitlines(), 1):
        if line.lstrip().startswith('#') or not line.strip():
            continue
        yield n, line, re.sub(r"'[^'\n]*'", "''", line)


class Text(unittest.TestCase):
    def test_parses_under_bash_32(self):
        version = subprocess.run([BASH, '-c', 'echo $BASH_VERSION'], capture_output=True, text=True).stdout
        self.assertTrue(version.startswith('3.2'), version)
        result = subprocess.run([BASH, '-n', str(PAYLOAD)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_only_reads(self):
        forbidden = [r'\brm\b', r'\bmv\b', r'\bcp\b', r'\binstall\b', r'\bmkdir\b', r'\btouch\b', r'\bchmod\b', r'\bchown\b',
                     r'\btee\b', r'\bdd\b', r'\btruncate\b', r'\bln\b', r'\bsed\b', r'\bmkfifo\b', r'\bmount\b', r'\bumount\b',
                     r'\bmkfs', r'\bfallocate\b', r'\bsystemctl\b', r'\bkill\b', r'\bpython', r'\bpsql\b', r'\bfstrim\b',
                     r'\bblkdiscard\b', r'\bsysctl\b', r'\bxfs_(io|db|repair|growfs|admin|fsr)\b', r'/environ\b',
                     r'<<', r'>(?!&1\b|/dev/null\b)', r'-(delete|exec|execdir|ok|okdir|fprint|fprintf|fls)\b']
        for n, line, code in code_lines():
            for pattern in forbidden:
                self.assertIsNone(re.search(pattern, code), '%d %s: %s' % (n, pattern, line))

    def test_every_traversal_is_bounded_to_one_filesystem(self):
        text = PAYLOAD.read_text()
        du = [c for _, _, c in code_lines() if re.search(r'\bdu\b', c)]
        self.assertGreaterEqual(len(du), 5)
        for c in du:
            self.assertIn('timeout -k 10 "$left" du -x -k ', c)
            self.assertTrue(re.search(r'du -x -k (-s|--max-depth=)', c), c)
        finds = [c for _, _, c in code_lines() if re.search(r'\bfind\b', c)]
        self.assertEqual(len(finds), 2)
        for c in finds:
            self.assertIn('timeout -k 10 "$left" find "${roots[@]}" -xdev ', c)
            self.assertIn(' -type f ', c)
            self.assertIn('-printf', c)
        self.assertEqual(re.findall(r"xfs_quota -x -c '([^']*)'", text), ['state -p', 'report -p -n -b -N'])
        self.assertEqual(re.findall(r'\blosetup ([^|]*)', text), ['-l -n -O NAME,SIZELIMIT,OFFSET,BACK-FILE 2>&1 '])
        depths = [int(d) for d in re.findall(r'--max-depth="?\$?\{?2?\}?"?(\d)', text)] + \
                 [int(d) for d in re.findall(r'^tree \S+ (\d+) ', text, re.M)]
        self.assertTrue(depths and max(depths) <= 3, depths)
        for _, _, c in code_lines():
            if re.search(r'\bsort\b', c):
                self.assertIn('sort -S 32M ', c)

    def test_runtime_is_budgeted_and_deprioritized(self):
        codes = [c for _, _, c in code_lines()]
        timed = [c for c in codes if re.search(r'\b(du|find)\b', c)]
        self.assertTrue(all('timeout -k 10 "$left" ' in c for c in timed), timed)
        self.assertFalse([c for c in codes if re.search(r'timeout (?!-k 10 "\$left" )', c)])
        # One budget slice per timed command (each command's own timeout is sliced).
        slices = [c for c in codes if re.search(r'\bslice\b', c) and not c.strip().startswith('slice()')]
        self.assertEqual(len(slices), len(timed), (slices, timed))
        self.assertEqual(re.findall(r'^SURVEY_SECONDS=(\d+)$', PAYLOAD.read_text(), re.M), ['1200'])
        self.assertIn('renice -n 19 -p $$ >/dev/null 2>&1; niced=$?', codes)
        self.assertIn('ionice -c 3 -p $$ >/dev/null 2>&1; ioniced=$?', codes)

    def test_host_checks_come_first_and_output_is_bounded(self):
        text = PAYLOAD.read_text()
        body = text[text.index('set -u'):]
        host = body.index("[ \"$(id -u)\" = 0 ] || refuse 'run as root'")
        self.assertLess(host, body.index('= agents-cloud-m0-02 ]'))
        self.assertLess(body.index('= agents-cloud-m0-02 ]'), body.index('= %s ]' % LAB02_UUID))
        first_action = min(body.index(x) for x in ('date -u', 'df ', 'du ', 'find ', 'findmnt', 'cat /proc', 'renice', 'ionice'))
        self.assertLess(body.index('= %s ]' % LAB02_UUID), first_action)
        self.assertTrue(body.rstrip().endswith('} 2>&1 | bounded 1600'))
        for n, line, code in code_lines():
            if re.match(r'\s*(df|findmnt -rn -o TARGET,SOURCE|lsblk|losetup|swapon|xfs_info|xfs_quota|journalctl)\b', line):
                self.assertRegex(line, r'\| clean \| bounded \d+$', n)

    def test_readme_and_runbook_rows(self):
        readme = (LAB / 'm5_lab02' / 'README.md').read_text()
        self.assertIn('`disk-survey.sh`', readme)
        runbook = (ROOT / 'docs/runbooks/m5-lab02-installed-transition.md').read_text()
        section = runbook[runbook.index('## Pins of the committed M5 files'):]
        section = section[:section.index('\n## ', 5)]
        rows = dict(re.findall(r'^\| `(scripts/lab/m5_lab02/disk-survey\.sh|scripts/lab/test_m5_lab02_disk_survey\.py)`[^|]*\| `([^`]+)` \|$',
                               section, re.M))
        self.assertEqual(set(rows), {'scripts/lab/m5_lab02/disk-survey.sh', 'scripts/lab/test_m5_lab02_disk_survey.py'})
        for path, value in rows.items():
            if value != '<pinned at merge>':
                self.assertEqual(value, sha(ROOT / path), path)


class Relocated(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(os.path.realpath(self.tmp.name))
        self.root, self.bin, self.log = base / 'root', base / 'bin', base / 'calls'
        self.home = base / 'home'  # the Mac's python3 writes caches below HOME; keep them out of the surveyed root
        self.home.mkdir()
        self.write(self.at('/etc/hostname'), 'agents-cloud-m0-02\n')
        self.write(self.at('/sys/class/dmi/id/product_uuid'), LAB02_UUID.upper() + '\n')
        self.write(self.at('/proc/sys/kernel/random/boot_id'), LAB02_BOOT + '\n')
        self.write(self.at('/proc/uptime'), '12345.67 4321.00\n')
        for name, text in FAKES.items():
            self.write(self.bin / name, text, 0o755)
        # Lab02-like trees: the data XFS, releases, candidates, anchors, dumps.
        self.data = self.at('/var/lib/agents-cloud')
        self.write(self.data / 'desktop-images/candidate-tdhzf2wX/root.ext4', b'\0' * 8192)
        self.sparse(self.data / 'm5-image/workspace.xfs', 300 << 20)
        self.write(self.at('/opt/agents-cloud-lab/release-m3-85718976-20261119/extracted/bin/node-agent'), b'x' * 4096)
        self.write(self.at('/opt/agents-cloud-lab/m3-teardown-20261119/state/database.dump'), b'd' * 539463, 0o400)
        self.write(self.at('/opt/agents-cloud-lab/m3-teardown-20261118/state/database.dump'), b'd' * 556900, 0o400)
        self.write(self.at('/opt/agents-cloud-lab/m3-teardown-20261119/state/manifest.json'), SECRET)
        for anchor in ('/etc/.agents-cloud-recovery-m3-20261119', '/opt/.agents-cloud-recovery-m3-20261119',
                       '/var/lib/.agents-cloud-recovery-m3-20261119', '/var/lib/agents-cloud/.recovery-m3-20261119',
                       '/var/lib/agents-cloud/.recovery-d03d'):
            self.write(self.at(anchor) / 'control-plane-configuration/private/ca-key.pem', SECRET + '\n')
            os.chmod(str(self.at(anchor)), 0o700)
        self.write(self.at('/var/lib/agents-cloud/.recovery-m3-20261119/m3-desktop-runtime/workspace/memory.bin'), b'm' * 65536)
        self.write(self.at('/var/log/journal/x/system.journal'), b'j' * 2048)
        self.write(self.at('/var/lib/postgresql/16/main/base/1'), b'p' * 1024)
        self.write(self.at('/var/lib/agents-cloud/bad\x1bname/f'), b'b')
        self.at('/usr/share').mkdir(parents=True)
        os.symlink('usr/bin', str(self.at('/bin')))
        # Large files outside the directories the trees list: at /'s top level and below /mnt.
        self.sparse(self.at('/swap.img'), 512 << 20)
        self.sparse(self.at('/mnt/stray/old.raw'), 400 << 20)
        # / is a real mount, as on lab02 (ext4 vda1); the data XFS is its own mount.
        self.env = {'FAKE_XFS': str(self.data), 'FAKE_EXT': '%s:%s' % (self.root, self.at('/boot'))}

    def tearDown(self):
        self.tmp.cleanup()

    @staticmethod
    def write(path, data, mode=0o600):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(data) if isinstance(data, str) else path.write_bytes(data)
        os.chmod(str(path), mode)
        return path

    @staticmethod
    def sparse(path, size):
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(str(path), 'wb') as f:
            f.truncate(size)

    def at(self, lab_path):
        return self.root / lab_path.lstrip('/')

    def send(self, budget=None, **env):
        text = PATH_RE.sub(lambda m: str(self.root) + m.group(0), PAYLOAD.read_text())
        if budget is not None:
            self.assertEqual(text.count('\nSURVEY_SECONDS=1200\n'), 1)
            text = text.replace('\nSURVEY_SECONDS=1200\n', '\nSURVEY_SECONDS=%d\n' % budget)
        full = {'PATH': '%s:/usr/bin:/bin:/usr/sbin:/sbin' % self.bin, 'HOME': str(self.home), 'LC_ALL': 'C',
                'FAKE_LOG': str(self.log)}
        full.update(self.env)
        full.update(env)
        return subprocess.run([BASH, '-c', text], capture_output=True, text=True, timeout=120, env=full)

    def calls(self):
        return self.log.read_text() if self.log.exists() else ''

    def snapshot(self):
        out = {}
        for d, dirs, files in os.walk(str(self.root)):
            for n in dirs + files:
                st = os.lstat(os.path.join(d, n))
                out[os.path.join(d, n)] = (st.st_mode, st.st_size, st.st_mtime_ns, st.st_blocks)
        return out


class HostChecks(Relocated):
    def test_refuses_before_running_anything(self):
        result = self.send(FAKE_UID='1000')
        self.assertEqual((result.returncode, result.stdout), (2, 'refused: run as root\n'))
        self.assertEqual(self.calls(), 'id -u\n')
        self.log.unlink()
        self.write(self.at('/etc/hostname'), 'agents-cloud-m0-01\n')
        result = self.send()
        self.assertEqual((result.returncode, result.stdout), (2, 'refused: not lab02 (hostname)\n'))
        self.write(self.at('/etc/hostname'), 'agents-cloud-m0-02\n')
        self.write(self.at('/sys/class/dmi/id/product_uuid'), '00000000-0000-0000-0000-000000000000\n')
        result = self.send()
        self.assertEqual((result.returncode, result.stdout), (2, 'refused: not lab02 (SMBIOS UUID)\n'))
        self.assertEqual(set(self.calls().splitlines()), {'id -u'})

    def test_plain_send_off_lab02_refuses(self):
        result = subprocess.run([BASH, '-c', PAYLOAD.read_text()], capture_output=True, text=True, timeout=30,
                                env={'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'LC_ALL': 'C'})
        self.assertEqual(result.returncode, 2)
        self.assertIn(result.stdout, ('refused: run as root\n', 'refused: not lab02 (hostname)\n'))


class Survey(Relocated):
    def run_ok(self, budget=None, **env):
        before = self.snapshot()
        result = self.send(budget, **env)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stderr, '')
        self.assertEqual(self.snapshot(), before, 'the payload changed the tree')
        return result.stdout

    def test_sections_identity_and_bounds(self):
        out = self.run_ok()
        lines = out.splitlines()
        self.assertRegex(lines[0], r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$')
        self.assertEqual(lines[1], 'boot_id=' + LAB02_BOOT)
        self.assertEqual(lines[2], 'uptime_seconds=12345.67')
        self.assertEqual(lines[3], 'priority renice_status=0 ionice_status=0 budget_seconds=1200')
        positions = [lines.index(s) for s in SECTIONS]
        self.assertEqual(positions, sorted(positions))
        self.assertEqual(lines[-1], '===END')
        self.assertTrue(all(len(line) <= 300 for line in lines))
        self.assertTrue(all(re.fullmatch(r'[ -~\t]*', line) for line in lines), 'non-printable output')
        self.assertNotIn(SECRET, out)
        self.assertIn('df line for -B1 -T -x tmpfs', out)
        self.assertIn('df line for -B1 -T -t tmpfs -t devtmpfs?', out)  # ESC filtered
        self.assertIn('xfs=%s' % self.data, out)
        self.assertIn('Project quota state on %s' % self.data, out)
        self.assertIn('#0 report -p -n -b -N used for %s' % self.data, out)

    def test_trees_anchors_dumps_and_large_files(self):
        out = self.run_ok()
        r = str(self.root)
        self.assertIn('top=%s/bin symlink' % r, out)
        self.assertIn('top=%s/srv absent' % r, out)
        self.assertRegex(out, r'top=%s/usr kib=\d+' % re.escape(r))
        self.assertIn('tree=%s/var/lib/docker absent' % r, out)
        self.assertIn('tree=%s/var/lib/agents-cloud depth=3 on=%s xfs' % (r, self.data), out)
        self.assertIn('tree=%s/opt depth=3 on=' % r, out)
        self.assertRegex(out, r'\n\d+\t%s/var/lib/agents-cloud/bad\?name\n' % re.escape(r))
        self.assertRegex(out, r'\n\d+\t%s/opt/agents-cloud-lab/m3-teardown-20261119/state\n' % re.escape(r))
        self.assertGreaterEqual(out.count('du_status=0'), 10)
        # The sparse 300 MiB image: apparent far above allocated, and listed as a large file.
        m = re.search(r'totals=%s allocated_kib=(\d+) apparent_kib=(\d+)' % re.escape(str(self.data)), out)
        self.assertIsNotNone(m)
        self.assertGreater(int(m.group(2)), 300 * 1024)
        self.assertLess(int(m.group(1)), 1024)
        self.assertEqual(len(re.findall(r'^314572800 \d+ %s/m5-image/workspace.xfs$' % re.escape(str(self.data)), out, re.M)), 1)
        # Large files anywhere on / (not only below the listed directories), largest first.
        large = re.findall(r'^(\d+) \d+ (\S+)$', out[out.index('===LARGE-FILES'):], re.M)
        self.assertEqual(large, [('536870912', r + '/swap.img'), ('419430400', r + '/mnt/stray/old.raw'),
                                 ('314572800', str(self.data) + '/m5-image/workspace.xfs')])
        self.assertRegex(out, r'top=%s/mnt kib=\d+' % re.escape(r))
        self.assertIn('top=%s/media absent' % r, out)
        # Every anchor, with mode, totals and a depth-2 du; contents never read.
        anchors = re.findall(r'^anchor=(\S+) mode=(\S+) ', out, re.M)
        self.assertEqual([a for a, _ in anchors], [r + '/etc/.agents-cloud-recovery-m3-20261119', r + '/opt/.agents-cloud-recovery-m3-20261119',
                                                   r + '/var/lib/.agents-cloud-recovery-m3-20261119',
                                                   r + '/var/lib/agents-cloud/.recovery-d03d',
                                                   r + '/var/lib/agents-cloud/.recovery-m3-20261119'])
        self.assertEqual({m for _, m in anchors}, {'700'})
        self.assertIn('anchors_total=5', out)
        self.assertRegex(out, r'totals=%s/var/lib/agents-cloud/\.recovery-m3-20261119 allocated_kib=\d+ apparent_kib=\d+' % re.escape(r))
        self.assertRegex(out, r'\n\d+\t%s/var/lib/agents-cloud/\.recovery-m3-20261119/m3-desktop-runtime/workspace\n' % re.escape(r))
        self.assertNotRegex(out, r'memory\.bin|ca-key\.pem')
        # Dumps: sizes, mode and paths, largest first.
        dumps = re.findall(r'^(\d+) \d+ (\d+) \S+ (\S+database\.dump)$', out, re.M)
        self.assertEqual(dumps, [('556900', '400', r + '/opt/agents-cloud-lab/m3-teardown-20261118/state/database.dump'),
                                 ('539463', '400', r + '/opt/agents-cloud-lab/m3-teardown-20261119/state/database.dump')])
        self.assertEqual(out.count('find_status=0'), 2)

    def test_only_expected_commands_with_read_only_arguments(self):
        self.run_ok()
        tools = {line.split(' ', 1)[0] for line in self.calls().splitlines()}
        self.assertEqual(tools, {'id', 'df', 'findmnt', 'lsblk', 'losetup', 'swapon', 'xfs_info', 'xfs_quota', 'journalctl',
                                 'timeout', 'du', 'stat', 'find', 'renice', 'ionice'})
        for line in self.calls().splitlines():
            if line.startswith('timeout '):
                self.assertRegex(line, r'^timeout -k 10 300 (du|find) ')
            if line.startswith('du '):
                self.assertRegex(line, r'^du -x -k (-s|-s --apparent-size|--max-depth=[0-3]) /')
            if line.startswith('find '):
                self.assertIn(' -xdev ', line)

    def test_no_anchor_no_dump_and_no_xfs(self):
        for anchor in ('/etc/.agents-cloud-recovery-m3-20261119', '/opt/.agents-cloud-recovery-m3-20261119',
                       '/var/lib/.agents-cloud-recovery-m3-20261119', '/var/lib/agents-cloud/.recovery-m3-20261119',
                       '/var/lib/agents-cloud/.recovery-d03d'):
            subprocess.run(['rm', '-rf', str(self.at(anchor))], check=True)
        subprocess.run(['rm', '-rf', str(self.at('/opt/agents-cloud-lab'))], check=True)
        out = self.run_ok(FAKE_XFS='')
        self.assertIn('anchors_total=0', out)
        self.assertIn('dump_roots=none', out)
        self.assertIn('totals=%s/opt/agents-cloud-lab absent' % self.root, out)
        self.assertNotIn('xfs=', out)
        self.assertTrue(out.endswith('===END\n'))

    def test_at_most_24_anchors_are_listed_but_all_are_counted(self):
        for i in range(30):
            self.at('/var/lib/agents-cloud/.recovery-x%02d' % i).mkdir()
        out = self.run_ok()
        self.assertEqual(len(re.findall(r'^anchor=', out, re.M)), 24)
        self.assertIn('anchors_total=35', out)
        self.assertTrue(out.endswith('===END\n'))

    def test_exhausted_budget_skips_every_traversal(self):
        out = self.run_ok(budget=5)
        self.assertFalse(re.search(r'^(timeout|du|find) ', self.calls(), re.M), self.calls())
        skipped = re.findall(r'^budget_exhausted=(.*)$', out, re.M)
        self.assertIn('large-files', skipped)
        self.assertIn('dumps', skipped)
        self.assertIn('tree %s/var/lib/agents-cloud' % self.root, skipped)
        self.assertIn('top %s/usr' % self.root, skipped)
        self.assertIn('anchor %s/var/lib/agents-cloud/.recovery-d03d' % self.root, skipped)
        self.assertNotIn('du_status=', out)
        self.assertNotIn('find_status=', out)
        self.assertTrue(out.endswith('===END\n'))

    def test_budget_shrinks_timeouts_then_skips(self):
        out = self.run_ok(budget=13, FAKE_TIMEOUT_SLEEP='1')
        limits = [int(x) for x in re.findall(r'^timeout -k 10 (\d+) ', self.calls(), re.M)]
        self.assertTrue(limits, self.calls())
        self.assertTrue(all(10 <= x <= 13 for x in limits), limits)
        self.assertLess(len(limits), 6)
        self.assertIn('budget_exhausted=', out)
        self.assertIn('budget_exhausted=large-files', out)
        self.assertTrue(out.endswith('===END\n'))

    def test_timeouts_print_their_status(self):
        out = self.run_ok(FAKE_TIMEOUT_STATUS='124')
        self.assertGreaterEqual(out.count('du_status=124'), 10)
        self.assertEqual(out.count('find_status=124'), 2)
        self.assertRegex(out, r'totals=\S+ allocated_kib=unreadable apparent_kib=unreadable')

    def test_sections_and_whole_output_are_bounded(self):
        out = self.run_ok(FAKE_FLOOD='100', FAKE_DU_FLOOD='100')
        lines = out.splitlines()
        self.assertIn('lines_truncated=', out)
        df = lines[lines.index('===FILESYSTEMS') + 1:lines.index('===FILESYSTEMS-HUMAN')]
        self.assertEqual(len(df), 41)
        self.assertEqual(df[-1], 'lines_truncated=61')
        tree = lines[lines.index('===TREES'):]
        first = tree[1:tree.index(next(x for x in tree if x.startswith('du_status=')))]
        self.assertEqual(len(first), 62)  # the tree= line, 60 rows, the truncation line
        for i in range(30):
            a = self.at('/var/lib/agents-cloud/.recovery-x%02d' % i)
            a.mkdir()
        out = self.run_ok(FAKE_FLOOD='100', FAKE_DU_FLOOD='100', FAKE_XFS=':'.join([str(self.data)] * 10))
        lines = out.splitlines()
        self.assertEqual(sum(1 for x in lines if x.startswith('xfs=')), 8)
        self.assertEqual(len(lines), 4 + 1600 + 1)  # date, boot_id, uptime, priority
        self.assertRegex(lines[-1], r'^lines_truncated=\d+$')
        self.assertNotIn('===END', lines)


if __name__ == '__main__':
    unittest.main()
