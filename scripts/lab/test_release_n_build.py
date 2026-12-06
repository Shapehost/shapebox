#!/usr/bin/env python3
"""Tests for scripts/lab/release_n_build.py (LW1 B.1 build and sign helper).

Python 3.9, standard library only. Run from anywhere:
  /usr/bin/python3 -I -B scripts/lab/test_release_n_build.py
Every host command (git, go, docker, vmctl) goes to a recording fake; the fake
docker build writes a synthetic out.tar. Nothing is built and no key is made.

RELEASE_N_REAL_REPRO=1 additionally runs the real reproducibility check: the
release-build of this checkout's HEAD, twice, natively with the Mac go1.27.3,
signed with a throwaway key in a private temporary directory (removed after),
and compares every output SHA-256 with compare_builds (about 5-10 minutes).
"""
import base64
import contextlib
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

LAB = Path(__file__).resolve().parent
sys.path.insert(0, str(LAB))

import release_n_build as tool  # noqa: E402
import test_release_n_migrations as mtest  # noqa: E402

ROOT = LAB.parents[1]
REV = '0123abcd' + '5' * 32
DAY = '20261127'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def release_files(cfg, **tweak):
    """name -> bytes of one synthetic release-build output directory."""
    base = cfg.base
    archive = tweak.get('archive', b'archive-bytes')
    companion = b'companion-vmctl'
    files = [{'path': p, 'sha256': sha(p.encode())} for p in tool.BINARIES if p not in tweak.get('drop', ())]
    for f in files:
        if f['path'] == 'bin/vmctl':
            f['sha256'] = sha(companion)
    files += [{'path': p, 'sha256': s} for p, s in tool.UNIT_PINS.items()]
    for f in files:
        f['sha256'] = tweak.get('pins', {}).get(f['path'], f['sha256'])
    manifest = {'format': tweak.get('format', 1), 'version': tweak.get('version', cfg.version), 'source_commit': tweak.get('source_commit', cfg.rev),
                'go_version': 'go1.27.3', 'archive': {'sha256': sha(archive)}, 'files': files}
    return {base + '.tar.gz': archive, base + '.manifest.json': json.dumps(manifest).encode(),
            base + '.manifest.sig': b'sig', base + '.vmctl': companion}


def out_tar(path, cfg, differ=False, extra=None, upgrade=tool.UPGRADE_CHECK_REFUSAL, **tweak):
    entries = {'./release-signing-test.pub.pem': b'-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n',
               './guest-bootstrap': b'bootstrap', './reboot-inventory-inspect': b'inspect', './upgrade-check-dry.txt': (upgrade + '\n').encode()}
    for b in ('a', 'b'):
        files = release_files(cfg, **tweak)
        if differ and b == 'b':
            files[cfg.base + '.manifest.sig'] = b'other'
        entries.update({'./build-%s/%s' % (b, n): data for n, data in files.items()})
        entries['./build-%s.result.json' % b] = b'{}'
    entries.update(extra or {})
    with tarfile.open(path, 'w') as tar:
        for name in ('.', './build-a', './build-b'):
            info = tarfile.TarInfo(name)
            info.type, info.mode = tarfile.DIRTYPE, 0o700
            tar.addfile(info)
        for name, data in sorted(entries.items()):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))


class FakeHost(tool.Runner):
    """Simulates git, go, docker and vmctl; records every command line."""

    def __init__(self, cfg, missing=(), dirty=False, migrations=None, wrong_version_ok=False, receipt_rev=None,
                 vmctl_info=None, **tar):
        super().__init__(dry_run=False)
        self.cfg, self.missing, self.dirty, self.tar = cfg, set(missing), dirty, tar
        self.migrations = migrations or mtest.NAMES
        self.wrong_version_ok, self.receipt_rev = wrong_version_ok, receipt_rev
        self.vmctl_info = vmctl_info
        self.argvs = []

    def __call__(self, *argv, stdin=None, stdout=None, cwd=None, env=None, check=True, text=True):
        argv = [str(a) for a in argv]
        self.argvs.append(argv)
        self.commands.append(' '.join(argv))
        rc, out = 0, ''
        cfg = self.cfg
        if argv[0] == 'git' and 'worktree' in argv:
            mtest.fixture(argv[-2], self.migrations)
        elif argv[0] == 'git' and 'merge-base' in argv:
            rc = 1 if argv[-2] in self.missing else 0
        elif argv[0] == 'git' and argv[-2:] == ['rev-parse', 'HEAD']:
            out = cfg.rev + '\n'
        elif argv[0] == 'git' and 'status' in argv:
            out = '?? x\n' if self.dirty else ''
        elif argv[0] == 'git' and 'archive' in argv:
            Path(argv[argv.index('-o') + 1]).write_bytes(b'tar')
        elif argv[0] == str(cfg.mac_go) and argv[1] == 'build':
            Path(argv[argv.index('-o') + 1]).write_bytes(b'mac-vmctl')
        elif argv[0] == str(cfg.mac_go) and argv[1] == 'version':
            out = self.vmctl_info if self.vmctl_info is not None else (
                '%s: go1.27.3\n\tbuild\tvcs.revision=%s\n\tbuild\tvcs.modified=false\n' % (argv[-1], cfg.rev))
        elif argv[0] == 'docker' and 'none' in argv:
            out_tar(stdout, cfg, **self.tar)
            stdout = None
        elif argv[0].endswith('vmctl-darwin') and argv[1:3] == ['release', 'verify']:
            version = argv[argv.index('--version') + 1]
            if version == cfg.version or self.wrong_version_ok:
                out = json.dumps({'operation': 'verify', 'manifest': {'source_commit': self.receipt_rev or cfg.rev, 'version': cfg.version}})
            else:
                rc = 1
        if stdout:
            Path(stdout).write_bytes(b'x')
        if check and rc != 0:
            raise tool.Refused('%s exited %d' % (argv[0], rc))
        return subprocess.CompletedProcess(argv, rc, out, '')

    def ran(self, word):
        return [a for a in self.argvs if word in a]


@contextlib.contextmanager
def setup(**host):
    with tempfile.TemporaryDirectory() as d:
        tools = Path(d) / 'tools'
        tools.mkdir()
        cfg = tool.Config(str(Path(d) / 'K'), REV, DAY, str(tools), 'disposable-lab', mac_go='/fake/go')
        yield cfg, FakeHost(cfg, **host)


def main(*argv, runner=None):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = tool.main(list(argv), runner=runner)
    return rc, out.getvalue(), err.getvalue()


class KeyTests(unittest.TestCase):
    def test_only_the_disposable_lab_key_proceeds(self):
        self.assertEqual(tool.check_key('disposable-lab', None), '/k/release-signing-test.key')
        self.assertEqual(tool.check_key('disposable-lab', '/k/release-signing-test.key'), '/k/release-signing-test.key')

    def test_custodian_and_other_modes_refuse(self):
        with self.assertRaisesRegex(tool.Refused, 'custodian'):
            tool.check_key('custodian', None)
        for mode in ('', 'disposable', 'Disposable-lab', 'lab', 'production'):
            with self.assertRaises(tool.Refused, msg=mode):
                tool.check_key(mode, None)

    def test_any_other_key_path_refuses(self):
        for path in ('/Users/x/release.key', '/k/other.key', '/k/release-signing-test.key ', 'k/release-signing-test.key',
                     '/k//release-signing-test.key', '/custody/release.pem', ''):
            with self.assertRaises(tool.Refused, msg=path):
                tool.check_key('disposable-lab', path)

    def test_key_refusal_happens_before_anything_is_created(self):
        with tempfile.TemporaryDirectory() as d:
            for extra in (['--key-mode', 'custodian'], ['--key-mode', 'disposable-lab', '--signing-key-file', d + '/k.pem']):
                rc, _, err = main('build', '--checkout', d, '--rev', REV, '--day', DAY, '--tools', d, *extra)
                self.assertEqual(rc, 2, extra)
                self.assertIn('refused', err)
            self.assertEqual(os.listdir(d), [])

    def test_build_script_generates_and_uses_only_the_disposable_key_in_the_container(self):
        s = tool.BUILD_SH
        self.assertIn('openssl genpkey -algorithm ed25519 -out /k/release-signing-test.key', s)
        self.assertEqual(s.count('--signing-key-file /k/release-signing-test.key'), 1)
        # Release N stays manifest format 1: the M5 payload's pinned bootstrap helper accepts only that.
        self.assertEqual(tool.MANIFEST_FORMAT, 1)
        self.assertEqual(s.count('--go /usr/local/go/bin/go --manifest-format 1 > /out/build-$b.result.json'), 1)
        self.assertNotIn('@KEY@', s)
        self.assertIn('tar -C /out -cf - .', s)
        self.assertIn('diff -r /out/build-a /out/build-b', s)
        self.assertIn('for t in guest-bootstrap reboot-inventory-inspect; do', s)
        self.assertIn('cmp /k/$t-a /k/$t-b', s)
        # Only the public key is written to /out.
        self.assertNotRegex(s, r'/out/[^ ]*\.key')
        self.assertEqual(subprocess.run(['/bin/sh', '-n', '-c', s]).returncode, 0)


class PlanTests(unittest.TestCase):
    def test_plan_creates_nothing_and_lists_the_m3_c1_order(self):
        with tempfile.TemporaryDirectory() as d:
            rc, out, err = main('plan', '--checkout', d, '--rev', REV, '--day', DAY, '--tools', d, '--key-mode', 'disposable-lab',
                                runner=tool.Runner(dry_run=True))
            self.assertEqual(rc, 0, err)
            self.assertEqual(os.listdir(d), [])
            plan = json.loads(out)
            lines = plan['plan']
            self.assertEqual(plan['version'], 'v0.0.0-lab+m5.0123abcd')
            self.assertTrue(plan['release_directory'].endswith('/release-n-0123abcd-20261127'))
            order = ['worktree add', 'merge-base', 'go1.27.3', 'volume create', 'pack-objects', '--network none', 'volume rm', 'release verify']
            positions = [next(i for i, l in enumerate(lines) if w in l) for w in order]
            self.assertEqual(positions, sorted(positions))
            self.assertEqual(sum('merge-base' in l for l in lines), len(tool.REQUIRED_MERGES))
            build = [l for l in lines if '--network none' in l]
            self.assertEqual(len(build), 1)
            self.assertIn('release-n-0123abcd-gomod:/root/go/pkg/mod:ro', build[0])
            self.assertNotIn('--privileged', ' '.join(lines))
            self.assertTrue(any('--version v0.0.0-lab+m5.00000000' in l for l in lines))


class BuildTests(unittest.TestCase):
    def test_successful_build_records_every_hash_and_the_migration_list(self):
        with setup() as (cfg, host):
            out = tool.build(cfg, host)
            r = cfg.release
            self.assertEqual(oct(r.stat().st_mode & 0o777), '0o700')
            record = json.loads((r / 'release-n-build.json').read_text())
            self.assertEqual(record, json.loads(json.dumps(out)))
            self.assertTrue(record['reproducible'])
            self.assertEqual(record['key_mode'], 'disposable-lab')
            self.assertFalse(record['private_key_left_container'])
            self.assertEqual(record['migrations']['count'], 3)
            self.assertEqual(set(record['hashes']), {'archive', 'manifest', 'signature', 'companion'})
            self.assertIn('bin/control-plane-recovery', record['manifest_files'])
            self.assertEqual(record['upgrade_check_dry']['stderr'], tool.UPGRADE_CHECK_REFUSAL)
            self.assertEqual(record['release_verify'], dict(record['release_verify'], verified=True, wrong_version_refused=True))
            self.assertEqual(record['mac_vmctl_sha256'], sha(b'mac-vmctl'))
            self.assertEqual(record['reboot_inventory_inspect_sha256'], sha(b'inspect'))
            self.assertFalse((r / 'tools' / 'vmctl-darwin-2').exists())
            self.assertFalse((r / 'src.tar').exists())
            self.assertEqual((r / 'migrations.txt').read_text(), ''.join(n + '\n' for n in mtest.NAMES))
            # The module volume is removed; the build container has no network and no writable mount.
            self.assertTrue(host.ran('rm'))
            [build] = [a for a in host.argvs if 'none' in a]
            self.assertEqual([build[i + 1] for i, a in enumerate(build) if a == '-v'], ['release-n-0123abcd-gomod:/root/go/pkg/mod:ro'])
            # check re-derives the same record from R without docker.
            again = FakeHost(cfg)
            self.assertEqual(tool.check_release(cfg, again, r / 'tools' / 'vmctl-darwin'), out)
            self.assertFalse(again.ran('docker'))

    def test_existing_release_directory_refuses(self):
        with setup() as (cfg, host):
            cfg.release.mkdir()
            with self.assertRaisesRegex(tool.Refused, 'already exists'):
                tool.build(cfg, host)
            self.assertEqual(host.argvs, [])

    def test_source_refusals_stop_before_docker(self):
        dup = mtest.NAMES + ['0003_release_security_floor.sql']
        for kwargs, message in ((dict(missing=('78a9fc05',)), 'lacks required merges: 78a9fc05'),
                                (dict(dirty=True), 'not clean'), (dict(migrations=dup), 'duplicate migration numbers 0003')):
            with setup(**kwargs) as (cfg, host):
                with self.assertRaisesRegex(tool.Refused, message):
                    tool.build(cfg, host)
                self.assertFalse(host.ran('docker'), kwargs)

    def test_mac_vmctl_must_name_rev_unmodified_with_go1_27_3(self):
        for info in ('vcs.revision=%s\nvcs.modified=true\ngo1.27.3' % REV, 'vcs.revision=%s\nvcs.modified=false\ngo1.27.3' % ('f' * 40),
                     'vcs.revision=%s\nvcs.modified=false\ngo1.27.2' % REV):
            with setup(vmctl_info=info) as (cfg, host):
                with self.assertRaises(tool.Refused, msg=info):
                    tool.build(cfg, host)
                self.assertFalse(host.ran('docker'))

    def test_output_refusals(self):
        cases = [(dict(differ=True), 'two release builds differ'),
                 (dict(extra={'./release-signing-test.key': b'k'}), 'unexpected output entry'),
                 (dict(extra={'./build-a/k.pem': b'-----BEGIN PRIVATE KEY-----\n'}), 'private key'),
                 (dict(extra={'./build-a/release-signing-test.key': b'raw'}), 'private key in the output'),
                 # past the first 64 bytes (the original check read only those)
                 (dict(extra={'./build-a.result.json': b'{' + b' ' * 4096 + b'"k":"-----BEGIN PRIVATE KEY-----"}'}), 'private key material'),
                 (dict(extra={'./build-a/x.bin': b'\0' * 100 + bytes.fromhex('302e020100300506032b657004220420') + b'\1' * 32}), 'private key material'),
                 (dict(source_commit='f' * 40), 'source_commit'),
                 (dict(version='v0.0.0-lab+m5.ffffffff'), 'manifest version'),
                 # release-build's default since 2026-12-06; the pinned bootstrap helper refuses it
                 (dict(format=3), 'manifest format is not 1'),
                 (dict(format=2), 'manifest format is not 1'),
                 (dict(format='1'), 'manifest format is not 1'),
                 (dict(format=True), 'manifest format is not 1'),
                 (dict(drop=('bin/control-plane-recovery',)), 'lacks bin/control-plane-recovery'),
                 (dict(pins={'share/systemd/agents-cloud-control-plane.service': '0' * 64}), 'stop B'),
                 (dict(upgrade='control-plane-recovery: unknown command'), 'upgrade-check dry step'),
                 (dict(wrong_version_ok=True), 'accepted a wrong version'),
                 (dict(receipt_rev='f' * 40), 'receipt does not name REV')]
        for kwargs, message in cases:
            with setup(**kwargs) as (cfg, host):
                with self.assertRaisesRegex(tool.Refused, message, msg=kwargs):
                    tool.build(cfg, host)
                self.assertFalse((cfg.release / 'release-n-build.json').exists())


class ReproducibilityTests(unittest.TestCase):
    def tree(self, root, files):
        for name, data in files.items():
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_bytes(data)

    def test_identical_builds_pass_and_any_byte_or_name_difference_refuses(self):
        files = {'a.tar.gz': b'1', 'a.manifest.json': b'2', 'sbom/x.json': b'3'}
        for change in (None, ('a.tar.gz', b'9'), ('extra', b''), ('sbom/x.json', b'4')):
            with tempfile.TemporaryDirectory() as d:
                r = Path(d)
                self.tree(r / 'build-a', files)
                other = dict(files)
                if change:
                    other[change[0]] = change[1]
                self.tree(r / 'build-b', other)
                if change is None:
                    self.assertEqual(tool.compare_builds(r), {k: sha(v) for k, v in files.items()})
                else:
                    with self.assertRaisesRegex(tool.Refused, 'differ', msg=change):
                        tool.compare_builds(r)

    @unittest.skipUnless(os.environ.get('RELEASE_N_REAL_REPRO') == '1', 'set RELEASE_N_REAL_REPRO=1 for the real two-build check')
    def test_real_release_build_twice_gives_the_same_sha256s(self):
        go = tool.MAC_GO
        self.assertTrue(go.is_file(), go)
        base = Path.home() / '.cache'
        base.mkdir(mode=0o700, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=str(base)) as d:
            r = Path(d)
            os.chmod(r, 0o700)
            src = r / 'src'
            head = subprocess.run(['git', '-C', str(ROOT), 'rev-parse', 'HEAD'], check=True, capture_output=True, text=True).stdout.strip()
            subprocess.run(['git', '-C', str(ROOT), 'worktree', 'add', '--detach', str(src), head], check=True, capture_output=True)
            try:
                env = {k: v for k, v in os.environ.items() if not k.startswith(('GO', 'GIT'))}
                env.update(GOTOOLCHAIN='local', PATH=str(go.parent) + ':' + env.get('PATH', ''))
                key = r / 'k' / 'disposable.key'
                key.parent.mkdir(mode=0o700)
                # Throwaway Ed25519 PKCS8 (fixed RFC 8410 prefix + 32 random bytes): the Mac's LibreSSL
                # cannot genpkey ed25519. Never used for anything but this comparison; removed below.
                der = bytes.fromhex('302e020100300506032b657004220420') + os.urandom(32)
                fd = os.open(str(key), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, 'w') as out:
                    out.write('-----BEGIN PRIVATE KEY-----\n%s\n-----END PRIVATE KEY-----\n' % base64.b64encode(der).decode())
                builder = r / 'k' / 'release-build'
                subprocess.run([str(go), 'build', '-trimpath', '-o', str(builder), './cmd/release-build'], cwd=str(src), env=env, check=True)
                version = 'v0.0.0-lab+m5.' + head[:8]
                for b in ('a', 'b'):
                    subprocess.run([str(builder), '--repository', str(src), '--output', str(r / ('build-' + b)), '--version', version,
                                    '--signing-key-file', str(key), '--go', str(go)], env=env, check=True, capture_output=True, timeout=1800)
                os.unlink(key)
                hashes = tool.compare_builds(r)
                manifest = json.loads((r / 'build-a' / ('agents-cloud-%s-linux-amd64.manifest.json' % version)).read_text())
                self.assertEqual(manifest['source_commit'], head)
                print('\nreal reproducibility: %d files identical; archive %s' % (
                    len(hashes), hashes['agents-cloud-%s-linux-amd64.tar.gz' % version]), file=sys.stderr)
            finally:
                subprocess.run(['git', '-C', str(ROOT), 'worktree', 'remove', '--force', str(src)], capture_output=True)


class RunnerTests(unittest.TestCase):
    def test_runner_refuses_to_overwrite_an_output_file(self):
        with tempfile.TemporaryDirectory() as d:
            target = Path(d) / 'out'
            target.write_text('keep')
            with self.assertRaises(FileExistsError):
                tool.Runner()('true', stdout=target)
            self.assertEqual(target.read_text(), 'keep')

    def test_runner_raises_refused_on_failure(self):
        with self.assertRaisesRegex(tool.Refused, 'exited 1'):
            tool.Runner()('false')
        self.assertEqual(tool.Runner()('false', check=False).returncode, 1)


if __name__ == '__main__':
    unittest.main()
