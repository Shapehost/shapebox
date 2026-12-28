#!/usr/bin/env python3
"""Tests for scripts/lab/release_n_build.py (LW1 B.1 build and sign helper).

Python 3.9, standard library only. Run from anywhere:
  /usr/bin/python3 -I -B scripts/lab/test_release_n_build.py
Every host command (git, go, docker, shapebox) goes to a recording fake; the fake
docker build writes a synthetic out.tar. Nothing is built and no key is made.

RELEASE_N_REAL_REPRO=1 additionally runs the real reproducibility check: the
build and check this checkout's HEAD with Docker, Mac go1.27.3 and OpenSSL.
The throwaway key stays in the offline container. The test removes its own
detached worktree and private output directory.
"""
import base64
import contextlib
import hashlib
import io
import json
import os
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
    archive = b'archive-bytes'
    companion = b'companion-shapebox PRIVATE KEY'  # Go binaries include the bare PEM type string.
    files = []
    for path in sorted(tool.RELEASE_FILES - set(tweak.get('drop', ()))):
        data = companion if path == 'bin/shapebox' else path.encode()
        digest = tool.FORMAT4_UNIT_PINS.get(path, sha(data))
        files.append({'path': path, 'size': len(data), 'mode': 0o755 if path in tool.BINARIES else 0o644,
                      'sha256': tweak.get('pins', {}).get(path, digest)})
    manifest = {'format': 4, 'product': 'shapebox', 'version': cfg.version, 'source_commit': cfg.rev,
                'go_version': 'go1.27.3', 'os': 'linux', 'arch': 'amd64', 'key_id': 'a' * 64,
                'archive': {'name': base + '.tar.gz', 'size': len(archive), 'sha256': sha(archive)}, 'files': files}
    for key in manifest.keys() & tweak.keys():
        manifest[key] = tweak[key]
    return {base + '.tar.gz': tweak.get('archive_bytes', archive), base + '.manifest.json': json.dumps(manifest).encode(),
            base + '.manifest.sig': b's' * 64, base + '.shapebox': tweak.get('companion_bytes', companion)}


def out_tar(path, cfg, differ=False, extra=None, upgrade=tool.UPGRADE_CHECK_REFUSAL, **tweak):
    entries = {'./release-signing-test.pub.pem': b'-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n',
               './guest-bootstrap': b'bootstrap', './reboot-inventory-inspect': b'inspect', './upgrade-check-dry.txt': (upgrade + '\n').encode()}
    for b in ('a', 'b'):
        files = release_files(cfg, **tweak)
        if differ and b == 'b':
            files[cfg.base + '.manifest.sig'] = b'other'
        entries.update({'./build-%s/%s' % (b, n): data for n, data in files.items()})
        stem = '/out/build-%s/%s' % (b, cfg.base)
        entries['./build-%s.result.json' % b] = json.dumps({
            'Archive': stem + '.tar.gz', 'Manifest': stem + '.manifest.json',
            'Signature': stem + '.manifest.sig', 'Companion': stem + '.shapebox',
        }).encode()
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


VERIFIER_BUILD = ('\tpath\tgithub.com/shapehost/shapebox/cmd/shapebox\n'
                  '\tbuild\tGOOS=darwin\n\tbuild\tGOARCH=arm64\n\tbuild\tCGO_ENABLED=0\n\tbuild\tvcs=git\n')


LINUX_GO = '/fake/linux/go'
LINUX_BUILD = VERIFIER_BUILD.replace('darwin', 'linux').replace('arm64', 'amd64')


class FakeHost(tool.Runner):
    """Simulates git, go, docker and shapebox; records every command line."""

    def __init__(self, cfg, missing=(), dirty=False, migrations=None, wrong_version_ok=False, receipt_rev=None,
                 shapebox_info=None, **tar):
        super().__init__(dry_run=False)
        self.cfg, self.missing, self.dirty, self.tar = cfg, set(missing), dirty, tar
        self.migrations = migrations or mtest.NAMES
        self.wrong_version_ok, self.receipt_rev = wrong_version_ok, receipt_rev
        self.shapebox_info = shapebox_info
        self.argvs = []
        self.linux_targets = []

    def __call__(self, *argv, stdin=None, stdout=None, cwd=None, env=None, check=True, text=True):
        argv = [str(a) for a in argv]
        self.argvs.append(argv)
        self.commands.append(' '.join(argv))
        rc, out, err = 0, '', ''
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
        elif argv[0] == str(cfg.verifier_go) and argv[1] == 'build':
            if argv[0] == LINUX_GO:
                self.linux_targets.append((env['GOOS'], env['GOARCH'], env['CGO_ENABLED']))
            binary = b'linux-shapebox' if argv[0] == LINUX_GO else b'mac-shapebox'
            path = Path(argv[argv.index('-o') + 1])
            path.write_bytes(binary)
            path.chmod(0o700)
        elif argv[0] == str(cfg.verifier_go) and argv[1] == 'version':
            build = LINUX_BUILD if argv[0] == LINUX_GO else VERIFIER_BUILD
            out = self.shapebox_info if self.shapebox_info is not None else (
                '%s: go1.27.3\n%s\tbuild\tvcs.revision=%s\n\tbuild\tvcs.modified=false\n' % (argv[-1], build, cfg.rev))
        elif argv[:3] == ['docker', 'volume', 'create']:
            out = 'd' * 64
        elif argv[0] == 'docker' and 'none' in argv:
            out_tar(stdout, cfg, **self.tar)
            stdout = None
        elif str(tool.BOOTSTRAP) in argv:
            companion = Path(argv[argv.index('--companion') + 1])
            out = json.dumps({'verified': True, 'executed': False, 'companion': str(companion),
                              'format': 4, 'version': cfg.version, 'sha256': tool.sha_file(companion),
                              'size': companion.stat().st_size})
        elif argv[0].endswith(('shapebox-darwin', 'shapebox-linux-amd64')) and argv[1:3] == ['release', 'verify']:
            version = argv[argv.index('--version') + 1]
            if version == cfg.version or self.wrong_version_ok:
                manifest = json.loads(Path(argv[argv.index('--manifest') + 1]).read_text())
                if self.receipt_rev:
                    manifest['source_commit'] = self.receipt_rev
                out = json.dumps({'operation': 'verify', 'manifest': manifest})
            else:
                rc, err = 1, 'release verify failed: invalid release artifact\n'
        if stdout:
            Path(stdout).write_bytes(b'x')
        if check and rc != 0:
            raise tool.Refused('%s exited %d' % (argv[0], rc))
        return subprocess.CompletedProcess(argv, rc, out, err)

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
        self.assertEqual(tool.MANIFEST_FORMAT, 4)
        self.assertIn('export HOME=/home/$b', s)
        self.assertIn('--repository /src-$b', s)
        self.assertEqual(s.count('--go /usr/local/go/bin/go --manifest-format 4 > /out/build-$b.result.json'), 1)
        self.assertNotIn('@KEY@', s)
        self.assertIn('tar -C /out -cf - .', s)
        self.assertIn('diff -r /out/build-a /out/build-b', s)
        self.assertIn('for t in guest-bootstrap reboot-inventory-inspect; do', s)
        self.assertIn('cmp /tmp/$t-a /tmp/$t-b', s)
        # Only the public key is written to /out.
        self.assertNotRegex(s, r'/out/[^ ]*\.key')
        self.assertEqual(subprocess.run(['/bin/sh', '-n', '-c', s]).returncode, 0)


class PlanTests(unittest.TestCase):
    def test_go_path_must_be_absolute_before_plan_or_build(self):
        for command in ('plan', 'build'):
            with self.subTest(command=command), setup() as (cfg, host):
                rc, _, err = main(command, '--checkout', str(cfg.checkout), '--rev', REV, '--day', DAY,
                                  '--tools', str(cfg.tools), '--key-mode', tool.KEY_MODE, '--mac-go', './go',
                                  runner=host)
                self.assertEqual(rc, 2)
                self.assertIn('Mac Go path must be absolute', err)
                self.assertEqual(host.argvs, [])
                self.assertFalse(cfg.release.exists())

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
            order = ['worktree add', 'merge-base', 'go1.27.3', 'volume create', 'pack-objects', '--network none', 'volume rm', 'verify-bootstrap-v4.py', 'release verify']
            positions = [next(i for i, l in enumerate(lines) if w in l) for w in order]
            self.assertEqual(positions, sorted(positions))
            self.assertEqual(sum('merge-base' in l for l in lines), len(tool.REQUIRED_MERGES))
            build = [l for l in lines if '--network none' in l]
            self.assertEqual(len(build), 1)
            self.assertIn('PLAN_MODULE_VOLUME:/root/go/pkg/mod:ro', build[0])
            self.assertIn('--tmpfs /k:', build[0])
            self.assertIn('shapebox-v0.0.0-lab+m5.0123abcd-linux-amd64.shapebox', ' '.join(lines))
            self.assertNotIn('--privileged', ' '.join(lines))
            self.assertTrue(any('--version v0.0.0-lab+m5.00000000' in l for l in lines))


class LinuxVerifierTests(unittest.TestCase):
    def linux_config(self, cfg):
        return tool.Config(cfg.checkout, REV, DAY, cfg.tools, tool.KEY_MODE,
                           linux_go=LINUX_GO, openssl='/usr/bin/openssl')

    def args(self, cfg):
        return ['--checkout', str(cfg.checkout), '--rev', REV, '--day', DAY,
                '--tools', str(cfg.tools), '--key-mode', tool.KEY_MODE,
                '--linux-go', LINUX_GO, '--openssl', '/usr/bin/openssl']

    def test_refuse_ambiguous_or_relative_toolchain(self):
        with setup() as (cfg, _):
            for options in (dict(linux_go='go'), dict(linux_go=LINUX_GO, mac_go='/fake/go')):
                with self.subTest(options=options), self.assertRaises(tool.Refused):
                    tool.Config(cfg.checkout, REV, DAY, cfg.tools, tool.KEY_MODE, **options)
                self.assertFalse(cfg.release.exists())

    def test_mixed_verifier_record_refused_before_execution(self):
        with setup() as (cfg, _):
            linux = self.linux_config(cfg)
            record = tool.build(linux, FakeHost(linux))
            record['mac_shapebox_sha256'] = record[linux.verifier_field]
            data = tool.record_text(record).encode()
            (cfg.release / 'release-n-build.json').write_bytes(data)
            again = FakeHost(linux)
            with self.assertRaisesRegex(tool.Refused, 'verifier profile'):
                tool.check_release(linux, again, sha(data))
            self.assertEqual(again.argvs, [])

    def test_linux_plan_does_not_create_outputs(self):
        with setup() as (cfg, _):
            rc, stdout, err = main('plan', *self.args(cfg), runner=tool.Runner(dry_run=True))
            self.assertEqual(rc, 0, err)
            plan = json.loads(stdout)
            self.assertEqual(plan['release_directory'], str(cfg.release))
            self.assertEqual(sum(line.startswith(LINUX_GO + ' build ') for line in plan['plan']), 2)
            self.assertTrue(any('shapebox-linux-amd64' in line and ' release verify ' in line
                                for line in plan['plan']))
            self.assertNotIn('shapebox-darwin', stdout)
            self.assertFalse(cfg.release.exists())

    def test_linux_double_build_and_offline_recheck(self):
        with setup() as (cfg, _):
            linux = self.linux_config(cfg)
            host = FakeHost(linux)
            rc, stdout, err = main('build', *self.args(cfg), runner=host)
            self.assertEqual(rc, 0, err)
            self.assertEqual(host.linux_targets, [('linux', 'amd64', '0')] * 2)
            verifier = cfg.release / 'tools' / 'shapebox-linux-amd64'
            self.assertEqual(host.ran('cmp'), [['cmp', str(verifier), str(verifier) + '-2']])
            self.assertFalse(Path(str(verifier) + '-2').exists())
            record = json.loads(stdout)
            self.assertEqual(record['linux_amd64_shapebox_sha256'], sha(b'linux-shapebox'))
            self.assertNotIn('mac_shapebox_sha256', record)
            again = FakeHost(linux)
            pin = sha(stdout.encode())
            self.assertEqual(main('check', *self.args(cfg), '--record-sha256', pin, runner=again), (0, stdout, ''))
            self.assertEqual(len(again.ran(str(verifier))), 2)
            self.assertFalse(again.ran('docker'))
            verifier.write_bytes(b'changed')
            again = FakeHost(linux)
            with self.assertRaises(tool.Refused):
                tool.check_release(linux, again, pin)
            self.assertEqual(again.argvs, [])

    def test_host_verifier_permissions_before_execution(self):
        for linux in (True, False):
            with self.subTest(linux=linux), setup() as (mac, _):
                cfg = self.linux_config(mac) if linux else mac
                record = tool.build(cfg, FakeHost(cfg))
                pin = sha(tool.record_text(record).encode())
                cfg.verifier.chmod(0o755)
                self.assertEqual(tool.check_release(cfg, FakeHost(cfg), pin), record)
                for mode in (0o600, 0o775, 0o757, 0o1755, 0o2755, 0o4755):
                    with self.subTest(mode=oct(mode)):
                        cfg.verifier.chmod(mode)
                        again = FakeHost(cfg)
                        with self.assertRaisesRegex(tool.Refused, 'unsafe host verifier permissions'):
                            tool.check_release(cfg, again, pin)
                        self.assertEqual(again.argvs, [])

    def test_fresh_build_refuses_unsafe_verifier_before_bootstrap(self):
        with setup() as (cfg, host):
            def altered(*args, **kwargs):
                result = host(*args, **kwargs)
                if args[0] == cfg.verifier_go and args[1] == 'build':
                    cfg.verifier.chmod(0o775)
                return result

            altered.dry_run = False
            with self.assertRaisesRegex(tool.Refused, 'unsafe host verifier permissions'):
                tool.build(cfg, altered)
            self.assertFalse(host.ran(str(tool.BOOTSTRAP)))
            self.assertFalse(host.ran('verify'))

    def test_linux_build_refuses_wrong_architecture_before_docker(self):
        with setup() as (cfg, _):
            linux = self.linux_config(cfg)
            verifier = cfg.release / 'tools' / 'shapebox-linux-amd64'
            info = '%s: go1.27.3\n%s\tbuild\tvcs.revision=%s\n\tbuild\tvcs.modified=false\n' % (
                verifier, LINUX_BUILD.replace('amd64', 'arm64'), REV)
            host = FakeHost(linux, shapebox_info=info)
            with self.assertRaisesRegex(tool.Refused, 'GOARCH'):
                tool.build(linux, host)
            self.assertFalse(host.ran('docker'))

    def test_other_profile_refused_before_execution_even_with_matching_binary(self):
        for linux_first in (True, False):
            with self.subTest(linux_first=linux_first), setup() as (mac, _):
                linux = self.linux_config(mac)
                source, other = (linux, mac) if linux_first else (mac, linux)
                record = tool.build(source, FakeHost(source))
                pin = sha(tool.record_text(record).encode())
                tools = source.release / 'tools'
                darwin, linux_cli = tools / 'shapebox-darwin', tools / 'shapebox-linux-amd64'
                original, substitute = (linux_cli, darwin) if linux_first else (darwin, linux_cli)
                substitute.write_bytes(original.read_bytes())
                substitute.chmod(0o700)
                again = FakeHost(other)
                with self.assertRaises(tool.Refused):
                    tool.check_release(other, again, pin)
                self.assertEqual(again.argvs, [])


class BuildTests(unittest.TestCase):
    def test_successful_build_records_every_hash_and_the_migration_list(self):
        with setup() as (cfg, host):
            out = tool.build(cfg, host)
            r = cfg.release
            self.assertEqual(oct(r.stat().st_mode & 0o777), '0o700')
            record = json.loads((r / 'release-n-build.json').read_text())
            self.assertEqual(record, json.loads(json.dumps(out)))
            self.assertTrue(record['reproducible'])
            self.assertEqual((record['product'], record['format'], record['key_id']), ('shapebox', 4, 'a' * 64))
            self.assertEqual(record['archive_name'], cfg.base + '.tar.gz')
            self.assertEqual(len(record['manifest_files']), 17)
            self.assertEqual(record['manifest_files']['bin/shapebox'], record['hashes']['companion'])
            self.assertEqual(record['release_verify']['bootstrap_sha256'], tool.sha_file(tool.BOOTSTRAP))
            self.assertEqual(record['key_mode'], 'disposable-lab')
            self.assertFalse(record['private_key_left_container'])
            self.assertEqual(record['migrations']['count'], 3)
            self.assertEqual(set(record['hashes']), {'archive', 'manifest', 'signature', 'companion'})
            self.assertIn('bin/control-plane-recovery', record['manifest_files'])
            self.assertEqual(record['upgrade_check_dry']['stderr'], tool.UPGRADE_CHECK_REFUSAL)
            self.assertEqual(record['release_verify'], dict(record['release_verify'], verified=True, wrong_version_refused=True))
            self.assertEqual(record['mac_shapebox_sha256'], sha(b'mac-shapebox'))
            self.assertEqual(record['reboot_inventory_inspect_sha256'], sha(b'inspect'))
            self.assertFalse((r / 'tools' / 'shapebox-darwin-2').exists())
            self.assertFalse((r / 'src.tar').exists())
            self.assertEqual((r / 'migrations.txt').read_text(), ''.join(n + '\n' for n in mtest.NAMES))
            # The module volume is removed; the build container has no network and no writable mount.
            self.assertTrue(host.ran('rm'))
            [build] = [a for a in host.argvs if 'none' in a]
            self.assertEqual([build[i + 1] for i, a in enumerate(build) if a == '-v'], ['d' * 64 + ':/root/go/pkg/mod:ro'])
            # check re-derives the same record from R without docker.
            again = FakeHost(cfg)
            self.assertEqual(tool.check_release(cfg, again, sha(tool.record_text(out).encode())), out)
            self.assertFalse(again.ran('docker'))

    def test_existing_release_directory_refuses(self):
        with setup() as (cfg, host):
            cfg.release.mkdir()
            with self.assertRaisesRegex(tool.Refused, 'already exists'):
                tool.build(cfg, host)
            self.assertEqual(host.argvs, [])

    def test_check_pins_original_public_key_and_verifier_before_execution(self):
        for path, message in [('release-signing-test.pub.pem', 'public key'), ('tools/shapebox-darwin', 'build digest')]:
            with setup() as (cfg, host):
                pin = sha(tool.record_text(tool.build(cfg, host)).encode())
                (cfg.release / path).write_bytes(b'substituted')
                again = FakeHost(cfg)
                with self.assertRaisesRegex(tool.Refused, message):
                    tool.check_release(cfg, again, pin)
                self.assertEqual(again.argvs, [])

    def test_offline_recheck_refuses_linked_inputs_before_commands(self):
        files = ('release-n-build.json', 'release-signing-test.pub.pem', 'tools/shapebox-darwin',
                 'build-a.result.json', 'build-b.result.json', 'upgrade-check-dry.txt',
                 'guest-bootstrap', 'reboot-inventory-inspect', 'build.sh', 'src.pack', 'migrations.json')
        for name in (*files, 'tools', '.'):
            for kind in (('symlink', 'hardlink') if name in files else ('symlink',)):
                with self.subTest(name=name, kind=kind), setup() as (cfg, host):
                    pin = sha(tool.record_text(tool.build(cfg, host)).encode())
                    target = cfg.release / name
                    alias = target.with_name('saved-' + target.name)
                    if kind == 'symlink':
                        target.rename(alias)
                        target.symlink_to(alias)
                    else:
                        os.link(target, alias)
                    again = FakeHost(cfg)
                    with self.assertRaises(tool.Refused):
                        tool.check_release(cfg, again, pin)
                    self.assertEqual(again.argvs, [])

    def test_offline_recheck_rejects_fifo_before_hashing_public_key(self):
        from unittest.mock import patch
        with setup() as (cfg, host):
            pin = sha(tool.record_text(tool.build(cfg, host)).encode())
            key = cfg.release / 'release-signing-test.pub.pem'
            key.unlink()
            os.mkfifo(key)
            again = FakeHost(cfg)
            with patch.object(tool, 'sha_file', side_effect=AssertionError('unexpected hash')):
                with self.assertRaises(tool.Refused):
                    tool.check_release(cfg, again, pin)
            self.assertEqual(again.argvs, [])

    def test_offline_recheck_requires_separate_flat_build_outputs(self):
        for case in ('cross-build hard link', 'external hard link', 'empty directory', 'matching symlink'):
            with self.subTest(case=case), setup() as (cfg, host):
                record = tool.build(cfg, host)
                pin = sha(tool.record_text(record).encode())
                baseline = FakeHost(cfg)
                self.assertEqual(tool.check_release(cfg, baseline, pin), record)
                self.assertTrue(baseline.ran(str(tool.BOOTSTRAP)))
                self.assertTrue(baseline.ran('verify'))

                name = cfg.base + '.tar.gz'
                a = cfg.release / 'build-a' / name
                b = cfg.release / 'build-b' / name
                if case == 'cross-build hard link':
                    b.unlink()
                    os.link(a, b)
                elif case == 'external hard link':
                    os.link(a, cfg.tools / 'another-copy')
                elif case == 'empty directory':
                    (b.parent / 'empty').mkdir()
                else:
                    b.unlink()
                    b.symlink_to(a)
                self.assertEqual(a.read_bytes(), b.read_bytes())
                again = FakeHost(cfg)
                with self.assertRaises(tool.Refused):
                    tool.check_release(cfg, again, pin)
                self.assertEqual(again.argvs, [])

    def test_each_record_digest_map_required_before_verification(self):
        with setup() as (cfg, host):
            original = tool.record_text(tool.build(cfg, host))
            path = cfg.release / 'release-n-build.json'
            for field in ('build_files', 'hashes'):
                with self.subTest(field=field):
                    record = json.loads(original)
                    record[field].pop(next(iter(record[field])))
                    changed = tool.record_text(record).encode()
                    path.write_bytes(changed)
                    again = FakeHost(cfg)
                    with self.assertRaisesRegex(tool.Refused, 'release artifacts differ from build record'):
                        tool.check_release(cfg, again, sha(changed))
                    self.assertEqual(again.argvs, [])

    def test_matching_substitutions_refused_before_either_verifier(self):
        for field in tool.SUFFIXES:
            with self.subTest(field=field), setup() as (cfg, host):
                pin = sha(tool.record_text(tool.build(cfg, host)).encode())
                for directory in ('build-a', 'build-b'):
                    root = cfg.release / directory
                    path = root / (cfg.base + tool.SUFFIXES[field])
                    if field == 'manifest':
                        path.write_bytes(path.read_bytes() + b' ')
                    else:
                        changed = b'x' * path.stat().st_size
                        path.write_bytes(changed)
                        if field in ('archive', 'companion'):
                            # Keep the new bytes consistent with both manifests.
                            manifest = root / (cfg.base + '.manifest.json')
                            data = json.loads(manifest.read_bytes())
                            entry = (data['archive'] if field == 'archive' else
                                     next(item for item in data['files'] if item['path'] == 'bin/shapebox'))
                            entry['sha256'] = sha(changed)
                            manifest.write_text(json.dumps(data))
                again = FakeHost(cfg)
                with self.assertRaisesRegex(tool.Refused, 'release artifacts differ from build record'):
                    tool.check_release(cfg, again, pin)
                self.assertEqual(again.argvs, [])

    def test_build_rejects_repeated_manifest_fields_before_verification(self):
        with setup() as (cfg, host):
            name = cfg.base + '.manifest.json'
            original = release_files(cfg)[name]
            changed = original.replace(b'"size":', b'"size":0,"size":', 1)
            self.assertNotEqual(original, changed)
            host.tar['extra'] = {'./build-' + side + '/' + name: changed for side in 'ab'}
            with self.assertRaisesRegex(tool.Refused, 'duplicate JSON member'):
                tool.build(cfg, host)
            self.assertFalse(host.ran(str(tool.BOOTSTRAP)))
            self.assertFalse(host.ran('verify'))
            self.assertFalse((cfg.release / 'release-n-build.json').exists())

    def test_check_requires_independent_record_digest_before_execution(self):
        with setup() as (cfg, host):
            args = ['--checkout', str(cfg.checkout), '--rev', REV, '--day', DAY, '--tools', str(cfg.tools),
                    '--key-mode', tool.KEY_MODE, '--mac-go', str(cfg.mac_go)]
            rc, stdout, err = main('build', *args, runner=host)
            self.assertEqual(rc, 0, err)
            path = cfg.release / 'release-n-build.json'
            self.assertEqual(path.read_bytes(), stdout.encode())
            expected = ['--record-sha256', sha(stdout.encode())]
            self.assertEqual(main('check', *args, *expected, runner=FakeHost(cfg)), (0, stdout, ''))

            def refused(extra):
                again = FakeHost(cfg)
                rc, _, err = main('check', *args, *extra, runner=again)
                self.assertEqual(rc, 2, err)
                self.assertIn('--record-sha256', err)
                self.assertEqual(again.argvs, [])

            refused([])
            refused(['--record-sha256', 'bad'])
            refused(['--record-sha256', '0' * 64])
            path.write_text(stdout.rstrip())  # Same JSON, different bytes.
            refused(expected)
            for name, field in [('tools/shapebox-darwin', 'mac_shapebox_sha256'),
                                ('release-signing-test.pub.pem', 'public_key_sha256')]:
                with self.subTest(name=name):
                    target = cfg.release / name
                    saved = target.read_bytes()
                    target.write_bytes(b'substituted')
                    forged = json.loads(stdout)
                    forged[field] = sha(target.read_bytes())
                    path.write_text(tool.record_text(forged))
                    refused(expected)
                    target.write_bytes(saved)

    def test_offline_recheck_requires_exact_build_record_even_with_matching_digest(self):
        with setup() as (cfg, host):
            original = tool.record_text(tool.build(cfg, host))
            path = cfg.release / 'release-n-build.json'
            for case, changed in (
                ('repeated pin', original.replace('"mac_shapebox_sha256":',
                                                  '"mac_shapebox_sha256": "other", "mac_shapebox_sha256":')),
                ('integer true', original.replace('"reproducible": true', '"reproducible": 1')),
                ('integer false', original.replace('"private_key_left_container": false',
                                                    '"private_key_left_container": 0')),
                ('nested integer', original.replace('"verified": true', '"verified": 1')),
                ('float', original.replace('"format": 4', '"format": 4.0')),
                ('no final newline', original.rstrip()),
                ('deep nesting', '[' * 1200 + ']' * 1200),
            ):
                with self.subTest(case=case):
                    self.assertNotEqual(original, changed)
                    path.write_bytes(changed.encode())
                    again = FakeHost(cfg)
                    with self.assertRaises(tool.Refused):
                        tool.check_release(cfg, again, sha(changed.encode()))
                    self.assertEqual(again.argvs, [])

    def test_source_refusals_stop_before_docker(self):
        dup = mtest.NAMES + ['0003_release_security_floor.sql']
        for kwargs, message in ((dict(missing=('78a9fc05',)), 'lacks required merges: 78a9fc05'),
                                (dict(dirty=True), 'not clean'), (dict(migrations=dup), 'duplicate migration numbers 0003')):
            with setup(**kwargs) as (cfg, host):
                with self.assertRaisesRegex(tool.Refused, message):
                    tool.build(cfg, host)
                self.assertFalse(host.ran('docker'), kwargs)

    def test_mac_shapebox_must_name_rev_unmodified_with_go1_27_3(self):
        rev = '\tbuild\tvcs.revision=' + REV
        clean = '\tbuild\tvcs.modified=false'
        wrong = '\tbuild\tvcs.revision=' + 'f' * 40
        dirty = '\tbuild\tvcs.modified=true'
        for change, reason in (
                (dict(extra=VERIFIER_BUILD.splitlines(keepends=True)[0]), 'unexpected Mac verifier package'),
                (dict(extra='\tbuild\tGOOS=darwin\n'), 'expected exactly one GOOS='),
                (dict(build=VERIFIER_BUILD.replace('cmd/shapebox', 'cmd/other')), 'unexpected Mac verifier package'),
                (dict(build=VERIFIER_BUILD.replace('vcs=git', 'vcs=hg')), 'expected exactly one vcs='),
                (dict(build=VERIFIER_BUILD.replace('darwin', 'linux')), 'expected exactly one GOOS='),
                (dict(build=VERIFIER_BUILD.replace('arm64', 'amd64')), 'expected exactly one GOARCH='),
                (dict(build=VERIFIER_BUILD.replace('ENABLED=0', 'ENABLED=1')), 'expected exactly one CGO_ENABLED='),
                (dict(version='go1.27.2'), 'expected verifier path and toolchain'),
                (dict(path='other'), 'expected verifier path and toolchain'),
                (dict(extra='other: go1.27.3\n'), 'unexpected Mac shapebox build info record'),
                (dict(revision=wrong), 'expected exactly one vcs.revision'),
                (dict(revision=rev + '-dirty'), 'expected exactly one vcs.revision'),
                (dict(revision='\tbuild\tflags=vcs.revision=' + REV), 'expected exactly one vcs.revision'),
                (dict(extra=wrong + '\n'), 'expected exactly one vcs.revision'),
                (dict(extra=rev + '\n'), 'expected exactly one vcs.revision'),
                (dict(modified=dirty), 'expected exactly one vcs.modified'),
                (dict(modified=clean + '-other'), 'expected exactly one vcs.modified'),
                (dict(modified='\tbuild\tflags=vcs.modified=false'), 'expected exactly one vcs.modified'),
                (dict(extra=dirty + '\n'), 'expected exactly one vcs.modified'),
                (dict(extra=clean + '\n'), 'expected exactly one vcs.modified')):
            with self.subTest(change=change), setup() as (cfg, host):
                fields = dict(path=cfg.release / 'tools' / 'shapebox-darwin', version='go1.27.3',
                              build=VERIFIER_BUILD, revision=rev, modified=clean, extra='')
                fields.update(change)
                host.shapebox_info = '{path}: {version}\n{build}{revision}\n{modified}\n{extra}'.format(**fields)
                with self.assertRaisesRegex(tool.Refused, reason):
                    tool.build(cfg, host)
                self.assertFalse(host.ran('docker'))

    def test_mac_shapebox_build_info_with_spaces_in_path(self):
        with tempfile.TemporaryDirectory(prefix='release tools ') as d:
            cfg = tool.Config(d, REV, DAY, d, tool.KEY_MODE, mac_go='/fake/go')
            verifier = cfg.release / 'tools' / 'shapebox-darwin'
            verifier.parent.mkdir(parents=True)
            info = (f'{verifier}: go1.27.3\n{VERIFIER_BUILD}'
                    f'\tbuild\tvcs.revision={REV}\n\tbuild\tvcs.modified=false\n')
            info += '\tbuild\tflags=vcs.modified=true\n'
            self.assertEqual(tool.build_verifier(cfg, FakeHost(cfg, shapebox_info=info)), sha(b'mac-shapebox'))

    def test_build_requires_both_release_build_results(self):
        for name in ('build-a', 'build-b'):
            with self.subTest(name=name), setup(extra={'./' + name + '.result.json': b'{}'}) as (cfg, host):
                with self.assertRaisesRegex(tool.Refused, name + ' result differs'):
                    tool.build(cfg, host)
                self.assertFalse(host.ran('verify'))
                self.assertFalse((cfg.release / 'release-n-build.json').exists())

    def test_offline_recheck_requires_exact_result_paths_before_verification(self):
        with setup() as (cfg, host):
            record = tool.build(cfg, host)
            pin = sha(tool.record_text(record).encode())
            path = cfg.release / 'build-b.result.json'
            original = path.read_text()
            fields = json.loads(original)
            for case, changed in (
                ('wrong build', original.replace('/build-b/', '/build-a/')),
                ('wrong version', original.replace(cfg.version, 'v1.2.3', 1)),
                ('extra output', json.dumps(dict(fields, Other='extra'))),
                ('duplicate field', '{"Archive":"old",' + original[1:]),
                ('missing companion', json.dumps({k: v for k, v in fields.items() if k != 'Companion'})),
            ):
                with self.subTest(case=case):
                    path.write_text(changed)
                    again = FakeHost(cfg)
                    with self.assertRaisesRegex(tool.Refused, 'build-b result differs|duplicate JSON member'):
                        tool.check_release(cfg, again, pin)
                    self.assertEqual(again.argvs, [])

    def test_receipts_require_unambiguous_values_and_clean_refusal(self):
        for fault in ('verified number', 'duplicate executed', 'float format', 'duplicate size', 'refusal stdout',
                      'mixed refusal', 'truncated refusal'):
            with self.subTest(fault=fault), setup() as (cfg, host):
                def altered(*args, **kwargs):
                    result = host(*args, **kwargs)
                    if tool.BOOTSTRAP in args:
                        if fault == 'verified number':
                            result.stdout = result.stdout.replace('"verified": true', '"verified": 1')
                        elif fault == 'duplicate executed':
                            result.stdout = '{"executed":true,' + result.stdout[1:]
                    if args[1:3] == ('release', 'verify'):
                        if result.returncode and fault == 'refusal stdout':
                            result.stdout = '{"operation":"verify"}'
                        elif result.returncode and fault == 'mixed refusal':
                            result.stderr += 'unexpected read error\n'
                        elif result.returncode and fault == 'truncated refusal':
                            result.stderr = result.stderr.rstrip('\n')
                        elif fault == 'float format':
                            result.stdout = result.stdout.replace('"format": 4', '"format": 4.0')
                        elif fault == 'duplicate size':
                            result.stdout = result.stdout.replace('"size":', '"size":0,"size":', 1)
                    return result

                tool.build(cfg, host)
                altered.dry_run = False
                with self.assertRaises(tool.Refused):
                    tool.release_verify(cfg, altered, cfg.release / 'tools' / 'shapebox-darwin',
                                        json.loads((cfg.release / 'build-a' / (cfg.base + '.manifest.json')).read_bytes()))

    def test_output_refusals(self):
        cases = [(dict(differ=True), 'two release builds differ'),
                 (dict(extra={'./release-signing-test.key': b'k'}), 'unexpected output entry'),
                 (dict(extra={'./guest-bootstrap': b'-----BEGIN PRIVATE KEY-----\n'}), 'private key'),
                 (dict(extra={'./build-a/release-signing-test.key': b'raw'}), 'unexpected output entry'),
                 # past the first 64 bytes (the original check read only those)
                 (dict(extra={'./build-a.result.json': b'{' + b' ' * 4096 + b'"k":"-----BEGIN PRIVATE KEY-----"}'}), 'private key material'),
                 (dict(extra={'./guest-bootstrap': b'\0' * 100 + bytes.fromhex('302e020100300506032b657004220420') + b'\1' * 32}), 'private key material'),
                 (dict(source_commit='f' * 40), 'source_commit'),
                 (dict(version='v0.0.0-lab+m5.ffffffff'), 'manifest version'),
                 (dict(product='agents-cloud'), 'manifest product'),
                 (dict(go_version='go1.27.2'), 'manifest toolchain'),
                 (dict(arch='arm64'), 'manifest target'),
                 (dict(archive_bytes=b'archive-byteX'), 'manifest archive'),
                 (dict(companion_bytes=b'other'), 'companion differs'),
                 (dict(drop=('sbom/shapebox.spdx.json',)), 'lacks sbom/shapebox'),
                 (dict(drop=('THIRD_PARTY_NOTICES',)), 'lacks THIRD_PARTY_NOTICES'),
                 (dict(pins={'share/systemd/shapebox-control-plane.service': '0' * 64}), 'stop B'),
                 (dict(drop=('bin/control-plane-recovery',)), 'lacks bin/control-plane-recovery'),
                 (dict(upgrade='control-plane-recovery: unknown command'), 'upgrade-check dry step'),
                 (dict(wrong_version_ok=True), 'did not refuse a wrong version'),
                 (dict(receipt_rev='f' * 40), 'receipt differs from the manifest')]
        cases.extend((dict(format=value), 'manifest format is not 4') for value in (1, 2, 3, 5, '4', True))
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
        base = Path.home() / '.cache'
        base.mkdir(mode=0o700, exist_ok=True)
        head = subprocess.check_output(['git', '-C', str(ROOT), 'rev-parse', 'HEAD'], text=True).strip()
        with tempfile.TemporaryDirectory(dir=str(base)) as d:
            cfg = tool.Config(ROOT, head, DAY, d, tool.KEY_MODE)
            r = cfg.release
            try:
                record = tool.build(cfg, tool.Runner())
                verifier = r / 'tools' / 'shapebox-darwin'
                pin = sha(tool.record_text(record).encode())
                self.assertEqual(tool.check_release(cfg, tool.Runner(), pin), record)
                self.assertEqual(record['rev'], head)
                self.assertEqual(len(record['build_files']), 4)
                print('real reproducibility: %s archive %s' % (head, record['hashes']['archive']), file=sys.stderr)

                # Change one input at a time. Both copies must agree so a
                # refusal cannot be explained by build-to-build differences.
                builds = [r / 'build-a', r / 'build-b']
                manifests = [directory / (cfg.base + '.manifest.json') for directory in builds]
                original = manifests[0].read_bytes()
                for field, value, reason in (
                        ('product', 'agents-cloud', 'manifest product'),
                        ('go_version', 'go1.27.2', 'manifest toolchain'),
                        ('format', 3, 'manifest format')):
                    with self.subTest(field=field):
                        changed = json.loads(original)
                        changed[field] = value
                        try:
                            for path in manifests:
                                path.write_text(json.dumps(changed))
                            with self.assertRaisesRegex(tool.Refused, reason):
                                tool.check_release(cfg, tool.Runner(), pin)
                        finally:
                            for path in manifests:
                                path.write_bytes(original)

                archives = [directory / record['archive_name'] for directory in builds]
                with archives[0].open('rb') as archive:
                    first = archive.read(1)
                try:
                    for path in archives:
                        with path.open('r+b') as archive:
                            archive.write(bytes([first[0] ^ 1]))
                    with self.assertRaisesRegex(tool.Refused, 'manifest archive'):
                        tool.check_release(cfg, tool.Runner(), pin)
                    with self.assertRaisesRegex(tool.Refused, 'release verify failed: invalid release artifact'):
                        tool.release_verify(cfg, tool.Runner(), verifier)
                finally:
                    for path in archives:
                        with path.open('r+b') as archive:
                            archive.write(first)

                # Keep the archive intact during the key substitution.
                key = r / 'release-signing-test.pub.pem'
                public = key.read_bytes()
                header, raw, footer = public.splitlines()
                der = bytearray(base64.b64decode(raw))
                der[-1] ^= 1
                try:
                    key.write_bytes(b'\n'.join((header, base64.b64encode(der), footer, b'')))
                    with self.assertRaisesRegex(tool.Refused, 'disposable public key differs'):
                        tool.check_release(cfg, tool.Runner(), pin)
                    with self.assertRaisesRegex(tool.Refused, 'bootstrap verification failed'):
                        tool.release_verify(cfg, tool.Runner(), verifier)
                finally:
                    key.write_bytes(public)
                self.assertEqual(tool.check_release(cfg, tool.Runner(), pin), record)
            finally:
                if cfg.src.exists():
                    subprocess.run(['git', '-C', str(ROOT), 'worktree', 'remove', str(cfg.src)], check=True)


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
