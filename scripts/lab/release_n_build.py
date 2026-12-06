#!/usr/bin/env python3
"""Release-N build and sign helper for LW1 B.1 (Mac side; no lab access).

Runs the M3 C.1 recipe (docs/runbooks/m3-lab02-fresh-cycle.md, "C.1 Build the
signed lab release and Mac vmctl") with the release-N values of the LW1 runbook
(docs/runbooks/release-n-lab02-install.md, B.1), in order, and stops at the first
difference:

  1. arguments: REV is 40 hex, DAY is YYYYMMDD, the key mode is the H-KEY answer
     `disposable-lab` and the signing key path, if given, is exactly the documented
     disposable path inside the build container (DISPOSABLE_KEY). `custodian`, and
     any other key path (a Mac file, a volume, a custody key), refuse before
     anything is created: custody keys are H-KEY and need their own reviewed
     runbook.
  2. a new 0700 release directory R=TOOLS/release-n-<REV8>-<DAY> and a detached
     worktree of REV at R/src; every merge the runbook names is an ancestor of
     REV, and the worktree is clean (git status --porcelain --ignored empty);
  3. the migration list of REV (release_n_migrations.py): a duplicated number, a
     gap or a list that differs from migrate.go stops here; R/migrations.json
     and R/migrations.txt record it;
  4. the Mac vmctl built twice with go1.27.3 and compared byte for byte; its
     build info names REV, unmodified;
  5. the Go module volume (network, no key), the git pack of exactly REV, and one
     `--network none` golang:1.27.3 container running build.sh: the key is
     generated there with `openssl genpkey -algorithm ed25519` at DISPOSABLE_KEY
     and discarded with the container; release-build runs twice, with
     `--manifest-format 1` (MANIFEST_FORMAT), and the two outputs must be
     identical; guest-bootstrap (LW8) and reboot-inventory-inspect
     (LW13), both outside the release, are each built twice and compared; the
     release's control-plane-recovery is built for the container and must refuse
     `upgrade-check` without a configuration (the offline dry step: the
     subcommand exists in REV and refuses before any database access);
  6. the output tar holds only the expected names (no private key), the two
     builds are identical file by file (reproducibility: every SHA-256 equal),
     the manifest names REV, the version, every shipped binary including
     bin/control-plane-recovery, and the control-plane unit and sysusers file
     keep their pins (UNIT_PINS);
  7. `vmctl release verify` of build-a with the Mac vmctl and the public key
     passes for VER and refuses a wrong version;
  8. R/release-n-build.json records every hash (archive, manifest, signature,
     companion, public key, every manifest file, guest-bootstrap,
     reboot-inventory-inspect, build.sh,
     src.pack, the Mac vmctl), the migration list and the step results.

The D.3b/D.3d upgrade-check itself needs the installed database and runs on lab02
(release_n_lab02_install.py upgrade-check); release_n_migrations.py check-report
compares its JSON with R/migrations.json.

Subcommands:
  plan   print every command build would run, in order; creates nothing
  build  run them (needs git, docker and the Mac go1.27.3)
  check  re-check an existing R (steps 6-8) without docker or network

Python 3.9, standard library only; run with `python3 -I`. Exit 0 pass, 2 refused.
"""
import argparse
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import tarfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))   # python3 -I leaves the script directory off sys.path
import release_n_migrations as migrations  # noqa: E402

KEY_MODE = 'disposable-lab'
# The only signing key this helper accepts: generated inside the network-less build
# container by openssl, used there by release-build and discarded with it (M3 C.1).
DISPOSABLE_KEY = '/k/release-signing-test.key'
GO_IMAGE = 'golang:1.27.3'
# release-build signs manifest format 3 by default since 2026-12-06. Release N is
# delivered with the M5 release-verify.sh payload, whose pinned bootstrap helper
# (scripts/release/verify-bootstrap.py) accepts only format 1, so release N stays
# format 1; check refuses any other format.
MANIFEST_FORMAT = 1
GO_VERSION = 'go1.27.3'
MAC_GO = Path.home() / 'go/pkg/mod/golang.org/toolchain@v0.0.1-go1.27.3.darwin-arm64/bin/go'
MEMORY = '2600m'
# The merges release N must contain (runbook "What REV_N must contain").
REQUIRED_MERGES = ('f65dd189', '1c12f362', '1ff10d9d', '16124d53', '1b00d1c1', 'f4255907', '04ccf5d5', '81947b8f',
                   'dff229db', 'a4e0b846', '5a6de38d', 'd71a7d09', '6b0a4316', '0b475a81', 'f8fe7706', '35b6afcb',
                   '940dde02', 'ea2af34e', '78a9fc05', '4288d6d4')
BINARIES = ('bin/control-plane', 'bin/control-plane-recovery', 'bin/guest-agent', 'bin/node-agent', 'bin/vmctl')
# scripts/lab/m5_lab02_install.py RELEASE_PINS; a different unit or sysusers file stops B.
UNIT_PINS = {
    'share/systemd/agents-cloud-control-plane.service': '6178afe76a9017ea54b966648e57d1e02f9507173e3bfa128251def59ae8f696',
    'share/sysusers.d/agents-cloud-control-plane.conf': '648519acd4569dcfde2e61e528a42a86dcc79a403ded6265831bd3467e33663d',
}
UPGRADE_CHECK_REFUSAL = 'control-plane-recovery: invalid control-plane configuration'
WRONG_VERSION = 'v0.0.0-lab+m5.00000000'
REV_RE = re.compile(r'^[0-9a-f]{40}$')
DAY_RE = re.compile(r'^20[0-9]{6}$')
SHA_RE = re.compile(r'^[0-9a-f]{64}$')

BUILD_SH = r'''set -eu
umask 077
export GOPATH=/root/go GOTOOLCHAIN=local
git init -q /src && cd /src
git index-pack --stdin >/dev/null
echo "$REV" > .git/shallow
git update-ref refs/heads/release "$REV" && git symbolic-ref HEAD refs/heads/release && git reset -q --hard
test "$(git rev-parse HEAD)" = "$REV" && test -z "$(git status --porcelain --ignored)"
mkdir -m 0700 /k /out
openssl genpkey -algorithm ed25519 -out @KEY@
openssl pkey -in @KEY@ -pubout -out /out/release-signing-test.pub.pem
CGO_ENABLED=0 go build -mod=readonly -trimpath -o /k/release-build ./cmd/release-build
for b in a b; do
  /k/release-build --repository /src --output /out/build-$b --version "$VER" \
    --signing-key-file @KEY@ --go /usr/local/go/bin/go --manifest-format 1 > /out/build-$b.result.json
done
diff -r /out/build-a /out/build-b >&2
for t in guest-bootstrap reboot-inventory-inspect; do
  for b in a b; do
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -mod=readonly -trimpath -o /k/$t-$b ./cmd/$t
  done
  cmp /k/$t-a /k/$t-b
  cp /k/$t-a /out/$t
done
CGO_ENABLED=0 go build -mod=readonly -trimpath -o /k/control-plane-recovery ./cmd/control-plane-recovery
if /k/control-plane-recovery upgrade-check --config /nonexistent/server.json >/dev/null 2>/k/upgrade-check.err; then exit 1; fi
cp /k/upgrade-check.err /out/upgrade-check-dry.txt
test -z "$(git status --porcelain --ignored)"
go version >&2
tar -C /out -cf - .
'''.replace('@KEY@', DISPOSABLE_KEY)


# One refusal type for this helper and the migration assertion it calls.
Refused = migrations.Refused


def require(condition, message):
    if not condition:
        raise Refused(message)


def sha_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as stream:
        for block in iter(lambda: stream.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()


def check_key(mode, key_file):
    """H-KEY (release part): only the disposable lab key, at its documented container path."""
    if mode == 'custodian':
        raise Refused('H-KEY custodian: no reviewed procedure brings a held key into the build; stop B.1 (needs its own runbook)')
    require(mode == KEY_MODE, 'key mode must be the H-KEY answer %s' % KEY_MODE)
    require(key_file in (None, DISPOSABLE_KEY),
            'signing key must be the disposable lab key generated in the build container (%s), not %r' % (DISPOSABLE_KEY, key_file))
    return DISPOSABLE_KEY


class Config:
    def __init__(self, checkout, rev, day, tools, key_mode, key_file=None, mac_go=None, docker='docker'):
        require(REV_RE.match(rev or ''), 'REV must be 40 lowercase hex')
        require(DAY_RE.match(day or ''), 'DAY must be YYYYMMDD')
        self.key = check_key(key_mode, key_file)
        self.checkout = Path(checkout).resolve()
        self.tools = Path(tools)
        require(self.tools.is_absolute(), 'TOOLS must be an absolute path')
        self.rev, self.rev8, self.day = rev, rev[:8], day
        self.version = 'v0.0.0-lab+m5.' + self.rev8
        self.release = self.tools / ('release-n-%s-%s' % (self.rev8, day))
        self.src = self.release / 'src'
        self.module_volume = 'release-n-%s-gomod' % self.rev8
        self.mac_go = Path(mac_go) if mac_go else MAC_GO
        self.docker = docker
        self.base = 'agents-cloud-%s-linux-amd64' % self.version


class Runner:
    """Runs host commands; plan mode records them instead (nothing is created)."""

    def __init__(self, dry_run=False):
        self.dry_run = dry_run
        self.commands = []

    def __call__(self, *argv, stdin=None, stdout=None, cwd=None, env=None, check=True, text=True):
        argv = [str(a) for a in argv]
        line = ' '.join(shlex.quote(a) for a in argv)
        if stdin:
            line += ' < ' + shlex.quote(str(stdin))
        if stdout:
            line += ' > ' + shlex.quote(str(stdout))
        self.commands.append(line)
        if self.dry_run:
            return subprocess.CompletedProcess(argv, 0, '', '')
        fin = open(stdin, 'rb') if stdin else subprocess.DEVNULL
        fout = open(stdout, 'xb') if stdout else subprocess.PIPE
        try:
            result = subprocess.run(argv, stdin=fin, stdout=fout, stderr=subprocess.PIPE, cwd=cwd,
                                    env=env, timeout=3600)
        finally:
            if stdin:
                fin.close()
            if stdout:
                fout.close()
        out = result.stdout.decode(errors='replace') if result.stdout is not None else ''
        err = result.stderr.decode(errors='replace')
        if check and result.returncode != 0:
            raise Refused('%s exited %d: %s' % (argv[0], result.returncode, err.strip()[-300:]))
        return subprocess.CompletedProcess(argv, result.returncode, out, err)


def go_env():
    env = {k: v for k, v in os.environ.items() if not k.startswith('GO')}
    env.update(CGO_ENABLED='0', GOOS='darwin', GOARCH='arm64', GOTOOLCHAIN='local', GOFLAGS='-mod=readonly')
    return env


def prepare_source(cfg, run):
    """Steps 2-3: the release directory, the worktree, merges, cleanliness, migrations."""
    if not run.dry_run:
        require(not os.path.lexists(cfg.release), 'release directory already exists: %s (never reuse a run)' % cfg.release)
        os.mkdir(cfg.release, 0o700)
        os.mkdir(cfg.release / 'tools', 0o700)
    run('git', '-C', cfg.checkout, 'worktree', 'add', '--detach', cfg.src, cfg.rev)
    missing = []
    for merge in REQUIRED_MERGES:
        if run('git', '-C', cfg.src, 'merge-base', '--is-ancestor', merge, 'HEAD', check=False).returncode != 0:
            missing.append(merge)
    require(not missing, 'REV lacks required merges: ' + ','.join(missing))
    head = run('git', '-C', cfg.src, 'rev-parse', 'HEAD').stdout.strip()
    require(run.dry_run or head == cfg.rev, 'worktree HEAD %s is not REV' % head)
    require(run('git', '-C', cfg.src, 'status', '--porcelain', '--ignored').stdout == '', 'release worktree is not clean')
    if run.dry_run:
        return None
    entries = migrations.source_list(cfg.src)
    listing = migrations.record(entries, cfg.rev)
    write_new(cfg.release / 'migrations.json', json.dumps(listing, indent=2, sort_keys=True) + '\n')
    write_new(cfg.release / 'migrations.txt', ''.join(e['file'] + '\n' for e in entries))
    return listing


def mac_vmctl(cfg, run):
    """Step 4: the Mac vmctl, built twice and identical, naming REV unmodified."""
    tools = cfg.release / 'tools'
    env = go_env()
    for name in ('vmctl-darwin', 'vmctl-darwin-2'):
        run(cfg.mac_go, 'build', '-trimpath', '-o', tools / name, './cmd/vmctl', cwd=cfg.src, env=env)
    run('cmp', tools / 'vmctl-darwin', tools / 'vmctl-darwin-2')
    info = run(cfg.mac_go, 'version', '-m', tools / 'vmctl-darwin', env=env).stdout
    if run.dry_run:
        return None
    require(re.search(r'\bvcs\.revision=%s\b' % cfg.rev, info) and re.search(r'\bvcs\.modified=false\b', info),
            'Mac vmctl build info does not name REV unmodified')
    require(re.search(r'\b%s\b' % re.escape(GO_VERSION), info), 'Mac vmctl is not built with ' + GO_VERSION)
    digest = sha_file(tools / 'vmctl-darwin')
    require(digest == sha_file(tools / 'vmctl-darwin-2'), 'the two Mac vmctl builds differ')
    os.unlink(tools / 'vmctl-darwin-2')
    return digest


def container_build(cfg, run):
    """Step 5: module volume (network, no key), pack, the network-less signed build."""
    d, r = cfg.docker, cfg.release
    run(d, 'volume', 'create', cfg.module_volume)
    try:
        archive = r / 'src.tar'
        run('git', '-C', cfg.checkout, 'archive', '-o', archive, cfg.rev)
        run(d, 'run', '-i', '--rm', '--memory', MEMORY, '-v', '%s:/root/go/pkg/mod' % cfg.module_volume, GO_IMAGE, 'sh', '-euc',
            'export GOPATH=/root/go GOTOOLCHAIN=local GOFLAGS=-mod=readonly; mkdir /m && cd /m && tar -xf - && '
            'go mod download && go list -deps ./cmd/... >/dev/null && go mod verify', stdin=archive)
        if not run.dry_run:
            os.unlink(archive)
        objects = r / 'objects.txt'
        run('git', '-C', cfg.checkout, 'rev-list', '--objects', '--no-walk', cfg.rev, stdout=objects)
        run('git', '-C', cfg.checkout, 'pack-objects', '--stdout', '-q', stdin=objects, stdout=r / 'src.pack')
        write_new(r / 'build.sh', BUILD_SH, dry_run=run.dry_run)
        run(d, 'run', '-i', '--rm', '--network', 'none', '--memory', MEMORY, '-e', 'REV=' + cfg.rev, '-e', 'VER=' + cfg.version,
            '-v', '%s:/root/go/pkg/mod:ro' % cfg.module_volume, GO_IMAGE, 'sh', '-c', BUILD_SH,
            stdin=r / 'src.pack', stdout=r / 'out.tar')
    finally:
        run(d, 'volume', 'rm', cfg.module_volume, check=False)
    if not run.dry_run:
        extract(r)
    require(run('git', '-C', cfg.src, 'status', '--porcelain', '--ignored').stdout == '', 'release worktree changed during the build')


# Everything build.sh puts into /out (M3 C.1's listing plus guest-bootstrap and the dry step).
ED25519_PKCS8_PREFIX = bytes.fromhex('302e020100300506032b657004220420')
OUT_NAMES = frozenset({'.', './release-signing-test.pub.pem', './guest-bootstrap', './reboot-inventory-inspect', './upgrade-check-dry.txt',
                       './build-a', './build-b', './build-a.result.json', './build-b.result.json'})


def extract(release):
    """The tar holds only the expected names (never a private key); extract it into R."""
    with tarfile.open(release / 'out.tar') as tar:
        members = tar.getmembers()
        prefixes = ('./build-a/', './build-b/')
        for m in members:
            require(m.name in OUT_NAMES or m.name.startswith(prefixes), 'unexpected output entry: ' + m.name)
            require(m.isfile() or m.isdir(), 'output entry is not a file or directory: ' + m.name)
            require('..' not in Path(m.name).parts and not m.name.startswith('/'), 'unsafe output entry: ' + m.name)
            require(not re.search(r'(^|/)[^/]*\.key$|PRIVATE', m.name), 'private key in the output: ' + m.name)
        for m in members:
            if m.isfile():
                # The whole file, not only its head: a PEM block or the PKCS#8 DER prefix of
                # an Ed25519 private key anywhere in an output refuses.
                data = tar.extractfile(m).read()
                require(b'PRIVATE KEY' not in data and ED25519_PKCS8_PREFIX not in data,
                        'private key material in the output: ' + m.name)
        for m in members:
            if m.name == '.':
                continue
            target = release / m.name
            require(not os.path.lexists(target), 'output entry already exists: ' + m.name)
            if m.isdir():
                os.mkdir(target, 0o700)
            else:
                fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                with os.fdopen(fd, 'wb') as out:
                    out.write(tar.extractfile(m).read())


def tree_hashes(directory):
    out = {}
    for root, dirs, files in os.walk(directory):
        dirs.sort()
        for name in sorted(files):
            path = Path(root) / name
            require(not path.is_symlink(), 'link in build output: %s' % path)
            out[str(path.relative_to(directory))] = sha_file(path)
    return out


def compare_builds(release):
    """Reproducibility: build-a and build-b hold the same names with the same SHA-256s."""
    a, b = tree_hashes(release / 'build-a'), tree_hashes(release / 'build-b')
    require(a, 'build-a is empty')
    differ = sorted(set(a) ^ set(b)) + sorted(n for n in set(a) & set(b) if a[n] != b[n])
    require(not differ, 'the two release builds differ: ' + ','.join(differ))
    return a


def check_manifest(cfg, release):
    base = cfg.base
    path = release / 'build-a' / (base + '.manifest.json')
    require(path.is_file(), 'manifest missing: ' + path.name)
    manifest = json.loads(path.read_text())
    require(isinstance(manifest, dict) and isinstance(manifest.get('files'), list), 'manifest layout differs; report the raw keys')
    require(manifest.get('source_commit') == cfg.rev, 'manifest source_commit is not REV')
    require(manifest.get('version') == cfg.version, 'manifest version is not ' + cfg.version)
    require(type(manifest.get('format')) is int and manifest['format'] == MANIFEST_FORMAT,
            'manifest format is not %d (the pinned bootstrap helper accepts only format 1)' % MANIFEST_FORMAT)
    files = {}
    for f in manifest['files']:
        require(isinstance(f, dict) and isinstance(f.get('path'), str) and SHA_RE.match(f.get('sha256') or ''), 'manifest file entry malformed')
        require(f['path'] not in files, 'manifest repeats ' + f['path'])
        files[f['path']] = f['sha256']
    missing = [b for b in BINARIES if b not in files]
    require(not missing, 'manifest lacks ' + ','.join(missing))
    for name, pin in UNIT_PINS.items():
        require(files.get(name) == pin, '%s differs from its pin; stop B (tool and teardown assumptions need review)' % name)
    archive = manifest.get('archive')
    require(isinstance(archive, dict) and archive.get('sha256') == sha_file(release / 'build-a' / (base + '.tar.gz')),
            'manifest archive hash differs from the archive')
    return manifest, files


def check_upgrade_dry(release):
    text = (release / 'upgrade-check-dry.txt').read_text().strip()
    require(text == UPGRADE_CHECK_REFUSAL, 'upgrade-check dry step did not refuse as expected: %r' % text[:200])
    return text


def release_verify(cfg, run, vmctl):
    b = cfg.release / 'build-a'
    args = ['--manifest', b / (cfg.base + '.manifest.json'), '--signature', b / (cfg.base + '.manifest.sig'),
            '--archive', b / (cfg.base + '.tar.gz'), '--trusted-key', cfg.release / 'release-signing-test.pub.pem',
            '--os', 'linux', '--arch', 'amd64']
    good = run(vmctl, 'release', 'verify', *args, '--version', cfg.version)
    bad = run(vmctl, 'release', 'verify', *args, '--version', WRONG_VERSION, check=False)
    if run.dry_run:
        return None
    require(bad.returncode != 0, 'release verify accepted a wrong version')
    receipt = json.loads(good.stdout)
    manifest = receipt.get('manifest') or {}
    require(receipt.get('operation') == 'verify' and manifest.get('source_commit') == cfg.rev and manifest.get('version') == cfg.version,
            'release verify receipt does not name REV and VER')
    return {'verified': True, 'wrong_version_refused': True, 'receipt_sha256': hashlib.sha256(good.stdout.encode()).hexdigest()}


def check_release(cfg, run, vmctl, mac_vmctl_sha=None, listing=None):
    """Steps 6-8 on an extracted R."""
    r = cfg.release
    if run.dry_run:
        release_verify(cfg, run, vmctl)
        return None
    require(Path(vmctl).is_file(), 'Mac vmctl missing: %s' % vmctl)
    builds = compare_builds(r)
    manifest, files = check_manifest(cfg, r)
    upgrade = check_upgrade_dry(r)
    verify = release_verify(cfg, run, vmctl)
    if listing is None:
        listing = json.loads((r / 'migrations.json').read_text())
    base = cfg.base
    out = {'rev': cfg.rev, 'version': cfg.version, 'key_mode': KEY_MODE, 'signing_key': cfg.key,
           'private_key_left_container': False, 'go_version': manifest.get('go_version'),
           'reproducible': True, 'build_files': builds,
           'hashes': {name: sha_file(r / 'build-a' / (base + suffix)) for name, suffix in
                      (('archive', '.tar.gz'), ('manifest', '.manifest.json'), ('signature', '.manifest.sig'), ('companion', '.vmctl'))},
           'public_key_sha256': sha_file(r / 'release-signing-test.pub.pem'),
           'guest_bootstrap_sha256': sha_file(r / 'guest-bootstrap'),
           'reboot_inventory_inspect_sha256': sha_file(r / 'reboot-inventory-inspect'),
           'build_sh_sha256': sha_file(r / 'build.sh'), 'src_pack_sha256': sha_file(r / 'src.pack'),
           'mac_vmctl_sha256': mac_vmctl_sha or sha_file(r / 'tools' / 'vmctl-darwin'),
           'manifest_files': files, 'unit_pins_kept': True, 'release_verify': verify,
           'upgrade_check_dry': {'refused_without_config': True, 'stderr': upgrade},
           'migrations': {'count': listing['count'], 'last': listing['last'], 'last_name': listing['last_name'],
                          'list_sha256': listing['list_sha256']}}
    require(out['hashes']['companion'] == files.get('bin/vmctl'), 'companion differs from the manifest bin/vmctl')
    return out


def write_new(path, text, dry_run=False):
    if dry_run:
        return
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as out:
        out.write(text)


def build(cfg, run):
    listing = prepare_source(cfg, run)
    mac = mac_vmctl(cfg, run)
    container_build(cfg, run)
    out = check_release(cfg, run, cfg.release / 'tools' / 'vmctl-darwin', mac, listing)
    if out is not None:
        write_new(cfg.release / 'release-n-build.json', json.dumps(out, indent=2, sort_keys=True) + '\n')
    return out


def main(argv=None, runner=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('command', choices=('plan', 'build', 'check'))
    parser.add_argument('--checkout', required=True, help='clean checkout K holding REV')
    parser.add_argument('--rev', required=True, help='H-N1: 40-hex release commit')
    parser.add_argument('--day', required=True, help='YYYYMMDD')
    parser.add_argument('--tools', required=True, help='absolute TOOLS directory')
    parser.add_argument('--key-mode', required=True, help='H-KEY answer, verbatim (only disposable-lab proceeds)')
    parser.add_argument('--signing-key-file', help='optional; must be %s' % DISPOSABLE_KEY)
    parser.add_argument('--mac-go', help='go1.27.3 darwin/arm64 binary (default: %s)' % MAC_GO)
    args = parser.parse_args(argv)
    try:
        cfg = Config(args.checkout, args.rev, args.day, args.tools, args.key_mode, args.signing_key_file, args.mac_go)
        run = runner or Runner(dry_run=args.command == 'plan')
        if args.command == 'check':
            out = check_release(cfg, run, cfg.release / 'tools' / 'vmctl-darwin')
        else:
            out = build(cfg, run)
        if args.command == 'plan':
            out = {'plan': run.commands, 'release_directory': str(cfg.release), 'version': cfg.version,
                   'signing_key': cfg.key, 'build_sh_sha256': hashlib.sha256(BUILD_SH.encode()).hexdigest()}
    except Refused as error:
        print(json.dumps({'refused': str(error), 'command': args.command}), file=sys.stderr)
        return 2
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
