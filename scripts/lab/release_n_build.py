#!/usr/bin/env python3
"""Release-N build and sign helper for LW1 B.1 (Darwin ARM64 or Linux AMD64, no lab access).

Builds current Shapebox format 4 from a reviewed commit. For historical M5
payloads use their own pinned tooling. This helper targets fresh installs with
no compat.json (security epoch 0). It makes no release freshness decision.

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
  4. the host shapebox built twice with go1.27.3 and compared byte for byte; its
     build info names REV, unmodified;
  5. the Go module volume (network, no key), the git pack of exactly REV, and one
     `--network none` golang:1.27.3 container running build.sh: the key is
     generated there with `openssl genpkey -algorithm ed25519` at DISPOSABLE_KEY
     and discarded with the container; release-build runs twice, with
     `--manifest-format 4` (MANIFEST_FORMAT), and the two outputs must be
     identical; guest-bootstrap (LW8) and reboot-inventory-inspect
     (LW13), both outside the release, are each built twice and compared; the
     release's control-plane-recovery is built for the container and must refuse
     `upgrade-check` without a configuration (the offline dry step: the
     subcommand exists in REV and refuses before any database access);
  6. the output tar holds only the expected names (no private key), the two
     build results name their own four outputs, the two builds are identical
     file by file (reproducibility: every SHA-256 equal),
     the manifest names REV, the version, every shipped binary including
     bin/control-plane-recovery, and the control-plane unit and sysusers file
     keep their pins (FORMAT4_UNIT_PINS);
  7. verify-bootstrap-v4.py authenticates the Linux companion without executing
     it. `shapebox release verify` of build-a with the host shapebox and the public key
     passes for VER and refuses a wrong version;
  8. R/release-n-build.json records every hash (archive, manifest, signature,
     companion, public key, every manifest file, guest-bootstrap,
     reboot-inventory-inspect, build.sh,
     src.pack, the host shapebox), the migration list and the step results.

The D.3b/D.3d upgrade-check itself needs the installed database and runs on lab02
(release_n_lab02_install.py upgrade-check); release_n_migrations.py check-report
compares its JSON with R/migrations.json.

Subcommands:
  plan   print every command build would run, in order; creates nothing
  build  run them and emit the exact record to stdout (save separately from R)
  check  re-check R offline with --record-sha256 from the trusted build stdout

Select --linux-go with the absolute path of a trusted Linux AMD64 Go
toolchain for a disposable Linux builder. Repeat that selection for check.
The historical default uses Darwin ARM64. Never infer the verifier from R.
Use a protected absolute TOOLS path and trusted OpenSSL with Ed25519
pkeyutl -rawin support (the system LibreSSL on Mac lacks this).
Python 3.9, standard library only; run with `python3 -I`. Exit 0 pass, 2 refused.
"""
import argparse
import hashlib
import json
import os
import re
import shlex
import stat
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
MANIFEST_FORMAT = 4
PRODUCT = 'shapebox'
SUFFIXES = {'archive': '.tar.gz', 'manifest': '.manifest.json', 'signature': '.manifest.sig', 'companion': '.shapebox'}
BOOTSTRAP = Path(__file__).resolve().parents[1] / 'release/verify-bootstrap-v4.py'
BOOTSTRAP_SHA256 = 'b9becd891b92f013af7ccdf62166df51e76794a23bf0da54f8f889422901f734'
MAC_OPENSSL = '/opt/homebrew/opt/openssl@3/bin/openssl'
GO_VERSION = 'go1.27.3'
MAC_GO = Path.home() / 'go/pkg/mod/golang.org/toolchain@v0.0.1-go1.27.3.darwin-arm64/bin/go'
MEMORY = '2600m'
# The merges release N must contain (runbook "What REV_N must contain").
REQUIRED_MERGES = ('f65dd189', '1c12f362', '1ff10d9d', '16124d53', '1b00d1c1', 'f4255907', '04ccf5d5', '81947b8f',
                   'dff229db', 'a4e0b846', '5a6de38d', 'd71a7d09', '6b0a4316', '0b475a81', 'f8fe7706', '35b6afcb',
                   '940dde02', 'ea2af34e', '78a9fc05', '4288d6d4')
BINARIES = ('bin/control-plane', 'bin/control-plane-recovery', 'bin/guest-agent', 'bin/node-agent', 'bin/shapebox')
# Frozen G3 pins imported by the historical installer tests only.
UNIT_PINS = {
    'share/systemd/agents-cloud-control-plane.service': '6178afe76a9017ea54b966648e57d1e02f9507173e3bfa128251def59ae8f696',
    'share/sysusers.d/agents-cloud-control-plane.conf': '648519acd4569dcfde2e61e528a42a86dcc79a403ded6265831bd3467e33663d',
}
# The systemd units match the 13 December R8 manifest. The sysusers example
# now uses an absolute release path. Its account declaration is unchanged.
FORMAT4_UNIT_PINS = {
    'share/systemd/shapebox-control-plane.service': 'aaa550d4c55c72803d6472f0a5f3ed47034e493be496eebe6434869a7f8955a3',
    'share/systemd/shapebox-control-plane-backup.service': '4e3d601a6ac032833724a9e946f05225356e2e50b64b5a2a171f43ebff9e849b',
    'share/systemd/shapebox-control-plane-backup.timer': '31beb321e703d654fca47293dde2fc0078ac88d33a6ea90d080d027880fc5714',
    'share/sysusers.d/shapebox-control-plane.conf': 'ff03752b084d2429d50d6370b0df5f37000b6c2920e10a0e580f160a96d7d124',
}
RELEASE_FILES = (set(BINARIES) | set(FORMAT4_UNIT_PINS) | {'LICENSE', 'NOTICE', 'THIRD_PARTY_NOTICES'}
                 | {'sbom/' + Path(binary).name + '.spdx.json' for binary in BINARIES})
UPGRADE_CHECK_REFUSAL = 'control-plane-recovery: invalid control-plane configuration'
WRONG_VERSION = 'v0.0.0-lab+m5.00000000'
REV_RE = re.compile(r'^[0-9a-f]{40}$')
DAY_RE = re.compile(r'^20[0-9]{6}$')
SHA_RE = re.compile(r'^[0-9a-f]{64}$')

BUILD_SH = r'''set -eu
umask 077
export GOTOOLCHAIN=local
unset GOPATH
cat > /tmp/src.pack
mkdir -m 0700 /out
openssl genpkey -algorithm ed25519 -out @KEY@
openssl pkey -in @KEY@ -pubout -out /out/release-signing-test.pub.pem
for b in a b; do
  # release-build sanitizes Go settings. Give each checkout a fresh build cache,
  # with the read-only module volume at the default path under its own HOME.
  export HOME=/home/$b
  mkdir -p "$HOME/go/pkg"
  ln -s /root/go/pkg/mod "$HOME/go/pkg/mod"
  git init -q /src-$b
  cd /src-$b
  git index-pack --stdin </tmp/src.pack >/dev/null
  echo "$REV" > .git/shallow
  git update-ref refs/heads/release "$REV"
  git symbolic-ref HEAD refs/heads/release
  git reset -q --hard
  test "$(git rev-parse HEAD)" = "$REV"
  test -z "$(git status --porcelain --ignored)"
  CGO_ENABLED=0 go build -mod=readonly -trimpath -o /tmp/release-build-$b ./cmd/release-build
  /tmp/release-build-$b --repository /src-$b --output /out/build-$b --version "$VER" \
    --signing-key-file @KEY@ --go /usr/local/go/bin/go --manifest-format 4 > /out/build-$b.result.json
  for t in guest-bootstrap reboot-inventory-inspect; do
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -mod=readonly -trimpath -o /tmp/$t-$b ./cmd/$t
  done
  test -z "$(git status --porcelain --ignored)"
done
diff -r /out/build-a /out/build-b >&2
for t in guest-bootstrap reboot-inventory-inspect; do
  cmp /tmp/$t-a /tmp/$t-b
  cp /tmp/$t-a /out/$t
done
CGO_ENABLED=0 go build -mod=readonly -trimpath -o /tmp/control-plane-recovery ./cmd/control-plane-recovery
if /tmp/control-plane-recovery upgrade-check --config /nonexistent/server.json >/dev/null 2>/k/upgrade-check.err; then exit 1; fi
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


def check_verifier_mode(mode):
    # The independent digest covers bytes only, not execution permissions.
    unsafe = stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX | stat.S_IWGRP | stat.S_IWOTH
    require(mode & stat.S_IXUSR and not mode & unsafe, 'unsafe host verifier permissions')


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
    def __init__(self, checkout, rev, day, tools, key_mode, key_file=None, mac_go=None, docker='docker', openssl=None, *, linux_go=None):
        require(REV_RE.fullmatch(rev or ''), 'REV must be 40 lowercase hex')
        require(DAY_RE.fullmatch(day or ''), 'DAY must be YYYYMMDD')
        self.key = check_key(key_mode, key_file)
        self.checkout = Path(checkout).resolve()
        self.tools = Path(tools)
        require(self.tools.is_absolute(), 'TOOLS must be an absolute path')
        self.rev, self.rev8, self.day = rev, rev[:8], day
        self.version = 'v0.0.0-lab+m5.' + self.rev8
        self.release = self.tools / ('release-n-%s-%s' % (self.rev8, day))
        self.src = self.release / 'src'
        require(linux_go is None or mac_go is None, 'choose one verifier toolchain')
        linux = linux_go is not None
        self.platform = 'Linux' if linux else 'Mac'
        self.goos, self.goarch = ('linux', 'amd64') if linux else ('darwin', 'arm64')
        self.verifier = self.release / 'tools' / ('shapebox-linux-amd64' if linux else 'shapebox-darwin')
        self.verifier_field = 'linux_amd64_shapebox_sha256' if linux else 'mac_shapebox_sha256'
        self.mac_go = MAC_GO if mac_go is None else Path(mac_go)
        self.verifier_go = Path(linux_go) if linux else self.mac_go
        require(self.verifier_go.is_absolute(), 'trusted %s Go path must be absolute' % self.platform)
        if openssl is None:
            openssl = '/usr/bin/openssl' if linux else MAC_OPENSSL
        self.docker = docker
        require(os.path.isabs(openssl), 'trusted OpenSSL path must be absolute')
        self.openssl = openssl
        self.base = '%s-%s-linux-amd64' % (PRODUCT, self.version)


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


def go_env(cfg):
    env = {k: v for k, v in os.environ.items() if not k.startswith('GO')}
    env.update(GOWORK='off', GOENV='off', CGO_ENABLED='0', GOOS=cfg.goos, GOARCH=cfg.goarch, GOTOOLCHAIN='local', GOFLAGS='-mod=readonly')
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


def check_verifier_info(info, cfg):
    # Match the one requested file. VCS-like text in a path or another
    # setting is not a build setting for the verifier.
    lines = info.removesuffix('\n').split('\n')
    require(lines[0] == str(cfg.verifier) + ': ' + GO_VERSION,
            cfg.platform + ' shapebox expected verifier path and toolchain ' + GO_VERSION)
    require(all(line.startswith('\t') for line in lines[1:]), 'unexpected ' + cfg.platform + ' shapebox build info record')
    require([line for line in lines[1:] if line.startswith('\tpath\t')] ==
            ['\tpath\tgithub.com/shapehost/shapebox/cmd/shapebox'], 'unexpected ' + cfg.platform + ' verifier package')
    for key, expected in (('vcs', 'git'), ('vcs.revision', cfg.rev), ('vcs.modified', 'false'),
                          ('GOOS', cfg.goos), ('GOARCH', cfg.goarch), ('CGO_ENABLED', '0')):
        prefix = '\tbuild\t' + key + '='
        values = [line[len(prefix):] for line in lines[1:] if line.startswith(prefix)]
        require(values == [expected], cfg.platform + ' shapebox expected exactly one %s=%s' % (key, expected))


def build_verifier(cfg, run):
    """Step 4: compare two builds of the selected host verifier at REV."""
    first = cfg.verifier
    second = first.with_name(first.name + '-2')
    env = go_env(cfg)
    for path in (first, second):
        run(cfg.verifier_go, 'build', '-trimpath', '-o', path, './cmd/shapebox', cwd=cfg.src, env=env)
    run('cmp', first, second)
    info = run(cfg.verifier_go, 'version', '-m', first, env=env).stdout
    if run.dry_run:
        return None
    check_verifier_info(info, cfg)
    digest = sha_file(first)
    require(digest == sha_file(second), 'the two %s shapebox builds differ' % cfg.platform)
    os.unlink(second)
    return digest


def container_build(cfg, run):
    """Step 5: module volume (network, no key), pack, the network-less signed build."""
    d, r = cfg.docker, cfg.release
    # A revision-named volume could silently reuse and then delete a prior run's cache.
    volume = run(d, 'volume', 'create').stdout.strip() or 'PLAN_MODULE_VOLUME'
    require(run.dry_run or SHA_RE.fullmatch(volume), 'unexpected module volume name')
    try:
        archive = r / 'src.tar'
        run('git', '-C', cfg.checkout, 'archive', '-o', archive, cfg.rev)
        run(d, 'run', '-i', '--rm', '--memory', MEMORY, '-v', '%s:/root/go/pkg/mod' % volume, GO_IMAGE, 'sh', '-euc',
            'export GOPATH=/root/go GOTOOLCHAIN=local GOFLAGS=-mod=readonly; mkdir /m && cd /m && tar -xf - && '
            'go mod download && go list -deps ./cmd/... >/dev/null && go mod verify', stdin=archive)
        if not run.dry_run:
            os.unlink(archive)
        objects = r / 'objects.txt'
        run('git', '-C', cfg.checkout, 'rev-list', '--objects', '--no-walk', cfg.rev, stdout=objects)
        run('git', '-C', cfg.checkout, 'pack-objects', '--stdout', '-q', stdin=objects, stdout=r / 'src.pack')
        write_new(r / 'build.sh', BUILD_SH, dry_run=run.dry_run)
        run(d, 'run', '-i', '--rm', '--network', 'none', '--memory', MEMORY, '--cpus', '2',
            '--tmpfs', '/k:rw,noexec,nosuid,nodev,mode=0700,size=1m', '-e', 'REV=' + cfg.rev, '-e', 'VER=' + cfg.version,
            '-v', '%s:/root/go/pkg/mod:ro' % volume, GO_IMAGE, 'sh', '-c', BUILD_SH,
            stdin=r / 'src.pack', stdout=r / 'out.tar')
    finally:
        run(d, 'volume', 'rm', volume)
    if not run.dry_run:
        extract(cfg)
    require(run('git', '-C', cfg.src, 'status', '--porcelain', '--ignored').stdout == '', 'release worktree changed during the build')


# Everything build.sh puts into /out (M3 C.1's listing plus guest-bootstrap and the dry step).
ED25519_PKCS8_PREFIX = bytes.fromhex('302e020100300506032b657004220420')
OUT_NAMES = frozenset({'.', './release-signing-test.pub.pem', './guest-bootstrap', './reboot-inventory-inspect', './upgrade-check-dry.txt',
                       './build-a', './build-b', './build-a.result.json', './build-b.result.json'})


def extract(cfg):
    """The tar holds only the expected names (never a private key); extract it into R."""
    release = cfg.release
    with tarfile.open(release / 'out.tar') as tar:
        members = tar.getmembers()
        names = OUT_NAMES | {'./build-%s/%s%s' % (b, cfg.base, suffix) for b in 'ab' for suffix in SUFFIXES.values()}
        for m in members:
            require(m.name in names, 'unexpected output entry: ' + m.name)
            directory = m.name in ('.', './build-a', './build-b')
            require(m.isdir() if directory else m.isfile(), 'unexpected output entry type: ' + m.name)
        require(len(members) == len(names) and {m.name for m in members} == names, 'missing or repeated output entry')
        for m in members:
            if m.isfile():
                # The whole file, not only its head: a PEM block or the PKCS#8 DER prefix of
                # an Ed25519 private key anywhere in an output refuses.
                data = tar.extractfile(m).read()
                # Go crypto code embeds the bare PEM type name in ELF binaries.
                binary = m.name.endswith('.shapebox') or m.name in ('./guest-bootstrap', './reboot-inventory-inspect')
                pem = re.search(rb'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----', data) if binary else b'PRIVATE KEY' in data
                require(not pem and ED25519_PKCS8_PREFIX not in data,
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


def tree_hashes(directory, *, flat=False):
    require(directory.is_dir() and not directory.is_symlink(), 'missing or linked build directory')
    out = {}
    for root, dirs, files in os.walk(directory):
        require(not flat or not dirs, 'unexpected directory in release output')
        require(not any((Path(root) / d).is_symlink() for d in dirs), 'linked directory in build output')
        for name in sorted(files):
            path = Path(root) / name
            info = path.lstat()
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, 'invalid build output: %s' % path)
            out[str(path.relative_to(directory))] = sha_file(path)
    return out


def compare_builds(release, *, flat=False):
    """Reproducibility: build-a and build-b hold the same names with the same SHA-256s."""
    a, b = (tree_hashes(release / name, flat=flat) for name in ('build-a', 'build-b'))
    require(a, 'build-a is empty')
    differ = sorted(set(a) ^ set(b)) + sorted(n for n in set(a) & set(b) if a[n] != b[n])
    require(not differ, 'the two release builds differ: ' + ','.join(differ))
    return a


def check_build_results(cfg):
    """Match both release-build Result objects to the exact container paths."""
    for name in ('build-a', 'build-b'):
        receipt = migrations.load_json(cfg.release / (name + '.result.json'))
        expected = {field.capitalize(): '/out/%s/%s%s' % (name, cfg.base, suffix)
                    for field, suffix in SUFFIXES.items()}
        require(receipt == expected, name + ' result differs from the release output paths')


def check_manifest(cfg, hashes):
    base = cfg.base
    directory = cfg.release / 'build-a'
    path = directory / (base + '.manifest.json')
    require(path.is_file(), 'manifest missing: ' + path.name)
    manifest = migrations.load_json(path)
    require(isinstance(manifest, dict) and isinstance(manifest.get('files'), list), 'manifest layout differs; report the raw keys')
    require(manifest.get('source_commit') == cfg.rev, 'manifest source_commit is not REV')
    require(manifest.get('version') == cfg.version, 'manifest version is not ' + cfg.version)
    require(type(manifest.get('format')) is int and manifest['format'] == MANIFEST_FORMAT,
            'manifest format is not %d' % MANIFEST_FORMAT)
    require(manifest.get('product') == PRODUCT, 'manifest product is not ' + PRODUCT)
    require(manifest.get('go_version') == GO_VERSION, 'manifest toolchain is not ' + GO_VERSION)
    require((manifest.get('os'), manifest.get('arch')) == ('linux', 'amd64'), 'manifest target is not linux/amd64')
    require(isinstance(manifest.get('key_id'), str) and SHA_RE.fullmatch(manifest['key_id']), 'invalid key ID')
    files = {}
    for f in manifest['files']:
        require(isinstance(f, dict) and isinstance(f.get('path'), str) and isinstance(f.get('sha256'), str)
                and SHA_RE.fullmatch(f['sha256']), 'manifest file entry malformed')
        require(f['path'] not in files, 'manifest repeats ' + f['path'])
        require(f.get('mode') == (0o755 if f['path'] in BINARIES else 0o644), 'unexpected mode for ' + f['path'])
        files[f['path']] = f['sha256']
    missing = sorted(RELEASE_FILES - files.keys())
    require(not missing, 'manifest lacks ' + ','.join(missing))
    require(files.keys() == RELEASE_FILES, 'unexpected manifest entries')
    for name, pin in FORMAT4_UNIT_PINS.items():
        require(files.get(name) == pin, '%s differs from its pin; stop B (tool and teardown assumptions need review)' % name)
    archive = manifest.get('archive')
    name = base + '.tar.gz'
    require(archive == {'name': name, 'size': (directory / name).stat().st_size, 'sha256': hashes['archive']},
            'manifest archive name, size or digest differs from the archive')
    require(hashes['companion'] == files['bin/shapebox'], 'companion differs from the manifest bin/shapebox')
    return manifest, files


def check_upgrade_dry(release):
    text = (release / 'upgrade-check-dry.txt').read_text().strip()
    require(text == UPGRADE_CHECK_REFUSAL, 'upgrade-check dry step did not refuse as expected: %r' % text[:200])
    return text


def check_receipt(raw, expected, message):
    # JSON object equality alone treats true as 1 and silently keeps the
    # last value of a repeated field, including nested manifest metadata.
    try:
        actual = json.loads(raw, object_pairs_hook=migrations.unique_object,
                            parse_constant=migrations.reject_number, parse_float=migrations.reject_number,
                            parse_int=migrations.json_integer)
        require(record_text(actual) == record_text(expected), message)
    except (ValueError, RecursionError):
        raise Refused(message)


def release_verify(cfg, run, shapebox, manifest=None):
    b = cfg.release / 'build-a'
    args = ['--manifest', b / (cfg.base + '.manifest.json'), '--signature', b / (cfg.base + '.manifest.sig'),
            '--trusted-key', cfg.release / 'release-signing-test.pub.pem']
    companion = b / (cfg.base + '.shapebox')
    require(sha_file(BOOTSTRAP) == BOOTSTRAP_SHA256, 'bootstrap verifier differs from its pin')
    bootstrap = run(sys.executable, '-I', '-B', BOOTSTRAP, '--openssl', cfg.openssl, *args,
                    '--companion', companion, '--version', cfg.version)
    if not run.dry_run:
        expected = {'verified': True, 'executed': False, 'companion': str(companion), 'version': cfg.version,
                    'format': MANIFEST_FORMAT, 'size': companion.stat().st_size, 'sha256': sha_file(companion)}
        check_receipt(bootstrap.stdout, expected, 'bootstrap receipt differs from the companion')
    args += ['--archive', b / (cfg.base + '.tar.gz'), '--os', 'linux', '--arch', 'amd64']
    good = run(shapebox, 'release', 'verify', *args, '--version', cfg.version)
    bad = run(shapebox, 'release', 'verify', *args, '--version', WRONG_VERSION, check=False)
    if run.dry_run:
        return None
    require(bad.returncode == 1 and not bad.stdout and bad.stderr == 'release verify failed: invalid release artifact\n',
            'release verify did not refuse a wrong version as expected')
    check_receipt(good.stdout, {'operation': 'verify', 'manifest': manifest},
                  'release verify receipt differs from the manifest')
    return {'verified': True, 'wrong_version_refused': True, 'bootstrap_sha256': BOOTSTRAP_SHA256,
            'receipt_sha256': hashlib.sha256(good.stdout.encode()).hexdigest()}


def parse_build_stdout(data, record_sha256):
    """Check the pinned record bytes and outcomes only. Artifacts need check_release."""
    require(len(data) <= migrations.MAX_REPORT_BYTES, 'invalid build record file')
    require(hashlib.sha256(data).hexdigest() == record_sha256, 'build record differs from --record-sha256')
    try:
        previous = json.loads(data, object_pairs_hook=migrations.unique_object,
                              parse_constant=migrations.reject_number, parse_float=migrations.reject_number,
                              parse_int=migrations.json_integer)
        require(isinstance(previous, dict) and record_text(previous).encode() == data,
                'expected exact build stdout')
    except (ValueError, RecursionError):
        raise Refused('invalid prior build record')
    # Only successful builds produce records. Python equality would otherwise
    # let integer 0/1 stand in for the recorded boolean outcomes.
    verify, upgrade = previous.get('release_verify'), previous.get('upgrade_check_dry')
    require(previous.get('reproducible') is True and previous.get('unit_pins_kept') is True
            and previous.get('private_key_left_container') is False
            and isinstance(verify, dict) and verify.get('verified') is True
            and verify.get('wrong_version_refused') is True
            and isinstance(upgrade, dict) and upgrade.get('refused_without_config') is True,
            'invalid prior build outcomes')
    return previous


def check_release(cfg, run, record_sha256):
    """Authenticate the original pins before running any verifier from R."""
    require(SHA_RE.fullmatch(record_sha256 or ''), 'check requires --record-sha256 (64 lowercase hex)')
    # The operator keeps R private and excludes concurrent writers. Check
    # every loose input before opening any of them, including the public
    # key. The two artifact directories are checked by compare_builds.
    r = cfg.release
    for directory in (r, r / 'tools'):
        require(stat.S_ISDIR(directory.lstat().st_mode), 'invalid release directory: %s' % directory)
    for name in ('release-n-build.json', 'release-signing-test.pub.pem', 'tools/' + cfg.verifier.name,
                 'build-a.result.json', 'build-b.result.json', 'upgrade-check-dry.txt',
                 'guest-bootstrap', 'reboot-inventory-inspect', 'build.sh', 'src.pack', 'migrations.json'):
        info = (r / name).lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, 'invalid release input: ' + name)
    path = r / 'release-n-build.json'
    require(path.stat().st_size <= migrations.MAX_REPORT_BYTES,
            'invalid build record file')
    # Parse the very bytes checked against the independently retained digest.
    data = path.read_bytes()
    previous = parse_build_stdout(data, record_sha256)
    require(previous.get('public_key_sha256') == sha_file(cfg.release / 'release-signing-test.pub.pem'),
            'disposable public key differs from build record')
    fields = {'mac_shapebox_sha256', 'linux_amd64_shapebox_sha256'}
    require(fields.intersection(previous) == {cfg.verifier_field}, 'unexpected verifier profile')
    out = verify_outputs(cfg, run, previous[cfg.verifier_field], None, previous=previous)
    require(record_text(out).encode() == data, 'release differs from build record')
    return out


def verify_outputs(cfg, run, verifier_sha, listing, *, previous=None):
    """Steps 6-8 using the host verifier digest from the build or the pinned record."""
    r = cfg.release
    shapebox = cfg.verifier
    if run.dry_run:
        release_verify(cfg, run, shapebox)
        return None
    info = shapebox.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, 'invalid host verifier: %s' % shapebox)
    check_verifier_mode(info.st_mode)
    require(verifier_sha == sha_file(shapebox), cfg.platform + ' shapebox differs from build digest')
    check_build_results(cfg)
    builds = compare_builds(r, flat=True)
    require(set(builds) == {cfg.base + suffix for suffix in SUFFIXES.values()}, 'unexpected release output names')
    hashes = {name: builds[cfg.base + suffix] for name, suffix in SUFFIXES.items()}
    manifest, files = check_manifest(cfg, hashes)
    if previous is not None:
        # Two copies can agree after a substitution. Match both digest maps
        # before passing any artifact to the bootstrap or release verifier.
        require(previous.get('build_files') == builds and previous.get('hashes') == hashes,
                'release artifacts differ from build record')
    upgrade = check_upgrade_dry(r)
    verify = release_verify(cfg, run, shapebox, manifest)
    if listing is None:
        listing = migrations.record(migrations.load_list(r / 'migrations.json'), cfg.rev)
        require(listing == migrations.load_json(r / 'migrations.json'), 'migration list differs from REV')
    out = {'rev': cfg.rev, 'version': cfg.version, 'key_mode': KEY_MODE, 'signing_key': cfg.key,
           'product': PRODUCT, 'format': MANIFEST_FORMAT, 'key_id': manifest['key_id'],
           'os': manifest['os'], 'arch': manifest['arch'], 'archive_name': manifest['archive']['name'],
           'private_key_left_container': False, 'go_version': manifest.get('go_version'),
           'reproducible': True, 'build_files': builds, 'hashes': hashes,
           'public_key_sha256': sha_file(r / 'release-signing-test.pub.pem'),
           'guest_bootstrap_sha256': sha_file(r / 'guest-bootstrap'),
           'reboot_inventory_inspect_sha256': sha_file(r / 'reboot-inventory-inspect'),
           'build_sh_sha256': sha_file(r / 'build.sh'), 'src_pack_sha256': sha_file(r / 'src.pack'),
           cfg.verifier_field: verifier_sha,
           'manifest_files': files, 'unit_pins_kept': True, 'release_verify': verify,
           'upgrade_check_dry': {'refused_without_config': True, 'stderr': upgrade},
           'migrations': {'count': listing['count'], 'last': listing['last'], 'last_name': listing['last_name'],
                          'list_sha256': listing['list_sha256']}}
    return out


def write_new(path, text, dry_run=False):
    if dry_run:
        return
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as out:
        out.write(text)


def record_text(out):
    return json.dumps(out, indent=2, sort_keys=True) + '\n'


def build(cfg, run):
    listing = prepare_source(cfg, run)
    verifier = build_verifier(cfg, run)
    container_build(cfg, run)
    out = verify_outputs(cfg, run, verifier, listing)
    if out is not None:
        write_new(cfg.release / 'release-n-build.json', record_text(out))
    return out


def main(argv=None, runner=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('command', choices=('plan', 'build', 'check'))
    parser.add_argument('--checkout', required=True, help='clean checkout K holding REV')
    parser.add_argument('--rev', required=True, help='H-N1: 40-hex release commit')
    parser.add_argument('--day', required=True, help='YYYYMMDD')
    parser.add_argument('--tools', required=True, help='absolute TOOLS directory')
    parser.add_argument('--key-mode', required=True, help='H-KEY answer, verbatim (only disposable-lab proceeds)')
    parser.add_argument('--record-sha256', help='check only, SHA-256 of separately retained build stdout')
    parser.add_argument('--signing-key-file', help='optional; must be %s' % DISPOSABLE_KEY)
    parser.add_argument('--openssl', help='absolute trusted OpenSSL executable for the selected host')
    parser.add_argument('--mac-go', help='go1.27.3 darwin/arm64 binary (default: %s)' % MAC_GO)
    parser.add_argument('--linux-go', help='select Linux AMD64 verifier with an absolute go1.27.3 path')
    args = parser.parse_args(argv)
    try:
        cfg = Config(args.checkout, args.rev, args.day, args.tools, args.key_mode, args.signing_key_file, args.mac_go, openssl=args.openssl, linux_go=args.linux_go)
        run = runner or Runner(dry_run=args.command == 'plan')
        if args.command == 'check':
            out = check_release(cfg, run, args.record_sha256)
        else:
            require(args.record_sha256 is None, '--record-sha256 is only valid for check')
            out = build(cfg, run)
        if args.command == 'plan':
            out = {'plan': run.commands, 'release_directory': str(cfg.release), 'version': cfg.version,
                   'signing_key': cfg.key, 'build_sh_sha256': hashlib.sha256(BUILD_SH.encode()).hexdigest()}
    except (Refused, OSError, ValueError, tarfile.TarError, subprocess.TimeoutExpired) as error:
        print(json.dumps({'refused': str(error), 'command': args.command}), file=sys.stderr)
        return 2
    sys.stdout.write(record_text(out))
    return 0


if __name__ == '__main__':
    sys.exit(main())
