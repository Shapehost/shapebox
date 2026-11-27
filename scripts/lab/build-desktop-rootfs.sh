#!/usr/bin/env bash
# Produce unqualified Ubuntu candidates only. Never installs packages on the host.
set -euo pipefail
umask 077
base=/var/lib/agents-cloud/desktop-images
base_name=ubuntu-base-24.04.5-base-amd64.tar.gz
base_url=https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release
base_sha=e77b6f10c2590cef872b33ee9f635a0e3fd1f57fb074c0e52b5c7f56147a0c86
snapshot=20261111T000000Z
snapshot_url=https://snapshot.ubuntu.com/ubuntu/$snapshot
busybox_sha=dbac288c29ba568459550a2da9e7ae0ded6b1fc728ee9fad3044c44e62d6ac14
mke2fs_sha=07cd24ce58a410cc9cee93c55ae5ac95986df016c5907dc7a49b55389bd41ed2
mke2fs_conf_sha=def9e1d4dbf51f44c51303349338086cf23d60c3cc7e9e99442ee554eb9f5de6
export SOURCE_DATE_EPOCH=1794355200 TZ=UTC LC_ALL=C
fail() { printf '%s\n' "$*" >&2; exit 1; }
[[ $EUID == 0 && $(uname -m) == x86_64 ]] || fail 'Requires isolated lab root x86_64'
lab_identity="$(hostname):$(tr '[:upper:]' '[:lower:]' < /sys/class/dmi/id/product_uuid)"
case "$lab_identity" in
  agents-cloud-m0-01:7d884427-4524-4109-a73b-fc847229a72d|agents-cloud-m0-02:cb9d447f-5fc1-4e42-9358-4db0d7925d83) ;;
  *) fail 'Wrong isolated lab hostname/SMBIOS UUID' ;;
esac
check_sha() { [[ $(sha256sum -- "$1" | cut -d ' ' -f1) == "$2" ]] || fail "Pinned input mismatch: $1"; }
private_dir() { [[ -d $1 && ! -L $1 && $(stat -c '%u:%a' "$1") == 0:700 ]] || fail 'Unsafe builder directory'; }
if [[ ${1:-} != --worker ]]; then
  [[ $# == 1 ]] || fail 'Usage: build-desktop-rootfs.sh STATIC_GUEST_AGENT'
  for tool in systemd-run unshare curl sha256sum tar mount umount chroot python3 readelf gpgv mke2fs debugfs e2fsck ldd dpkg-query findmnt; do command -v "$tool" >/dev/null; done
  [[ -f $1 && ! -L $1 ]] || fail 'Guest agent must be a regular static executable'
  readelf -h "$1" | grep -q 'Advanced Micro Devices X86-64'
  ! readelf -l "$1" | grep -q INTERP || fail 'Guest agent must be statically linked'
  [[ $(stat -c %s "$1") -le 67108864 ]] || fail 'Guest agent exceeds 64MiB'
  [[ $(findmnt -n -o TARGET -T /var/lib/agents-cloud) == /var/lib/agents-cloud ]] || fail 'Dedicated lab data mount required'
  [[ $(df -Pk /var/lib/agents-cloud | awk 'NR==2 {print $4}') -ge 12582912 ]] || fail 'Requires 12GiB free on lab data disk'
  [[ $(awk '/MemAvailable:/ {print $2}' /proc/meminfo) -ge 4194304 ]] || fail 'Requires 4GiB available RAM'
  if [[ ! -e $base && ! -L $base ]]; then mkdir -m 0700 "$base"; fi
  private_dir "$base"
  run=$(mktemp -d "$base/candidate-XXXXXXXX")
  source_dir=$(dirname -- "$(readlink -f "$0")")
  [[ -f $source_dir/normalize-linux-ext4.py && ! -L $source_dir/normalize-linux-ext4.py ]] || fail 'Normalizer source required'
  cp -- "$(readlink -f "$0")" "$run/build-script.sh"
  cp -- "$source_dir/normalize-linux-ext4.py" "$run/normalize-linux-ext4.py"
  cp -- "$1" "$run/guest-agent"
  chmod 0700 "$run/build-script.sh" "$run/guest-agent" "$run/normalize-linux-ext4.py"
  host_mnt_ns=$(readlink /proc/self/ns/mnt)
  host_pid_ns=$(readlink /proc/self/ns/pid)
  printf 'Build directory: %s\n' "$run"
  exec systemd-run --unit="agents-cloud-desktop-image-${run##*-}" --wait --pipe --collect \
    -p PrivateMounts=yes -p MemoryMax=3G -p MemorySwapMax=0 -p CPUQuota=200% \
    -p TasksMax=256 -p RuntimeMaxSec=3600 -p KillMode=control-group \
    /usr/bin/unshare --mount --pid --fork --kill-child=SIGKILL --mount-proc \
    /bin/bash "$run/build-script.sh" --worker "$run" "$host_mnt_ns" "$host_pid_ns"
fi
[[ $# == 4 && $2 == "$base"/candidate-* && $(dirname -- "$2") == "$base" ]] || fail 'Invalid worker path'
run=$2
private_dir "$base"; private_dir "$run"
[[ $(readlink -f "$0") == "$run/build-script.sh" ]] || fail 'Worker must execute its isolated script copy'
[[ $3 =~ ^mnt:\[[0-9]+\]$ && $4 =~ ^pid:\[[0-9]+\]$ ]] || fail 'Invalid original namespace identifiers'
[[ $(readlink /proc/self/ns/mnt) != "$3" ]] || fail 'Private mount namespace required'
[[ $(readlink /proc/self/ns/pid) != "$4" && $(readlink /proc/self/ns/pid) == "$(readlink /proc/1/ns/pid)" ]] || fail 'Private PID namespace and matching proc mount required'
[[ $$ == 1 ]] || fail 'Builder must supervise its private PID namespace'
mount --make-rprivate /
grep -q '/agents-cloud-desktop-image-.*\.service$' /proc/self/cgroup || fail 'Bounded builder service required'
cd "$run"
[[ ! -e root-tree && ! -e data-tree && ! -e build.log ]] || fail 'Build directory already used'
exec > >(tee build.log) 2>&1
root=$run/root-tree
data=$run/data-tree
cleanup() {
  rc=$?; trap - EXIT
  for p in "$root/proc" "$root/dev"; do
    if mountpoint -q "$p"; then umount "$p" || rc=1; fi
  done
  printf '%s\n' "$rc" > "$run/exit-code"
  exit "$rc"
}
trap cleanup EXIT
check_sha /usr/bin/busybox "$busybox_sha"
! readelf -l /usr/bin/busybox | grep -q INTERP || fail 'Pinned BusyBox must be static'
check_sha "$(readlink -f "$(command -v mke2fs)")" "$mke2fs_sha"
check_sha /etc/mke2fs.conf "$mke2fs_conf_sha"
mke2fs -V 2> mke2fs-version.txt
grep -q '^mke2fs 1\.47\.0 ' mke2fs-version.txt || fail 'Unexpected mke2fs version'
cp /etc/mke2fs.conf mke2fs.conf
cp /usr/bin/busybox busybox
sha256sum build-script.sh normalize-linux-ext4.py guest-agent busybox mke2fs.conf > build-inputs.sha256
sha256sum "$(readlink -f "$(command -v mke2fs)")" >> build-inputs.sha256
# Record the pinned formatter's resolved dynamic dependencies and host packages.
# These are build inputs, not a claim that independent builds are identical.
python3 - "$(readlink -f "$(command -v mke2fs)")" <<'PYLIBS'
import hashlib,json,os,pathlib,re,stat,subprocess,sys
env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'}
def output(args):
    result=subprocess.run(args,check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15,env=env)
    assert len(result.stdout)<=65536 and len(result.stderr)<=65536, 'Oversized dependency metadata'
    return result.stdout.decode('utf-8')
raw=output(['ldd',sys.argv[1]])
pathlib.Path('mke2fs-ldd.txt').write_text(raw)
paths=set()
for line in raw.splitlines():
    line=line.strip()
    if re.fullmatch(r'linux-vdso\.so\.\d+ \(0x[0-9a-fA-F]+\)',line):
        continue
    match=re.fullmatch(r'(?:[^\s]+ => )?(/[^\s]+) \(0x[0-9a-fA-F]+\)',line)
    assert match, 'Unresolved or unexpected dynamic dependency: '+line
    paths.add(match.group(1))
assert 1<=len(paths)<=32, 'Unexpected dynamic dependency count'
records=[]
total=0
for name in sorted(paths):
    path=pathlib.Path(name).resolve(strict=True)
    with path.open('rb') as stream:
        info=os.fstat(stream.fileno())
        assert stat.S_ISREG(info.st_mode) and info.st_uid==0 and not info.st_mode&0o022, 'Untrusted dynamic dependency'
        assert 0<info.st_size<=64*1024*1024, 'Dynamic dependency exceeds size bound'
        total+=info.st_size
        assert total<=128*1024*1024, 'Dynamic dependencies exceed total size bound'
        digest=hashlib.sha256()
        size=0
        while chunk:=stream.read(1024*1024):
            size+=len(chunk)
            assert size<=info.st_size, 'Dynamic dependency grew while hashing'
            digest.update(chunk)
        assert size==info.st_size, 'Dynamic dependency changed while hashing'
    records.append({'loader_path':name,'resolved_path':str(path),'bytes':size,'sha256':digest.hexdigest()})
pathlib.Path('mke2fs-libraries.json').write_text(json.dumps(records,indent=2)+'\n')
pathlib.Path('mke2fs-libraries.sha256').write_text(''.join(r['sha256']+'  '+r['resolved_path']+'\n' for r in records))
packages=output(['dpkg-query','-W','-f=${binary:Package}\t${Version}\t${Architecture}\t${Status}\n','e2fsprogs','libext2fs*','libcom-err*'])
rows=[line.split('\t') for line in packages.splitlines()]
installed=[row for row in rows if len(row)==4 and row[3]=='install ok installed']
for prefix in ('e2fsprogs','libext2fs','libcom-err'):
    assert any(row[0].split(':')[0].startswith(prefix) for row in installed), 'Missing host formatter package: '+prefix
pathlib.Path('mke2fs-host-packages.tsv').write_text(''.join('\t'.join(row)+'\n' for row in sorted(installed)))
PYLIBS
sha256sum mke2fs-version.txt mke2fs-ldd.txt mke2fs-libraries.json mke2fs-libraries.sha256 mke2fs-host-packages.tsv >> build-inputs.sha256
# Distribution-installed keyrings only. No downloaded/imported signing keys.
keyrings=()
for key in /usr/share/keyrings/ubuntu-archive-keyring.gpg /usr/share/keyrings/ubuntu-cloudimage-keyring.gpg /usr/share/keyrings/ubuntu-cdimage-keyring.gpg; do
  if [[ -f $key && ! -L $key ]]; then
    [[ $(stat -c %u "$key") == 0 ]] || fail 'Untrusted keyring owner'
    [[ $((8#$(stat -c %a "$key") & 8#022)) == 0 ]] || fail 'Writable trust keyring'
    keyrings+=(--keyring "$key"); sha256sum "$key" >> build-inputs.sha256
  fi
done
[[ ${#keyrings[@]} -gt 0 ]] || fail 'Install trusted Ubuntu distribution keyrings first'
fetch() { curl --fail --location --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 2 --connect-timeout 15 --max-time 240 --max-filesize "$3" "$1" -o "$2"; }
fetch "$base_url/$base_name" base.tar.gz 536870912
check_sha base.tar.gz "$base_sha"
fetch "$base_url/SHA256SUMS" ubuntu-SHA256SUMS 1048576
fetch "$base_url/SHA256SUMS.gpg" ubuntu-SHA256SUMS.gpg 1048576
gpgv "${keyrings[@]}" --status-fd 1 ubuntu-SHA256SUMS.gpg ubuntu-SHA256SUMS > ubuntu-signature-status.txt 2> ubuntu-signature.log
python3 - "$base_sha" "$base_name" <<'PY'
import pathlib,sys
rows=[line.split() for line in pathlib.Path('ubuntu-SHA256SUMS').read_text().splitlines()]
assert any(len(row)==2 and row[0]==sys.argv[1] and row[1].lstrip('*')==sys.argv[2] for row in rows), 'Signed base checksum mismatch'
PY
mkdir -m 0700 root-tree data-tree
# Only the pinned, authenticated archive reaches extraction.
tar --numeric-owner -xpf base.tar.gz -C "$root"
chmod 0755 "$root" "$data"
mkdir -p "$root/proc" "$root/dev" "$root/usr/sbin" "$root/etc/apt/sources.list.d" "$root/etc/apt/apt.conf.d"
mount -t tmpfs -o mode=0755,nosuid tmpfs "$root/dev"
for spec in 'null 1 3 666' 'zero 1 5 666' 'random 1 8 666' 'urandom 1 9 666' 'tty 5 0 666'; do
  read -r name major minor mode <<< "$spec"; mknod -m "$mode" "$root/dev/$name" c "$major" "$minor"
done
mount -t proc -o ro,nosuid,nodev,noexec proc "$root/proc"
printf '#!/bin/sh\nexit 101\n' > "$root/usr/sbin/policy-rc.d"
chmod 0755 "$root/usr/sbin/policy-rc.d"
# Packages see only the private PID namespace through read-only proc.
# policy-rc.d prevents package service starts; no host service sockets are bound.
rm -f "$root/etc/resolv.conf"
cp /etc/resolv.conf "$root/etc/resolv.conf"
chmod 0644 "$root/etc/resolv.conf"
# Temporary TLS bootstrap only; apt still verifies signed Ubuntu metadata.
mkdir -p "$root/etc/ssl/certs"
cp /etc/ssl/certs/ca-certificates.crt "$root/etc/ssl/certs/ca-certificates.crt"
chmod 0755 "$root/etc/ssl" "$root/etc/ssl/certs"
chmod 0644 "$root/etc/ssl/certs/ca-certificates.crt"
sha256sum /etc/ssl/certs/ca-certificates.crt >> build-inputs.sha256
rm -f "$root/etc/apt/sources.list"
find "$root/etc/apt/sources.list.d" -mindepth 1 -maxdepth 1 -delete
# Preserve downloaded package inputs even when the base carries container cleanup defaults.
rm -f "$root/etc/apt/apt.conf.d/docker-clean"
cat > "$root/etc/apt/sources.list.d/ubuntu.sources" <<EOF
Types: deb
URIs: $snapshot_url/
Suites: noble noble-updates noble-security
Components: main universe
Architectures: amd64
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
Check-Valid-Until: no
EOF
# Snapshot timestamp freezes metadata; disabling historical expiry does not disable signatures.
cat > "$root/etc/apt/apt.conf.d/99candidate" <<'APT'
Acquire::Retries "2";
Acquire::http::Timeout "60";
Acquire::https::Timeout "60";
Acquire::AllowInsecureRepositories "false";
Acquire::AllowDowngradeToInsecureRepositories "false";
APT::Keep-Downloaded-Packages "true";
Binary::apt::APT::Keep-Downloaded-Packages "true";
APT
export DEBIAN_FRONTEND=noninteractive
chroot "$root" apt-get -o APT::Update::Error-Mode=any update
packages=(systemd-sysv udev apt ca-certificates iproute2 procps util-linux e2fsprogs curl xfce4-session xfce4-panel xfce4-settings xfdesktop4 xfwm4 xfce4-terminal thunar tigervnc-standalone-server dbus-x11 fonts-dejavu-core libgtk-3-0t64 libdbus-glib-1-2 libasound2t64 libxt6t64 libx11-xcb1 libnss3 libnspr4 libxcomposite1 libxdamage1 libxrandr2 libgbm1 x11-utils xauth)
pins=()
for package in "${packages[@]}"; do
  version=$(chroot "$root" apt-cache policy "$package" | awk '/Candidate:/ {print $2}')
  [[ -n $version && $version != '(none)' && $version != *$'\n'* ]] || fail "Snapshot package unavailable: $package"
  pins+=("$package=$version"); printf '%s=%s\n' "$package" "$version" >> requested-package-pins.txt
done
chroot "$root" apt-get install -y --no-install-recommends "${pins[@]}"
# Official Mozilla release inputs are pinned separately from Ubuntu packages.
firefox_url=https://archive.mozilla.org/pub/firefox/releases/160.0
firefox_sha512=e9c7ed0d4abc6eb3648c2c5652bd325e690423ef49414ef201eac59c0932ea8ec52260cf652510b2c98971c7e7eb36e6be8101d87cae17c6dd28ed763bac32a6
fetch "$firefox_url/KEY" firefox-KEY 65536
check_sha firefox-KEY b0c538f0f145fa902ac55455d92d4e9a627c2c6865d79c81b280bcb55d75b798
fetch "$firefox_url/SHA512SUMS" firefox-SHA512SUMS 2097152
check_sha firefox-SHA512SUMS 8ed08e26b7925dac723701b458ac8dab2983711f6104828a8fbd22be543445bf
fetch "$firefox_url/SHA512SUMS.asc" firefox-SHA512SUMS.asc 65536
python3 - <<'PYKEY'
import base64,pathlib,re
text=pathlib.Path('firefox-KEY').read_text()
blocks=re.findall(r'-----BEGIN PGP PUBLIC KEY BLOCK-----\s*(.*?)-----END PGP PUBLIC KEY BLOCK-----',text,re.S)
assert len(blocks)==1, 'Unexpected Mozilla public key structure'
lines=[line.strip() for line in blocks[0].splitlines() if line.strip() and ':' not in line and not line.startswith('=')]
pathlib.Path('firefox-keyring.gpg').write_bytes(base64.b64decode(''.join(lines),validate=True))
PYKEY
gpgv --keyring "$run/firefox-keyring.gpg" --status-fd 1 firefox-SHA512SUMS.asc firefox-SHA512SUMS > firefox-signature-status.txt 2> firefox-signature.log
# Full primary fingerprint from the pinned official Mozilla release key.
python3 - <<'PYSIGNER'
import pathlib
rows=[line.split() for line in pathlib.Path('firefox-signature-status.txt').read_text().splitlines()]
assert any(len(r)>=12 and r[:2]==['[GNUPG:]','VALIDSIG'] and r[-1]=='14F26682D0916CDD81E37B6D61B7B526D98F0353' for r in rows), 'Unexpected Mozilla signer'
PYSIGNER
python3 - "$firefox_sha512" <<'PYFIREFOX'
import pathlib,sys
rows=[line.split() for line in pathlib.Path('firefox-SHA512SUMS').read_text().splitlines()]
assert [row for row in rows if len(row)==2 and row[1]=='linux-x86_64/en-US/firefox-160.0.tar.xz']==[[sys.argv[1],'linux-x86_64/en-US/firefox-160.0.tar.xz']]
PYFIREFOX
fetch "$firefox_url/linux-x86_64/en-US/firefox-160.0.tar.xz" firefox.tar.xz 268435456
printf '%s  firefox.tar.xz\n' "$firefox_sha512" | sha512sum --check --status
mkdir -p "$root/opt"
chmod 0755 "$root/opt"
tar --no-same-owner --same-permissions -xJf firefox.tar.xz -C "$root/opt"
[[ -x $root/opt/firefox/firefox ]] || fail 'Firefox archive missing executable'
# Private build umask leaves archive-created directories0700. These public
# application directories must be traversable by the nonroot desktop user.
find "$root/opt/firefox" -type d -exec chmod 0755 {} +
ln -s /opt/firefox/firefox "$root/usr/bin/firefox"
mkdir -p "$root/opt/firefox/distribution" "$root/usr/share/applications"
chmod 0755 "$root/opt/firefox/distribution" "$root/usr/share/applications"
printf '%s\n' '{"policies":{"DisableAppUpdate":true,"DisableTelemetry":true,"DontCheckDefaultBrowser":true}}' > "$root/opt/firefox/distribution/policies.json"
cat > "$root/usr/share/applications/firefox.desktop" <<'DESKTOP'
[Desktop Entry]
Type=Application
Name=Firefox
Exec=/opt/firefox/firefox %u
Icon=firefox
Terminal=false
Categories=Network;WebBrowser;
DESKTOP
chmod 0644 "$root/opt/firefox/distribution/policies.json" "$root/usr/share/applications/firefox.desktop"
chroot "$root" /opt/firefox/firefox --version > firefox-version.txt 2> firefox-version-stderr.txt
grep -q '^Mozilla Firefox 160.0$' firefox-version.txt || fail 'Firefox executable version mismatch'
# Preserve effective VNC CLI documentation from the pinned package for review.
chroot "$root" /usr/bin/Xtigervnc -help > tigervnc-help.txt 2>&1 || true
for option in SecurityTypes AlwaysShared AcceptCutText SendCutText rfbport; do grep -q "$option" tigervnc-help.txt || fail 'Pinned VNC option unavailable'; done
# Rebuild the CA bundle from the installed, version-pinned package.
rm -f "$root/etc/ssl/certs/ca-certificates.crt"
chroot "$root" update-ca-certificates --fresh
chroot "$root" dpkg-query -W '-f=${Package}\t${Version}\t${Architecture}\t${db:Status-Abbrev}\n' > packages.tsv
cp -a "$root/var/lib/apt/lists" apt-metadata
cp -a "$root/var/cache/apt/archives" package-archives
find apt-metadata package-archives -type f -print0 | sort -z | xargs -0 -r sha256sum > apt-inputs.sha256
[[ $(find apt-metadata -maxdepth 1 -name '*_InRelease' | wc -l) == 3 ]] || fail 'Expected three signed snapshot suites'
chroot "$root" apt-get clean
rm -f "$root/usr/sbin/policy-rc.d" "$root/etc/machine-id" "$root/var/lib/dbus/machine-id" "$root/var/lib/systemd/random-seed"
: > "$root/etc/machine-id"
mkdir -p "$root/var/lib/dbus"
ln -s /etc/machine-id "$root/var/lib/dbus/machine-id"
printf 'agents-cloud-linux\n' > "$root/etc/hostname"
printf 'nameserver 127.0.0.1\n' > "$root/etc/resolv.conf"
mkdir -p "$root/data" "$root/usr/local/bin" "$root/etc/systemd/system/multi-user.target.wants" "$root/etc/systemd/journald.conf.d"
chmod 0755 "$root/data" "$root/usr/local" "$root/usr/local/bin"
install -m 0755 guest-agent "$root/usr/local/bin/guest-agent"
install -m 0755 busybox "$root/usr/bin/busybox"
printf '#!/bin/sh\nexec /sbin/init\n' > "$root/init"; chmod 0755 "$root/init"
printf '/dev/vdb /data ext4 defaults 0 0\n' > "$root/etc/fstab"
cat > "$root/etc/systemd/system/guest-agent.service" <<'UNIT'
[Unit]
Description=Agents Cloud Linux guest control
After=local-fs.target data.mount
Requires=data.mount
RequiresMountsFor=/data
[Service]
ExecStart=/usr/local/bin/guest-agent --port=1024 --firecracker-shutdown
Restart=on-failure
RestartSec=1
# The agent kills each PTY session through its own cgroup leaf (BRW-31).
Delegate=yes
TimeoutStopSec=5s
[Install]
WantedBy=multi-user.target
UNIT
ln -s ../guest-agent.service "$root/etc/systemd/system/multi-user.target.wants/guest-agent.service"
cat > "$root/etc/systemd/system/guest-file-stream.service" <<'FILESTREAMUNIT'
[Unit]
Description=Agents Cloud guest file streaming
After=local-fs.target data.mount
Requires=data.mount
RequiresMountsFor=/data
[Service]
ExecStart=/usr/local/bin/guest-agent --file-stream
Restart=on-failure
RestartSec=1
TimeoutStopSec=15s
UMask=0022
[Install]
WantedBy=multi-user.target
FILESTREAMUNIT
chmod 0644 "$root/etc/systemd/system/guest-file-stream.service"
ln -s ../guest-file-stream.service "$root/etc/systemd/system/multi-user.target.wants/guest-file-stream.service"
# This account is guest-local; no user or service is created on the host.
chroot "$root" groupadd --gid 1000 desktop
chroot "$root" useradd --uid 1000 --gid 1000 --home-dir /data/home/desktop --shell /bin/bash --no-create-home desktop
chroot "$root" runuser -u desktop -- test -r /opt/firefox/browser/omni.ja
chroot "$root" runuser -u desktop -- /opt/firefox/firefox --version > firefox-unprivileged-version.txt 2> firefox-unprivileged-version-stderr.txt
grep -q '^Mozilla Firefox 160.0$' firefox-unprivileged-version.txt || fail 'Nonroot Firefox executable version mismatch'
mkdir -p "$data/home/desktop/Desktop"
chmod 0755 "$data/home"
chown -R 1000:1000 "$data/home/desktop"
chmod 0700 "$data/home/desktop"
cat > "$root/etc/systemd/system/guest-desktop.service" <<'DESKTOPUNIT'
[Unit]
Description=Agents Cloud isolated desktop supervisor
After=local-fs.target data.mount
Requires=data.mount
RequiresMountsFor=/data
[Service]
User=desktop
Group=desktop
Environment=HOME=/data/home/desktop
Environment=USER=desktop
Environment=LOGNAME=desktop
Environment=DISPLAY=:1
Environment=PATH=/usr/bin:/bin
ExecStart=/usr/local/bin/guest-agent --desktop
Restart=on-failure
RestartSec=2
KillMode=control-group
TimeoutStopSec=10s
UMask=0077
[Install]
WantedBy=multi-user.target
DESKTOPUNIT
chmod 0644 "$root/etc/systemd/system/guest-desktop.service"
ln -s ../guest-desktop.service "$root/etc/systemd/system/multi-user.target.wants/guest-desktop.service"
# Guest agent owns interface/DNS configuration; no competing daemon.
for unit in systemd-networkd.service systemd-networkd.socket systemd-networkd-wait-online.service systemd-resolved.service NetworkManager.service; do
  ln -sf /dev/null "$root/etc/systemd/system/$unit"
done
printf '[Journal]\nStorage=volatile\nRuntimeMaxUse=32M\n' > "$root/etc/systemd/journald.conf.d/candidate.conf"
umount "$root/proc"; umount "$root/dev"
find "$root/var/log" -type f -exec truncate -s 0 {} +
find "$root/tmp" "$root/var/tmp" -mindepth 1 -delete
# Keep the authenticated snapshot indexes for ordinary package installation.
# The persistent user workflow installs an absent exact-version package without
# an unbounded metadata refresh; apt-get clean above removes archives, not indexes.
# Host inode/device cache is regenerated by ldconfig and is not a portable image input.
rm -f "$root/var/cache/ldconfig/aux-cache"
# Stable file timestamps/UUID/hash seed improve repeatability, not a reproducibility proof.
find "$root" "$data" -xdev -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
[[ $(du -sk "$root" | cut -f1) -le 3145728 && $(du -sk "$data" | cut -f1) -le 786432 ]] || fail 'Tree exceeds 75 percent image fit budget'
# Bound allocated-entry command output before formatting; hardlinks are counted
# conservatively and eight entries are reserved for filesystem-created metadata.
# At most 32768 ordinary inodes keeps six bounded debugfs commands per inode
# below the unchanged 32 MiB normalizer output ceiling.
for tree in "$root" "$data"; do
  entries=$(find "$tree" -xdev -printf '.' | wc -c)
  [[ $entries -le 32760 ]] || fail 'Tree exceeds normalizer allocated-entry budget'
done
truncate -s 4294967296 root.ext4
truncate -s 1073741824 data.ext4
export E2FSPROGS_FAKE_TIME=$SOURCE_DATE_EPOCH MKE2FS_CONFIG=$run/mke2fs.conf
# Keep the existing normalizer inode budget on the larger desktop root.
mke2fs -q -t ext4 -F -b 4096 -I 256 -N 131072 -m 0 -U 63511b6e-600d-45c2-a175-011111111111 -E lazy_itable_init=0,lazy_journal_init=0,hash_seed=63511b6e-600d-45c2-a175-011111111111 -d "$root" root.ext4
mke2fs -q -t ext4 -F -b 4096 -I 256 -m 0 -U 63511b6e-600d-45c2-a175-022222222222 -E lazy_itable_init=0,lazy_journal_init=0,hash_seed=63511b6e-600d-45c2-a175-022222222222 -d "$data" data.ext4
python3 "$run/normalize-linux-ext4.py" "$run/root.ext4"
python3 "$run/normalize-linux-ext4.py" "$run/data.ext4"
sha256sum firefox.tar.xz firefox-KEY firefox-SHA512SUMS firefox-SHA512SUMS.asc firefox-signature-status.txt firefox-version.txt firefox-unprivileged-version.txt tigervnc-help.txt base.tar.gz ubuntu-SHA256SUMS ubuntu-SHA256SUMS.gpg guest-agent busybox build-script.sh normalize-linux-ext4.py root.ext4.normalization.json data.ext4.normalization.json packages.tsv requested-package-pins.txt apt-inputs.sha256 build-inputs.sha256 mke2fs-version.txt mke2fs-ldd.txt mke2fs-libraries.json mke2fs-libraries.sha256 mke2fs-host-packages.tsv root.ext4 data.ext4 > SHA256SUMS
python3 - "$snapshot_url" "$base_url/$base_name" "$SOURCE_DATE_EPOCH" <<'PY'
import hashlib,json,pathlib,sys
hashes={p:hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest() for p in ('firefox-KEY','firefox-SHA512SUMS','firefox-SHA512SUMS.asc','firefox-signature-status.txt','firefox-version.txt','tigervnc-help.txt','packages.tsv','guest-agent','busybox','build-script.sh','normalize-linux-ext4.py','root.ext4.normalization.json','data.ext4.normalization.json','requested-package-pins.txt','build-inputs.sha256','mke2fs-version.txt','mke2fs-ldd.txt','mke2fs-libraries.json','mke2fs-libraries.sha256','mke2fs-host-packages.tsv')}
pathlib.Path('build-manifest.json').write_text(json.dumps({'version':1,'base_url':sys.argv[2],'snapshot_url':sys.argv[1],'source_date_epoch':int(sys.argv[3]),'root_bytes':4294967296,'template':'linux-desktop','desktop_policy':'rfb3.8-raw-v1','firefox_version':'160.0','data_bytes':1073741824,'inputs':hashes,'qualified':False,'reproducibility_verified':False},indent=2)+'\n')
PY
printf '%s\n' 'UNQUALIFIED: boot, packages, HTTPS, persistence and cleanup require actual acceptance.' 'Reproducibility NOT established: compare two independent builds. Allocated ordinary inode times are normalized with pinned checksum-aware tools, readback, preserved-byte verification and clean filesystem checks.' > QUALIFICATION.txt
printf 'Candidate images prepared at %s; nothing promoted.\n' "$run"
