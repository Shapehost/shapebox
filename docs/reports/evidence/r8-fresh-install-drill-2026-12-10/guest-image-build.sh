#!/usr/bin/env bash
# R8 drill input: an unqualified minimal Ubuntu guest image for the smoke profile and one
# Linux template. A reduction of scripts/lab/build-linux-rootfs.sh --network-rebind at the
# commit under test (same pinned base, snapshot, packages, units and image geometry),
# without that script's lab02 identity checks and old-named build paths. Not a product tool.
# usage: guest-image-build.sh STATIC_GUEST_AGENT OUTPUT_DIR [DEB_SEED_DIR]
# DEB_SEED_DIR: .deb files kept from an interrupted run; apt checks each against the signed snapshot metadata.
set -euo pipefail
umask 077
base_name=ubuntu-base-24.04.5-base-amd64.tar.gz
base_url=https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release
base_sha=e77b6f10c2590cef872b33ee9f635a0e3fd1f57fb074c0e52b5c7f56147a0c86
snapshot_url=https://snapshot.ubuntu.com/ubuntu/20261111T000000Z
export SOURCE_DATE_EPOCH=1794355200 TZ=UTC LC_ALL=C DEBIAN_FRONTEND=noninteractive
fail() { printf '%s\n' "$*" >&2; exit 1; }
if [[ ${1:-} != --worker ]]; then
  [[ $EUID == 0 && ( $# == 2 || $# == 3 ) && -f $1 && ! -e $2 ]] || fail 'usage'
  run=$(mktemp -d /root/guest-build-XXXXXXXX)
  cp -- "$(readlink -f "$0")" "$run/build.sh"; cp -- "$1" "$run/guest-agent"
  exec unshare --mount --pid --fork --kill-child=SIGKILL --mount-proc /bin/bash "$run/build.sh" --worker "$run" "$2" "${3:-}"
fi
run=$2; out=$3; seed=${4:-}; cd "$run"; mount --make-rprivate /
root=$run/root-tree; data=$run/data-tree
trap 'for p in "$root/proc" "$root/dev"; do mountpoint -q "$p" && umount "$p"; done' EXIT
fetch() { curl -sS --fail --location --proto '=https' --tlsv1.2 --retry 2 --connect-timeout 15 --max-time 240 "$1" -o "$2"; }
fetch "$base_url/$base_name" base.tar.gz
[[ $(sha256sum base.tar.gz | cut -d' ' -f1) == "$base_sha" ]] || fail 'base pin mismatch'
fetch "$base_url/SHA256SUMS" SUMS; fetch "$base_url/SHA256SUMS.gpg" SUMS.gpg
gpgv --keyring /usr/share/keyrings/ubuntu-archive-keyring.gpg SUMS.gpg SUMS 2> signature.log || gpgv --keyring /usr/share/keyrings/ubuntu-cloudimage-keyring.gpg SUMS.gpg SUMS 2>> signature.log || fail 'base signature'
grep -q "^$base_sha .$base_name\$" SUMS || fail 'signed base checksum mismatch'
mkdir -m 0700 root-tree data-tree
tar --numeric-owner -xpf base.tar.gz -C "$root"; chmod 0755 "$root" "$data"
mkdir -p "$root/proc" "$root/dev" "$root/usr/sbin" "$root/etc/apt/sources.list.d" "$root/etc/apt/apt.conf.d"
mount -t tmpfs -o mode=0755,nosuid tmpfs "$root/dev"
for spec in 'null 1 3 666' 'zero 1 5 666' 'random 1 8 666' 'urandom 1 9 666' 'tty 5 0 666'; do
  read -r name major minor mode <<< "$spec"; mknod -m "$mode" "$root/dev/$name" c "$major" "$minor"
done
mount -t proc -o ro,nosuid,nodev,noexec proc "$root/proc"
printf '#!/bin/sh\nexit 101\n' > "$root/usr/sbin/policy-rc.d"; chmod 0755 "$root/usr/sbin/policy-rc.d"
rm -f "$root/etc/resolv.conf"; cp /etc/resolv.conf "$root/etc/resolv.conf"; chmod 0644 "$root/etc/resolv.conf"
mkdir -p "$root/etc/ssl/certs"; cp /etc/ssl/certs/ca-certificates.crt "$root/etc/ssl/certs/ca-certificates.crt"
chmod 0755 "$root/etc/ssl" "$root/etc/ssl/certs"; chmod 0644 "$root/etc/ssl/certs/ca-certificates.crt"
rm -f "$root/etc/apt/sources.list" "$root/etc/apt/apt.conf.d/docker-clean"
find "$root/etc/apt/sources.list.d" -mindepth 1 -maxdepth 1 -delete
cat > "$root/etc/apt/sources.list.d/ubuntu.sources" <<SRC
Types: deb
URIs: $snapshot_url/
Suites: noble noble-updates noble-security
Components: main universe
Architectures: amd64
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
Check-Valid-Until: no
SRC
chroot "$root" apt-get -q -o Acquire::Retries=5 -o APT::Update::Error-Mode=any update > apt-update.log 2>&1
pins=()
for package in systemd-sysv udev apt ca-certificates iproute2 procps util-linux e2fsprogs curl; do
  version=$(chroot "$root" apt-cache policy "$package" | awk '/Candidate:/ {print $2}')
  [[ -n $version && $version != '(none)' ]] || fail 'snapshot package unavailable'
  pins+=("$package=$version")
done
printf '%s\n' "${pins[@]}" > requested-package-pins.txt
if [[ -n $seed ]]; then cp -n "$seed"/*.deb "$root/var/cache/apt/archives/"; fi
for attempt in 1 2 3 4 5; do
  if chroot "$root" apt-get -q -o Acquire::Retries=5 install -y --no-install-recommends "${pins[@]}" >> apt-install.log 2>&1; then break; fi
  [[ $attempt != 5 ]] || fail 'package install failed'
  sleep 20
done
rm -f "$root/etc/ssl/certs/ca-certificates.crt"; chroot "$root" update-ca-certificates --fresh > /dev/null 2>&1
chroot "$root" apt-get clean
rm -f "$root/usr/sbin/policy-rc.d" "$root/etc/machine-id" "$root/var/lib/dbus/machine-id" "$root/var/lib/systemd/random-seed"
: > "$root/etc/machine-id"; mkdir -p "$root/var/lib/dbus"; ln -s /etc/machine-id "$root/var/lib/dbus/machine-id"
# Guest-side names below are the ones the builder at the commit under test writes (rename slice R9).
printf 'agents-cloud-linux\n' > "$root/etc/hostname"
printf 'nameserver 1.1.1.1\n' > "$root/etc/resolv.conf"; chmod 0644 "$root/etc/resolv.conf"
mkdir -p "$root/etc/sysctl.d" "$root/etc/agents-cloud"
printf '%s\n' 'net.ipv6.conf.all.disable_ipv6=1' 'net.ipv6.conf.default.disable_ipv6=1' 'net.ipv6.conf.eth0.disable_ipv6=1' > "$root/etc/sysctl.d/90-agents-cloud-network-rebind.conf"
printf '%s\n' '{"version":1,"interface":"eth0","capability":"network-rebind-v1","dns":"1.1.1.1","ipv6_disabled":true,"initial_rebind_sequence":0}' > "$root/etc/agents-cloud/network-rebind-profile.json"
chmod 0644 "$root/etc/sysctl.d/90-agents-cloud-network-rebind.conf" "$root/etc/agents-cloud/network-rebind-profile.json"
mkdir -p "$root/data" "$root/usr/local/bin" "$root/etc/systemd/system/multi-user.target.wants" "$root/etc/systemd/journald.conf.d"
chmod 0755 "$root/data" "$root/usr/local" "$root/usr/local/bin"
install -m 0755 guest-agent "$root/usr/local/bin/guest-agent"
install -m 0755 /usr/bin/busybox "$root/usr/bin/busybox"
printf '#!/bin/sh\nexec /sbin/init\n' > "$root/init"; chmod 0755 "$root/init"
printf '/dev/vdb /data ext4 defaults 0 0\n' > "$root/etc/fstab"
cat > "$root/etc/systemd/system/guest-agent.service" <<'UNIT'
[Unit]
Description=Agents Cloud Linux guest control
After=local-fs.target data.mount systemd-sysctl.service
Requires=data.mount systemd-sysctl.service
RequiresMountsFor=/data
[Service]
ExecStart=/usr/local/bin/guest-agent --port=1024 --firecracker-shutdown --firecracker-network-rebind
Restart=on-failure
RestartSec=1
TimeoutStopSec=5s
[Install]
WantedBy=multi-user.target
UNIT
ln -s ../guest-agent.service "$root/etc/systemd/system/multi-user.target.wants/guest-agent.service"
cat > "$root/etc/systemd/system/guest-file-stream.service" <<'UNIT'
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
UNIT
chmod 0644 "$root/etc/systemd/system/guest-file-stream.service"
ln -s ../guest-file-stream.service "$root/etc/systemd/system/multi-user.target.wants/guest-file-stream.service"
for unit in systemd-networkd.service systemd-networkd.socket systemd-networkd-wait-online.service systemd-resolved.service NetworkManager.service; do
  ln -sf /dev/null "$root/etc/systemd/system/$unit"
done
printf '[Journal]\nStorage=volatile\nRuntimeMaxUse=32M\n' > "$root/etc/systemd/journald.conf.d/candidate.conf"
umount "$root/proc"; umount "$root/dev"
find "$root/var/log" -type f -exec truncate -s 0 {} +
find "$root/tmp" "$root/var/tmp" -mindepth 1 -delete
find "$root/var/lib/apt/lists" -mindepth 1 -delete
rm -f "$root/var/cache/ldconfig/aux-cache"
find "$root" "$data" -xdev -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
truncate -s 2147483648 root.ext4; truncate -s 1073741824 data.ext4
export E2FSPROGS_FAKE_TIME=$SOURCE_DATE_EPOCH
mke2fs -q -t ext4 -F -b 4096 -I 256 -m 0 -U 63511b6e-600d-45c2-a175-011111111111 -E lazy_itable_init=0,lazy_journal_init=0,hash_seed=63511b6e-600d-45c2-a175-011111111111 -d "$root" root.ext4
mke2fs -q -t ext4 -F -b 4096 -I 256 -m 0 -U 63511b6e-600d-45c2-a175-022222222222 -E lazy_itable_init=0,lazy_journal_init=0,hash_seed=63511b6e-600d-45c2-a175-022222222222 -d "$data" data.ext4
e2fsck -fn root.ext4 > /dev/null; e2fsck -fn data.ext4 > /dev/null
mkdir -m 0700 "$out"
cp --sparse=always root.ext4 "$out/linux-root.ext4"; cp --sparse=always data.ext4 "$out/linux-data.ext4"
cp requested-package-pins.txt "$out/"; chmod 0600 "$out"/*
(cd "$out" && sha256sum linux-root.ext4 linux-data.ext4)
echo GUEST_IMAGE_OK
