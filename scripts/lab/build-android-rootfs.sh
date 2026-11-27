#!/usr/bin/env bash
# Build disposable candidate images; never start containers on the builder.
set -euo pipefail
umask 077
base=/var/lib/agents-cloud/android-images
base_sha=e77b6f10c2590cef872b33ee9f635a0e3fd1f57fb074c0e52b5c7f56147a0c86
busybox_sha=dbac288c29ba568459550a2da9e7ae0ded6b1fc728ee9fad3044c44e62d6ac14
key_sha=1500c1f56fa9e26b9b8f42452a553675796ade0807cdce11975eb98170b3a570
docker_version='5:29.9.3-1~ubuntu.24.04~noble'
text_ime_sha=4fea37d592247f66c6c34127846cb097677d2bd6344cbb1bf554040abdf107de
containerd_version='2.4.2-3~ubuntu.24.04~noble'
[[ $EUID == 0 && $(uname -m) == x86_64 ]] || { echo 'Requires isolated lab root x86_64' >&2; exit 1; }
lab_identity="$(hostname):$(tr '[:upper:]' '[:lower:]' < /sys/class/dmi/id/product_uuid)"
case "$lab_identity" in
  agents-cloud-m0-01:7d884427-4524-4109-a73b-fc847229a72d|agents-cloud-m0-02:cb9d447f-5fc1-4e42-9358-4db0d7925d83) ;;
  *) echo 'Wrong isolated lab hostname/SMBIOS UUID' >&2; exit 1 ;;
esac
if [[ ${1:-} != --worker ]]; then
  persistent_android=0
  if [[ ${1:-} == --persistent-android ]]; then persistent_android=1; shift; fi
  [[ $# == 1 || $# == 3 || $# == 5 ]] || { echo 'Usage: build-android-rootfs.sh [--persistent-android] GUEST_AGENT [DOCKER_ARCHIVE SHA256 [TEXT_IME_APK SHA256]]' >&2; exit 1; }
  for tool in systemd-run curl sha256sum tar mount umount chroot mkfs.ext4 python3 readelf gpgv; do command -v "$tool" >/dev/null; done
  [[ -f $1 ]] && readelf -h "$1" | grep -q 'Advanced Micro Devices X86-64'
  [[ $(findmnt -n -o TARGET -T /var/lib/agents-cloud) == /var/lib/agents-cloud ]]
  [[ $(df -Pk /var/lib/agents-cloud | awk 'NR==2 {print $4}') -ge 25165824 ]] || { echo 'Requires 24GiB free lab data disk'; exit 1; }
  [[ $(awk '/MemAvailable:/ {print $2}' /proc/meminfo) -ge 6291456 ]] || { echo 'Requires 6GiB available RAM'; exit 1; }
  mkdir -p "$base"
  run=$(mktemp -d "$base/candidate-XXXXXXXX")
  cp -- "$(readlink -f "$0")" "$run/build-script.sh"
  cp -- "$1" "$run/guest-agent"
  chmod 0755 "$run/guest-agent"
  if [[ $# -ge 3 ]]; then
    [[ $3 =~ ^[a-f0-9]{64}$ && -f $2 ]]
    [[ $(stat -c %s "$2") -le 3221225472 ]] || { echo 'Archive exceeds 3GiB budget'; exit 1; }
    [[ $(sha256sum "$2" | cut -d ' ' -f1) == "$3" ]]
    cp --reflink=auto -- "$2" "$run/redroid.tar"
    printf '%s  redroid.tar\n' "$3" > "$run/archive.sha256"
  fi
  if [[ $persistent_android == 1 ]]; then [[ $# == 5 ]] || { echo "Persistent Android requires pinned offline archive and managed text IME" >&2; exit 1; }; [[ $3 == caf4bce414d1cc0f9228a4fbfc29c0ddef6df483d5a2d5d0909b01d1cc1f78c8 ]]; touch "$run/persistent-android";
    [[ -f $4 && ! -L $4 && $5 == "$text_ime_sha" && $(stat -c %s "$4") -le 1048576 && $(sha256sum "$4" | cut -d ' ' -f1) == "$text_ime_sha" ]]
    cp -- "$4" "$run/android-text-ime.apk"
    [[ -f /usr/bin/busybox && ! -L /usr/bin/busybox && $(stat -c %u /usr/bin/busybox) == 0 ]]
    [[ $(( 8#$(stat -c %a /usr/bin/busybox) & 8#22 )) == 0 ]] || { echo 'Writable BusyBox input' >&2; exit 1; }
    [[ $(sha256sum /usr/bin/busybox | cut -d ' ' -f1) == "$busybox_sha" ]]
    readelf -h /usr/bin/busybox | grep -q 'Advanced Micro Devices X86-64'
    ! readelf -l /usr/bin/busybox | grep -q INTERP
    timeout 5 /usr/bin/busybox --list > "$run/busybox-applets.txt"
    [[ $(stat -c %s "$run/busybox-applets.txt") -le 16384 ]]
    for applet in cat sh awk sync ip arp nslookup wget nc ping ping6 date; do grep -Fxq "$applet" "$run/busybox-applets.txt"; done
    cp -- /usr/bin/busybox "$run/busybox"
    [[ $(sha256sum "$run/busybox" | cut -d ' ' -f1) == "$busybox_sha" ]]
  fi
  echo "Build directory: $run"
  exec systemd-run --unit="agents-cloud-rootfs-${run##*-}" --wait --pipe --collect \
    -p PrivateMounts=yes -p MemoryMax=4G -p MemorySwapMax=0 -p CPUQuota=200% \
    -p TasksMax=256 -p RuntimeMaxSec=2400 -p KillMode=control-group \
    /bin/bash "$run/build-script.sh" --worker "$run"
fi
[[ $# == 2 && $2 == "$base"/candidate-* && -d $2 ]] || exit 1
run=$2
cd "$run"
exec > >(tee build.log) 2>&1
root=$run/root-tree
data=$run/data-tree
cleanup() {
  rc=$?
  trap - EXIT
  for p in "$root/proc" "$root/dev"; do
    if mountpoint -q "$p"; then umount "$p" || rc=1; fi
  done
  printf '%s\n' "$rc" > "$run/exit-code"
  exit "$rc"
}
trap cleanup EXIT
mkdir root-tree data-tree
curl --fail --location --proto '=https' --tlsv1.2 --max-time 180 \
  https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release/ubuntu-base-24.04.5-base-amd64.tar.gz -o base.tar.gz
printf '%s  base.tar.gz\n' "$base_sha" | sha256sum -c -
# Trust only distribution-installed Ubuntu keyrings; never import a downloaded key.
keyrings=()
for key in /usr/share/keyrings/ubuntu-archive-keyring.gpg /usr/share/keyrings/ubuntu-cloudimage-keyring.gpg /usr/share/keyrings/ubuntu-cdimage-keyring.gpg; do
  if [[ -f $key ]]; then keyrings+=(--keyring "$key"); fi
done
[[ ${#keyrings[@]} -gt 0 ]] || { echo 'Install trusted Ubuntu keyring package first'; exit 1; }
for file in SHA256SUMS SHA256SUMS.gpg; do
  curl --fail --location --proto '=https' --tlsv1.2 --max-time 60 \
    "https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release/$file" -o "ubuntu-$file"
done
gpgv "${keyrings[@]}" --status-fd 1 ubuntu-SHA256SUMS.gpg ubuntu-SHA256SUMS > ubuntu-signature-status.txt
python3 - "$base_sha" <<'PY_VERIFY'
import pathlib,sys
rows=pathlib.Path('ubuntu-SHA256SUMS').read_text().splitlines()
assert any(r.split()==[sys.argv[1],'*ubuntu-base-24.04.5-base-amd64.tar.gz'] for r in rows), 'Signed base checksum mismatch'
PY_VERIFY
tar --numeric-owner -xpf base.tar.gz -C "$root"
mkdir -p "$root/proc" "$root/dev" "$root/etc/apt/keyrings" "$root/usr/sbin"
mount -t tmpfs -o mode=0755,nosuid tmpfs "$root/dev"
for spec in 'null 1 3 666' 'zero 1 5 666' 'random 1 8 666' 'urandom 1 9 666' 'tty 5 0 666'; do
  read -r name major minor mode <<< "$spec"
  mknod -m "$mode" "$root/dev/$name" c "$major" "$minor"
done
mount -t proc -o nosuid,nodev,noexec proc "$root/proc"
printf '#!/bin/sh\nexit 101\n' > "$root/usr/sbin/policy-rc.d"
chmod 0755 "$root/usr/sbin/policy-rc.d"
rm -f "$root/etc/resolv.conf"
cp /etc/resolv.conf "$root/etc/resolv.conf"
curl --fail --location --proto '=https' --tlsv1.2 --max-time 60 https://download.docker.com/linux/ubuntu/gpg -o docker.asc
printf '%s  docker.asc\n' "$key_sha" | sha256sum -c -
cp docker.asc "$root/etc/apt/keyrings/docker.asc"
chmod 0644 "$root/etc/apt/keyrings/docker.asc"
export DEBIAN_FRONTEND=noninteractive
# Bootstrap certificates using Ubuntu's signed apt metadata before Docker HTTPS access.
chroot "$root" apt-get update
chroot "$root" apt-get install -y --no-install-recommends ca-certificates
printf 'deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu noble stable\n' > "$root/etc/apt/sources.list.d/docker.list"
chroot "$root" apt-get update
chroot "$root" apt-get install -y --no-install-recommends systemd-sysv udev adb iproute2 iptables procps util-linux e2fsprogs kmod \
  "docker-ce=$docker_version" "docker-ce-cli=$docker_version" "containerd.io=$containerd_version"
chroot "$root" systemctl enable docker.service containerd.service
chroot "$root" dpkg-query -W '-f=${Package}\t${Version}\n' > packages.tsv
cp -a "$root/var/lib/apt/lists" apt-metadata
chroot "$root" apt-get clean
rm -f "$root/usr/sbin/policy-rc.d" "$root/etc/machine-id"
: > "$root/etc/machine-id"
printf 'agents-cloud-android\n' > "$root/etc/hostname"
# No builder resolver leaks into guest; network setup supplies runtime DNS later.
printf 'nameserver 127.0.0.1\n' > "$root/etc/resolv.conf"
mkdir -p "$root/data" "$root/etc/docker" "$root/etc/systemd/system/multi-user.target.wants" "$root/usr/local/bin"
cp guest-agent "$root/usr/local/bin/guest-agent"
printf '/dev/vdb /data ext4 defaults 0 0\n' > "$root/etc/fstab"
mkdir -p "$data/runtime/docker" "$data/runtime/containerd" "$data/android" "$data/import"
for name in docker containerd; do
  [[ ! -e $root/var/lib/$name || -d $root/var/lib/$name ]]
  if [[ -d $root/var/lib/$name ]]; then
    cp -a "$root/var/lib/$name/." "$data/runtime/$name/"
    rm -rf -- "$root/var/lib/$name"
  fi
  ln -s "/data/runtime/$name" "$root/var/lib/$name"
  mkdir -p "$root/etc/systemd/system/$name.service.d"
  printf '[Unit]\nRequiresMountsFor=/data\n' > "$root/etc/systemd/system/$name.service.d/data.conf"
done
cat > "$root/etc/docker/daemon.json" <<'JSON'
{"storage-driver":"overlay2","features":{"containerd-snapshotter":false},"log-driver":"local","log-opts":{"max-size":"10m","max-file":"2"},"userland-proxy":false}
JSON
cat > "$root/etc/systemd/system/guest-agent.service" <<'UNIT'
[Unit]
Description=Agents Cloud M0 guest control
After=local-fs.target
RequiresMountsFor=/data
[Service]
ExecStart=/usr/local/bin/guest-agent --port=1024
Restart=on-failure
RestartSec=1
# The agent kills each PTY session through its own cgroup leaf (BRW-31).
Delegate=yes
[Install]
WantedBy=multi-user.target
UNIT
ln -s ../guest-agent.service "$root/etc/systemd/system/multi-user.target.wants/guest-agent.service"
if [[ -f redroid.tar ]]; then
  sha256sum -c archive.sha256
  cp --reflink=auto redroid.tar "$data/import/redroid.tar"
  cp archive.sha256 "$data/import/SHA256SUMS"
fi
# Explicit product-startup candidate; historical smoke mode remains unchanged.
if [[ -f persistent-android ]]; then
  [[ $(sha256sum busybox | cut -d ' ' -f1) == "$busybox_sha" ]]
  mkdir -p "$root/usr/local/share/agents-cloud"
  [[ $(sha256sum android-text-ime.apk | cut -d ' ' -f1) == "$text_ime_sha" ]]
  install -m 0644 android-text-ime.apk "$root/usr/local/share/agents-cloud/android-text-ime.apk"
  install -m 0755 busybox "$root/usr/bin/busybox"
  [[ $(chroot "$root" /bin/busybox sha256sum /bin/busybox | cut -d ' ' -f1) == "$busybox_sha" ]]
  cat > "$root/etc/docker/daemon.json" <<'JSON'
{"data-root":"/data/runtime/docker","storage-driver":"overlay2","features":{"containerd-snapshotter":false},"log-driver":"local","log-opts":{"max-size":"10m","max-file":"2"},"userland-proxy":true}
JSON
  mkdir -p "$root/etc/containerd" "$root/etc/agents-cloud"
  printf 'version = 2\nroot = "/data/runtime/containerd"\nstate = "/run/containerd"\n' > "$root/etc/containerd/config.toml"
  cat > "$root/etc/agents-cloud/android-profile.json" <<'JSON'
{"version":1,"image_id":"sha256:639792975c26fa2920562c5b8dfbb808405f4a6ecce8fb65005e07b484d4d392","container":"agents-cloud-android","root_device":"/dev/vda","data_device":"/dev/vdb"}
JSON
  chmod 0644 "$root/etc/agents-cloud/android-profile.json"
  sed -i 's|ExecStart=/usr/local/bin/guest-agent --port=1024|ExecStart=/usr/local/bin/guest-agent --port=1024 --firecracker-shutdown --android-profile=/etc/agents-cloud/android-profile.json|' "$root/etc/systemd/system/guest-agent.service"
  cat > "$root/etc/systemd/system/agents-cloud-adb.service" <<'UNIT'
[Unit]
Description=Agents Cloud guest loopback ADB server
After=local-fs.target
RequiresMountsFor=/data
[Service]
Type=simple
Environment=HOME=/data/runtime/adb
ExecStart=/usr/bin/adb -L tcp:5037 nodaemon server
Restart=on-failure
RestartSec=2
UMask=0077
[Install]
WantedBy=multi-user.target
UNIT
  cat > "$root/etc/systemd/system/agents-cloud-android-desktop.service" <<'UNIT'
[Unit]
Description=Agents Cloud bound native Android display
After=agents-cloud-android.service agents-cloud-adb.service
Requires=agents-cloud-android.service
RequiresMountsFor=/data
[Service]
Type=simple
ExecStart=/usr/local/bin/guest-agent --android-desktop
MemoryMax=256M
TasksMax=32
CPUQuota=100%
Restart=on-failure
RestartSec=3
KillMode=control-group
TimeoutStopSec=5
UMask=0077
[Install]
WantedBy=multi-user.target
UNIT
  ln -s ../agents-cloud-android-desktop.service "$root/etc/systemd/system/multi-user.target.wants/agents-cloud-android-desktop.service"
  mkdir -p "$data/runtime/adb"
  cat > "$root/etc/systemd/system/agents-cloud-android.service" <<'UNIT'
[Unit]
Description=Agents Cloud pinned persistent Android startup
Requires=docker.service containerd.service agents-cloud-adb.service
After=docker.service containerd.service agents-cloud-adb.service
RequiresMountsFor=/data
[Service]
Type=oneshot
Environment=HOME=/data/runtime/adb
ExecStart=/usr/local/bin/guest-agent --android-startup
RemainAfterExit=yes
TimeoutStartSec=780
KillMode=control-group
UMask=0077
[Install]
WantedBy=multi-user.target
UNIT
  cat > "$root/etc/systemd/system/agents-cloud-file-stream.service" <<'UNIT'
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
KillMode=control-group
UMask=0077
[Install]
WantedBy=multi-user.target
UNIT
  for service in agents-cloud-adb agents-cloud-android agents-cloud-file-stream; do
    ln -s "../$service.service" "$root/etc/systemd/system/multi-user.target.wants/$service.service"
  done
  cp "$root/etc/agents-cloud/android-profile.json" android-profile.json
  cp "$root/etc/systemd/system/agents-cloud-android.service" android-startup.service
  cp "$root/etc/systemd/system/agents-cloud-adb.service" android-adb.service
  cp "$root/etc/systemd/system/agents-cloud-file-stream.service" android-file-stream.service
  cp "$root/etc/systemd/system/agents-cloud-android-desktop.service" android-desktop.service
  sha256sum android-profile.json android-startup.service android-adb.service android-file-stream.service android-desktop.service > android-profile.sha256
fi
# Bounded volatile journal; no full disk through persistent logging.
mkdir -p "$root/etc/systemd/journald.conf.d"
printf '[Journal]\nStorage=volatile\nRuntimeMaxUse=32M\n' > "$root/etc/systemd/journald.conf.d/m0.conf"
umount "$root/proc"
umount "$root/dev"
[[ $(du -sk "$root" | cut -f1) -le 3145728 ]] || { echo 'Root tree exceeds 3GiB fit budget'; exit 1; }
[[ $(du -sk "$data" | cut -f1) -le 4194304 ]] || { echo 'Data seed exceeds 4GiB import budget'; exit 1; }
truncate -s 4G root.ext4
truncate -s 8G data.ext4
mkfs.ext4 -q -F -d "$root" root.ext4
mkfs.ext4 -q -F -d "$data" data.ext4
sha256sum base.tar.gz docker.asc guest-agent packages.tsv build-script.sh root.ext4 data.ext4 > SHA256SUMS
if [[ -f persistent-android ]]; then cat android-profile.sha256 >> SHA256SUMS; sha256sum busybox android-text-ime.apk >> SHA256SUMS; fi
printf 'UNQUALIFIED: first boot, Docker, offline import, Android and checkpoints remain untested.\n' > QUALIFICATION.txt
echo "Candidate images prepared at $run; no containers started or images promoted."
