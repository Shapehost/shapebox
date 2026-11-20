# lab02 QGA payload (one send per build; changes only the build stage): admit the
# minimal Linux builder inputs (M5 runbook B.3, window W1). Prepend:
#   REL=<8 hex>  DAY=<YYYYMMDD>   (release-stage.sh and minimal-stage.sh directories)
#   AGENT_SHA=<64 hex>            (release A's signed manifest value of bin/guest-agent)
# Copies release A's verified bin/guest-agent into the build stage (0500), then
# checks: the five builder inputs equal their pins; the 19 November teardown (r3)
# completed and no M3 or M5 installation path or unit exists; no builder unit
# exists; the builder's own host pins, tools and Ubuntu keyrings; its base
# directory is root 0700 if present; free data (>= 12 GiB) and MemAvailable
# (>= 4 GiB); a static x86-64 agent. Prints ADMISSION_OK only when every check
# passed. Refuses (exit 2, nothing changed) on a malformed value or another host.
set -u
refuse() { echo "refused: $*"; exit 2; }
[[ ${REL-} =~ ^[0-9a-f]{8}$ ]] || refuse 'REL must be prepended as 8 lowercase hex digits'
[[ ${DAY-} =~ ^20[0-9]{6}$ ]] || refuse 'DAY must be prepended as YYYYMMDD'
[[ ${AGENT_SHA-} =~ ^[0-9a-f]{64}$ ]] || refuse 'AGENT_SHA must be prepended as 64 lowercase hex digits'
# scripts/lab/build-linux-rootfs.sh and the four files it copies from its own directory
# (unchanged since 59418209; the same bytes built candidate-YtRcg9uJ on lab02 on 16 November).
BUILDER_SHA=572104edc6c9ae25b337f4fa829d46c31a25e901f0f796b6ff98731402daf250
NORMALIZER_SHA=a4ac25cbcf1b2fe79d8fad833b1a7214b1e86507608777556fb459bbd06b3bf1
PACKAGE_CACHE_SHA=3c9e7ff93563e6f238923d6af7a9ea2a894334ebd88ab9a5b93aa02cf80eb91e
SNAPSHOT_CACHE_SHA=a0d86ede0f08ff4d959601fa26cdf16db39415da187882d34797fb043aaca74a
SNAPSHOT_PINS_SHA=88e93f6a32f112a8af99ca1d570f55a9d57296256bb712c1602541b087989a2e
# The builder's own host pins (busybox_sha, mke2fs_conf_sha, mke2fs_sha in the builder).
BUSYBOX_SHA=dbac288c29ba568459550a2da9e7ae0ded6b1fc728ee9fad3044c44e62d6ac14
MKE2FS_CONF_SHA=def9e1d4dbf51f44c51303349338086cf23d60c3cc7e9e99442ee554eb9f5de6
MKE2FS_SHA=07cd24ce58a410cc9cee93c55ae5ac95986df016c5907dc7a49b55389bd41ed2
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
[ "$(uname -m)" = x86_64 ] || refuse 'not x86_64'
S=/opt/agents-cloud-lab/linux-build-$REL-$DAY
R=/opt/agents-cloud-lab/release-m3-$REL-$DAY/extracted
B=/var/lib/agents-cloud/linux-images
[ -d "$S" ] && [ ! -L "$S" ] && [ "$(stat -c '%u:%a' "$S")" = 0:700 ] || refuse "$S is not the root 0700 build stage"
[ -f "$R/bin/guest-agent" ] && [ ! -L "$R/bin/guest-agent" ] || refuse 'extracted release guest agent missing (run release-verify.sh first)'
for f in "$S"/* "$S"/.[!.]* "$S"/..?*; do
  [ -e "$f" ] || [ -L "$f" ] || continue
  case "${f##*/}" in
    build-linux-rootfs.sh|normalize-linux-ext4.py|verified_package_cache.py|verified_snapshot_cache.py|linux_snapshot_pins.json|guest-agent) ;;
    *) refuse "unexpected file in the build stage: ${f##*/}" ;;
  esac
  [ -f "$f" ] && [ ! -L "$f" ] || refuse "not a regular file: ${f##*/}"
done
# The fresh-cycle 2 teardown (r3) must have completed, and nothing of an M3 or M5
# installation may exist (the builder must not run beside an installation).
[ -f /opt/agents-cloud-lab/m3-teardown-20261119/state/complete.json ] || refuse 'the 19 November teardown receipt is missing'
for p in /etc/agents-cloud /opt/agents-cloud /etc/agents-cloud-input /opt/agents-cloud-input /etc/agents-cloud-services \
  /opt/agents-cloud-services /var/lib/agents-cloud-node /var/lib/agents-cloud/service-agent /var/lib/agents-cloud/service-install \
  /var/lib/agents-cloud/service-network /var/lib/agents-cloud/m3-desktop-runtime /var/lib/agents-cloud/m5-desktop-runtime \
  /var/lib/agents-cloud-m3 /var/lib/agents-cloud-m3-ca /var/lib/agents-cloud-m3-forward /var/lib/agents-cloud-m5-install \
  /var/lib/agents-cloud-m5-ca /var/lib/agents-cloud-m5-forward /etc/ssh/sshd_config.d/40-agents-cloud-m3-forward.conf \
  /etc/ssh/sshd_config.d/40-agents-cloud-m5-forward.conf /var/lib/agents-cloud/lab-m5-workspace-fs/workspace.xfs; do
  { [ -e "$p" ] || [ -L "$p" ]; } && refuse "installation path present: $p"
done
for u in agents-cloud-control-plane.service agents-cloud-node.service agents-cloud-helper.service agents-cloud-network.service; do
  [ "$(systemctl show -p LoadState --value "$u")" = not-found ] || refuse "unit loaded: $u"
done
[ -z "$(systemctl list-units --all --no-legend --plain 'agents-cloud-linux-image-*')" ] || refuse 'a minimal builder unit already exists'
fail=0
check() { if "$@"; then echo "check_ok $CHECK"; else echo "check_FAILED $CHECK"; fail=1; fi; }
if [ ! -e "$S/guest-agent" ]; then install -m 0500 -o root -g root "$R/bin/guest-agent" "$S/guest-agent"; fi
chown root:root "$S"/*
chmod 0500 "$S/build-linux-rootfs.sh" "$S/normalize-linux-ext4.py" "$S/verified_package_cache.py" "$S/verified_snapshot_cache.py" "$S/guest-agent"
chmod 0400 "$S/linux_snapshot_pins.json"
ls -la "$S"
CHECK=input_pins check sh -c "printf '%s\n' '$BUILDER_SHA  $S/build-linux-rootfs.sh' '$NORMALIZER_SHA  $S/normalize-linux-ext4.py' \
  '$PACKAGE_CACHE_SHA  $S/verified_package_cache.py' '$SNAPSHOT_CACHE_SHA  $S/verified_snapshot_cache.py' \
  '$SNAPSHOT_PINS_SHA  $S/linux_snapshot_pins.json' '$AGENT_SHA  $S/guest-agent' '$AGENT_SHA  $R/bin/guest-agent' | sha256sum -c --strict -"
CHECK=builder_tools check sh -c 'for t in systemd-run unshare curl sha256sum tar mount umount chroot python3 readelf gpgv mke2fs debugfs e2fsck ldd dpkg-query dpkg-deb findmnt; do command -v "$t" >/dev/null || exit 1; done'
CHECK=ubuntu_archive_keyring check sh -c 'k=/usr/share/keyrings/ubuntu-archive-keyring.gpg; [ -f "$k" ] && [ ! -L "$k" ] && [ "$(stat -c %u "$k")" = 0 ] && [ $((0$(stat -c %a "$k") & 022)) = 0 ]'
if [ -e "$B" ] || [ -L "$B" ]; then
  CHECK=base_dir_root_0700 check sh -c "[ -d '$B' ] && [ ! -L '$B' ] && [ \"\$(stat -c '%u:%a' '$B')\" = 0:700 ]"
  ls -1 "$B" 2>/dev/null | head -n 40 | sed 's/^/existing_entry /'
fi
CHECK=data_mount check test "$(findmnt -n -o TARGET -T /var/lib/agents-cloud)" = /var/lib/agents-cloud
df -Pk /var/lib/agents-cloud | awk 'NR==2 {print "data_free_kib", $4}'
CHECK=data_free_12gib check test "$(df -Pk /var/lib/agents-cloud | awk 'NR==2 {print $4}')" -ge 12582912
awk '/MemAvailable:/ {print "mem_available_kib", $2}' /proc/meminfo
CHECK=mem_available_4gib check test "$(awk '/MemAvailable:/ {print $2}' /proc/meminfo)" -ge 4194304
CHECK=host_pins check sh -c "printf '%s\n' '$BUSYBOX_SHA  /usr/bin/busybox' '$MKE2FS_CONF_SHA  /etc/mke2fs.conf' \"$MKE2FS_SHA  \$(readlink -f \"\$(command -v mke2fs)\")\" | sha256sum -c --strict -"
readelf -h "$S/guest-agent" | grep -E 'Class|Machine|Type'
CHECK=agent_x86_64 check sh -c "readelf -h '$S/guest-agent' | grep -q 'Advanced Micro Devices X86-64'"
CHECK=agent_static check sh -c "! readelf -l '$S/guest-agent' | grep -q INTERP"
cat /proc/sys/kernel/random/boot_id
[ "$fail" = 0 ] || { echo ADMISSION_FAILED; exit 1; }
echo ADMISSION_OK
