# lab02 QGA payload (one send per build; changes only the build stage): admit the
# desktop builder inputs. Prepend:
#   REL=<8 hex>  DAY=<YYYYMMDD>   (release-stage.sh and desktop-stage.sh directories)
#   AGENT_SHA=<64 hex>            (the signed manifest's bin/guest-agent SHA-256)
# Copies the release's verified bin/guest-agent into the build stage (0500), then
# checks the builder/normalizer/agent pins, that the step-4 teardown completed
# (no M3 installation path or unit remains), the builder's host pins, free data
# (>= 12 GiB) and MemAvailable (>= 4 GiB), a static agent and that no builder
# unit exists. Prints ADMISSION_OK only when every check passed. Refuses (exit 2,
# nothing changed) on a malformed prepended value or another host.
set -u
refuse() { echo "refused: $*"; exit 2; }
[[ ${REL-} =~ ^[0-9a-f]{8}$ ]] || refuse 'REL must be prepended as 8 lowercase hex digits'
[[ ${DAY-} =~ ^20[0-9]{6}$ ]] || refuse 'DAY must be prepended as YYYYMMDD'
[[ ${AGENT_SHA-} =~ ^[0-9a-f]{64}$ ]] || refuse 'AGENT_SHA must be prepended as 64 lowercase hex digits'
# scripts/lab/build-desktop-rootfs.sh and normalize-linux-ext4.py (unchanged since 1801d2a0).
BUILDER_SHA=ddb49fc234aeac7197e0e65f45eaef7ff04a8b4cd9760a71b56af5c7ec6b9b78
NORMALIZER_SHA=a4ac25cbcf1b2fe79d8fad833b1a7214b1e86507608777556fb459bbd06b3bf1
# The builder's own host pins (busybox_sha, mke2fs_conf_sha, mke2fs_sha in the builder).
BUSYBOX_SHA=dbac288c29ba568459550a2da9e7ae0ded6b1fc728ee9fad3044c44e62d6ac14
MKE2FS_CONF_SHA=def9e1d4dbf51f44c51303349338086cf23d60c3cc7e9e99442ee554eb9f5de6
MKE2FS_SHA=07cd24ce58a410cc9cee93c55ae5ac95986df016c5907dc7a49b55389bd41ed2
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
[ "$(uname -m)" = x86_64 ] || refuse 'not x86_64'
S=/opt/agents-cloud-lab/desktop-build-$REL-$DAY
R=/opt/agents-cloud-lab/release-m3-$REL-$DAY/extracted
[ -d "$S" ] && [ ! -L "$S" ] && [ "$(stat -c '%u:%a' "$S")" = 0:700 ] || refuse "$S is not the root 0700 build stage"
[ -f "$R/bin/guest-agent" ] && [ ! -L "$R/bin/guest-agent" ] || refuse 'extracted release guest agent missing (run release-verify.sh first)'
# Step 4 must be complete: the teardown receipt exists and nothing of the old installation remains.
[ -f /opt/agents-cloud-lab/m3-teardown-20261118/state/complete.json ] || refuse 'step-4 teardown receipt missing'
for p in /etc/agents-cloud /opt/agents-cloud /etc/agents-cloud-input /opt/agents-cloud-input /etc/agents-cloud-services \
  /opt/agents-cloud-services /var/lib/agents-cloud-node /var/lib/agents-cloud/service-agent /var/lib/agents-cloud/service-install \
  /var/lib/agents-cloud/service-network /var/lib/agents-cloud/m3-desktop-runtime /var/lib/agents-cloud-m3 /var/lib/agents-cloud-m3-ca \
  /var/lib/agents-cloud-m3-forward /etc/ssh/sshd_config.d/40-agents-cloud-m3-forward.conf; do
  [ -e "$p" ] || [ -L "$p" ] && refuse "installation path still present: $p"
done
for u in agents-cloud-control-plane.service agents-cloud-node.service agents-cloud-helper.service agents-cloud-network.service; do
  [ "$(systemctl show -p LoadState --value "$u")" = not-found ] || refuse "unit still loaded: $u"
done
[ -z "$(systemctl list-units --all --no-legend --plain 'agents-cloud-desktop-image-*')" ] || refuse 'a desktop builder unit already exists'
fail=0
check() { if "$@"; then echo "check_ok $CHECK"; else echo "check_FAILED $CHECK"; fail=1; fi; }
if [ ! -e "$S/guest-agent" ]; then install -m 0500 -o root -g root "$R/bin/guest-agent" "$S/guest-agent"; fi
chown root:root "$S"/*
chmod 0500 "$S/build-desktop-rootfs.sh" "$S/normalize-linux-ext4.py" "$S/guest-agent"
ls -la "$S"
CHECK=input_pins check sh -c "printf '%s\n' '$BUILDER_SHA  $S/build-desktop-rootfs.sh' '$NORMALIZER_SHA  $S/normalize-linux-ext4.py' '$AGENT_SHA  $S/guest-agent' '$AGENT_SHA  $R/bin/guest-agent' | sha256sum -c --strict -"
CHECK=builder_tools check sh -c 'for t in systemd-run unshare curl sha256sum tar mount umount chroot python3 readelf gpgv mke2fs debugfs e2fsck ldd dpkg-query findmnt; do command -v "$t" >/dev/null || exit 1; done'
CHECK=data_mount check test "$(findmnt -n -o TARGET -T /var/lib/agents-cloud)" = /var/lib/agents-cloud
df -Pk /var/lib/agents-cloud | awk 'NR==2 {print "data_free_kib", $4}'
CHECK=data_free_12gib check test "$(df -Pk /var/lib/agents-cloud | awk 'NR==2 {print $4}')" -ge 12582912
awk '/MemAvailable:/ {print "mem_available_kib", $2}' /proc/meminfo
CHECK=mem_available_4gib check test "$(awk '/MemAvailable:/ {print $2}' /proc/meminfo)" -ge 4194304
CHECK=host_pins check sh -c "printf '%s\n' '$BUSYBOX_SHA  /usr/bin/busybox' '$MKE2FS_CONF_SHA  /etc/mke2fs.conf' \"$MKE2FS_SHA  \$(readlink -f \"\$(command -v mke2fs)\")\" | sha256sum -c --strict -"
readelf -h "$S/guest-agent" | grep -E 'Class|Machine|Type'
CHECK=agent_static check sh -c "! readelf -l '$S/guest-agent' | grep -q INTERP"
cat /proc/sys/kernel/random/boot_id
[ "$fail" = 0 ] || { echo ADMISSION_FAILED; exit 1; }
echo ADMISSION_OK
