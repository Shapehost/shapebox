# lab02 QGA payload (mutating, ONE send): run the pinned minimal Linux builder once,
# in --network-rebind mode, with release A's guest agent (M5 runbook B.3, W1).
# Prepend the same REL, DAY and AGENT_SHA lines as for minimal-admission.sh, and
# send this only after that payload printed ADMISSION_OK.
# The builder runs as a bounded transient unit (agents-cloud-linux-image-*, 3 GiB,
# 40 min) and writes an unqualified candidate to
# /var/lib/agents-cloud/linux-images/candidate-XXXXXXXX ("Build directory:" line).
# It fetches the pinned Ubuntu base and snapshot online; it is given no package or
# snapshot cache. Never resend after a failure: the candidate directory and
# build.log are evidence. The payload refuses a second send itself: it creates
# $S/build.started (mkdir, atomic) after the input checks and before the builder
# starts, and refuses when that marker exists.
set -u
refuse() { echo "refused: $*"; exit 2; }
[[ ${REL-} =~ ^[0-9a-f]{8}$ ]] || refuse 'REL must be prepended as 8 lowercase hex digits'
[[ ${DAY-} =~ ^20[0-9]{6}$ ]] || refuse 'DAY must be prepended as YYYYMMDD'
[[ ${AGENT_SHA-} =~ ^[0-9a-f]{64}$ ]] || refuse 'AGENT_SHA must be prepended as 64 lowercase hex digits'
BUILDER_SHA=572104edc6c9ae25b337f4fa829d46c31a25e901f0f796b6ff98731402daf250
NORMALIZER_SHA=a4ac25cbcf1b2fe79d8fad833b1a7214b1e86507608777556fb459bbd06b3bf1
PACKAGE_CACHE_SHA=3c9e7ff93563e6f238923d6af7a9ea2a894334ebd88ab9a5b93aa02cf80eb91e
SNAPSHOT_CACHE_SHA=a0d86ede0f08ff4d959601fa26cdf16db39415da187882d34797fb043aaca74a
SNAPSHOT_PINS_SHA=88e93f6a32f112a8af99ca1d570f55a9d57296256bb712c1602541b087989a2e
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
S=/opt/agents-cloud-lab/linux-build-$REL-$DAY
[ -d "$S" ] && [ ! -L "$S" ] && [ "$(stat -c '%u:%a' "$S")" = 0:700 ] || refuse "$S is not the root 0700 build stage"
[ -z "$(systemctl list-units --all --no-legend --plain 'agents-cloud-linux-image-*')" ] || refuse 'a minimal builder unit already exists'
printf '%s\n' "$BUILDER_SHA  $S/build-linux-rootfs.sh" "$NORMALIZER_SHA  $S/normalize-linux-ext4.py" \
  "$PACKAGE_CACHE_SHA  $S/verified_package_cache.py" "$SNAPSHOT_CACHE_SHA  $S/verified_snapshot_cache.py" \
  "$SNAPSHOT_PINS_SHA  $S/linux_snapshot_pins.json" "$AGENT_SHA  $S/guest-agent" \
  | sha256sum -c --strict - || refuse 'build input pins differ'
mkdir -m 0700 "$S/build.started" 2>/dev/null || refuse "$S/build.started exists: the builder was already started from this stage"
date -u +%FT%TZ
"$S/build-linux-rootfs.sh" "$S/guest-agent" --network-rebind
rc=$?
date -u +%FT%TZ
echo "builder_exit=$rc"
exit $rc
