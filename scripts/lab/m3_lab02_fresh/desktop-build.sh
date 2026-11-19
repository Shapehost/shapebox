# lab02 QGA payload (mutating, ONE send): run the pinned desktop builder once with
# the release's guest agent. Prepend the same REL, DAY and AGENT_SHA lines as for
# desktop-admission.sh, and send this only after that payload printed ADMISSION_OK.
# The builder runs as a bounded transient unit (agents-cloud-desktop-image-*,
# 3 GiB, 1 h) and writes an unqualified candidate to
# /var/lib/agents-cloud/desktop-images/candidate-XXXXXXXX ("Build directory:" line).
# Never resend after a failure: the candidate directory and build.log are evidence.
# The payload refuses a second send itself: it creates $S/build.started (mkdir,
# atomic) after the input checks and before the builder starts, and refuses when
# that marker exists.
set -u
refuse() { echo "refused: $*"; exit 2; }
[[ ${REL-} =~ ^[0-9a-f]{8}$ ]] || refuse 'REL must be prepended as 8 lowercase hex digits'
[[ ${DAY-} =~ ^20[0-9]{6}$ ]] || refuse 'DAY must be prepended as YYYYMMDD'
[[ ${AGENT_SHA-} =~ ^[0-9a-f]{64}$ ]] || refuse 'AGENT_SHA must be prepended as 64 lowercase hex digits'
BUILDER_SHA=ddb49fc234aeac7197e0e65f45eaef7ff04a8b4cd9760a71b56af5c7ec6b9b78
NORMALIZER_SHA=a4ac25cbcf1b2fe79d8fad833b1a7214b1e86507608777556fb459bbd06b3bf1
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
S=/opt/agents-cloud-lab/desktop-build-$REL-$DAY
[ -d "$S" ] && [ ! -L "$S" ] && [ "$(stat -c '%u:%a' "$S")" = 0:700 ] || refuse "$S is not the root 0700 build stage"
[ -z "$(systemctl list-units --all --no-legend --plain 'agents-cloud-desktop-image-*')" ] || refuse 'a desktop builder unit already exists'
printf '%s\n' "$BUILDER_SHA  $S/build-desktop-rootfs.sh" "$NORMALIZER_SHA  $S/normalize-linux-ext4.py" "$AGENT_SHA  $S/guest-agent" \
  | sha256sum -c --strict - || refuse 'build input pins differ'
mkdir -m 0700 "$S/build.started" 2>/dev/null || refuse "$S/build.started exists: the builder was already started from this stage"
date -u +%FT%TZ
"$S/build-desktop-rootfs.sh" "$S/guest-agent"
rc=$?
date -u +%FT%TZ
echo "builder_exit=$rc"
exit $rc
