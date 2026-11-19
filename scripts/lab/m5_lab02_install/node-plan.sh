# lab02 QGA payload (writes only the plan file): installer preflight, then
# `vmctl node service-plan`, then the M5 tool's read-only plan-review, with the
# installed vmctl and the tool checked in the same payload. Prepend:
#   VMCTL_SHA=<64 hex: release A's bin/vmctl>
#   TOOL8=<8 hex>  DAY=<YYYYMMDD>  TOOL_SHA=<64 hex, starts with TOOL8>
# Refuses if the plan file already exists; a failed preflight stops before
# service-plan. plan-review refuses unless the plan opts into the resource
# envelope, carries release A's version-2 resume_retirement_policy with the
# retirement action as its last proposed action (the envelope action just
# before), binds the lab XFS mount as the data directory and the chain capacity.
# Stop on NeedsReboot. PLAN_SHA for node-apply.sh is the printed sha256sum.
set -u
refuse() { echo "refused: $*"; exit 2; }
[[ ${VMCTL_SHA-} =~ ^[0-9a-f]{64}$ ]] || refuse 'VMCTL_SHA must be prepended as 64 lowercase hex digits'
[[ ${TOOL8-} =~ ^[0-9a-f]{8}$ ]] || refuse 'TOOL8 must be prepended as 8 lowercase hex digits'
[[ ${DAY-} =~ ^20[0-9]{6}$ ]] || refuse 'DAY must be prepended as YYYYMMDD'
[[ ${TOOL_SHA-} =~ ^[0-9a-f]{64}$ ]] || refuse 'TOOL_SHA must be prepended as 64 lowercase hex digits'
[ "${TOOL_SHA:0:8}" = "$TOOL8" ] || refuse 'TOOL_SHA must start with TOOL8'
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
S=/opt/agents-cloud-lab/m5-install-$TOOL8-$DAY
T=$S/m5_lab02_install.py
V=/opt/agents-cloud/bin/vmctl
P=/etc/agents-cloud-input/service-plan.json
[ "$(stat -c '%u:%a' "$S" 2>/dev/null)" = 0:700 ] && [ "$(stat -c '%u:%a' "$T" 2>/dev/null)" = 0:400 ] || refuse 'tool directory or tool not sealed (run install-seal.sh)'
echo "$TOOL_SHA  $T" | sha256sum -c --strict - || refuse 'install tool hash differs from TOOL_SHA'
echo "$VMCTL_SHA  $V" | sha256sum -c --strict - || refuse 'installed vmctl differs from VMCTL_SHA'
[ -e "$P" ] || [ -L "$P" ] && refuse "$P already exists"
echo '== preflight'
"$V" node install --preflight --config /etc/agents-cloud-input/preflight.json
rc=$?
echo "preflight_exit=$rc"
[ "$rc" = 0 ] || { echo 'preflight failed: stop (no plan written)'; exit "$rc"; }
if [ -e /var/run/reboot-required ]; then echo 'reboot_required: stop'; exit 1; fi
echo '== service-plan'
"$V" node service-plan --config /etc/agents-cloud-input/services.json --output "$P"
rc=$?
echo "plan_exit=$rc"
[ "$rc" = 0 ] || exit "$rc"
stat -c '%a %U %s' "$P"
sha256sum "$P"
echo '== plan-review'
python3 -I "$T" plan-review
rc=$?
echo "plan_review_exit=$rc"
exit $rc
