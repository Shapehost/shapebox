# lab02 QGA payload (writes only the plan file): installer preflight, then
# `vmctl node service-plan`, then the release-N tool's read-only plan-review, with the
# installed vmctl and the tool checked in the same payload. Prepend:
#   VMCTL_SHA=<64 hex: release N's bin/vmctl>
#   TOOL8=<8 hex>  DAY=<YYYYMMDD>  TOOL_SHA=<64 hex, starts with TOOL8>
# Refuses if the plan file already exists; a failed preflight stops before
# service-plan. plan-review refuses unless the plan opts into the resource
# envelope, carries release N's version-2 resume_retirement_policy with the
# retirement action as its last proposed action (the envelope action just
# before), binds the lab XFS mount as the data directory and the chain capacity.
# Stop on NeedsReboot. PLAN_SHA for node-apply.sh is the printed sha256sum.
#   ENABLE_SERVICE=0|1  DATA_SHAPE=lab-image|data-xfs  REBOOT_RECOVERY=0|1   (optional; H-N2,
#   absent = G3's M5 behaviour: 0, lab-image, 0; the same values for every step)
set -u
refuse() { echo "refused: $*"; exit 2; }
[[ ${VMCTL_SHA-} =~ ^[0-9a-f]{64}$ ]] || refuse 'VMCTL_SHA must be prepended as 64 lowercase hex digits'
[[ ${TOOL8-} =~ ^[0-9a-f]{8}$ ]] || refuse 'TOOL8 must be prepended as 8 lowercase hex digits'
[[ ${DAY-} =~ ^20[0-9]{6}$ ]] || refuse 'DAY must be prepended as YYYYMMDD'
[[ ${TOOL_SHA-} =~ ^[0-9a-f]{64}$ ]] || refuse 'TOOL_SHA must be prepended as 64 lowercase hex digits'
[ "${TOOL_SHA:0:8}" = "$TOOL8" ] || refuse 'TOOL_SHA must start with TOOL8'
# Install shape (H-N2 (1)-(3)); each absent value is G3's (M5) behaviour. The tool records
# the shape at the first mutating step and refuses any later step with other values.
case "${ENABLE_SERVICE-0}" in 0|1) ;; *) refuse 'ENABLE_SERVICE must be 0 or 1' ;; esac
case "${DATA_SHAPE-lab-image}" in lab-image|data-xfs) ;; *) refuse 'DATA_SHAPE must be lab-image or data-xfs' ;; esac
case "${REBOOT_RECOVERY-0}" in 0|1) ;; *) refuse 'REBOOT_RECOVERY must be 0 or 1' ;; esac
SHAPE=(--data-shape "${DATA_SHAPE-lab-image}")
[ "${ENABLE_SERVICE-0}" = 1 ] && SHAPE+=(--enable-service)
[ "${REBOOT_RECOVERY-0}" = 1 ] && SHAPE+=(--reboot-recovery)
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
S=/opt/agents-cloud-lab/release-n-install-$TOOL8-$DAY
T=$S/release_n_lab02_install.py
V=/opt/agents-cloud/bin/vmctl
P=/etc/agents-cloud-input/service-plan.json
[ "$(stat -c '%u:%a' "$S" 2>/dev/null)" = 0:700 ] && [ "$(stat -c '%u:%a' "$T" 2>/dev/null)" = 0:400 ] || refuse 'tool directory or tool not sealed (run install-seal.sh)'
echo "$TOOL_SHA  $T" | sha256sum -c --strict - || refuse 'install tool hash differs from TOOL_SHA'
echo "$VMCTL_SHA  $V" | sha256sum -c --strict - || refuse 'installed vmctl differs from VMCTL_SHA'
[ -e "$P" ] || [ -L "$P" ] && refuse "$P already exists"
# The tool refuses unfilled pins, an unrecorded or different shape, a missing
# node-prepare and a vmctl other than release N's before vmctl changes anything.
echo '== gate'
python3 -I "$T" "${SHAPE[@]}" gate --before plan || refuse 'release-N tool gate refused (see above)'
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
python3 -I "$T" "${SHAPE[@]}" plan-review
rc=$?
echo "plan_review_exit=$rc"
exit $rc
