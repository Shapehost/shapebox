# lab02 QGA payload (mutating): `vmctl node service-apply` of the reviewed plan, with
# vmctl, the plan file and the release-N tool checked in the same payload, then the tool's
# read-only apply-verify of the result. Prepend:
#   VMCTL_SHA=<64 hex: release N's bin/vmctl>  PLAN_SHA=<64 hex: sha256sum of service-plan.json as reviewed>
#   ATTEMPT=apply    the first apply (expect SplitServicesRunning, replayed: false)
#   ATTEMPT=replay   the completed-plan replay (same plan, same release's vmctl; expect replayed: true)
#   TOOL8=<8 hex>  DAY=<YYYYMMDD>  TOOL_SHA=<64 hex, starts with TOOL8>
# The result is kept as <tool dir>/apply-result-$ATTEMPT.json (root 0600; it holds
# service states and the policy, no secret). apply-verify refuses unless the
# result, the installed complete.json and helper.json carry the same version-2
# resume_retirement_policy for release N, helper.json carries the resource
# policy (envelope) and chain capacity, and the installed vmctl is release N's.
#   ENABLE_SERVICE=0|1  DATA_SHAPE=lab-image|data-xfs  REBOOT_RECOVERY=0|1   (optional; H-N2,
#   absent = G3's M5 behaviour: 0, lab-image, 0; the same values for every step)
set -u
refuse() { echo "refused: $*"; exit 2; }
[[ ${VMCTL_SHA-} =~ ^[0-9a-f]{64}$ ]] || refuse 'VMCTL_SHA must be prepended as 64 lowercase hex digits'
[[ ${PLAN_SHA-} =~ ^[0-9a-f]{64}$ ]] || refuse 'PLAN_SHA must be prepended as 64 lowercase hex digits'
case "${ATTEMPT-}" in apply|replay) ;; *) refuse 'ATTEMPT must be prepended as apply or replay' ;; esac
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
R=$S/apply-result-$ATTEMPT.json
[ "$(stat -c '%u:%a' "$S" 2>/dev/null)" = 0:700 ] && [ "$(stat -c '%u:%a' "$T" 2>/dev/null)" = 0:400 ] || refuse 'tool directory or tool not sealed (run install-seal.sh)'
echo "$TOOL_SHA  $T" | sha256sum -c --strict - || refuse 'install tool hash differs from TOOL_SHA'
printf '%s\n' "$VMCTL_SHA  $V" "$PLAN_SHA  $P" | sha256sum -c --strict - || refuse 'vmctl or plan differs from the reviewed hash'
[ -e "$R" ] || [ -L "$R" ] && refuse "$R already exists"
# The tool refuses unfilled pins, an unrecorded or different shape, a missing
# node-prepare and a vmctl other than release N's before vmctl changes anything.
echo '== gate'
python3 -I "$T" "${SHAPE[@]}" gate --before apply || refuse 'release-N tool gate refused (see above)'
echo "attempt=$ATTEMPT"
date -u +%FT%TZ
( umask 077; "$V" node service-apply --plan "$P" > "$R" )
rc=$?
echo "${ATTEMPT}_exit=$rc"
date -u +%FT%TZ
cat "$R"
systemctl show agents-cloud-helper.service agents-cloud-node.service agents-cloud-network.service \
  --property=Id,ActiveState,SubState,UnitFileState,MainPID,NRestarts
[ "$rc" = 0 ] || exit "$rc"
echo '== apply-verify'
python3 -I "$T" "${SHAPE[@]}" apply-verify --attempt "$ATTEMPT" --result-file "$R"
rc=$?
echo "apply_verify_exit=$rc"
exit $rc
