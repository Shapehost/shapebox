# lab02 QGA payload: run the pinned teardown tool revision r4 (lab-m5-teardown,
# gap G10) once against the M5 installed-transition installation, with its hash
# checked in this same call, then exec it (so this shell's command line is gone
# while the tool's process guard runs). Prepend:
#   ACTION=plan    REVOCATION=revoked|not-reached  DATABASE=keep|drop
#   ACTION=apply   MANIFEST_SHA=<64 hex: the reviewed manifest SHA-256 printed by plan>
# REVOCATION is M5-H7 (revoke: revoked, after the raw vmctl user node-revoke;
# not-revoked: not-reached with the staged decision record) and DATABASE is M5-H8;
# neither has a default. apply takes nothing else: the manifest binds both, and
# M5-H6(h) is the go-ahead for apply after the plan review. The boot is fixed: the
# lab filesystem does not survive a reboot, and the tool refuses any other boot.
# This is the success path of the W2⁗ install (W6, runbook M); it takes no
# ABANDON. M-A's w3c-f4, M-B's w5-i2, M-C's w3pp-e4 and w3pp-e4-cold and M-D's
# w5ppp-i5 are done (M-D's boot c1613882… is retired) and ABANDON is refused
# here, and so are M-C's post-reset inputs ACCEPTED_BOOT, ACCEPTANCE_SHA and
# LOSS_DECISION_SHA.
# Step 03 (network-recover) runs the vmctl staged beside the binary
# (teardown-stage.sh WHAT=vmctl), not lab02's installed release A5 vmctl, whose
# drain verifier refuses the transition-cleaned store (runbook "W6 resume after
# the M.3 drain refusal"). Both actions check it against VMCTL_SHA here; plan
# passes VMCTL_SHA to the tool, which binds the file in the manifest, and apply
# takes it from the manifest.
set -u
refuse() { echo "refused: $*"; exit 2; }
case "${ACTION-}" in
plan)
  case "${REVOCATION-}" in revoked|not-reached) ;; *) refuse 'REVOCATION must be prepended as revoked or not-reached (M5-H7)' ;; esac
  case "${DATABASE-}" in keep|drop) ;; *) refuse 'DATABASE must be prepended as keep or drop (M5-H8)' ;; esac
  [ -z "${MANIFEST_SHA-}" ] || refuse 'MANIFEST_SHA applies only to apply'
  ;;
apply)
  [[ ${MANIFEST_SHA-} =~ ^[0-9a-f]{64}$ ]] || refuse 'MANIFEST_SHA must be prepended as 64 lowercase hex digits'
  [ -z "${REVOCATION-}${DATABASE-}" ] || refuse 'REVOCATION and DATABASE are bound by the manifest; do not pass them to apply'
  ;;
*) refuse 'ACTION must be prepended as plan or apply' ;;
esac
# The installation boot (W2⁗, accepted by the coordinator after the lab host
# reboots of 3 December); the success path is bound to it.
BOOT=629495c4-9033-4325-9a62-40d07e9e9bba
[ -z "${ABANDON+set}" ] || refuse 'ABANDON is not taken: M-D (w5ppp-i5) is applied and its boot retired, and no abandon shape is bound to the W2⁗ stage (runbook M.0, r4 pin PR checklist item 7)'
[ -z "${ACCEPTED_BOOT+set}${ACCEPTANCE_SHA+set}${LOSS_DECISION_SHA+set}" ] || refuse 'ACCEPTED_BOOT, ACCEPTANCE_SHA and LOSS_DECISION_SHA were the M-C post-reset route'"'"'s inputs (a record); the success path runs on its pinned boot'
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
[ "$(cat /proc/sys/kernel/random/boot_id)" = "$BOOT" ] || refuse "lab02 is not on boot $BOOT; stop and escalate (runbook M: r4 runs on its bound boot only)"
T=/opt/agents-cloud-lab/m5-teardown-20261204/teardown-r4/lab-m5-teardown
V=/opt/agents-cloud-lab/m5-teardown-20261204/teardown-r4/vmctl
# The SHA-256 of lab-m5-teardown built twice from r4's merge commit (runbook M.1).
TEARDOWN_SHA='ba8a55d6c37aeb4087bcd712646df9ad6780d42171be5030d4f9cc21a2ee9b63'
# The SHA-256 of vmctl built twice from the same merge (runbook M.1), staged
# beside r4 for step 03.
VMCTL_SHA='512132de0e84293a2f883108604619e0666d46202c25e8c20fed8467af43065c'
[[ $TEARDOWN_SHA =~ ^[0-9a-f]{64}$ ]] || refuse 'teardown binary pin is not filled in (pins PR after the r4 merge)'
[[ $VMCTL_SHA =~ ^[0-9a-f]{64}$ ]] || refuse 'staged vmctl pin is not filled in (pins PR after the r4 merge)'
echo "$TEARDOWN_SHA  $T" | sha256sum -c --strict - || refuse 'teardown binary differs from its pin'
[ "$(stat -c '%u:%a:%h' "$T")" = 0:500:1 ] || refuse 'teardown binary is not root 0500 single-link (send teardown-stage.sh WHAT=binary)'
[ -f "$V" ] && [ ! -L "$V" ] || refuse 'staged vmctl is not a regular file (send teardown-stage.sh WHAT=vmctl)'
echo "$VMCTL_SHA  $V" | sha256sum -c --strict - || refuse 'staged vmctl differs from its pin'
[ "$(stat -c '%u:%g:%a:%h' "$V")" = 0:0:500:1 ] || refuse 'staged vmctl is not root:root 0500 single-link (send teardown-stage.sh WHAT=vmctl)'
date -u +%FT%TZ
if [ "$ACTION" = plan ]; then
  exec "$T" plan --boot-id "$BOOT" --revocation "$REVOCATION" --database "$DATABASE" --vmctl-sha256 "$VMCTL_SHA"
fi
exec "$T" apply --manifest-sha256 "$MANIFEST_SHA"
