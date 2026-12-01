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
# Optional, for both actions: ABANDON=w5ppp-i5 runs the r4 abandon mode
# (runbook M-D: the W5‴-stuck W2‴ install, its transition prepared and never
# spawned) instead of the success path; its plan takes only REVOCATION=revoked
# and DATABASE=drop (the M-A decisions, kept for M-B, M-C and M-D), and its
# apply must name it again. Both run on the installation boot. M-A's w3c-f4,
# M-B's w5-i2 and M-C's w3pp-e4 and w3pp-e4-cold are done and refused here,
# and so are M-C's post-reset inputs ACCEPTED_BOOT, ACCEPTANCE_SHA and
# LOSS_DECISION_SHA.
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
ABANDON_ARGS=()
# The installation boot (W2‴); the success path and M-D are bound to it.
BOOT=c1613882-bc6d-4db9-8b52-352ee9565fe3
if [ -n "${ABANDON+set}" ]; then
  [ "$ABANDON" = w5ppp-i5 ] || refuse 'ABANDON, when prepended, must be w5ppp-i5 (runbook M-D)'
  if [ "$ACTION" = plan ]; then
    [ "$REVOCATION" = revoked ] && [ "$DATABASE" = drop ] || refuse 'ABANDON plan takes only REVOCATION=revoked DATABASE=drop (runbook M-D decisions)'
  fi
  ABANDON_ARGS=(--abandon "$ABANDON")
fi
[ -z "${ACCEPTED_BOOT+set}${ACCEPTANCE_SHA+set}${LOSS_DECISION_SHA+set}" ] || refuse 'ACCEPTED_BOOT, ACCEPTANCE_SHA and LOSS_DECISION_SHA were the M-C post-reset route'"'"'s inputs (a record); M-D and the success path run on their pinned boot'
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
[ "$(cat /proc/sys/kernel/random/boot_id)" = "$BOOT" ] || refuse "lab02 is not on boot $BOOT; stop and escalate (runbook M: r4 runs on its bound boot only)"
T=/opt/agents-cloud-lab/m5-teardown-20261130/teardown-r4/lab-m5-teardown
# The SHA-256 of lab-m5-teardown built twice from r4's merge commit (runbook M.1).
TEARDOWN_SHA='58a3b7f3c66061828fe49435c117888b2107b9d21fe03938288ed4457aea0232'
[[ $TEARDOWN_SHA =~ ^[0-9a-f]{64}$ ]] || refuse 'teardown binary pin is not filled in (pins PR after the r4 merge)'
echo "$TEARDOWN_SHA  $T" | sha256sum -c --strict - || refuse 'teardown binary differs from its pin'
[ "$(stat -c '%u:%a:%h' "$T")" = 0:500:1 ] || refuse 'teardown binary is not root 0500 single-link (send teardown-stage.sh WHAT=binary)'
date -u +%FT%TZ
if [ "$ACTION" = plan ]; then
  exec "$T" plan --boot-id "$BOOT" --revocation "$REVOCATION" --database "$DATABASE" ${ABANDON_ARGS[@]+"${ABANDON_ARGS[@]}"}
fi
exec "$T" apply --manifest-sha256 "$MANIFEST_SHA" ${ABANDON_ARGS[@]+"${ABANDON_ARGS[@]}"}
