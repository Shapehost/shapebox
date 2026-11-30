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
# Optional, for both actions: ABANDON=w3pp-e4-cold runs the r4 abandon mode
# (runbook M-C post-reset route: the W3″-stuck W2″ install after the lab host's
# power loss) instead of the success path; its plan takes only REVOCATION=revoked
# and DATABASE=drop (the M-A decisions, kept for M-B and M-C), its apply must name
# it again, and it alone runs on a boot after the installation's: the boot the
# coordinator accepted in writing at MC-R.1, prepended to both actions as
#   ACCEPTED_BOOT=<lab02's boot UUID>  ACCEPTANCE_SHA=<64 hex: sha256 of the written acceptance>
# lab02 must be on ACCEPTED_BOOT, which must be a canonical boot UUID and not a
# retired boot (RETIRED_BOOTS); plan binds both into the manifest, and apply
# refuses unless they equal the manifest's. The shape is the accept-loss route
# (the user's reviewed decision of 30 November accepts losing the lab image's
# contents: r4 removes it unattached), so both actions also take
#   LOSS_DECISION_SHA=<64 hex: sha256 of the coordinator's record of the user's decision>
# which plan binds into the manifest and apply must give again. M-A's w3c-f4,
# M-B's w5-i2 and M-C's pre-reset w3pp-e4 are done or gone and refused here;
# every other form refuses ACCEPTED_BOOT, ACCEPTANCE_SHA and LOSS_DECISION_SHA.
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
# The installation boot (W2″); the success path and every other form are bound to it.
BOOT=462f4777-1321-45d4-9d3e-eb7388c580bf
# lab02's ended boots (M-A and M-B; the W2″ install and M-C r2; the first
# post-reset route, ended by the power loss of 28 November 17:28:26Z): never accepted.
RETIRED_BOOTS='d7a1d856-0f6c-4926-9782-064907e41b68 462f4777-1321-45d4-9d3e-eb7388c580bf a185ab02-cb3d-4dd0-a176-66f6d902332f'
if [ -n "${ABANDON+set}" ]; then
  [ "$ABANDON" = w3pp-e4-cold ] || refuse 'ABANDON, when prepended, must be w3pp-e4-cold (runbook M-C post-reset route)'
  if [ "$ACTION" = plan ]; then
    [ "$REVOCATION" = revoked ] && [ "$DATABASE" = drop ] || refuse 'ABANDON plan takes only REVOCATION=revoked DATABASE=drop (runbook M-C decisions)'
  fi
  # The post-reset shape only: the boot the coordinator accepted in writing.
  [[ ${ACCEPTED_BOOT-} =~ ^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$ ]] || refuse 'ABANDON=w3pp-e4-cold needs ACCEPTED_BOOT prepended as the canonical boot UUID the coordinator accepted in writing (MC-R.1)'
  case " $RETIRED_BOOTS " in *" $ACCEPTED_BOOT "*) refuse "ACCEPTED_BOOT $ACCEPTED_BOOT is a retired lab02 boot; stop and escalate" ;; esac
  [[ ${ACCEPTANCE_SHA-} =~ ^[0-9a-f]{64}$ ]] || refuse 'ABANDON=w3pp-e4-cold needs ACCEPTANCE_SHA prepended as the 64-hex SHA-256 of the written boot acceptance (MC-R.1)'
  # The accept-loss route: the SHA-256 of the recorded loss decision.
  [[ ${LOSS_DECISION_SHA-} =~ ^[0-9a-f]{64}$ ]] || refuse 'ABANDON=w3pp-e4-cold needs LOSS_DECISION_SHA prepended as the 64-hex SHA-256 of the recorded loss decision (accept-loss route)'
  BOOT=$ACCEPTED_BOOT
  ABANDON_ARGS=(--abandon "$ABANDON" --accepted-boot-id "$ACCEPTED_BOOT" --boot-acceptance-sha256 "$ACCEPTANCE_SHA" --loss-decision-sha256 "$LOSS_DECISION_SHA")
elif [ -n "${ACCEPTED_BOOT+set}${ACCEPTANCE_SHA+set}${LOSS_DECISION_SHA+set}" ]; then
  refuse 'ACCEPTED_BOOT, ACCEPTANCE_SHA and LOSS_DECISION_SHA apply only to ABANDON=w3pp-e4-cold; the success path runs on its pinned boot'
fi
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
[ "$(cat /proc/sys/kernel/random/boot_id)" = "$BOOT" ] || refuse "lab02 is not on boot $BOOT; stop and escalate (runbook M: r4 runs on its bound boot only)"
T=/opt/agents-cloud-lab/m5-teardown-20261127/teardown-r4/lab-m5-teardown
# The SHA-256 of lab-m5-teardown built twice from r4's merge commit (runbook M.1).
TEARDOWN_SHA='49f6cfa3c10ed8567a72a31fd3f147822fa1869b8c83ae1e72b04874b79f8761'
[[ $TEARDOWN_SHA =~ ^[0-9a-f]{64}$ ]] || refuse 'teardown binary pin is not filled in (pins PR after the r4 merge)'
echo "$TEARDOWN_SHA  $T" | sha256sum -c --strict - || refuse 'teardown binary differs from its pin'
[ "$(stat -c '%u:%a:%h' "$T")" = 0:500:1 ] || refuse 'teardown binary is not root 0500 single-link (send teardown-stage.sh WHAT=binary)'
date -u +%FT%TZ
if [ "$ACTION" = plan ]; then
  exec "$T" plan --boot-id "$BOOT" --revocation "$REVOCATION" --database "$DATABASE" ${ABANDON_ARGS[@]+"${ABANDON_ARGS[@]}"}
fi
exec "$T" apply --manifest-sha256 "$MANIFEST_SHA" ${ABANDON_ARGS[@]+"${ABANDON_ARGS[@]}"}
