# lab02 QGA payload: run the pinned step-4 teardown tool once, with its hash checked
# in this same call, then exec it (so this shell's command line is gone while the
# tool's process guard runs). Prepend:
#   ACTION=plan    REVOCATION=revoked|not-reached   DATABASE=keep|drop
#   ACTION=apply   MANIFEST_SHA=<64 hex: the reviewed manifest SHA-256 printed by plan>
# REVOCATION and DATABASE are the human decisions H1 and H2 of
# docs/runbooks/m3-lab02-fresh-cycle.md; apply takes nothing else, because the
# manifest binds them. The boot ID is fixed (the teardown refuses any other boot).
# A refused plan writes only the state directory and its empty lock; the tool
# accepts both on the next plan. After a refused or interrupted apply, review the
# step journal before anything else.
set -u
refuse() { echo "refused: $*"; exit 2; }
case "${ACTION-}" in
plan)
  case "${REVOCATION-}" in revoked|not-reached) ;; *) refuse 'REVOCATION must be prepended as revoked or not-reached' ;; esac
  case "${DATABASE-}" in keep|drop) ;; *) refuse 'DATABASE must be prepended as keep or drop' ;; esac
  [ -z "${MANIFEST_SHA-}" ] || refuse 'MANIFEST_SHA applies only to apply'
  ;;
apply)
  [[ ${MANIFEST_SHA-} =~ ^[0-9a-f]{64}$ ]] || refuse 'MANIFEST_SHA must be prepended as 64 lowercase hex digits'
  [ -z "${REVOCATION-}${DATABASE-}" ] || refuse 'REVOCATION and DATABASE are bound by the manifest; do not pass them to apply'
  ;;
*) refuse 'ACTION must be prepended as plan or apply' ;;
esac
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
BOOT=d7a1d856-0f6c-4926-9782-064907e41b68
[ "$(cat /proc/sys/kernel/random/boot_id)" = "$BOOT" ] || refuse 'lab02 is not on the installation boot; stop (see the teardown runbook)'
T=/opt/agents-cloud-lab/m3-teardown-20261118/teardown-r2/lab-m3-teardown
# The SHA-256 of the binary built from this revision's merge commit (fresh-cycle runbook B.1).
TEARDOWN_SHA='2c67f6f2620601bc81f312345c3ea03935f9f32510dcfe9b4c8cc6f42a5d098e'
[[ $TEARDOWN_SHA =~ ^[0-9a-f]{64}$ ]] || refuse 'teardown binary pin is not filled in (pins PR after the teardown fix)'
echo "$TEARDOWN_SHA  $T" | sha256sum -c --strict - || refuse 'teardown binary differs from its pin'
[ "$(stat -c '%u:%a:%h' "$T")" = 0:500:1 ] || refuse 'teardown binary is not root 0500 single-link (send teardown-stage.sh WHAT=binary)'
date -u +%FT%TZ
if [ "$ACTION" = plan ]; then
  exec "$T" plan --boot-id "$BOOT" --revocation "$REVOCATION" --database "$DATABASE"
fi
exec "$T" apply --manifest-sha256 "$MANIFEST_SHA"
