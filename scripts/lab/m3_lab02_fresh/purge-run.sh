# lab02 QGA payload: run the pinned purge tool once for the archived secrets of the
# 19 November installation (H3′ = purge; docs/runbooks/m3-lab02-fresh-cycle.md, section
# "Purge archived secrets (H3′)"), with its hash checked in this same call, then exec it.
# Prepend:
#   ACTION=plan    MANIFEST_SHA=<the teardown manifest sha256 from the teardown report>
#                  ANCHORS=<the report's four m3-20261119 anchors, comma-separated>
#   ACTION=apply   PLAN_SHA=<the reviewed plan sha256 printed by plan>
# The tool refuses unless MANIFEST_SHA and ANCHORS are exactly the teardown it is bound to.
# A refused plan writes only the state directory and its empty lock. After a refused or
# interrupted apply, review the step journal before anything else; an interrupted apply
# is resumed by re-sending the same composed apply payload.
set -u
refuse() { echo "refused: $*"; exit 2; }
case "${ACTION-}" in
plan)
  [[ ${MANIFEST_SHA-} =~ ^[0-9a-f]{64}$ ]] || refuse 'MANIFEST_SHA must be prepended as 64 lowercase hex digits'
  [[ ${ANCHORS-} =~ ^/[a-z./-]+-m3-20261119(,/[a-z./-]+-m3-20261119){3}$ ]] || refuse 'ANCHORS must be prepended as the four comma-separated m3-20261119 anchors'
  [ -z "${PLAN_SHA-}" ] || refuse 'PLAN_SHA applies only to apply'
  ;;
apply)
  [[ ${PLAN_SHA-} =~ ^[0-9a-f]{64}$ ]] || refuse 'PLAN_SHA must be prepended as 64 lowercase hex digits'
  [ -z "${MANIFEST_SHA-}${ANCHORS-}" ] || refuse 'MANIFEST_SHA and ANCHORS are bound by the plan; do not pass them to apply'
  ;;
*) refuse 'ACTION must be prepended as plan or apply' ;;
esac
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
T=/opt/agents-cloud-lab/m3-purge-20261119/purge-r1/lab-m3-purge
# The SHA-256 of the binary built from this tool's merge commit (two byte-identical builds).
PURGE_SHA='d92b38add1fad9a26535664e18f93391a1ade2678d10d4d84c3f90fabb28c245'
[[ $PURGE_SHA =~ ^[0-9a-f]{64}$ ]] || refuse 'purge binary pin is not filled in (pins PR after the merge)'
echo "$PURGE_SHA  $T" | sha256sum -c --strict - || refuse 'purge binary differs from its pin'
[ "$(stat -c '%u:%a:%h' "$T")" = 0:500:1 ] || refuse 'purge binary is not root 0500 single-link (send purge-stage.sh WHAT=binary)'
date -u +%FT%TZ
echo "boot_id=$(cat /proc/sys/kernel/random/boot_id)"
if [ "$ACTION" = plan ]; then
  exec "$T" plan --manifest-sha256 "$MANIFEST_SHA" --anchors "$ANCHORS"
fi
exec "$T" apply --plan-sha256 "$PLAN_SHA"
