# lab02 QGA payload: run the pinned step-4 teardown tool, revision r3, once against
# the 19 November fresh installation, with its hash checked in this same call, then
# exec it (so this shell's command line is gone while the tool's process guard
# runs). Prepend:
#   ACTION=plan    DATABASE=keep|drop
#   ACTION=apply   MANIFEST_SHA=<64 hex: the reviewed manifest SHA-256 printed by plan>
# DATABASE is the human decision H2 of the fresh-cycle 2 teardown
# (docs/runbooks/m3-lab02-fresh-cycle.md). The revocation path is fixed to revoked:
# node fb235e48… was revoked in fresh-cycle F/C, and the tool verifies that from its
# read-only control-plane snapshot (it never revokes). apply takes nothing else,
# because the manifest binds them. The boot ID is fixed (the teardown refuses any
# other boot). A refused plan writes only the state directory and its empty lock;
# the tool accepts both on the next plan. After a refused or interrupted apply,
# review the step journal before anything else.
set -u
refuse() { echo "refused: $*"; exit 2; }
case "${ACTION-}" in
plan)
  case "${DATABASE-}" in keep|drop) ;; *) refuse 'DATABASE must be prepended as keep or drop' ;; esac
  [ -z "${MANIFEST_SHA-}" ] || refuse 'MANIFEST_SHA applies only to apply'
  [ -z "${REVOCATION-}" ] || refuse 'REVOCATION is fixed to revoked for this teardown; do not prepend it'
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
T=/opt/agents-cloud-lab/m3-teardown-20261119/teardown-r3/lab-m3-teardown
# The SHA-256 of the binary built from this revision's merge commit (fresh-cycle 2 teardown, step 3).
TEARDOWN_SHA='ba5e392c4d9123acbf12f56251b8cdb7ba56a257a13b9e24a92ecf8a77e24059'
[[ $TEARDOWN_SHA =~ ^[0-9a-f]{64}$ ]] || refuse 'teardown binary pin is not filled in (pins PR after the r3 merge)'
echo "$TEARDOWN_SHA  $T" | sha256sum -c --strict - || refuse 'teardown binary differs from its pin'
[ "$(stat -c '%u:%a:%h' "$T")" = 0:500:1 ] || refuse 'teardown binary is not root 0500 single-link (send teardown-fc2-stage.sh WHAT=binary)'
date -u +%FT%TZ
if [ "$ACTION" = plan ]; then
  exec "$T" plan --boot-id "$BOOT" --revocation revoked --database "$DATABASE"
fi
exec "$T" apply --manifest-sha256 "$MANIFEST_SHA"
