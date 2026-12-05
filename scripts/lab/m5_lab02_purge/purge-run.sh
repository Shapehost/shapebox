# lab02 QGA payload: run the pinned M5-H9 purge tool once for the archived
# secrets of one completed r4 M5 teardown
# (docs/runbooks/m5-lab02-installed-transition.md, "M5-H9: purge of the
# archived secrets"), with its hash checked in this same call, then exec it.
# Prepend:
#   TEARDOWN=m-a|m-b|m-c|m-d   (w6 is pending until its pin PR)
#   ACTION=plan    MANIFEST_SHA=<the teardown manifest sha256 from its report>
#                  ANCHORS=<the report's four anchors, comma-separated>
#   ACTION=apply   PLAN_SHA=<the reviewed plan sha256 printed by plan>
# The tool refuses unless MANIFEST_SHA and ANCHORS are exactly the teardown it
# is bound to. A refused plan writes only the state directory and its empty
# lock. After a refused or interrupted apply, review the step journal before
# anything else; an interrupted apply is resumed by re-sending the same
# composed apply payload.
set -u
refuse() { echo "refused: $*"; exit 2; }
case "${TEARDOWN-}" in
m-a) ARCHIVE=m5-20261120 ;;
m-b) ARCHIVE=m5-20261122 ;;
m-c) ARCHIVE=m5-20261127 ;;
m-d) ARCHIVE=m5-20261130 ;;
w6) refuse 'the W6 teardown binding is pending (its pin PR fills it after M.6)' ;;
*) refuse 'TEARDOWN must be prepended as m-a, m-b, m-c, m-d or w6' ;;
esac
WANT_ANCHORS=/etc/.agents-cloud-recovery-$ARCHIVE,/opt/.agents-cloud-recovery-$ARCHIVE,/var/lib/.agents-cloud-recovery-$ARCHIVE,/var/lib/agents-cloud/.recovery-$ARCHIVE
case "${ACTION-}" in
plan)
  [[ ${MANIFEST_SHA-} =~ ^[0-9a-f]{64}$ ]] || refuse 'MANIFEST_SHA must be prepended as 64 lowercase hex digits'
  [ "${ANCHORS-}" = "$WANT_ANCHORS" ] || refuse "ANCHORS must be prepended as the teardown's four anchors, comma-separated, in r4's order ($WANT_ANCHORS)"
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
T=/opt/agents-cloud-lab/m5-purge-$ARCHIVE/purge-r1/lab-m5-purge
# The SHA-256 of lab-m5-purge built twice from this tool's merge commit.
PURGE_SHA='75e00db23d2732bb7ec870d86b893e69b961dcee903a189c1cc80986e0fb7f46'
[[ $PURGE_SHA =~ ^[0-9a-f]{64}$ ]] || refuse 'purge binary pin is not filled in (pins PR after the merge)'
echo "$PURGE_SHA  $T" | sha256sum -c --strict - || refuse 'purge binary differs from its pin'
[ "$(stat -c '%u:%a:%h' "$T")" = 0:500:1 ] || refuse 'purge binary is not root 0500 single-link (send purge-stage.sh WHAT=binary)'
date -u +%FT%TZ
echo "boot_id=$(cat /proc/sys/kernel/random/boot_id)"
if [ "$ACTION" = plan ]; then
  exec "$T" plan --teardown "$TEARDOWN" --manifest-sha256 "$MANIFEST_SHA" --anchors "$ANCHORS"
fi
exec "$T" apply --teardown "$TEARDOWN" --plan-sha256 "$PLAN_SHA"
