# lab02 QGA payload (mutating): `vmctl node service-apply` of the reviewed plan, with
# vmctl and the plan file checked in the same payload. Prepend:
#   VMCTL_SHA=<64 hex>  PLAN_SHA=<64 hex: sha256sum of service-plan.json as reviewed>
#   ATTEMPT=apply    the first apply (expect SplitServicesRunning, replayed: false)
#   ATTEMPT=replay   the M1 completed-plan replay (same plan; expect replayed: true)
# ATTEMPT only labels the evidence; the command is identical.
set -u
refuse() { echo "refused: $*"; exit 2; }
[[ ${VMCTL_SHA-} =~ ^[0-9a-f]{64}$ ]] || refuse 'VMCTL_SHA must be prepended as 64 lowercase hex digits'
[[ ${PLAN_SHA-} =~ ^[0-9a-f]{64}$ ]] || refuse 'PLAN_SHA must be prepended as 64 lowercase hex digits'
case "${ATTEMPT-}" in apply|replay) ;; *) refuse 'ATTEMPT must be prepended as apply or replay' ;; esac
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
V=/opt/agents-cloud/bin/vmctl
P=/etc/agents-cloud-input/service-plan.json
printf '%s\n' "$VMCTL_SHA  $V" "$PLAN_SHA  $P" | sha256sum -c --strict - || refuse 'vmctl or plan differs from the reviewed hash'
echo "attempt=$ATTEMPT"
date -u +%FT%TZ
"$V" node service-apply --plan "$P"
rc=$?
echo "${ATTEMPT}_exit=$rc"
date -u +%FT%TZ
systemctl show agents-cloud-helper.service agents-cloud-node.service agents-cloud-network.service \
  --property=Id,ActiveState,SubState,UnitFileState,MainPID,NRestarts
exit $rc
