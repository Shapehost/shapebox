# lab02 QGA payload: run one subcommand of the pinned M5 install tool after checking
# its hash in the same payload. Prepend:
#   TOOL8=<8 hex>  DAY=<YYYYMMDD>  TOOL_SHA=<64 hex, starts with TOOL8>
#   STEP=preflight|data-fs|route-account|cp-prepare|cp-start|node-prepare
#   NODE=<32 hex reserved node ID>   (node-prepare only; must be absent otherwise)
# Arguments are fixed per step, so nothing else can be passed:
#   route-account  --public-key-file <tool dir>/m5-forward.pub
#   cp-start       --ttl 15m
#   node-prepare   --reserved-node-id NODE --ticket-file <tool dir>/node.ticket
# plan-review and apply-verify run inside node-plan.sh and node-apply.sh.
# Prints tool_exit=<rc> and exits with the tool's status (0 ok, 2 refused,
# 3 uncertain: read the journal). preflight writes nothing; every other step is
# one-shot (the tool refuses existing paths), so never resend a step that ran.
# data-fs allocates and formats the lab image and copies 5 GiB of images: allow
# the QGA call its longest timeout.
set -u
refuse() { echo "refused: $*"; exit 2; }
[[ ${TOOL8-} =~ ^[0-9a-f]{8}$ ]] || refuse 'TOOL8 must be prepended as 8 lowercase hex digits'
[[ ${DAY-} =~ ^20[0-9]{6}$ ]] || refuse 'DAY must be prepended as YYYYMMDD'
[[ ${TOOL_SHA-} =~ ^[0-9a-f]{64}$ ]] || refuse 'TOOL_SHA must be prepended as 64 lowercase hex digits'
[ "${TOOL_SHA:0:8}" = "$TOOL8" ] || refuse 'TOOL_SHA must start with TOOL8'
case "${STEP-}" in preflight|data-fs|route-account|cp-prepare|cp-start|node-prepare) ;; *) refuse 'STEP must be one of preflight data-fs route-account cp-prepare cp-start node-prepare' ;; esac
if [ "$STEP" = node-prepare ]; then
  [[ ${NODE-} =~ ^[0-9a-f]{32}$ ]] || refuse 'NODE must be prepended as 32 lowercase hex digits for node-prepare'
else
  [ -z "${NODE-}" ] || refuse 'NODE applies only to node-prepare'
fi
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
S=/opt/agents-cloud-lab/m5-install-$TOOL8-$DAY
T=$S/m5_lab02_install.py
[ "$(stat -c '%u:%a' "$S" 2>/dev/null)" = 0:700 ] && [ "$(stat -c '%u:%a' "$T" 2>/dev/null)" = 0:400 ] || refuse 'tool directory or tool not sealed (run install-seal.sh)'
echo "$TOOL_SHA  $T" | sha256sum -c --strict - || refuse 'install tool hash differs from TOOL_SHA'
case "$STEP" in
  preflight|data-fs|cp-prepare) set -- ;;
  route-account) set -- --public-key-file "$S/m5-forward.pub" ;;
  cp-start) set -- --ttl 15m ;;
  node-prepare) set -- --reserved-node-id "$NODE" --ticket-file "$S/node.ticket" ;;
esac
date -u +%FT%TZ
python3 -I "$T" "$STEP" "$@"
rc=$?
echo "tool_exit=$rc"
date -u +%FT%TZ
exit $rc
