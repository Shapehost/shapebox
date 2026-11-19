# lab02 QGA payload (mutating; one send per WORK): run one allowlisted node-agent
# command through the sealed same-unit delivery wrapper (delivery-stage.sh), or
# recover one retained run. Stable CLI for the runbook and the G14 driver;
# docs/runbooks/m5-lab02-installed-transition.md lists the values per step.
# Prepend, always:
#   TOOL8=<8 hex>  DAY=<YYYYMMDD of the staging>  TOOL_SHA=<64 hex, starts with TOOL8>
#   WORK=<run name: a lowercase letter, then up to 39 of [a-z0-9-]>
#   MODE=deliver|recover
# MODE=deliver also:
#   NODE_SHA=<64 hex installed node-agent release>  NODE_UNIT_SHA=<64 hex node unit>
#   COMMAND=<one below>, its selectors, and GATE=<the go-ahead token it requires>:
#     checkpoint-recovery-deliver     PHASE=resume-retirement (GATE=h6b) | resume-disposal (GATE=h6c)
#                                     OPERATION=<32 hex> COMMAND_SHA=<64 hex>
#     checkpoint-transition-evidence  INPUT=<name>.json uploaded into <stage>/inputs/   (GATE=h6e)
#     checkpoint-transition-accept    PREPARATION=<32 hex> EVIDENCE_SHA=<64 hex>          (GATE=h6e)
#     checkpoint-transition-resume    CHECKPOINT=<32 hex> COMMAND_SHA=<64 hex>             (GATE=h6e)
#     checkpoint-transition-deliver   PHASE=transition-collect (GATE=h6f) | transition-cleanup (GATE=h6g)
#                                     | transition-observation | transition-ambiguous | transition-terminal
#                                     | transition-disposal | transition-ambiguous-disposal
#                                     | transition-predecessor-disposal (GATE=settle)
#                                     OPERATION=<32 hex> COMMAND_SHA=<64 hex>
#     ordinary-resume-recovery-deliver OPERATION=<32 hex> COMMAND_SHA=<64 hex>             (GATE=settle)
#   A selector the command does not take must be absent.
# MODE=recover also: GATE=recover, and nothing else. It runs the wrapper's
#   --recover on the retained runs/WORK once (never a second delivery).
# Output: delivery_started_at, delivery_wall_ms, the receipt, the CLI output
# (bounded), command_exit/command_result/daemon_restored, node_receipt,
# delivery_pass, tool_exit. Exit codes: 0 only for a pass (the command exited 0,
# the daemon was restored, and the CLI printed the node's typed receipt for
# exactly this request); 2 refused before anything changed; 4 the wrapper
# finished (a recovery restored the daemon) but the delivery is not a pass; any
# other value: stop and inspect the retained run (never resend).
set -u
# The node's typed receipt (the CLI's stdout) must answer exactly the request in
# the delivery config; a zero exit alone is never a pass.
NODE_RECEIPT_PY='
import json, re, sys
c = json.load(open(sys.argv[1]))
command, a, work = c["command"], c["arguments"], sys.argv[2]
H64 = re.compile("^[0-9a-f]{64}$")
def node_receipt():
    try:
        raw = open(work + "/output.json", "rb").read()
    except FileNotFoundError:
        return "absent"
    if not raw.strip():
        return "absent"
    try:
        o = json.loads(raw)
    except ValueError:
        return "mismatch: not one JSON document"
    if type(o) is not dict or o.get("version") != 1:
        return "mismatch: not a version 1 object"
    if command == "checkpoint-transition-evidence":
        ok = (type(o.get("evidence")) is dict and type(o.get("evidence_sha256")) is str and H64.match(o["evidence_sha256"])
              and type(o.get("policy_sha256")) is str and H64.match(o["policy_sha256"]) and o.get("execution_authorized") is False)
    elif command == "checkpoint-transition-accept":
        p = o.get("preparation")
        ok = type(p) is dict and p.get("id") == a["preparation"] and o.get("execution_authorized") is False
    elif command == "checkpoint-transition-resume":
        ok = o.get("checkpoint_id") == a["checkpoint"] and o.get("command_sha256") == a["command_sha256"] and o.get("delivery_completed") is True
    else:
        phase = "ordinary-resume-recovery" if command == "ordinary-resume-recovery-deliver" else a["phase"]
        ok = (o.get("phase") == phase and o.get("operation_id") == a["operation"] and o.get("command_sha256") == a["command_sha256"]
              and o.get("delivery_completed") is True)
    return "typed" if ok else "mismatch: fields differ from the request"
n = node_receipt()
try:
    r = json.load(open(work + "/receipt.json"))
except (OSError, ValueError):
    r = {}
e = r.get("cli_exit") or {}
done = (r.get("stage") == "restored" and r.get("daemon_restored") is True and e.get("ExecMainCode") == "1"
        and e.get("ExecMainStatus") == "0" and e.get("Result") == "success")
print("node_receipt=" + n)
print("delivery_pass=" + ("true" if done and n == "typed" else "false"))
'
refuse() { echo "refused: $*"; exit 2; }
H32='^[0-9a-f]{32}$'; H64='^[0-9a-f]{64}$'
absent() { for k in "$@"; do eval "[ -z \"\${$k+x}\" ]" || refuse "$k does not apply to ${CTX}"; done; }
[[ ${TOOL8-} =~ ^[0-9a-f]{8}$ ]] || refuse 'TOOL8 must be prepended as 8 lowercase hex digits'
[[ ${DAY-} =~ ^20[0-9]{6}$ ]] || refuse 'DAY must be prepended as YYYYMMDD'
[[ ${TOOL_SHA-} =~ $H64 ]] || refuse 'TOOL_SHA must be prepended as 64 lowercase hex digits'
[ "${TOOL_SHA:0:8}" = "$TOOL8" ] || refuse 'TOOL_SHA must start with TOOL8'
[[ ${WORK-} =~ ^[a-z][a-z0-9-]{0,39}$ ]] || refuse 'WORK must be prepended as a lowercase letter then up to 39 of [a-z0-9-]'
SELECTORS='PHASE OPERATION COMMAND_SHA INPUT PREPARATION EVIDENCE_SHA CHECKPOINT'
case "${MODE-}" in
  recover)
    CTX='MODE=recover'
    [ "${GATE-}" = recover ] || refuse 'GATE must be prepended as recover for MODE=recover'
    absent NODE_SHA NODE_UNIT_SHA COMMAND $SELECTORS ;;
  deliver)
    [[ ${NODE_SHA-} =~ $H64 ]] || refuse 'NODE_SHA must be prepended as 64 lowercase hex digits'
    [[ ${NODE_UNIT_SHA-} =~ $H64 ]] || refuse 'NODE_UNIT_SHA must be prepended as 64 lowercase hex digits'
    CTX="COMMAND=${COMMAND-}"
    case "${COMMAND-}" in
      checkpoint-recovery-deliver|checkpoint-transition-deliver|ordinary-resume-recovery-deliver)
        if [ "$COMMAND" = ordinary-resume-recovery-deliver ]; then
          absent PHASE; need=settle
        elif [ "$COMMAND" = checkpoint-recovery-deliver ]; then
          case "${PHASE-}" in resume-retirement) need=h6b ;; resume-disposal) need=h6c ;;
            *) refuse 'PHASE must be prepended as resume-retirement or resume-disposal' ;; esac
        else
          case "${PHASE-}" in transition-collect) need=h6f ;; transition-cleanup) need=h6g ;;
            transition-observation|transition-ambiguous|transition-terminal|transition-disposal|transition-ambiguous-disposal|transition-predecessor-disposal) need=settle ;;
            *) refuse 'PHASE must be prepended as a transition delivery phase' ;; esac
        fi
        [[ ${OPERATION-} =~ $H32 ]] || refuse 'OPERATION must be prepended as 32 lowercase hex digits'
        [[ ${COMMAND_SHA-} =~ $H64 ]] || refuse 'COMMAND_SHA must be prepended as 64 lowercase hex digits'
        absent INPUT PREPARATION EVIDENCE_SHA CHECKPOINT ;;
      checkpoint-transition-evidence)
        need=h6e
        [[ ${INPUT-} =~ ^[a-z][a-z0-9-]{0,39}\.json$ ]] || refuse 'INPUT must be prepended as <name>.json (lowercase letter, then [a-z0-9-])'
        absent PHASE OPERATION COMMAND_SHA PREPARATION EVIDENCE_SHA CHECKPOINT ;;
      checkpoint-transition-accept)
        need=h6e
        [[ ${PREPARATION-} =~ $H32 ]] || refuse 'PREPARATION must be prepended as 32 lowercase hex digits'
        [[ ${EVIDENCE_SHA-} =~ $H64 ]] || refuse 'EVIDENCE_SHA must be prepended as 64 lowercase hex digits'
        absent PHASE OPERATION COMMAND_SHA INPUT CHECKPOINT ;;
      checkpoint-transition-resume)
        need=h6e
        [[ ${CHECKPOINT-} =~ $H32 ]] || refuse 'CHECKPOINT must be prepended as 32 lowercase hex digits'
        [[ ${COMMAND_SHA-} =~ $H64 ]] || refuse 'COMMAND_SHA must be prepended as 64 lowercase hex digits'
        absent PHASE OPERATION INPUT PREPARATION EVIDENCE_SHA ;;
      *) refuse 'COMMAND must be prepended as an allowlisted delivery command' ;;
    esac
    [ "${GATE-}" = "$need" ] || refuse "GATE must be prepended as $need for this step (M5-H6 go-ahead token)" ;;
  *) refuse 'MODE must be prepended as deliver or recover' ;;
esac
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
S=/opt/agents-cloud-lab/m5-delivery-$TOOL8-$DAY
T=$S/checkpoint_transition_delivery.py
R=$S/runs
W=$R/$WORK
CFG=$R/$WORK.delivery.json
for d in "$S" "$S/inputs" "$R"; do
  [ -d "$d" ] && [ ! -L "$d" ] && [ "$(stat -c '%u:%a' "$d")" = 0:700 ] || refuse "$d is not a root 0700 directory (run delivery-stage.sh)"
done
[ -f "$T" ] && [ ! -L "$T" ] && [ "$(stat -c '%u:%a:%h' "$T")" = 0:400:1 ] || refuse 'delivery wrapper is not sealed (run delivery-stage.sh WHAT=seal)'
echo "$TOOL_SHA  $T" | sha256sum -c --strict - >/dev/null 2>&1 || refuse 'delivery wrapper hash differs from TOOL_SHA'
umask 077
set -C
if [ "$MODE" = recover ]; then
  [ -d "$W" ] && [ ! -L "$W" ] && [ -f "$W/receipt.json" ] && [ -f "$CFG" ] || refuse "no retained delivery run $WORK"
  { : > "$R/$WORK.recover"; } 2>/dev/null || refuse "recovery of $WORK was already sent; inspect, do not resend"
  set -- --recover --work-dir "$W" --execute-installed-node-delivery
else
  { [ -e "$W" ] || [ -L "$W" ] || [ -e "$CFG" ] || [ -L "$CFG" ]; } && refuse "run $WORK already exists; never deliver twice"
  B=/opt/agents-cloud-services/releases/$NODE_SHA/node-agent
  [ -f "$B" ] && [ ! -L "$B" ] || refuse "no installed release $B"
  [ "$(sha256sum < /etc/systemd/system/agents-cloud-node.service | cut -c1-64)" = "$NODE_UNIT_SHA" ] || refuse 'node unit digest differs from NODE_UNIT_SHA'
  case "$COMMAND" in
    checkpoint-transition-evidence)
      I=$S/inputs/$INPUT
      [ -f "$I" ] && [ ! -L "$I" ] && [ "$(stat -c %h "$I")" = 1 ] || refuse "uploaded input $INPUT is missing or not a single-link regular file"
      [ "$(stat -c %s "$I")" -le 65536 ] || refuse "input $INPUT exceeds 64 KiB"
      chown root:root "$I" && chmod 0600 "$I" || refuse "cannot protect $INPUT"
      echo "input_sha256=$(sha256sum < "$I" | cut -c1-64)"
      ARGS="{\"input_file\": \"$I\"}" ;;
    checkpoint-transition-accept) ARGS="{\"preparation\": \"$PREPARATION\", \"evidence_sha256\": \"$EVIDENCE_SHA\"}" ;;
    checkpoint-transition-resume) ARGS="{\"checkpoint\": \"$CHECKPOINT\", \"command_sha256\": \"$COMMAND_SHA\"}" ;;
    ordinary-resume-recovery-deliver) ARGS="{\"operation\": \"$OPERATION\", \"command_sha256\": \"$COMMAND_SHA\"}" ;;
    *) ARGS="{\"phase\": \"$PHASE\", \"operation\": \"$OPERATION\", \"command_sha256\": \"$COMMAND_SHA\"}" ;;
  esac
  { printf '{"version": 1, "node_binary_sha256": "%s", "node_unit_sha256": "%s", "command": "%s", "arguments": %s}\n' \
      "$NODE_SHA" "$NODE_UNIT_SHA" "$COMMAND" "$ARGS" > "$CFG"; } 2>/dev/null || refuse "cannot create $CFG"
  echo "delivery_config_sha256=$(sha256sum < "$CFG" | cut -c1-64)"
  set -- --config "$CFG" --work-dir "$W" --execute-installed-node-delivery
fi
set +C
echo "delivery_started_at=$(date -u +%FT%T.%3NZ)"
t0=$(date +%s%3N)
python3 -I -B "$T" "$@" > "$R/$WORK.$MODE.stdout" 2> "$R/$WORK.$MODE.stderr"
rc=$?
t1=$(date +%s%3N)
# 2 means "refused before anything changed" only when this payload refuses.
[ "$rc" = 2 ] && rc=3
echo "delivery_finished_at=$(date -u +%FT%T.%3NZ)"
echo "delivery_wall_ms=$((t1 - t0))"
echo '== wrapper stderr (last 4 KiB)'
tail -c 4096 "$R/$WORK.$MODE.stderr"
if [ -f "$W/receipt.json" ]; then
  echo '== receipt.json'
  cat "$W/receipt.json"
  python3 -I -B -c '
import json, sys
r = json.load(open(sys.argv[1]))
e = r.get("cli_exit") or {}
code, status = e.get("ExecMainCode"), e.get("ExecMainStatus")
print("receipt_stage=%s" % r.get("stage"))
print("command_exit=%s" % (status if code == "1" else "unknown"))
print("command_result=%s" % e.get("Result", "unknown"))
print("daemon_restored=%s" % str(bool(r.get("daemon_restored"))).lower())' "$W/receipt.json"
fi
for f in output.json error.txt; do
  if [ -f "$W/$f" ]; then
    echo "== $f (sha256 $(sha256sum < "$W/$f" | cut -c1-64), first 64 KiB)"
    head -c 65536 "$W/$f"; echo
  fi
done
pass=$(python3 -I -B -c "$NODE_RECEIPT_PY" "$CFG" "$W" 2>/dev/null) || pass='delivery_pass=false'
echo "$pass"
case "$pass" in *delivery_pass=true*) ;; *) [ "$rc" = 0 ] && rc=4 ;; esac
systemctl show -p ActiveState -p SubState -p MainPID -p InvocationID -p NRestarts -p DropInPaths agents-cloud-node.service agents-cloud-helper.service
echo "tool_exit=$rc"
exit $rc
