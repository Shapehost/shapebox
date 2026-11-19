# lab02 QGA payload (mutating, irreversible; runbook H.2): run the sealed same-boot
# handoff A -> B once (MODE=run), or its reviewed --recover on the retained run
# (MODE=recover). Prepend:
#   TOOL8=<8 hex>  DAY=<YYYYMMDD of the staging>  TOOL_SHA=<64 hex, starts with TOOL8>
#   CONFIG_SHA=<64 hex handoff_config_sha256 printed by handoff-stage.sh WHAT=seal>
#   WORK=<run name: a lowercase letter, then up to 39 of [a-z0-9-]>
#   MODE=run      with GATE=h6d (the M5-H6(d) go-ahead token)
#   MODE=recover  with GATE=recover (after review; refused by the tool once node
#                 admission may have reopened)
# Output: handoff_started_at, handoff_wall_ms, the helper cgroup inode before and
# after, the tool's receipt, both services' state and executable, and
# target_node_unit_sha256 (the node unit now installed). Exit 0: the tool
# completed (run) or recovered (recover); 2: refused before anything changed; any
# other value: stop, keep the run directory, never resend.
set -u
refuse() { echo "refused: $*"; exit 2; }
H64='^[0-9a-f]{64}$'
[[ ${TOOL8-} =~ ^[0-9a-f]{8}$ ]] || refuse 'TOOL8 must be prepended as 8 lowercase hex digits'
[[ ${DAY-} =~ ^20[0-9]{6}$ ]] || refuse 'DAY must be prepended as YYYYMMDD'
[[ ${TOOL_SHA-} =~ $H64 ]] || refuse 'TOOL_SHA must be prepended as 64 lowercase hex digits'
[ "${TOOL_SHA:0:8}" = "$TOOL8" ] || refuse 'TOOL_SHA must start with TOOL8'
[[ ${CONFIG_SHA-} =~ $H64 ]] || refuse 'CONFIG_SHA must be prepended as 64 lowercase hex digits'
[[ ${WORK-} =~ ^[a-z][a-z0-9-]{0,39}$ ]] || refuse 'WORK must be prepended as a lowercase letter then up to 39 of [a-z0-9-]'
case "${MODE-}" in
  run) [ "${GATE-}" = h6d ] || refuse 'GATE must be prepended as h6d for MODE=run (M5-H6(d) go-ahead token)' ;;
  recover) [ "${GATE-}" = recover ] || refuse 'GATE must be prepended as recover for MODE=recover' ;;
  *) refuse 'MODE must be prepended as run or recover' ;;
esac
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
S=/opt/agents-cloud-lab/m5-handoff-$TOOL8-$DAY
T=$S/checkpoint_transition_handoff.py
CFG=$S/handoff.json
R=$S/runs
W=$R/$WORK
CG=/sys/fs/cgroup/system.slice/agents-cloud-helper.service
for d in "$S" "$R" "$S/target"; do
  [ -d "$d" ] && [ ! -L "$d" ] && [ "$(stat -c '%u:%a' "$d")" = 0:700 ] || refuse "$d is not a root 0700 directory (run handoff-stage.sh)"
done
[ -f "$T" ] && [ ! -L "$T" ] && [ "$(stat -c '%u:%a:%h' "$T")" = 0:400:1 ] || refuse 'handoff tool is not sealed (run handoff-stage.sh WHAT=seal)'
echo "$TOOL_SHA  $T" | sha256sum -c --strict - >/dev/null 2>&1 || refuse 'handoff tool hash differs from TOOL_SHA'
[ -f "$CFG" ] && [ ! -L "$CFG" ] && [ "$(stat -c '%u:%a:%h' "$CFG")" = 0:600:1 ] || refuse 'handoff.json is not the staged root 0600 config'
echo "$CONFIG_SHA  $CFG" | sha256sum -c --strict - >/dev/null 2>&1 || refuse 'handoff.json differs from CONFIG_SHA'
umask 077
set -C
if [ "$MODE" = recover ]; then
  [ -d "$W" ] && [ ! -L "$W" ] && [ -f "$W/handoff.json" ] || refuse "no retained handoff run $WORK"
  { : > "$R/$WORK.recover"; } 2>/dev/null || refuse "recovery of $WORK was already sent; inspect, do not resend"
  set -- --recover --work-dir "$W" --execute-isolated-lab-handoff
else
  shopt -s nullglob
  for p in "$R"/*; do refuse "a handoff run already exists (${p##*/}); never hand off twice"; done
  shopt -u nullglob
  set -- --config "$CFG" --work-dir "$W" --execute-isolated-lab-handoff
fi
set +C
echo "helper_cgroup_inode_before=$(stat -c %i "$CG" 2>/dev/null || echo absent)"
echo "handoff_started_at=$(date -u +%FT%T.%3NZ)"
t0=$(date +%s%3N)
python3 -I -B "$T" "$@" > "$R/$WORK.$MODE.stdout" 2> "$R/$WORK.$MODE.stderr"
rc=$?
t1=$(date +%s%3N)
[ "$rc" = 2 ] && rc=3
echo "handoff_finished_at=$(date -u +%FT%T.%3NZ)"
echo "handoff_wall_ms=$((t1 - t0))"
echo "helper_cgroup_inode_after=$(stat -c %i "$CG" 2>/dev/null || echo absent)"
echo '== tool stderr (last 4 KiB)'
tail -c 4096 "$R/$WORK.$MODE.stderr"
if [ -f "$W/handoff.json" ]; then
  echo '== receipt handoff.json'
  cat "$W/handoff.json"
  python3 -I -B -c '
import json, sys
r = json.load(open(sys.argv[1]))
for k in ("stage", "completed", "rollback_completed", "admission_reopened", "helper_killed",
          "fresh_target_qualification_required", "runtime_acceptance", "no_kvm_process_count"):
    v = r.get(k)
    print("receipt_%s=%s" % (k, json.dumps(v) if not isinstance(v, str) else v))' "$W/handoff.json"
fi
for u in agents-cloud-node.service agents-cloud-helper.service agents-cloud-network.service; do
  echo "== $u"
  systemctl show -p ActiveState -p SubState -p MainPID -p InvocationID -p DropInPaths -p FragmentPath "$u"
  pid=$(systemctl show -p MainPID --value "$u")
  if [ -n "$pid" ] && [ "$pid" != 0 ]; then echo "main_exe=$(readlink "/proc/$pid/exe")"; fi
done
echo "node_unit_sha256=$(sha256sum < /etc/systemd/system/agents-cloud-node.service | cut -c1-64)"
echo "helper_unit_sha256=$(sha256sum < /etc/systemd/system/agents-cloud-helper.service | cut -c1-64)"
echo "tool_exit=$rc"
exit $rc
