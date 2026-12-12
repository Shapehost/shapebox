. /root/drill/lib.sh; . /root/drill/conn.sh
echo "## step 10 reinstall $(date -u +%FT%TZ)"
echo "-- nodes before"
sb user nodes "${connection[@]}" | python3 -c 'import json,sys; [print(n["id"], n.get("pool"), n.get("state"), "smoke", n.get("linux_smoke_current"), "policy", n.get("artifact_policy_approved")) for n in json.load(sys.stdin)["nodes"]]'
echo "-- inputs left from step 5 (names only)"
ls /etc/shapebox-input; ls -A /var/lib/shapebox/service-agent 2>&1 | head -3
echo "-- new enrollment ticket"
install -d -m 0700 /root/drill-ticket2
sb user enrollment-ticket "${connection[@]}" --pool lab --request enroll-drill-2 --ttl-seconds 600 --output /root/drill-ticket2/ticket > /root/drill/ticket2-meta.json; echo ticket rc=$?
NEW=$(python3 -c 'import json; d=json.load(open("/root/drill/ticket2-meta.json")); t=d.get("ticket", d); print(t["reserved_node_id"])')
echo "new reserved node id $NEW (old $(cat /root/drill/reserved-node-id))"
install -m 0600 /root/drill-ticket2/ticket /etc/shapebox-input/ticket; rm -rf /root/drill-ticket2
python3 - "$NEW" <<'PY'
import json, sys
new = sys.argv[1]
for path, key in (('/etc/shapebox-input/node.json', 'expected_node_id'), ('/etc/shapebox-input/runtime-trust.json', 'node_id')):
    d = json.load(open(path)); d[key] = new
    open(path, 'w').write(json.dumps(d, indent=2) + '\n')
    print(path, key, 'set')
PY
echo "$NEW" > /root/drill/reserved-node-id-2
echo "## service-plan $(date -u +%FT%TZ)"
/opt/shapebox/bin/shapebox node service-plan --config /etc/shapebox-input/services.json --output /root/service-plan-reinstall.json > /root/drill/reinstall-plan.out 2>&1; echo plan rc=$?
grep -ciE 'agents[-_ ]?cloud' /root/service-plan-reinstall.json
python3 -c 'import json; print("plan_sha256", json.load(open("/root/service-plan-reinstall.json"))["plan_sha256"])' 2>&1
echo "## service-apply $(date -u +%FT%TZ)"
/opt/shapebox/bin/shapebox node service-apply --plan /root/service-plan-reinstall.json > /root/drill/reinstall-apply.out 2>&1; echo apply rc=$?
python3 -c 'import json; d=json.load(open("/root/drill/reinstall-apply.out")); print(d["status"], "node", d["node"]["active_state"], d["node"]["unit_file_state"], repr(d["node"]["drop_in_paths"]), "helper", d["helper"]["active_state"], "replayed", d["replayed"])' 2>/dev/null || head -c 1500 /root/drill/reinstall-apply.out
echo
systemctl show -p Id -p ActiveState -p NRestarts shapebox-network.service shapebox-helper.service shapebox-node.service
echo "## wait for the node $(date -u +%FT%TZ)"
for i in $(seq 1 30); do
  line=$(sb user nodes "${connection[@]}" | python3 -c 'import json,sys,os; [print(n.get("state"), n.get("linux_smoke_current"), n.get("artifact_policy_approved")) for n in json.load(sys.stdin)["nodes"] if n["id"] == sys.argv[1]]' "$NEW")
  echo "$(date -u +%T) $line"
  case "$line" in "Ready True True") break;; esac
  sleep 10
done
sb user nodes "${connection[@]}" | python3 -c 'import json,sys; [print(n["id"], n.get("pool"), n.get("state"), "smoke", n.get("linux_smoke_current"), "policy", n.get("artifact_policy_approved"), "maintenance", n.get("maintenance_mode", n.get("maintenance"))) for n in json.load(sys.stdin)["nodes"]]'
journalctl -u shapebox-node.service -b --no-pager -o cat --since "-5min" | grep -iE 'refus|error|fail|recover' | cut -c1-300 | tail -15
journalctl -u shapebox-helper.service -b --no-pager -o cat --since "-5min" | grep -iE 'refus|error|fail|recover|workspace' | cut -c1-300 | tail -15
echo "## retained workspace after the reinstall"
ls -lnR /var/lib/shapebox/workspace | diff /root/workspace-before.txt - | sed -E 's#[0-9a-f]{32}#<id>#g' | head -40; echo diff rc=${PIPESTATUS[1]}
find /var/lib/shapebox/workspace -maxdepth 3 | sed -E 's#[0-9a-f]{32}#<id>#g' | sort | uniq -c
