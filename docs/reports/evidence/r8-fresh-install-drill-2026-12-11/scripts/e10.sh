. /root/drill/lib.sh; . /root/drill/conn.sh
echo "## pass E sweep installed $(date -u +%FT%TZ)"
sweep installed-e
echo "## pass E teardown $(date -u +%FT%TZ)"
NODE_ID=$(sb user nodes "${connection[@]}" | python3 -c 'import json,sys; n=json.load(sys.stdin)["nodes"]; assert len(n) == 1, n; print(n[0]["id"])')
echo "$NODE_ID"
sb user node-maintenance-set "${connection[@]}" --node "$NODE_ID" --from active --to cordoned; echo " cordon rc=$?"
systemctl stop shapebox-node.service shapebox-helper.service
systemctl show -p ActiveState shapebox-node.service shapebox-helper.service
/opt/shapebox/bin/shapebox node teardown-plan --install-plan /root/service-plan.json --output /root/teardown-plan-0.json; echo plan0 rc=$?
python3 -c 'import json,sys; p=json.load(open(sys.argv[1])); print(p["kind"], p["host"]["hostname"], "<machine_id_hash>", p["install"]["plan_sha256"], p["cp"]["enrollment"], p["cp"].get("node_id",""))' /root/teardown-plan-0.json
python3 - <<'PY'
import json, os
p = json.load(open('/root/teardown-plan-0.json'))
d = {"version": 1, "kind": "shapebox-node-teardown-decision", "use": "lab_drill",
     "hostname": p["host"]["hostname"], "machine_id_hash": p["host"]["machine_id_hash"],
     "install_plan_sha256": p["install"]["plan_sha256"], "enrollment": "enrolled", "node_id": p["cp"]["node_id"],
     "workload_teardown": "typed_teardown_completed",
     "reason": "R8 fresh install drill, pass E", "decided_by": "r8-drill-2 test agent", "reference": "R8 drill 2026-12-11"}
fd = os.open('/root/teardown-decision.json', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, 'w') as f: json.dump(d, f, indent=1); f.write('\n')
PY
echo "## plan with decision $(date -u +%FT%TZ)"
/opt/shapebox/bin/shapebox node teardown-plan --install-plan /root/service-plan.json --decision /root/teardown-decision.json --output /root/teardown-plan.json > /root/drill/tplan.out; echo plan rc=$?
cat /root/drill/tplan.out
python3 -c 'import json,sys; p=json.load(open(sys.argv[1])); print(p["kind"], p["applicable"], p["cp"]["binding"]); [print(u["object"], u["reason"]) for u in p["unattributed"] or []]; print("retained:", [r["object"] for r in p.get("retained") or []])' /root/teardown-plan.json
PSHA=$(python3 -c 'import json; print(json.load(open("/root/drill/tplan.out"))["plan_sha256"])')
echo "## check $(date -u +%FT%TZ)"
/opt/shapebox/bin/shapebox node teardown-apply --check --plan /root/teardown-plan.json --plan-sha256 "$PSHA" --confirm shapebox-drill-03 --install-plan /root/service-plan.json --decision /root/teardown-decision.json; echo check rc=$?
echo "## apply $(date -u +%FT%TZ)"
/opt/shapebox/bin/shapebox node teardown-apply --plan /root/teardown-plan.json --plan-sha256 "$PSHA" --confirm shapebox-drill-03 --install-plan /root/service-plan.json --decision /root/teardown-decision.json; echo apply rc=$?
echo "## verify $(date -u +%FT%TZ)"
/opt/shapebox/bin/shapebox node teardown-verify --receipt /var/lib/shapebox/service-teardown/$PSHA/receipt.json; echo verify rc=$?
echo "## anchors"
ls -d /etc/.shapebox-node-teardown-* /opt/.shapebox-node-teardown-* /var/lib/.shapebox-node-teardown-* /var/lib/shapebox/.shapebox-node-teardown-*
for a in /etc/.shapebox-node-teardown-* /opt/.shapebox-node-teardown-* /var/lib/.shapebox-node-teardown-* /var/lib/shapebox/.shapebox-node-teardown-*; do echo "$a: $(ls -A $a | tr '\n' ' ')"; done
cat /etc/.shapebox-node-teardown-*/.owner.json; echo
grep -o '"kind": *"[^"]*"' /var/lib/shapebox/service-teardown/*/receipt.json
systemctl list-unit-files --no-legend --no-pager | grep -E 'shapebox-(node|helper|network)'
ls -d /etc/shapebox-services /opt/shapebox-services /var/lib/shapebox-node /run/shapebox-helper 2>&1
getent passwd shapebox
sb user nodes "${connection[@]}" | python3 -c 'import json,sys; [print(n["id"], n.get("state"), n.get("maintenance_mode", n.get("mode"))) for n in json.load(sys.stdin)["nodes"]]'
echo "## control-plane removal"
systemctl disable --now shapebox-control-plane.service 2>&1 | grep -v Removed
systemctl show -p ActiveState -p UnitFileState shapebox-control-plane.service
echo "## sweep torn-down-e $(date -u +%FT%TZ)"
sweep torn-down-e
ls -d /etc/.shapebox-node-teardown-* /opt/.shapebox-node-teardown-* /var/lib/.shapebox-node-teardown-* /var/lib/shapebox/.shapebox-node-teardown-* 2>/dev/null | xargs -r -I{} find {} -iname '*agents[-_]cloud*'
grep -rIilE 'agents[-_ ]?cloud' /var/lib/shapebox/service-teardown /etc/.shapebox-node-teardown-* /opt/.shapebox-node-teardown-* /var/lib/.shapebox-node-teardown-* /var/lib/shapebox/.shapebox-node-teardown-* 2>/dev/null
echo end
