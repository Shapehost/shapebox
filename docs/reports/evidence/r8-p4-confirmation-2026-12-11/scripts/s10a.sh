. /root/drill/lib.sh; . /root/drill/conn.sh
echo "## step 10 teardown $(date -u +%FT%TZ)"
NODE_ID=$(sb user nodes "${connection[@]}" | python3 -c 'import json,sys; n=json.load(sys.stdin)["nodes"]; assert len(n) == 1, n; print(n[0]["id"])')
echo "$NODE_ID"
sb user node-maintenance-set "${connection[@]}" --node "$NODE_ID" --from active --to cordoned; echo " cordon rc=$?"
systemctl stop shapebox-node.service shapebox-helper.service
systemctl show -p ActiveState shapebox-node.service shapebox-helper.service
echo "## plan 0 (no decision) $(date -u +%FT%TZ)"
/opt/shapebox/bin/shapebox node teardown-plan --install-plan /root/service-plan.json \
  --output /root/teardown-plan-0.json; echo plan0 rc=$?
python3 -c 'import json,sys; p=json.load(open(sys.argv[1])); print(p["kind"], p["host"]["hostname"], p["host"]["machine_id_hash"], p["install"]["plan_sha256"], p["cp"]["enrollment"], p["cp"].get("node_id",""))' /root/teardown-plan-0.json
