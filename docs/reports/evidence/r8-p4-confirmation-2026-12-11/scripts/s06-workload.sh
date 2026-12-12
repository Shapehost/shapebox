. /root/drill/lib.sh; . /root/drill/conn.sh
echo "## step 6 workload $(date -u +%FT%TZ)"
NODE_ID=$(cat /root/drill/reserved-node-id)
PROJECT_ID=$(sb user projects "${connection[@]}" | python3 -c 'import json,sys; print(json.load(sys.stdin)["projects"][0]["id"])')
echo "project $PROJECT_ID node $NODE_ID"
sb user node-capacity-set "${connection[@]}" --node "$NODE_ID" --request drill-node-budget-v1 --spec-stdin < /root/drill/cp/node-capacity.json; echo " capacity rc=$?"
sb user project-quota-set "${connection[@]}" --project "$PROJECT_ID" --request drill-project-budget-v1 --spec-stdin < /root/drill/cp/project-quota.json; echo " quota rc=$?"
POLICY_ID=$(python3 -c 'import json; d=json.load(open("/root/drill/policy.json")); print(d.get("policy", d)["id"])')
python3 -c 'import json,sys; t=json.load(open("/root/drill/cp/template-base.json")); t["artifact_policy_id"]=sys.argv[1]; print(json.dumps(t))' "$POLICY_ID" > /root/drill/cp/template.json
sb user template-register "${connection[@]}" --request drill-template-v1 --spec-stdin < /root/drill/cp/template.json > /root/drill/template.json; echo "template rc=$?"
TEMPLATE_ID=$(python3 -c 'import json; d=json.load(open("/root/drill/template.json")); print(d["template"]["id"])')
python3 -c 'import json; t=json.load(open("/root/drill/template.json"))["template"]; print("template", t["id"], t["spec"]["name"] if "spec" in t else t.get("name"), t["spec"].get("network_mode") if "spec" in t else "")'
sb user templates "${connection[@]}" --project "$PROJECT_ID" | python3 -c 'import json,sys; [print("listed", t.get("id"), t.get("available", t.get("status"))) for t in json.load(sys.stdin)["templates"]]'
sb user create "${connection[@]}" --project "$PROJECT_ID" --template "$TEMPLATE_ID" --request first-machine > /root/drill/create.json; echo "create rc=$?"
python3 -c 'import json; m=json.load(open("/root/drill/create.json"))["machine"]; print("machine", m["id"], "desired", m["desired_state"], "op", m["current_operation_id"])'
MACHINE_ID=$(python3 -c 'import json; print(json.load(open("/root/drill/create.json"))["machine"]["id"])')
OP=$(python3 -c 'import json; print(json.load(open("/root/drill/create.json"))["machine"]["current_operation_id"])')
printf 'PROJECT_ID=%s\nMACHINE_ID=%s\nTEMPLATE_ID=%s\nCREATE_OP=%s\nNODE_ID=%s\n' "$PROJECT_ID" "$MACHINE_ID" "$TEMPLATE_ID" "$OP" "$NODE_ID" > /root/drill/ids.sh
sb user watch "${connection[@]}" --project "$PROJECT_ID" --operation "$OP" --timeout 5m > /root/drill/create-watch.json; echo "watch rc=$?"
tail -c 600 /root/drill/create-watch.json; echo
sb user machines "${connection[@]}" --project "$PROJECT_ID" | python3 -c 'import json,sys; [print("machine", m["id"], "desired", m.get("desired_state"), "observed", m.get("observed_state"), "generation", m.get("generation")) for m in json.load(sys.stdin)["machines"]]'
echo "## host objects while running $(date -u +%FT%TZ)"
ip -d link show | grep -B4 'alias shapebox:' | sed -E 's/link\/ether [0-9a-f:]+/link\/ether <mac>/; s/brd [0-9a-f:]+/brd <mac>/'
ls -l /run/shapebox-helper-network.lock /run/shapebox-fleet-identity.lock
ip netns list
find /sys/fs/cgroup/system.slice/shapebox-helper.service/persistent -mindepth 1 -maxdepth 1 -type d
ps -eo user,cgroup:90,comm | grep -E 'firecracker' | grep -v grep
