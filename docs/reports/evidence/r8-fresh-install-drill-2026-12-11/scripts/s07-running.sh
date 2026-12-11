. /root/drill/lib.sh; . /root/drill/conn.sh; . /root/drill/ids.sh
echo "## step 7 sweep running $(date -u +%FT%TZ)"
sweep running
cat $D/sweep-running/mounts.txt | tr '\n' ' '; echo
echo "## content checks"
grep -rIiHE 'agents[-_ ]?cloud' /etc/systemd/system /etc/sysusers.d /usr/lib/sysusers.d \
  /etc/shapebox /etc/shapebox-services /etc/shapebox-input 2>/dev/null | old_names
echo "-- systemctl cat:"
systemctl cat shapebox-control-plane.service shapebox-control-plane-backup.service \
  shapebox-control-plane-backup.timer shapebox-network.service shapebox-helper.service \
  shapebox-node.service | grep -iE 'agents[-_ ]?cloud'
echo "-- data dir json/service files with an old name:"
find /var/lib/shapebox -xdev -type f \( -name '*.json' -o -name '*.service' \) -size -1024k \
  -exec grep -IilE 'agents[-_ ]?cloud' {} + | tee /root/drill/running-content-files.txt
while read -r f; do echo "old_names < $f:"; old_names < "$f"; done < /root/drill/running-content-files.txt
echo "## netns content"
for ns in $(ip netns list | awk '{print $1}'); do ip netns exec "$ns" ip -br link | sed -E "s/[0-9a-f]{2}(:[0-9a-f]{2}){5}/<mac>/g; s/^/$ns: /"; ip netns exec "$ns" nft list tables | sed "s/^/$ns: /"; done
echo "## console tail while the machine exists"
find /var/lib/shapebox-helper/console -type f | sed -E 's#/[0-9a-f]{32}#/<id>#g'
echo "## stop observers"
kill "$(cat "$D/nft-monitor.pid")" "$(cat "$D/nft-exec.pid")"; sleep 1
old_names < "$D/nft-monitor-host.log"
old_names < "$D/nft-exec.log"
grep -c 'shapebox_probe' "$D/nft-exec.log"
echo "## stop $(date -u +%FT%TZ)"
sb user stop "${connection[@]}" --project "$PROJECT_ID" --machine "$MACHINE_ID" --request stop-first-machine > /root/drill/stop.json; echo "stop rc=$?"
python3 -c 'import json; d=json.load(open("/root/drill/stop.json")); print("top-level keys", sorted(d)); print("stop.operation_id", d["stop"]["operation_id"])'
STOP_OP=$(python3 -c 'import json; print(json.load(open("/root/drill/stop.json"))["stop"]["operation_id"])')
sb user watch "${connection[@]}" --project "$PROJECT_ID" --operation "$STOP_OP" --timeout 5m > /root/drill/stop-watch.json; echo "watch rc=$?"
python3 -c 'import json,sys; d=json.loads(open("/root/drill/stop-watch.json").read().strip().split("\n{")[-1] if False else open("/root/drill/stop-watch.json").read()); print("stop status", d.get("Status"))' 2>/dev/null || tail -c 200 /root/drill/stop-watch.json
echo "## delete $(date -u +%FT%TZ)"
sb user delete "${connection[@]}" --project "$PROJECT_ID" --machine "$MACHINE_ID" --request delete-first-machine > /root/drill/delete.json; echo "delete rc=$?"
python3 -c 'import json; d=json.load(open("/root/drill/delete.json")); print("top-level keys", sorted(d)); print("deletion.operation_id", d["deletion"]["operation_id"])'
DEL_OP=$(python3 -c 'import json; print(json.load(open("/root/drill/delete.json"))["deletion"]["operation_id"])')
sb user watch "${connection[@]}" --project "$PROJECT_ID" --operation "$DEL_OP" --timeout 5m > /root/drill/delete-watch.json; echo "watch rc=$?"
python3 -c 'import json; print("delete status", json.load(open("/root/drill/delete-watch.json")).get("Status"))' 2>/dev/null || tail -c 200 /root/drill/delete-watch.json
sb user machines "${connection[@]}" --project "$PROJECT_ID" | python3 -c 'import json,sys; [print("machine", m["id"], "desired", m.get("desired_state"), "observed", m.get("observed_state")) for m in json.load(sys.stdin)["machines"]]'
echo "## host objects after delete $(date -u +%FT%TZ)"
ip netns list
ip -d link show | grep -c 'alias shapebox:'
find /sys/fs/cgroup/system.slice/shapebox-helper.service/persistent -mindepth 1 -maxdepth 1 -type d
