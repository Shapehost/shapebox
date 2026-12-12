. /root/drill/conn.sh
echo "## node records before the control-plane removal $(date -u +%FT%TZ)"
sb user nodes "${connection[@]}" | python3 -c 'import json,sys; [print(n["id"], n["state"], n["last_heartbeat"], n.get("readiness_scope")) for n in json.load(sys.stdin)["nodes"]]'
. /root/drill/lib.sh
echo "## stop units again, control-plane removal $(date -u +%FT%TZ)"
systemctl stop shapebox-node.service shapebox-helper.service
systemctl show -p Id -p ActiveState shapebox-network.service shapebox-helper.service shapebox-node.service
systemctl disable --now shapebox-control-plane-backup.timer shapebox-control-plane.service
systemctl stop shapebox-control-plane-backup.service
systemctl show -p Id -p ActiveState -p UnitFileState shapebox-control-plane.service shapebox-control-plane-backup.timer
echo "## step 11 sweep torn-down $(date -u +%FT%TZ)"
sweep torn-down
cat $D/sweep-torn-down/mounts.txt | tr '\n' ' '; echo
ls -d /etc/.shapebox-node-teardown-* /opt/.shapebox-node-teardown-* /var/lib/.shapebox-node-teardown-* /var/lib/shapebox/.shapebox-node-teardown-* 2>/dev/null \
  | xargs -r -I{} find {} -iname '*agents[-_]cloud*'
echo "anchors: $(ls -d /etc/.shapebox-node-teardown-* /opt/.shapebox-node-teardown-* /var/lib/.shapebox-node-teardown-* /var/lib/shapebox/.shapebox-node-teardown-* 2>/dev/null | wc -l)"
echo "-- teardown files with an old name:"
grep -rIilE 'agents[-_ ]?cloud' /var/lib/shapebox/service-teardown /etc/.shapebox-node-teardown-* /opt/.shapebox-node-teardown-* /var/lib/.shapebox-node-teardown-* /var/lib/shapebox/.shapebox-node-teardown-* 2>/dev/null | while read -r f; do echo "$f"; old_names < "$f"; done
echo "## what is left (names)"
ls -d /etc/*shapebox* /opt/*shapebox* /var/lib/*shapebox* /run/*shapebox* /etc/systemd/system/shapebox-* 2>/dev/null
ls -A /var/lib/shapebox
getent passwd shapebox shapebox-cp | cut -d: -f1,3
