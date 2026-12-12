. /root/drill/lib.sh; . /root/drill/conn.sh; . /root/drill/ids.sh
echo "## step 8 after reboot $(date -u +%FT%TZ), up $(cut -d. -f1 /proc/uptime) s"
test ! -e /var/run/reboot-required && echo no-reboot-required
systemctl show -p Id -p ActiveState shapebox-control-plane.service shapebox-network.service shapebox-helper.service shapebox-node.service
ls /sys/fs/cgroup/system.slice/shapebox-helper.service/ | grep -v '\.'
ls -l /run/shapebox-helper/helper.sock /run/credentials/shapebox-node.service/
ls /run | grep -i shapebox
sleep 20
sb user nodes "${connection[@]}" | python3 -c 'import json,sys; [print(n["id"], n.get("pool"), n.get("state"), "smoke", n.get("linux_smoke_current"), "policy", n.get("artifact_policy_approved"), "last_heartbeat", n.get("last_heartbeat_at", n.get("heartbeat_at"))) for n in json.load(sys.stdin)["nodes"]]'
sweep rebooted
findmnt -no ID,UUID --target /var/lib/shapebox
python3 -c 'import json,sys; s=json.load(open(sys.argv[1]))["snapshot"]; print(s.get("mount_id"), s.get("filesystem_uuid"))' /root/service-plan.json
cat /proc/sys/kernel/random/boot_id
