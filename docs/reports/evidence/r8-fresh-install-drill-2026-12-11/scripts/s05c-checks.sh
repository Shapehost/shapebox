. /root/drill/lib.sh; . /root/drill/conn.sh
echo "## step 5 checks $(date -u +%FT%TZ)"
systemctl show -p Description -p ActiveState -p UnitFileState shapebox-network.service shapebox-helper.service shapebox-node.service
systemctl show -p ControlGroup shapebox-helper.service
ls /sys/fs/cgroup/system.slice/shapebox-helper.service/ | grep -v '\.'
ls -l /run/shapebox-helper/helper.sock
ls /run/credentials/shapebox-node.service/
ls -ld /var/lib/shapebox-node; ls -A /var/lib/shapebox-node | wc -l
systemctl show -p BindPaths -p User -p RestrictSUIDSGID -p NRestarts shapebox-node.service
ps -o user= -o group= -p "$(systemctl show -p MainPID --value shapebox-node.service)"
ls -d /etc/systemd/system/shapebox-node.service.d 2>&1
ls -d /etc/systemd/system/shapebox-*.service.d 2>&1
journalctl -u shapebox-node.service -b --no-pager -o cat | grep -ci 'function not implemented'
echo "## nodes"
sb user nodes "${connection[@]}" | python3 -c 'import json,sys; [print(n["id"], n.get("pool"), n.get("state"), "smoke", n.get("linux_smoke_current"), "policy", n.get("artifact_policy_approved")) for n in json.load(sys.stdin)["nodes"]]'
cat /root/drill/reserved-node-id
