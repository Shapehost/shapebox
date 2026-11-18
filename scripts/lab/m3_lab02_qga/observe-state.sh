date -u +%FT%TZ; cat /proc/sys/kernel/random/boot_id; ls /var/run/reboot-required 2>&1|tail -1
systemctl show agents-cloud-control-plane.service agents-cloud-helper.service agents-cloud-node.service agents-cloud-network.service --property=Id,ActiveState,SubState,UnitFileState,MainPID,NRestarts,ExecMainStartTimestamp | grep -v '^$' | paste - - - - - - -
python3 -c "import json;print('node_id', json.load(open('/var/lib/agents-cloud/service-agent/identity.json')).get('node_id'))"
sha256sum /var/lib/agents-cloud/service-agent/identity.json /var/lib/agents-cloud/service-install/complete.json
ls /var/lib/agents-cloud/m3-desktop-runtime/workspace/fleet | wc -l
ss -ltnH | grep -E ':18443 '; sysctl -n net.ipv4.ip_forward; df -Pk /var/lib/agents-cloud | awk 'NR==2{print "data_free_kib",$4}'; grep MemAvailable /proc/meminfo
ss -tnH state established '( sport = :22 )' | wc -l
ps -eo pid,user,args | grep firecracker | grep -v grep || echo no_vmm
journalctl -u agents-cloud-node.service --since "-10min" --no-pager -o cat | grep -v "Heartbeat accepted" | tail -5
