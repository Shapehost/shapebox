# M1 live-machine rediscovery, node side: restart helper and node agent units together and observe.
sha256sum /var/lib/agents-cloud/service-agent/identity.json /var/lib/agents-cloud/service-install/complete.json
systemctl show agents-cloud-helper.service agents-cloud-node.service --property=Id,MainPID,KillMode,NRestarts | paste - - - -
ps -eo pid,user,etime,args | grep -E "firecracker|jailer" | grep -v grep | cut -c1-160 || echo no_vmm
date -u +%FT%TZ; systemctl restart agents-cloud-helper.service agents-cloud-node.service; echo "restart_rc=$?"
sleep 25
systemctl show agents-cloud-helper.service agents-cloud-node.service agents-cloud-network.service --property=Id,MainPID,ActiveState,NRestarts,ExecMainStartTimestamp,UnitFileState | grep -v '^$' | paste - - - - - -
python3 -c "import json;print('node_id', json.load(open('/var/lib/agents-cloud/service-agent/identity.json')).get('node_id'))"
sha256sum /var/lib/agents-cloud/service-agent/identity.json /var/lib/agents-cloud/service-install/complete.json
journalctl -u agents-cloud-node.service -u agents-cloud-helper.service --since "-40s" --no-pager -o short-iso | grep -v -e "Got notification message" -e "Heartbeat accepted" | cut -c1-300 | tail -25
ss -tnpH state established "( dport = :18443 )" | sed -E "s/ +/ /g" | cut -c1-200
ps -eo pid,user,etime,args | grep -E "firecracker|jailer" | grep -v grep | cut -c1-160 || echo no_vmm
sysctl -n net.ipv4.ip_forward; ls /var/run/reboot-required 2>&1 | tail -1
