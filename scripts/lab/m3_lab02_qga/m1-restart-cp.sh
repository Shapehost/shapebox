# M1 live-machine rediscovery, control-plane side: restart only the CP unit and observe.
python3 -c "import json;print('node_id', json.load(open('/var/lib/agents-cloud/service-agent/identity.json')).get('node_id'))" 2>&1 | head -1
sha256sum /var/lib/agents-cloud/service-agent/identity.json /var/lib/agents-cloud/service-install/complete.json
ps -eo pid,user,etime,args | grep -E "firecracker|jailer" | grep -v grep | cut -c1-160 || echo no_vmm
date -u +%FT%TZ; systemctl restart agents-cloud-control-plane.service; echo "restart_rc=$?"
for i in $(seq 1 30); do curl -sS --cacert /etc/agents-cloud/server-ca.pem -o /dev/null -w '%{http_code}' https://127.0.0.1:18443/healthz 2>/dev/null | grep -q 200 && break; sleep 1; done; echo "health_after_s=$i"
systemctl show agents-cloud-control-plane.service --property=MainPID,ActiveState,NRestarts,ExecMainStartTimestamp | paste - - - -
sleep 20; journalctl -u agents-cloud-node.service --since "-60s" --no-pager -o cat | grep -v "Heartbeat accepted" | tail -8
ss -tnpH state established "( dport = :18443 )" | sed -E "s/ +/ /g" | cut -c1-200
ps -eo pid,user,etime,args | grep -E "firecracker|jailer" | grep -v grep | cut -c1-160 || echo no_vmm
