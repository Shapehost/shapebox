# M1 live-machine rediscovery, node side: restart the node agent and observe.
# The helper unit has the default KillMode=control-group and every microVM runs
# in its delegated cgroup (internal/hostruntime/cgroup.go), so restarting the
# helper kills any live VMM, and rediscovery of that machine would not be tested.
# The helper is therefore restarted only when no VMM runs. Restarting it with a
# live machine is a separate decision that needs its own review.
sha256sum /var/lib/agents-cloud/service-agent/identity.json /var/lib/agents-cloud/service-install/complete.json
systemctl show agents-cloud-helper.service agents-cloud-node.service --property=Id,MainPID,KillMode,NRestarts | paste - - - -
vmm() { ps -eo pid,user,etime,args | grep -E "firecracker|jailer" | grep -v grep | cut -c1-160 | grep . || echo no_vmm; }
before=$(vmm); printf '%s\n' "$before"
if [ "$before" = no_vmm ]; then units="agents-cloud-helper.service agents-cloud-node.service"; else units="agents-cloud-node.service"; echo "helper_restart=skipped_live_vmm"; fi
date -u +%FT%TZ; systemctl restart $units; echo "restart_rc=$? units=$units"
sleep 25
systemctl show agents-cloud-helper.service agents-cloud-node.service agents-cloud-network.service --property=Id,MainPID,ActiveState,NRestarts,ExecMainStartTimestamp,UnitFileState | grep -v '^$' | paste - - - - - -
python3 -c "import json;print('node_id', json.load(open('/var/lib/agents-cloud/service-agent/identity.json')).get('node_id'))"
sha256sum /var/lib/agents-cloud/service-agent/identity.json /var/lib/agents-cloud/service-install/complete.json
journalctl -u agents-cloud-node.service -u agents-cloud-helper.service --since "-40s" --no-pager -o short-iso | grep -v -e "Got notification message" -e "Heartbeat accepted" | cut -c1-300 | tail -25
ss -tnpH state established "( dport = :18443 )" | sed -E "s/ +/ /g" | cut -c1-200
vmm
sysctl -n net.ipv4.ip_forward; ls /var/run/reboot-required 2>&1 | tail -1
