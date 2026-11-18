date -u +%FT%TZ; cat /proc/sys/kernel/random/boot_id; ls /var/run/reboot-required 2>&1|tail -1
ps -eo pid,user,args | grep -E "firecracker|jailer" | grep -v grep || echo no_vmm
ls -la /var/lib/agents-cloud/m3-desktop-runtime/workspace/fleet; find /var/lib/agents-cloud/m3-desktop-runtime/workspace/fleet -mindepth 1 | head
ip -br link | grep -v -E '^(lo|enp|eth|docker|virbr|br-)' | head; ip -br link | wc -l
systemctl show agents-cloud-control-plane.service agents-cloud-helper.service agents-cloud-node.service --property=Id,ActiveState,MainPID,NRestarts | paste - - - -
sha256sum /var/lib/agents-cloud/service-agent/identity.json /var/lib/agents-cloud/service-install/complete.json
sysctl -n net.ipv4.ip_forward; ss -ltnH | grep ':18443 '; df -Pk /var/lib/agents-cloud | awk 'NR==2{print "data_free_kib",$4}'
journalctl -u agents-cloud-node.service -u agents-cloud-helper.service --since "2026-11-18 07:34:45" --no-pager -o short-iso | grep -v -e "Heartbeat accepted" -e "Got notification message" | cut -c1-260 | tail -20
