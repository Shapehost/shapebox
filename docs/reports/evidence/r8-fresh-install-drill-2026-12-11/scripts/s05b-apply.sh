set -u
. /root/drill/lib.sh; . /root/drill/conn.sh
echo "## step 5 observers $(date -u +%FT%TZ)"
ls -A /root/drill-ticket
nohup setsid sh -c 'echo $$ > /root/drill/nft-monitor.pid; exec nft monitor tables' \
  > "$D/nft-monitor-host.log" 2>&1 < /dev/null &
cat > "$D/nft-exec.bt" <<'BT'
tracepoint:syscalls:sys_enter_execve /str(args->filename) == "/usr/sbin/nft"/ { time("%H:%M:%S "); join(args->argv); }
BT
nohup setsid sh -c 'echo $$ > /root/drill/nft-exec.pid; exec bpftrace /root/drill/nft-exec.bt' \
  > "$D/nft-exec.log" 2>&1 < /dev/null &
sleep 5; ps -o pid=,args= -p "$(cat "$D/nft-monitor.pid")" -p "$(cat "$D/nft-exec.pid")"
head -1 "$D/nft-exec.log"
echo "## preflight"
/opt/shapebox/bin/shapebox node install --preflight --config /etc/shapebox-input/preflight.json | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("status"), [f for f in d.get("findings",[]) if f.get("blocking")])' 
echo "## service-plan $(date -u +%FT%TZ)"
/opt/shapebox/bin/shapebox node service-plan --config /etc/shapebox-input/services.json \
  --output /root/service-plan.json; echo plan rc=$?
grep -ciE 'agents[-_ ]?cloud' /root/service-plan.json
python3 -c 'import json,sys; s=json.load(open(sys.argv[1]))["snapshot"]; print(bool(s.get("boot_id")), bool(s.get("filesystem_uuid")))' /root/service-plan.json
echo "## service-apply $(date -u +%FT%TZ)"
/opt/shapebox/bin/shapebox node service-apply --plan /root/service-plan.json > /root/drill/service-apply.out 2>&1; echo apply rc=$?
cut -c1-1500 /root/drill/service-apply.out
echo "## $(date -u +%FT%TZ)"
