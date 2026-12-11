. /root/drill/conn.sh
echo "## node records after the reinstall $(date -u +%FT%TZ)"
sb user nodes "${connection[@]}" | python3 -c 'import json,sys; [print({k: v for k, v in n.items() if k in ("id","state","maintenance_mode","mode","last_heartbeat","linux_smoke_current","artifact_policy_approved","certificate_expires_at")}) for n in json.load(sys.stdin)["nodes"]]'
sb user nodes "${connection[@]}" | python3 -c 'import json,sys; print(sorted(json.load(sys.stdin)["nodes"][0].keys()))'
sb user 2>&1 | grep -iE 'ticket|node' | head
