. /root/drill/lib.sh; . /root/drill/conn.sh
echo "## step 9 diagnostics $(date -u +%FT%TZ)"
sb user nodes "${connection[@]}" | python3 -c 'import json,sys; n=json.load(sys.stdin)["nodes"][0]; print({k: v for k, v in n.items() if "at" in k or "heartbeat" in k or k in ("state",)})'
/opt/shapebox/bin/shapebox diagnostics --config /etc/shapebox/control-plane.json > "$D/diagnostics-cp.json"; echo cp-diag rc=$?
grep -o '"format": *"[^"]*"' "$D/diagnostics-cp.json"
old_names < "$D/diagnostics-cp.json"
grep -ioE 'agents[-_ ]?cloud[A-Za-z0-9/_-]*' "$D/diagnostics-cp.json" | sort | uniq -c
ls /opt/shapebox-services/releases/*/node-agent
/opt/shapebox-services/releases/*/node-agent diagnostics --config /etc/shapebox-services/node.json > "$D/diagnostics-node.json" 2> "$D/diagnostics-node.err"; echo node-diag rc=$?
head -c 600 "$D/diagnostics-node.err"
grep -o '"format": *"[^"]*"' "$D/diagnostics-node.json"
old_names < "$D/diagnostics-node.json"
grep -ioE 'agents[-_ ]?cloud[A-Za-z0-9/_-]*' "$D/diagnostics-node.json" | sort | uniq -c
wc -c "$D/diagnostics-cp.json" "$D/diagnostics-node.json"
echo "## console tail"
find /var/lib/shapebox-helper/console -type f | head | sed -E 's#/[0-9a-f]{32}#/<id>#g'
find /var/lib/shapebox-helper -xdev -iname '*agents[-_]cloud*'
cat /var/lib/shapebox-helper/console/*/*.log /var/lib/shapebox-helper/console/*/*.log.1 2>/dev/null | old_names
echo "-- raw old-name strings in the console tail (guest side, R9, expected):"
cat /var/lib/shapebox-helper/console/*/*.log /var/lib/shapebox-helper/console/*/*.log.1 2>/dev/null | grep -ioE '<?agents[-_ ]?cloud[A-Za-z0-9/_. -]{0,40}' | sed 's/ *$//' | sort | uniq -c
