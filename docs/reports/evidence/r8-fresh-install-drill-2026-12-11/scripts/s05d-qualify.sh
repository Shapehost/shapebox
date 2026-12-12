. /root/drill/lib.sh; . /root/drill/conn.sh
echo "## step 5 artifact policy $(date -u +%FT%TZ)"
sb user artifact-policy-register "${connection[@]}" --request drill-policy-v1 --spec-stdin < /root/drill/cp/artifact-policy.json > /root/drill/policy.json; echo policy rc=$?
python3 -c 'import json; d=json.load(open("/root/drill/policy.json")); p=d.get("policy", d); print("policy id", p.get("id"), "pool", p.get("pool"))'
for i in $(seq 1 60); do
  line=$(sb user nodes "${connection[@]}" | python3 -c 'import json,sys; n=json.load(sys.stdin)["nodes"][0]; print(n.get("state"), n.get("linux_smoke_current"), n.get("artifact_policy_approved"))')
  echo "$(date -u +%T) $line"
  case "$line" in "Ready True True") break;; esac
  sleep 10
done
echo "## observers"
old_names < "$D/nft-monitor-host.log"
grep -c 'shapebox_probe' "$D/nft-exec.log"
old_names < "$D/nft-exec.log"
sed -E 's/acpn_[0-9a-f]+/acpn_<id>/g; s/ac-[a-z]+-[0-9a-f]+/ac-<ns>-<id>/g' "$D/nft-monitor-host.log" | sort | uniq -c
sed -E 's/^[0-9:]+ //; s/acpn_[0-9a-f]+/acpn_<id>/g' "$D/nft-exec.log" | grep -v Attaching | sort | uniq -c | sort -rn
