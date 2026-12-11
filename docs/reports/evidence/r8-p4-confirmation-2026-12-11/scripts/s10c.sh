. /root/drill/lib.sh
echo "## step 10 check, apply, verify $(date -u +%FT%TZ)"
PSHA=$(python3 -c 'import json; print(json.load(open("/root/drill/teardown-plan.out"))["plan_sha256"])'); echo "plan_sha256 $PSHA"
H=$(hostname)
/opt/shapebox/bin/shapebox node teardown-apply --check \
  --plan /root/teardown-plan.json --plan-sha256 "$PSHA" --confirm "$H" \
  --install-plan /root/service-plan.json --decision /root/teardown-decision.json; echo check rc=$?
echo "## apply $(date -u +%FT%TZ)"
/opt/shapebox/bin/shapebox node teardown-apply \
  --plan /root/teardown-plan.json --plan-sha256 "$PSHA" --confirm "$H" \
  --install-plan /root/service-plan.json --decision /root/teardown-decision.json; echo apply rc=$?
echo "## verify $(date -u +%FT%TZ)"
/opt/shapebox/bin/shapebox node teardown-verify \
  --receipt /var/lib/shapebox/service-teardown/$PSHA/receipt.json; echo verify rc=$?
echo "## anchors"
ls -d /etc/.shapebox-node-teardown-* /opt/.shapebox-node-teardown-* /var/lib/.shapebox-node-teardown-* /var/lib/shapebox/.shapebox-node-teardown-*
for a in /etc/.shapebox-node-teardown-* /opt/.shapebox-node-teardown-* /var/lib/.shapebox-node-teardown-* /var/lib/shapebox/.shapebox-node-teardown-*; do echo "$a: $(ls -A $a | tr '\n' ' ')"; done
cat /etc/.shapebox-node-teardown-*/.owner.json; echo
grep -o '"kind": *"[^"]*"' /var/lib/shapebox/service-teardown/*/receipt.json
python3 -c 'import json,sys,collections; r=json.load(open(sys.argv[1])); print("receipt steps:", dict(collections.Counter(s.get("kind", s.get("action","?")) for s in r.get("steps", []))))' /var/lib/shapebox/service-teardown/$PSHA/receipt.json 2>&1 | head -3
echo "## units and paths"
systemctl list-unit-files --no-legend --no-pager | grep -E 'shapebox-(node|helper|network)'
ls -d /etc/shapebox-services /opt/shapebox-services /var/lib/shapebox-node /run/shapebox-helper 2>&1
getent passwd shapebox
echo "## workspace unchanged (diff must be empty)"
ls -lnR /var/lib/shapebox/workspace | diff /root/workspace-before.txt -; echo diff rc=$?
ls -A /var/lib/shapebox
ls -d /var/lib/shapebox/service-install 2>&1
