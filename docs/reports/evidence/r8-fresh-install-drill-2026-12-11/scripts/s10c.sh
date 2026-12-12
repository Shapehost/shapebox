. /root/drill/lib.sh
echo "## step 10 extra: apply --check on the not-applicable plan (read-only) $(date -u +%FT%TZ)"
SHA=$(sha256sum /root/teardown-plan.json | cut -d' ' -f1); echo "file sha $SHA"
PSHA=$(python3 -c 'import json; print(json.load(open("/root/teardown-plan.json")).get("plan_sha256",""))'); echo "plan_sha256 field: ${PSHA:-<none>}"
/opt/shapebox/bin/shapebox node teardown-apply --check --plan /root/teardown-plan.json --plan-sha256 7903a0453a319775864e5e2a88de5440935e09dbd890abd15610c228aa89f426 --confirm shapebox-drill-02 --install-plan /root/service-plan.json --decision /root/teardown-decision.json; echo check rc=$?
ls -d /var/lib/shapebox/service-teardown /etc/.shapebox-node-teardown-* 2>&1
echo "## control-plane removal $(date -u +%FT%TZ)"
systemctl disable --now shapebox-control-plane-backup.timer shapebox-control-plane.service
systemctl stop shapebox-control-plane-backup.service
systemctl show -p Id -p ActiveState -p UnitFileState shapebox-control-plane.service shapebox-control-plane-backup.timer
echo "## step 11 sweep torn-down $(date -u +%FT%TZ)"
systemctl show -p Id -p ActiveState shapebox-network.service shapebox-helper.service shapebox-node.service
sweep torn-down
ls -d /etc/.shapebox-node-teardown-* /opt/.shapebox-node-teardown-* /var/lib/.shapebox-node-teardown-* /var/lib/shapebox/.shapebox-node-teardown-* 2>/dev/null \
  | xargs -r -I{} find {} -iname '*agents[-_]cloud*'
echo "anchors: $(ls -d /etc/.shapebox-node-teardown-* /opt/.shapebox-node-teardown-* /var/lib/.shapebox-node-teardown-* /var/lib/shapebox/.shapebox-node-teardown-* 2>/dev/null | wc -l)"
echo "## what is left (names)"
ls -d /etc/*shapebox* /opt/*shapebox* /var/lib/*shapebox* /run/*shapebox* /etc/systemd/system/shapebox-* 2>/dev/null
ls -A /var/lib/shapebox
getent passwd shapebox shapebox-cp | cut -d: -f1,3
sudo -u postgres psql -XAtc "select rolname from pg_roles where rolname like 'shapebox%' order by 1" | tr '\n' ' '; echo
