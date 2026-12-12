set -u
. /root/drill/lib.sh; . /root/drill/conn.sh
echo "## pass E: minimal enrolled install $(date -u +%FT%TZ)"
test ! -e /var/run/reboot-required && echo no-reboot-required
groupadd --gid 61002 shapebox
useradd --uid 61002 --gid 61002 --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin shapebox 2>/dev/null
getent passwd shapebox
findmnt -no SOURCE,FSTYPE,TARGET --target /var/lib/shapebox
install -d -m 0700 /root/drill-ticket
sb user enrollment-ticket "${connection[@]}" --pool lab --request enroll-drill-e --ttl-seconds 600 --output /root/drill-ticket/ticket > /root/drill/ticket-meta.json; echo ticket rc=$?
python3 -c 'import json; d=json.load(open("/root/drill/ticket-meta.json")); t=d.get("ticket", d); print({k: t.get(k) for k in ("id","pool","reserved_node_id","expires_at")})'
umask 077
install -d -m 0755 /opt/shapebox-input
install -m 0755 /root/release/bin/node-agent /opt/shapebox-input/node-agent
export NA=$(sha256sum /opt/shapebox-input/node-agent | cut -d' ' -f1)
install -d -m 0700 /etc/shapebox-input
install -m 0644 /etc/shapebox/server-ca.pem /etc/shapebox-input/server-ca.pem
install -m 0644 /etc/shapebox/node-ca.pem /etc/shapebox-input/node-ca.pem
mv /root/drill-ticket/ticket /etc/shapebox-input/ticket; chmod 0600 /etc/shapebox-input/ticket
python3 - <<'PY'
import json, os
def w(path, obj):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as f: f.write(json.dumps(obj, indent=2) + '\n')
inp = '/etc/shapebox-input'
w(inp + '/node.json', {'server_url': 'https://127.0.0.1:18443', 'server_ca_file': inp + '/server-ca.pem', 'node_ca_file': inp + '/node-ca.pem',
   'ticket_file': inp + '/ticket', 'state_directory': '/var/lib/shapebox/service-agent'})
installer = {'enable_service': True, 'data_dir': '/var/lib/shapebox',
             'artifacts': [{'kind': 'node-agent', 'path': '/opt/shapebox-input/node-agent', 'sha256': os.environ['NA']}],
             'min_memory_bytes': 1 << 30, 'min_disk_bytes': 4 << 30, 'node_config_file': inp + '/node.json'}
w(inp + '/preflight.json', installer)
w(inp + '/services.json', {'installer': installer, 'helper_preflight_file': inp + '/preflight.json'})
PY
cat /etc/shapebox-input/services.json | python3 -c 'import json,sys; d=json.load(sys.stdin); print("services keys", sorted(d), "installer.enable_service", d["installer"]["enable_service"])'
echo "## plan $(date -u +%FT%TZ)"
/opt/shapebox/bin/shapebox node service-plan --config /etc/shapebox-input/services.json --output /root/service-plan.json > /root/drill/plan.out 2>&1; echo plan rc=$?
grep -ciE 'agents[-_ ]?cloud' /root/service-plan.json
python3 -c 'import json,sys; s=json.load(open(sys.argv[1])); print(bool(s["snapshot"].get("boot_id")), bool(s["snapshot"].get("filesystem_uuid")), "plan_sha256", s["plan_sha256"])' /root/service-plan.json
echo "## apply $(date -u +%FT%TZ)"
/opt/shapebox/bin/shapebox node service-apply --plan /root/service-plan.json > /root/drill/apply.out 2>&1; echo apply rc=$?
python3 -c 'import json; d=json.load(open("/root/drill/apply.out")); print(d["status"], "node", d["node"]["active_state"], d["node"]["drop_in_paths"] or "no-dropins", "helper", d["helper"]["active_state"], "replayed", d["replayed"])' 2>&1 || cat /root/drill/apply.out
systemctl show -p Id -p ActiveState -p UnitFileState -p NRestarts -p RestrictSUIDSGID shapebox-helper.service shapebox-node.service
systemctl show -p LoadState shapebox-network.service
ls -d /var/lib/shapebox/workspace 2>&1
for i in $(seq 1 30); do
  st=$(sb user nodes "${connection[@]}" | python3 -c 'import json,sys; n=json.load(sys.stdin)["nodes"]; print(" ".join(x["id"]+":"+x["state"] for x in n) or "none")')
  echo "$(date -u +%T) $st"; case "$st" in none) sleep 5;; *) break;; esac
done
sb user nodes "${connection[@]}" | python3 -c 'import json,sys; n=json.load(sys.stdin)["nodes"][0]; print({k: n.get(k) for k in ("id","pool","state","last_heartbeat","linux_smoke_current","artifact_policy_approved")})'
