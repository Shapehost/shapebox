set -u
. /root/drill/lib.sh; . /root/drill/conn.sh
echo "## step 5 node inputs $(date -u +%FT%TZ)"
test ! -e /var/run/reboot-required && echo no-reboot-required
groupadd --gid 61002 shapebox
useradd --uid 61002 --gid 61002 --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin shapebox
getent passwd shapebox
id shapebox
findmnt -no SOURCE,FSTYPE,TARGET --target /var/lib/shapebox
echo "## enrollment ticket"
install -d -m 0700 /root/drill-ticket
sb user enrollment-ticket "${connection[@]}" --pool lab --request enroll-drill-1 --ttl-seconds 600 --output /root/drill-ticket/ticket > /root/drill/ticket-meta.json; echo ticket rc=$?
python3 -c 'import json; d=json.load(open("/root/drill/ticket-meta.json")); t=d.get("ticket", d); print({k: t.get(k) for k in ("id","pool","reserved_node_id","expires_at")})'
RESERVED=$(python3 -c 'import json; d=json.load(open("/root/drill/ticket-meta.json")); t=d.get("ticket", d); print(t["reserved_node_id"])')
stat -c '%U %a %s-bytes' /root/drill-ticket/ticket | sed 's/[0-9]*-bytes/N bytes/'
umask 077
install -d -m 0755 /opt/shapebox-input
install -m 0755 /root/release/bin/node-agent /opt/shapebox-input/node-agent
NA=$(sha256sum /opt/shapebox-input/node-agent | cut -d' ' -f1)
install -d -m 0700 /var/lib/shapebox/workspace
install -d -m 0700 /etc/shapebox-input
install -m 0644 /etc/shapebox/server-ca.pem /etc/shapebox-input/server-ca.pem
install -m 0644 /etc/shapebox/node-ca.pem /etc/shapebox-input/node-ca.pem
mv /root/drill-ticket/ticket /etc/shapebox-input/ticket; chmod 0600 /etc/shapebox-input/ticket; rmdir /root/drill-ticket
PUB=$(python3 -c 'import json; print(json.load(open("/root/drill/execution-key.json"))["public_key"])')
I=/var/lib/shapebox/drill-inputs
sha() { sha256sum "$1" | cut -d' ' -f1; }
export RESERVED NA PUB I FC=$(sha $I/firecracker) JL=$(sha $I/jailer) KN=$(sha $I/vmlinux) RF=$(sha $I/linux-root.ext4) DD=$(sha $I/linux-data.ext4)
python3 - <<'PY'
import json, hashlib, os
E = os.environ
def w(path, obj):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as f:
        f.write(json.dumps(obj, indent=2) + '\n')
shape = dict(version=1, vcpus=1, memory_mib=512, overhead_mib=512, disk_mib=3072, snapshot_mib=512, pids_max=64)
shape_sha = hashlib.sha256(json.dumps(shape, separators=(',', ':')).encode()).hexdigest()
inp = '/etc/shapebox-input'
node = {'server_url': 'https://127.0.0.1:18443', 'server_ca_file': inp + '/server-ca.pem', 'node_ca_file': inp + '/node-ca.pem',
        'ticket_file': inp + '/ticket', 'state_directory': '/var/lib/shapebox/service-agent',
        'expected_node_id': E['RESERVED'], 'helper_socket': '/run/shapebox-helper/helper.sock', 'auto_qualification': True,
        'runtime_reconciliation': True, 'lifecycle_reconciliation': True, 'exec_reconciliation': True,
        'file_reconciliation': True, 'terminal_relay': True, 'desktop_relay': True, 'file_stream_relay': True,
        'relay_project_percent': 50}
installer = {'enable_service': True, 'data_dir': '/var/lib/shapebox',
             'artifacts': [{'kind': 'node-agent', 'path': '/opt/shapebox-input/node-agent', 'sha256': E['NA']}],
             'min_memory_bytes': 1 << 30, 'min_disk_bytes': 4 << 30, 'node_config_file': inp + '/node.json'}
a = lambda name, key: {'path': E['I'] + '/' + name, 'sha256': E[key]}
smoke = {'version': 1, 'cgroup_root': '/sys/fs/cgroup/system.slice/shapebox-helper.service', 'workspace': '/var/lib/shapebox/workspace',
         'uid': 61001, 'gid': 61001, 'firecracker': a('firecracker', 'FC'), 'jailer': a('jailer', 'JL'), 'kernel': a('vmlinux', 'KN'),
         'rootfs': a('linux-root.ext4', 'RF'), 'data_disk': a('linux-data.ext4', 'DD'), 'restricted_network': True,
         'runtime_profile': shape, 'runtime_profile_sha256': shape_sha}
reserve = {'vcpus': 1, 'memory_mib': 1024, 'disk_mib': 3584}
capacity = {'uid_base': 200000, 'gid_base': 200000, 'vcpus': 1, 'memory_mib': 1024, 'disk_mib': 25472}
policy = {'version': 1, 'node': {'memory_max_bytes': 256 << 20, 'swap_max_bytes': 0, 'transfer_slots': 1},
          'host': {'system_reserve_bytes': 2 << 30, 'helper_reserve_bytes': 256 << 20, 'node_reserve_bytes': 256 << 20, 'runtime_budget_bytes': 6 << 30}}
services = {'installer': installer, 'helper_preflight_file': inp + '/preflight.json', 'smoke_profile_file': inp + '/smoke-profile.json',
            'runtime': {'trust_file': inp + '/runtime-trust.json', 'capacity': capacity, 'qualification_reserve': reserve},
            'resource_envelope': True, 'resource_policy': policy, 'managed_ipv4_forwarding': True}
w(inp + '/node.json', node); w(inp + '/preflight.json', installer)
w(inp + '/runtime-trust.json', {'node_id': E['RESERVED'], 'public_key': E['PUB']})
w(inp + '/smoke-profile.json', smoke); w(inp + '/services.json', services)
# Control-plane specifications for steps 5 and 6 (non-secret).
os.makedirs('/root/drill/cp', exist_ok=True)
w('/root/drill/cp/artifact-policy.json', {'pool': 'lab', 'artifacts': {'architecture': 'amd64', 'helper': E['NA'], 'firecracker': E['FC'],
  'jailer': E['JL'], 'kernel': E['KN'], 'rootfs': E['RF'], 'data_disk': E['DD']}})
w('/root/drill/cp/node-capacity.json', {'vcpus': 1, 'memory_mib': 1024, 'disk_mib': 25472, 'maintenance': False})
w('/root/drill/cp/project-quota.json', {'pool': 'lab', 'machines': 1, 'vcpus': 1, 'memory_mib': 1024, 'disk_mib': 25472})
w('/root/drill/cp/template-base.json', dict({'name': 'drill-linux-minimal', 'pool': 'lab', 'network_mode': 'restricted_ipv4_egress',
  'runtime_profile': shape, 'runtime_profile_sha256': shape_sha}, **{k: shape[k] for k in ('vcpus', 'memory_mib', 'overhead_mib', 'disk_mib', 'snapshot_mib')}))
print('inputs written; shape sha', shape_sha[:12])
PY
ls -l /etc/shapebox-input | awk 'NR>1{print $1, $3, $4, $NF}'
for f in /etc/shapebox-input/*.json; do printf '%s:%s ' $f $(grep -ciE 'agents[-_ ]?cloud' $f); done; echo
echo "$RESERVED" > /root/drill/reserved-node-id
