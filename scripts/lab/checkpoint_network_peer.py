"""Read-only host counters and authenticated guest probes of the actual peer."""
import json
from pathlib import Path
import re
import subprocess
from runtime_ownership_fixture import read_record


def check(value, message):
    if not value:
        raise RuntimeError(message)


def counter(operation):
    namespace, table = 'ac-persistent-' + operation, 'acpn_' + operation[:12]
    done = subprocess.run(['/usr/sbin/ip', 'netns', 'exec', namespace, '/usr/sbin/nft', '-j',
                           'list', 'counter', 'inet', table, 'private_drops'],
                          capture_output=True, timeout=5)
    check(done.returncode == 0 and len(done.stdout) <= 65536, 'Peer deny counter unavailable')
    counters = [item['counter'] for item in json.loads(done.stdout)['nftables'] if 'counter' in item]
    check(len(counters) == 1, 'Ambiguous peer deny counter')
    c = counters[0]
    check(c.get('family') == 'inet' and c.get('table') == table and c.get('name') == 'private_drops'
          and type(c.get('packets')) is int and c['packets'] >= 0, 'Foreign peer deny counter')
    return c['packets']


def verify(*, workspace, machines, execute, read=read_record, count=counter):
    check(len(machines) == 2, 'Peer proof requires two machines')
    identities = []
    for machine in machines:
        owner, operation = machine['operation_id'], machine['current_operation_id']
        check(all(isinstance(v, str) and re.fullmatch('[0-9a-f]{32}', v) for v in (owner, operation)), 'Invalid peer operation')
        claim, claim_hash = read(Path(workspace) / 'persistent-network' / (operation + '.active.json'))
        prepared, _ = read(Path(workspace) / 'fleet' / owner / 'persistent-ownership' / (operation + '.prepared.json'))
        check(claim.get('id') == operation and claim.get('namespace') == 'ac-persistent-' + operation
              and prepared.get('operation_id') == operation and prepared.get('network_mode') == 'restricted_ipv4_egress'
              and prepared.get('network_claim_sha256') == claim_hash, 'Peer claim ownership differs')
        slot = claim.get('slot')
        check(type(slot) is int and 1 <= slot <= 32, 'Invalid peer slot')
        address = f'10.252.0.{slot * 4 + 2}'
        rows = json.loads(execute(['/usr/sbin/ip', '-j', '-4', 'addr', 'show', 'dev', 'eth0'], machine_id=machine['id']))
        addresses = [a['local'] for row in rows for a in row.get('addr_info', []) if a.get('family') == 'inet']
        check(addresses == [address], 'Guest address differs from owned peer claim')
        execute(['/bin/busybox', 'ping', '-c', '1', '-W', '1', address], timeout=5000, machine_id=machine['id'])
        identities.append(dict(machine_id=machine['id'], operation_id=operation, address=address, claim_sha256=claim_hash))
    check(identities[0]['address'] != identities[1]['address'], 'Peer addresses collide')
    for index, identity in enumerate(identities):
        before = count(identity['operation_id'])
        # Require ordinary connection failure (1), not missing command, signal,
        # authentication failure or timeout of the enclosing authenticated exec.
        execute(['/bin/sh', '-c', 'set +e; /bin/busybox nc -w 1 "$1" 443 </dev/null; code=$?; test "$code" -eq 1',
                 'peer-deny', identities[1-index]['address']], timeout=5000, machine_id=identity['machine_id'])
        after = count(identity['operation_id'])
        check(after > before, 'Peer failure lacked an enforced private-drop counter increment')
        identity.update(private_drops_before=before, private_drops_after=after)
    return dict(bidirectional_peer_denied=True, actual_assigned_addresses=True, directions=identities)
