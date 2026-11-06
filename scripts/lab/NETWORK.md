# Restricted IPv4 lab network helper

`network.py` is an optional trusted-administrator helper for the isolated outer VM `agents-cloud-m0-01`. The isolated VM passed DNS/public HTTP and private/metadata/gateway denial probes in run `m0-37a488a225df4c41`; see the [receipt](../../docs/reports/evidence/m0-network/m0-37a488a225df4c41.json). An earlier route-ordering failure was fixed and retained as evidence. These limited probes do not establish complete network qualification.

## Integration contract

```python
from network import RestrictedNetwork

# lock is the already-open, exclusively locked boot-smoke.lock file.
network = RestrictedNetwork(run_id, lock)
network.setup()
try:
    # jailer --netns network.namespace_path
    # Firecracker network interface host_dev_name = network.tap_name
    # Inside guest: address network.guest_ip/30, gateway network.gateway,
    # DNS 1.1.1.1. Configure before declaring network readiness.
    pass
finally:
    # Stop and reap the VMM FIRST, then remove its network.
    network.cleanup()
```

The same object supports `with RestrictedNetwork(run_id, lock) as network:`. Only one active network is allowed by the global smoke-harness flock. The helper revalidates the supplied lock descriptor against `/var/lib/agents-cloud/boot-smoke.lock`, and verifies root plus exact outer-VM hostname. Never call on the parent LAN machine.

Properties: `namespace_name`, `namespace_path`, `tap_name`, `guest_ip` (`10.250.0.2`), `gateway` (`10.250.0.1`), `prefix` (30). Namespace/veth/table names derive from a validated fresh run ID. Subnets are fixed guest `10.250.0.0/30` and transit `10.251.0.0/30`; any pre-existing route/address overlap rejects setup before mutation. Existing names/tables also cause rejection rather than reuse or deletion. A single unambiguous IPv4 default uplink is required.

## Policy

A namespace contains the guest-facing persistent TAP (owned by jailed UID 61000) and one transit veth. The outer VM receives the other veth, one guest-subnet route, and a per-run nftables table. Namespace and outer nft rules are installed before enabling links. Only guest source `10.250.0.2` is forwarded; spoofed sources are dropped.

Allowed outbound traffic: public IPv4 TCP 80/443, plus UDP/TCP 53 to `1.1.1.1` only. Return traffic must be conntrack established/related and destined to the assigned guest IP on its owned interface. Private, shared/CGNAT, loopback, link-local/metadata, multicast, reserved/documentation and IPv6 destinations are denied. Packets from the guest directed at the namespace gateway or any outer-VM local address are dropped by input hooks. No DNS server or host-management service is exposed to the guest. The helper does not implement an HTTP proxy or prevent a permitted public endpoint from proxying other traffic; this is a port/destination network policy, not application-layer egress control.

The outer table uses accept defaults for unrelated traffic but explicit drops for owned interfaces. Existing forwarding chains with drop policies or existing rules are rejected because an accept verdict in a new table cannot safely override their policy. Existing tables/rules are never flushed or edited. Existing NAT may impose additional behavior; live tests must verify the actual observed path.

IPv4 forwarding is enabled within the namespace. The outer VM must already have global IPv4 forwarding set to 1; otherwise setup fails before mutation. The helper never toggles it because that resets unrelated IPv4 host/router defaults. Its value is checked unchanged during cleanup. Guest-facing namespace interfaces have IPv6 disabled and namespace forwarding is default-drop. This does not disable IPv6 on the parent or outer VM's existing uplink.

## Cleanup and limitations

Cleanup disconnects the owned veth first (which removes its route), then deletes the owned namespace/table and verifies forwarding remains unchanged. If disconnect fails, the outer protective table remains in place and cleanup reports an error. Later cleanup actions are independently attempted. Never call while a VMM still holds the namespace, and never use global cleanup commands. Kernel/process death can leave resources behind; use the exact recorded names and verify ownership before manual recovery.

No bandwidth or connection-count policing, per-project networks, multiple concurrent guests, IPv6 egress or production network reconciliation is implemented. Host forwarding, nft syntax, conntrack/NAT, DNS/HTTP, spoofing, metadata/private-host denial and full before/after state preservation need real nested-lab tests. A static policy oracle is not runtime evidence.

Non-mutating check:

```sh
python3 scripts/lab/network.py --self-test
```

The boot harness integrates this helper with an explicit opt-in:

```sh
python3 scripts/lab/boot_smoke.py --guest-agent /path/to/static/guest-agent --network
```

It configures the guest before readiness, then verifies DNS to 1.1.1.1 and public HTTP. Negative TCP probes target the parent private address, metadata address, and namespace gateway; each must fail and increment the corresponding named nft drop counter. The receipt records replies and before/after counters, tying denial to policy rather than an unavailable endpoint. IPv6, spoofing and HTTPS are statically constrained but are not covered by these live probes. The harness stops/reaps the VMM before removing scoped networking.
