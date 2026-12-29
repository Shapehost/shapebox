# Guest network limits

Status: DRAFT. Source and local-test evidence only. No lab host has run a guest
with these limits yet (see [What still needs lab evidence](#what-still-needs-lab-evidence)).

Every guest with `restricted_ipv4_egress` networking gets per-guest limits on
bandwidth, packet rate, new-connection rate and concurrent connections. This
closes the source gap behind threat-model row B7 "Egress abuse, connection
floods, bandwidth" and plan §7 ("Enforce ... bandwidth limits and connection
limits"). Guests without a NIC (`isolated_no_nic`) have no network and no limits.

## Limits and defaults

The limits live in the runtime profile shape (`internal/runtimeprofile/network.go`),
under an optional `network` object. A field that is absent or zero takes its
default. A limit cannot be disabled: the largest accepted value is still a
finite per-guest ceiling.

| Field | Meaning | Default | Accepted range |
| --- | --- | --- | --- |
| `egress_kbps` | Guest-to-anywhere bandwidth, kbit/s (1 kbit = 1000 bit) | 50 000 (50 Mbit/s) | 1 000 – 10 000 000 |
| `ingress_kbps` | Bandwidth of replies towards the guest, kbit/s | 100 000 (100 Mbit/s) | 1 000 – 10 000 000 |
| `egress_packets_per_second` | Guest packets per second, any size | 20 000 | 100 – 1 000 000 |
| `new_connections_per_second` | New flows (TCP or UDP) per second | 100 | 1 – 10 000 |
| `max_connections` | Concurrent tracked flows | 1 024 | 16 – 65 536 |

Derived values, not configurable:

- The bandwidth token bucket holds one second of the rate. A guest can burst one
  second's worth of bytes, then is policed to the rate. The 1 Mbit/s floor keeps
  that bucket above one 64 KiB GSO/GRO segment, so a valid limit cannot stall TCP.
- Packet burst: a quarter of `egress_packets_per_second`, at least 16.
- New-connection burst: twice `new_connections_per_second`, at least 10.

Out-of-range values make the whole shape invalid (`Shape.Valid`). The template is
then refused at registration (`RegisterTemplate`). A helper profile with that
shape fails profile validation (`validRuntimeProfile` in
`internal/hostruntime/profile.go`).

## Configuring a profile

The limits are part of the shape's identity (`Shape.SHA256`). A shape without a
`network` object keeps its historical JSON and digest, so existing templates,
qualification receipts and checkpoints are unchanged and receive the defaults.

To use non-default limits, put the same shape in both places:

1. the helper profile's `runtime_profile`, which the node advertises as its
   runtime profile and binds into its qualification receipt; and
2. the machine template's `runtime_profile` and `runtime_profile_sha256`.

A template is placed only on a node whose qualified generation has the same
shape digest. Changing a limit is therefore a new runtime profile: re-qualify
the node and register a new template. Restored checkpoints keep the limits of
the shape they were created with, because the checkpoint manifest binds that
shape.

Example shape:

```json
{"version":1,"vcpus":2,"memory_mib":2048,"overhead_mib":512,"disk_mib":8192,"snapshot_mib":8192,"pids_max":512,
 "network":{"egress_kbps":20000,"max_connections":256}}
```

That shape applies 20 Mbit/s egress and 256 concurrent flows. The other three
fields take their defaults.

### Sizing

Each guest flow is tracked twice: once in the guest's VM network namespace and
once in the host namespace, where NAT happens. The kernel checks
`net.netfilter.nf_conntrack_max` against each namespace's count. Keep
`32 × max_connections` well below the host's `nf_conntrack_max` (32 is the pool
size). With the default of 1 024 that is 32 768 host entries. The node
diagnostics bundle reports `net.netfilter.nf_conntrack_max`.

## Mechanism

The limits are nftables rules in the per-guest table inside the guest's VM
network namespace. The same table already holds the anti-spoofing guard, the
host/metadata denial and the egress allowlist (`networkPolicy` in
`internal/hostruntime/network_policy.go`):

- `ingress_guard`, prerouting priority −300, matching `iifname "tap0"`: a byte
  policer (`egress_rate_drops`) and a packet policer (`egress_packet_drops`). This
  priority is after IPv4 defragmentation (−400), so fragments are policed as
  reassembled packets. It is before conntrack (−200), so policed packets never
  create conntrack state. Guest packets to the gateway or to denied
  destinations are policed too.
- `forward_guard`, matching `iifname "tap0" ct state new`, before the egress
  allowlist: a new-flow rate policer (`conn_rate_drops`) and a per-table
  conncount cap, `ct count over N` (`conn_limit_drops`).
- `forward_guard`, matching `oifname "tap0"`, before the established/related
  accept: an ingress byte policer (`ingress_rate_drops`).

The limiter rules carry no address-family, address, MAC, protocol or port
qualifier. A guest cannot step around them by spoofing sources, opening more
flows or switching protocol. Guest IPv6 is dropped before the limiters today;
if guest IPv6 is ever enabled, the same limiters bind it. Each guest has its
own table in its own namespace, so limiter state is never shared between
tenants. The host-namespace tables hold every tenant's rules at once, and they
carry no limiter.

### Why nftables policing rather than `tc` or the Firecracker rate limiter

Putting the limits in the existing table means they inherit that table's
guarantees. The table is loaded atomically by one `nft -f`. Its canonical
listing digest is journaled (`namespace_policy_sha256`) and re-verified on
every preflight, recovery and teardown. The limits themselves are journaled in
the allocation intent (`limits`) before any kernel change. Deleting the table
at teardown removes all limiter and conncount state, so nothing is left behind.

A `tc` qdisc would be extra kernel state outside that digest. It would need its
own observation, journal fields and residue checks. For guest egress it would
also only police (ingress qdisc) unless an IFB device were added. Connection
caps need conntrack, which is nftables either way.

The Firecracker virtio-net rate limiter shapes rather than polices, but it is
VMM configuration. It would have to be carried through every launch, snapshot
and restore path, and it cannot cap connections. It remains a possible
defence-in-depth addition.

Trade-off: these are policers. Over-limit packets are dropped, and TCP backs
off. They do not queue. Ingress policing drops replies after they have crossed
the host uplink. It bounds what reaches the guest, not traffic arriving at the
host from outside.

## Where the effective limits are shown

- Machine templates: the template returned by `POST /v1/machine-templates` and
  every template in `GET /v1/projects/{project}/machine-templates` carry
  `effective_network_limits` (defaults filled in) when the template uses
  restricted networking. The dashboard template summary shows the same values. The field is
  derived and is never part of the hashed template spec.
- Host evidence: `NetworkEvidence.limits` in runtime and qualification evidence.
  `counters` includes the five limiter drop counters above.
- Allocation journal: `limits` in
  `<workspace>/persistent-network/<id>.intent.json`.
- Node diagnostics bundle: `net.netfilter.nf_conntrack_max`.

None of these contain secrets or tenant identifiers beyond what the endpoints
already return.

## Upgrade and rollback

- Allocations journaled before this change have no `limits` field. They stay
  valid and keep their recorded table until teardown. Only new allocations are
  limited. Stop and start a machine to give it limits.
- Rolling a helper back to a version without limits while limited allocations
  exist fails closed. The older binary refuses the unknown `limits` journal
  field (`ErrRecoveryRequired`). Release those allocations before rolling back.
- The kernel needs `nft_limit` and `nft_connlimit` (Linux ≥ 4.19). If either is
  missing, loading the table fails and setup fails closed. The guest never runs
  unlimited.
- Until the peer answers, every datagram of a UDP flow is `ct state new`. So
  each one is charged to the new-flow rate and the `ct count` rule, not only
  the first ([SEC-75](../security/findings-register.md#sec-75), open). One-way
  UDP is therefore held to `new_connections_per_second` datagrams per second.
  On kernel 6.8, a burst within one jiffy also adds one conncount entry per
  datagram for the same flow. Those entries stay until the conntrack entry
  expires (30 s while unreplied), so the guest's own new flows can be refused
  below `max_connections`. Only the sending guest is affected.

## Guest ARP guard, fragments and IPv4 options (SEC-06)

From this change every new allocation's VM namespace holds two nft tables with
the same name, loaded by one transaction: the inet table (now also dropping
IPv4 that is still fragmented after defragmentation and any IPv4 header with
options) and an `arp` table (`arp_guard`) that admits only ARP whose sender is
the guest's own address and MAC. Counters: `arp_spoof_drops` and
`arp_malformed_drops` in the `arp` table; the new inet drops use anonymous rule
counters, so the named counter set of the inet tables, and with it the
allow-retry record's 18 keys, is unchanged.

- Allocations set up before this change keep only their inet table and their
  recorded `namespace_policy_sha256`; the new helper reproduces that digest
  and releases them with the same single `nft delete table inet` command. No
  journal field changes. Stop and start a machine to give it the guard.
- Rolling a helper back while allocations with the guard exist fails closed for
  those allocations: the older helper computes an inet-only digest
  (`ErrRecoveryRequired` on release) and its recovery refuses a namespace with
  two tables. Release those allocations before rolling back.
- The kernel needs nf_tables ARP family support (`CONFIG_NF_TABLES_ARP`, built
  into `nf_tables` on current distribution kernels). Without it the namespace
  transaction fails and setup fails closed; the guest never runs unguarded.

## What still needs lab evidence

- A real Firecracker guest on a lab host exceeding each limit. That includes the
  TAP with virtio-net TSO/GSO, the real uplink, and counters read through the
  helper.
- Behaviour under many concurrent guests on one host, and host conntrack sizing.
- Whether the defaults are right for real workloads such as package installs
  and browsers.

Local evidence: the rule-level tests in
`internal/hostruntime/network_limits_adversarial_test.go` and the opt-in kernel
test `TestPoolPolicyKernelGuestLimits`
(`internal/hostruntime/network_limits_kernel_linux_test.go`). The kernel test
loads the generated tables into private namespaces for two tenants and shows
that tenant 1 is throttled or refused while tenant 2 keeps its own allowance.
It covers the concurrent-flow cap, the new-flow rate, multi-flow egress,
ingress, fragmented UDP, the minimum-size packet rate, and spoofing the other
tenant's address.

The [isolated allocation test](../reports/s15-kernel-allocation-2026-12-28.md)
checks production TAP setup, policy installation, slot reuse and cleanup
inside a disconnected VM. It leaves the TAPs unattached and measures no
traffic rates.
