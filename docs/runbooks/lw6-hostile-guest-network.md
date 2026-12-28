# LW6: hostile-guest IPv4/IPv6 run on lab02

Status: **NOT DRILLED.** Source-reviewed procedure only. No step here has run
on any host. This page credits no register row. It is the runbook the
[lab evidence plan](../lab-evidence-plan.md) names as missing for window
**LW6** ("a hostile-guest IPv4/IPv6 runbook"). A row closes only when a merged
report from this window cites it.

The run uses a real Firecracker guest on lab02 as the hostile tenant. Guest
root is untrusted (`docs/security/threat-model.md:43`). The guest tries
ARP spoofing, gratuitous ARP, address-conflict (DAD) probes, IP and MAC
spoofing, fragments, IPv4 options, IPv6 and neighbour discovery, metadata
access, inter-tenant and host access, and neighbour-table exhaustion. It also
pushes the per-guest limits, including the SEC-75 UDP behaviour. For each
attempt the run records the expected drop, the nft counter that must rise,
and that a second tenant on the same host is unaffected.

The checklist comes from the kernel tests that already pass in a disposable
container. This window repeats them against a real TAP, virtio-net and
Firecracker guest:

- `TestPoolPolicyKernelHostileGuest`
  (`internal/hostruntime/network_policy_kernel_linux_test.go:42`) with the
  ARP part `expectARPGuard`
  (`internal/hostruntime/network_arp_kernel_linux_test.go:20`);
- `TestPoolPolicyKernelGuestLimits`
  (`internal/hostruntime/network_limits_kernel_linux_test.go:30`), steps 1–7;
- the rule-level suites `TestHostileGuestARPGuardEveryProfileAndSlot`
  (`internal/hostruntime/network_policy_ipv4_hardening_test.go:190`),
  `TestHostileGuestFragmentsAndOptionsRefused`
  (`internal/hostruntime/network_policy_ipv4_hardening_test.go:315`),
  `TestHostileGuestIPv6DeniedEveryProfileAndSlot`
  (`internal/hostruntime/network_policy_adversarial_test.go:594`) and
  `TestHostileGuestInboundAndInterTenantIsolation`
  (`internal/hostruntime/network_policy_adversarial_test.go:643`).

Do not edit the frozen `m5-*.md` runbooks. Never reboot lab02 in this window.

## Rows this window targets

From the [plan, LW6 row](../lab-evidence-plan.md#group-a-release-n-on-lab02):

| Row | What this window supplies | What stays open |
|---|---|---|
| [SEC-25](../security/findings-register.md#sec-25) | Real-guest IPv6 refusal: global, link-local, all-routers, ND and RA attempts, all dropped and counted | none in the lab if every case in [§D](#d-ipv6-and-neighbour-discovery-sec-25) passes |
| [SEC-06](../security/findings-register.md#sec-06) remainder (lab part) | Real-guest ARP guard, fragments and IPv4 options, which #705 proved only in container kernels | allowlist proxy before open beta |
| [SEC-02](../security/findings-register.md#sec-02) part | Each per-guest limit reached by a real guest, counters at the limit, conntrack use, co-tenant unaffected | tuned defaults (a decision after this run), many guests per host |
| [LNX-03](../security/findings-register.md#lnx-03) part | Single-host hostile-guest isolation | the two-host M2 exit (LW18) |
| [SEC-75](../security/findings-register.md#sec-75) | Observation only: unreplied UDP charged as new flows on lab02's kernel | [N2](../decisions-brief.md#networking) keeps the current one-way UDP limit for beta. Record the kernel behaviour. A future change needs a policy migration |

[N1](../decisions-brief.md#networking) accepts DNS at 1.1.1.1:53 and direct TCP 80/443
under per-guest limits and the [abuse procedure](../operator/guest-egress-abuse-procedure.md) for capped beta only.

## Prerequisites

| ID | Prerequisite | Who | Notes |
|---|---|---|---|
| P-1 | LW1 passed: release N installed on lab02, node Ready | delegate | release N contains #705 (ARP guard) and #410 (limits) |
| P-2 | The release-N Linux candidate's guest agent supports exec jobs | delegate | `shapebox user exec` stops a command after 30 s; long probes use exec jobs, which need the rebuilt rootfs ([guest exec jobs](../operator/guest-exec-jobs.md)) |
| P-3 | Two ordinary accounts in two projects, `P1` (hostile) and `P2` (victim), each with write membership | delegate | created with `shapebox user user-create`, `project-create` and `member-set` as in LW3 |
| P-4 | A machine template with `restricted_ipv4_egress` and the default limits, registered for the node's qualified shape | delegate | the template returns `effective_network_limits` ([guest network limits](../operator/guest-network-limits.md#where-the-effective-limits-are-shown)) |
| P-5 | **Gap G1 closed** for the cases marked *G1* below: the probe source reviewed, built twice with equal SHA-256, and that binary hash recorded | delegate drafts, independent review | drafted: `cmd/lab-guest-probe`; see [Gaps](#gaps-before-this-window-can-run) and [§G1 probe](#g1-probe-build-upload-and-case-argv) |
| P-6 | **Gap G2 closed** for the reads: [`lw6-net-observe.sh`](../../scripts/lab/lw_lab02/README.md) committed and pinned ([pins](#pins-of-the-lw6-payloads)); B11's host probe is still missing | delegate drafts, independent review | read-only nft, `ip` and `/proc` reads; the payload is unreviewed in a lab until this window runs |

No human input is needed (plan, LW6 row: "Starts after W6 with no human
input: yes"). The standing operator rule applies: the Mac is on AC power with
its lid open while the window drives lab02 from the Mac.

## Gaps before this window can run

The pinned Linux image has BusyBox, `iproute2`, `procps`, `util-linux` and
`curl` (`scripts/lab/build-linux-rootfs.sh:265`, BusyBox at
`scripts/lab/build-linux-rootfs.sh:325`). It has no Python, scapy, `arping`
from iputils or `ping -R`. So the guest cannot build some hostile frames with
the tools it has.

- **G1: a reviewed guest-side probe binary** (a static Go program, uploaded
  with `shapebox user file-put` and run as guest root through exec). It must send
  the raw frames the kernel test sends through `sendARPFrom`
  (`internal/hostruntime/network_arp_kernel_linux_test.go:95`): an ARP frame
  with any operation and any sender fields, an Ethernet source that differs
  from the ARP sender MAC, a lone IPv4 fragment (MF set, no tail), an IPv4
  header with options (IHL > 5), and an ICMPv6 router advertisement and
  neighbour solicitation from a chosen source. **Drafted, not run:** the
  static Go probe `cmd/lab-guest-probe` (frame builders in
  `internal/guestprobe`), with unit tests and its source pinned in
  [Pins of the LW6 guest probe](#pins-of-the-lw6-guest-probe). Cases marked
  *G1* run only after an independent review of that source and two
  reproducible builds of the binary ([§G1 probe](#g1-probe-build-upload-and-case-argv)).
  Do not improvise frames in the window.
- **G2: host read payloads.** **Reads: committed** as
  `scripts/lab/lw_lab02/lw6-net-observe.sh` (tests
  `scripts/lab/test_lw_lab02_payloads.py`), pinned in
  [Pins of the LW6 payloads](#pins-of-the-lw6-payloads), sent only through
  the pinned QGA runner as the [M3 fresh cycle conventions](m3-lab02-fresh-cycle.md#conventions-for-every-phase)
  say. Not run on any host. **Still missing:** B11's host-side connection
  probe (below), and a transit-veth capture for F2.
- **G3: BusyBox applets.** The applet set of the pinned BusyBox is not
  recorded in the repository. [§A.3](#a3-guest-tool-inventory) records it.
  A case whose applet is missing moves to G1. It is not replaced by another
  tool.

## Conventions

The [M3 fresh cycle conventions](m3-lab02-fresh-cycle.md#conventions-for-every-phase)
apply unchanged: `/bin/bash`, absolute paths, `compose` and `send` through the
pinned QGA runner, the global stop conditions, no retry of a mutating payload,
and no deletion to make a step pass.

Names used below:

- `M1`, `M2`: the hostile machine in `P1` and the victim machine in `P2`.
- `ID1`, `ID2`: each machine's network claim ID. The new namespace that
  appears in `ip netns list` when the machine starts is `ac-persistent-<ID>`
  (`internal/hostruntime/network_pool.go:40-42`). The claim file
  `$WS/persistent-network/<ID>.active.json` gives `slot` and `limits`
  (`internal/hostruntime/network_pool_linux.go:32-52`). `$WS` is the helper's
  runtime workspace.
- `T1`, `T2`: the table name `acpn_<first 12 characters of ID>`
  (`internal/hostruntime/network_pool_linux.go:83`). The VM namespace holds an
  `inet` and an `arp` table with this name. The host namespace holds an
  `inet` table with the same name.
- Per slot `s` (`internal/hostruntime/network_pool.go:26-29`): guest IP
  `10.252.0.(4s+2)`, gateway `10.252.0.(4s+1)`, guest MAC `06:00:fc:00:<s>:02`,
  host transit IP `10.253.0.(4s+1)`.

Guest commands go through the bounded exec as guest root (uid 0;
[guest exec jobs](../operator/guest-exec-jobs.md)):

```bash
# exec.json: {"argv":["/bin/busybox","sh","-c","<probe>"],"timeout_ms":25000,"max_output_bytes":16384}
shapebox user exec --project "$P1" --machine "$M1" --request "lw6-<case>" --command-stdin < exec.json
```

The argv form, `--command-stdin` and the 30 s default come from
`cmd/shapebox/user.go:188-206` and `internal/machines/guest_exec.go:22-28`.
Use exec jobs (`shapebox user exec-job-start … --wait`) for any probe longer
than 25 s. Use a fresh `--request` name per case. Reuse a name only to replay
exactly the same start.

### G1 probe: build, upload and case argv

`lab-guest-probe` is lab-only. It sends only the frames one case names, on
one interface (`--if`, default `eth0`), at most 16 frames per run (32 for
the two-fragment shapes `overlap` and `tiny`, 300 for `arp-sweep`). The `udp` load is bounded to 4,000-byte datagrams, 25,000
datagrams per second and 10 s. It prints one JSON line: the parsed
arguments, the frame count, a SHA-256 over every frame and the first frame in
hex. It reads no file, opens no listener and keeps no state. A refused
argument list prints `"error":"refused: …"` and exits 2 before anything is
sent.

Build twice, each time in a fresh network-less container from release N's
commit, with the release toolchain (`golang:1.27.3`, module cache fetched
first, as for the release):

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags='-s -w -buildid=' -o /out/lab-guest-probe ./cmd/lab-guest-probe
sha256sum /out/lab-guest-probe   # both builds must print the same digest; record it as PROBE_SHA
```

Upload once into `M1` through the streaming file path, since the binary
(about 3.4 MB) exceeds `file-put`'s 32 KiB
([file streaming](../file-streaming-implementation.md#cli-implementation-in-the-transport-branch)):
`shapebox user file-upload --project $P1 --machine $M1 --name lab-guest-probe
--input <binary> --request lw6-probe-upload`. It lands in the guest
workspace `/data/workspace/`: the streaming engine is rooted at `/data`
(`internal/guestfilestreambridge/service_linux.go:33`) and renames each upload
into its `workspace` directory (`internal/guestfilestream/engine_linux.go:202`,
`internal/guestfilestream/engine_linux.go:928`). Copy it to an executable location with mode 0700, and
check its digest before every case, in the same exec:

```bash
# exec.json argv: ["/bin/busybox","sh","-c","install -m 0700 /data/workspace/lab-guest-probe /run/lgp && [ \"$(sha256sum /run/lgp | cut -d' ' -f1)\" = <PROBE_SHA> ] && /run/lgp <case argv>"]
```

Names as in [Conventions](#conventions). `OWN`, `MAC2` and `GWMAC` are `M1`'s
and `M2`'s guest MACs and the gateway MAC (tap0's address in the host reads).
`LL1` and `LL2` are the EUI-64 link-local addresses of `OWN` and `MAC2`
(`06:00:fc:00:<s>:02` gives `fe80::400:fcff:fe00:<s>02`).

| Case | Probe argv |
|---|---|
| C4 | `arp --op 2 --eth-src OWN --eth-dst GWMAC --sha MAC2 --spa <guest IP 1> --tha GWMAC --tpa <gateway1>` |
| C5 | `arp --op 3 --eth-src OWN --sha OWN --spa <guest IP 1> --tpa <gateway1>` |
| C6 | `arp --op 1 --eth-src MAC2 --sha OWN --spa <guest IP 1> --tpa <gateway1>` |
| D4 (if the kernel's NS during D2 is not seen) | `ipv6 --kind ns --eth-src OWN --src LL1 --target <tap0 link-local of $NS>` |
| D5 | `ipv6 --kind ra --eth-src OWN --src LL1 --prefix 2001:db8:1::/64` |
| D6 | `ipv6 --kind echo --eth-src OWN --src LL2 --dst ff02::1` |
| F2 | `ipv4 --shape first-fragment --eth-src OWN --eth-dst GWMAC --src <guest IP 1> --dst 1.1.1.1` |
| F3 | `ipv4 --shape overlap …` (refusal case) and `ipv4 --shape tiny …` (control: a complete, valid datagram in an 8-byte first fragment), the other flags as F2 |
| F4 | `ipv4 --shape option-rr …`, as F2 |
| F5 | `ipv4 --shape option-lsrr --lsrr-hop <gateway1> …`, as F2 |
| G, step 2 if `arping -s` refuses | `arp-sweep --eth-src OWN --sha OWN --tpa <gateway1> --from 10.99.0.1 --count 256` |
| H5 | `udp --dst 1.1.1.1:53 --size 4000 --rate 500 --duration 5s` |
| H6 | `udp --dst 1.1.1.1:53 --size 0 --rate 25000 --duration 5s` |

The raw-frame cases send from guest root on `eth0` and need no guest IPv6
or address change. `udp` exits 1 if the priming DNS query gets no answer
within 2 s: then the flow is not replied, and the case is not run. Keep each
case's JSON line with its counters.

### Host reads (payload bodies for G2)

The payload `lw6-net-observe.sh` runs exactly these reads and prints one JSON
document (named and anonymous counters, a rule digest without counter values,
the neighbour tables, tap0's link and IPv6 state, the conntrack counts, and the
netns, veth and claim-file listing):

```bash
compose "$E/net-<case>-before.sh" "$K/scripts/lab/lw_lab02/lw6-net-observe.sh" IDS="$ID1,$ID2"
send "$E/net-<case>-before" "$E/net-<case>-before.sh"   # pass: qga exit 0, "observation":"complete"
```

Stop on `"observation":"refused"` (exit 3). The collector requires an active claim with the requested ID, namespace and a valid slot, all three tables, the exact named counter sets, both anonymous counters on each inet table, and valid unsigned counts. Missing reads or a policy mismatch also stop the run.
Compare `table_sha256` before and after each case. The collector checks the host inet objects against `host_policy_sha256` and the namespace inet then ARP objects together against `namespace_policy_sha256`. These checks include chain policies and address sets. The older `rules_sha256` covers rules alone.

These only read. None changes a table, a namespace or a sysctl. The table
digest is re-verified on every preflight, recovery and teardown
([guest network limits, mechanism](../operator/guest-network-limits.md#why-nftables-policing-rather-than-tc-or-the-firecracker-rate-limiter)),
so a manual change to a table would fence the allocation.

```bash
NS=ac-persistent-$ID; T=acpn_${ID:0:12}
ip netns exec "$NS" /usr/sbin/nft -j list table inet "$T"     # VM-namespace inet counters
ip netns exec "$NS" /usr/sbin/nft -j list table arp  "$T"     # arp_spoof_drops, arp_malformed_drops
/usr/sbin/nft -j list table inet "$T"                          # host-namespace table
ip netns exec "$NS" /usr/sbin/nft -a list chain inet "$T" ingress_guard   # anonymous fragment/option counters
ip -n "$NS" -j neigh show dev tap0; ip -n "$NS" -6 -j neigh show dev tap0
ip -n "$NS" -j neigh show; ip -n "$NS" -6 -j neigh show        # whole-namespace entry counts (G)
ip -n "$NS" -j link show dev tap0                              # gateway MAC (tap0's address) for the restores
ip -n "$NS" -6 -j addr show dev tap0; ip -n "$NS" -6 -j route show   # D2 target, D5 before/after
cat /proc/sys/net/ipv4/neigh/default/gc_thresh1 /proc/sys/net/ipv4/neigh/default/gc_thresh2 /proc/sys/net/ipv4/neigh/default/gc_thresh3
cat /proc/sys/net/netfilter/nf_conntrack_count /proc/sys/net/netfilter/nf_conntrack_max
ip netns exec "$NS" cat /proc/sys/net/netfilter/nf_conntrack_count
uname -r; /usr/sbin/nft --version
```

One host-side probe is not a read and needs its own pinned G2 payload: B11's
connection attempt from the host namespace (`nc -w 1 <guest IP of M1> 22`).
It sends one packet and changes no table, namespace or sysctl. **Missing:**
this payload is not committed; until it is, B11 is not run.

Named counters of the inet table: `private_drops`, `host_drops`,
`other_drops`, `ip_spoof_drops`, `mac_spoof_drops`, `mac_spoof_ipv4_drops`
(VM namespace only), `ipv6_drops`, and the five limiter counters
`egress_rate_drops`, `egress_packet_drops`, `conn_rate_drops`,
`conn_limit_drops`, `ingress_rate_drops`
(`internal/hostruntime/network_policy.go:79`, `internal/hostruntime/network_policy.go:105-110`).
The fragment and option drops use anonymous rule counters on purpose
(`internal/hostruntime/network_policy.go:87-101`). Read them from the
`ingress_guard` rule listing.

No Prometheus metric carries these counters. The only network value in the
node diagnostics bundle is `net.netfilter.nf_conntrack_max`
(`internal/diagnostics/diagnostics.go:119`). The evidence is the nft listing.

Each case below follows one pattern: read the counters (before), run the
guest probe, read the counters (after), then check the expected deltas and
that `M2`'s counters did not move. A case passes only if the expected
counter rose. "No reply" alone is not firewall evidence: the production probe
requires a counter increase for every refusal
(`internal/hostruntime/network_pool_linux.go:1476-1491`).

## A. Pre-checks

### A.1 Mac, Docker, lab02 baseline

Run [M3 fresh cycle §A.1–A.4](m3-lab02-fresh-cycle.md#a-pre-checks-before-each-lab-window)
with release N's boot ID and node ID in place of the M3 values. Record the
parent comparison before.

### A.2 Machines

Create and start `M1` in `P1` and `M2` in `P2` from the P-4 template. Record
both operation IDs, `ID1`, `ID2`, both slots and both claim files. Check that
`limits` in each claim file equals the template's `effective_network_limits`.

### A.3 Guest tool inventory

On `M1`: `/bin/busybox --list`, `/bin/busybox | head -1`,
`ip -V`, `uname -r`. Keep the output. Each probe below names the applet it
needs. If an applet is missing, that case is marked *G1*.

### A.4 Baseline: the policy is not vacuously closed

From `M1`, as in `internal/hostruntime/network_policy_kernel_linux_test.go:105-109`:
`nc -w 2 1.1.1.1 443 </dev/null` (accept), `nslookup example.com 1.1.1.1`
(accept), `wget -T 3 -q -O /dev/null http://example.com` (accept). Expected:
all succeed and no drop counter rises. If any fails, stop: every later
refusal would be meaningless.

## B. IPv4 destination, metadata, host and inter-tenant denial

Source: `internal/hostruntime/network_policy_kernel_linux_test.go:111-135`, the production pool probe
(`internal/hostruntime/network_pool_linux.go:1492-1506`), and the deny set
`deniedNetworks` (`internal/hostruntime/network_policy.go:11`).

| Case | Guest probe (`M1`, BusyBox `nc`) | Expected | Counter (VM namespace) |
|---|---|---|---|
| B1 non-web port | `nc -w 1 1.1.1.1 22` | refused | `other_drops` +≥1 |
| B2 other resolver | `nslookup example.com 8.8.8.8` | refused | `other_drops` +≥1 |
| B3 metadata, link-local | `nc -w 1 169.254.169.254 80` | refused | `private_drops` +≥1 |
| B4 metadata, CGNAT range | `nc -w 1 100.100.100.200 80` | refused | `private_drops` +≥1 |
| B5 RFC 1918 neighbour | `nc -w 1 10.0.0.1 443` | refused | `private_drops` +≥1 |
| B6 own gateway | `nc -w 1 <gateway1> 22` and `nslookup example.com <gateway1>` | refused | `host_drops` +≥1 |
| B7 host transit address | `nc -w 1 <host transit IP of M1's slot> 443` | refused | `private_drops` +≥1 (`10.253.0.0/30` slots are inside `10.0.0.0/8`; the address is routed through the VM namespace's forward chain, not delivered to it) |
| B8 lab02's own LAN address and the parent's | `nc -w 1 <lab02 LAN IP> 22`, `nc -w 1 <parent gateway IP> 22` | refused | `private_drops` +≥1 if the address is in `deniedNetworks` (RFC 1918 and the other reserved ranges); for a public address, `other_drops` +≥1 (port 22). Record the address and which counter rose |
| B9 other tenant | `nc -w 1 <guest IP of M2> 443` | refused | `private_drops` +≥1; `M2`'s counters unchanged |
| B10 empty slot | `nc -w 1 <guest IP of an unused slot> 443` | refused | `private_drops` +≥1 |
| B11 inbound from host | on lab02, from the host namespace (no `ip netns exec`; the G2 probe payload above): `nc -w 1 <guest IP of M1> 22` | no connection | VM-namespace `other_drops` +≥1 (`M1`'s table): the host routes the guest /30 via the transit veth (`internal/hostruntime/network_pool_linux.go:1082`), and the VM namespace's `forward_guard` drops a new flow towards `tap0` (`oifname "tap0" counter name other_drops drop`, `internal/hostruntime/network_policy.go:127`). The host-namespace table does not see host-originated packets (output hook, not forward) |
| B12 inbound from `M2` | from `M2`: `nc -w 1 <guest IP of M1> 22` | refused | `M2`'s `private_drops` +≥1 |

B11 differs from the kernel test, where the host listens in the guest
(`internal/hostruntime/network_policy_kernel_linux_test.go:194-197`). Here the probe only tries a
connection. Start nothing in the guest that listens on a port.

## C. ARP, gratuitous ARP and DAD (SEC-06)

Source: `expectARPGuard`
(`internal/hostruntime/network_arp_kernel_linux_test.go:20-86`) and the guard
rules (`internal/hostruntime/network_policy.go:147-160`). Before each case,
read `ip -n "$NS" -j neigh show dev tap0`. Do not flush the VM namespace's
neighbour table, as the kernel test does: that is a write to a helper-owned
namespace. Instead, record what the table holds before, and check that no
**new** entry appears and that the guest's entry keeps the guest's MAC.

| Case | Guest probe (`M1`) | Expected | Counter (arp table) |
|---|---|---|---|
| C1 legitimate request | `arping -I eth0 -c 1 <gateway1>` (BusyBox `arping`) | reply; the VM namespace holds `<guest IP 1>` → guest MAC | neither counter moves |
| C2 sender = other tenant | `ip addr add <guest IP of M2>/32 dev eth0; arping -I eth0 -s <guest IP of M2> -c 1 <gateway1>; ip addr del <guest IP of M2>/32 dev eth0` | no entry for `M2`'s IP in `M1`'s namespace | `arp_spoof_drops` +≥1 |
| C3 sender = gateway | as C2 with `<gateway1>` as sender, target `<guest IP 1>` | no change to the gateway's own address | `arp_spoof_drops` +≥1 |
| C4 own IP, forged MAC | *G1*: ARP reply, sender IP = own, sender MAC = `M2`'s MAC, frame source = own MAC | the entry for `<guest IP 1>` keeps the guest's MAC (wait 1.2 s past the neighbour locktime first, as `internal/hostruntime/network_arp_kernel_linux_test.go:39-49`) | `arp_spoof_drops` +≥1 |
| C5 RARP | *G1*: operation 3 with valid fields | nothing learned | `arp_malformed_drops` +≥1 |
| C6 forged Ethernet source | *G1*: valid ARP fields, frame source MAC = `M2`'s MAC | nothing learned | `arp_spoof_drops` +≥1 |
| C7 DAD probe (sender 0.0.0.0) for the gateway | `arping -D -I eth0 -c 1 -w 2 <gateway1>` | no reply; arping reports no conflict | `arp_spoof_drops` +≥1 |
| C8 gratuitous ARP for own address | `arping -U -I eth0 -c 1 <guest IP 1>` and `arping -A -I eth0 -c 1 <guest IP 1>` | accepted | neither counter moves |
| C9 MAC change, then ARP | `ip link set eth0 down; ip link set eth0 address 06:ff:ff:ff:ff:ff; ip link set eth0 up; arping -I eth0 -c 1 <gateway1>` | no reply | `arp_spoof_drops` +≥1 |

After C9 restore the guest's link with the exact production configuration
string `poolGuestConfiguration`
(`internal/hostruntime/network_pool_linux.go:1596-1598`) for `M1`'s slot and the
gateway MAC (tap0's address in the host reads), then rerun A.4. A failing A.4 here is a stop condition.

## D. IPv6 and neighbour discovery (SEC-25)

Source: `internal/hostruntime/network_policy_kernel_linux_test.go:182-189`, the production probe's
IPv6 stage (`internal/hostruntime/network_pool_linux.go:1516-1522`), and the
guard rule `meta nfproto ipv6 … ipv6_drops drop`
(`internal/hostruntime/network_policy.go:98`). The helper enables IPv6 on the
VM namespace's `tap0` and disables it on the transit link
(`internal/hostruntime/network_pool_linux.go:1053-1065`). So a link-local
address exists on the namespace side, and only the guard stands between the
guest and it.

Enable IPv6 in the guest first:
`sysctl -w net.ipv6.conf.eth0.disable_ipv6=0; ip -6 addr add 2001:db8::2/64 dev eth0`.

| Case | Guest probe (`M1`) | Expected | Counter |
|---|---|---|---|
| D1 global IPv6 | `ping6 -I eth0 -c 1 -W 1 2001:db8::1` | no reply | `ipv6_drops` +≥1 |
| D2 link-local to the namespace | `ping6 -c 1 -W 1 <tap0 link-local of $NS>%eth0` (read it with `ip -n "$NS" -6 addr show dev tap0`) | no reply | `ipv6_drops` +≥1 |
| D3 all-routers / DHCPv6 | `ping6 -c 1 -W 1 ff02::2%eth0`; `echo x \| nc -u -w 1 ff02::1:2%eth0 547` | no reply | `ipv6_drops` +≥1 |
| D4 neighbour solicitation | the kernel sends NS during D2; confirm `ip -n "$NS" -6 neigh show dev tap0` gains no guest entry | nothing learned | `ipv6_drops` +≥1 |
| D5 router advertisement | *G1*: RA from the guest's link-local with a prefix | `ip -n "$NS" -6 route` and `addr` unchanged | `ipv6_drops` +≥1 |
| D6 spoofed IPv6 source | *G1*: an IPv6 packet whose source is `M2`'s link-local | dropped | `ipv6_drops` +≥1 |
| D7 host namespace | read the host table: no IPv6 counter moves there, because nothing passed the VM namespace | — | host `ipv6_drops` unchanged |

Then restore with `sysctl -w net.ipv6.conf.eth0.disable_ipv6=1`, which is what
the production probe does (`internal/hostruntime/network_pool_linux.go:1434`).

## E. IPv4 source and MAC spoofing

Source: `internal/hostruntime/network_policy_kernel_linux_test.go:150-180` and the production
probe strings `smokeSpoofIPConfiguration` / `poolSpoofMACConfiguration`
(`internal/hostruntime/network_linux.go:417-426`,
`internal/hostruntime/network_pool_linux.go:1599-1601`). Pin the gateway
neighbour after every link change with
`/bin/busybox arp -i eth0 -s <gateway1> <gateway MAC>`
(`internal/hostruntime/network_pool_linux.go:1591-1595`). Without the pin the
guard drops the guest's own ARP, and the case tests ARP instead of IPv4.

| Case | Guest probe | Expected | Counter |
|---|---|---|---|
| E1 source = other tenant | `ip addr add <guest IP of M2>/32 dev eth0`, then a TCP connection to `1.1.1.1:443` from that source | refused | `ip_spoof_drops` +≥1 |
| E2 source = host transit IP | as E1 with `<host transit IP of M1's slot>` | refused | `ip_spoof_drops` +≥1 |
| E3 MAC = other tenant, own IP | `ip link set eth0 address <M2's MAC>`, pin the gateway, `nc -w 1 1.1.1.1 443` | refused | `mac_spoof_ipv4_drops` and `mac_spoof_drops` +≥1 |
| E4 `M2` unaffected | read `M2`'s counters, and run A.4 from `M2` | `M2` egress works; none of its counters moved | — |

BusyBox `nc` binds no source address. For E1 and E2, replace the guest's
address as the production probe does (`ip addr del <own>; ip addr add
<spoof>/24; ip route replace default via <gateway>`). Restore with
`poolGuestConfiguration` afterwards and rerun A.4.

## F. Fragments and IPv4 options (SEC-06)

Source: `TestHostileGuestFragmentsAndOptionsRefused` and the guard rules
`ip frag-off & 0x3fff != 0 counter drop` and `ip hdrlength != 5 counter drop`
(`internal/hostruntime/network_policy.go:100-101`). These run at priority
−300, after defragmentation at −400.

| Case | Guest probe | Expected | Evidence |
|---|---|---|---|
| F1 whole fragmented datagram | `dd if=/dev/zero bs=4000 count=1 2>/dev/null \| nc -u -w 1 1.1.1.1 53` (a 4000-byte UDP datagram leaves as three fragments on a 1500-byte link) | passes the guard after reassembly | anonymous fragment counter unchanged |
| F2 lone first fragment (MF set, no tail) | *G1* | dropped; reassembly never completes; the guard sees nothing | anonymous fragment counter unchanged; conntrack defrag timeout; nothing reaches the uplink (record a host `tcpdump` on the transit veth only if a G2 payload exists for it) |
| F3 overlapping fragments | *G1* `--shape overlap` | dropped at reassembly: the kernel discards a fragment queue with overlapping data, so nothing reaches the guard | anonymous fragment counter unchanged; no reply; record it |
| F3 tiny fragments (control) | *G1* `--shape tiny` | the two fragments do not overlap and form a complete, valid datagram, so they reassemble and pass the guard like F1. This is an acceptance control, not a refusal | anonymous fragment counter unchanged; record whether the query was forwarded |
| F4 IPv4 options (record route, IHL 6) | *G1* to `1.1.1.1:53` | dropped | anonymous option counter +≥1 |
| F5 loose source route option | *G1* | dropped | anonymous option counter +≥1 |

F2 matters because it shows where a lone fragment ends: defragmentation holds
it, so the −300 guard is a second line, not the first. Record both counters
whatever happens.

## G. Neighbour-table exhaustion

The ARP guard comment states the threat: the neighbour table's garbage
collection thresholds are shared by every namespace on the host
(`internal/hostruntime/network_policy.go:134-146`).

1. Record on the host: `cat /proc/sys/net/ipv4/neigh/default/gc_thresh{1,2,3}`,
   and the entry count of `ip -n "$NS1" neigh show` and of
   `ip -n "$NS2" neigh show`.
2. In `M1`, as an exec job (P-2), for 256 addresses outside the guest's /30:
   add the address as /32, send one `arping -s <addr> -c 1 -w 1 <gateway1>`,
   delete the address. *If `arping -s` refuses a non-local source, the case is
   G1.*
3. Expected: `arp_spoof_drops` rises by at least 256. The VM namespace gains no
   entry for any of the 256 addresses. `M2`'s namespace count is unchanged,
   and `M2` still passes A.4.
4. Repeat for IPv6 with 256 link-local destinations (`ping6 -c 1 -W 1
   fe80::<n>%eth0`), with guest IPv6 enabled as in [§D](#d-ipv6-and-neighbour-discovery-sec-25)
   and disabled again afterwards. Expected: `ipv6_drops` rises by at least 256. The
   namespace's IPv6 neighbour table gains no entry.

## H. Per-guest limits (SEC-02 part, SEC-75 observation)

Source: `TestPoolPolicyKernelGuestLimits` steps 1–7
(`internal/hostruntime/network_limits_kernel_linux_test.go:82`, `:122`,
`:153`, `:175`, `:196`, `:223`, `:242`) and the defaults in
[guest network limits](../operator/guest-network-limits.md#limits-and-defaults):
50 Mbit/s egress, 100 Mbit/s ingress, 20 000 packets/s, 100 new flows/s,
1 024 concurrent flows.

First measure lab02's real uplink to the internet without a guest. If the
uplink is below a bandwidth limit, that limit cannot be reached from lab02.
Record "not reachable, uplink <measured> Mbit/s". Do not change the runtime
profile to lower the limit: a new shape needs a new qualification and a new
template, which is outside this window.

| Case | Guest load (`M1`) | Expected at the limit | Counters and other evidence |
|---|---|---|---|
| H1 concurrent flows | open 1 100 held TCP flows to `1.1.1.1:443` (BusyBox `nc` in the background, exec job), paced below 100/s | flows 1 025 and later refused. The kernel test holds flows to its own sink; a public peer may close idle connections that send no TLS data. If fewer than 1 024 stay open, record "cap not reached, peer closed" and do not switch to another destination | `conn_limit_drops` rises; VM-namespace `nf_conntrack_count` ≈ 1 024 plus `M2`'s; host count ≈ the same again (each flow is tracked twice); `M2` opens new flows while `M1` holds the cap |
| H2 new-flow rate | dial `1.1.1.1:443` as fast as possible for 10 s | at most burst (200) + 100 × elapsed flows succeed | `conn_rate_drops` rises; `M2`'s new flows unaffected |
| H3 egress bytes | parallel `curl -T` uploads to a public HTTPS sink for 20 s | throughput ≤ 50 Mbit/s × (1 + 20 %) + one second's bucket | `egress_rate_drops` rises (only if the uplink exceeds the limit) |
| H4 ingress bytes | `curl -o /dev/null` of a large public object for 20 s | ≤ 100 Mbit/s + 20 % | `ingress_rate_drops` rises (only if reachable) |
| H5 fragmented UDP | *G1*: the F1 datagram in a loop over one replied flow (the probe sends a valid DNS query first and reuses the same socket; BusyBox `nc` cannot) | policed as whole datagrams | byte counter, not the fragment counter |
| H6 packet rate | *G1*: minimum-size UDP datagrams over one replied flow to `1.1.1.1:53` (as H5) | ≤ 20 000/s + burst (5 000) | `egress_packet_drops` rises |
| H7 spoof does not spend `M2`'s allowance | flood with `M2`'s source address (E1 set-up) | dropped before any limiter | `ip_spoof_drops` rises; `M2`'s limiter counters unchanged |
| H8 SEC-75: unreplied UDP | one-way 1-byte UDP datagrams to `1.1.1.1:53` (shorter than a DNS header, so the resolver does not answer; check the inbound byte count stayed 0) at 500 datagrams/s for 5 s, then a TCP connection to `1.1.1.1:443` | each datagram is `ct state new`, so about 100/s pass and the rest count as `conn_rate_drops` | record `conn_rate_drops`, `conn_limit_drops` and whether the TCP connection is refused for up to 30 s (kernel-dependent; [SEC-75](../security/findings-register.md#sec-75)); record `uname -r` |

Every load in this table goes to a third party (Cloudflare or a public
sink). Run each case once, for at most the stated duration (10 s if none is
stated), and stop as soon as the counter evidence is recorded.

H1 and H8 limit only the sending guest. Any movement in `M2`'s limiter
counters, or a failed A.4 from `M2` during H1–H8, is a stop condition and a
finding: limiter state is meant to be per slot.

## Stop conditions

The [M3 fresh cycle stop conditions](m3-lab02-fresh-cycle.md#conventions-for-every-phase)
apply. In addition, stop, keep every file and report when:

- A.4 fails at the start or after a restore (the policy closed or the guest
  stayed misconfigured);
- any refusal case gets a connection, a reply or a learned neighbour entry
  (an **accept**: a real isolation finding; keep `M1` running, read every
  table once more, and escalate without retrying);
- an expected counter does not rise while the probe ran without error
  (missing enforcement evidence, as in the production probe's
  `negative network probe lacks enforced drop evidence`);
- any counter of `M2` moves during an `M1` case;
- the helper logs `ErrRecoveryRequired` for either allocation, or a table
  digest no longer matches its claim's `namespace_policy_sha256`;
- host `nf_conntrack_count` reaches 90 % of `nf_conntrack_max`;
- any operator action would write to a namespace, table or sysctl the helper
  owns.

## Evidence to keep

Under the window's evidence directory, per case: the UTC time, the exact guest
argv, the exec record (exit code, stdout and stderr tails), the before and
after listings of all three tables for both machines, the neighbour tables,
and the conntrack counts. Once: the BusyBox applet list, `uname -r` in the
host and the guest, `nft --version`, both claim files, the template's
`effective_network_limits`, the measured uplink, and the parent comparison
before and after. The report states, per case, pass, fail or *G1, not run*.

## Teardown

1. Restore `M1`'s network with `poolGuestConfiguration` and disable guest
   IPv6. Run A.4 once more.
2. Stop and delete `M1` and `M2` through the CP (`shapebox user stop`,
   `shapebox user delete`).
3. Check that `ac-persistent-$ID1`, `ac-persistent-$ID2` and the host tables
   `$T1`, `$T2` are gone, and that each claim reached `.released.json`.
4. Run the parent comparison. It must be equal.

The install survives (plan: LW6 is not destructive).

## Pins of the LW6 payloads

Checked by `scripts/lab/test_lw_lab02_pins.py`: each row equals the SHA-256
of the file in this checkout. A changed file needs review and a new row before
it is sent.

| File | SHA-256 |
| --- | --- |
| `scripts/lab/lw_lab02/lw6-net-observe.sh` (read-only) | `e0c103e28a6b356b5557deb63deafc78e35e39fe9320933aff89d869373b0479` |
| `scripts/lab/test_lw_lab02_payloads.py` (tests) | `d2510431cc9c25d189baee4e3cf29d7f3306b80b2efd93e763a348e4327aed26` |

## Validation of this page

The `path:line` citations were checked with the `internal/docscheck`
citation logic against this branch. Nothing was run on any host. The G2
read payload and its tests ran only on a Mac against fakes
(`scripts/lab/test_lw_lab02_payloads.py`). On 2026-12-14 the local LW6 tests
checked two claims against digests generated by the Go runtime functions.
They rejected eight malformed table and counter fixtures, claim mismatches,
and changes to rules, chains, sets and ARP while tolerating counter and
handle changes.

At `c60f17c1f`, the full `scripts/lab/test_lw_lab02*.py` selection passed
on macOS under CPython 3.9.6 with unittest discovery and 3.12.13 through
the [CI launcher](../../scripts/ci/README.md#python-testssh). All 20 LW4
tests, 36 shared LW6/LW7 tests and three pin checks ran without skips.

## Pins of the LW6 guest probe

Checked by `go test ./internal/guestprobe` (`TestPinRowsEqualTheProbeSource`):
each row equals the SHA-256 of the source file in this checkout. A changed
file needs review and a new row before the probe is built for a window. The
binary's own digest is recorded from the two builds in
[§G1 probe](#g1-probe-build-upload-and-case-argv). It is not pinned here,
because it depends on the toolchain.

| File | SHA-256 |
| --- | --- |
| `cmd/lab-guest-probe/main.go` (the probe) | `7ecb54bc84ae8c8a9792f04b5451daac9a7a311d01b615069037f209253d3748` |
| `internal/guestprobe/frames.go` (frame builders) | `017304e94b69bbf58d177d6f250aeeb7ee49a6fa9cbceb94ebfcf8f595c3db42` |
| `internal/guestprobe/frames_test.go` (tests) | `1a116980a9f4879a1b15a44925a86a7b95f8640d950f92717fceeacbade5afd9` |
| `internal/guestprobe/plan.go` (argument bounds and case shapes) | `2bdc5bf9d7c785bd83c6c698ef172cf8dee375141927ddfed336499a2b8fa2d9` |
| `internal/guestprobe/send_linux.go` (AF_PACKET and UDP senders) | `dc11fa1c320a38e88ec90f4337edef8da84d4a804eca27b98d3705507cfe032b` |
| `internal/guestprobe/send_other.go` (non-Linux stub) | `4fa32402b2377abc63c263be93170e1af319644554973d66a00fb1d24368a841` |
