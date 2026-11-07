# Managed helper restricted-network qualification

The final isolated-lab run `service-split-06a1b5cc045f` passed in 11.054126 seconds with cleanup verified. This qualifies the optional restricted IPv4 network smoke through the installed root helper and jailed Linux guest. Node inventory remains `Validating`; every smoke response remains `ready:false`. Full M0/M1 acceptance remains open.

## Implementation and boundary

A root-trusted smoke profile opts in with `restricted_network: true`; omitted/false retains the no-NIC smoke. A typed Firecracker network-interface request attaches the owned tap. Network-enabled receipts require every positive/negative check and corresponding drop counters; missing evidence cannot produce success.

The helper reserves guest `10.250.0.0/30` and transit `10.251.0.0/30` under a host-wide flock. It refuses overlapping routes/addresses, existing resource names, ambiguous uplinks, existing forwarding rules or non-accept forwarding policies, and a host without already enabled IPv4 forwarding. It never enables host forwarding. Namespace forwarding and tap IPv6 settings affect only owned resources.

Scoped nftables rules permit public IPv4 TCP 80/443 and DNS TCP/UDP 53 to `1.1.1.1`, deny nonpublic destinations and host access, and reject spoofed source IP/MAC and IPv6. Rules are installed before links are raised. The disposable guest runs fixed bounded probes, and negative results require increasing named counters rather than timeout alone. This is a constrained clean-lab policy, not integration with arbitrary host firewalls or a general tenant network allocator.

The owned tap accepts IPv6 into the receive path so the early nftables drop is observable. Linux 6.8 otherwise discards packets on an IPv6-disabled interface before the prerouting hook; see the [kernel receive implementation](https://github.com/torvalds/linux/blob/v6.8/net/ipv6/ip6_input.c). IPv6 egress remains denied.

Cleanup first establishes process termination, then removes the owned veth and firewall table before deleting the namespace. Ambiguous creation or failed observation retains protection and blocks a clean receipt. The empty root-owned mode-0600 `/run/agents-cloud-helper-network.lock` remains intentionally: unlinking a flock file can create competing lock inodes.

The helper service now uses systemd `Type=notify` and sends `READY=1` after its socket/handler configuration is prepared. This prevents the inventory agent racing helper startup. It is service startup readiness, not product node qualification.

## Validation

Final-source validation on Ubuntu 24.04.5 / Go 1.27.3:

```sh
go test -p 2 -race -count=1 ./internal/hostruntime ./internal/vmm/firecracker ./internal/localhelper ./internal/serviceinstall
go vet ./internal/hostruntime ./internal/vmm/firecracker ./internal/localhelper ./internal/serviceinstall
python3 scripts/lab/service_split_smoke.py --runtime-smoke --restricted-network
```

All passed. Package test durations were 1.210, 1.103, 6.266 and 1.038 seconds respectively. Python syntax and `git diff --check` passed. The [121-file source manifest](evidence/m1-helper-network/tested-source-sha256.json) matches the final tested code and harnesses; binary digests are retained in the [final receipt](evidence/m1-helper-network/service-split-06a1b5cc045f.json).

The real jailed guest passed DNS, HTTP and TCP 443; private, metadata, gateway, other-port, spoofed-IP, spoofed-MAC and IPv6 denial passed. Final counters: private 2, host 1, other port 1, spoofed IP 1, spoofed MAC 1, IPv6 11. UID 61001, seccomp mode 2, cgroup, namespace, chroot and guest block checks passed. Exact receipt replay, systemd stop during a second launch, clean failed receipt, and failed-receipt replay after helper restart passed.

Normalized lab interfaces, routes, nftables and host forwarding matched the pre-run snapshot after cleanup (`0089d2352917067ff8f31a11587067c43876b29fdf379ff4dbfe4a816716b47c`). Test services, credentials, account and schema were removed by the fixture; the intended lab PostgreSQL installation remains.

## Retained attempts and fixes

All six runtime attempts remain in [the evidence directory](evidence/m1-helper-network/):

| Run suffix | Result | Evidence boundary |
|---|---|---|
| `57c17b9063d7` | Failed; cleanup passed | First heartbeat raced helper startup; resolved with notification readiness |
| `a9ac639e7f4f` | Failed; cleanup passed | IPv6 dropped before nft counter; resolved by owned-tap receive setting |
| `460109f381e8` | Passed; cleanup passed | Before explicit TCP 443 positive probe |
| `f97d07211015` | Passed; cleanup passed | Before normalized lab network preservation check |
| `310aa27ca034` | Passed; cleanup passed | Before final mandatory network evidence binding in receipt success |
| `06a1b5cc045f` | Passed; cleanup passed | Final source and full scoped checks |

A local regression test also caught the missing required-network receipt predicate before the final run; it now rejects absent, incomplete and counterless evidence. Earlier passes are not relabeled as validation of later changes.

## Parent host observation and remaining work

All runtime mutations stayed inside `agents-cloud-m0-01`. The read-only [parent observation](evidence/m1-helper-network/parent-observation.json) found all eight baseline Docker ID/name pairs and normalized firewall rules preserved. Only 54 of 55 baseline services were running: `rtkit-daemon.service` stopped cleanly at `2026-11-07T09:06:46+02:00` (result success, exit status 0). `packagekit.service` and `uuidd.service` were newly running. Cause is not established. This increment made no parent service changes, and did not restart the unrelated service. Full service-baseline preservation is therefore not claimed.

Generation-bound mandatory readiness, resource enforcement qualification, runtime reconciliation, supported upgrade/recovery and remaining M1 delivery gates are still open. Independent physical-host/off-host storage qualification, Android full-VM cycles and active-I/O failure qualification remain open under M0; this network smoke does not close them.
