# Guest egress abuse procedure (capped beta)

Status: DRAFT procedure for the capped beta, written under the owner's decision
of 2026-12-05 ([decisions brief N1](../decisions-brief.md#networking)): guest
DNS to `1.1.1.1:53` and TCP 80/443 to any public IPv4 host stay open under the
per-guest limits, with this abuse procedure. An allowlist proxy is to be chosen
before an open beta. Register rows: [SEC-06](../security/findings-register.md#sec-06)
(the egress model) and [SEC-25](../security/findings-register.md#sec-25) (real-guest
lab evidence, still missing). Nothing on this page has been drilled on an
installed node.

## What a guest can reach

For every guest with `restricted_ipv4_egress` networking, the per-guest nft
table in its VM network namespace (`networkPolicy`,
`internal/hostruntime/network_policy.go`) allows only:

- DNS to `1.1.1.1`, UDP and TCP port 53, with any query (so DNS tunnelling is
  possible within the limits);
- TCP ports 80 and 443 to any IPv4 address outside the denied private,
  link-local and metadata ranges.

Everything else from the guest is dropped and counted. Guest IPv6 is dropped.
Each guest is policed by its own limits ([guest network limits](guest-network-limits.md)):
by default 50 Mbit/s egress, 20 000 packets/s, 100 new flows/s and 1 024
concurrent flows. These bound how much one guest can send. They do not stop a
guest from sending abusive traffic within them: spam over web mail APIs,
credential stuffing, scraping, attacks on web servers, phishing pages fetched
or relayed, or command-and-control traffic.

## Detection signals

**There is no Prometheus series for per-guest network traffic or drops.** The
node agent and control plane export no limiter metrics
([observability](../observability.md)). The signals that exist are:

| Signal | Where | What it suggests |
| --- | --- | --- |
| An abuse report from outside (the hosting provider's abuse desk for the node's public IP, a blocklist, a target's operator) | The abuse contact below | The usual first signal. Note the UTC time, destination address and port, and the node's public IP |
| `egress_rate_drops`, `egress_packet_drops` rising | The guest's VM-namespace inet table | The guest is sending at its bandwidth or packet limit (bulk upload, flooding) |
| `conn_rate_drops`, `conn_limit_drops` rising | Same table | Many new flows or many concurrent flows: scanning, credential stuffing, a flood of HTTP requests |
| `other_drops` rising | Same table | Attempts to ports other than 53/80/443, or DNS to other resolvers (for example SMTP on 25, SSH scanning) |
| `private_drops`, `host_drops` rising | Same table | Probing of private ranges, metadata addresses or the host |
| `ip_spoof_drops`, `mac_spoof_drops`, `arp_spoof_drops`, `arp_malformed_drops` rising | Inet and `arp` tables | Source spoofing: the guest is hostile, not merely busy |
| Host `nf_conntrack_count` near `nf_conntrack_max` | `/proc/sys/net/netfilter/` on the node | Flow exhaustion across guests; the node diagnostics bundle reports `nf_conntrack_max` |
| `NetworkEvidence.counters` | Runtime and qualification evidence | Counters at launch only, not live; not a detection signal |

The counters are cumulative since the allocation was set up. Read them twice, a
minute apart, and compare.

### Reading the counters (read-only)

On the node, as root. `ID` is the network allocation ID, which is the
operation ID of the start or resume that set up the guest's network; each
guest has a namespace `ac-persistent-$ID` and a table `acpn_` plus the first 12
characters of `ID` (the same reads as the [LW6 runbook](../runbooks/lw6-hostile-guest-network.md#host-reads-payload-bodies-for-g2)).

```bash
ip netns list | grep '^ac-persistent-'                    # one namespace per guest
NS=ac-persistent-$ID; T=acpn_${ID:0:12}
ip netns exec "$NS" /usr/sbin/nft -j list table inet "$T"  # limiter and drop counters
ip netns exec "$NS" /usr/sbin/nft -j list table arp  "$T"  # ARP guard counters (newer allocations)
ip netns exec "$NS" cat /proc/sys/net/netfilter/nf_conntrack_count
cat /proc/sys/net/netfilter/nf_conntrack_count /proc/sys/net/netfilter/nf_conntrack_max
```

**Only read.** Do not add, change or delete rules, tables, namespaces or
sysctls by hand. The table's digest is re-verified on every preflight,
recovery and teardown, so a manual change fences the allocation and the
machine then needs operator recovery.

### From a report to a guest

1. If the flow is still live, find its original source in the host
   namespace's connection tracking, for example
   `conntrack -L -d <destination address>` (from `conntrack-tools`, if
   installed) or `grep <destination address> /proc/net/nf_conntrack`.
2. `ip route get <original source>` names the host-side link of that guest
   (`acpo` plus the first 10 characters of the allocation ID).
   `ip -d link show dev <link>` shows its alias, `agents-cloud:<allocation ID>`.
3. If the flow is over, there is no flow log: the product records no
   per-guest connection history. Compare every guest's counters instead, and
   look for the guest whose limiter or drop counters move.
4. Map the allocation ID to the machine and project with a read-only query on
   the control-plane database:

   ```sql
   SELECT o.project_id, o.action, i.machine_id
   FROM operations o LEFT JOIN machine_incarnations i ON i.operation_id = o.id
   WHERE o.id = '<allocation ID>';
   ```

## Steps

1. **Record.** Open an incident note: report time, source of the report,
   destination, node, the counter readings and conntrack lines you used. Keep
   no tenant payloads, disk or memory contents. Do not copy them as evidence
   without the owner's decision.
2. **Identify** the guest, machine and project as above. If you cannot tie the
   traffic to one guest, say so in the note and do not act against a guess.
3. **Contain.** Stop the machine; teardown deletes its network table and
   namespace, which ends its egress.
   - A platform administrator is not a project member, so the stop API refuses
     them. Either ask a project owner to stop it, or add yourself to the
     project as `operator` (`shapebox user member-set`,
     [project membership](../runbooks/project-membership.md)), then
     `shapebox user stop`. Both are recorded in the audit log. Remove your
     membership afterwards.
   - If the account is compromised or the tenant is the abuser, disable it
     with `shapebox user user-disable` ([account disable](authentication-policy.md#account-disable)).
     This revokes its sessions; it does not stop machines, and other members
     of the project can still start them. Remove or disable them too if needed.
   - There is no per-guest network quarantine command and no way to cut one
     guest's egress while it keeps running. Stopping is the only supported
     containment. To keep new machines off a node during an incident,
     `shapebox user node-maintenance-set` can cordon it; that does not stop
     running guests.
4. **Notify.** Tell the project owner what was stopped and why. Answer the
   reporter or the hosting provider's abuse desk within the provider's
   deadline, with what was found and done, without tenant data.
5. **Decide.** The owner decides whether the tenant may continue, and whether
   the project needs tighter limits. Tighter limits are a new runtime profile:
   register a new template and re-qualify the node
   ([configuring a profile](guest-network-limits.md#configuring-a-profile)).
6. **Close.** Record the outcome in the incident note. If the same pattern
   repeats, revisit the egress model: N1 keeps the allowlist proxy as the
   condition for an open beta.

## Contacts

The owner fills these in before the beta opens. Do not use personal addresses
in this repository; link to where the owner keeps them.

| Role | Contact |
| --- | --- |
| Abuse contact published for the nodes' public IPs (hosting provider records) | `<OWNER TO FILL IN>` |
| Platform on-call (the O1 alert receiver) | `<OWNER TO FILL IN>` |
| Hosting provider abuse desk and its reply deadline | `<OWNER TO FILL IN>` |
| Escalation for legal requests | `<OWNER TO FILL IN>` |

## Gaps

- No exported metric or alert for per-guest drops or limiter hits; detection
  needs a manual read on each node.
- No per-guest flow log, so past traffic cannot be traced to a guest once its
  conntrack entries expire.
- No quarantine that keeps a machine running without egress.
- None of this has run with a real Firecracker guest on a lab host
  ([SEC-25](../security/findings-register.md#sec-25)); the limits have rule-level
  and container-kernel evidence only.
