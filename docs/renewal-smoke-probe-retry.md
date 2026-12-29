# Renewal smoke: tolerating a transient allow-probe failure (design)

**Status: option (a) implemented for the release after REV_S3** (section 10;
the lab02 acceptance in section 7 is pending,
[runbook](runbooks/renewal-allow-probe-retry-lab.md)). REV_S3 (`3cadf7d1`)
and its helper pair A3/B3 are frozen and do not change. The recommended option changes the helper, the shared receipt type
and the smoke profile. It therefore needs a helper, node-agent and
control-plane rebuild and a re-pin in the next release.

Code references were written against `codex/network-retention-integration` at `0996befc`; unpinned ones name current lines, and one followed by "at `<commit>`" keeps that commit.

Inputs:
- the crash diagnosis, [m5-node-renewal-crash.md](m5-node-renewal-crash.md) (#594);
- the lab02 observation, [m5-lab02-node-journal-2026-11-23.md](reports/m5-lab02-node-journal-2026-11-23.md) (#599);
- the fixes and their reviews: #596 (whose author recommended the retry), #606,
  #620, #624 and #625;
- the code in `internal/hostruntime`, `internal/localhelper`,
  `internal/nodeclient`, `internal/enrollment` and `internal/httpapi`.

## 1. The failure, exactly (#599)

On lab02 (release B2, helper `cc3de14f…`, node generation `9d7c6363…`):

- The last good renewal: challenge `6b9c572d…` was issued at 09:58:16.72Z and
  accepted at 09:58:33.28Z. That is 16.6 s from challenge to acceptance, and
  the acceptance was valid until 10:13:33.28Z.
- Challenge `0aff1a8e…` was issued at 10:12:44.24Z, 49 s before that validity
  ended. Its smoke ran from 10:12:45.93Z to 10:12:56.05Z (10.1 s).
- The receipt was clean but failed:
  ```
  receipt operation=0aff1a8e… version=2 scope=linux_smoke_only ready=no success=no error_code=smoke_failed
  evidence vm_state=empty guest_ready=yes … block_probe_verified=yes cleanup_verified=yes …
  evidence storage mode=xfs_reflink_v1 … (every flag yes)
  evidence network mode=restricted_ipv4_egress failed_stage=dns-allow dns=no http=no tcp_443=no private_denied=no … ipv6_denied=no
  ```
  The **first** guest internet probe failed. That probe is
  `/bin/busybox nslookup example.com 1.1.1.1`, run in the guest through the
  vsock exec with a 3,000 ms bound. Every flag after it is `no` only because
  the probe loop returns at the first failure
  (`internal/hostruntime/network_pool_linux.go:1232-1240` at `0996befc`). The same probe had
  passed 14.5 minutes earlier.
- On B2 the node agent then exited 1
  (`qualification smoke failed; retained receipt requires recovery`) six
  times, and systemd's start limit stopped the unit at 10:14:03Z.

**What is fixed, and what is not.** #596 made this state non-fatal. #606,
#620, #624 and #625 closed the neighbouring restart and recovery loops. The
agent now stays up and keeps heartbeating, and revocation still exits 77. But
a **single transient allow-probe failure still fails the whole renewal**:
- the failed receipt is retained and never replaced
  (`internal/nodeclient/qualification.go:657`);
- the node goes to `Validating` when the previous acceptance's `valid_until`
  passes (`internal/machines/resource_capacity.go:20`);
- it stays there until an operator stops the unit and runs
  `node-agent qualification-recover`, or until the host generation changes.

At about 99 renewals a day, every external DNS, HTTP or TCP/443 blip that
lasts a few seconds becomes an operator page and a readiness outage.

## 2. Facts the options must respect

| Fact | Where |
| --- | --- |
| Allow probes, in order: `dns-allow` (`nslookup example.com 1.1.1.1`), `http-allow` (`wget -T 2 … http://example.com`), `tcp443-allow` (`nc -w 1 1.1.1.1 443`). Each is one guest exec. The first failure ends the probe and sets `failed_stage` (since option (a), a qualification-lane smoke that opts in may retry one failed allow probe once, §10, `internal/hostruntime/network_allow_probe.go:57-63`) | `network_pool_linux.go:1232-1240` at `0996befc`; the same sequence in the plain smoke, `internal/hostruntime/network_linux.go:340-351` |
| Deny probes pass only when the command **fails and** a drop counter **increased**: `private-deny`, `metadata-deny`, `gateway-deny`, `port-deny`, `inter-vm-deny`, `spoof-ip-deny`, `ipv6-deny`, `spoof-mac-deny` | `negative`, `network_pool_linux.go:1477-1529` |
| Configuration steps mutate guest or host state: `gateway-mac-observation`, `net-config`, `spoof-ip-config`, `ipv6-config`, `restore-ip`, `restore-network` | same function |
| The renewal smoke runs in the qualification lane, whose network is a `PersistentNetwork` (`qualificationNetwork`). `PersistentNetwork.Probe` is **also** the probe of persistent sessions and checkpoint resume | `qualification_lane.go:64-70`, `runner_linux.go:328-333`, `persistent_linux.go:514-528` |
| Guest exec bound: 3,000 ms per command inside the guest (`TimeoutMS`). The host side caps each request at **5 s** (`guestRequest`'s own `context.WithTimeout`), so a command result (not a transport error) can arrive up to 5 s after the request, not 3.0–3.5 s. The probe exec distinguishes a transport failure (`guestRequest` error) from a command result (`ExitCode`, `TimedOut`, `Canceled`, `Truncated`) | `network_pool_linux.go:1626-1654`, `guestclient.go:15-17,55-66` |
| **A claim has two nft tables with the same name** `acpn_<id12>`: the VM-namespace table (input and forward chains `policy drop`, every drop rule counted) and the host-namespace table (`policy accept`, with its own counted `private_drops`, `host_drops` and `other_drops` rules and the NAT chain). `smokeNetwork.counters` reads **only the namespace table**, and returns every named counter in it: `private_drops`, `host_drops`, `other_drops`, `ip_spoof_drops`, `mac_spoof_drops`, `mac_spoof_ipv4_drops`, `ipv6_drops`, and the five limit counters (`egress_rate_drops`, `egress_packet_drops`, `conn_rate_drops`, `conn_limit_drops`, `ingress_rate_drops`). `inter_vm_drops` is not an nft counter: `Probe` sets it to the constant 1 | `network_pool_linux.go:83,579-581,1005,1014,1507,1530`; `internal/hostruntime/network_linux.go:269-312`; `network_policy.go:58-122`; `network_pool.go:73-82` |
| In the VM-namespace guest egress chain, any guest packet that is not DNS to 1.1.1.1 or TCP 80/443 hits `counter name other_drops drop`. That includes the ICMP port-unreachable a guest sends when a **late UDP reply** arrives for a socket that has already closed | `network_policy.go:116-122` |
| **The node agent and the helper are one executable.** Both units run `/opt/shapebox-services/releases/<sha256>/node-agent` (`run` and `helper`). `shapebox node service-apply` installs both from one artifact and installs the smoke profile from a pinned plan file. The checkpoint-transition handoff replaces **both** unit files with the same target executable (it stops the node unit first, then the helper, then starts the target helper and node), and it pins `smoke-profile.json` unchanged | `serviceinstall/units.go:11,23,76,108-110`, `serviceinstall/apply.go:454,465-466,559-560`; `scripts/lab/checkpoint_transition_handoff.py:156-181,545-555` |
| Time bounds: the runner and journal contexts are 90 s, the helper handler 120 s, the node's helper client 125 s and `qualify` 150 s | `runner_linux.go:23`, `internal/hostruntime/journal.go:112`, `localhelper/smoke.go:51,70`, `nodeclient/qualification.go:594` |
| **One operation, one receipt.** The intent is written before the run, and the receipt with `writeExclusive` after it. A replay of the same operation ID returns the stored receipt. An intent without a receipt blocks the lane (`scanJournal`) | `internal/hostruntime/journal.go:94-131`, `internal/hostruntime/operations_journal.go:201-205` |
| The CP binds the receipt to the challenge: `operation_id` is the challenge ID; the challenge expires 5 min after issue; `completed_at − started_at ≤ 2 min`; the digest is `sha256(json.Marshal(receipt))`; the same digest is idempotent, a different one is `conflict` | `enrollment/qualification.go:136-196` |
| A new request key gets no challenge while another unaccepted, unretired and unexpired challenge exists for the epoch. **The count of live rows is capped at 1,024 per node.** At `0996befc` every challenge was a permanent row and no code deleted `node_qualifications` rows; since #632 each `Challenge` first moves old rows into tombstones (§8) | `enrollment/qualification.go:91-96` at `0996befc`; `internal/enrollment/qualification.go:105,117-119`, `internal/enrollment/qualification_retention.go:113` |
| The original build started renewal at the first accepted heartbeat with `valid_until − now ≤ 60 s`. The measured build paused 30 s **after** each iteration, and an iteration also spends time on the heartbeat, the helper generation probe and lifecycle reconciliation. So a renewal starts with at most 60 s and **more than (30 s − the previous iteration's own duration)** of validity left: about 30 s only while iterations are short. lab02's last one had 49 s | `nodeclient/qualification.go:729`, `cmd/node-agent/main.go:30,595-723` |
| **Strict decoding everywhere.** Every reader of a receipt uses `DisallowUnknownFields`: the node for the helper's smoke, lookup and provenance replies (one decoder, `localhelper/client.go:132`); the CP for the result request (`httpapi/server.go:441-455`, 16 KiB body) and for the provenance authorization, whose `QualificationProvenance` embeds the receipt (`httpapi/qualification_provenance.go:26`, `internal/httpapi/checkpoint_transition.go:92-100`, 1 MiB); the CP's restart path, which re-reads the stored receipt JSONB (`machines/restart_generation.go:53-60`, 64 KiB). The node's `identity.json` (`nodeclient/client.go:421`), the helper journal (`hostruntime/profile.go:20-30`, used by `scanJournal`), the helper's provenance sidecars (which embed the receipt) and the smoke profile (`LoadProfile`) are strict too. Durable helper records embed the `Profile` as well (`hostruntime/reboot_retirement.go:227`, `fleet_profile`) | as listed |

## 3. Options

### (a) Bounded allow-probe retry inside the smoke (helper change)

In `PersistentNetwork.Probe`, an allow probe whose command failed is run once
more, after a short pause, within the same microVM, network claim and
operation. One receipt still records the outcome, and that receipt says that a
retry happened.

### (b) Automatic retirement of a clean failed receipt, then re-qualification (node change)

When `qualify` holds a clean failed receipt (`cleanup_verified=yes`), the agent
would run the retirement half of `RecoverQualification` by itself, archive the
receipt, take a fresh request key and challenge, and run a whole new smoke.
This would be rate-limited.

### (c) Re-run the whole smoke inside the helper (rejected)

Re-run the microVM under the same operation ID before writing the receipt.
This doubles the time to about 33 s or more. It also conflicts with the
per-operation network claim (`ac-qualification-<id>`, absent-path checks in
`runner_linux.go:60-64`) and with the pool history. Every stage would be
retried, including the deny stages, which section 4.1 rules out. It is not
considered further.

### (d) Renew earlier (complement only)

The original proposal would raise the 60 s renewal lead (`internal/nodeclient/qualification.go:729`), for example to 120 s.
This buys time for (a) or (b). It also adds about 7 % more renewals, and so
more rows against the CP's 1,024 cap. On its own it does not fix anything,
and it is not needed for (a) (section 5.3).

### (e) Different or lab-local egress targets (listed only)

Retrying against a second resolver, or probing a lab-local target instead of
the public internet, changes what the allow probe proves and what the
firewall policy must allow. That is a policy decision, outside this change.

## 4. Comparison

### 4.1 Security: a retry must never turn a real egress or isolation failure into a pass

**Allow probes may retry.** They are positive reachability assertions.
- A retry runs the **same argv against the same target**. It can turn a
  false negative into a pass only by actually reaching `1.1.1.1:53`,
  `example.com:80` or `1.1.1.1:443`.
- It asserts nothing about isolation. Isolation is proven only by the deny
  probes that follow, and `NetworkEvidence.Passed` still requires every deny
  flag and every drop counter (`internal/hostruntime/types.go:103-105`; plus `inter_vm_drops` and
  `mac_spoof_ipv4_drops` in `persistentNetworkPassed`).
- Their only failure source that is not a host defect is the public internet,
  which is what makes them flaky.
- Attempt 2 opens a **new** socket or connection (new source port, new DNS
  query ID). A late reply to attempt 1 goes to a closed port, so it cannot
  satisfy attempt 2. A pass on attempt 2 is fresh reachability, not a stale
  answer.

Even so, the retry needs two guards:
1. **Retry only a command failure, never a transport failure.** The first
   attempt must have returned a well-formed exec result with `ExitCode≠0` or
   `TimedOut`, within **3,500 ms** of the request (measured on the host; the
   host cap is 5 s, section 2). `Canceled`, `Truncated`, oversize output, a
   `guestRequest` error, a vsock handshake failure, a rejected response and a
   result slower than 3,500 ms all mean the guest agent or the VM is failing
   or overloaded, not the egress path. They are final. Excluding them is
   correct: none of them is evidence about egress, a guest-agent fault would
   also break every later probe, and retrying them would only stretch the
   time budget.
2. **Retry only if no counted drop happened since the allow probes began.**
   - *Which counters.* The full counter maps of **both** claim tables: the
     VM-namespace table (`n.net.counters`, all 12 named counters listed in
     section 2) and the host-namespace table of the same name (read with
     `n.net.run` instead of `n.net.ns`, as `network_pool_linux.go:581`
     already does). The comparison is exact equality of the key set and of
     every value. A missing or extra key, a decrease (a table recreated or
     counters reset) and a read error all count as "changed". Reading only
     the namespace table, as the deny probes do, would miss a drop by the
     host-side table's own `other_drops`/`private_drops` rules.
   - *When.* The baseline is read once, after `net-config` and before
     `dns-allow`. The comparison read is taken **after the 1 s pause,
     immediately before attempt 2**, not immediately after attempt 1. A
     packet still queued in the TAP when attempt 1's result returns, or the
     ICMP port-unreachable that a late DNS reply triggers in the guest
     (counted in `other_drops`, section 2), is then seen and refuses the
     retry. One baseline for all three allow probes also costs only one
     extra pair of reads on the success path.
   - *What it proves.* If any counter changed, the claim's own firewall
     dropped traffic during allow probes that should only send allowed
     traffic. That is a policy fault or unexplained guest traffic, not an
     internet blip, and a later pass would only show that enforcement is not
     deterministic. Such a failure is final. "Unchanged" proves less: no
     **counted** rule of this claim dropped anything. Drops outside these two
     tables (conntrack, kernel routing, the host's or the lab parent's own
     firewall, upstream) are invisible to it. That is acceptable because an
     allow pass certifies no isolation property, so a missed local drop costs
     at most a masked availability fault.
   - *Scope, reset and wrap.* Both tables belong to this claim alone
     (`acpn_<id12>`, created for this operation and deleted at cleanup), so
     another tenant cannot move them. Packet counters are `uint64` and cannot
     wrap in a smoke. Nothing in the helper resets or recreates a claim table
     while `Probe` holds `n.mu`; a root operator running `nft reset` on the
     host is outside the threat model. A reset would show as a decrease
     unless exactly compensated within one second, and the receipt's
     monotonic cross-check (section 5.2) detects a later reset unless the
     counter regrew past its old value by the final deny read.
   - *Cost of a false "changed".* Availability only: the smoke fails as
     today. Unrelated guest network traffic (for example IPv6 router
     solicitations on an image that does not disable IPv6, or a time
     daemon) would refuse every retry. The network-rebind rootfs disables
     IPv6 (`build-linux-rootfs.sh:312`); lab acceptance must show the
     counters are quiet during the allow probes on the qualified image
     (section 7).

**Residual: a stray drop can credit a later deny probe** (fixed in source
after this design, without the policy change below: see
[SEC-59](security/findings-register.md#sec-59)). A deny probe passes
on "command failed **and** its counter increased". The counters are shared:
`port-deny` uses `other_drops`, and after `restore-ip` (original address,
spoofed MAC) any guest IPv4 packet lands in `mac_spoof_ipv4_drops`, the
`spoof-mac-deny` counter. (During `spoof-ip-deny` the guest no longer holds
its original address, so a late reply to it draws no ICMP.) So an unrelated
drop that lands in a deny probe's window can satisfy that probe's counter condition even if the probe's own
packet was not dropped by the counted rule. The realistic source is a DNS
reply that arrives after its socket closed: the guest answers with an ICMP
port-unreachable that the egress chain drops into `other_drops`. This exists
today, without any retry (a duplicate DNS reply after a passing `nslookup`).
The retry makes it **more likely**, because it is used exactly when a reply
was slow, and a reply more than about 1 s late (after the pause read)
arrives during the following probes. Masking an isolation defect this way
needs three things in the same smoke: a policy defect that lets the deny
probe's packet out, a destination that does not answer (so the command still
fails), and a stray drop in that probe's ~1 s window. The next renewal, a
quarter of an hour later and normally without a retry, would detect the
defect. This design accepts that residual for this release. It must be stated
in `docs/security/threat-model.md`, and the lasting fix needs its own
decision, because it changes the policy text and so every claim's policy
fingerprint (`TestPoolFingerprintBindsPolicyNotCounters`): a dedicated
counted rule for guest ICMP errors (`icmp_error_drops`) before the catch-all
in `guest_egress`. That takes the stray out of `other_drops`. It does not
help `spoof-mac-deny`, whose prerouting rule sees the packet first, but that
window is about 10 s after the allow probes, so only a much later reply
reaches it.

**Deny probes must never retry.**
- A deny probe passes on "command failed **and** counter increased". Suppose
  attempt 1 connects, so forbidden traffic left the guest: a real isolation
  hole. Attempt 2 could then fail and raise the counter. A retry would record
  that hole as a pass. Any single forbidden connection is a failure, so the
  first result is final.
- The counters are cumulative, so attempt 1's increment could also satisfy
  attempt 2's check.
- Deny probes do not depend on the internet. The packets are dropped
  locally, before routing (the `inter-vm-deny` comment, `:1271-1272`). So
  there is no transient cause to tolerate: a deny result that flaps is itself
  an isolation defect.

**Configuration steps must never retry.** `net-config`, `spoof-ip-config`,
`ipv6-config`, `restore-ip`, `restore-network` and `gateway-mac-observation`
are local and deterministic, and they are not idempotent (for example,
`ip addr add` of an address already present fails). A retry could also run on
partly applied guest state.

**(b) as framed in the brief is worse here.** It treats every clean failed
receipt the same way, including one whose `failed_stage` is a deny probe. An
isolation hole that shows up 1 time in N would be laundered: the next
automatic qualification passes and the node becomes Ready again, where today
it stays `Validating` until an operator looks. A safe (b) has to be limited
to allow-stage failures, which means trusting `failed_stage` and reusing (a)'s
classifier, at a much higher cost.

### 4.2 CP receipt semantics and the 5-minute challenge expiry

| | (a) | (b) |
| --- | --- | --- |
| Challenges per renewal | one, unchanged | two or more: retire, then a new key and challenge |
| `node_qualifications` rows | unchanged | one extra permanent row per blip, against the per-node lifetime cap of 1,024 |
| Receipt binding | unchanged: same operation ID, one receipt, digest over the full receipt including the retry record | the first receipt is retired and archived, and a second receipt is accepted |
| 5-minute expiry | adds at most 5 s to a smoke that has more than 4 min of margin | retire plus a new challenge and smoke: about 30 s, still within 5 min |
| `completed_at − started_at ≤ 2 min` | about 22 s at worst | each smoke on its own; unchanged |
| CP code | none, apart from the shared type (the field decodes, and `ValidQualificationEvidence` checks it) | none; uses `/qualification/retire` and `/status` |
| Explicit-recovery contract | unchanged | relaxed: "explicit recovery" becomes automatic for one class (`docs/architecture/qualification-recovery.md:17-19`; the #596 review: "relaxes the explicit-recovery contract and needs its own design decision") |

### 4.3 Time budget

The [current heartbeat schedule](generation-measurement.md#heartbeat-timing)
counts inline work toward the interval. The following timing calculation
applies to the original build only.

A renewal starts with more than about 30 s of validity left while loop
iterations are short (section 2; the bound is 30 s minus the previous
iteration's duration). A clean pass took 16.6 s from challenge to acceptance,
so the margin today is about 13 s, less whatever the previous iteration spent
on reconciliation. The margin is an availability property, not a safety one:
an acceptance that lands after the previous `valid_until` gives a short
`Validating` gap that ends at acceptance, and the CP does not refuse a late
receipt for that reason (only the 5-minute challenge expiry applies).

- **(a)**, worst case for one retry, as an increment over the same smoke with
  no failure: the failed attempt (at most 3,500 ms, because a slower result is
  final, guard 1 in section 4.1; without that guard the host cap would allow
  5 s), then the 1.0 s pause, then one comparison read of the two tables
  (tens of ms). The retry attempt takes the place of the normal attempt, so
  it is not added. That adds **≤ 5 s**. On the success path the opt-in costs
  one baseline read of the two tables per smoke (tens of ms). Against the
  observed 16.6 s that gives about 21.6 s and a margin of about 8 s. With at
  most one retry per smoke (section 5), the bound holds whichever allow probe
  fails.
- **(b):** the failure is detected at about 10 s, then retire, a new
  challenge, and a full 16.6 s smoke. That is about 28 s or more, and usually
  at the next heartbeat (30 s later) unless it runs in the same iteration. It
  would overrun the validity in most cases, so **(b) almost always leaves a
  readiness gap**. Avoiding it needs (d).

### 4.4 Crash-safety

- **(a)** keeps the retry entirely in memory, inside one `Run`, between the
  durable intent and the durable receipt:
  - A crash, kill or power loss during the pause or the retry is the same
    state as a crash during any probe today: an intent with no receipt, which
    blocks the lane and needs the existing recovery (`internal/hostruntime/operations_journal.go:201-205`).
  - `writeExclusive` still writes at most one receipt.
  - A replay returns exactly that receipt, with its retry record.
  - On the node, `Started` is still durable before the smoke, and the lost-reply
    resume is unchanged.
  - The invariant "a clean failed receipt is never replaced" still holds: a
    retried pass is the first and only receipt of its operation.
- **(b)** puts the retirement state machine in the hot loop: the `RetirementKey`
  marker, the CP status and retire calls, and archive-then-clear. The #606
  review and #624 found two permanent traps in exactly this code within the
  last two days. Automating it adds a new crash window to every blip: between
  the retire and the new challenge, and between the archive and progress
  publication.

### 4.5 Helper/agent version skew

REV_S3's A3/B3 helpers are frozen. Any helper change ships in the next release.

The compatibility comparisons here isolate the retry change. They assume
the receipt omits the later `network.ipv6_observation` diagnostic. An
`ipv6-deny` failure can carry that field independently of retries, and
[older strict readers reject it](operator/upgrade.md).

- **(b)** is node-only, so it works with A3/B3 helpers and an unchanged CP.
  This is its real advantage.
- **(a)** adds an evidence field. The strict decoders in section 2 decide what
  happens to each component pair:

  | Writer → reader | Receipt without a retry | Receipt with a retry |
  | --- | --- | --- |
  | new helper → old node | **byte-identical** (the field is `omitempty`), so accepted | `invalid helper response`. The node retries the smoke at each heartbeat, and the helper replays the same receipt. After the challenge expires, `qualification-recover` cannot read the receipt either (the lookup reply is strict too), and provenance binding fails the same way. **Stuck: never accepted, and recovery fails.** |
  | new node → old CP | byte-identical, so accepted | 400 `invalid_request`, which the node defers as `qualificationRefused` (#606). Not Ready, then the expired-challenge state. Fails closed, and recoverable once the CP is upgraded. The CP's provenance authorization and restart path would refuse the same way, but they are never reached without an acceptance |
  | new node → older node agent reading `identity.json` (rollback) | identical | `invalid node state` at `Open`. Node rollback is not a supported procedure (`docs/operator/upgrade.md`: fresh install only) |
  | newer helper journal or provenance sidecar → older helper (rollback) | identical | `scanJournal` refuses the receipt and the lane blocks; a transition, retirement or ordinary-resume read of the sidecar refuses too. Same class as the existing retention rollback note in `upgrade.md` |
  | opt-in profile → older helper (rollback, including a handoff to an older target binary) | — | the strict `LoadProfile` refuses the profile, so the target helper does not start and the handoff stops there. Fails closed, before any receipt |

  **The first row cannot be reached by any existing path.** The draft said a
  helper-only checkpoint transition puts a new helper behind an unchanged
  node agent. The code says otherwise (section 2):
  - the node agent and the helper are the same executable, and every
    installer (`shapebox node service-apply`, the lab install tools) installs
    one artifact for both units;
  - the checkpoint-transition handoff replaces **both** unit files with the
    same target executable, stops the node unit before the helper, and starts
    the node only after the target helper is running. No old node agent ever
    talks to the target helper;
  - the handoff requires a SHA-256 pin of `smoke-profile.json` among its
    configuration pins (`scripts/lab/checkpoint_transition_handoff.py:164-170`), checks
    the installed bytes against it, and never writes it: it replaces only the
    two units and the preflight, and the preflight may change only the
    node-agent artifact. So a handoff can neither enable nor disable the
    opt-in;
  - the CP-side checkpoint-transition protocol installs nothing on the host.

  Only a manual operator swap of one unit's binary could produce the pair,
  which no procedure supports. The opt-in (section 5.4) is still required,
  for two other reasons: it keeps every receipt of an install that did not
  opt in byte-identical to REV_S3's, and it gives the CP-first rule a switch
  that the operator controls (row 2).

### 4.6 Observability

- **(a):** the receipt itself records each attempt (section 5.2). The receipt
  is stored in the helper journal, in the node's progress and history archive,
  and in the CP row (`node_qualifications.receipt`). The helper logs one
  structured event per retry or refused retry, and the node logs and counts
  accepted retried receipts. Retried passes can be told apart from clean
  passes for as long as the history is kept.
- **(b):** each blip leaves a retired failed receipt in the history and a
  second accepted receipt. That is visible, but more costly to read, and it
  consumes history (CP rows and the node's archive).

### 4.7 Coverage

- (a) covers only a short failure of **one** allow probe: a few seconds of DNS,
  HTTP or TCP/443 loss. It does not cover a second allow failure in the same
  smoke, a longer outage, or a storage, guest-boot or cgroup failure.
- (b) covers every clean failure, but a deny failure must not be covered
  (section 4.1).

An egress outage longer than a few seconds is arguably a correct reason to
withhold readiness: guests on that node cannot reach the internet either.

### 4.8 Verdict

| Criterion | (a) | (b) |
| --- | --- | --- |
| Security | safe with the guards in 4.1; one stated residual (a stray drop crediting a deny probe), made more likely but not created by the retry | unsafe unless limited to allow stages |
| CP semantics, expiry | unchanged | extra challenges and permanent rows; relaxes explicit recovery |
| Time | ≤ 5 s; no readiness gap while the ~13 s margin holds, otherwise a short self-ending gap | readiness gap almost always, without (d) |
| Crash-safety | no new durable state | adds retirement crash windows to the hot loop |
| Version skew | needs CP-first rollout and an opt-in gate; no existing path pairs a new helper with an old node agent | none; node-only |
| Observability | exact per-attempt record in the receipt | archive and log entries |
| Coverage | single short allow blip | every clean failure, too broad |

## 5. Recommendation: option (a), with these exact bounds

### 5.1 The rule

In the qualification lane's `PersistentNetwork.Probe` only, and only when the
smoke profile opts in (section 5.4):

| Bound | Value |
| --- | --- |
| Stages that may retry | `dns-allow`, `http-allow`, `tcp443-allow` only |
| Attempts per allow probe | **at most 2** |
| Retries per smoke | **at most 1** in total. After one retry is spent, a later allow failure is final |
| Pause before the retry | **fixed 1,000 ms**, context-aware (cancellation during the pause ends the probe with the first failure, and no retry runs) |
| Per-attempt bound | unchanged: the guest exec's 3,000 ms `TimeoutMS`, the host's 5 s request cap, and the probe's own `-T 2` and `-w 1` |
| Retry precondition 1 | the first attempt is a **command failure**: a well-formed exec result with `ExitCode≠0` or `TimedOut`, returned within **3,500 ms** of the request, and not `Canceled` or `Truncated`, oversize, slower, or a transport, handshake or response error |
| Retry precondition 2 | **counters unchanged**: the full counter maps of both claim tables (VM namespace and host namespace), read once after `net-config` and again after the pause just before attempt 2, have the same keys and values. A missing or extra key, a decrease or a read error counts as a change |
| Retry precondition 3 | at least 30 s left on the run context's deadline (90 s). Today this always holds; it is a guard |
| Total added wall time | **≤ 5 s** per smoke (one failed attempt ≤ 3.5 s, plus the 1 s pause, plus one comparison read); on the success path, one baseline read |
| Never retried | every deny probe, every configuration step, any stage outside the qualification lane (persistent sessions and checkpoint resume keep single-shot probes) |

### 5.2 What the receipt records

A new optional field in `NetworkEvidence`:

```go
// AllowRetry records the one allow-probe retry of this smoke. It is absent
// when no probe was retried, so such receipts are byte-identical to before.
AllowRetry *AllowProbeRetry `json:"allow_retry,omitempty"`

type AllowProbeRetry struct {
	Stage     string `json:"stage"`      // dns-allow | http-allow | tcp443-allow
	BackoffMS int64  `json:"backoff_ms"` // the configured pause: 1000
	// Both claim tables, keys "ns/<counter>" and "host/<counter>".
	CountersBaseline map[string]uint64   `json:"counters_baseline"` // after net-config
	CountersAtRetry  map[string]uint64   `json:"counters_at_retry"` // after the pause, before attempt 2
	Attempts         []AllowProbeAttempt `json:"attempts"`          // exactly 2, in order
}
type AllowProbeAttempt struct {
	ExitCode   int   `json:"exit_code"`
	TimedOut   bool  `json:"timed_out"`
	DurationMS int64 `json:"duration_ms"` // the exec round trip, measured on the host
	Passed     bool  `json:"passed"`
}
```

For each retry, the receipt therefore records:
- the stage and the pause that was applied;
- both counter snapshots, so a verifier recomputes precondition 2 instead of
  trusting a helper-computed boolean (the draft had a per-attempt
  `drop_counters_unchanged` flag, which an auditor could not check and whose
  meaning for attempt 2 was undefined);
- for each attempt, in order: its exit code, timeout flag, duration and
  whether it passed.

Not recorded:
- **stdout or stderr.** The bound diagnostic text stays in the helper's error
  path, as today. This keeps the receipt small and free of guest output. The
  record adds about 1.5 KiB (two maps of 18 counters each, plus two attempts),
  well under the CP's 16 KiB request bound, its 32 KiB marshal bound, the
  64 KiB helper-reply and restart-path bounds, and the provenance bounds. T23
  measures the largest record against the largest current receipt.
- **a record for a refused retry**, for example because counters moved or the
  failure was a transport error. That receipt is byte-identical to today's
  failed receipt. The helper's log carries the reason (section 5.5). This is
  an audit gap that matters for one case: a `counters_changed` refusal means
  the claim's own firewall dropped traffic during the allow probes, which is
  a reason to inspect the host, not to run `qualification-recover` at once.
  The receipt alone does not show it, so `docs/operator/nodes.md` must tell
  the operator to read the helper's `qualification_probe_retry` event before
  recovering an allow-stage failure.

**Consistency rule.** `NetworkEvidence.Passed` gains `allowRetryConsistent`,
so `ValidSmokeEvidence` and `ValidQualificationEvidence`, and with them the
CP's acceptance, provenance and restart paths and the node, enforce it. When
`AllowRetry` is present:
- `Stage` is one of the three allow stages;
- `BackoffMS == 1000`;
- `len(Attempts) == 2`;
- `CountersBaseline` and `CountersAtRetry` have exactly the same keys and
  values, and the key set is exactly the claim tables' counter names (a test
  pins the list against `poolPolicy`);
- every `ns/<name>` value in `CountersAtRetry` is ≤ the final
  `Counters[<name>]` (counters only grow; a reset before the last deny read
  fails this check);
- attempt 1 has `Passed=false`, `ExitCode≠0 || TimedOut`, and `DurationMS` in
  [0, 3500];
- attempt 2 has `DurationMS` in [0, 5000] (the host cap);
- if attempt 2 has `Passed=true`, then `ExitCode=0`, `!TimedOut`, and the
  stage's flag (`DNS`, `HTTP` or `TCP443`) is true;
- if attempt 2 has `Passed=false`, then `FailedStage == Stage`.

A passing network needs every flag and an empty `FailedStage`, so it implies
attempt 2 passed. A failing network may hold either form: attempt 2 failed at
the retried stage (T5), or attempt 2 passed and a later stage failed (T6). The
draft required `FailedStage == Stage` for every failing network, which
contradicted T6.

The rule is part of `Passed`, so it decides **passes** only. A failed receipt
is already not valid evidence; its record is audit information, and on the
node such a receipt is a clean failed receipt, as today. A record that breaks
the rule turns a passing network into a failing one, with the same result.

Sessions and checkpoint resume never retry, so their checks
(`persistent_status.go:12`, `internal/hostruntime/checkpoint_network.go:28`,
`checkpoint_transition_execution.go:97`, `checkpoint_network_linux.go:42`)
also require `AllowRetry == nil`.

What `dns=true` means changes from "passed on the first attempt" to "passed
on the first attempt, or on the recorded second attempt 1 s later". The
change is visible in the receipt, as the #596 review asked, not silent.

### 5.3 Why these numbers

- **2 attempts, 1 retry per smoke.** This covers the observed failure: one
  probe, once. It keeps the worst-case added time at ≤ 5 s, inside the
  smallest renewal margin of about 13 s (section 4.3). Two retries could add
  about 9 s and leave about 4 s of margin.
- **1 s fixed pause.** This was the #596 author's suggestion. The pause is
  long enough for a resolver retransmit or a NAT or path flap to clear. With
  one retry, jitter and exponential backoff have nothing to spread.
- **Original retry scope.** The retry fit the original 60 s lead.
  The [fourth Paris rehearsal](reports/r8-fresh-install-drill-2026-12-14-fourth.md)
  later measured successful smoke durations above 82 seconds. The
  [current scheduler](operator/nodes.md#qualification-renewal-timing)
  adapts to the last accepted duration independently of the retry policy.

### 5.4 Rollout and version skew

1. **The CP is first.** A CP of release R decodes and validates `allow_retry`.
   Upgrade the CP before any node runs a helper of release R.
2. **Opt-in through the smoke profile.** `hostruntime.Profile` gains
   `QualificationAllowProbeRetry bool` (`json:"qualification_allow_probe_retry,omitempty"`):
   - The retry runs, and the record can appear, only when it is true.
   - The smoke profile is read with the strict `LoadProfile`, so an older
     helper refuses a profile that sets the field. That makes it impossible
     to enable the retry on a helper that cannot do it.
   - The profile digest is part of the host generation, so enabling it causes
     a fresh qualification.
   - The install tooling sets the field only in a release-R install, which
     always installs the helper and the node agent together, because they are
     one executable (section 2). This covers `shapebox node service-apply` (the
     profile is a pinned plan file, `serviceinstall/apply.go:424`) and the lab
     install tools.
   - The enabling also changes the profile digest, and with it the host
     generation that RAM checkpoints bind (`upgrade.md`, "Suspended RAM
     checkpoints"). Enabling it on an existing installation is therefore a
     host change; with fresh installation as the only supported procedure,
     the field is set at install time.
   - **Resolved (was open for review): a helper-only checkpoint transition
     cannot install a profile with the field behind an older node agent.**
     The handoff pins `smoke-profile.json` by hash and never writes it, and
     it moves both units to the same target executable, stopping the node
     before the helper (section 4.5). So no admission check is needed. A test
     pins the handoff's refusal of a changed smoke profile (T31). If a later
     transition tool may change the profile or move only one unit, it must
     refuse an opt-in profile unless the node unit's target executable is
     release R or later.
3. **Without the opt-in,** the retry change adds no receipt fields. A
   golden test pins the REV_S3 fixture (section 7). See section 4.5 for
   the separate IPv6 diagnostic.

### 5.5 Observability

- **Helper:** one structured event per retry decision, on the same sink as
  `qualification_retention_incomplete`, using only constant strings and
  numbers:
  `{"event":"qualification_probe_retry","operation_id":…,"stage":…,"outcome":"passed|failed|refused|not_needed","refusal":"counters_changed|transport|slow_attempt|deadline|canceled|budget_spent","changed_counters":["ns/other_drops",…],…}`.
  `changed_counters` lists counter names only (from the fixed policy set),
  never values from the guest. Because a refused retry leaves no record in
  the receipt (section 5.2), this event is the only evidence of a
  `counters_changed` refusal. On an opted-in smoke with no allow failure,
  one `not_needed` event reports the counters that changed across the allow
  probes (normally none), which is the field evidence that precondition 2 is
  usable (section 7, lab acceptance 3).
- **Node agent:**
  - on accepting a receipt with `allow_retry`, it logs
    `Qualification accepted after allow-probe retry: stage=<stage> first_exit=<n> first_timed_out=<bool>`;
  - it adds the counter
    `shapebox_node_qualification_allow_retries_total{stage,result}`
    (the result is `accepted` or `failed`).
- **CP:** the record is stored in `node_qualifications.receipt`, and no CP
  code change is needed to keep it. A per-node rate of retried acceptances
  is the signal of flaky egress.
- **Lab observers:** `node-journal.sh` and `observe-qualification.sh` print
  `allow_retry=` from the receipt. They are pinned lab files, so this is a
  separate pins PR.

### 5.6 What remains after (a)

These still give the #596 state (not Ready, operator `qualification-recover`):
- two allow failures in one smoke;
- an outage longer than about 4.5 s (attempt 1, the pause and attempt 2);
- any non-network clean failure.

If the history then shows these often, the next step is a narrow (b′):
automatic retirement only of a clean receipt whose `failed_stage` is an allow
stage, rate-limited, with (d). That needs its own decision, because it relaxes
explicit recovery.

## 6. Code changes (for the implementation PR)

| # | File | Change |
| --- | --- | --- |
| 1 | `internal/hostruntime/types.go` | `AllowProbeRetry` and `AllowProbeAttempt` types; `NetworkEvidence.AllowRetry` (`omitempty`); `allowRetryConsistent` called from `Passed`; `Profile.QualificationAllowProbeRetry` (`omitempty`) |
| 2 | new `internal/hostruntime/network_allow_probe.go` | the constants (`allowProbeMaxAttempts=2`, `allowProbeMaxRetries=1`, `allowProbeBackoff=time.Second`, `allowProbeMinRemaining=30*time.Second`) and `runAllowProbes`, which takes the exec, the counter read and the clock as seams. It is pure logic and can be tested without Linux |
| 3 | `internal/hostruntime/network_pool_linux.go` | `poolProbeExec` returns a typed command-failure error (`exit`, `timed_out`, host-measured duration) that is distinct from transport errors. A counter read of both claim tables (`n.net.ns` and `n.net.run`, keys `ns/` and `host/`). `Probe` takes the baseline after `net-config` and calls `runAllowProbes` for the three allow stages only when the claim is a qualification claim and the profile opts in (set in `newProfilePersistentNetwork`, `:102`). The deny probes and configuration steps are unchanged |
| 4 | `internal/hostruntime/network_linux.go` | unchanged: the plain `linux-smoke` path keeps single-shot probes |
| 5 | `internal/hostruntime/persistent_linux.go`, `persistent_status.go`, `checkpoint_network.go`, `checkpoint_network_linux.go`, `checkpoint_transition_execution.go` | sessions and resume never opt in (a test pins this), and their network checks also require `AllowRetry == nil` |
| 6 | helper event sink | the `qualification_probe_retry` event |
| 7 | `internal/nodeclient/qualification.go`, `cmd/node-agent/main.go`, `cmd/node-agent/metrics.go` | the accept log line and the counter. No change to the deferral classes or the persisted format: the field rides inside `Receipt` |
| 8 | `internal/enrollment`, `internal/httpapi`, `internal/machines` | none beyond the shared type; tests only (acceptance, provenance authorization, restart-path re-read) |
| 9 | install tooling: the lab install tool (`scripts/lab/m5_lab02_install.py`, `smoke_profile()`, or its successor) and the documented plan input of `shapebox node service-apply` | writes `qualification_allow_probe_retry: true` in the smoke profile only for a release-R install |
| 10 | docs | `docs/operator/nodes.md` (what a retried acceptance looks like; that a single blip no longer needs recovery; that before recovering an allow-stage failure the operator reads the helper's `qualification_probe_retry` event, and a `counters_changed` refusal means inspect the host first); `docs/operator/upgrade.md` (CP first; profile opt-in; rollback notes, section 4.5); `docs/security/threat-model.md` (the stray-drop residual, section 4.1); a pointer in `m5-node-renewal-crash.md` |
| 11 | release | helper, node-agent and CP rebuild, plus the G3/G16 re-pin rows, in the next release, not REV_S3 |

## 7. Test matrix

**`runAllowProbes`** (pure logic; fake exec, counters and clock):

| # | Case | Expected |
| --- | --- | --- |
| T1–T3 | `dns-allow`, `http-allow` or `tcp443-allow` fails once (exit 1, counters unchanged), then passes | 2 execs of that stage; one 1 s sleep; flag true; `allow_retry` exact; network passes |
| T4 | the first attempt times out (`TimedOut`) | retried, as T1 |
| T5 | both attempts fail | `failed_stage` = stage; record with 2 failed attempts; receipt `smoke_failed`, `cleanup_verified=yes` |
| T6 | `dns-allow` retried and passes, then `http-allow` fails | no second retry; `failed_stage=http-allow`; the record names `dns-allow` only |
| T7 | a counter moves between the baseline and the comparison read, during the failed attempt | no retry; no record; `refusal=counters_changed` event naming the counter |
| T8 | a counter read fails | no retry, as T7 |
| T9 | transport error, `Canceled`, `Truncated` or oversize output | no retry; one exec |
| T10 | less than 30 s left on the deadline | no retry |
| T11 | the context is cancelled during the pause | no retry; first failure final; no exec after cancellation |
| T12 | the profile opt-in is off | exactly today's behaviour: one exec per stage, no record, and no extra counter reads |
| T29 | a counter moves **only during the pause** (unchanged right after attempt 1) | no retry: the comparison read is after the pause |
| T30 | only a host-table counter moves; a key is missing or extra; a value decreases | no retry in each case |
| T31 | attempt 1 returns a command failure after 3,501 ms; separately, attempt 2 passes after 4,999 ms | the first: no retry, `refusal=slow_attempt`; the second: a valid record and a passing network |
| T32 | `dns-allow` passes at once, then `http-allow` fails once and is retried | the comparison is against the single baseline taken after `net-config`; record names `http-allow` |

**Probe wiring** (`network_pool_linux` with fake exec and counters, which the
existing fixtures already provide):

| # | Case | Expected |
| --- | --- | --- |
| T13 | each deny probe: first attempt connects (`execution == nil`) | fails at once; exactly 1 exec for that ID, even with the opt-in on |
| T14 | each deny probe: command fails but the counter is unchanged | fails; 1 exec |
| T15 | each configuration step fails | fails; 1 exec; no retry |
| T16 | persistent-session and checkpoint-resume probes, with an allow blip | single-shot (no retry), whatever the profile says |
| T33 | session status and checkpoint network checks given evidence with `AllowRetry` set | refused |

**Receipt and journal:**

| # | Case | Expected |
| --- | --- | --- |
| T17 | golden test | a receipt without a retry is byte-identical to a REV_S3-shaped fixture (`omitempty`); a profile without the field is byte-identical |
| T18 | `allowRetryConsistent` | refuses each malformed record: 1 or 3 attempts; a deny or unknown stage; attempt 1 passed; the two counter maps differ in a key or a value; a key set other than the pinned claim counter names; a retry snapshot above the final `Counters` value; backoff ≠ 1000; flag false while attempt 2 passed; attempt 2 failed with `failed_stage` ≠ stage; attempt 1 over 3,500 ms or attempt 2 over 5,000 ms. Each of these makes `ValidQualificationEvidence` false. It accepts both failing forms (T5 and T6) |
| T19 | crash between attempts (the runner returns after attempt 1 without a receipt) | an intent with no receipt; `scanJournal` refuses; the existing recovery path applies |
| T20 | replay | returns the identical receipt, record included; `writeExclusive` keeps one receipt |

**CP** (PostgreSQL integration):

| # | Case | Expected |
| --- | --- | --- |
| T21 | accept a retried receipt | `valid_until` set; digest covers the record; stored JSONB has `allow_retry`; idempotent re-send; a different digest gives `conflict` |
| T22 | a malformed record | 400 `invalid_request` |
| T23 | the largest record on the largest current receipt (complete limits, runtime profile, every counter) | under the 16 KiB request bound, the 32 KiB marshal bound and the 64 KiB restart-path bound |
| T34 | provenance and restart with a retried receipt | `QualificationProvenance.Valid`; the node's provenance lookup decodes; `AuthorizeQualificationProvenance` accepts; `restartQualificationGeneration` re-reads the stored JSONB and its digest equals `receipt_sha256` |

**Node:**

| # | Case | Expected |
| --- | --- | --- |
| T24 | the helper returns a retried receipt | decodes (strict); retained in `identity.json`; reopen works; `acceptanceDefect` digest matches; archive keeps the record; log line and counter |
| T25 | whole-`run` test, in the style of #596 | retried receipt, then accepted, then heartbeats continue, then revocation gives exit 77 |
| T26 | a retried receipt that fails consistency | treated as a clean failed receipt (#596 deferral), never submitted |
| T35 | `qualification-recover` on a T5-shaped failed receipt | the lookup decodes; retirement archives the receipt with its record unchanged; no guest launch |

**Skew:**

| # | Case | Expected |
| --- | --- | --- |
| T27 | strict decode into a frozen copy of the REV_S3 `Receipt` and `SmokeResponse` types (testdata) | accepts a receipt without a retry; refuses one with a retry, pinning section 4.5 |
| T28 | `LoadProfile` | a frozen REV_S3 `Profile` copy refuses a profile with the opt-in (old helpers cannot be enabled) and accepts one without it |
| T36 | checkpoint-transition handoff (Python test) | refuses a target whose `smoke-profile.json` differs from the pinned one, and requires both units to move to the same target executable (pins section 5.4's resolution) |

**Mutations to kill:**
- retry a deny probe;
- retry a configuration step;
- retry a transport error;
- drop the counter check;
- allow 3 attempts;
- remove the per-smoke cap;
- backoff 0;
- record without `omitempty`;
- `Passed` ignores the record;
- ignore the opt-in;
- enable the retry for sessions or resume;
- the consistency rule accepts a passing attempt 1;
- the node retries on a failed receipt;
- take the comparison read before the pause;
- read only the namespace table;
- accept a first attempt slower than 3,500 ms;
- drop the monotonic cross-check or the key-set check;
- sessions or checkpoints accept `AllowRetry`.

**Runs:**
- `gofmt`, `go vet`, and `go test -race` for `./internal/hostruntime`,
  `./internal/localhelper`, `./internal/nodeclient`, `./cmd/node-agent`,
  `./internal/enrollment`, `./internal/httpapi` and `./internal/machines`, on
  the guarded lab-host runner;
- the PostgreSQL suites for T21–T23 and T34;
- the handoff tool's Python tests for T36.

**Lab acceptance.** The real nft and Firecracker path cannot be faulted from
the unprivileged runner. Lab acceptance therefore covers only:
1. the normal case: N renewals on the release-R install with no `allow_retry`
   and byte-identical receipt shapes;
2. optionally, a deliberate brief egress block on the lab parent during one
   renewal. That needs its own runbook decision and is not part of this
   change;
3. evidence that the qualified image's allow probes move no claim counter,
   so precondition 2 does not refuse every real retry (section 4.1). For this,
   an opted-in smoke whose allow probes all pass emits one
   `qualification_probe_retry` event with `outcome:"not_needed"` and the
   `changed_counters` between the baseline and the end of `tcp443-allow`.
   N renewals with an empty list are the acceptance.

## 8. Out of scope, flagged for the coordinator

**The CP's lifetime challenge cap.**
- `Challenge` refuses a new key once a node has 1,024 `node_qualifications`
  rows (`QualificationHistoryCap`, `internal/enrollment/qualification.go:117-119`).
- No code or migration deletes those rows. *Since #632 (A.1 of
  [CP qualification row retention](cp-qualification-row-retention.md),
  migration `0069`):* each `Challenge` first moves a bounded batch of old
  rows into tombstones (`pruneQualifications`,
  `internal/enrollment/qualification.go:105`), so the cap is a backstop on live
  rows, and a rolling daily limit of 256 challenges is the abuse bound.
- At about 99 renewals a day, a node reaches the cap after about 10.3 days and
  can then no longer renew. This is the same horizon the helper-side ceilings
  had before #557 (`docs/qualification-history-retention.md`).
- `docs/operator/nodes.md` mentions "retention below the cap" as an operator
  fix, but I found no CP retention.
- This is independent of this design. It makes (b) worse, though, because (b)
  spends extra rows. It should be checked and, if confirmed, tracked
  separately.

## 9. Review (PR #627)

An independent review checked the draft against the code at `0996befc` and
corrected it in place:
- **Counter precondition (4.1, 5.1).** The draft read "the claim's" counters
  with `n.net.counters`, which covers only the VM-namespace table; the claim
  also has a host-namespace table with its own counted drops. Both are now
  read, as exact key-and-value maps. The comparison read moved to after the
  pause, so a drop from a packet still in flight, or from the ICMP that a
  late DNS reply triggers, refuses the retry. Scope, reset and wrap are
  stated, and so is what "unchanged" does not prove.
- **New residual (4.1).** A stray drop, made more likely by a slow DNS reply,
  can satisfy a later deny probe's shared counter. Accepted for this release
  with the threat-model note; the lasting fix (a dedicated ICMP-error
  counter) needs its own decision because it changes every policy
  fingerprint.
- **Time budget (2, 4.3).** The host caps a guest request at 5 s, not
  3.5 s, so the ≤ 5 s bound needs the new "result within 3,500 ms"
  precondition. The renewal-start bound depends on the previous iteration's
  duration, and missing the margin costs a short `Validating` gap, not
  safety.
- **Version skew (2, 4.5, 5.4).** More strict readers exist than the draft
  listed (provenance lookup and authorization, the CP restart path,
  provenance sidecars, reboot-retirement records). The open item is
  resolved: the node agent and the helper are one executable, and the
  handoff moves both units and never writes the smoke profile, so no existing
  path pairs a new helper with an old node agent.
- **Receipt (5.2).** Counter snapshots replace the unverifiable per-attempt
  boolean; the failing-network rule contradicted T6 and is fixed; duration
  bounds follow the host cap; the rule decides passes only; sessions and
  checkpoints refuse the record; the size estimate is about 1.5 KiB. A
  refused retry is log-only, and the operator docs must say to read the
  helper event before recovering.
- **Tests (7).** T29–T36, five more mutations, `./internal/machines`, the
  handoff's Python tests, and a lab check that the allow probes leave the
  counters quiet.
- **Option (b)** stays rejected. The review agrees: (b) puts the retirement
  state machine in the renewal path, spends permanent CP rows against the
  1,024 cap, almost always leaves a readiness gap, and is safe only when it
  is limited to allow stages, which needs (a)'s classifier anyway.

## 10. Implementation

Implemented as option (a) with the bounds of section 5, for the release after
REV_S3. Where the code goes beyond this design, or chose between readings of
it:

- **Enforceable aggregate budget** (the #627 review's open P2 finding). Each
  read of the two claim tables is bounded to 500 ms (a context bound and a
  host-clock check). A slower or failed read counts as a change and refuses
  the retry. With attempt 1 bounded to 3,500 ms and the fixed 1 s pause, the
  retry adds at most 5.0 s, its comparison read included
  (`TestAllowProbeRetryCounterReadBound`). The baseline read before
  `dns-allow` (≤ 0.5 s) runs on every opted-in smoke, so a retried smoke is
  at most 5.5 s longer than a clean smoke without the opt-in. Both fit
  inside the 30 s the retry requires to be left on the 90 s run context.
- **Success path: two reads, not one.** Section 5.5's `not_needed` event
  reports the counters that changed across the allow probes, which needs a
  read after `tcp443-allow` as well as the baseline. Both are bounded
  (≤ 1 s in all) and happen only with the opt-in.
- **Exit statuses.** The consistency rule also requires both attempts'
  `exit_code` in [-1, 255], the guest's range. An attempt 2 that returned no
  command result (a transport failure) is recorded with `exit_code: -1`,
  `timed_out: false`, `passed: false`; such a record is a failing network.
- **No deadline means no retry.** A run context without a deadline refuses
  the retry with `refusal: "deadline"`; the 90 s run context always has one.
- **Profile validation.** `qualification_allow_probe_retry` requires
  `restricted_network`; `validateProfile` refuses it otherwise. Only the
  qualification lane's network uses it (`allowRetryEnabled`): persistent
  sessions, checkpoint resume and the plain `linux-smoke` path never retry.
- **Session evidence.** Besides the four checks in section 5.2, the control
  plane's checkpoint capacity check on a running session's observation
  (`machines/checkpoint_network.go`, `sessionRebindProof`) refuses a retry
  record. Its check of the node's accepted qualification receipt
  (`qualificationRebindProof`) accepts a consistent one.
- **The event.** `AllowProbeRetryEvent` (`hostruntime`) adds
  `first_exit_code`, `first_timed_out`, `first_duration_ms` and
  `counters_unavailable` to section 5.5's fields. The lane hands the sink to
  the probe through the run context;
  `PersistentFleet.SetQualificationProbeRetryReport` installs it, and the
  helper logs it next to `qualification_retention_incomplete`.
- **Install tooling.** The REV_S3 lab install tool
  (`scripts/lab/m5_lab02_install.py`) is byte-pinned (G3, G11b) and is not
  changed; it never sets the opt-in. The opt-in is set in the
  `smoke_profile_file` the `shapebox node service-apply` plan pins, for an
  install of this release or later
  ([upgrade](operator/upgrade.md#node-services)); the release's successor
  lab tool sets it there.
- **Frozen skew fixtures.** `internal/revs3frozen` holds copies of the REV_S3
  strict wire types (receipt, smoke and lookup replies, profile) for T17,
  T27, T28 and the rollback rows; `internal/allowretryfixture` builds
  retried receipts, including the largest (T23) for the tests outside
  `hostruntime`.
- **SEC-59 stays open.** This design accepts the stray-drop residual of
  section 4.1 for this release ([threat model](security/threat-model.md) §5
  item 19). The human confirmation that the
  [SEC-59](security/findings-register.md#sec-59) row asks for (accept, or add
  `icmp_error_drops`) is still open; a release does not set the opt-in until
  it is made.
  *Update, 3 December 2026:* SEC-59 is fixed in source on the integration
  branch (not in REV_S5) without a policy change: during the deny phase each
  deny probe also proves that its own flow reached the claim chain that must
  drop it and none of it got past, counted by a deny-phase-only table
  (`internal/hostruntime/network_deny_probe_linux.go`). A release built from
  a base with the fix no longer needs the decision before it sets the opt-in.

