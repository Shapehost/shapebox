# Renewal smoke: tolerating a transient allow-probe failure (design)

**Status: design only, for the release after REV_S3.** Nothing here is
implemented. REV_S3 (`3cadf7d1`) and its helper pair A3/B3 are frozen and do
not change. The recommended option changes the helper, the shared receipt type
and the smoke profile. It therefore needs a helper, node-agent and
control-plane rebuild and a re-pin in the next release.

Code references are to `codex/network-retention-integration` at `0996befc`.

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
  (`internal/hostruntime/network_pool_linux.go:1232-1240`). The same probe had
  passed 14.5 minutes earlier.
- On B2 the node agent then exited 1
  (`qualification smoke failed; retained receipt requires recovery`) six
  times, and systemd's start limit stopped the unit at 10:14:03Z.

**What is fixed, and what is not.** #596 made this state non-fatal. #606,
#620, #624 and #625 closed the neighbouring restart and recovery loops. The
agent now stays up and keeps heartbeating, and revocation still exits 77. But
a **single transient allow-probe failure still fails the whole renewal**:
- the failed receipt is retained and never replaced
  (`internal/nodeclient/qualification.go:498`);
- the node goes to `Validating` when the previous acceptance's `valid_until`
  passes (`internal/machines/resource_capacity.go:20`);
- it stays there until an operator stops the unit and runs
  `node-agent qualification-recover`, or until the host generation changes.

At about 99 renewals a day, every external DNS, HTTP or TCP/443 blip that
lasts a few seconds becomes an operator page and a readiness outage.

## 2. Facts the options must respect

| Fact | Where |
| --- | --- |
| Allow probes, in order: `dns-allow` (`nslookup example.com 1.1.1.1`), `http-allow` (`wget -T 2 … http://example.com`), `tcp443-allow` (`nc -w 1 1.1.1.1 443`). Each is one guest exec. The first failure ends the probe and sets `failed_stage` | `network_pool_linux.go:1232-1240`; the same sequence in the plain smoke, `network_linux.go:302-313` |
| Deny probes pass only when the command **fails and** a drop counter **increased**: `private-deny`, `metadata-deny`, `gateway-deny`, `port-deny`, `inter-vm-deny`, `spoof-ip-deny`, `ipv6-deny`, `spoof-mac-deny` | `negative`, `network_pool_linux.go:1242-1299` |
| Configuration steps mutate guest or host state: `gateway-mac-observation`, `net-config`, `spoof-ip-config`, `ipv6-config`, `restore-ip`, `restore-network` | same function |
| The renewal smoke runs in the qualification lane, whose network is a `PersistentNetwork` (`qualificationNetwork`). `PersistentNetwork.Probe` is **also** the probe of persistent sessions and checkpoint resume | `qualification_lane.go:58-64`, `runner_linux.go:328-333`, `persistent_linux.go:415-429` |
| Guest exec bound: 3,000 ms per command (`TimeoutMS`). The probe exec distinguishes a transport failure (`guestRequest` error) from a command result (`ExitCode`, `TimedOut`, `Canceled`, `Truncated`) | `network_pool_linux.go:1366-1388`, `guestclient.go:55-66` |
| Time bounds: the runner and journal contexts are 90 s, the helper handler 120 s, the node's helper client 125 s and `qualify` 150 s | `runner_linux.go:23`, `journal.go:101`, `localhelper/smoke.go:51,70`, `nodeclient/qualification.go:441` |
| **One operation, one receipt.** The intent is written before the run, and the receipt with `writeExclusive` after it. A replay of the same operation ID returns the stored receipt. An intent without a receipt blocks the lane (`scanJournal`) | `journal.go:83-120`, `:333-337` |
| The CP binds the receipt to the challenge: `operation_id` is the challenge ID; the challenge expires 5 min after issue; `completed_at − started_at ≤ 2 min`; the digest is `sha256(json.Marshal(receipt))`; the same digest is idempotent, a different one is `conflict` | `enrollment/qualification.go:111-171` |
| A new request key gets no challenge while another unaccepted, unretired and unexpired challenge exists for the epoch. **Every challenge is a permanent row, and the count is capped at 1,024 per node**; no code deletes `node_qualifications` rows | `enrollment/qualification.go:91-96`; no `DELETE` in code or `migrations/` |
| Renewal starts at the first accepted heartbeat with `valid_until − now ≤ 60 s`. Heartbeats run 30 s apart (a 30 s pause after each iteration), so a renewal starts with **more than about 30 s and at most 60 s** of validity left. lab02's last one had 49 s | `nodeclient/qualification.go:555`, `cmd/node-agent/main.go:30,633` |
| **Strict decoding everywhere.** The node decodes the helper's smoke reply with `DisallowUnknownFields` (`localhelper/client.go:126`), and so does the CP for the result request (`httpapi/server.go:417-430`, 16 KiB body). The node's `identity.json` (`nodeclient/client.go:349`), the helper journal (`hostruntime/profile.go:20-30`, used by `scanJournal`) and the smoke profile (`LoadProfile`) are strict too | as listed |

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

Raise the 60 s renewal lead (`qualification.go:555`), for example to 120 s.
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
  flag and every drop counter (`types.go:58-60`; plus `inter_vm_drops` and
  `mac_spoof_ipv4_drops` in `persistentNetworkPassed`).
- Their only failure source that is not a host defect is the public internet,
  which is what makes them flaky.

Even so, the retry needs two guards:
1. **Retry only a command failure, never a transport failure.** The first
   attempt must have returned a well-formed exec result with `ExitCode≠0` or
   `TimedOut`. `Canceled`, `Truncated`, oversize output, a `guestRequest`
   error, a vsock handshake failure and a rejected response all mean the
   guest agent or the VM is failing, not the egress path. They are final.
2. **Retry only if no drop counter moved during the failed attempt.** The
   helper reads the namespace counters before and after the failed attempt
   (the same `n.net.counters` the deny probes use). If any drop counter
   changed, the local firewall dropped traffic that should have been allowed.
   That is a policy fault, not an internet blip, and a later pass would only
   show that enforcement is not deterministic. Such a failure is final. A
   counter read error also means no retry. These counters belong to the
   claim's own nft table, so other tenants cannot move them. A false "moved"
   costs availability only.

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

A renewal starts with more than about 30 s of validity left (section 2). A
clean pass took 16.6 s, so the worst-case margin today is about 13 s.

- **(a)**, worst case for one retry: the failed attempt (≤ 3.0 s exec bound
  plus vsock overhead, about 3.5 s), then the 1.0 s pause, then two counter
  reads (tens of ms). The retry attempt replaces the normal one. That adds
  **≤ 5 s**, giving about 21.6 s and a margin of at least 8 s. With at most one
  retry per smoke (section 5), the bound holds whichever allow probe fails.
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
    blocks the lane and needs the existing recovery (`journal.go:333-337`).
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

- **(b)** is node-only, so it works with A3/B3 helpers and an unchanged CP.
  This is its real advantage.
- **(a)** adds an evidence field. The strict decoders in section 2 decide what
  happens to each component pair:

  | Writer → reader | Receipt without a retry | Receipt with a retry |
  | --- | --- | --- |
  | new helper → old node | **byte-identical** (the field is `omitempty`), so accepted | `invalid helper response`. The node retries the smoke at each heartbeat, and the helper replays the same receipt. After the challenge expires, `qualification-recover` cannot read the receipt either (the lookup reply is strict too). **Stuck: never accepted, and recovery fails.** |
  | new node → old CP | byte-identical, so accepted | 400 `invalid_request`, which the node defers as `qualificationRefused` (#606). Not Ready, then the expired-challenge state. Fails closed, and recoverable once the CP is upgraded |
  | new node → older node agent reading `identity.json` (rollback) | identical | `invalid node state` at `Open`. Node rollback is not a supported procedure (`docs/operator/upgrade.md`: fresh install only) |
  | newer helper journal → older helper (rollback) | identical | `scanJournal` refuses the receipt and the lane blocks. Same class as the existing retention rollback note in `upgrade.md` |

  Only the first row is a trap, and it can be reached: a helper-only
  checkpoint transition puts a new helper behind an unchanged node agent
  (`upgrade.md`, "Helper-only changes"). So (a) must **not emit the record
  unless the installation opted in**, and the opt-in must come from the
  installation that also installed a node agent able to decode the record
  (section 5.4).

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
| Security | safe with the guards in 4.1 | unsafe unless limited to allow stages |
| CP semantics, expiry | unchanged | extra challenges and permanent rows; relaxes explicit recovery |
| Time | ≤ 5 s, no readiness gap | readiness gap almost always, without (d) |
| Crash-safety | no new durable state | adds retirement crash windows to the hot loop |
| Version skew | needs CP-first rollout and an opt-in gate | none; node-only |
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
| Per-attempt bound | unchanged: the guest exec's 3,000 ms `TimeoutMS` and the probe's own `-T 2` and `-w 1` |
| Retry precondition 1 | the first attempt is a **command failure**: a well-formed exec result with `ExitCode≠0` or `TimedOut`, and not `Canceled` or `Truncated`, oversize, or a transport, handshake or response error |
| Retry precondition 2 | **drop counters unchanged**: every nft drop counter of the claim is identical before and after the failed attempt. A read error counts as a change |
| Retry precondition 3 | at least 30 s left on the run context's deadline (90 s). Today this always holds; it is a guard |
| Total added wall time | **≤ 5 s** per smoke (one failed attempt ≤ 3.5 s, plus the 1 s pause, plus two counter reads) |
| Never retried | every deny probe, every configuration step, any stage outside the qualification lane (persistent sessions and checkpoint resume keep single-shot probes) |

### 5.2 What the receipt records

A new optional field in `NetworkEvidence`:

```go
// AllowRetry records the one allow-probe retry of this smoke. It is absent
// when no probe was retried, so such receipts are byte-identical to before.
AllowRetry *AllowProbeRetry `json:"allow_retry,omitempty"`

type AllowProbeRetry struct {
	Stage     string              `json:"stage"`      // dns-allow | http-allow | tcp443-allow
	BackoffMS int64               `json:"backoff_ms"` // the configured pause: 1000
	Attempts  []AllowProbeAttempt `json:"attempts"`   // exactly 2, in order
}
type AllowProbeAttempt struct {
	ExitCode              int   `json:"exit_code"`
	TimedOut              bool  `json:"timed_out"`
	DurationMS            int64 `json:"duration_ms"`             // the exec round trip
	DropCountersUnchanged bool  `json:"drop_counters_unchanged"` // across this attempt
	Passed                bool  `json:"passed"`
}
```

For each attempt, the receipt therefore records:
- the stage;
- the attempt's position;
- its exit code and timeout flag;
- its duration;
- whether the drop counters stayed the same;
- whether it passed;
- the pause that was applied.

Not recorded:
- **stdout or stderr.** The bound diagnostic text stays in the helper's error
  path, as today. This keeps the receipt small (about 300 bytes added, far
  under the CP's 16 KiB request bound and 32 KiB marshal bound) and free of
  guest output.
- **a record for a refused retry**, for example because counters moved or the
  failure was a transport error. That receipt is byte-identical to today's
  failed receipt. The helper's log carries the reason (section 5.5).

**Consistency rule.** `NetworkEvidence.Passed` gains `allowRetryConsistent`,
so `ValidSmokeEvidence` and `ValidQualificationEvidence`, and with them both
the CP and the node, enforce it. When `AllowRetry` is present:
- `Stage` is one of the three allow stages;
- `BackoffMS == 1000`;
- `len(Attempts) == 2`;
- attempt 1 has `Passed=false`, `ExitCode≠0 || TimedOut`, and
  `DropCountersUnchanged=true`;
- attempt 2, for a passing network, has `Passed=true`, `ExitCode=0`,
  `!TimedOut`, and the stage's flag (`DNS`, `HTTP` or `TCP443`) is true;
- for a failing network, attempt 2 has `Passed=false` and
  `FailedStage == Stage`;
- every `DurationMS` lies in [0, 4000].

A receipt that breaks the rule is not valid evidence. On the node it is a
clean failed receipt, as today.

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
- **No change to the renewal lead.** (d) is not needed: the bound fits the
  current 60 s lead.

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
   - The release's install tooling sets the field only when it installs the
     release-R helper and the release-R node agent together.
   - A helper-only checkpoint transition that keeps the existing profile
     leaves the retry off. The new-helper → old-node trap (section 4.5) then
     cannot occur.
   - **Open for review:** confirm that a helper-only transition cannot install
     a profile with the field behind an older node agent. If it can, its
     admission must refuse that combination.
3. **Without the opt-in,** receipts are byte-identical to REV_S3's, which a
   golden test pins (section 7).

### 5.5 Observability

- **Helper:** one structured event per retry decision, on the same sink as
  `qualification_retention_incomplete`, using only constant strings and
  numbers:
  `{"event":"qualification_probe_retry","operation_id":…,"stage":…,"outcome":"passed|failed|refused","refusal":"counters_changed|transport|deadline|budget_spent",…}`.
- **Node agent:**
  - on accepting a receipt with `allow_retry`, it logs
    `Qualification accepted after allow-probe retry: stage=<stage> first_exit=<n> first_timed_out=<bool>`;
  - it adds the counter
    `agents_cloud_node_qualification_allow_retries_total{stage,result}`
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
- an outage longer than about 4 s;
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
| 3 | `internal/hostruntime/network_pool_linux.go` | `poolProbeExec` returns a typed command-failure error (`exit`, `timed_out`) that is distinct from transport errors. `Probe` calls `runAllowProbes` for the three allow stages only when the claim is a qualification claim and the profile opts in (set in `newProfilePersistentNetwork`, `:102`). The deny probes and configuration steps are unchanged |
| 4 | `internal/hostruntime/network_linux.go` | unchanged: the plain `linux-smoke` path keeps single-shot probes |
| 5 | `internal/hostruntime/persistent_linux.go` | unchanged: sessions and resume never opt in. A test pins this |
| 6 | helper event sink | the `qualification_probe_retry` event |
| 7 | `internal/nodeclient/qualification.go`, `cmd/node-agent/main.go`, `cmd/node-agent/metrics.go` | the accept log line and the counter. No change to the deferral classes or the persisted format: the field rides inside `Receipt` |
| 8 | `internal/enrollment`, `internal/httpapi` | none beyond the shared type |
| 9 | lab install tooling (`scripts/lab/m5_lab02/m5_lab02_install.py` or its successor) | writes `qualification_allow_probe_retry: true` in the smoke profile for a release-R install |
| 10 | docs | `docs/operator/nodes.md` (what a retried acceptance looks like, and that a single blip no longer needs recovery); `docs/operator/upgrade.md` (CP first; profile opt-in; rollback notes, section 4.5); a pointer in `m5-node-renewal-crash.md` |
| 11 | release | helper, node-agent and CP rebuild, plus the G3/G16 re-pin rows, in the next release, not REV_S3 |

## 7. Test matrix

**`runAllowProbes`** (pure logic; fake exec, counters and clock):

| # | Case | Expected |
| --- | --- | --- |
| T1–T3 | `dns-allow`, `http-allow` or `tcp443-allow` fails once (exit 1, counters unchanged), then passes | 2 execs of that stage; one 1 s sleep; flag true; `allow_retry` exact; network passes |
| T4 | the first attempt times out (`TimedOut`) | retried, as T1 |
| T5 | both attempts fail | `failed_stage` = stage; record with 2 failed attempts; receipt `smoke_failed`, `cleanup_verified=yes` |
| T6 | `dns-allow` retried and passes, then `http-allow` fails | no second retry; `failed_stage=http-allow`; the record names `dns-allow` only |
| T7 | a drop counter moves during the failed attempt | no retry; no record; `refusal=counters_changed` event |
| T8 | a counter read fails | no retry, as T7 |
| T9 | transport error, `Canceled`, `Truncated` or oversize output | no retry; one exec |
| T10 | less than 30 s left on the deadline | no retry |
| T11 | the context is cancelled during the pause | no retry; first failure final; no exec after cancellation |
| T12 | the profile opt-in is off | exactly today's behaviour: one exec per stage, no record |

**Probe wiring** (`network_pool_linux` with fake exec and counters, which the
existing fixtures already provide):

| # | Case | Expected |
| --- | --- | --- |
| T13 | each deny probe: first attempt connects (`execution == nil`) | fails at once; exactly 1 exec for that ID, even with the opt-in on |
| T14 | each deny probe: command fails but the counter is unchanged | fails; 1 exec |
| T15 | each configuration step fails | fails; 1 exec; no retry |
| T16 | persistent-session and checkpoint-resume probes, with an allow blip | single-shot (no retry), whatever the profile says |

**Receipt and journal:**

| # | Case | Expected |
| --- | --- | --- |
| T17 | golden test | a receipt without a retry is byte-identical to a REV_S3-shaped fixture (`omitempty`); a profile without the field is byte-identical |
| T18 | `allowRetryConsistent` | refuses each malformed record: 1 or 3 attempts; a deny or unknown stage; attempt 1 passed; counters changed; backoff ≠ 1000; flag false while passing; `failed_stage` mismatch; duration out of range. Each of these makes `ValidQualificationEvidence` false |
| T19 | crash between attempts (the runner returns after attempt 1 without a receipt) | an intent with no receipt; `scanJournal` refuses; the existing recovery path applies |
| T20 | replay | returns the identical receipt, record included; `writeExclusive` keeps one receipt |

**CP** (PostgreSQL integration):

| # | Case | Expected |
| --- | --- | --- |
| T21 | accept a retried receipt | `valid_until` set; digest covers the record; stored JSONB has `allow_retry`; idempotent re-send; a different digest gives `conflict` |
| T22 | a malformed record | 400 `invalid_request` |
| T23 | the largest record | under the 16 KiB request bound and the 32 KiB marshal bound |

**Node:**

| # | Case | Expected |
| --- | --- | --- |
| T24 | the helper returns a retried receipt | decodes (strict); retained in `identity.json`; reopen works; `acceptanceDefect` digest matches; archive keeps the record; log line and counter |
| T25 | whole-`run` test, in the style of #596 | retried receipt, then accepted, then heartbeats continue, then revocation gives exit 77 |
| T26 | a retried receipt that fails consistency | treated as a clean failed receipt (#596 deferral), never submitted |

**Skew:**

| # | Case | Expected |
| --- | --- | --- |
| T27 | strict decode into a frozen copy of the REV_S3 `Receipt` and `SmokeResponse` types (testdata) | accepts a receipt without a retry; refuses one with a retry, pinning section 4.5 |
| T28 | `LoadProfile` | a frozen REV_S3 `Profile` copy refuses a profile with the opt-in (old helpers cannot be enabled) and accepts one without it |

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
- the node retries on a failed receipt.

**Runs:**
- `gofmt`, `go vet`, and `go test -race` for `./internal/hostruntime`,
  `./internal/localhelper`, `./internal/nodeclient`, `./cmd/node-agent`,
  `./internal/enrollment` and `./internal/httpapi`, on the guarded lab-host
  runner;
- the PostgreSQL suites for T21–T23.

**Lab acceptance.** The real nft and Firecracker path cannot be faulted from
the unprivileged runner. Lab acceptance therefore covers only:
1. the normal case: N renewals on the release-R install with no `allow_retry`
   and byte-identical receipt shapes;
2. optionally, a deliberate brief egress block on the lab parent during one
   renewal. That needs its own runbook decision and is not part of this
   change.

## 8. Out of scope, flagged for the coordinator

**The CP's lifetime challenge cap.**
- `Challenge` refuses a new key once a node has 1,024 `node_qualifications`
  rows (`enrollment/qualification.go:91-96`).
- No code or migration deletes those rows.
- At about 99 renewals a day, a node reaches the cap after about 10.3 days and
  can then no longer renew. This is the same horizon the helper-side ceilings
  had before #557 (`docs/qualification-history-retention.md`).
- `docs/operator/nodes.md` mentions "retention below the cap" as an operator
  fix, but I found no CP retention.
- This is independent of this design. It makes (b) worse, though, because (b)
  spends extra rows. It should be checked and, if confirmed, tracked
  separately.
