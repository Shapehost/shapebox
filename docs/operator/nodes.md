# Nodes: enrollment, revocation, qualification recovery, certificates, cordon

Status: DRAFT. Source: [node enrollment](../node-enrollment-setup.md),
[runtime installation](../runtime-installation.md),
[expired certificate recovery](../node-certificate-recovery.md),
`internal/enrollment`, `cmd/shapebox/user_onboarding.go`, `cmd/shapebox/user_node_admin.go`,
`cmd/node-agent/main.go`, `internal/nodeclient/qualification.go`.

Every command below that takes `--origin --ca-file --state-dir` uses an
authenticated administrator CLI profile (`shapebox user login`). Most mutations take
a stable `--request NAME`. Keep it so you can replay the same request exactly.
`node-revoke`, `enrollment-ticket-cancel`, `certificate-recovery-cancel` and
`node-ca-rotation` are idempotent on the server and take no `--request`.

## Enrollment

1. Issue a pool-scoped, single-use ticket into a new protected file:

   ```sh
   shapebox user enrollment-ticket --origin ORIGIN --ca-file CA --state-dir PROFILE \
     --pool POOL --request NAME --ttl-seconds 600 --output /ABSOLUTE/PRIVATE/node.ticket
   ```

   TTL is 60–3600 seconds. The raw ticket is written only to the `0600` output.
   Standard output carries metadata and `reserved_node_id`. A replay of the same
   request returns metadata only, never the secret. If the first reply was lost,
   replaying the same request fails and names the ticket ID. Cancel that ticket
   ([below](#cancelling-a-ticket)), then issue a new request.
2. Install the node with the ticket and `expected_node_id = reserved_node_id`
   ([install](install.md#trust-bootstrap-for-a-node)). The agent generates its
   own key and CSR. Same-CSR redemption retry returns the same certificate. The
   issuer assigns the node ID and ignores CSR SANs.
3. Confirm with `shapebox user nodes …`. A heartbeat is inventory evidence. It is
   not Ready. Qualification and an approved artifact policy
   (`shapebox user artifact-policy-register`) are separate gates.

Never copy a node state directory between hosts, and never re-run enrollment
against an installed identity.

### Cancelling a ticket

```sh
shapebox user enrollment-ticket-cancel --origin ORIGIN --ca-file CA --state-dir PROFILE \
  --ticket TICKET_ID --reason issuance_reply_lost|withdrawn|compromised
```

Any platform administrator can cancel any unredeemed ticket
(`POST /v1/node-enrollments/{id}/cancel` with `{"reason":…}`, exact Origin and
CSRF). A cancelled ticket can never be redeemed, and its `reserved_node_id` is
never issued. A redeemer sees the same `unavailable` answer as for an expired
ticket. The database keeps cancellation and redemption exclusive, and the two
lock the same ticket row, so exactly one of them wins a race.

The reason is a closed set. Each cancellation writes one audit record
(`enrollment_ticket_cancellations`: ticket, administrator, reason, time; never
the token or its hash), and the response returns it. Repeating the call with the
same reason returns the original record with `"replayed": true`. A different
reason is a `409 conflict`, and so is cancelling a ticket that was already
redeemed: revoke the node instead. An unknown ticket is `409 unavailable`.
Expired, unredeemed tickets can still be cancelled for the record. There is no
un-cancel. Expired-certificate recovery tickets have their own cancel
([below](#cancelling-a-certificate-recovery-ticket)).

### Cancelling a certificate recovery ticket

```sh
shapebox user certificate-recovery-cancel --origin ORIGIN --ca-file CA --state-dir PROFILE \
  --node NODE_ID --ticket TICKET_ID --reason issuance_reply_lost|withdrawn|compromised
```

An outstanding [expired-certificate recovery](../node-certificate-recovery.md)
ticket can be cancelled by any platform administrator
(`POST /v1/nodes/{node}/certificate-recoveries/{id}/cancel` with
`{"reason":…}`, exact Origin and CSRF). Use it when the issuance reply was lost
(`shapebox user certificate-recovery-ticket` then names the ticket), when the
recovery is abandoned, or when the ticket file may have leaked. The historical
recovery server accepts the same call.

- A cancelled ticket can never be redeemed. The node's redemption answers
  `403 unauthorized`, as for an expired ticket, and the CA never signs for it.
  Cancellation and redemption lock the node row and then the ticket row, and
  the database keeps them exclusive, so exactly one wins a race. Issue a fresh
  ticket (new `--request`) to recover the node afterwards.
- The node and ticket must match. An unknown node, an unknown or malformed
  ticket ID and another node's ticket all answer the same `403 unauthorized`,
  so the call tells nothing about tickets of other nodes.
- The response is the audit record
  (`node_certificate_recovery_cancellations`: ticket, node, administrator,
  reason, time, never the token or its hash). `ticket_state` is `pending` (the
  ticket was live) or `expired` (it was already unusable; cancelled for the
  record). Repeating the call with the same reason returns the original record
  with `"replayed": true`. A different reason is `409 conflict`.
- A redeemed ticket is `409 recovery_redeemed`: the replacement certificate is
  already installed. Revoke the node if it must not be trusted.
- A revoked node's outstanding tickets can still be cancelled for the record.
  There is no un-cancel.

### Inventory

`shapebox user nodes …` follows 100-node pages and prints `{"nodes":[…]}`.
For one page use `--limit N` (1–1000) and pass the previous `next_after` as
`--after` to continue. `GET /v1/nodes?limit=N[&after=ID]` returns IDs in
strict byte order after the cursor. When more nodes exist, `next_after`
equals the last returned ID. The CLI and dashboard reject invalid IDs,
out-of-order rows, null cursors and mismatched nonempty cursors.

Without a query, `GET /v1/nodes` lists up to 1,000 nodes and returns
`409 unavailable` above that. Only this route accepts a query string.
Unknown, repeated or non-canonical parameters return `400 invalid_request`.
Each page reflects enrollment and revocation at the time of its read.

## Revocation

```sh
shapebox user node-revoke --origin ORIGIN --ca-file CA --state-dir PROFILE \
  --node NODE_ID --confirm NODE_ID [--reason compromised|decommission|other] \
  [--accept-checkpoint-hold-leak]
```

The command wraps `POST /v1/nodes/{id}/revoke` (administrator, exact Origin and
CSRF), the same call as the **Revoke** control in the administrator dashboard.
`--confirm` must repeat the node ID. The node becomes `Revoked`, and later
heartbeats and redemptions fail. Expired-certificate recovery refuses a revoked
node. Revoking a revoked node succeeds again without change. **There is no
un-revoke.** A revoked host must be re-enrolled with a new ticket and a new
identity. The first revocation records a `node.revoke` [audit event](audit.md) with the administrator, the node's previous state and the optional reason (the route's optional `{"reason": ...}` body field); a repeated revoke records nothing. Revocation does not stop runtimes on the host and does not release
control-plane reservations. Do the typed workload teardown first
([uninstall](uninstall.md#order-typed-workload-teardown-first)).

### Checkpoint holds block the revoke

Every checkpoint hold is released only by a receipt the node delivers: the
checkpoint reservation, the source disk a cold recovery keeps, and the extra copy
a resume retry charged. A revoked node delivers none, so a revoke leaves these
holds charged to their projects for as long as the control plane runs. There is
no control-plane-only release for beta
([CKP-104](../security/findings-register.md#ckp-104), owner decision of
2026-12-05, [design](../design/checkpoint-revoked-node-release.md) §6). Machine
deletion on a revoked node stays admitted.

So a revoke of a node that still holds any of them is refused, and the node is
not revoked:

```text
409 {"error":"checkpoint_holds_remain","node_id":"<id>","checkpoint_holds":N,
     "checkpoint_hold_disk_mib":M,"holds":[{"kind":"checkpoint","count":…,"disk_mib":…},
     {"kind":"cold_source",…},{"kind":"resume_copy",…}]}
```

`shapebox` prints `checkpoint_holds_remain (N checkpoint holds, M MiB)` and exits
non-zero. Then either:

1. **Settle them (preferred).** Finish the typed workload teardown of the
   node's machines and checkpoints
   ([uninstall](uninstall.md#order-typed-workload-teardown-first)) while the
   node can still deliver receipts, and revoke again.
2. **Accept the leak.** Repeat the revoke with `--accept-checkpoint-hold-leak`
   (API: `"accept_checkpoint_hold_leak": true`). Use it when the node cannot
   deliver receipts any more (it died, or its agent cannot restart). The holds
   stay charged and `ShapeboxRevokedNodeHoldsCharged` fires
   ([alert](../runbooks/alerts.md#shapeboxrevokednodeholdscharged)); only an
   installation teardown of the control plane removes them.

A revoke with `--reason compromised` is never refused for checkpoint holds: a
compromised node must not stay live for them. It leaves them charged like an
accepted leak.

A revoke that leaves holds answers `200` with what it recorded,
`{"node_id":…,"revoked":true,"checkpoint_hold_leak":{"basis":"accepted"|"compromised","checkpoint_holds":N,"checkpoint_hold_disk_mib":M,"holds":[…]}}`,
which `shapebox` prints. In the same transaction it writes one immutable row of
`node_revoke_checkpoint_holds` (administrator, time, basis and the counts by kind,
taken under the node row lock) and adds `checkpoint_hold_leak`,
`checkpoint_holds` and `checkpoint_hold_disk_mib` to the `node.revoke` audit
event. Every other revoke answers `204` as before. The count is exact: every
admission that creates a checkpoint hold takes the same node row lock and is
refused once the node is revoked. The dashboard's **Revoke** control has no
override: it shows the refusal; use `shapebox` to accept a leak.

A fenced control-plane restore revokes **every** node, without this gate and
without a hold record ([backup and restore](backup-restore.md)).

### What the node agent does after revocation

The control plane answers a revoked node's heartbeat, rotation and
qualification requests with `403 {"error":"node_revoked","node_id":"<id>"}`.
It does so only after the request's mTLS client certificate verified against
the node CA and matched, by fingerprint and serial, a certificate of that node.
Any other refused certificate keeps the plain `403 {"error":"unauthorized"}`,
and a request without a client certificate keeps `401 node_identity_required`.

`node-agent` treats only that exact answer as a revocation, and only when all of
these hold: the request presented its client certificate, the server chain
verified against the pinned server CA over TLS 1.3, and `node_id` is the
installed identity. A transport failure, an untrusted server, a `5xx`, a `429`
or any other refusal never counts, so a network attacker cannot stop a healthy
node this way. Transient unavailability keeps the usual loop, which logs
`Control plane unavailable; retrying with bounded backoff`.

On a verified revocation the agent:

1. logs `node revoked by control plane; stopping`;
2. writes the durable marker `revoked.json` (mode `0600`) in its state directory
   (`DATA/service-agent/`, seen by the unit as `/var/lib/shapebox-node`);
3. refuses every later control-plane connection from that process, relays
   included, and stops its workers and relays;
4. exits with status **77**.

The node unit has `SuccessExitStatus=77` and `RestartPreventExitStatus=77`, so
systemd neither restarts the agent nor marks the unit failed. The unit reads
`inactive (dead)`, with no restart loop and no start-limit failure. Any later
start, manual or at boot, finds the marker, logs the same line and exits 77
again before any network request. It does not heartbeat, and it does not redeem
the ticket. Every other failure still exits 1, and `Restart=on-failure` restarts
it as before.

Only the service command `node-agent run` exits 77. Every other command that
opens the node state checks the marker too: `enroll`, `heartbeat`, `rotate`,
`qualification-recover`, `receive-command`, `runtime-*`, `lifecycle-reconcile`,
`reboot-*`, `certificate-recovery-*` and `checkpoint-transition-evidence`/
`-accept`/`-resume`. On a revoked host each of them fails with
`node agent failed: node revoked by control plane` and **exit status 1**. A
oneshot unit derived from the node unit keeps `SuccessExitStatus=77`, so
systemd would count a 77 as success. Exit status 1 keeps the refused operation
a failure there. The lab scripts that derive such units
(`scripts/lab/test_lab_oneshot_units.py` lists them) also drop or empty
`SuccessExitStatus=` and `RestartPreventExitStatus=`, as a second guard.

Historical recovery commands (`checkpoint-*-deliver`, `ordinary-resume-*`,
`retained-*`) do not check the marker. They are explicit operator commands, and
the control plane refuses a revoked node's credentials for them anyway.

When systemd reports a successful exit, it can discard the unit's exit status
(`ExecMainStatus` reads `0`). Evidence that a revoked agent stopped is
therefore:
- the journal line `node revoked by control plane; stopping`;
- `revoked.json` in the state directory;
- `NRestarts=0`.

Do not use `ExecMainStatus=77` as that evidence.

Releases before this change exit 1 on revocation (`node agent failed:
control-plane request failed`). systemd then restarts the agent until the start
limit (`Start request repeated too quickly`) leaves the unit `failed`; systemd
257 then shows `Result=exit-code`, not `start-limit-hit`. Every non-retryable
control-plane refusal logs that same exit line, so on its own it is not
evidence of revocation: compare its times with the control plane's
`nodes.revoked_at`, as `scripts/lab/m3_lab02_qga/observe-revoked.sh` does.

### Re-using a revoked host

There is no un-revoke and no automatic re-enrollment. To put the host back into
service:

1. Do the typed workload teardown
   ([uninstall](uninstall.md#order-typed-workload-teardown-first)). The
   control plane still holds the revoked node's records.
2. Tear the installation down. At minimum, remove the **whole** agent state
   directory `DATA/service-agent/`: identity, sequence, journals and
   `revoked.json`. Do not delete only `identity.json`. A kept marker that names
   another identity still stops the agent, with `revocation marker names node
   …, not the installed identity`.
3. Issue a new enrollment ticket and install again with a fresh service plan.
   The node gets a **new** node ID. To move every node to a new node CA this way, see [node CA replacement](../runbooks/node-ca-replacement.md) (drilled in a container only, not on installed hosts).

## Certificate rotation (renewal)

Node certificates last one hour. `node-agent run` rotates within 15 minutes of
expiry and retries with a backoff capped at 30 s. `node-agent rotate --config FILE`
rotates immediately. The old identity overlaps for at most five minutes and is
retired on acknowledgement. Node ID, generation, assignments and holds are
preserved. An agent outside the overlap or expiry window fails closed.

## Readiness after a helper restart

Drain the node before planned helper maintenance. Stopping the helper
ends running microVMs in its service cgroup. Restarting the node agent
alone leaves the helper running. Check the [upgrade limits](upgrade.md)
before acting on a host with retained checkpoints.

A helper restart can recreate that cgroup. Its inode is part of the
host generation, even when the binary, host boot and node ID stay the
same. Expect `Validating` when the node reports a new generation. The
previous smoke result no longer applies. Keep the existing enrollment.
A fresh successful qualification can reuse the existing approval for
unchanged artifacts.

Before resuming placement, confirm a fresh heartbeat for the same node,
`Ready`, `linux_smoke_current=true` and `artifact_policy_approved=true`.
An active unit alone cannot establish readiness. If qualification fails,
follow the [recovery guidance](#qualification-awaiting-explicit-recovery).
The [earlier drained-node observation](../reports/m3-lab02-persistent-m1-2026-11-18.md)
took about a minute. That observation sets no time limit for recovery.

## Control-plane qualification history

Each qualification renewal is one `node_qualifications` row, about 100 a day
per node. Up to `REV_S3` nothing removes them, and at 1,024 rows the control
plane refuses every new challenge, so a node stays `Validating` for good about
10.3 days after its first challenge
([design](../cp-qualification-row-retention.md)).

From the release after `REV_S3` (migrations `0069` and `0071`), every new
challenge first prunes the node's old rows, in the same transaction and under
the same node lock (`internal/enrollment/qualification_retention.go`). A row is
removed only if all of these hold:
- it is not the node's current qualification (`nodes.qualification_id`);
- it is not among the node's 40 newest rows (the node holds only its newest
  request key, and `observe-qualification.sh` reads the newest 40);
- it is settled: accepted, or unaccepted and expired;
- its newest timestamp is more than 24 h old;
- if it is retired, its retirement is more than 7 days old.

A **generation anchor**, the newest accepted row of its generation and
`host_generation`, is no longer kept live
([anchor retention](../qualification-anchor-retention.md)). Before it is
removed, its generation, its full `host_generation`, its challenge ID, its
receipt hash and its acceptance time are copied into the body-less ledger
`node_qualification_anchors`, in the same transaction. Restart, reboot
ownership, transition preparation and delivery, and the multi-generation
generation set read the live rows and then the ledger, so they answer the
same as before. Only the receipt body of an anchor more than a day old is
gone. Restart honours a prior generation only if its stored `host_generation`
decodes strictly, hashes to the recorded generation, passes today's
host-generation checks and equals the current Ready row apart from the
delegated cgroup inode. It does not re-check the prior receipt's smoke
evidence, live or compacted, so compaction never changes its answer.

One challenge removes at most 64 rows, oldest first, so the node lock (which
admission takes with `SKIP LOCKED`) is held briefly. In steady state a node
keeps about 100–170 live rows at normal to hourly restart rates, and at most about 300 at the daily rate limit (a crash loop). After an upgrade, a
node with a long history loses 64 rows per challenge until it reaches that
level; a node already at 1,024 rows qualifies again at its next challenge. If
that node is also at the daily rate limit (a crash loop that just ended), each
challenge is refused `qualification_rate_limited` and its prune rolls back
with it; once the 24-h window rolls, the next heartbeat's challenge compacts
and is issued, with no operator step.

Each removed row moves into `node_qualification_tombstones`, with every field
except the receipt body (`retirement_key` included, from `0071`). The database
refuses a row removed without its exact tombstone, any change to a tombstone
or a ledger row (`TRUNCATE` included, also through `CASCADE` from `nodes`,
`node_qualifications` or the tombstones), a ledger row that does not copy a
live accepted row removed in the same transaction, and any new or renamed row
with a tombstoned key or ID. It also keeps the keep-rules that protect a
reader, whatever code path deletes: it refuses to remove an unsettled row or
one under 24 h old, a retired row under 7 days old, and an anchor whose pair
is not in the ledger. A pruned key is refused like an expired one (409
`unavailable`, or 409 `conflict` for an earlier epoch), so it never gets a new
challenge. Its status reply (`/v1/nodes/qualification/status`) is `found:
false` with the tombstone under `pruned`, not a plain absence; a pruned
retirement's fields stay in the database only.

Two limits remain, each with its own 409 code:
- `qualification_history_full`: the node has 1,024 live rows. With `0071`
  this is transient: it needs hundreds of operator retirements within 7 days,
  and it heals as rows age past 24 h, or 7 days for retired rows. A control
  plane with `0069` but without `0071` never frees anchors, so there it is
  permanent once anchors and retired rows are near 1,024 (below).
- `qualification_rate_limited`: the node was issued 256 challenges in the last
  24 h. Normal renewal issues about 100. A node that requalifies on every loop
  (for example a sustained `linux_smoke_current=false`) reaches it in a few
  hours and then waits for the window.

Both are ordinary refusals for the agent. It repeats the same key at each
heartbeat and logs its own constant text, which is true against every control
plane because the reply carries only the code:

```
… qualification challenge refused by control plane (HTTP 409, control-plane qualification history full; see the operator guide, control-plane qualification history)
```

To see the node's history:

```sql
SELECT count(*) AS live, count(*) FILTER (WHERE issued_at > now() - interval '24 hours') AS last_24h FROM node_qualifications WHERE node_id = '<node>';
SELECT count(*) AS pruned, max(removed_at) AS last_prune FROM node_qualification_tombstones WHERE node_id = '<node>';
SELECT count(*) AS anchors_compacted, count(DISTINCT host_generation->>'boot_id') AS boots FROM node_qualification_anchors WHERE node_id = '<node>';
```

To tell the transient case from the permanent one (a control plane without
`0071`), count the live anchors and retired rows:

```sql
SELECT count(*) AS live,
 count(*) FILTER (WHERE retired_at IS NOT NULL) AS retired,
 count(*) FILTER (WHERE accepted_at IS NOT NULL AND NOT EXISTS (SELECT 1 FROM node_qualifications n WHERE n.node_id=q.node_id AND n.generation_sha256=q.generation_sha256 AND n.accepted_at IS NOT NULL AND (n.accepted_at>q.accepted_at OR (n.accepted_at=q.accepted_at AND n.id<q.id)) AND n.receipt->'host_generation'=q.receipt->'host_generation')) AS anchors,
 count(DISTINCT q.receipt->'host_generation'->>'boot_id') AS boots
FROM node_qualifications q WHERE q.node_id = '<node>';
```

With `0071`, live anchors older than a day are compacted at the next
challenge, so `anchors` stays small. Without `0071`, the case is permanent
when `anchors + retired` is close to 1,024; if `live` is 1,024 but
`anchors + retired` is well below it, the node heals as rows age past 24 h.
There is no supported way to free anchors on a control plane without `0071`:
`qualification-recover` only retires, and a manual `DELETE` is refused by the
triggers, which must not be disabled (that would change reboot and transition
answers). Watch `anchors` and warn above about 800; install `0071`, whose
first challenge compacts the anchors in place, or re-enroll the node through
the [revoked-host procedure](#re-using-a-revoked-host). `0071` ships in the
same release as `0069`, so no released control plane has `0069` alone.

**The node agent's own archive.** The node-side archive retention of the same
release prunes the agent's `qualification-history` too, and a full history is
a deferral, not an exit ([a full node-local qualification
history](#a-full-node-local-qualification-history)). Run both sides from the
same release. Nodes on `REV_S3` keep the node-age limits in the
[M5 runbook](../runbooks/m5-lab02-installed-transition.md#rev_s3-time-bound)
and the [soak runbook](../runbooks/soak.md).

## Qualification awaiting explicit recovery

`node-agent run` renews the node's Linux qualification about every 15 minutes.
Each renewal runs one smoke microVM through the helper for a control-plane
challenge. Some outcomes leave retained progress that the automatic path never
reruns, replaces or submits. `node-agent qualification-recover` advances it
([qualification recovery](../architecture/qualification-recovery.md)). The only
automatic way out is a host generation change (a reboot changes the boot ID; a
helper, artifact or profile change changes the generation too): the next
heartbeat then archives a retained receipt, or an expired challenge that never
started, unchanged as `generation_changed` and starts a fresh qualification for
the new generation. That does not apply to the last two reasons below. The
cases (`internal/nodeclient/qualification.go`) and the reason the agent logs
for each:

| Reason | Cause |
| --- | --- |
| `qualification smoke failed; retained receipt requires recovery` | The smoke completed with verified cleanup but failed. A short loss of the guest's internet egress is enough: the network probe needs `nslookup example.com 1.1.1.1`, `wget http://example.com` and `nc 1.1.1.1 443` to succeed. The helper returns this clean failed receipt and writes no qualification capture for it. With the allow-probe retry opt-in, one such blip is retried once ([a retried allow probe](#a-retried-allow-probe)); read the helper's `qualification_probe_retry` event before recovering an allow-stage failure. |
| `qualification challenge expired; retained progress requires recovery` | The challenge expired, five minutes after issue, before its result was accepted. This takes precedence over the failed-smoke reason. |
| `qualification recovery pending; explicit recovery required (<condition>)` | A `qualification-recover` started but did not finish. From the release after REV_S3, `<condition>` names what the retained progress waits on, so the marker no longer hides it. It is one of the other reasons in this table, or `no challenge retained for the request key`, `started smoke has no retained receipt`, `started smoke fenced as absent`, `retained receipt not accepted`, `accepted qualification retained` or `challenge retained, smoke not started`. Earlier releases log the reason without the condition. |
| `unresolved qualification on previous generation; recovery required` | The host generation changed while a started smoke had no receipt. From the release after REV_S3, the agent first reads the helper's history for that operation (read-only) at each heartbeat. A clean receipt there ends the attempt by itself ([generation change during a smoke](#other-qualification-states-that-keep-the-agent-up)). This reason remains only when the helper has no record, the lookup fails, or cleanup was not verified. |

**What the node looks like.** The agent keeps running. It targets 30 s
between heartbeat starts and checks revocation each pass. Each
iteration logs two lines:

```
Heartbeat accepted; qualification unavailable or awaiting recovery; continuing lifecycle reconciliation
Qualification awaiting explicit recovery (node-agent qualification-recover): <reason>
```

A one-shot `node-agent heartbeat` in this state logs the second line and then
exits 1 with `node agent failed: heartbeat accepted; qualification unavailable`.

`shapebox_node_heartbeats_total{result="degraded"}` rises. The control
plane keeps the node `Validating`, or moves it from `Ready` to `Validating` once
the last accepted qualification's `valid_until` passes (at most 15 minutes).
The node gets no new launch authority until fresh qualification is accepted. The
retained receipt is never resubmitted. Revocation still works in this state: the
next heartbeat gets `node_revoked`, and the agent writes `revoked.json` and
exits 77 ([above](#what-the-node-agent-does-after-revocation)).

**Recovering.** Recovery cannot run beside the daemon, because both need the
exclusive state-directory lock.

1. Find the reason in the journal:
   `journalctl -u shapebox-node.service | grep 'Qualification awaiting explicit recovery'`.
   For a failed smoke, read the receipt's failing evidence first, for example
   with `node-agent smoke-inspect` (the operation ID is the challenge ID). A
   real fault can make the next renewal fail the same way. Fix it before
   recovery. For `ipv6-deny`, check the
   [IPv6 diagnostic and reader compatibility](upgrade.md#rollback-limits).
   When `failed_stage` is `dns-allow`, `http-allow` or `tcp443-allow` on an
   opted-in install, also read the helper's `qualification_probe_retry` event
   for that operation ID: a `counters_changed` refusal means inspect the host
   before you recover ([a retried allow probe](#a-retried-allow-probe)).
2. Stop the node unit.
3. Run `node-agent qualification-recover --config FILE` under the unit's own
   service credentials and sandbox. Do not copy credentials or run a second
   process against the live state. Recovery:
   - asks the control plane for the exact challenge;
   - retires it with compare-and-swap;
   - archives the retained progress, failed receipt included, unchanged under
     `qualification-history/`;
   - clears current progress.

   It launches no guest. If it stops with an error, the progress is kept, and
   repeating the command is safe. The exception, from the release after
   REV_S3, is a request key the control plane has no challenge for: see
   [No row exists](#other-qualification-states-that-keep-the-agent-up) below.
4. Start the node unit. The next heartbeat starts a fresh qualification with a
   new request key, challenge and operation ID.

**Releases before this change.** An agent from such a release exits 1 on the
failed-smoke, recovery-pending and previous-generation reasons. It meets the same
retained progress at every restart, so systemd's start limit leaves the unit
`failed`, and a failed unit cannot receive a revocation. Each exit logs
`node agent failed: <reason>`. The journal then shows `Start request repeated
too quickly`, while the unit keeps `Result=exit-code`, not `start-limit-hit`
(systemd 255 on lab02, 2026-11-23:
[node-journal report](../reports/m5-lab02-node-journal-2026-11-23.md)). On lab02
one failed guest DNS probe (`failed_stage=dns-allow`) was enough: the challenge
was issued at 10:12:44Z, the first exit came about 12 s later (10:12:56Z), and
after six restarts the start limit stopped the unit at 10:14:03Z, about 80 s
after the challenge. Only the expired-challenge reason was already non-fatal.
The challenge expires five minutes after issue. After that, the expiry check
runs before the receipt check, so a `systemctl reset-failed` and `start` of such a release stays up, in the
expired-challenge state.

### A retried allow probe

From the release after REV_S3, a smoke profile with
`"qualification_allow_probe_retry": true`
([upgrade](upgrade.md#node-services), [design](../renewal-smoke-probe-retry.md))
lets the renewal smoke retry **one** failed allow probe (`dns-allow`,
`http-allow` or `tcp443-allow`) **once**, after a fixed 1 s pause, in the same
microVM and operation. A single short loss of the guest's internet egress then
no longer needs `qualification-recover`. The helper retries only when all of
these hold:

- the first attempt returned a command failure (an exit status or the guest's
  own timeout) within 3,500 ms; a guest-connection, transport or malformed
  reply, a cancelled or truncated command, or a slower result is final;
- no other allow probe was retried in this smoke;
- at least 30 s are left on the smoke's 90 s deadline;
- every drop counter of the claim's two `acpn_<id12>` tables (the VM
  namespace's and the host's) is unchanged between a read after
  `net-config` and a read after the pause: the same keys and values. A missing
  key, a decrease, a failed read or a read slower than 500 ms counts as a
  change.

Deny probes and configuration steps never retry. Sessions and checkpoint
resume never retry either.

**A retried acceptance** looks like an ordinary one, plus:

- the receipt's `evidence.network.allow_retry` record: the stage, the pause
  (`backoff_ms: 1000`), both counter snapshots (`counters_baseline`,
  `counters_at_retry`, keys `ns/<counter>` and `host/<counter>`) and both
  attempts (`exit_code`, `timed_out`, `duration_ms`, `passed`). It is kept in
  the helper journal, the node's progress and history, and the control
  plane's `node_qualifications.receipt`;
- one node-agent line:
  `Qualification accepted after allow-probe retry: stage=dns-allow first_exit=1 first_timed_out=false`;
- `shapebox_node_qualification_allow_retries_total{stage,result}` rises
  (`result` is `accepted`, or `failed` when the retried receipt was retained
  as a clean failure).

A per-node rate of retried acceptances is the signal of flaky egress.

**The helper's `qualification_probe_retry` event.** The helper logs one JSON
line per retry decision to its service journal
(`journalctl -u shapebox-helper.service | grep qualification_probe_retry`):

```
{"version":1,"event":"qualification_probe_retry","operation_id":"<challenge id>","stage":"dns-allow","outcome":"refused","refusal":"counters_changed","changed_counters":["ns/other_drops"],"first_exit_code":1,"first_duration_ms":3012}
```

`outcome` is `passed`, `failed` (the retry ran and failed), `refused` or
`not_needed` (no allow probe failed; `changed_counters` then lists the
counters that moved across the allow probes, normally none). `refusal` is
`transport`, `slow_attempt`, `budget_spent`, `deadline`, `canceled` or
`counters_changed` (with `counters_unavailable: true` when a read failed).
The event carries counter names, never values or guest output.

**Read this event before you recover an allow-stage failure.** A refused
retry leaves **no** record in the receipt: its failed receipt is
byte-identical to one without the opt-in. The event is the only evidence of
why. A `counters_changed` refusal means the claim's own firewall dropped
traffic during probes that should send only allowed traffic: a policy fault
or unexplained guest traffic, not an internet blip. **Inspect the host first**
(the helper's network policy, the guest image, what the counters named), and
run `qualification-recover` only once you know the cause. The stray-drop
residual this retry made more likely is
[SEC-59](../security/findings-register.md#sec-59), fixed in releases built
from the integration branch after [#894](https://github.com/Shapehost/shapebox/pull/894)
(each deny probe proves its own drop); REV_S5 still has it, so keep the
opt-in off there.

These still need explicit recovery, as before: two allow failures in one
smoke, an outage longer than about 4.5 s, any refused retry, and any
non-network failure.

### Other qualification states that keep the agent up

Four more qualification outcomes used to make `node-agent run` exit 1 at
every start until systemd's start limit stopped the unit. The last two, a
malformed challenge and a malformed acceptance, are fixed only in the release
after REV_S3. So are three related cases further down: a [host generation
change during a smoke](#a-host-generation-change-during-a-smoke), [control-plane
replies over 64 KiB](#control-plane-replies-over-64-kib) to other requests, and
[recovery status replies](#recovery-status-replies-that-cannot-be-retained)
that cannot be retained. They now keep the agent
running in the same way: it heartbeats every 30 s, runs lifecycle
reconciliation, stays `Validating` (nothing is accepted, so no `valid_until`
is set; for a malformed acceptance, see the exception below), raises `shapebox_node_heartbeats_total{result="degraded"}`, and
still stops with exit 77 and `revoked.json` on a revocation, including one
answered to the qualification request itself. None of these states launches
new qualification work. A one-shot `node-agent heartbeat` logs the reason line,
then exits 1 with `node agent failed: heartbeat accepted; qualification
unavailable`.

**The control plane refuses the challenge or the result.** The first log line
above is followed by:

```
Qualification refused by control plane; not Ready, repeating the same request at the next heartbeat: qualification <challenge|result> refused by control plane (HTTP <status>)
```

From the release after REV_S3, the agent also recognizes the two typed 409
codes of a control plane with qualification row retention
([design](../cp-qualification-row-retention.md) §6 A.1) and names them with
its own constant text. It never logs the control plane's reply:

```
… qualification challenge refused by control plane (HTTP 409, control-plane qualification history full; see the operator guide, control-plane qualification history)
… qualification challenge refused by control plane (HTTP 409, control-plane qualification challenge rate limit; it clears as the 24-h window rolls)
```

Both are deferred exactly like the untyped refusal: the agent repeats the same
request key at each heartbeat, and goes on by itself once the control plane
issues the challenge. Any other body, and any status other than 409, keeps the
untyped line.

This covers every 4xx except 401, 403 and 429. 429 and 5xx stay retryable, and
401 and 403 (identity) stay fatal. The control plane's answers
(`internal/enrollment/qualification.go`) are:
- A 409 `unavailable` response can mean the last heartbeat is missing,
  at least two minutes old, ahead of the database clock or missing a
  generation. The request key's challenge may have expired, been retired
  or been pruned. Another unexpired challenge may be pending for this
  epoch, or the result may fall outside the challenge's time bounds.
  Through `REV_S3`, reaching 1,024 challenges also returns this response.
- 409 `qualification_history_full` and `qualification_rate_limited` (from the
  release after `REV_S3`): see
  [Control-plane qualification history](#control-plane-qualification-history).
- 409 `conflict`: the generation or epoch changed, or a different receipt was
  already accepted for this challenge.
- 400 `invalid_request`: for a result, the control plane does not accept the
  receipt as qualification evidence.

The agent repeats the same request, unchanged, at each heartbeat and after a
restart: the same request key for a challenge, and the same retained receipt
for a result. A passing refusal (a pending challenge that expires, a stale
heartbeat) therefore clears by itself. A refused challenge has no operation ID,
so no smoke runs. A refused result keeps its receipt and runs no new smoke. It
is no longer sent once the challenge expires locally, five minutes after issue,
and the node then waits in the expired-challenge state above, so
`qualification-recover` retires it.

For a challenge that keeps being refused, first check whether the control plane
has a `node_qualifications` row for this node with the agent's request key
(from the release after `REV_S3`, also look in `node_qualification_tombstones`).
The key is `.qualification.key` in the agent's `identity.json`. That file also
holds the node's private key, so print only this field, for example with
`jq -r .qualification.key`.
- **A row exists.** For example, the challenge reply was lost and the challenge
  then expired or was retired. Stop the unit and run `qualification-recover` as
  above. It retires that challenge, and the next start qualifies with a new
  key.
- **No row exists.** Causes are the 1,024-challenge cap (from the release after
  `REV_S3`, `qualification_history_full`), the daily challenge rate
  (`qualification_rate_limited`), a stale heartbeat, another pending challenge
  or a generation conflict. Fix the control-plane
  cause, for example with retention below the cap. The next heartbeat then
  gets a challenge for the same key, and the agent goes on by itself.
  Recovery has nothing to retire here. From the release after REV_S3, if you
  run it anyway, it exits 1 with:

  ```
  node agent failed: qualification recovery: control plane has no qualification for the request key; nothing retired, recovery marker cleared; the next heartbeat repeats the challenge request for the same key
  ```

  It retires and archives nothing and keeps the request key. It clears only
  its own retirement marker, which it writes before asking the control plane.
  No retirement was ever sent with that marker, because retirement needs a
  stored challenge. After the next start the agent again logs the refusal
  line above, or goes on with the same key once the control plane issues its
  challenge. A challenge the control plane issues late for the key, from an
  earlier request, is the one the node then runs. If that late challenge has
  already expired when the node asks for it, the control plane refuses the
  same key with 409 from then on. A row now exists, so handle it as **A row
  exists** above: recovery retires that challenge, and the next start
  qualifies with a new key.
  While the control plane still has no row, running recovery again gives the
  same result.

  **Releases up to REV_S3** handle this differently. Recovery stops with
  `qualification challenge absence is unresolved; progress retained` and
  leaves its retirement marker. From then on the agent reports
  `qualification recovery pending; explicit recovery required` and no longer
  asks for the challenge. No later recovery on such a release, and no
  generation change, clears that marker, so do not run `qualification-recover`
  there for a key without a row. A node already stuck in this way recovers
  after an upgrade to the release after REV_S3. The marked start reports
  `qualification recovery pending; explicit recovery required (no challenge
  retained for the request key)`. Stop the unit, run `qualification-recover`
  once (it gives the result above), and start the unit.
- **No row exists, but `.qualification.challenge` is set.** The control plane
  issued that challenge. Up to `REV_S3` it never deletes these rows, so this
  means a different or restored control-plane database. From the release
  after `REV_S3`, first look for the key in `node_qualification_tombstones`:
  a tombstone means the control plane pruned that settled challenge, and the
  node's state directory was restored or rolled back (the control plane keeps
  a node's 40 newest rows, and a node holds only its newest key). The status
  reply then carries `pruned`, which this agent does not read yet, so it still
  prints the message below. From the release after
  REV_S3, recovery refuses it with `qualification recovery refused: control
  plane has no record of retained challenge <ID>; progress and recovery marker
  retained; control-plane inspection required`. It retires, archives and
  launches nothing. The agent then reports recovery pending with the retained
  condition. Restore the control plane's `node_qualifications` row, or
  re-enroll the node after inspecting the host.
- **The key's challenge was pruned (release after REV_S3, on both sides).** A
  control plane with row retention moves settled rows older than 24 h, outside
  a node's 40 newest, into `node_qualification_tombstones`, and answers the
  status of such a key with `found: false` and the tombstone under `pruned`.
  The node holds only its newest key, so it can hold a pruned one only after
  its state directory was restored or rolled back. Recovery reads the
  tombstone:
  - With `.qualification.challenge` set, and the tombstone naming the same
    challenge, epoch and issue time, recovery exits 1 with `qualification
    recovery refused: control plane pruned retained challenge <ID> (settled
    over 24 h ago; only its tombstone remains, it cannot be retired); this node
    state was restored or rolled back; progress and recovery marker retained;
    state directory inspection required`. It retires, archives and launches
    nothing; the control plane can neither retire nor accept the challenge.
    Find out how the state directory was restored, then re-enroll the node
    after inspecting the host. Before, this case printed the record-missing
    message above ("another or restored control-plane database"), which was
    wrong. A tombstone naming another challenge, epoch, issue time or
    generation is refused as `qualification recovery refused: control-plane
    status reply not retained: <reason>; progress and recovery marker
    retained`.
  - With key-only progress (the node never stored the challenge), recovery
    exits 1 with `qualification recovery: control plane pruned the request
    key's challenge, which this node never retained; the key is never issued
    again; progress archived as control_plane_pruned and cleared; the next
    heartbeat qualifies with a new key`. No smoke can have run for a challenge
    the node never stored. Start the unit; it qualifies with a new key.
    Keeping the key, as for a key without a row, would repeat a challenge the
    control plane refuses forever.

  An older control plane never sends `pruned`, so these cases do not arise
  there.

A status reply that is neither a found challenge nor a plain `found: false`
stops recovery with `invalid qualification status reply; progress retained`
(`invalid control-plane response` if it does not decode), and the marker
stays. A found reply that cannot be retained is refused before any of it is
copied; see [recovery status replies](#recovery-status-replies-that-cannot-be-retained). A failed status request (429, 5xx, a timeout) keeps the
marker too, and repeating recovery is safe. 401 and 403 stay fatal, and a
revocation still ends the agent with exit 77 and `revoked.json`.

While no retirement marker is set, a host generation change archives the
key-only progress as `generation_changed` and starts afresh.

**The smoke returned a receipt the node cannot retain.** The first log line
above is followed by:

```
Qualification blocked; not Ready, no further smoke for this challenge: qualification smoke receipt for operation <challenge ID> not retained: cleanup unverified; host inspection required
```

The variant ending `receipt names another operation or host generation; host
inspection required` means the receipt does not belong to the attempt. From
the release after REV_S3, a receipt with verified cleanup that names only
another host generation is not this state: see [a host generation change
during a smoke](#a-host-generation-change-during-a-smoke). A receipt without
verified cleanup reports the cleanup reason even when its generation differs
too. The
receipt is never stored, submitted or archived, so the node's progress keeps
the started attempt with no receipt. The agent asks the helper for that
operation once per process: each restart repeats the lost-reply resume, and
gets the same answer.

**Treat unverified cleanup as a host incident.** A guest or its resources
(jailer process, cgroup, network namespace, disk clones) may still be present.
The released helper never returns such a receipt. Instead it answers 409, keeps
the operation's intent without a receipt in its journal, and refuses every
later smoke and lookup until that journal is resolved. On such a host the agent
logs only the first line (`qualification unavailable`), and the helper's own
journal shows the cause. The `Qualification blocked` line therefore also means
a helper outside its contract.

There is no agent-side way forward from this state:
- `qualification-recover` refuses the same receipt with the reason above. It
  leaves its retirement marker, so the next starts report `qualification
  recovery pending; explicit recovery required (started smoke has no retained
  receipt)` (without the condition before the release after REV_S3).
- A host generation change turns the attempt into `unresolved qualification on
  previous generation; recovery required`, which recovery refuses the same way.

Inspect the host, then follow the host's teardown or reinstall procedure.

**The control plane sent a challenge the node cannot retain** (from the
release after REV_S3). The first log line above is followed by:

```
Qualification challenge malformed; not Ready, repeating the same request at the next heartbeat: qualification challenge from control plane not retained: <reason>
```

The reason is one of `reply undecodable`, `reply over 64 KiB`, `invalid
challenge ID`, `names another node`, `invalid epoch`, `names another host
generation` or `invalid validity window` (issue time missing, expiry not after
issue, or more than six minutes after it). The node checks the reply with the same rule it applies to
stored progress, before it stores anything, so it never accepts such a
challenge: its progress keeps only the request key, and no smoke runs. A
released control plane does not send such a reply, so this line means a
control-plane defect, or, for `reply undecodable` or `reply over 64 KiB`,
something between the node and the control plane answering 200 itself.
Investigate it there.

The agent repeats the same request key at each heartbeat and after a restart,
as for a refused challenge. A host generation change archives the key-only
progress as `generation_changed` and starts afresh. Fix the control plane
first, and do not run `qualification-recover` while the reply is still
malformed. Recovery reads the challenge again, from the status request. If that
copy is malformed too, recovery refuses it (from the release after REV_S3 with
`qualification recovery refused: control-plane status reply not retained:
challenge <reason>; …`, see [recovery status
replies](#recovery-status-replies-that-cannot-be-retained)) and leaves its
retirement marker,
and the agent then reports `qualification recovery pending; explicit recovery
required` (from the release after REV_S3, followed by `(no challenge retained
for the request key)`) and no longer asks for the challenge.

Once the control plane answers correctly, what happens depends on whether it
had issued a challenge for the key:
- **No challenge was issued** (for example, a proxy answered), or the issued
  challenge is still unexpired: the agent goes on with the same key by itself.
- **The issued challenge expired**, five minutes after issue, as it does when
  the fix takes longer: the control plane now refuses the key, and the
  malformed line is replaced by `qualification challenge refused by control
  plane (HTTP 409)`. This is the **A row exists** case of a refused challenge
  above: stop the unit and run `qualification-recover`. The next start
  qualifies with a new key.

**The control plane sent an acceptance the node cannot retain** (from the
release after REV_S3). The first log line above is followed by:

```
Qualification acceptance malformed; not Ready, re-sending the same receipt at the next heartbeat: qualification acceptance of challenge <challenge ID> from control plane not retained: <reason>
```

The reason is one of `reply undecodable`, `reply over 64 KiB`, `names another
challenge`, `names another epoch`, `names another host generation`, `names
another receipt`, `invalid scope`, `claims readiness` or `invalid validity
window` (acceptance time missing, `valid_until` not after it, or more than 16
minutes after it).
The node checks the reply of the result request with the same rule it applies
to stored progress, before it stores anything, so it is never qualified on
such a reply: its progress keeps the challenge and the receipt without an
acceptance, no `valid_until` is set in its state and no new smoke runs. The
control plane's own record is separate. If the control plane itself stored the
acceptance before it sent the bad reply, `shapebox user nodes …` can show the
node `Ready` (given an approved artifact policy) until that acceptance's
`valid_until`, 15 minutes after it was accepted, and the control plane may
place machines on it in that time. A
re-sent receipt gets the same stored acceptance back and does not extend it,
so the node then returns to `Validating`. A released control plane does not
send such a reply, so this line means a control-plane defect,
or, for `reply undecodable` or `reply over 64 KiB`, something between the node
and the control plane answering 200 itself. Investigate it there.

The agent re-sends the same retained receipt at each heartbeat and after a
restart, as for a refused result. A host generation change archives the
attempt, with its receipt and without an acceptance, as `generation_changed`
and starts afresh. Fix the control plane first, and do not run
`qualification-recover` while the reply is still malformed. Recovery takes the
acceptance, if the control plane has one, from the status request. If that
copy is malformed too, recovery stops and leaves its retirement marker: with
`invalid persisted qualification progress` up to REV_S3, and from the release
after REV_S3 with `qualification recovery refused: control-plane status
reply not retained: acceptance <reason>; …`, before anything of the reply is
stored ([recovery status replies](#recovery-status-replies-that-cannot-be-retained)), and the agent then reports
`qualification recovery pending; explicit recovery required` (from the
release after REV_S3, followed by `(retained receipt not accepted)`, or by
the expired-challenge reason once the challenge has expired).

Once the control plane answers correctly, what happens depends on the
challenge, which expires five minutes after issue:
- **The challenge is still unexpired:** the agent records the acceptance for
  the same challenge and receipt by itself.
- **The challenge expired**, as it does when the fix takes longer: the agent
  stops sending the receipt, and the malformed line is replaced by the
  expired-challenge state above (`qualification challenge expired; retained
  progress requires recovery`). Stop the unit and run `qualification-recover`.
  It retires the attempt, and the next start qualifies with a new key.

#### A host generation change during a smoke

From the release after REV_S3. The node probes the host generation, and the helper observes it
again when it starts the smoke. If the generation changes in between (a
helper, artifact or profile change, for example), the helper runs and
journals the operation under the new generation, with verified cleanup. Such a
receipt can never qualify the attempt, whose challenge names the old
generation, but it proves that the operation finished and was cleaned up. The
agent therefore ends the attempt: it archives it as `generation_changed`, with
that receipt in the record's `other_generation_receipt` field, clears its
progress, and logs, after the first line above:

```
Qualification attempt abandoned after host generation change; not Ready, re-qualifying at the next heartbeat: qualification attempt <challenge ID> abandoned after a host generation change; archived as generation_changed, the next heartbeat qualifies afresh
```

The next heartbeat reports the new generation and starts a fresh
qualification with a new request key. Nothing is submitted or retired for the
abandoned challenge; the control plane's challenge names the old generation and
expires. The same happens after a restart, or when the smoke reply was lost:
once the node reports the new generation, the agent reads the helper's history
for the started operation (read-only, once per heartbeat). A clean receipt for
another generation ends the attempt as above. A clean receipt for the attempt's
own generation (a finished smoke whose reply was lost) is first retained, and
then archived with the attempt in the same way. Without a clean receipt (no
record, a lookup error, unverified cleanup) the attempt waits as `unresolved
qualification on previous generation` as before. `qualification-recover` also
accepts such a clean other-generation receipt as safe-retirement evidence. It
retires the challenge and archives the attempt as `explicit_retirement` with
the receipt. A node that an earlier recovery left with its marker set
(recovery pending) therefore recovers with one more `qualification-recover`.
Before this change the receipt was refused as unusable (`Qualification
blocked`), the attempt then waited as `unresolved qualification on previous
generation` on every heartbeat, and recovery refused the same receipt, so the
node stayed `Validating` for good.

#### Control-plane replies over 64 KiB

From the release after REV_S3. The agent never reads a reply over its response bound (64 KiB for these
requests). For a 200 reply to a request that is safe to repeat, it now logs:

```
Control-plane reply not read; repeating the same request: control-plane <request> reply over the response bound; not read, the same request is safe to repeat
```

| Request | `<request>` | What happens |
| --- | --- | --- |
| heartbeat | `heartbeat` | `run` treats it like an unreachable control plane (`Control plane unavailable; retrying with bounded backoff`) and sends the next heartbeat, with a new sequence, after the backoff. |
| certificate rotation, and its acknowledgement | `rotation`, `rotation acknowledgement` | The pending rotation is kept with the same rotation key and CSR, which the control plane answers with the same identity. `run` repeats it after the backoff. |
| enrollment (`run --ensure-enrolled`) | `enrollment` | The stored CSR is redeemed again, with the same answer. |
| qualification provenance authorization, after an acceptance | `qualification provenance authorization` | The heartbeat is accepted and the authorization (read-only on the control plane) is repeated at the next heartbeat. |
| `qualification-recover` status and retirement | `qualification status`, `qualification retirement` | Recovery exits 1 with that line's reason. Progress and the marker are unchanged, and running the same recovery again is safe (the retirement replays for the same retirement key). |

Qualification challenge and result replies over 64 KiB are the malformed
challenge and acceptance cases above. An oversize reply with any other status,
including 401 and 403, is still fatal (`node agent failed: response exceeds
bound`) and is never read, so it is never taken for a revocation. Every other
request keeps its existing handling of a failed request, which this reply is:
inside `run`, lifecycle, runtime, exec, file and checkpoint work is non-fatal
and keeps its durable state for the next iteration, and the one-shot reboot,
certificate-recovery and checkpoint commands exit 1. A released control plane does not send such a
reply, so this line means a control-plane defect or something between the node
and the control plane answering 200 itself.

#### Recovery status replies that cannot be retained

From the release after REV_S3. `qualification-recover` now checks the whole status reply, and later
the retirement acknowledgement, before it copies any of it into progress. A
reply that cannot be retained, or that contradicts the retained attempt or the
helper's evidence, stops recovery with:

```
node agent failed: qualification recovery refused: control-plane <status|retirement> reply not retained: <reason>; progress and recovery marker retained
```

The reasons are `found without a challenge`, `challenge <challenge reason>`
(the malformed-challenge reasons above), `names another challenge than the
retained one`, `acceptance <acceptance reason>` (the malformed-acceptance
reasons above), `acceptance differs from the retained one`, `acceptance
without a completed helper receipt for this generation`, `acceptance
contradicts the durable absence fence`, `acceptance of a smoke that never
started`, `acceptance of a receipt that is not qualification evidence`,
`retired by a different recovery`, `retirement key without retirement time`,
`invalid retirement time`, `not retired by this recovery` and `acceptance
lost`. Nothing is copied and no helper fence is requested. At the status stage
nothing is retired either. The marker stays, so the agent reports recovery
pending, and the same recovery completes once the control plane answers
correctly. Before this change, recovery stored the status reply's challenge
first and checked the rest afterwards. It could also store the helper's
receipt, or even have the helper write a durable fence, before it refused the
reply, often with the bare `invalid persisted qualification progress`.

#### A full node-local qualification history

Each superseded qualification attempt (an accepted renewal, a generation
change, an explicit retirement) is archived as
`<state>/qualification-history/<request key>.json` before the agent clears it.
Up to REV_S3 nothing removes these records, and the 1,025th archive is a plain
error: `node-agent run` exits 1 with `node agent failed: qualification history
retention required`, every restart meets the same directory, systemd's start
limit stops the unit, and the 1-h certificate expires. At about 100 renewals a
day that is about 10.3 days after the node's first challenge, or earlier after
generation changes ([design](../cp-qualification-row-retention.md) §3).

From the release after REV_S3 (`internal/nodeclient/qualification_history.go`),
each new archive first removes records that meet **all** of these:
- written more than 24 h ago (the record's modification time);
- not among the 16 newest records;
- not the record being written, and not the current progress's key.

At most 64 records go per archive, oldest first. Only regular `0600` files of
the agent's user with a record's name are removed; any other entry is kept and
counted. Kept entries count toward the 1,024 cap, so more than 1,024 of them
keep the history full until an operator removes them. A node therefore keeps about one day of renewals plus the keep window
(about 115 records). A REV_S3 node at 1,024 records archives again at its next
renewal, generation change or recovery, with no operator step, and drains to
that level 64 records per renewal. The newest records, which `qualification-recover`
and the lab smoke read, are always kept. Retired attempts stay on the control
plane for 7 days, and their tombstones keep the retirement for good.

A record is written whole: staged as `.staging-<random>`, fsynced, linked to
its name and the directory fsynced. A process death or power loss leaves every
record either unchanged or gone, and the new one absent or complete; the next
start writes the same record and goes on. A staged file left by a crash is
removed by the next archive. A record that a REV_S3 agent left incomplete (a
crash during its in-place write) is completed atomically, instead of being
refused as `qualification history collision; retained for inspection` at
every start. A record that differs in any other way is still that refusal.

If more than 1,024 records were written within 24 h (only a node that
requalifies on almost every heartbeat does this), nothing is prunable yet. The
agent then keeps heartbeating, keeps its progress, and logs:

```
Qualification history full; not Ready, repeating the archive at the next heartbeat: qualification history full: 1,024 archived attempts and none prunable yet (each under 24 h old or among the 16 newest); progress retained, the next heartbeat repeats the archive
```

The node goes `Validating` once its acceptance expires, revocation still stops
it with exit 77, and the same archive succeeds once the oldest records are
24 h old. Find out why the node requalifies so often (the control plane's
`qualification_rate_limited` bounds it to 256 challenges a day). Do not delete
records by hand. `qualification-recover` has 64 records of headroom above the
cap, so an explicit retirement is not refused by a history the automatic path
filled.

#### Releases before these changes

These releases exit 1 in most of these states, at every restart, until the
start limit:
- for a refusal, with `node agent failed: control-plane request failed`;
- for an unusable receipt, with `node agent failed: invalid persisted
  qualification progress` on the same generation. After a generation change,
  a release with [PR #596](https://github.com/Shapehost/shapebox/pull/596)
  reports the previous-generation reason and stays up;
- for a malformed challenge (REV_S3 too), with `node agent failed: invalid
  persisted qualification progress`. If the same process saved any other state
  after that, the malformed challenge is stored, and every later start fails
  with the same message while it opens the state, before its first heartbeat;
- for a malformed acceptance (REV_S3 too), with `node agent failed: invalid
  persisted qualification progress`, or `node agent failed: invalid
  control-plane response` if the reply does not decode. In REV_S3 the
  malformed acceptance stays in memory, and a later save of other state in the
  same process stores it, so every later start fails the same way while it
  opens the state;
- for a full node-local qualification history (REV_S3 too), with `node agent
  failed: qualification history retention required`; see [a full node-local
  qualification history](#a-full-node-local-qualification-history);
- for a 200 challenge or result reply over 64 KiB (REV_S3 too), with
  `node agent failed: response exceeds bound`. Nothing is stored, and each
  start sends the same request again and exits. The same holds for a 200
  heartbeat, rotation, enrollment or provenance-authorization reply over
  64 KiB, until the release after REV_S3;
- for a generation change during a smoke (REV_S3 too) they do not exit, but
  they never recover by themselves: after the
  `Qualification blocked … receipt names another operation or host
  generation` line, the agent stays up but reports `unresolved qualification
  on previous generation; recovery required` for good, and
  `qualification-recover` refuses the receipt.

## Expired-certificate recovery

When a node was down past expiry, normal mTLS refuses it, and enrollment is
**not** a fallback:

1. Stop the node service. As the node UID, run
   `node-agent certificate-recovery-prepare --config FILE`. It prints the node
   ID, prior certificate SHA-256 and CSR SHA-256.
2. Administrator: `shapebox user certificate-recovery-ticket … --node ID --prior-fingerprint SHA --csr-sha256 SHA --request NAME --ttl-seconds 300 --output NEWFILE`
   (TTL 60–600).
3. Node UID: `node-agent certificate-recovery-redeem --config FILE --ticket-file FILE`.
4. Delete the ticket file once you have verified the new identity.

Node identity, sequence, assignments and holds are preserved. Readiness is
invalidated, so the node needs fresh qualification before new work. Bounded
installed same-node evidence exists. Fresh lifecycle acceptance is pending.

## Cordon

Set `"maintenance": true` in the node capacity spec:

```sh
shapebox user node-capacity-set … --node ID --request NAME --spec-stdin < capacity.json
```

New placements skip the node (`internal/machines/admission.go`). Suspend
(`internal/machines/checkpoint.go`), checkpoint resume and cold checkpoint
recovery also refuse a node in maintenance.
A drain-only mode exists in source since
[PR #368](https://github.com/Shapehost/shapebox/pull/368) (migration
`0061_node_drain_mode`): `shapebox user node-maintenance-set --node N --from X --to Y`
moves a node `active→draining`, `active→cordoned`, `draining→cordoned` or
`cordoned→draining`. It needs a capacity row. A node that never had
`node-capacity-set` has none and takes no placement anyway, so the transition is
refused with 409 `{"error":"conflict","reason":"node_capacity_unset"}`; the CLI
prints `API request rejected: conflict (reason: node_capacity_unset)` and says
why ([R8 drill 2](../reports/r8-fresh-install-drill-2026-12-11.md), D6). To record
such a node in maintenance, run `node-capacity-set` with `"maintenance": true`.
On such a node that is a full capacity setup: give real `vcpus`, `memory_mib`
and `disk_mib`, which are checked against the node's qualified limits (a lapsed
qualification answers 409 `no_capacity`). While `draining`, machines already on
the node can still resume on the same host, snapshot and publish; everything
else above is refused.
Leaving maintenance still goes through `node-capacity-set`. The drain drill has
not run on an installed node
([upgrade](upgrade.md#suspended-ram-checkpoints-restrict-host-changes)).
`shapebox user node-maintenance-plan --node ID` reports whether the node is
cordoned and what still blocks a drain ([maintenance plan](upgrade.md#maintenance-plan)).
Disks move between nodes only through an explicit snapshot publication and
restore. RAM checkpoints never move. No live migration exists.

## Node CA rotation

After a takeover, administrator status can include `rotation_due: true`.
It covers retained execution signing keys as well as the node CA. A CA
phase change alone cannot clear the [warning](../runbooks/alerts.md#shapeboxauthorityrotationdue).

OPS-05 K2b ([design](../design/authority-key-rotation.md) §2.2, §2.7) keeps
the control plane's node CA rotation state in its database (migration 0079):
a phase, the two CA identities, who staged it and when, and the list of
retired node CAs. A CA identity is two public SHA-256 values: `ca_sha256`, of
the CA certificate's DER (the value `node_certificates.issuer_sha256` holds),
and `spki_sha256`, of its public key (the `node_ca_spki_sha256` of
[disaster recovery](../runbooks/disaster-recovery.md)). No key bytes are
stored or returned.

**Rolling rotation (K3, owner decisions of 2026-12-05, K4).** Nodes hold a
*trust set* of one or two node CAs, delivered only by the node-local
[`shapebox node trust-stage`](#node-trust-set) (Q4: never fetched from the
control plane). `cutover` is refused until every non-revoked node reports the
successor CA as trusted, except nodes the administrator names as exclusions
(Q7); the exclusions are recorded with the cut-over. Nodes on a `REV_S3` or
other pre-K3 agent cannot join: they report nothing, so they block the
cut-over until they are upgraded, excluded or revoked. The
[node CA replacement](../runbooks/node-ca-replacement.md) remains the path
for those, and for an installation whose CA expires before its nodes run a
K3 agent.

| Phase | Meaning | Entered by |
|---|---|---|
| `steady` | No rotation in progress (design R0, and R4 after retire) | the migration; `retire` |
| `staged` | The loaded verify-only CA is recorded as the active CA's successor (R1) | `stage` |
| `cut_over` | The successor issues, once the control plane is restarted with it as active (R2) | `cutover` |

All four commands are administrator-only and step-up sensitive
(`/v1/node-ca-rotation…`). Each mutation is a compare-and-set on the rotation
row. Repeating one that succeeded returns the current state.

```sh
shapebox user node-ca-rotation status  --origin ORIGIN --ca-file CA --state-dir PROFILE
shapebox user node-ca-rotation stage   --origin ORIGIN --ca-file CA --state-dir PROFILE \
  --verify-ca-sha256 C2_DER_SHA256
shapebox user node-ca-rotation cutover --origin ORIGIN --ca-file CA --state-dir PROFILE \
  --from-ca-sha256 C1_DER_SHA256 --to-ca-sha256 C2_DER_SHA256 [--exclude NODE_ID]...
shapebox user node-ca-rotation retire  --origin ORIGIN --ca-file CA --state-dir PROFILE \
  --ca-cert OLD_CA.pem --confirm OLD_CA_DER_SHA256
```

`C2_DER_SHA256` is `openssl x509 -in ca.pem -outform DER | sha256sum`.

- **`status`** prints the phase, generation, both identities, the loaded active
  and verify-only CAs, and the usable certificates of non-revoked nodes by
  `issuer_sha256` (`by_issuer`, with `loaded` = `active`, `verify_only`,
  `none`, or `unknown` for a certificate with no issuer). A certificate is
  usable while it authenticates: `active`, or `overlap` before its
  `overlap_until`, and not expired. It also lists the newest 32 retired CAs.
  In `staged` and `cut_over`, `readiness` counts the non-revoked nodes and
  those whose latest heartbeat reports the successor as an `active` member of
  their trust set, and lists up to 64 `laggards` with a reason: `no_report`
  (no `node_ca_trust` capability, for example a pre-K3 agent),
  `unknown_report` (a report version this release does not read) or
  `not_trusted`. In `cut_over`, `excluded` lists the exclusions recorded with
  the cut-over.
- **`stage`** (`steady` → `staged`) names the CA loaded in
  `node_ca_verify_cert_files`. Restart the control plane with it first. It
  refuses with:
  `verify_ca_not_loaded` (not the loaded verify-only CA);
  `verify_ca_has_certificates` (it already signed a node certificate, usable
  or not, so it is a predecessor, for example the old CA after the interim
  replacement, even once every certificate under it has expired);
  `unattributed_certificates` (a usable certificate predates migration 0076;
  this clears within an hour as nodes rotate);
  `ca_retired`; `rotation_phase_conflict`.
- **`cutover`** (`staged` → `cut_over`, design §2.6, §2.7) repeats both CA
  hashes as `status` shows them. Run it on the control plane that still has
  the staged configuration (the source CA active, the successor verify-only).
  Every non-revoked node must report the successor, or be named with
  `--exclude` (distinct node IDs, at most 256). An excluded node is an
  accepted loss: it refuses the successor's certificates and drops off within
  the hour, and comes back by `trust-stage` and
  [expired-certificate recovery](#expired-certificate-recovery), or by
  re-enrollment. It refuses with:
  `nodes_not_ready` (shapebox names `status`; stage the CA on the laggards or
  exclude them); `exclusion_unknown_node` (an exclusion is not a non-revoked
  node); `active_ca_not_source` (this control plane does not run the staged
  configuration); `ca_retired`; `rotation_phase_conflict` (another phase,
  other CA hashes, or a repeat with other exclusions).
  `cutover` only records the decision. Then restart the control plane with the
  successor as `node_ca_cert_file`/`node_ca_key_file` and the source in
  `node_ca_verify_cert_files`. Each node moves to the successor at its next
  rotation, within about an hour; offline nodes recover under it.
- **`retire`** records a CA's key as retired. Startup then refuses any
  configuration that loads a CA with that key, active or verify-only, even
  under a re-signed certificate. It takes the CA's public certificate, and
  `--confirm` must repeat its DER SHA-256. In `steady` it retires any CA that
  is not loaded, for example the old CA after the [node CA replacement](../runbooks/node-ca-replacement.md#6-after-the-last-host).
  In `staged` it retires only the staged successor, which abandons the
  rotation. In `cut_over` it retires only the source CA, which finishes the
  rotation (R3 to R4): restart the control plane without the source first, and
  wait until no non-revoked node holds a usable certificate under it. A node's
  old certificate stops counting when its rotation under the successor is
  acknowledged (in the container drill, at once), so this is at most about an
  hour after the restart; excluded nodes' certificates count until they expire
  or the node is revoked. It refuses with:
  `ca_still_loaded` (restart without it first; this includes a CA that has
  the key of a loaded one);
  `ca_not_drained` (a non-revoked node still has a usable certificate under it);
  `unattributed_certificates`; `ca_retired`; `rotation_phase_conflict`.
  **There is no un-retire.** After it, demote the old CA on each node
  (`trust-stage --step demote`), and drop it later.

A fenced restore copies the rotation row. If the source was `staged`, the
target shows the source's identities: `retire --ca-cert` the staged CA to
return to `steady`.

Startup refusals: `node CA configuration names a retired node CA as the
active CA (node_ca_cert_file)` or `… as verify-only (node_ca_verify_cert_files)`.
While `staged`, the control plane starts only with the rotation's source CA as
active: the swapped configuration answers `node CA configuration has the
staged successor as the active CA, but no cut-over is recorded …`, and any
other active CA `… neither the rotation's source nor, after cut-over, its
successor …`. In `cut_over` the source or the successor may be active (the
source until the restart). CAs are compared by key. Restore the previous
configuration and restart.

The gauge `shapebox_node_ca_rotation_phase{phase}` is 1 for the current
phase ([observability](../observability.md)). No alert uses it yet: the
stall threshold is an open question (Q3), and no laggard gauge exists
(`status` lists them).

Audit: a successful `stage` records `authority.node_ca.stage`, a successful
`cutover` records `authority.node_ca.cutover` (with the counts of nodes,
ready nodes and exclusions) and one `authority.node_ca.cutover_exclusion` per
excluded node (its node ID and its report class), and a successful `retire`
records `authority.node_ca.retire`. Each event is written in the command's
transaction, with the generation, public CA identities and node IDs only
([audit](audit.md)). A replay or a refusal records nothing.

### Node trust set

A node's `node-ca.pem` (OPS-05 K3, [design](../design/authority-key-rotation.md)
§2.4, §2.5) is one of:

- format 1, one `CERTIFICATE` block: the CA every node has had so far, read
  as one `active` member;
- format 2, a compact JSON document `{"version":2,"members":[{"role":…,"certificate_pem":…}]}`
  with one or two CAs of distinct keys, at least one `active`. A
  `recovery_only` member verifies only the node's own expired certificate in
  [expired-certificate recovery](#expired-certificate-recovery), never a new
  one. A pre-K3 agent refuses a format 2 file at start (it finds no PEM
  block), so it fails closed instead of trusting a `recovery_only` CA.

The agent accepts a new certificate only when the control plane names an
`active` member as its `ca_pem`, and verifies it under that member alone. It
reports the set it loaded at start in each heartbeat as the `node_ca_trust`
capability (set SHA-256, members with their certificate and key SHA-256 and
role, and the key of the CA that issued its installed certificate). The
report is what the agent says: a false report makes only its own node fail
closed at cut-over.

Change the set only with the node-local command, as root on the node:

```sh
shapebox node trust-stage --node-ca-file /etc/shapebox-services/node-ca.pem \
  --state-dir DATA_DIR/service-agent --step stage --ca-cert C2.pem      # prints the plan
shapebox node trust-stage … --step stage --ca-cert C2.pem --apply --to-sha256 TO_SHA256
systemctl restart shapebox-node.service
```

| Step | Change | When |
|---|---|---|
| `stage` | add one new `active` CA (and drop a `recovery_only` one) | after the control plane's `stage`, before `cutover` |
| `demote` | an `active` CA becomes `recovery_only` (`--spki-sha256`) | after `retire` of the old CA |
| `drop` | remove a member (`--spki-sha256`) | later, or at once after a CA compromise |
| `unstage` | restore the exact bytes before the latest `stage` | to abandon a rotation |

The tool refuses a step that removes or demotes the CA of the node's
installed certificate (`installed_issuer_required`), a third CA
(`trust_set_full`), a CA that left the `active` role by `demote` or `drop`
(`trust_member_reused`: it comes back only by re-enrollment), a CA that is not
valid now or cannot cover a one-hour certificate (`trust_added_not_valid`), a
file changed outside the tool (`node_ca_file_drift`), and a second step before
the agent bound the previous one (`rebind_pending`: restart the agent first).
Without `--apply` it writes nothing. With `--apply --to-sha256` it writes
only that plan: first the record `node-ca-rebind.json` in the agent state
(owned by the agent's user, public certificates only), then `node-ca.pem`,
each atomically, keeping the file's owner and mode. It never writes
`identity.json` and never reads the node's key.

During apply, trust staging locks the directory containing
`node-ca.pem` before it reads the installed files. If you see
`configuration_busy`, let the other operation finish and check its
outcome. Run the read-only plan again and compare the proposed change
before applying. A plan obtained during contention can become stale.
Use the actual state and configuration paths without symlinks. After
locking, the CLI checks both paths against the open directories,
including their mount identities. If either moved, inspect the
installation and any interrupted teardown before planning again.
Keep the installed configuration directory in place throughout review.

At start the agent accepts a `node-ca.pem` whose hash differs from the one
bound in `identity.json` only when that record names exactly the bound hash
and the file's hash, carries the old set, and the new set is the record's
step applied to the old one with the installed certificate's issuer still
`active`. It then binds the new hash. Any other change still stops it with
`node state trust mismatch`.

The tool does not yet check that the node runs a K3 agent (INS-01's
`trust_format_unsupported` preflight is not built). A pre-K3 agent refuses a
format 2 file and does not start, and the tool then refuses every other step
with `rebind_pending`. For agent recovery, restore the original file from
a trusted operator backup, checking its hash against the reviewed pin and
preserving owner and mode, then restart the agent. The agent can write
`node-ca-rebind.json`, so its `from_set` and `from_sha256` alone cannot
authenticate the original trust roots. Agent recovery does not repair the
installer receipt.

A node offline across the cut-over (its
certificate expired under the old CA): stop the node unit, `stage` the new CA,
then run expired-certificate recovery; `certificate-recovery-prepare` binds
the set.

**Installed nodes (INS-01 U3a).** Before using `trust-stage`, account for
the loss of installer replay and automated teardown. A completed installation
records the original `node-ca.pem` file identity and hash in
`service-install/complete.json`. Each trust step atomically replaces the
file. Even when `unstage` restores the exact bytes, the inode can differ.
Both `teardown-plan` and `service-apply` replay refuse a mismatched identity.
Preserve the receipt and stop for operator review if that happens. Do not edit
the receipt or restore a retired CA to make the check pass. The planned
[class (i-T) journal](../design/node-service-upgrade.md) (§7.3)
must account for the change before the installer can recognize it.

## Control-plane trust inputs

- Node issuer: `shapebox node-ca-init --directory NEW_DIR [--validity-years 1|2|3]`
  creates `ca.pem` and `ca-key.pem`, valid three years by default. Only `ca.pem`
  goes to nodes.
- Verify-only node CA (OPS-05 K2, [design](../design/authority-key-rotation.md)
  §2.3): the optional control-plane field `node_ca_verify_cert_files` lists at
  most one more CA certificate, as a clean absolute path, with no key. Node
  client certificates that chain to it pass TLS. The control plane never signs
  with it: `node_ca_cert_file` and `node_ca_key_file` stay the only issuer,
  and every certificate the control plane records names the CA that signed it
  (`node_certificates.issuer_sha256`, migration 0076, never backfilled). The
  database check of each certificate is unchanged. Startup refuses a
  verify-only CA equal to the active CA or sharing its key, one with the
  execution signing key, and a non-CA certificate. An empty list (the
  default) keeps one trusted CA. This is only the control-plane half of a
  rotation. A node trusts the successor through its
  [node trust set](#node-trust-set), and the
  [rotation commands](#node-ca-rotation) cut over once every node reports it;
  `REV_S3` and other pre-K3 nodes pin one CA
  ([they cannot rotate](../design/authority-key-rotation.md#73-compatibility-with-rev_s3-nodes)).
  On a restored installation, the
  recovery receipt's CA must be either the active CA or the verify-only CA
  (`cprecovery.Receipt.CheckKeySet`).
- Execution signing key: the control plane signs runtime grants with
  `execution_signing_key_file`. Each node's runtime trust document pins one
  current public key and, since
  [PR #368](https://github.com/Shapehost/shapebox/pull/368), up to four
  `retired_public_keys` for verification only, selected by the grant's `key_id`. After a *scheduled* replacement, list the replaced public
  key in the control-plane field `execution_retired_public_keys` (unpadded
  base64url Ed25519, at most four, distinct from the current key). Those keys
  only re-verify grants the control plane retained earlier. They never authorize
  new execution. Never list a key replaced because of suspected compromise: its
  records then fail closed and need explicit recovery
  (`internal/machines/execution_key_rotation.go`). The full cut-over, including
  the helper restart, is only a drill specification
  ([resilience drills](../runbooks/resilience-drills.md#m7-execution-key-rotation--cp-execution-signing-key-rotation)).
  No product command rotates the key ([known gaps](known-gaps.md#trust-and-keys)).
- Node CA replacement before the CA expires
  ([OPS-36](../security/findings-register.md#ops-36)): until the rotation of
  OPS-05 K2b and K3 reaches every node, the only path is to re-enroll every
  node under a new CA. The written procedure is
  [node CA replacement](../runbooks/node-ca-replacement.md). Its control-plane
  and node-identity half has been drilled in a container
  ([report](../reports/ops36-node-ca-replacement-container-drill-2026-12-04.md));
  its host half (machines, installer, units) has **not been drilled**.

## Security floor (report only)

The node agent keeps `security-floor.json` (mode `0600`) in its state directory:
the highest release security epoch that has run on the node
([REL-05](../security/findings-register.md#rel-05), design
[`release-anti-rollback.md`](../design/release-anti-rollback.md) §3.2). At
`run` start and at every heartbeat the agent compares its compiled epoch with
the file. It raises the file to its own epoch and never lowers it, except while
`service-upgrade-pending.json` exists without the outcome `completed`, so an
automatic rollback of a node-service upgrade never meets a raised floor. A file
that is not the canonical record is kept, not replaced.

The agent does not refuse to start yet. A start an enforcing agent would refuse
logs one line, `security floor: node agent security epoch E is below this
node's floor F; …` (or `… is unreadable; …`), and the agent keeps running.
Every heartbeat sends the optional capability `security_epoch`
(`{"version":1,"epoch":E,"floor":F}`, `floor` null when the file is
unreadable). The control plane stores it like any other capability and never
refuses a heartbeat for it. Tearing the host down removes the file with the
rest of the state directory, so a re-enrolled node starts at floor 0.

The floor is an interlock against mistakes, not a boundary (design §3.5). The
state directory belongs to the agent user (UID 61002, mode `0700`), so a
compromised agent can rewrite the file: raise it to deny later releases on
this node until host root repairs it, or lower or delete it. Installing an
older binary still needs host root.

## Qualification renewal timing

The control plane accepts a successful smoke result for 15 minutes.
For a current acceptance the agent checks the remaining time on each
heartbeat. It uses the longer of the last accepted smoke duration
and the time from challenge issuance to acceptance. Both measurements
survive restart. The agent adds 45 seconds for one heartbeat interval
and 15 seconds of overhead, then limits the result to 60–180 seconds.

For example, if the smoke took 83 seconds and issuance to acceptance
took 95 seconds, renewal starts at the first check with 140 seconds
or less remaining. If both took at most 15 seconds the lead stays
at 60 seconds. The check can run late during long generation probes or lifecycle
operations. Track [heartbeat timing and generation outcomes](../generation-measurement.md#heartbeat-timing)
separately. A missing generation or expired heartbeat can still remove
readiness. Earlier scheduling gives no extra validity to existing
receipts and does not retry failed operations.

## Local write failure during certificate rotation

If the agent receives a valid rotated certificate but cannot persist it,
it logs `Cannot persist rotated identity locally, retrying with bounded backoff`.
Check free space and state directory access. The running agent retains the
reply and retries the local write before the next heartbeat. Restarting it
before the rename discards that reply and may require the previous certificate
to still be valid for rotation. Explicit certificate recovery requires repeating
the same redemption after a failed installation.
