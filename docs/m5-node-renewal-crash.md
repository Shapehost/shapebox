# M5 lab02: the node agent's crash loop at the 10:12:44Z renewal (diagnosis from code)

Status: **diagnosis from code and from evidence already on the Mac; one
read-only lab send settles it.** This note, the read-only payload
`scripts/lab/m5_lab02/node-journal.sh` and its tests are the whole change.
No product change is made here.

Inputs:
- the M-B attempt-1 report (PR #588, `docs/reports/m5-lab02-mb-2026-11-23.md`)
  and its non-private evidence, in particular `qual-a/output.txt`
  (`observe-qualification.sh`, 13:16:09Z);
- the W4 report (#580), the W5 report (#582) and
  `docs/m5-transition-preflight-digest.md`.

The code is release B2 (`HELPER_B2` `cc3de14f…`), built from `REV_T2`
`a10be53c`. That is `REV_S2` `49a1a075` plus `cmd/node-agent/build_marker*.go`.
None of the node-agent or helper files cited below changed between
`49a1a075`, `a10be53c` and `28e21759`, except
`internal/hostruntime/network_pool_linux.go` (#557). Its lines are cited at
`a10be53c`. No lab access was used.

<!-- citations pinned at 49a1a075 -->

## 1. What was observed

- **W5 close (08:32Z):** the node unit was active (PID 239980, `NRestarts=0`).
- **Renewals:** about every 14.5 min on generation `9d7c6363…` (epoch 2). The
  last acceptance was `6b9c572d…`: issued 09:58:16.72Z, accepted 09:58:33.28Z,
  valid until 10:13:33.28Z.
- **The failed renewal:** challenge `0aff1a8e…` was issued at 10:12:44.24Z,
  expired at 10:17:44.24Z and was never accepted.
- **The unit:** `failed/failed`, `NRestarts=6`, last start 10:13:52Z. The CP's
  last heartbeat was 10:13:53.87Z, 1.9 s after that start. The CP node row is
  `Validating`, with `reported_generation` still `9d7c6363…`.
- **At 13:16:09Z the node's own progress (`qual-a` line 17):**
  `node_qualification generation=9d7c6363… started=true receipt=present`, with
  challenge `0aff1a8e…`.
- **The helper's capture store at 13:16:09Z:** `captures_total=10
  accepted_total=10 captures_without_acceptance=0`. The newest capture is
  `6b9c572d…`; **there is no capture for `0aff1a8e…`**.

## 2. The exit paths of `node-agent run` during a renewal

`run` (`cmd/node-agent/main.go:537-613`) loops in this order:
1. `EnsureEnrolled` (`:539`);
2. `RotationDue`/`Rotate` (`:546`);
3. `Heartbeat` (`:553`), which posts the heartbeat (`internal/nodeclient/client.go:705`)
   and only then runs `qualify` (`:715`).

The process exits with status 1 (`exitStatus`, `cmd/node-agent/main.go:43-57`) when that
iteration's error is neither:
- a `QualificationDeferred` (`:556`; `qualificationHeartbeatError`,
  `internal/nodeclient/qualification.go:31-36`, which wraps every retryable error and only
  `errQualificationExpired`), nor
- `Retryable` (`cmd/node-agent/main.go:587`).

The exits that can fire during a renewal are below. The ones from the task
brief that the code rules out are marked.

| # | Path | Error printed (`node agent failed: …`) | Survives a restart? |
| --- | --- | --- | --- |
| H1 | the smoke returns a **clean but failed receipt**; `qualify` keeps it (`internal/nodeclient/qualification.go:219-222`) and refuses it (`:224-225`) | `qualification smoke failed; retained receipt requires recovery` | **no**: every restart heartbeats, finds the retained receipt and exits the same way, until the challenge expires (the expiry check `:204` comes before the receipt check) |
| H2 | the CP refuses `/v1/nodes/qualification/result` with a 4xx other than 429 (`internal/nodeclient/client.go:564`, `internal/nodeclient/qualification.go:228-229`) | `control-plane request failed` | no: each restart re-posts the retained receipt |
| H3 | the generation changes between the node's probe and the smoke: the receipt commit's validation fails (`internal/nodeclient/qualification.go:166`, receipt checks `:119-123`), then `prepareQualificationLocked` refuses (`:250-253`) | `invalid persisted qualification progress`, then `unresolved qualification on previous generation; recovery required` | no |
| H4 | a Go panic in any goroutine | `panic: …` / `fatal error: …`, exit status 2 | depends |
| H5 | OOM kill under the node unit's `MemoryMax` (256 MiB, `MemorySwapMax=0`, `internal/serviceinstall/units.go:81-83`; `scripts/lab/m5_lab02_install.py:230`) | none; systemd `killed by the OOM killer`, result `oom-kill` | depends |
| — | revocation (#472): `node_revoked` → exit 77, `RestartPreventExitStatus` | `node revoked by control plane; stopping` | **ruled out**: CP `revoked_at` empty; 77 neither restarts nor fails the unit |
| — | helper probe/relay errors, generation-probe errors (#471 coalescing), a smoke helper error (409, `localhelper/smoke.go:54-56`), an expired challenge | — | **never exit**: all are `Retryable` or `errQualificationExpired`, so `QualificationDeferred` (`internal/nodeclient/client.go:686-692,713`; `internal/nodeclient/qualification.go:205,209,217`) |
| — | lane-journal ceiling, disk space, capture-retention prune (#554, `qualification_lane.go:216`) | — | **never exit** by themselves: a helper-side refusal is a 409, so retryable. A full or failing workspace can only reach the node as a failed storage or network probe inside a clean receipt, which is H1 |
| — | the expired W5 transition policy `b48da138…` | — | **ruled out**: it expired at 12:56:04Z, after the crash, and no node path reads it |
| — | rotation or enrollment failure, a start failure (credentials, `216/GROUP`) | — | **ruled out**: those come before the heartbeat, but the restart started at 10:13:52Z heartbeated at 10:13:53.87Z |

H1 is fixed by PR #596. H2, and H3 together with a smoke reply without verified
cleanup, are fixed by its follow-up: the agent stays up and logs a typed reason
([operator page](operator/nodes.md#other-qualification-states-that-keep-the-agent-up)).
A malformed challenge reply from the control plane, a residual of that
follow-up, had the same effect: `qualify` installed the reply in memory before
validation refused it. It is fixed in the release after REV_S3, not in REV_S3:
the reply is checked before it is stored and is refused with a typed reason
that keeps the agent up.
A malformed acceptance reply to the result request had the same effect, and
is fixed the same way in the release after REV_S3: the agent re-sends the
retained receipt instead of exiting. A 200 challenge or result reply over the
64 KiB response bound is refused the same way.
Three residuals of those fixes are closed in the same release, also not in
REV_S3 ([operator page](operator/nodes.md#a-host-generation-change-during-a-smoke)):
- **H3 with a clean receipt.** When the generation changes between the node's
  probe and the helper's start of the smoke, the helper journals a clean
  receipt for the new generation. The agent used to refuse it, then reported
  `unresolved qualification on previous generation` for good, and
  `qualification-recover` refused the same receipt. Now the attempt is archived
  as `generation_changed` with that receipt and the next heartbeat qualifies
  afresh, also after a restart or a lost reply (read-only helper lookup), and
  recovery accepts the receipt as safe-retirement evidence.
- **Oversize replies to other requests.** A 200 heartbeat, rotation,
  rotation-acknowledgement, enrollment or provenance-authorization reply over
  64 KiB was fatal, and every restart met it again. These requests are safe to
  repeat, so the reply is now a typed retryable error. An oversize 401 or 403
  stays fatal and is never read as a revocation.
- **Recovery status copies.** `qualification-recover` checks the whole status
  reply and the retirement acknowledgement before it copies any of it into
  progress, and refuses a bad one with a typed reason.
Line references in this section are to the code before those fixes.

The start limit is `StartLimitBurst=5` in 300 s with `RestartSec=10s`
(`units.go:17-18,30-31`). With a process that lives about 2 s, the expected
sequence is:
- the original process exits at about 10:12:54Z;
- five restarts follow, about 12 s apart, the last at 10:13:52Z;
- the sixth scheduled restart is refused at about 10:14:04Z with
  `Start request repeated too quickly`, then `Failed with result
  'exit-code'`; the unit stays `failed` with `Result=exit-code`. systemd
  records `start-limit-hit` only when the previous result was success, and an
  automatic restart keeps the `exit-code` of the run before it
  (`service_enter_dead()` in systemd 255/257 `src/core/service.c`). The
  [node-journal report](reports/m5-lab02-node-journal-2026-11-23.md) observed
  this; this line said `Result=start-limit-hit` before that report.

This sequence matches the observed `NRestarts=6` and the 10:13:52Z start.

## 3. Ranking

1. **H1 (most likely).** The node has a receipt for `0aff1a8e…`
   (`receipt=present`) but the helper has no capture for it, and only H1 gives
   that pair:
   - The node keeps a receipt only from a 200 reply. Every helper error is a
     409 (`smoke.go:54-56`), which the node treats as retryable and does not
     store (`internal/nodeclient/qualification.go:215-218`).
   - The helper returns 200 with a receipt in two cases. One: the receipt is
     clean but `!ValidQualificationEvidence()`. Then it skips the capture
     (`hostruntime/qualification_provenance.go:103-106`), and `run` has already written the
     receipt (`hostruntime/journal.go:110-120`). Two: the receipt is valid **and** the
     capture was written (`hostruntime/qualification_provenance.go:125-128`). The second
     case would have left a capture.
   - The generation is unchanged. The node's progress and the CP's
     `reported_generation` at 10:13:53Z are both `9d7c6363…`, the same as every
     capture. So the "transition generation incomplete → no capture" branch
     (`:100-102`) does not apply either.

   **Likeliest sub-cause:** the guest network probe. Every renewal's smoke
   needs live internet egress from lab02's guest:
   - `nslookup example.com 1.1.1.1`;
   - `wget -T 2 http://example.com`;
   - `nc -w 1 1.1.1.1 443`

   (`network_pool_linux.go:1177` at `a10be53c`, the same in `hostruntime/network_linux.go:302-312`). Any
   one failure sets `network.failed_stage` and `success=false`
   (`hostruntime/journal.go:110`). The whole smoke took 16.6 s at 09:58. A probe that fails
   early fits the shorter run that the 10:13:52Z start implies (about 10 s).

   **Follow-up (the release after REV_S3):** a smoke profile with
   `qualification_allow_probe_retry` now retries one such allow-probe failure
   once in the renewal smoke, under bounds that never retry a deny probe
   ([design](renewal-smoke-probe-retry.md),
   [operator view](operator/nodes.md#a-retried-allow-probe)).

   **Other sub-causes**, told apart by the receipt's fields:
   - `ErrGenerationConflict` folded into `runErr`
     (`hostruntime/journal.go:104-106`): every evidence flag passes but `success=no`;
   - guest boot or VM state;
   - the storage probe;
   - a cgroup-limit mismatch.
2. **H2 (unlikely).** It needs a valid receipt with no capture. Section 1
   rules that out unless the generation was incomplete at 10:12:44Z only.
3. **H4, H5 (unlikely).** Nothing points to them. A panic or OOM kill would
   not leave the progress as "receipt present, no capture" any more often
   than another restart would.
4. **H3 (ruled out by the existing evidence).** It leaves
   `started=true receipt=absent` or a changed generation; the evidence shows
   `receipt=present` and the same generation.

## 4. The defect this points to

If H1 is confirmed, the crash loop is a **product defect in `run`, not a
handoff effect**:
- **What fails.** A single failed renewal smoke, which a short internet blip
  on the guest probe can cause, makes the service exit. The same retained
  receipt then makes every restart exit, until the start limit stops the unit
  for good.
- **The precedent.** The expired-challenge path, which is the same "retained
  progress requires recovery" situation, is deliberately deferred: "its
  successful heartbeat still permits cleanup dispatch rather than terminating
  the node" (`internal/nodeclient/qualification_test.go:186-198`).
- **Untested.** No test drives `run` or `Heartbeat` with a failed receipt.
- **Same pattern elsewhere.** The other "explicit recovery" refusals,
  `internal/nodeclient/qualification.go:247,252`, and an invalid persisted progress, are fatal in
  the same way.

**Consequences:**
- **For REV_S3 (W4″/W5″).** Every REV_S2/REV_S3 node agent can hit this on
  any renewal, not only after a handoff, about 100 times a day. A W4″/W5″
  window that meets one failed probe loses its node agent. The candidate fix
  is to wrap these recovery-required refusals in `QualificationDeferred`, so
  that heartbeats, reconciliation and the revocation exit keep running while
  readiness stays withheld until `node-agent qualification-recover`. It
  belongs to a separate, reviewed product PR, before the REV_S3 freeze.
- **For M-B route 2.** This is a code-derived prediction; confirm the
  journal first.
  - Since 10:17:44Z the challenge is expired, and `qualify` checks the expiry
    before the retained receipt (`internal/nodeclient/qualification.go:204` before `:224`).
  - So after `systemctl reset-failed` and `start`, the agent should stay up,
    deferred ("Heartbeat accepted; qualification unavailable or awaiting
    recovery …" every 30 s), rather than crash again.
  - It would then receive the revoke's `node_revoked`, write `revoked.json`
    and exit 77.
  - systemd starts `NRestarts` again from 0 on a manual start after
    `reset-failed`. That is the end state r4 accepts.
  - This is still an operator action outside the payloads, so it needs the
    coordinator's decision.

## 5. The one lab send: what confirms which hypothesis

Send `node-journal.sh` once, read-only (runbook section "Node agent journal
observation after the M-B.1 stop"), with:

```
SINCE=2026-11-23T09:55:00Z UNTIL=2026-11-23T10:25:00Z CHALLENGE=0aff1a8ecdc974dc8bfbc91b2cd375bd
```

The window covers the last good renewal (09:58), the crash, and the
challenge's expiry. The lines in the table below settle each hypothesis.

| Hypothesis | Confirmed by (all of) | Refuted by |
| --- | --- | --- |
| **H1** | `summary agent_failed count=6 … value=qualification smoke failed; retained receipt requires recovery` (first about 10:12:5xZ); `summary exit count=6 … value=exited 1/FAILURE`; `summary start_limit count=1`, `summary result … value=exit-code` (systemd keeps the last exit's result when an automatic restart hits the start limit, §2; this row said `start-limit-hit` before the [node-journal report](reports/m5-lab02-node-journal-2026-11-23.md)); `unit=agents-cloud-node.service … ActiveState=failed SubState=failed Result=exit-code ExecMainCode=1 ExecMainStatus=1 NRestarts=6`; `receipt operation=0aff1a8e… … success=no error_code=smoke_failed` with `cleanup_verified=yes` | any other `agent_failed` value; `success=yes` |
| H1, network | `evidence network … failed_stage=dns-allow`, `http-allow` or `tcp443-allow` (or `net-config`, `gateway-mac-observation`), with that probe's flag `=no` | `failed_stage=none` and every allow/deny flag `yes` |
| H1, generation conflict | every evidence flag passes, `failed_stage=none`, storage passes, but `success=no` | any failing evidence flag |
| H1, guest/storage/cgroup | `guest_ready=no`, `vm_state≠Running`, a storage flag `=no` or `mode≠xfs_reflink_v1`, or a `cgroup_limits` value differing from the policy | — |
| H2 | `summary agent_failed count=6 … value=control-plane request failed`; `receipt … success=yes error_code=absent` | `success=no` |
| H3 | `value=invalid persisted qualification progress`, then `value=unresolved qualification on previous generation; recovery required` | (already refuted by `receipt=present`) |
| H4 | `summary panic …`, `summary exit … value=exited 2/INVALIDARGUMENT` | no `panic` group |
| H5 | `summary oom …`, `Result=oom-kill` on an earlier exit, `ExecMainCode=2` (killed), `===KERNEL` lines naming `node-agent` | no `oom` group, no kernel match |

`complete=yes` is required for a refutation. A unit whose journal was rotated
away prints `lines=0`; the `===SMOKE-JOURNAL` receipt fields still decide H1
against H2.
