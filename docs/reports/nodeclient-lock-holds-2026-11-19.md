# Node client lock holds (F3, F4)

19 November 2026. This is an implementation report for `internal/nodeclient`, on
`codex/network-retention-integration` at `0a62a300` (it includes #447). No lab
access was used. The node agent must be rebuilt to take effect. There is no
migration and no control-plane change.

**Outcome: the node client lock `c.mu` is now held only for local state.**

- These now run without `c.mu`: qualification renewal (the smoke microVM),
  helper artifact (generation) validation, the helper probe, lifecycle runtime
  starts (up to 140 s), and every control-plane call. Each piece of work done
  unlocked commits only if the state it started from is unchanged. Otherwise it
  returns a retryable `errStateChanged` and its result is discarded.
- The relay reconnect path and the relay identity watcher (F3) take only short
  `c.mu` snapshots, so long work can no longer delay them. The per-request relay
  check from #444 stays lock-free.
- **Separate bug found and fixed:** since #407 (`23fbacba`), the terminal relay
  did not reconnect after the gateway side dropped its connection. It stayed
  disconnected until a certificate change dialed a successor, or the
  certificate expired. lab02's release `f0544afa` does not contain #407. The
  step-4 fresh install would have shipped it. See [below](#terminal-relay-reconnect-bug).

## Evidence this addresses

- [Rerun-8 observation](m3-rerun8-terminal-observation-2026-11-19.md) (#448): on
  lab02, one node-agent loop iteration ran 40.6 s (normally about 2.5 s), with
  `Heartbeat` holding `c.mu`. The deployed relay locked `c.mu` per request, so
  the generation-2 terminal request got no reply within the gateway's 8 s relay
  call. The likely cause is the 15-minute qualification renewal, which runs a
  smoke microVM inside `qualifyLocked`. This is inferred, not observed.
- [Diagnosis](m3-rerun8-terminal-cold-restart-diagnosis-2026-11-19.md) (#444) made
  the per-request check lock-free. Its follow-ups were:
  - **F3:** relay reconnect and `watchRelayIdentity` still take `c.mu`.
  - **F4**, added by #448: the heartbeat holds `c.mu` across long work, up to
    about 150 s.

## Lock hierarchy

This is documented on `Client` in `client.go`. Acquire locks top to bottom, and
never acquire one while holding a lock listed below it.

| Lock | Serializes / guards | May be held across |
|---|---|---|
| worker locks (`publicationRestoreMu`, `checkpointMu`, `snapshotMu`, `publicationMu`, `fileMu`, `execMu`, `execJobMu`) | their own journals (unchanged) | helper and CP calls |
| `lifecycleMu` (new) | Lifecycle commands, plus the durable command inbox and the assignment journals (stop, deletion and runtime-report records) | helper and CP calls, up to a 140 s start |
| `identityMu` (new) | enrollment, rotation, certificate recovery | their CP calls |
| `heartbeatMu` (new) | heartbeats, so sequence numbers reach the CP in order | the whole heartbeat, including qualification |
| `qualificationMu` (new) | qualification renewal and `RecoverQualification`, so two renewals never overlap | the smoke microVM (≤ 150 s) |
| `c.mu` | `state`, `lock`, hook fields, cursors, `qualificationEpoch` | **memory and local writes only** (`save`'s fsync, journal files) |
| leaf locks | `relays.mu`, the per-relay stream locks | — |

Other rules:

- **Hooks.** Hooks that lifecycle code reads under `lifecycleMu` are set under
  both `lifecycleMu` and `c.mu` (`setLifecycleHook`). Every hook may be read
  under `c.mu`.
- **`lock`.** It is cleared only by `Close`, and `Close` now takes every lock
  above. So `Close` still never releases the state-directory flock under a
  running operation, exactly as when it waited for the old long `c.mu` holds.
- **`post`.** It takes its identity snapshot under `c.mu` itself. A caller that
  still holds `c.mu` would deadlock, so no network call can sit under `c.mu`
  unnoticed.

## Every `c.mu` critical section

### Previously long

These held `c.mu` across network, helper or VM work at `0a62a300`.

| Site | Long work under `c.mu` before | After |
|---|---|---|
| `Heartbeat` | helper probe (≤ 35 s), generation probe (helper artifact validation), heartbeat POST (≤ 15 s), then `qualifyLocked` (≤ 150 s: challenge POST, **smoke microVM**, result POST, provenance lookup/authorize/bind) | `heartbeatMu` for the call; `c.mu` only to advance and save the sequence and to snapshot hooks; `qualify` under `qualificationMu`, committing each step |
| `RecoverQualification` | status and retire POSTs, helper lookup and fence (≤ 60 s) | `qualificationMu`; unlocked calls, committed steps |
| `Enroll` / `EnsureEnrolled` | redeem POST | `identityMu`; snapshot CSR/key, POST unlocked, install only if still unenrolled with the same CSR/key |
| `installRotation` | rotate POST | `identityMu`; install only if the same pending rotation is staged and not yet installed |
| `acknowledgeRotation` | ack POST | `identityMu`; clear only the acknowledged pending record |
| `RedeemCertificateRecovery` | redeem POST | `identityMu`; install only if the same prepared recovery (preparation, CSR, key) is durable |
| `ReceiveCommand` | next and ack POSTs (≤ 45 s) | `lifecycleMu` |
| `ReconcileLifecycle` priority hint | lifecycle-priority POST (≤ 10 s) | cursor snapshot under `c.mu`; POST unlocked |
| `reconcileAssignmentMode` | desired-state POST | unlocked (it only read identity under the lock) |
| `reconcileOwnedAssignment`, `reconcileDesiredDeletion` | helper lookup, stop, deletion and report flushes | `lifecycleMu` |
| `RuntimeCommand`, `StopRuntime`, `DeleteRuntime` | helper and CP calls (≤ 140 s) | `lifecycleMu` |
| `ReconcileRuntimes` | report and deletion flushes, helper lookups (≤ 2 min) | `lifecycleMu` |
| `ReconcileRetainedStop`, `DeliverRetainedDeletion` | CP and helper calls | `lifecycleMu` |
| `prepareCheckpointResume` | ack POST | `lifecycleMu` |
| `observeFailedCheckpoint`, `observeFailedCheckpointRefusal` | helper inspect, probe POSTs (≤ 30 s) | `lifecycleMu` |
| `AssembleTransitionEvidence`, `AcceptTransitionPreparation` | helper call, POST | `lifecycleMu` (kept serialized with lifecycle commands, as before) |

### Previously short, unchanged

- Relay connects: terminal, desktop, preview and file stream.
- `watchRelayIdentity`, on its 1 s tick.
- The relay enable checks and the stream-bound snapshots.
- Worker snapshots of hooks, node and lock: checkpoint (all flush variants), exec,
  exec job, exec retirement, file, snapshot, publication, and the reboot
  collection, retirement and prepared paths.
- `checkpointPost` and `execPost`, which snapshot the identity.
- The delivery functions' `validateIssued` snapshots.
- `ReconcileLifecycle`'s enable check and cursors.
- `RotationDue`, `CertificateNotAfter` and the hook setters.
- `PrepareCertificateRecovery`, which is local only (key generation and fsync).
  It now also takes `identityMu`.

### New short sections

- `post`'s identity snapshot.
- `nodeID()`, used by lifecycle code instead of reading `state.NodeID` without
  `c.mu`.
- `commitQualification`, and the rotation, enrollment and recovery commits.
- `ReconcilePublicationRestores`: its inbox read moved from `c.mu` to
  `lifecycleMu`, because the inbox is a lifecycle journal.

### Latent issues fixed on the way

- **Unlocked identity reads.** The reboot paths (`ExecuteRebootCollection`,
  `ConfirmRebootRoot`, `ExecuteRebootRetirement`, `RebootRetirementReceipt`,
  `ExecutePreparedRebootRetirement`) called `postBounded` without `c.mu`. That
  read `state.CertificatePEM` and `KeyPEM` unlocked. They now get `post`'s locked
  snapshot.
- **Aliased retire decode.** `RecoverQualification` decoded the retire response
  into the `status` it had already committed through pointers (`p.Challenge`,
  `p.Accepted`). That wrote into committed progress, and it made the "retirement
  changed challenge/acceptance" checks compare an object with itself. It now
  decodes into copies.
  - Fields omitted from the response still keep their earlier values.
  - A retire response naming a *different* challenge or acceptance is now
    refused instead of silently adopted.

## Commit-if-unchanged

- **Qualification.**
  - `qualify` and `RecoverQualification` read a `qualificationView`: a shallow
    copy of the installed progress, taken under `c.mu`, plus the epoch, node,
    socket and hooks of that moment. Committed progress is changed only by
    replacing its pointer fields, never by writing through them, so the copy is
    safe to read unlocked.
  - `commitQualification` re-acquires `c.mu`. It applies the step only if all
    three still hold: the same progress pointer is installed,
    `qualificationEpoch` is unchanged, and the node ID is unchanged.
  - It then validates and saves, the same sequence as the old locked code.
  - `Started` is still durable before the smoke microVM runs.
  - A discarded smoke receipt leaves `Started` set with no receipt. This is the
    existing state after a lost helper reply, and the next heartbeat replays the
    same challenge.
- **Rotation, enrollment, certificate recovery.** Each re-checks under `c.mu`
  that the record it sent (pending rotation, CSR/key, prepared recovery) is
  still the installed one before it installs the result.
- **Retry.** `errStateChanged` is retryable: `Retryable` now includes it. In a
  heartbeat it becomes `QualificationDeferred`, so lifecycle cleanup continues.

## Invariants kept

- **Lifecycle commands.** Conflicting commands still never run concurrently:
  `lifecycleMu` covers everything the long `c.mu` holds covered, except
  heartbeat and qualification. In `run`, those were already sequential with
  lifecycle reconciliation in the main loop.
- **Heartbeat ordering.** `heartbeatMu` keeps one heartbeat in flight, and
  sequences go out increasing. The sequence is persisted before the POST, as
  before.
- **Rotation and the #407 handover.** `Rotate` is unchanged: install, wait for
  relays to hand over, acknowledge. Install and acknowledge are serialized by
  `identityMu`. Relay connects and the watcher see the new certificate through
  short `c.mu` snapshots.
- **Revocation.** Unchanged: the broker validates per call and every 5 s, and a
  rejected heartbeat is still non-retryable.
- **Identity persistence.** Every write of `state` is still under `c.mu` and
  followed by `save`. `nodeIdentity` (#444) is still published at every NodeID
  write.

## Terminal relay reconnect bug

`terminalRelaySessionDrain` starts the drain watcher through a callback. In
`terminalRelayOnce`, that callback passed the *connection* context, not the
*session* context, to `watchRelayDrain`. Here is what followed:

1. The gateway dropped the connection.
2. The session's read failed, and its deferred `cancel(); drained()` ran.
3. `drained()` waited for a watcher that ends only when the connection context
   ends (a deadline at certificate expiry) or when the drain channel closes. The
   drain channel closes only after a successor connects, and the supervisor dials
   a successor only after a local certificate change.
4. So the terminal relay stayed down until the next rotation, or certificate
   expiry. The supervisor's 1 s retry never ran.

The desktop, preview and file-stream relays already pass the session context.
The fix passes the session context into the callback.
`TestTerminalRelayReconnectsAfterGatewayDrop` fails on the old code and passes
now. The timeline:

- This was introduced by #407 (`23fbacba`, merged 2026-11-18).
- lab02 runs `f0544afa`, which does not contain #407, so rerun 8 is unaffected.
- Any release built from the integration branch since #407 has it. That includes
  the planned step-4 fresh install with #444. A gateway or control-plane restart
  that leaves the node agent running would leave terminals unavailable.

## Tests (`internal/nodeclient/lock_holds_test.go`)

- **`TestSlowHeartbeatWorkDoesNotHoldClientLock`**, subtests `qualification_smoke`,
  `generation_probe`, `helper_probe` and `control_plane`.
  - Each subtest holds one slow heartbeat step. It would release after
    `simulatedRenewal` = 40 s; the test releases it sooner.
  - While the step is held, it checks:
    - `c.mu` is free (`CertificateNotAfter`, `RotationDue`, each within 2 s);
    - the gateway drops the relay, and the relay **reconnects** and answers a
      broker call within 2 s;
    - a full `Rotate` completes. That needs the **identity watcher** to see the
      new certificate, the successor to dial with it, the old connection to
      drain, and the acknowledgement;
    - the rotated relay answers.
  - It also checks the held step is still held at the end, then that the
    heartbeat and qualification complete after release.
- **`TestQualificationCommitDiscardsChangedProgress`**, subtests `replaced` and
  `advanced_in_place`. During the smoke, a concurrent writer replaces the
  progress, or advances it in place with an epoch bump. After release, the
  heartbeat returns `QualificationDeferred` wrapping `errStateChanged`. No
  receipt is committed in memory or on disk, and no result is submitted. The
  test also checks `Started` was durable before the smoke ran.
- **`TestRotationIssuanceDoesNotHoldClientLockAndDiscardsChangedPending`**. While
  the rotate POST is held, `c.mu` is free. A pending record replaced meanwhile
  is not overwritten, and the stale certificate is not installed.
- **`TestHeartbeatSequenceOrderedWithoutClientLock`**. Six concurrent heartbeats
  never overlap at the CP, and arrive with sequences `n+1…n+6` in order.
- **`TestLifecycleCommandsSerializeWithoutClientLock`**. A runtime start held in
  its helper lookup leaves `c.mu` free. A second start does not reach the helper
  until the first returns.
- **`TestTerminalRelayReconnectsAfterGatewayDrop`**. Two gateway-side drops; the
  relay reconnects and answers each time.

Existing tests were updated only for renames: `qualifyLocked` became `qualify`,
and `bindQualificationProvenanceLocked` became `bindQualificationProvenance`.

### Revert sensitivity

Each mutation below was applied in the container and its named test was run. All
10 were killed.

| Mutation | Killed by |
|---|---|
| m1: hold `c.mu` across the smoke microVM | `…/qualification_smoke`: CertificateNotAfter did not finish within 2s |
| m2: hold `c.mu` across the generation probe | `…/generation_probe` (same) |
| m3: hold `c.mu` across the helper probe | `…/helper_probe` (same) |
| m4: drop the commit check | `TestQualificationCommitDiscardsChangedProgress`: stale receipt submitted |
| m5: check the pointer only, not the epoch | `…/advanced_in_place` |
| m6: drop `heartbeatMu` | `TestHeartbeatSequenceOrderedWithoutClientLock`: heartbeats overlapped (5) |
| m7: drop `lifecycleMu` from `RuntimeCommand` | `TestLifecycleCommandsSerializeWithoutClientLock`: overlap |
| m8: drop the rotation pending check | `TestRotationIssuance…`: stale issuance not discarded |
| m9: drain watcher on the connection context (the old code) | `TestTerminalRelayReconnectsAfterGatewayDrop`: timed out waiting for reconnect |
| m10: hold `c.mu` across the runtime-start helper lookup | `TestLifecycleCommandsSerializeWithoutClientLock`: CertificateNotAfter did not finish within 2s |

Holding `c.mu` across the heartbeat or rotation POST itself cannot be tested as
a failure. `post` would deadlock on its own snapshot, by design.

## Verification

All runs used Docker `golang:1.27.3` with the source streamed in, `--memory 2600m`
and `-p 1`.

Product and test code at `41426b03`:

| Check | Result |
|---|---|
| `go build ./cmd/node-agent`, `go vet ./internal/nodeclient ./cmd/node-agent` | ok |
| `go test -race ./internal/nodeclient`, run 1 | ok, 353 s |
| `go test -race ./internal/nodeclient`, run 2 | ok, 374 s |
| `go test -race ./internal/nodeclient`, run 3 | ok, 405 s |
| `go test ./internal/nodeclient` (no race) | ok, 66 s |
| `go test -race` for `terminalrelay`, `noderelay`, `desktoprelay`, `filestreamrelay`, `previewrelay` and `cmd/node-agent` | ok |
| mutations m1–m10 | all killed |

About the `-race` runs:

- They include `TestLifecyclePriorityRotatesPastTimedOutHead`, which #447 fixed
  and which is in the base.
- The new tests take about 16 s of each run.

The one following commit, `Apply gofmt…`, changes whitespace only. After it,
`gofmt -l internal/nodeclient` is empty, and `go vet` and the node-agent build
pass.

One failure was seen once in an untouched package, before the final head:
`internal/terminalrelay` `TestBrokerPendingLimitAndCanceledLateResult` ("node
relay reconnecting"). It did not recur in 20 targeted `-race` runs or in the
package rerun. It is a pre-existing flake; this PR does not change
`internal/terminalrelay`.

## Not done here

- **F1** (coalescing per-request helper generation validations) is in the local
  helper (`internal/localhelper`), outside this lock work. It is left for a
  follow-up, with the design the #444 review recorded: join only a validation
  that started after the request arrived.
- **F2** (the ≥ 60 s settle in the pinned driver) is not addressed. #448 found
  it is not a valid control.
- **No lab validation.** The next lab02 install should confirm two things:
  - no heartbeat iteration holds up a terminal request;
  - the relay reconnects after a gateway restart.
- `docs/implementation-tracker.md` is unchanged.

## Independent review (19 November 2026)

**No product defect found.** The review added tests for claims the first round
did not pin, re-ran the 10 mutations, and added 8 more.

### What was checked

- **Lock graph.** A call-graph pass over every non-test function in
  `internal/nodeclient` found:
  - No path calls a lock-taking function (`post`, `nodeID`,
    `commitQualification`, `setLifecycleHook`, or any of their callers)
    while holding `c.mu`.
  - No path under `lifecycleMu` takes a worker lock or takes `lifecycleMu`
    again.
  - Every worker→lifecycle edge goes downward: `checkpointMu` and
    `publicationRestoreMu` to `lifecycleMu`.
- **Field access.** Code reachable only under `lifecycleMu` touches only:
  - lifecycle hooks, which are set under both `lifecycleMu` and `c.mu`;
  - immutable `cfg`;
  - `lock`, which only `Close` clears, under every lock;
  - `state`, through `nodeID()` or `post`.

  The inbox, stop, deletion and runtime-report journals are read only under
  `lifecycleMu`. `RuntimeCommand` reads the publication-restore journal
  while the restore worker writes it under `publicationRestoreMu` only. The
  base has the same pattern, so it is not a regression.
- **Commit-if-unchanged.** Every writer of `state.Qualification` (`qualify`,
  `RecoverQualification`) runs under `qualificationMu`. `NodeID` is written
  only when it was empty. In production, then, the epoch and pointer checks
  can't fail spuriously, and no fresh result can be dropped forever.
  - Rotation install and acknowledgement, enrollment and certificate
    recovery all commit under `identityMu`.
  - Certificate changes don't affect qualification, which is bound to the
    node, not the certificate.
- **Production concurrency.** `cmd/node-agent` runs enroll, rotate,
  heartbeat and lifecycle in one loop. The new overlaps are workers and
  relays against that loop, and the analysis above covers them.

### Added tests (`lock_holds_review_test.go`)

| Test | Pins |
|---|---|
| `TestCloseWaitsForEveryLongLock` (`lifecycle`, `identity`, `heartbeat`, `qualification`) | `Close` waits for work held under each long lock alone, keeps the state lock until then, and does not hold `c.mu` while waiting |
| `TestQualificationRecoveryWaitsForRenewal` | `RecoverQualification` waits on `qualificationMu` for a renewal's smoke and does not mark its progress for retirement |
| `TestRotationAcknowledgementKeepsReplacedPending` | the ack POST runs without `c.mu`; a replaced pending rotation survives the ack (`errStateChanged`) |
| `TestQualificationRetirementRefusesChangedChallengeOrAcceptance` | the aliased-decode fix: a retire reply naming a changed challenge or acceptance is refused, nothing is archived, and progress in memory and on disk is unchanged; the history lookup runs without `c.mu` |

### Mutations

m1–m10 from the table above were re-applied and re-run, and all 10 were
killed with the messages recorded there. The 8 new mutations, all killed:

| Mutation | Killed by |
|---|---|
| m11: drop the acknowledgement's pending check | `TestRotationAcknowledgementKeepsReplacedPending` |
| m12: decode the retire reply into the committed `status` again | `TestQualificationRetirementRefusesChangedChallengeOrAcceptance` (both subtests) |
| m13: drop `qualificationMu` from `RecoverQualification` | `TestQualificationRecoveryWaitsForRenewal` |
| m14–m17: drop `lifecycleMu`, `identityMu`, `heartbeatMu`, `qualificationMu` from `Close` | the matching `TestCloseWaitsForEveryLongLock` subtest |
| m18: hold `c.mu` across the recovery history lookup | `TestQualificationRetirementRefusesChangedChallengeOrAcceptance` |

The enrollment and certificate-recovery commit checks remain untested. Both
paths are serialized by `identityMu`, so the checks are defensive.

### `internal/terminalrelay` flake (not this PR)

`TestBrokerPendingLimitAndCanceledLateResult` failing with "node relay
reconnecting" is a real broker race:

- `Broker.Call` writes with a context derived from the caller's.
- `coder/websocket` v1.8.15 `writeFrame` arms `context.AfterFunc(ctx, c.close)`
  and disarms it only after the flush.
- So a caller that cancels after its frame reached the node, but before
  `WriteRequest` returned, closes the shared node connection. Every other
  request on it then fails with reconnecting or unknown.

The test hits the race when `stop()` lands in that window. Evidence:

- **Deterministic reproduction** (scratch test, not committed). It pauses the
  server-side `net.Conn.Write` after the bytes are sent, then cancels the
  caller. The connection died on 5 of 5 `-race` runs: `Live` was false and
  the next call got "node relay reconnecting".
- **Stress.** The unmodified test, run 400 times with `-race` beside 8
  CPU-burning loops, failed:
  - 68 times at `broker_test.go:153` with "node relay reconnecting";
  - more times at `:160` with "broken pipe", from the same closed
    connection.

The desktop, file-stream and preview brokers write with the caller's context
the same way.

Suggested follow-up: write to the shared connection with a context derived
from the connection (`p.ctx`) plus the 5 s bound, not from the caller's
context.
