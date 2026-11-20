# M5 G18: settling an admitted transition that was never delivered (2026-11-20)

No lab access was used; nothing was sent to lab02 or any control plane.
`docs/implementation-tracker.md` is untouched.

## Gap

G18 ([runbook gap list](../runbooks/m5-lab02-installed-transition.md#gap-list-prerequisite-prs-in-order),
found in the G14 review of #497). After the I.4 admission the checkpoint is
`transitioning`. If I.5 never obtained a launch grant (the driver stopped between
I.4 and I.5, the command hash failed after a fresh admission, I.5 was refused
before the node CLI ran, or an uncertain I.5 never reached the node), there was
no typed settlement:

- `checkpoint-transition-terminal never_launched` is accepted by the CP, but the
  helper cannot complete it for a resume it never saw: no fleet entry
  (`checkpoint_transition_never.go:31-38`) and no `transition-resume-intent`
  record (`checkpoint_transition_never_linux.go:177`), pinned by
  `TestTransitionNeverRefusesAnAdmissionThatWasNeverDelivered`.
- Repair and no-delivery need an issued, expired grant, which only the node's
  own I.5 creates.

## Choice: option (a), a control-plane cancellation

Option (b), a host `never_launched` path proven from absence, would make the
helper's absence proof part of the settlement, and that proof is node-asserted.
The multi-generation design already rejects host absence alone as the basis of a
settlement (Q2). Option (a) uses only control-plane rows, under the lock that
already serializes grant issuance:

- every launch grant is signed only with its row in
  `checkpoint_transition_execution_grants`, in the same transaction (design F5);
- the helper writes nothing durable before it holds a grant (design F5/F6);
- so zero grant rows after the node row lock means no execution authority was
  ever handed out, and the node holds nothing to settle.

The trusted surface is therefore one CP transaction plus database triggers. No
helper change and no new host protocol. The node agent changes only to discard
its own unauthorized delivery record when the CP gives a typed answer.

## What was built

**API.** `CancelCheckpointTransition`
(`internal/machines/checkpoint_transition_cancel.go`), exposed as
`POST /v1/projects/{project}/machines/{machine}/checkpoint-transition-cancel` and
`vmctl user checkpoint-transition-cancel --project --machine --request
--input-file`. The input is exactly:

```json
{"checkpoint_id": "...", "command_sha256": "...", "acknowledge_closed_unrun": true}
```

It requires a platform administrator with project write authority, like the
other transition recovery requests.

**Q11.** The multi-generation design's Q11 recommends (b): closing an admitted
transition unrun needs a separate, explicit acknowledgement. This is the
required `acknowledge_closed_unrun` flag. Without it the request is refused with
400 `transition_cancel_acknowledgement_required`, and the client refuses it
before sending. The command hash names exactly the admission being closed.

**Proof and lock order.**

1. Advisory lock on the idempotency key, then idempotent replay.
2. Lock order: `nodes … FOR UPDATE`, which is the same statement text and the
   same lock every grant path takes through `checkpointNode` (design §4.5
   step 1, #459); then `machines … FOR UPDATE`, then the reboot fence check,
   then the checkpoint and the attempt row `FOR UPDATE`.
3. Each check below is its own statement, never folded into a locking statement:
   - zero grant rows of the attempt or of any of its lifecycle operations (an
     expired grant also refuses: delivery is then uncertain, and the no-delivery
     path applies);
   - zero command receipts;
   - no lifecycle row and no owner-observation row;
   - no result;
   - the admission exactly as admission wrote it: machine `running`/`resuming`
     on the attempt with no observation, reservation held, operation `pending`,
     checkpoint naming the attempt, incarnation not canceled.
4. A launch preparation request may exist. It confers no durable host state.

**Exact restore.** Admission now records the values it replaces in the new
immutable column `checkpoint_transition_attempts.admitted_from`, read under its
locks before its first write:

- machine: current operation, assignment, generation, node generation, desired
  and observed state, `observed_at`, runtime start and stop;
- reservation: `compute_released_at`;
- checkpoint: state, resume operation, command, issuer, receipt, refusal probe
  and observation.

The cancellation restores exactly these values. Revision counters advance by
one. It also:

- releases the attempt's target-copy debt with a `checkpoint_resume_copy_releases`
  row whose receipt is the cancellation record;
- marks the attempt's incarnation `transition_canceled_at`;
- closes the attempt's operation `canceled` and the cancel operation
  `succeeded`, with the record as observed state and outbox events;
- inserts the immutable `checkpoint_transition_cancellations` row (outcome
  `canceled_never_authorized`).

**Generation.** The checkpoint's ownership fixes the next transition's
generation: source generation + retired attempts + 1
(`checkpoint/ownership_transition.go:62`). A cancellation adds no retirement, so
a re-admission must reuse the canceled attempt's generation. Migration 0068
therefore replaces `UNIQUE(machine_id, generation)` with a unique index over
incarnations that were not canceled. The canceled incarnation stays as history.

**Migration 0068.**

- The insert trigger on the cancellation re-proves the absence of authority:
  it locks the attempt row, then checks grants of the attempt and its lifecycle
  operations, receipts and lifecycle/observation rows, each as a fresh
  statement. It also requires the restore to have happened first.
- After a cancellation, triggers refuse every later grant row, command receipt,
  lifecycle or observation row, launch preparation request and result for the
  attempt. Each first takes the attempt row `FOR SHARE`, so it serializes with
  the cancellation's `FOR UPDATE`.
- An incarnation can be marked canceled only by its recorded cancellation, once,
  with nothing else changed.
- The new table has its own reboot fence trigger and is classified in the
  0062 coverage test.

**Node.**

- The four launch endpoints (select, prepare-authorize, authorization-lookup,
  authorize) answer the canceled command with
  `409 {"error":"conflict","reason":"transition_canceled"}`.
- `nodeclient` keeps only that reason. The node CLI fails with
  `ErrTransitionCanceled`.
- It discards its delivery record for the command only if the record holds no
  authority, no intent and no result.
- A helper launch-preparation session, if one exists, expires on its own (at
  most 9 minutes) and can never be executed: it needs a grant.

**Typed refusals.** Every refusal carries a reason in the HTTP body
(`machineError`), and `userclient.APIError` now prints it:
`API request rejected: conflict (reason: transition_launch_authorized)`. The
reasons are `transition_launch_authorized`, `transition_command_received`,
`transition_lifecycle_started`, `transition_not_admitted`,
`transition_selection_changed`, `transition_admission_changed`,
`transition_admission_unrecorded` (admitted before 0068),
`transition_reboot_fenced` and `transition_cancel_acknowledgement_required`.

**Not settled while a launch could be in flight.** Every grant path takes the
node row lock before it signs, and signs only with a committed row in its own
transaction. So when the cancellation holds the node lock, either a grant row is
visible (refuse: `launch_uncertain`, repair/no-delivery path) or no grant can
ever be issued for the attempt (Go refusal `transition_canceled`, plus the 0068
trigger).

**CP and node agree.** After a cancellation:

- the CP holds `resume_retryable` with the pre-admission history;
- the helper never held anything for the attempt;
- the node agent's only possible record (one without authority) is discarded on
  the typed answer, and is otherwise inert: any new delivery of that command is
  refused.

**Unchanged.**

- Reboot fence (#381/#395): the cancellation checks `rebootUnfenced`, and its
  writes are under 0047/0062/0068 fence triggers.
- Multi-generation single-generation refusals: the canceled incarnation keeps
  its target node generation, so `validateRebootOwnership` still refuses the
  machine exactly as before the cancel.
- The terminal, repair and no-delivery protocols.

## Runbook, driver and docs

- **Runbook.** The `admitted_not_launched` stop-table row now gives the
  cancellation as the settlement (input, expected answer, refusal reasons;
  never `never_launched`). The `launch_uncertain` and `admission_uncertain` rows,
  M5-H6(e), the timing text and the G18 gap row are updated, and the PR order
  says the CP release with 0068 must be installed before W5.
- **Late I.5 decision.** There is no late I.5 in M5. The cancellation is the
  only settlement, and a new chain starts at I.2 after review and a new
  M5-H6(e) go.
- **Driver.** `scripts/lab/m5_transition_chain.py` settlement texts and comments
  are updated. Driver behavior is unchanged: a clock anomaly before I.5 is still
  only recorded.
- **Driver tests.** `test_settlement_rows_never_send_an_undelivered_admission_to_never_launched`
  now requires the cancellation and its fields in the rows and in the runbook.
  The new `test_cancel_reasons_match_the_go_source` binds the reason, the
  acknowledgement field and the route to the Go source.
- **Docs.** `docs/checkpoint-transition-execution.md` (new section),
  `docs/checkpoint-transition-api.md`, `docs/operator/upgrade.md`.

## Validation

Environment: `golang:1.27.3` and `postgres:16.15`, run through `colima ssh --
docker` (the Mac socket forward was down), with PostgreSQL on a 1150 MiB tmpfs
(`max_wal_size=96MB`), `-p 1`.

| What | Result |
| --- | --- |
| `go build ./...`, `go vet` (also `-tags integration`) of the changed packages, `gofmt -l` | clean |
| `TestTransitionCancelRestoresPreAdmissionState` (PG) | pass. Cancel with zero grants after a launch preparation. Machine, reservation and checkpoint rows are byte-equal to the pre-admission rows (revisions +1); project and node usage are equal; copy debt released; operations closed. Replay returns the same record; a changed replay conflicts. All four node endpoints answer `transition_canceled`. A terminal request is refused. 0068 refuses a grant, receipt, preparation, result, lifecycle row and an un-cancel. Re-preparation and re-admission succeed with the same generation; the canceled hash stays refused. |
| `TestTransitionCancelRefusals` (PG, 11 subtests) | pass: acknowledgement (400 class), authorization, wrong hash, live grant, expired grant, receipt, terminal requested (`transition_not_admitted`) and lifecycle row, unrecorded admission (and `admitted_from` immutable), changed admission, reboot-fenced machine, database proof trigger. Each refusal writes nothing. |
| `TestTransitionCancelSerializesWithGrantIssuance` (PG, both orders) | pass. A third connection holds the machine row. The first contender parks on `machines … FOR UPDATE` and the second on `nodes … FOR UPDATE`. Cancel-first: the grant is refused `transition_canceled` with no row. Grant-first: the cancel is refused `transition_launch_authorized`; the checkpoint stays `transitioning`. |
| `TestTransitionResumeCanceledDiscardsUnauthorizedJournal` (nodeclient, 7 modes) | pass |
| `TestTransitionCancelRefusalReasonInBody` (httpapi), `TestTransitionCancelRequestAndReason` (userclient), authz matrix entry | pass |
| Unit packages `internal/machines`, `internal/httpapi`, `internal/userclient`, `internal/nodeclient`, `cmd/vmctl`, `migrations` | ok |
| `test_m5_transition_chain.py` | 55 tests pass (`/usr/bin/python3 -I`, 3.9) |
| Integration suites (PG, `-tags integration`) | `./internal/machines` ok (737.9 s, the whole package), `./migrations` ok (25.1 s), `./internal/httpapi` ok (163.8 s, including the authz matrix probe of the new route), `./internal/userclient` ok, `./internal/nodeclient` ok. `./cmd/vmctl`: three tests (`TestOIDCMappingCLIActualPostgreSQL`, `TestLocalRecoveryCommandPostgreSQL`, `TestDiagnosticsPostgreSQLExcludesTenantData`) refuse at setup because they require a loopback `agents_cloud_test` database, which the sidecar was not; the environment, not this change |
| Upgrade preservation | The first `./migrations` run failed six upgrade tests: their whole-row snapshots now include the two new nullable columns. As for 0047/0063, the snapshots exclude `transition_canceled_at` and `admitted_from`, and `requireUpgradeRebootReceiptsAbsent` now proves the upgrade never sets either column or writes a cancellation |

**Mutations: 19 of 19 killed.** Each mutant was applied to a copy of the source inside the container and the matching tests were run; the mutation script was not committed. The first run reported the folded-count mutant as surviving, because that mutant added the folded count but kept the separate statement. Corrected to replace the statement, it was killed.

| Mutation | Killed by |
| --- | --- |
| Go grant-count check disabled | `grant-issued` (another reason) |
| Grant count folded into the node-locking statement (design §4.5 / §8 mutation) | race test `grant-first`: the stale snapshot misses the grant; the separate receipt statement then refuses with another reason |
| Receipt, lifecycle, unchanged-admission, acknowledgement or reboot-fence check disabled | the matching refusal subtest. The receipt, lifecycle and fence cases fall to the 0068/0047 triggers untyped. |
| Reservation restore skipped, copy release skipped | exact-restore and usage assertions |
| Typed `transition_canceled` answer removed | `select` assertion |
| Admission does not record `admitted_from` | acceptance test (`transition_admission_unrecorded`) |
| 0068: proof-grant, proof-restore, later-authority or incarnation guard returns early | `database-proof` and the after-cancel trigger assertions |
| 0068: generation uniqueness left as the full constraint | re-admission fails on `machine_incarnations_machine_id_generation_key` |
| Node: authority guard removed, reason not kept, discard skipped | `with_authority`, `select` and the canceled modes |

**Host.** Option (a) adds no host code path, so no Linux-root host test was
added. The node-side refusals that make the cancellation necessary stay pinned
by `TestTransitionNeverRefusesAnAdmissionThatWasNeverDelivered` (#497). The
helper's refusal of a launch preparation after `valid_until` stays pinned by the
launch tests. After a cancellation there is nothing to dispose on the host: no
grant existed, so the helper never wrote a route, claim or journal for the
attempt, and the copy debt is released in the CP by the cancellation itself.

## Follow-ups

- The lab02 CP release used for W5 must include migration 0068 and this
  binary (G11 pins).
- The multi-generation design's `undelivered` class (§4.4, G3) can later read
  a canceled attempt as fully settled. Today it remains refused as transition
  history, which is the conservative reading.
