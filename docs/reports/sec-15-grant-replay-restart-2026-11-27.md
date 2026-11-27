# SEC-15: signed-grant replay across helper restarts (27 November 2026)

This report covers [SEC-15](../security/findings-register.md#sec-15) and threat model §5 item 9. It adds tests only. No replay
was accepted, so there is no product change. Status: partial.

## 1. How a helper refuses reuse of a signed grant

| Mechanism | Where | Survives helper restart | Survives host reboot |
|---|---|---|---|
| Grants carry no nonce. Each grant binds scope, key, command digest, node, node generation and operation (plus exec, file or delete id) | `internal/executiongrant/grant.go:223` (`VerifyFor`), `:295` (exec), `:319` (file), `:247` (delete) | n/a (stateless) | n/a |
| Expiry is checked before any journal read | `internal/executiongrant/grant.go:215`; `internal/hostruntime/guest_exec.go:191`; `guest_file.go:211` | yes | yes |
| Current-generation binding for new capabilities | `internal/localhelper/runtime.go:256` (start), `runtime_exec.go:56`, `runtime_file.go:56` | yes (re-observed per request) | a reboot changes the boot id, so the generation changes |
| Delete has no current-generation check, by design | `internal/localhelper/runtime_delete.go:50` | relies on the journal | relies on the journal |
| One-shot exec/file: the intent is journaled before the guest send; a later request with the same id returns the result or an `intent_without_result` tombstone | `internal/hostruntime/guest_exec.go:234`, `:247`, `:293`, `:356`; `guest_file.go:249`, `:301` | yes | yes (the workspace is on `/var/lib/agents-cloud/...`, not tmpfs) |
| One-shot start: the history journal returns the recorded terminal record, and an unfinished intent is recovery-required | `internal/hostruntime/persistent.go:133` | yes | yes |
| One-shot delete: the intent binds the delete operation id, and the receipt is replayed | `internal/hostruntime/persistent_delete.go:126`, `:175` | yes | yes |
| Durability of every record above: `O_EXCL` create, data fsync, directory fsync; a failed write is truncated so it never decodes | `internal/hostruntime/journal.go:190` to `:225` | yes | yes |
| Checkpoint-transition preparation: an in-memory session with a random id, which the execution grant binds | `internal/hostruntime/checkpoint_transition_launch_linux.go:196`, `:215` | no: the session is lost on purpose, so the execution grant is refused | no |
| Checkpoint-transition execution: the authorization and the target route are journaled before launch; the launch compares the recorded authorization and takes a durable checkpoint claim | `checkpoint_transition_launch_linux.go:94`, `:282`, `:341`, `:361` | yes | yes |

In memory on restart: the manager session, the active runtime, `execActive`, the profile flock and the fleet's prepared
transition sessions are all lost. Nothing in memory is needed to refuse a replay.

## 2. Tests

The tests in `internal/hostruntime/grant_replay_restart_linux_test.go` are Linux tests that need root (lab container as root,
not privileged). They model a restart as a new `PersistentManager` (or `PersistentFleet`) that shares only the profile and
workspace with the old one. The live-session variants also give the new helper a running backend for the same start.

| Test | Grant kind | Replay | Expected and observed |
|---|---|---|---|
| `TestSEC15ExecGrantReplayAcrossHelperRestart` | exec | identical, in window, ×2 | recorded result; 0 sends to old or new backend; intent durable before the send |
| `TestSEC15ExecReplayAfterCrashAroundTheAction` | exec | crash after the intent and before the send, or after the send and before the result | `unknown`/`intent_without_result`; never resent |
| `TestSEC15ExpiredExecGrantRefusedAfterRestart` | exec | expired, consumed or fresh | `ErrInvalid`, no output, no intent |
| `TestSEC15FileGrantReplayAcrossHelperRestart` | file | identical, then expired | recorded result, 0 sends; expired gives `ErrInvalid` |
| `TestSEC15FileReplayAfterCrashBeforeTheAction` | file | crash after the intent | tombstone, 0 sends |
| `TestSEC15StartReplayAcrossHelperRestart` | start | after stop; crash after the intent | terminal record and no launch; `ErrRecoveryRequired` |
| `TestSEC15DeleteReplayAcrossHelperRestart` | delete | identical; another delete id; crash before the receipt | same receipt; `ErrProfileConflict`; completes once |
| `TestSEC15CheckpointTransitionGrantReplayAcrossHelperRestart` | checkpoint-transition preparation and execution | execution after restart; replayed preparation; preparation after the route is consumed | `transition_session`; new session id, still refused; `transition_route` |
| `TestSEC15TransitionLaunchClaimRefusesReplayAfterRestart` | checkpoint-transition execution | recorded authorization and another one on a fresh manager | `ErrRecoveryRequired`, 0 starts |
| `TestSEC15StopGrantReplayAcrossHelperRestart` (review) | stop | identical, ×2; another stop id | recorded terminal record with its shutdown proof, 0 backend calls; `ErrProfileConflict` |
| `TestSEC15ExecJobStartGrantReplayAcrossHelperRestart` (review) | exec-job start | identical start grant to a live session for the same guest; crash after the durable job intent and before the start frame | observes the running job; `job_not_found`; never a second `exec_job_start` frame |
| `TestTransitionLaunchCoreClaimsOnceAndRecordsExactExecution` (review addition) | checkpoint-transition execution | a valid, newly signed authorization for another session while the claim is still free | `ErrRecoveryRequired` at `manager_receipt`, 0 starts |

`internal/localhelper/grant_replay_generation_test.go` (`TestSEC15ConsumedGrantReplayToDifferentHelperGeneration`) covers
start, exec and file. A consumed grant replayed to a helper on a new generation (new boot id) gets 409 "runtime generation
changed" with 0 manager calls. On the same generation, the request reaches the manager, whose journal answers it.

Lab container (root, not privileged): vet passes for `localhelper`, `executiongrant` and `hostruntime`. All `TestSEC15*` tests
pass. The neighbouring `TestGuestExec*`, `TestGuestFile*`, `TestPersistentDelete*` and `TestPersistentTerminal*` tests pass, and
the full `localhelper` and `executiongrant` packages pass.

## 3. Mutants (14 of 14 killed after review)

| Mutant | Result |
|---|---|
| M1 exec: drop the consumed-record check | killed |
| M2 file: drop the consumed-record check | killed |
| M3 journal: no data fsync in `writeExclusive` | killed (durable-before-send trace) |
| M4 journal: no directory fsync in `writeExclusive` | killed |
| M5 exec: no grant check before the journal replay | killed (expired replay) |
| M6 file: no grant check before the journal replay | killed |
| M7 start: drop the terminal-history replay | killed |
| M8 delete: drop the delete-operation binding | killed |
| M9 transition preparation: drop the consumed-route check | killed |
| M10 transition launch: drop the recorded-authorization comparison | survived the first pass; killed after review. In production the comparison is redundant (the only caller writes the same authorization with `O_EXCL` just before it), so the review test calls the launch core with another valid authorization while the claim is still free |
| M11 exec route: skip the generation binding | killed |
| M12 file route: skip the generation binding | killed |
| M13 start route: skip the generation binding | killed |
| M14 `executiongrant.Verify`: drop the expiry check | killed |

Review pass (lab container as root, not privileged, `-timeout 4m` per mutant): 14 of 14 killed. M1 exec consumed check, M2
file consumed check, M3 no data fsync, M4 no directory fsync, M5 and M6 exec and file grant check moved after the journal
read, M7 to M9 exec, file and start route generation binding, M10 the recorded-authorization comparison, M11 the stop
operation binding of the historical stop replay, M12 the exec-job start journal lookup, M13 the start terminal-history replay,
M14 the expiry check in `executiongrant.Verify`.

## 4. Not covered (why SEC-15 stays partial)

- PTY, desktop, preview, file-stream, snapshot, publication-restore and retirement grants, and the exec-job observe and cancel grants
  (they never start anything; the start grant is covered).
- The other checkpoint preparation scopes (ordinary-resume, disposal, ambiguous, terminal and retirement preparation).
- A real host reboot on a lab host. The reboot case is argued from the persistent workspace and the boot-id generation change,
  and the generation change is tested.
