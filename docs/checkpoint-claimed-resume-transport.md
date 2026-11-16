# Claimed-resume recovery transport

Status: draft integration in PR #211. Component tests pass; the complete executor,
CLI and actual lab recovery are not yet accepted. The retained failed run stays
failed and its storage holds stay in place.

The node persists one stable retirement command before contacting the helper.
Preparation request, exact inventory/session and execution intent are recorded
before mutation. A helper receipt is saved before delivering it to the control
plane. After a lost completion response, restart redelivers that saved receipt;
it does not invoke the helper again. An expired preparation can only prepare the
same command for repair of its existing durable transaction, never a new attempt.

Preparation grants use `linux_checkpoint_resume_retirement_prepare` and at most
ten minutes for bounded inventory verification. Mutation grants use
`linux_checkpoint_resume_retirement` and at most thirty seconds. The execution
hash includes the exact preparation. Fresh results must match that preparation.
When preparation finds a published receipt awaiting ownership repair, its
`existing_result_sha256` binds the exact historical result; changed receipt bytes
are rejected. Completion timestamps are never backdated to an expired session.

The root-owned helper configuration accepts optional `resume_retirement_policy`:
version 1, `historical_helper_sha256`, `historical_provenance_sha256`, an absolute
`historical_helper_path`, and contract `prepare-ownership-before-start-v1`.
This requires an initialized fleet and runtime trust. It is not a tenant profile
and does not change existing profile hashes. The helper checks the retained
executable against its audited contract policy. The provenance digest binds an
explicit administrative attestation of the historical evidence; a binary hash
alone is not proof of which process previously executed. Missing policy rejects
recovery. No policy has been installed in the retained lab for this work.

The browser/API action is `checkpoint-resume-retire`, with an idempotency key,
expected ownership, and the two historical digests. The existing session, origin
and CSRF boundary applies, followed by control-plane administrator and project
write checks. Node preparation, execution authorization and completion routes use
the existing mTLS boundary. They cannot be called as browser lifecycle actions.

## Validation

- Helper scope/hash/node/expiry/inventory rejection cases and grant lifetime tests
  passed. Journal restart and lost-completion tests passed without a second helper
  invocation. Exact historical receipt matching rejects foreign inventories and
  changed result bytes.
- Actual PostgreSQL `TestCheckpointResumeRetirementHTTPAuthority` passed all five
  denial cases, including unknown fields and invalid ownership, with no operation
  created. Log: `/Users/cristian/.local/share/agents-cloud-tools/checkpoint-retry-http-pg.log`.
- Actual PostgreSQL retirement/retry accounting passed at CP `647f778`; enhanced
  pre48 backfill preservation passed at `f01119a`. These results do not establish
  actual runtime recovery.
- Five actual Linux component tests passed at executor draft `1da70f4`, covering
  prepared ownership and pinned quarantine trees. The protected fixture parent
  used a root-owned 512 MiB tmpfs because each store fixture contains 128 MiB of
  memory. Initial runner configuration failures are retained separately. Logs:
  `/Users/cristian/.local/share/agents-cloud-tools/claimed-retirement-1da70f4`.

The corrected complete-manager fixture at `ecc1b0f` passed all six actual Linux
boundary cases. At executor `161d0d4`, all 14 actual Linux cases passed: six durable
repair boundaries (10.04s), three cancellation/substitution cases (3.80s), and five
real subprocess crash/replay boundaries (8.76s). The isolated root container used
no network, a read-only root filesystem and a dedicated 1 GiB protected tmpfs.
Log: `/Users/cristian/.local/share/agents-cloud-tools/claimed-retirement-crash/linux-161d0d4.log`.
These tests do not establish power-loss durability or installed lab recovery.

Node completion now follows durable removal of the exact superseded resume
journal. An injected inventory failure after the CP acknowledgement leaves the
receipt incomplete and retryable; reopening retries acknowledgement and cleanup
without helper callbacks. Composed retirement/warm-cleanup race selections passed
node 4.425s, helper 2.411s, host runtime 6.596s and guest file stream 1.317s.

Composed PostgreSQL validation initially exposed a stale negative receipt fixture
and a missing fresh-resume authorization in the warm-cleanup test. After correcting
the tests, actual PostgreSQL retirement/retry accounting passed (2.15s), and cleanup
across a retired attempt passed (2.41s), package 5.018s at `cef6ae7`. No production
authorization check was relaxed. Log:
`/Users/cristian/.local/share/agents-cloud-tools/checkpoint-retry-composed-fixed-pg.log`.
Final source review and a same-RAM retry in the lab remain required. Typed disposal of preserved staging
copies is a separate unfinished requirement; legacy collection must not release
those holds or delete their data.


Review found that a historical partial copy may not have flushed its payloads
before the old helper failed. Executor `6b1ff82` now fsyncs pinned retained files
and directories during preparation, before final identity checks. Its actual
Linux rerun passed the same 14 cases plus both pinned-tree top-level tests:
manager 9.56s, cancellation/substitution 3.88s, process crash/replay 7.86s.
The subprocess-only child is intentionally skipped when directly selected and
executes through the five parent crash cases. Log:
`/Users/cristian/.local/share/agents-cloud-tools/claimed-retirement-fsync/linux-6b1ff82.log`.
This exercises process termination and replay, not simulated physical power loss.


Integrated delivery review additionally found that the ten-minute preparation
contract was truncated by the generic 95-second helper client, 100-second node
worker and 130-second server response deadline. The preparation client now uses
the signed expiry within its ten-minute maximum; only the authorized preparation
handler changes the response deadline. The worker reserves preparation time while
ordinary reconciliation retains its 100-second bound. Mutation grants remain
30 seconds. Focused race tests passed node 7.843s/helper 2.419s, including lost
helper reply recovery, expired-session replacement preserving mutation intent,
wrong-scope refusal, signed response deadlines and the real worker's preparation
budget. These tests do not constitute long-duration lab preparation acceptance.

Before that transport-only correction, full node/helper/grant/user-client/vmctl
package tests passed (75.751s/1.530s/0.490s/10.828s/0.970s). The actual PostgreSQL
checkpoint/resume/warm-cleanup regression selection passed in 113.674s, covering
existing cold recovery, cleanup races, collection, ordinary suspend/resume,
authorization refresh and retained resource holds. Logs:
`/Users/cristian/.local/share/agents-cloud-tools/checkpoint-retirement-delivery-regression.log`
and `/Users/cristian/.local/share/agents-cloud-tools/checkpoint-retirement-pg-regression.log`.


## Final source review

The implementing coordinator reviewed composed executable revision
`3a5a5502b53b42c3f292a5b9b429df1e2dd19dc9`, including CP admission/current authority,
immutable authorization history and resource accounting; separate grant scopes;
helper validation and deadlines; node journal ordering and recovery delivery;
CLI request persistence; and warm cleanup retirement-chain checks. The host/store
specialist reviewed executor `6b1ff82` for descriptor identity, no-replace publication,
lock shutdown, expiry and crash repair. The payload-flush and transport deadline
findings were fixed and affected checks passed. No blocking source finding remains
in this retirement/retry slice. GitHub reported a mergeable clean branch and no
hosted checks or required review decision. This is the default implementation
review, not an external independent review.

Installed retirement of the retained attempt, same-RAM retry, typed quarantine
disposal and broader product acceptance remain open. Source review and merging
this slice do not authorize dropping retained data or infer successful lab recovery.
