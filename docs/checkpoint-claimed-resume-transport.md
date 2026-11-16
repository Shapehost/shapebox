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

Full executor crash-boundary testing, CLI validation, final source review and a
same-RAM retry in the lab remain required. Typed disposal of preserved staging
copies is a separate unfinished requirement; legacy collection must not release
those holds or delete their data.
