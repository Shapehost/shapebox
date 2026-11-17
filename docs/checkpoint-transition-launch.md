# Explicit installed transition launch

This source increment connects the previously private transition admission and
launch contracts to the installed node/helper boundary. It is source and local
protocol validation. It is not evidence that a transitioned guest has run on the
M0 KVM lab, nor that this dependency branch is integrated into the main project
integration branch.

## Delivery and durable recovery

The administrator first prepares and accepts the exact transition evidence using
the existing preparation protocol. Admission is then a POST to
`/v1/projects/{project}/machines/{machine}/checkpoint-transition-resume` with
`key` and `preparation_id`. The response supplies the exact checkpoint ID and full
v7 command. Existing actor, membership, policy, assignment and quota checks remain
inside the admission transaction.

The installed node has an explicit command:

```text
node-agent checkpoint-transition-resume \
  --config <original-protected-node-config> \
  --checkpoint <admitted-checkpoint-id> \
  --command-sha256 <exact-admitted-command-hash>
```

This opens the current installed identity and configuration, without enrollment,
heartbeat or unrelated reconciliation. It selects only that admitted command.
Generic command polling and generic start authority remain closed to v7 launch.

The node records the full command, obtains a helper preparation session, and
persists the exact execution request **before** requesting launch authority. The
control plane records the issuance and assignment receipt before returning the
signed grant. The node retains that grant durably, reserves the ordinary command
inbox, then records helper-execution intent before making the helper call.

If the control-plane reply is lost, an authenticated lookup retrieves only the
exact previously issued execution and its original grant interval. It cannot
refresh expiry or create a new issuance. An expired grant remains useful recovery
evidence; it cannot cause launch. No replacement preparation is created once an
execution request might have acquired authority.

After helper intent, retry is lookup-only. A missing or incomplete launch receipt
requires explicit terminal recovery; the node never launches a second child to
resolve uncertainty. Host lookup checks the exact persisted signature,
authorization, result and committed ownership. A historical result is forwarded
to completion, not published as new liveness. The node saves the result before
completion acknowledgement and replays that result after acknowledgement loss.

The full v7 command remains in the ordinary inbox. Fresh helper inspection can
therefore produce ordinary observations and authorized stop operations. A
successor suspension binds the transition runtime; its later ordinary v5 resume
preserves the target artifact policy and drops the transition payload. Existing
collection, ownership observation, disposal and final cleanup routes remain the
recovery and resource-release mechanisms.

## Helper authority and configuration

Only the installed helper supplies the policy observer and resource context.
Preparation observes the current installed service configuration and resource
envelope; the node cannot submit substitute policy callbacks or capacity values.
Fresh preparation and execution require the actual target generation. Historical
helper mode permits exact launch-receipt lookup only, never preparation or launch.
The real executor still verifies retained descriptors, exact source and target
provenance, reservation limits, session locks, signed expiry and operation identity.

## Installed KVM acceptance prerequisites

The coordinating lab operator retains exclusive ownership of remote actions. Before
installed acceptance, establish all of the following from the live isolated lab:

- Exact reviewed control-plane, node and helper revisions, installed identities,
  trust keys and protected configuration, with the intended service resource policy.
- A genuinely captured source checkpoint, including accepted source root/lane
  generation and resource-envelope preimages. Do not fabricate provenance for
  older retained captures or repurpose failed-run artifacts.
- Exact approved target artifacts and qualification for the allowed same-boot
  helper/cgroup transition. Kernel, CPU, Firecracker, jailer, guest artifacts,
  device layout, runtime shape and networking compatibility must remain bound.
- Full target RAM and private-copy disk reservation, retained predecessor debt,
  qualification reserve, and extra space for a successor capture. Reflink sharing
  or process exit does not release accounting debt.
- A dedicated disposable workload and before/after inventory proving existing
  applications and the currently active network acceptance run remain untouched.

Actual acceptance must show jailer/KVM process ownership and isolation, guest
boot-ID/RAM nonce/counter continuity, committed transition receipts, fresh ordinary
observation, successor suspend and ordinary resume, then receipt-backed collection
and cleanup with the expected debt release. Injected backend, HTTP, database and
Unix-socket tests do not substitute for this proof.

## Local validation

- `go test ./internal/nodeclient ./internal/localhelper ./internal/httpapi ./internal/machines ./cmd/node-agent -count=1`: passed (80.795s, 9.449s, 0.435s, 0.400s and 0.424s).
- Actual PostgreSQL `TestTransitionLaunchHTTPAndOrdinaryLifecycle`: passed in
  4.473s through session/CSRF admission, mTLS issuance and completion, ordinary
  observation, successor suspension, ordinary resume completion and authorized
  stop. Exact issuance lookup after policy revocation does not change the ledger.
- Actual PostgreSQL `TestTransitionRecoveryHTTPAuthorityAndReplay`: passed in
  4.136s, including authentication rejection on all new launch routes.
  `TestTransitionCollectionPreservesSuccessorAllocations` passed in 7.900s.
- Linux protected-filesystem `TestTransitionResumeLookupCommittedAuthority` and
  `TestTransitionResumeLookupBeforeLaunch`: passed (about 1.41s), including signed
  authorization, exact command, committed ownership, missing authority/receipt
  and lookup before launch. Process/runtime fixtures are injected.
- Linux `TestTransitionResumeUnixTransport` and helper authority checks passed
  over an actual Unix socket (about 0.16s); managers are injected. Full `Serve`
  policy/resource-context wiring was inspected in source, not exercised as an
  installed service. No test-only policy or resource exports were introduced.

The launch result validator now explicitly enforces its existing 64 KiB hash
limit. A signed restricted-network fixture with an extra oversized counter name
previously validated an 88,522-byte result whose hash was empty; it is now rejected.
Normal restricted-network and isolated fixtures remain valid. No naturally
produced backend receipt overflow was reproduced. Focused affected tests were
rerun after this bound correction; command and authority bounds remain unchanged.

Receipt-backed local cache handling is also covered: after a completed launch
journal is compacted, explicit delivery recognizes the control plane's exact
completed result and restores only inbox bookkeeping. It cannot prepare or launch
again. A completed terminal or ambiguous recovery acknowledgement removes only
its matching launch-delivery cache; unrelated journals and protected helper
records remain. Focused launch/terminal/ambiguous replay tests pass in 14.813s.

The final boundary regression also uses 15 eligible retired attempts, normal
restricted-network proof, and maximum JSON-escaped kernel/version/policy text.
Its valid signed authorization is 51,234 bytes and result 53,475 bytes, remaining
within the existing 64 KiB contract. This is a bounded synthetic contract test,
not a measurement of a real running guest.

## Installed evidence and operator toolkit

The installed evidence command now selects protected qualification records rather
than accepting caller-supplied environment preimages:

```text
node-agent checkpoint-transition-evidence --config NODE_CONFIG --input-file SELECTORS
node-agent checkpoint-transition-accept --config NODE_CONFIG --preparation ID --evidence-sha256 SHA256
```

The selector JSON has `version: 1`, `node_id`, the exact `manifest` and
`prior_ownership`, the approved transition `policy`, and
`source_challenge_id` / `target_challenge_id`. The helper verifies the actual
protected checkpoint metadata, captured source and target root/lane observations,
signed acceptance receipts, capture ordering and fresh target observations. The
result contains `evidence`, `evidence_sha256`, `policy_sha256` and
`execution_authorized: false`. Assembly checks metadata; it does not claim payload
availability or authorize launch. Historical acceptances must remain verifiable
with the configured issuer key. The explicit source-root guard agrees with the
existing acceptance reader, which already rejects a replaced source root.

`vmctl user` now exposes typed `checkpoint-transition-resume`, `-terminal`,
`-repair`, `-no-delivery`, `-ambiguous`, `-disposal`, `-ambiguous-disposal`,
`-predecessor-disposal`, `-cleanup`, `-collect`, and `-ownership-observation`
admissions. These use the existing authenticated API and CSRF protection.
Supply `--project`, `--machine`, `--request` and protected `--input-file`; collection
and ownership observation instead take `--checkpoint`. Observation is a fresh
challenge and rejects `--request`; its input is `{}`. Cleanup/collection also
use `{}`. Resume takes `{"preparation_id":"..."}`. Other typed inputs follow the
existing HTTP contracts; unknown fields and arbitrary actions are rejected.
Stable admission keys survive client reopening but never cache authorization.

### Node state lock and installed service delivery

These installed CLI commands take the exclusive node state lock. They cannot run
alongside the daemon. Simply stopping the daemon and invoking its command from a
shell also loses the service credential and state-directory mounts. The opt-in
`scripts/lab/checkpoint_transition_delivery.py` runs the allowlisted CLI as a
one-shot command **in the same node service unit**, preserving `LoadCredential`
and `BindPaths`. The root helper remains running throughout.

The root-owned 0600 config is:

```json
{
  "version": 1,
  "node_binary_sha256": "EXACT_64_HEX_INSTALLED_RELEASE_DIGEST",
  "node_unit_sha256": "EXACT_64_HEX_NODE_UNIT_DIGEST",
  "command": "checkpoint-transition-accept",
  "arguments": {
    "preparation": "EXACT_32_HEX_PREPARATION_ID",
    "evidence_sha256": "EXACT_64_HEX_EVIDENCE_DIGEST"
  }
}
```

Other allowlisted commands are evidence (`arguments.input_file`), resume
(`checkpoint`, `command_sha256`) and typed recovery delivery (`phase`, `operation`,
`command_sha256`). Evidence selectors are copied into the new private receipt
directory and exposed through an additional service credential. No credential
contents are copied into the receipt. Use a new absolute work directory:

```text
python3 scripts/lab/checkpoint_transition_delivery.py --config /PROTECTED/delivery.json --work-dir /PROTECTED/new-delivery --execute-installed-node-delivery
```

The wrapper requires the exact installed content-addressed binary, original
unit hash, running service identity and no existing node drop-ins. It backs up
the raw unit, records durable intent, stops only the node daemon, and installs
one owned runtime drop-in. `Type=oneshot` and `Restart=no` prohibit automatic
command retries. The actual command exit is recorded before restoring the daemon;
a failed CLI remains failed even when daemon restoration succeeds. The source
unit is never rewritten. Unknown changes, helper identity changes and uncertain
command execution retain the receipt and override for inspection.

After inspecting a retained failure, explicit `--recover --work-dir ...
--execute-installed-node-delivery` restores only recognized owned state, after
proving the node command has exited. It never retries the CLI and never stops the
helper or an uncertain running command. Unknown execution, foreign state, or a
changed helper require manual investigation; the wrapper does not infer success
from an old daemon exit. Preserve the receipt, output and error files.

Eleven local fake-systemd boundary tests cover success, failed-command exit,
interrupted delivery/recovery without redelivery, stale exit rejection, running
and foreign partial-state refusal, source/drop-in pin refusal, helper identity
change, credential preservation, interrupted install/removal recovery, lifecycle-hook
refusal and selector injection refusal. These are source
protocol tests, **not actual systemd or installed KVM acceptance**. Actual
same-unit execution must be qualified on the isolated lab before relying on it.

### Remaining installed proof gates and branch dependencies

The helper revision handoff and complete M5 runner are a separate follow-up.
The unreviewed handoff draft is excluded from this toolkit. It still requires a
reviewed admission barrier, restart supervision, crash recovery and actual
systemd boundary proof. Production installer upgrade/replay remains closed.

A real run still needs fresh source qualification before checkpoint creation, a
real claimed-and-retired ordinary resume, immutable source release preservation,
a same-boot target handoff, fresh target qualification, accepted evidence and
explicit transition admission. Guest RAM nonce/counter, jailer isolation,
ordinary successor lifecycle and typed collection/cleanup must be verified on
real KVM; this toolkit supplies none of those runtime claims.

The dependency base is `codex/checkpoint-transition-vertical` (PRs #267, #272,
#277 and #281), not default main. The final candidate must also include the
network/persistent integration and current main documentation. Existing drafts
#166 and #138 remain open and are not implicitly merged or superseded here.
The integration coordinator owns the composed candidate and its combined tests;
installed proof must use that exact reviewed composition.

Toolkit validation on the final source revision:

- Focused native host/helper/node/CLI/user-client tests passed (0.317s / 0.396s /
  0.607s / 0.323s / 0.340s). The final vmctl lifecycle target tests and user-client
  replay tests passed in 0.249s / 0.162s.
- A fresh Linux ARM64 hostruntime test binary passed protected evidence assembly
  in 1.85s, including valid assembly and eight refusals: missing acceptance,
  foreign signer, changed ownership, changed manifest, stale observation,
  swapped challenge IDs, unknown capture and replaced root with retained lane.
  Capture/observer fixtures are synthetic; protected filesystem operations are real.
- `python3 -m unittest discover -s scripts/lab -p
  test_checkpoint_transition_delivery.py -v` passed all eleven fake-systemd tests.
- `git diff --check` passed. No remote service actions or installed proof occurred.
