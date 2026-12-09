# Transition policy and preparation API

> **Status (updated 2026-11-20): the slice statement below is historical.** The
> source now registers the transition admission route
> (`POST /v1/projects/{project}/machines/{machine}/checkpoint-transition-resume`,
> `internal/httpapi/checkpoint_transition_recovery_request.go`), the node-side
> `/v1/nodes/checkpoints/transition-*` authorization routes
> (`internal/httpapi/checkpoints.go`) and the explicit
> `node-agent checkpoint-transition-resume` launch command, plus the recovery,
> disposal, cleanup and cancellation routes. Read
> [checkpoint-transition-launch.md](checkpoint-transition-launch.md) as the
> current description. None of this is installed transition evidence; that is
> M5 execution-order step 5
> ([runbook](runbooks/m5-lab02-installed-transition.md)).

These adapters expose the existing policy/preparation store contract. Successful
responses always include `execution_authorized: false`. No execution route,
assignment, execution grant, node worker, helper endpoint or reservation release
is added. The restricted historical-recovery server continues rejecting these
routes. Use the ordinary authenticated CP only when its normal startup and
maintenance effects are appropriate for the selected installation.

## Administrator commands

`shapebox user checkpoint-transition-policy-approve --request NAME --input-file PATH`
submits a JSON object containing `pool` and the complete typed `policy` from the
[transition contract](checkpoint-transition-contract.md). Policy IDs and helper
pair/audit references must already be selected and reviewed. The caller must be a
current platform administrator.

`shapebox user checkpoint-transition-policy-revoke --policy POLICY_ID` permanently
records revocation. Repeating it is idempotent; it cannot reactivate a policy.

`shapebox user checkpoint-transition-prepare --request NAME --project PROJECT
--machine MACHINE --input-file PATH` submits `policy_id`, `artifact_policy_id`
and complete typed `evidence`. It requires current platform administrator and
project write authority. Resolve historical provenance and root/lane references
from protected evidence before approving them; the CLI does not authenticate a
hash-shaped assertion. Source checkpoint/history, target qualification and policy
freshness are checked by the existing store transaction.

`shapebox user checkpoint-transition-cancel --request NAME --project PROJECT
--machine MACHINE --input-file PATH` closes an admitted transition that never
obtained a launch grant (gap G18). The input is exactly
`{"checkpoint_id","command_sha256","acknowledge_closed_unrun":true}`; the
acknowledgement is required. It needs platform administrator and project write
authority. A typed refusal prints its reason, for example
`API request rejected: conflict (reason: transition_launch_authorized)`. See
[execution](checkpoint-transition-execution.md#cancelling-an-admission-that-was-never-launched).

All commands accept existing `--origin`, `--ca-file` and `--state-dir` options.
Input files must be clean absolute paths, owned regular single-link files without
symlinks or group/other write permission, at most 64 KiB. Unknown fields, mixed
command flags and generic authority overrides are rejected. No secrets belong in
these specifications. Stable request records bind the exact normalized input and
target before sending. Replay always contacts the server for current authorization;
it does not return cached authority.

## HTTP boundaries

| Method and route | Result |
| --- | --- |
| POST `/v1/checkpoint-transition-policies` | Approve `{key,pool,policy}`; return policy identity/hash |
| POST `/v1/checkpoint-transition-policies/{id}/revoke` | Empty object; return revoked identity |
| POST `/v1/projects/{project}/machines/{machine}/checkpoint-transition-prepare` | Approve `{key,policy_id,artifact_policy_id,evidence}`; return preparation and replay flag |
| POST `/v1/projects/{project}/machines/{machine}/checkpoint-transition-cancel` | Cancel `{key,checkpoint_id,command_sha256,acknowledge_closed_unrun}`; return `{cancellation,replayed}` (200) or a typed `reason` |
| POST `/v1/nodes/checkpoints/transition-preparation-accept` | Acknowledge `{preparation_id,evidence_sha256}` through existing node mTLS |

Browser/session operations preserve the normal Origin, JSON, session, CSRF and
store authority boundaries. Node acknowledgement rejects browser credentials and
requires verified TLS plus current database certificate authentication. Query and
encoded-path variants are rejected. Preparation bodies are capped at 1 MiB;
the CLI's explicit specification-file limit is stricter.

Preparation creation replay returns historical metadata, including a preparation
that may since have expired or been revoked. Acknowledgement rechecks current
policy, issuers, membership, generation, qualification and artifact approval even
on replay. `accepted_at` records acknowledgement only, not a privileged prepared
session, execution admission or readiness. No automatic acknowledgement loop is
introduced.

## Validation

Focused client/CLI tests exercise stable replay across client restart, current
server denial, changed-input refusal, strict flags and authenticated commands.
Actual isolated PostgreSQL HTTP tests cover successful policy/preparation replay,
revocation, Origin/CSRF/session refusal, platform administrator and project-role
boundaries, typed node acknowledgement and unchanged machines, attempts,
reservations, operations and outbox. The existing HTTPS enrollment test includes
the new node route for real TLS absence/browser-credential and malformed-body
checks; successful acknowledgement is exercised directly after that TLS boundary
with the fixture's authenticated node certificate. This is local transport/store
validation, not installed transition execution or independent positive TLS
acknowledgement acceptance.

Recorded validation: `go test ./internal/userclient ./cmd/shapebox -run
'^TestTransition' -count=1` passed (0.132s/0.272s). The PostgreSQL HTTP policy,
preparation and TLS-route selection passed in 1.983s; preparation rerun with the
actual typed userclient submission/replay passed in 1.049s. The initial TLS test
fixture lacked a machine store and returned404 for malformed input; configuring
that existing test handler's store corrected the fixture without changing product
authorization. No production or retained-lab database was used.

Final validation: full `go test ./internal/userclient ./cmd/shapebox -count=1`
passed (8.409s/0.583s); actual PostgreSQL HTTP transition, TLS-node and legacy
retirement-authority regression selection passed in2.440s. `git diff --check`
passed. Existing production grant scopes and historical-recovery allowlists were
not expanded.
