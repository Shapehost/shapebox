# Automatic node qualification

The final installed-service run `service-split-b0437124e13e` passed in 19.785617 seconds with cleanup and lab-network preservation. With explicit `auto_qualification:true`, the unprivileged node agent now obtains the helper generation, reports it in a heartbeat, obtains a control-plane challenge, runs the challenged jailed microVM through the root helper and submits its complete receipt. The agent performed this sequence without the harness manually driving the challenge API. It retained its accepted progress across control-plane and node-service restart. Inventory remained `Validating`, with scoped `linux_smoke_current:true`; no Ready grant is implemented.

## Operator configuration and helper boundary

The protected node configuration can opt in with:

```json
{
  "auto_qualification": true,
  "helper_socket": "/run/agents-cloud-helper/helper.sock"
}
```

These fields augment the existing URL, CA, ticket and state-directory configuration. The fresh service plan requires a pinned restricted-network smoke profile, exposes `automatic_qualification:true` and explicitly describes automatic challenged microVM execution. Apply binds that setting back to the pinned node config and refuses a non-network profile. Omitted/false preserves inventory-only behavior. Automatic execution is never inferred merely from an arbitrary helper socket existing.

The new fixed `GET /v1/linux-smoke/generation` endpoint uses the existing exact-UID Unix transport, root peer authentication and bounded response. It accepts no body/query, reads only the trusted fixed profile, verifies artifact pins, and shares the smoke admission slot. It returns a fresh `generation_observation` with `ready:false`, not a qualification result. The agent requires `PreflightPassed`, a valid generation observation and the restricted-network profile before reporting a generation. If these observations fail, it sends the heartbeat without a generation so the control plane invalidates old evidence, then retries with bounded backoff.

## Durable execution and retry

The agent uses its existing private, atomically written/fsynced identity state to persist each step:

1. Save the random request key before requesting a challenge.
2. Save the returned challenge and operation ID before starting the helper operation.
3. Save the started marker before the helper RPC.
4. Save the clean receipt before submitting it to the control plane.
5. Save the exact accepted acknowledgement after validating node/challenge/epoch/generation, receipt digest, scope and validity window.

Lost responses retry the same request key, operation ID and receipt. A lost helper response calls the same durable helper operation, which replays its result rather than creating another microVM. Local state is validated when reopened. Accepted evidence is refreshed within one minute of expiry, when the control plane reports it no longer current, or after a safely completed generation change.

Unresolved work is not discarded on a generation change. An expired pending challenge, failed clean receipt or ambiguous runtime retains its progress and requires explicit recovery; the agent does not invent a replacement operation. Outages extending beyond the challenge replay window therefore remain a recovery case. No automatic journal deletion, PID adoption or retry under a new operation ID is added. Root helper and control-plane journals retain completed historical receipts when the agent advances to a later qualification.

## Validation and evidence

Go 1.27.3 focused checks on the isolated Ubuntu 24.04 lab:

```sh
go test -p 2 -race -tags=integration -count=1 ./internal/nodeclient ./internal/localhelper ./internal/serviceinstall ./cmd/node-agent
go vet -tags=integration ./internal/nodeclient ./internal/localhelper ./internal/serviceinstall ./cmd/node-agent
python3 scripts/lab/service_split_smoke.py --runtime-smoke --restricted-network --auto-qualification
```

All passed on the final source. Package race-test durations were 1.318, 6.263, 1.038 and 1.014 seconds. The retry test uses verified mTLS and drops the challenge response, helper response and acceptance response in turn, reopening the persisted client after each failure. It verifies unchanged keys/operation/receipt, eventual acceptance, and no extra qualification after accepted restart. Separate tests reject unresolved expiry/generation change and invalid generation endpoint methods, queries, bodies and observations. Python syntax and diff checks passed.

The [final receipt](evidence/m1-automatic-qualification/service-split-b0437124e13e.json) includes the automatically persisted qualification, real helper receipt, accepted control-plane response and restart-preservation assertion. It also retains the existing managed smoke/network/cancellation/replay and cleanup checks. [140 source/module/SQL/harness hashes](evidence/m1-automatic-qualification/tested-source-sha256.json) match the tested VM. Source was fetched in its tested formatted form; no production source changes followed verification.

The [earlier run](evidence/m1-automatic-qualification/service-split-1467d46cd435.json) passed in 19.755754 seconds before the final plan-action binding and lost-response tests. A subsequent compile-only failure misplaced the action-list return in the formatting helper; it stopped before runtime execution, was corrected, and all final tests plus live execution were repeated. Earlier evidence is not relabeled as final-source proof.

## Preservation and remaining gates

All runtime mutations stayed inside `agents-cloud-m0-01`. The latest read-only [parent observation](evidence/m1-automatic-qualification/parent-observation.json) retained all eight baseline container ID/name pairs and normalized firewall rules. 54/55 baseline services were running, with the previously recorded rtkit-daemon discrepancy and uuidd additionally running. Cause remains unknown; no parent service was changed or restarted.

Next is complete policy/preflight binding and a reviewed Ready transition, plus explicit qualification recovery and retention. Configured cgroup-limit readback is not OOM/fork/throttling stress qualification. Runtime reconciliation, supported installer/recovery/upgrade paths and the original independent-host/off-host, Android-cycle, active-I/O and M2–M7 gates remain open.
