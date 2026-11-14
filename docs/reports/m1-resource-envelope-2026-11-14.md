# Resource-envelope implementation — 14 November 2026

Implementation and local database validation are complete at product revision `9b1790c3a8d84542652d6d6fb17568bf79337de7`. Actual Linux package tests/builds passed; installed-runtime acceptance is pending. This report does not qualify the live observer or close an original milestone gate.

The [contract](../resource-envelope.md) adds explicit installer opt-in, helper-observed generation evidence, configured fleet ceilings and an administrator policy pin. Existing configuration/plan bytes remain compatible when opt-in is absent. Qualification memory is counted inside the runtime budget exactly once. Fresh authority requires current matching evidence; historical cleanup retains its existing authenticated ownership contract.

Node/helper/installer and CP changes received cross-agent source reviews with no blocking findings. The CP review covered pin preservation, all three capacity dimensions, maintenance-only disable and historical cleanup. The helper review at the product revision covered seven-path effective limits, process/cgroup observation fencing, stable generation and legacy installer behavior.

## Local validation

Focused resource-envelope race tests passed for hostruntime, localhelper and serviceinstall. Full hostruntime and localhelper race tests passed. Full serviceinstall on macOS encountered the existing Linux-required ticket-record test; the complete suite passed on actual Linux. Cross-compilation alone is not Linux execution evidence.

Actual isolated PostgreSQL checks passed focused machines (2.003s) and migrations (0.951s), full migrations (6.442s) and HTTP (15.992s). The full machines attempt exposed four synthetic fixture timestamp failures: host-created manifests preceded database-issued commands by approximately 20–42ms. Three test fixtures now derive manifest time from their command's issued time. Product time-order validation was unchanged. The affected tests and all resource-capacity tests then passed in 3.858s. The other cases passed during the full machines attempt; a clean full rerun is not claimed. Native machines/HTTP race tests and vet passed.

The initial full invocation also caught a new test calling a nonexistent `Store.Restart`; that test was corrected to the existing `Store.Start` cold-restart API before actual machines execution. Failed logs and diagnostics are retained beside the passing focused log in [the evidence directory](evidence/m1-resource-envelope/).

The disposable local PostgreSQL container and its private credential configuration were removed. All seven pre-existing local containers were preserved. No local database credentials are retained in the evidence.

## Actual Linux validation

The first actual Linux invocation used the delivery shell's restrictive umask077. Its negative `unsafe-directory` fixture requested mode0755 via Mkdir, which that umask reduced to0700; the test consequently failed because it had created a safe directory. Product code remained unchanged. The same full hostruntime suite passed under ordinary umask022 in 28.600s. Full localhelper (6.915s), serviceinstall (1.099s) and resourcepolicy (1.009s) race suites passed on Linux during the first invocation and were cached in the rerun. Both attempt logs are retained.

Node, control plane and CLI were built from the delivered product source. The pinned guest binary was reused only after all 15 recorded guest dependency/module hashes and its exact binary digest matched the prior provenance. This is explicit reuse, not a new guest build.

## First live attempt and correction

Run `32af8bed5792` at harness `31c3bbe` passed fresh qualification, envelope equality, the policy pin, all three over-capacity refusals and omitted/null pin preservation. It failed at the immediate post-restart executable check: systemd's Type=simple restart can return before the process executes the node binary. Cleanup passed and all 697 delivered source hashes matched. The corrected harness `67cbd12` waits at most 45 seconds for the exact approved replacement executable/process, still requiring changed PID and start identity. Tests cover transient pre-exec states and permanent mismatch timeout. All 69 fixture tests pass after the correction. Product code and binaries are unchanged.

Parent containers and normalized firewall state matched. All previously running parent services remained running; one unrelated `claude-sustained-f3389c0b.service` appeared during the interval. It was not changed by this task. Exact equality of the complete service set is therefore not claimed for this attempt.

## Second live attempt

Run `64c0c4b10cdd` at `67cbd12` failed in 27.051104 seconds after the replacement-node/heartbeat checks, when a fresh helper generation observation returned a non-200 response. The initial adapter discarded the response classification, so whether this was shared-slot contention or an actual generation failure cannot be proved from that receipt. Cleanup passed; all 697 hashes matched and current parent containers, services and firewall state were equal. A harness correction will retry only the explicit `503 smoke busy` response and retain sanitized response classification for all other failures. Actual generation-unavailable responses will not be accepted or retried as normal success.

## Pending acceptance and limits

The lab harness will opt into the envelope in a fresh installation, verify current accepted evidence and the persisted policy pin, reject each capacity dimension above its helper ceiling, and check identical generation across an ordinary node restart. A bounded change to only the lab node's own leaf limit will test fresh helper observation refusal and historical deletion, with exact restoration in a finally path. This will not claim instantaneous CP invalidation from unreported host drift.

The envelope establishes observed compatibility and accounting, not exclusive host memory reservation, natural sizing, new CPU/disk enforcement or independently root-signed attestation. Fresh compressed-v2 remains disabled. Independent storage, full source-unavailable restore, import/mid-drain interruption and original M0–M7 gates remain open.
