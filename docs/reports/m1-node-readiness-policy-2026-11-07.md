# Approved artifacts and scoped Linux readiness

Installed-service run `service-split-9346a9e7b64e` passed in the isolated Ubuntu lab with verified cleanup. A current qualified node became `Ready` only after administrator approval of its exact artifact set in its pool. A restarted node agent accepted the Ready heartbeat, and revoking approval immediately returned inventory to `Validating` while the smoke evidence remained current. This is Linux microVM qualification, not capacity reservation, scheduler admission, Android qualification or full M0/M1 completion.

## Contract

The helper generation now includes architecture and SHA-256 values for the helper executable, Firecracker, jailer, kernel, root image and data image. Generation equality compares canonical content hashes, including when equivalent artifact values are allocated separately. Artifact drift during a run cannot produce successful qualification. Historical receipts remain readable; new qualification requires the complete artifact manifest.

Administrators use browser-session authenticated APIs with the existing same-origin and CSRF checks:

- `POST /v1/node-artifact-policies` with `pool`, canonical 32-character lowercase hexadecimal `key`, and `artifacts` containing `architecture:amd64`, `helper`, `firecracker`, `jailer`, `kernel`, `rootfs`, `data_disk` (each digest exactly 64 lowercase hexadecimal characters).
- `GET /v1/node-artifact-policies` lists policy metadata and approved manifests, bounded to 1000 records; exceeding the bound returns unavailable rather than a partial list.
- `POST /v1/node-artifact-policies/{id}/revoke` with `{}` revokes idempotently.

Approval records retain the issuing administrator, request key, manifest/hash and timestamps. Exact request replay returns the original record, including revocation; it never reactivates approval. Changed input with the same key conflicts. A different key cannot duplicate an active identical pool/manifest. Transaction locks serialize key and pool decisions; current database administrator status is checked for every action. Machine credentials cannot approve artifacts. Operator approval is a trust decision about these hashes; it is not signed provenance or hardware attestation. The node interface displays the scope; a policy-management UI and pagination remain future work.

Migration 7 adds policy records and one shared effective-inventory view. Administrative node state remains separate. `Ready` requires an active exact pool/manifest approval plus current accepted qualification: fresh heartbeat (two minutes), unexpired node certificate and qualification (15 minutes), matching node/epoch/generation, preflight binding and complete storage evidence. Revocation, expiry or changed generation removes readiness at read time without waiting for a sweeper. `readiness_scope` is `linux_microvm` only while Ready. Historical smoke receipt `ready:false` is unchanged; an accepted receipt alone cannot authorize readiness.

This read is not a placement lock. Future scheduler admission must recheck current eligibility and reserve resources transactionally. Crash recovery, qualification retention, signed packaging and runtime reconciliation remain open.

## Validation and retained evidence

Go 1.27.3 and real PostgreSQL in `agents-cloud-m0-01`:

```sh
go test -p 2 -race -tags=integration -count=1 ./internal/hostruntime ./internal/installer ./internal/localhelper ./internal/nodeclient ./internal/enrollment ./internal/httpapi ./migrations
go vet -tags=integration ./internal/enrollment ./internal/httpapi ./migrations ./internal/hostruntime ./internal/nodeclient
python3 scripts/lab/service_split_smoke.py --runtime-smoke --restricted-network --auto-qualification --readiness-policy
node --test internal/httpapi/assets_test.mjs
```

Focused suites passed. After adding HTTP authorization and migration-upgrade regressions, the final affected HTTP/migration suites passed in 2.962/5.183 seconds; final vet passed. All six UI tests passed, including Linux-scoped Ready wording. Tests cover wrong-pool and changed-artifact approval, concurrent exact replay/conflicts, demoted-administrator rejection, policy/node revocation, certificate/qualification/heartbeat expiry, generation drift, historical receipts, and migration 6→7 preserving existing node/certificate/qualification rows without inventing approval.

The [final live receipt](evidence/m1-node-readiness-policy/service-split-9346a9e7b64e.json) records actual challenged jailed boot, restricted network and storage checks, automatic qualification persistence, approval/replay, Ready heartbeat, immediate demotion and cleanup. [151 source/module/SQL/harness hashes](evidence/m1-node-readiness-policy/tested-source-sha256.json) match the tested VM source.

The [first live attempt](evidence/m1-node-readiness-policy/service-split-b43b99ab0790.json) is retained as failed with cleanup verified: the harness expected session denial 401, but its missing Origin was denied earlier with 403. The corrected probes supply valid Origin and separately test missing session and missing CSRF. An intermediate HTTP test likewise used an invalid approval payload and saw validation 400 before authorization; it was corrected to use a valid payload and now verifies viewer rejection 403. These harness failures were not application approval bypasses.

## Preservation and remaining gates

All runtime mutations stayed in the isolated VM. The [read-only parent observation](evidence/m1-node-readiness-policy/parent-observation.json) preserves all eight container ID/name pairs and normalized firewall rules. 54/55 baseline services remain running; the previously observed cleanly stopped `rtkit-daemon.service` discrepancy persists, with cause unknown. No parent service was modified or restarted.

The original independent-host/off-host-store gate, Android full-VM cycles, active-I/O and crash matrices remain open, as do remaining M1 delivery and M2–M7 product milestones. The next independent implementation work is explicit qualification recovery/retention and fenced runtime reconciliation, then transactional readiness/capacity admission.
