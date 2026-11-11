# Runtime reconciliation verification — 11 November 2026

Final source-bound run `service-split-eb9c81f5efd9` passed with verified cleanup and 205 matching VM/local hashes. Fresh race suites and vet passed; timings and retained earlier attempts are below. [PR #33](https://github.com/ccycv/agents-cloud/pull/33) merged `1ac16cb`, reviewed `6669943`. This verifies the scoped reconciliation increment, not the full project.

The control plane receives immutable keyed observations bound to operation and command hash, reporting both submitted and effective observed state with `applied` and `reservations_held`. Late running after stopped remains accepted history without revival. Current-running freshness requires a recent observation and heartbeat with valid generation/certificate; it is not physical attestation.

Create completion requires complete startup proof; clean failed startup records failure and terminal operation outcomes remain unchanged. State, operation and events commit atomically. Reservations remain held after stop.

The node durably replaces one bounded report/ACK file per operation, flushes pending reports before newer lookup, rate-limits running refresh and deduplicates terminal reports. Runtime commands report automatically. Opt-in `runtime_reconciliation` runs after heartbeat; `runtime-reconcile` provides an explicit path. Helper lookup distinguishes absence/uncertainty and safely reads historical operations alongside an active runtime.

Final acceptance must record tests, source/binary/harness hashes, actual current running→stopped reconciliation, exact retry, late-running no-revival, durable pending-report restart and held reservations. Preserve failure and revision boundaries. See [architecture](../architecture/runtime-reconciliation.md). Full M2 and original M0–M7 gates remain open.

## Resumption limitation — 11 November 2026

The integration owner observed a changed SSH host key for the lab access path and requested trusted verification from the user. Remote actions are suspended until the host identity is verified; host-key checking must not be disabled or the new key silently accepted. The missing prior temporary logs/process do not establish completion, failure, cleanup or current lab health.

Existing committed evidence for earlier increments remains historical evidence only. Before resuming runtime tests, verify target identity, inspect surviving owned runtime/journal resources and establish the actual final-run state or record it as unavailable. Recheck current parent/lab preservation independently; the 7 November observation is not a current health check. A new source-bound run may be necessary after safe reconciliation.

Independent local work can continue: review observation monotonicity and transaction rollback, durable report-file save/replay/temporary-file handling, historical-versus-current helper status, API authorization and migration consistency; run available local checks against the current diff and prepare the final validation matrix. These tasks cannot substitute for the pending actual runtime result. No production deployment or milestone closure is implied.

## Access and historical-result recovery — 11 November 2026

Trusted host verification restored strict SSH access after the user's check. The integration owner verified the existing VM UUID and found it shut off, with approximately 58 GiB available memory and 399 GB disk on the parent, then started that same VM. The guest service units were not found during the resumed inspection; no assumption of continuing prior services is made.

The recovered 7 November result `service-split-cfd36c1a2464` reports pass and verified cleanup. This resolves the earlier unknown historical run outcome, but it does not verify the current revision. Review subsequently found that ordering receipts by wall-clock timestamps could select the wrong authoritative state. The fix introduces `applied_revision` and a unique index, reads authoritative machine `ObservedRevision`, and adds inverted-timestamp regression coverage.

A fresh 11 November full race-test and live validation run is underway. Its final outcome is pending. The recovered historical pass must remain separate from this later ordering fix and fresh evidence. Temporary process/log identifiers are operational monitoring aids, not final verification artifacts.

## Fresh tests and reboot prerequisites — 11 November 2026

Fresh race suites passed: machines 27.346 s, migrations 15.356 s, nodeclient 4.493 s, localhelper 6.284 s, hostruntime 3.210 s, HTTP 3.950 s, operations 6.549 s and command package 1.012 s. Vet passed. These results validate the tested source but do not replace actual runtime acceptance.

Two fresh live attempts failed and their evidence is retained:

| Attempt | Outcome | Reboot prerequisite and action |
| --- | --- | --- |
| `service-split-64587293342c` | Setup failed; cleanup verified | Root cgroup CPU delegation was absent after VM boot. Restored `+cpu +memory +pids` delegation inside the isolated VM. |
| `service-split-f92c962e30f9` | Qualification failed, guest not ready; cleanup verified | IPv4 forwarding was 0 after VM boot. Restored the lab's required forwarding value 1 inside the isolated VM. |

Both restorations were confined to the existing isolated VM; no parent configuration was changed. They are explicit lab reboot prerequisites, not proof that the product installer persists or repairs them automatically. A third live attempt is underway; final source-bound runtime acceptance remains awaited. Do not collapse failed setup/qualification attempts into the eventual result or infer success from passing race tests.

## Final acceptance and current parent baseline comparison

Final `service-split-eb9c81f5efd9` passed with cleanup and all 205 source hashes matching between VM and local checkout. This supersedes the pending third-attempt status above; earlier failed attempts and the recovered historical result remain separate evidence. Fresh race/vet results above apply to the final tested source. Review and merge completed in PR #33.

The read-only parent comparison at `2026-11-11T07:44:44Z` differs from the 6 November baseline: only five of eight baseline containers are currently running, with Redis, PostgreSQL for Askio capacity and the Allv Magic database entries missing as enumerated in the evidence. Only 52 of 55 baseline services are running; `allv-physical-vnc`, `fwupd` and the user-1000 service are missing. Firewall rules also differ from that historical baseline.

Therefore this report does **not** claim preservation of the historical parent baseline or attribute the drift to a cause. The integration owner's actions for this increment were starting the verified existing VM with virsh and performing guest-scoped mutations; no parent application or firewall writes were performed. The observed drift is retained candidly and is not repaired or hidden by this work.

Machine lifecycle and reconciliation remain bounded by the current fixed profile and held reservations. Delete/release, broader networking/resource profiles, independent-host qualification and full M0–M7 acceptance remain open.
