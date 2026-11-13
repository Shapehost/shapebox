# Local paired offline snapshots — 13 November 2026

The local snapshot and restore slice passed actual run `80ec2c1870a1` at source `42dbda5` in 635.491263 seconds, with cleanup and 500 source hashes. Source checks and reviewed corrections are recorded below. **This qualifies the bounded local paired snapshot/fork trace, not complete M3/M4 or off-host durability.**

The prerequisite graceful shutdown increment merged in [PR #64](https://github.com/ccycv/agents-cloud/pull/64) as `fe6a849`. Its corrected run `b273ea63c04b` passed with cleanup, 468 matching source hashes, unforced exit-0 shutdown, paired ext4 clean-state evidence and cold-start readback. See the [graceful shutdown report](m2-graceful-guest-shutdown-2026-11-13.md), which retains the earlier failed attempt. Filesystem clean-state evidence does not establish application transaction consistency.

## Final actual acceptance

The [final receipt](evidence/m4-local-paired-snapshots/service-split-80ec2c1870a1.json) and [500 source hashes](evidence/m4-local-paired-snapshots/service-split-80ec2c1870a1-source-sha256.json) bind the passing run to `42dbda5`. It verified clean paired capture and exact replay; source divergence; deletion denial while a restore reference was active; fresh OS/SSH identity and instance metadata observed before guest-agent startup; captured old root/data bytes in the fork; preserved divergent source and peer; restored cold-start identity stability; snapshot charge retained after source deletion; deletion of all machines and the snapshot; and release of all reservations. All 50 authenticated exec receipts completed with exit code 0 and no timeout; source images remained unchanged. Snapshot durability remained `local_ready`; application consistency was explicitly false.

The source SSH fixture was sentinel material, not a running SSH server. The copied tenant observer established the identity seen before guest-agent startup; pinned PID1 bootstrap provides the architectural pre-init reset. This is not a measurement of every tenant service or a universal application-credential scrub.

The [final parent comparison](evidence/m4-local-paired-snapshots/service-split-80ec2c1870a1-parent-preservation.json) found identical current containers, services and firewall digest from 18:50:22.284678 to 19:01:46.417070 UTC. Older historical baseline differences are not treated as restored. Final affected host/helper race tests passed in 6.694/6.496 seconds, with vet and three rebuilt binaries, before this actual run.

## First actual attempt: capture timeout

Run [`service-split-91fb04d89214`](evidence/m4-local-paired-snapshots/service-split-91fb04d89214.json), source `beae4e3`, failed in 500.760553 seconds with `Snapshot did not become ready`. Cleanup was verified, and [500 source hashes](evidence/m4-local-paired-snapshots/service-split-91fb04d89214-source-sha256.json) were collected. The run established clean source shutdown with exit 0 and both filesystem proofs, with the peer preserved. It did **not** establish a ready snapshot, fork, identity-reset acceptance or restored data. Review confirmed an authority-digest mismatch: control-plane `snapshot.go` populated `QualifiedProfileSHA256` from the stopped owner profile (`3b1b316…`) rather than the qualification-lane profile (`27fa0161…`). The helper therefore rejected dispatch before the snapshot manager. The subsequent correction and regression are included in the final passing revision; this failed run is retained.

The current parent comparison from 18:22:22.400304 to 18:31:01.365601 UTC found identical containers, services and firewall digest. The [comparison receipt](evidence/m4-local-paired-snapshots/service-split-91fb04d89214-parent-preservation.json) retains both compared values. This is current-interval preservation, not restoration of older historical baselines.

## Second actual attempt: package download timeout

Run [`service-split-e2eb7eba7ed2`](evidence/m4-local-paired-snapshots/service-split-e2eb7eba7ed2.json), corrected source `6905cd1`, failed before capture after 221.504436 seconds. Exec 15 timed out downloading the roughly 15 MB noble/universe index at its 30-second bound; its result was completed with exit code -1. The preceding main-index update succeeded in approximately 12 seconds. Cleanup and 500 source hashes were verified. This attempt does not qualify the profile-digest correction at runtime.

The [parent comparison](evidence/m4-local-paired-snapshots/service-split-e2eb7eba7ed2-parent-preservation.json) found identical current containers, services and firewall digest. A fresh same-source fixture run was used for the bounded download failure; this is not automatic retry of an uncertain guest command. Both failed attempts remain evidence; the final acceptance above is separate.

## Third actual attempt: host qualification-lane mismatch

Run [`service-split-b61023837b55`](evidence/m4-local-paired-snapshots/service-split-b61023837b55.json) failed capture readiness after 533.697162 seconds, with cleanup and 500 source hashes verified. The corrected command carried the qualification-lane digest and passed helper authorization. Host snapshot validation then incorrectly compared that digest with the fleet base profile. These are distinct from the stopped owner's profile digest involved in the first failure.

The [live diagnostic](evidence/m4-local-paired-snapshots/service-split-b61023837b55-live-diagnostic.json) checked entries/history, stop digest, absent resources, lineage and sealed 2 GiB root/1 GiB data successfully in 1.411 seconds, isolating the profile comparison mismatch. It is not ready-snapshot or fork evidence. The host qualification-lane regression passed in 3.368 seconds with vet in the diagnostic copy; full affected host/helper tests and three binary builds subsequently passed before the final attempt.

The [third parent comparison](evidence/m4-local-paired-snapshots/service-split-b61023837b55-parent-preservation.json) found identical current containers, services and firewall digest. This failed attempt itself grants no snapshot-ready, restore or identity-reset runtime qualification.

## Implemented scope

Authenticated project APIs and CLI commands admit local snapshot create, list, inspect, delete and restore-as-new operations. Capture requires the exact stopped incarnation and paired clean filesystem evidence. A private immutable manifest binds the source command, qualified artifact tuple, profile and root/data lengths and digests. The pair is published only after the durable copy/seal sequence. Its state is `local_ready`, not off-host durable.

Snapshot reservations independently charge the logical root/data pair to project and node disk quotas. They survive source-machine deletion. Restore has a durable reference that prevents snapshot deletion while the target needs the source pair; it creates a distinct machine, assignment and writable disk owner on the same node and within the same project. Normal machine reservations remain separate from the snapshot charge.

The node worker persists operation intent and result before acknowledgement. Read-only historical receipt lookup can retrieve an existing exact result without fresh qualification; this does not authorize new dispatch. New work still requires current authority and the dedicated signed command. A partial clone or malformed immutable journal fails closed with its charge retained. This increment does not automatically repair every interrupted capture or restore.

Restore boots through a pinned initramfs before `/sbin/init`, with a host-bound restore identity. The bootstrap resets the documented OS machine ID, hostname, SSH host-key material and random seed, and writes instance metadata last. Later cold starts retain the same restore identity. Current platform authentication is host-owned; no nonexistent guest platform secret is claimed to be rotated. Application data and application credentials are copied within the project, not scrubbed. A tenant observer ordered before guest-agent startup will check the resulting identity; the bootstrap, rather than that editable observer, enforces the pre-init reset.

## Source validation received

| Check | Result |
| --- | --- |
| Snapshot PostgreSQL tests | Passed, 4.650 s |
| HTTP authorization tests | Passed, 1.806 s |
| Migration tests | Passed, 12.228 s |
| Node client tests | Passed, 11.671 s |
| Local helper tests | Passed, 6.498 s |
| Host runtime tests | Passed, 6.356 s |
| Execution grant tests | Passed, 1.080 s |
| Guest bootstrap tests | Passed, 1.236 s |
| User client tests | Passed, 4.768 s |
| CLI tests | Passed, 1.079 s |
| Final host runtime / helper / node / node command tests | Passed, 6.588 / 6.502 / 11.765 / 1.017 s |
| Full machines integration race suite, including historical lookup | Passed, 108.893 s |
| Vet and binary builds | Passed; five Linux binaries and Darwin ARM64 CLI |
| Python snapshot evidence tests | Seven passed in 0.001 s: two builder tests and five fixture tests; compilation and three invalid flag configurations passed |

An initial node test fixture supplied an empty helper socket and failed. The fixture was corrected before the listed passing run; this was not a demonstrated runtime failure. Full-suite output and exact command receipts will be retained in the [evidence directory](evidence/m4-local-paired-snapshots/). Formatted source was checked for semantic equivalence using gofmt equality. No runtime acceptance is inferred from source checks.

## Actual acceptance scope

The opt-in `--paired-snapshots --snapshot-initrd PATH` candidate harness preserves the initial two-running-guest and third-admission-denied checks. Its local disk budget then accommodates the independently charged 3 GiB snapshot and a third 6 GiB disk owner, while stopping the source before running the fork so at most two guests run together.

The passing trace checked clean paired capture and exact replay; divergence of the original source; deletion denial while a restore reference is held; new OS, SSH and instance identity observed before guest-agent startup; captured old root/data bytes in the fork; unchanged peer and divergent source; restored cold-start identity stability; snapshot charge retained after source deletion; and final normal deletion and release of both reservation types. The source SSH material is a sentinel fixture, not a running SSH server. No raw private key is logged.

The caller supplies the root-owned pinned initrd and build provenance. Qualification must include its exact digest. Two initrd builds were byte-identical: 6,464,000 bytes, SHA-256 `dc0a34d0d5284f19ce87ab289873226f74db51f5bb15389078fc89a24f3cfc80`, from bootstrap binary SHA-256 `69f1f16b83815921f09fa285465e976d62cd6fd98405c1d75be06de3a6299932`. This verifies those two initrd outputs, not a live boot or complete image reproducibility. The first initrd above is historical: review found that the bootstrap's umask `0077` masked intended public file modes. `writeAt` now applies the intended mode explicitly on the exclusive new inode before write/fsync/publication. A nonparallel regression checks machine-id `0444`, hostname `0644`, SSH private/public `0600`/`0644`, and instance metadata `0600`. The affected bootstrap race test passed in 1.293 s; vet and rebuilt five Linux binaries plus Darwin CLI passed.

The corrected initrd v2 supersedes that artifact: 6,469,632 bytes, SHA-256 `5b5909b540d4e3bd3f90747802c853ab1171a7e2639fba9fed855d327a7cb709`, from bootstrap SHA-256 `98ca7b8c3a1b5c4e1711e15fb1c32630bb13ae19643f5e2761ed7e6c0c5baa5b`. Two corrected v2 initrd builds were compared successfully, including the `archivev2-repeat` output.

Fresh Ubuntu candidates `NbNxKWsV` and `dZsVcQVy` built in 131.691 s and 85.256 s. Their root/data/guest bytes matched, and the guest matched the current binary. See [candidate artifact metadata](evidence/m4-local-paired-snapshots/candidate-artifacts.json). All three failed live receipts and their comparisons are retained above. The corrected successful acceptance run is recorded above.

## Remaining gates

Off-host object upload, checksum verification and manifest-last publication, independent-host restore, retention/GC policy, interrupted-operation repair, RAM/session snapshots, application consistency, broader Android qualification and the full original M0–M7 acceptance remain open. This local slice does not close those requirements.

## Capture correction under validation

The corrected control-plane command reads the qualified base profile from the exact current node generation before admission. Fresh authorization rechecks that binding; historical receipt completion still does not require fresh qualification. Regression fixtures now use distinct base and owner profiles and cover missing or changed qualification profiles. The same correction adds a node-wide lifetime admission bound of 512 snapshot identities, including deleted tombstones, under the node lock. Concurrent admissions from different projects cannot oversubscribe the final slot, and exact replay and authorization of the admitted final slot remain possible. Focused PostgreSQL snapshot race tests passed in 7.687 s; integration-tag vet and the control-plane rebuild passed. Another actual attempt remains required.

The qualification-lane correction passed the full host runtime and helper race suites in 6.694 s and 6.496 s, respectively. Vet passed and node-agent, vmctl and control-plane binaries rebuilt. The next actual run will use that corrected revision.

Latest source review covered exact commit `42dbda5f44889f64125d877f0116195ac42d872e` and found no blocking source issues in the admission and profile-binding corrections. This does not replace actual acceptance. Fourth run `service-split-80ec2c1870a1` is active against that revision.
