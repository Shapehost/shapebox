# Fresh publication service credentials — 14 November 2026

The optional service installer publication configuration supplies protected local storage inputs before node startup. Generated node configuration uses the fixed systemd credential backend, and the backend uses the matching fixed credential file. Plans bind destination metadata and credential paths without secret contents or hashes. Completed replay checks owned file identity and permissions; it cannot detect an administrator rewriting secret contents in place. See the [installation procedure](../runtime-installation.md#optional-publication-credentials).

## Source and validation

Implementation `3231958` passed actual Linux root race tests for servicecredentials (2.020s), publicationconfig (1.030s), nodeclient (22.884s), and serviceinstall (1.064s), plus vet and builds. The isolated child-mount positive credential test and protected-input installer test executed successfully without skips. Thirty-five Python fixture tests passed, including private pre-install preparation, unsafe input rejection and secret-free identity evidence.

Correction `b6ecf23` passed Linux installer publication race regressions (1.039s), vet and a rebuilt vmctl. It compares the three serialized destination identity fields instead of including the process-local `Enabled` field, which is intentionally omitted from JSON. Regressions cover full plan round trip, unchanged plan digest, tampered identity rejection and protected input loading after serialization. Review of exact `b6ecf2339912ff090baa2b4d62d0237d71f952d8` found no blockers.

For the second attempt, node and control-plane binaries were built from `3231958`; the corrected installer CLI was built from `b6ecf23`. The correction affects installer input validation, not node serving behavior. The pinned guest binary is reused only after comparing all previously recorded guest compilation dependencies and module inputs against the current source. This preserves the existing candidate image pin; it is not a fresh guest build claim. The delivered source inventory contains 679 files and matches before the corrected run.

## Retained first attempt

Run `service-split-9649a7926640` failed before service startup in 5.819951 seconds with `publication destination identity mismatch`. Plan creation succeeded, but applying its serialized representation lost the nonserialized `Enabled` value. Cleanup passed. This result remains separate from any corrected acceptance.

## Live acceptance

Run `service-split-f8a47cbb2a4b` completed the Linux product, paired snapshot/restore, publication, post-local-deletion reconstruction and 41-object cleanup checks in 1168.639898 seconds, but **failed overall** at the final original-PID assertion. The paired fixture deliberately stops/starts the node for admission fencing; comparing its final PID to the initial PID was incorrect. Fixture cleanup and VM network preservation passed; all 679 delivered hashes remained unchanged. This is not a passed end-to-end run.

Harness correction `b87c949` observes the current positive PID immediately before completed-plan replay in paired mode, then verifies replay preserves that PID. Normal and pressure-only modes retain their stronger original/replacement PID checks. It explicitly records deliberate admission pauses and does not claim uninterrupted earlier process continuity. Thirty-seven Python fixture tests passed and source review found no blockers. Fresh run `service-split-e8938537b9ec` **passed** at `b87c949` in **1169.737730 seconds**, with 47 guest commands and cleanup verified. Node, control plane, vmctl and verification binaries were rebuilt from this source. Thirty-seven fixture tests passed on Linux, and all 679 delivered source hashes matched before and after.

The credential pair was installed before startup. Generated node/helper/backend configuration and units remained unchanged. Credential file identity and root0600 protections were preserved without recording its content or hash. Paired admission tests intentionally restarted the node; completed-plan replay preserved the final PID24713 (initial PID23468). The explicit 256 MiB node limit and zero-swap policy remained in force. This is immediate replay preservation, not an uninterrupted-PID claim.

Two concurrent Linux guests, paired local snapshot/restore, fresh restored identity and cold restart, source divergence preservation, lifecycle deletion and reservation release passed. Publication `88df2bfbe16935a1e7ed95976b592fbd` reached release. After local source-pair deletion, the verifier reconstructed the 3 GiB logical root/data pair, checked full disk hashes, deleted 41 exact fixture objects and removed scratch files. This remote reconstruction did not boot those reconstructed disks; the separate local restore did boot.

Current parent containers, running services and normalized firewall state were identical between immediate observations at 04:58:16Z and 05:18:04Z. VM network state was preserved. Disposable node/helper units and installation state were removed; PostgreSQL and local object storage remained active, and DATA remained root0700. No existing application or provider resource was changed.

## Remaining gates

This is same-VM local test storage. It does not qualify independent storage, off-host recovery, credential rotation, installer upgrades, natural-workload OOM behavior or compressed-v2 publication. Publication OOM resume/cancel/drain and generation-bound host capacity remain separate gates. Full M0–M7 remains open.

Evidence is retained in [the evidence directory](evidence/m1-publication-service-credentials/).
