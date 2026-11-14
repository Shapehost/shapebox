# Fresh runtime installation — 14 November 2026

Source `903e1091c4ea195a69796de2b6d6ae739fbb0eb4` adds reserved enrollment identities and binds runtime trust before fresh service installation. This removes the enrollment-order dependency that previously required lab-only edits to generated helper/node configuration. The [installation guide](../runtime-installation.md) documents the procedure and separates it from upgrades, signing-key provisioning and readiness.

New tickets reserve a random node ID; no node, certificate or readiness exists until redemption. Legacy migrated tickets retain null reservations and their original redemption path. The node checks `expected_node_id` against the issued identity before persisting it and rejects retargeting existing state. Runtime trust must match the explicit expected identity during plan creation and input validation.

## Validation

At `903e109`, actual isolated Linux root race tests passed for `internal/nodeclient` (22.822 seconds) and `internal/serviceinstall` (1.052 seconds), followed by vet and Linux builds. Native focused node identity/rotation tests passed (1.648 seconds) and installer checks passed (1.208 seconds). Ten Python fixture tests passed, including preinstalled runtime contract rejection and prior memory/generation capture regressions. Source review of this exact commit found no blockers.

A disposable local PostgreSQL16 fixture ran all enrollment and migration integration tests, plus the affected TLS enrollment/revocation HTTP test, using `-race -p 1 -tags integration -count=1`. Enrollment passed in 11.851 seconds, migrations in 6.508 seconds and HTTP in 1.837 seconds. Coverage includes concurrent ticket issue/redemption, stable same-CSR replay, changed-CSR rejection, expiry, revocation, identity collision rollback, and migration of seeded pending and consumed legacy tickets while preserving the v26 checksum. The first root invocation omitted the integration build tag and ran no integration tests; only the later tagged results count as database acceptance. The private fixture, credentials file and test schemas were removed; seven existing local containers were unchanged.

The source manifest contains 664 files. Delivered source matched before the live run. Node binary SHA256 is `5cc9e68a2ce18dd9a93b11b2bdf6c0f38470e440f66ecf384750c67d1c423683`.

## Retained setup failure and guest provenance

Initial live setup `service-split-8ed7b70f78a1` stopped before service installation because the guest-agent build differed from the pinned image binary. Cleanup and runtime network preservation passed. The initial build used CGO enabled and a new absolute source path, while the pinned image uses a static build from the historical source path. A static build in the new path still differed.

All local guest compilation dependencies and module inputs were compared against the new source, then rebuilt with Go1.27.3, CGO disabled and the original absolute source path. This reproduced `d6f4b1735d1d56fcf7bcbf7f27933ad42cf3ce0e2384e23e4cee65e72a5a974e` exactly, matching the pinned image. No digest assertion or image consistency check was weakened. The detailed dependency hashes and build attribution are retained separately; the first dynamically built guest is not the tested guest artifact.

## Remaining gates

The experimental node limit is 256 MiB, zero swap; runtime capacity is 3072 MiB plus a 1536 MiB qualification reserve within an explicit 6 GiB runtime budget. These are lab parameters, not production sizing. Host/helper reserves remain accounting allowances. Fresh installation does not implement an upgrade, identity import, interrupted-install recovery or rollback workflow.

OOM recovery, effective ancestor capacity, helper memory enforcement, generation-bound CP capacity checks, managed compressed-v2 qualification, independent-host/storage recovery and full M0–M7 remain open. Current qualification evidence follows the existing trusted-node model; it is not a separate cryptographic attestation from a root helper against a compromised node process.

Raw evidence is in [the evidence directory](evidence/m1-fresh-runtime-install/). The corrected live run passed as recorded below.

## Live runtime acceptance

Corrected run `service-split-023fd5ff601e` passed in **342.886353 seconds**, with 28 guest commands, on the authorized isolated VM. The reserved identity `0f93ab5455183a65ab917110d99eebfb` was used for enrollment and the installer-pinned runtime trust. Qualification ran through the installed helper; the fresh path did not rewrite generated helper/node configuration or import a pre-enrolled private identity.

Two real restricted-network Linux guests started through jailer. Package execution, root/data markers, first-guest cold restart from generation1 to2 with a changed boot ID, package/data persistence, peer preservation and running deletion of both guests passed. Reservations were released and source images remained unchanged. Final completed-plan replay verified the memory policy and preserved node PID16358. Generated node/helper/trust/preflight/profile files and service units retained their hashes throughout the runtime trace. The fixture reports `compressed_v2_qualified=false`.

All 664 delivered source hashes matched before and after. Fixture cleanup and VM network preservation passed. Current parent containers, running services and normalized firewall hash were unchanged between immediate before/after observations. The disposable node/helper units and installation state were removed; PostgreSQL and local object storage remained active, and DATA remained root0700. The run made no parent application, provider resource, reboot or off-host storage changes.

This proves the bounded fresh-install/runtime path under an explicit process limit. It does not prove OOM recovery, workload sizing, complete clean-host delivery, upgrades or full milestone readiness. The next acceptance is attributed memory-pressure/recovery behavior, followed by generation-bound host budget and CP capacity checks.
