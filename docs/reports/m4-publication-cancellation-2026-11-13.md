# Dispatched publication cancellation and drainage

Actual run `service-split-7aa0a1af0fc3` passed in **621.365881 seconds**, including cleanup, at source `90e887cea7e8393eee5cee23a884bdf17f9adf19`. All **560 source files** matched before and after execution. Full M4 and off-host durability remain open.

Dispatched cancellation now persists an idempotent `canceling` request before denying fresh source grants. Cancellation and verification serialize on the publication lock: the first committed decision wins. A verified result cannot subsequently be canceled; a canceled operation cannot accept a late verified result. Never-dispatched cancellation retains its immediate-release behavior.

The node observes cancellation independently of the upload mutex, cancels active helper/backend work and joins those calls before persisting/reporting drainage. Immutable cancellation receipts are appended without rewriting any previously saved result. Startup discovers cancellation before backend admission, including lost-journal and before-Begin cases. Historical drainage/release needs exact node authentication and command identity, but no backend credentials or new read grant.

Drain acknowledgment cancels the publication operation while retaining all holds. Only the exact helper released receipt permits source/staging release and completion of the cancellation operation. The terminal state is `canceled_dispatched`, with remote quota charged and `remote_cleanup_required=true`: a canceled HTTP call cannot prove the remote server accepted no writes. Product remote GC remains unimplemented.

The helper handles cancellation before Begin with one atomic terminal tombstone. It creates no preparing state or source reference, and delayed Begin/read requests cannot reopen it after restart. Existing active-reader drainage and conflict checks remain intact. Schema 23 preserves earlier publication and operation history.

## Source checks

- Helper export race tests passed in 10.649 seconds.
- First CP run failed because a new test queried nonexistent `outbox_events.revision`; corrected to `operation_revision`. This failed test is not acceptance evidence.
- Corrected CP publication race/integration tests passed in 26.199 seconds; migration tests passed in 4.088 seconds.
- Full node-client race suite passed in 15.394 seconds; HTTP tests in 1.036 seconds.
- Cleanup-command race tests passed in 1.029 seconds, observer tests in 1.028 seconds; vet, Linux builds and Darwin ARM64 vmctl cross-build passed.
- 20 Python publication/paired fixture tests and compilation passed; invalid cancellation-only arguments fail before host actions.
- 560 source/module/harness files matched the VM before runtime acceptance. Guest-agent bytes remain `d6f4b1735d1d56fcf7bcbf7f27933ad42cf3ce0e2384e23e4cee65e72a5a974e`, matching the existing candidate.

## Live qualifier

The opt-in `--publication-cancellation` fixture observes an exact uploaded chunk with absent manifest, freezes only the exact owned node process and observes again. It requests cancellation through the authenticated project API and verifies replay, retained holds and snapshot deletion conflict while the node is suspended. It resumes the same process, waits for canceled/drained/helper-release completion, verifies remote charge retention and unchanged node/helper/gateway identities, then derives exact cleanup keys by fully hashing the sealed source pair.

After local snapshot deletion, a separate fixed-VM root-only command deletes only the known manifest/chunk keys and verifies absence. It never lists a bucket. Only explicit disposable-fixture cleanup releases its remote charge. This path claims neither remote reconstruction nor boot; canceled partial uploads are not verified backups. The full integrity checks remain enabled.

Independent storage, source-unavailable second-host restore, retention/GC, compression, generation-validation performance and full M0–M7 remain open.

## Actual acceptance and review

[Final receipt](evidence/m4-publication-cancellation/service-split-7aa0a1af0fc3.json), [node journal](evidence/m4-publication-cancellation/publication-journal.json), [source checks](evidence/m4-publication-cancellation/source-validation.json), [post-run comparison](evidence/m4-publication-cancellation/source-comparison-after-live.json).

Publication `6f5e4b56fe33e37387afc16a0dd0a7d6` retained command SHA `ee11dc21b0dfac302996c70eee27a5f51304ba1fb18faa06dc52fc6208a5153a`. Both initial and suspended-node observations verified one uploaded 8 MiB chunk with no manifest. Cancellation `5a0900be2dfd0b524b8f906e1dcb1a5d` was requested at `2026-11-13T21:55:09.129094Z`, drained at `21:55:09.242960Z`, and released at `21:55:09.277572Z`. These timestamps describe this one controlled boundary, not a general cancellation-latency guarantee.

The suspended-state check proved deletion fencing and retained source/staging/remote holds. After resuming the same process, exact drain and helper-release receipts freed local source/staging while the 3072 MiB remote charge remained held. Node, helper and gateway identities/configuration were preserved across cancellation. Full hashing of the sealed pair derived 40 possible chunk keys. After normal local snapshot deletion, cleanup checked those 40 keys plus the manifest, removed the **one object actually present**, and verified all **41 keys absent**. Only then did fixture-only SQL release its remote charge. This is explicit test disposal; the product has no remote GC path, and the durable cancellation record still states cleanup was required. The receipt explicitly has `remote_reconstruction_verified=false`.

The paired local restore/cold-start, identity reset, peer preservation, machine/snapshot deletion, local reservations and installation cleanup checks also passed. The reused clean-stop subobject is not a new standalone graceful-shutdown qualification.

[Parent preservation](evidence/m4-publication-cancellation/parent-preservation.json) confirms equal current containers, running services and normalized firewall digest. Earlier historical-baseline differences remain recorded and are not claimed repaired. No live attempt failed in this increment; the earlier test-query failure remains recorded above. Root and coordinator reviewed exact implementation `90e887cea7e8393eee5cee23a884bdf17f9adf19` with no blocking findings.

Next: publication-backed restore through the managed machine API/CLI, using a target-side import contract that does not depend on the source node or local source pair. Local product acceptance precedes the separate independent-host qualification. Remote retention/GC, compression, performance and full milestone gates remain open.
