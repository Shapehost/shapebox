# Dispatched publication cancellation and drainage

Status: source checks passed; live isolated-lab acceptance pending. Full M4 and off-host durability remain open.

Dispatched cancellation now persists an idempotent `canceling` request before denying fresh source grants. Cancellation and verification serialize on the publication lock: the first committed decision wins. A verified result cannot subsequently be canceled; a canceled operation cannot accept a late verified result. Never-dispatched cancellation retains its immediate-release behavior.

The node observes cancellation independently of the upload mutex, cancels active helper/backend work and joins those calls before persisting/reporting drainage. Immutable cancellation receipts are appended without rewriting any previously saved result. Startup discovers cancellation before backend admission, including lost-journal and before-Begin cases. Historical drainage/release needs exact node authentication and command identity, but no backend credentials or new read grant.

Drain acknowledgment cancels the publication operation while retaining all holds. Only the exact helper released receipt permits source/staging release and completion of the cancellation operation. The terminal state is `canceled_dispatched`, with remote quota charged and `remote_cleanup_required=true`: a canceled HTTP call cannot prove the remote server accepted no writes. Product remote GC remains unimplemented.

The helper handles cancellation before Begin with one atomic terminal tombstone. It creates no preparing state or source reference, and delayed Begin/read requests cannot reopen it after restart. Existing active-reader drainage and conflict checks remain intact. Schema 23 preserves earlier publication and operation history.

## Source checks

- Helper export race tests passed in 10.649 seconds.
- First CP run failed because a new test queried nonexistent `outbox_events.revision`; corrected to `operation_revision`. This failed test is not acceptance evidence.
- Corrected CP publication race/integration tests passed in 26.199 seconds; migration tests passed in 4.088 seconds.
- Full node-client race suite passed in 15.394 seconds; HTTP tests in 1.036 seconds.
- Cleanup-command race tests passed in 1.029 seconds, observer tests in 1.028 seconds; vet and Linux builds passed.
- 20 Python publication/paired fixture tests and compilation passed; invalid cancellation-only arguments fail before host actions.
- 560 source/module/harness files matched the VM before runtime acceptance. Guest-agent bytes remain `d6f4b1735d1d56fcf7bcbf7f27933ad42cf3ce0e2384e23e4cee65e72a5a974e`, matching the existing candidate.

## Live qualifier

The opt-in `--publication-cancellation` fixture observes an exact uploaded chunk with absent manifest, freezes only the exact owned node process and observes again. It requests cancellation through the authenticated project API and verifies replay, retained holds and snapshot deletion conflict while the node is suspended. It resumes the same process, waits for canceled/drained/helper-release completion, verifies remote charge retention and unchanged node/helper/gateway identities, then derives exact cleanup keys by fully hashing the sealed source pair.

After local snapshot deletion, a separate fixed-VM root-only command deletes only the known manifest/chunk keys and verifies absence. It never lists a bucket. Only explicit disposable-fixture cleanup releases its remote charge. This path claims neither remote reconstruction nor boot; canceled partial uploads are not verified backups. The full integrity checks remain enabled.

Independent storage, source-unavailable second-host restore, retention/GC, compression, generation-validation performance and full M0–M7 remain open.
