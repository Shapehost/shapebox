# Authenticated guest execution — actual acceptance verified, 13 November 2026

The public vertical slice adds project-authorized HTTP admission/results, durable node execution delivery and authenticated CLI commands over the previously verified helper foundation. Helper PR #44 merged `b737`; that actual helper proof is separate from this increment. Actual authenticated two-guest run `service-split-e2b185b72ca6` passed in 566.557494 seconds with verified cleanup and 331 matching tracked source hashes.

## Validation

Race suites passed: machines 54.012 s, migrations 9.721 s, nodeclient 6.938 s, userclient 4.578 s, cmd/node-agent 1.014 s, cmd/vmctl 1.048 s and HTTP 15.814 s. Final affected withdrawn-authorization checks passed in nodeclient 6.966 s and HTTP 15.794 s, with vet and builds passing. The additional HTTP permission regression passed in 1.687 s. Client input validation passed its userclient race suite in 4.685 s. The new CLI test initially failed because its temporary state directory lacked mode 0700; production checks were preserved and the fixture corrected. Final node crash-temporary and CLI validation tests passed in 7.735 s and 1.057 s, followed by vet, four Linux builds and Darwin arm64 CLI cross-build. The actual acceptance below binds the final runtime source independently of these focused checks.

## Contract and privacy

POST `/v1/projects/{project}/machines/{machine}/exec` admits an immutable request; GET `/v1/projects/{project}/machines/{machine}/exec/{exec_id}` retrieves its authorized status/result. Current management permission is required, including result disclosure and replay. Fresh execution authority binds the current incarnation and assignment. Cookie mutations require Origin and CSRF checks. Private argv, environment and output are excluded from generic event feeds.

The node persists command/attempt/result/acknowledgement state and uploads saved results before fresh helper or authority checks. Ambiguous execution remains UNKNOWN without automatic rerun. Authorization withdrawal must not indefinitely block later valid delivery. Completion history is distinct from authority to perform new execution.

Private retrieval expires exactly at command expiry plus 15 minutes. The control-plane purger runs every 30 seconds, processes at most 256 rows and has a five-second query deadline. This is bounded cleanup of active stored payload values; downtime/backlogs can delay deletion, and it is not a secure-erasure guarantee for storage/WAL/backups. The CLI reads private JSON only from redirected stdin and retains an opaque request key and input digest, never argv or output. Exact retry requires resupplying the same input.

## Actual acceptance

The actual run used two owned running guests through TLS and authenticated CLI processes and verified admission with `--wait=false`, result polling, exact retry with `--wait=true`, correct root/data markers, one side effect each, peer isolation, viewer/cross-project result and mutation denial, CSRF denial, and output/timeout bounds. The fixture explicitly does not inject lost responses; unit crash/retry tests and any future real transport injection must be credited separately. Root owns runtime execution and cleanup.

Delegated installation passed two separate full runs and merged in PR #46 (`8aa396e`). Earlier preparation included a scoped lab reboot required by an installed Ubuntu kernel update to kernel 6.8.0-149 and restoration of VM IPv4 forwarding. There were no manual root-cgroup controller writes in that preparation. This prerequisite work is not authenticated exec proof.

Full M3 and the original M0–M7 gates remain open, including files, PTY, desktop/private previews, independent-host and off-host storage qualification, snapshots and release hardening.

## Delegation integration

The public exec branch integrates the delegated runtime changes from merged PR #46. The merged source passed affected race suites: nodeclient 7.704 s, node-agent 1.013 s and localhelper 6.378 s, plus vet, four Linux builds and the Darwin CLI build. The actual public-exec fixture passed. Its outsider now owns a separate project, and CLI privacy assertions require exactly seven expected request records with the permitted metadata fields. The actual run verified these assertions, including the seven metadata-only request records.

The fresh parent interval 08:13:15Z–08:23:39Z preserved containers, running services and normalized firewall rules exactly. No parent application mutations were performed. [Source manifest and actual receipt](evidence/m3-authenticated-guest-exec/) retain the full evidence. The fixture explicitly records `lost_response_injection_verified: false`; real transport-loss injection is not claimed. Final code was reviewed at `ebbffd0bd4f550c69e2c90883d511ac52f3dfe60`; subsequent shared harness corrections were separately reviewed with delegated source `97d9a06`. Later merge/report changes do not alter product code.
