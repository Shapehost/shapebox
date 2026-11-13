# Authenticated guest files — 13 November 2026

The helper transport is merged in PR #51 as `e9e1a1e31953b7b5aaca9d2d9b4ccceb2877e87e`. This increment, branch `codex/authenticated-guest-files`, adds project-authorized control-plane admission/results, durable node delivery and authenticated CLI access. Source-level validation passed; actual Ubuntu guest acceptance is pending. The root integrator is rebuilding the image with the current file-capable agent before qualification and the opt-in fixture.

## Scope and boundaries

A single put/get command handles at most 32 KiB under guest `/data/workspace`, with one flat basename. Put is create-only. Project management permission is required for both reading and writing guest files, including admission replay and result retrieval. Delivery and authorization recheck requester permission, current node authority and exact current incarnation. Historical exact completion can be acknowledged after the incarnation stops, without granting new execution.

Private command/result payloads use a dedicated database table and private node journal, never generic operation events. Retrieval expires exactly 15 minutes after command expiry. Database access suppresses expired payloads; bounded background purging removes stored private columns. Node/helper/guest payload cleanup depends on running sweeps or subsequent access; offline components may retain bytes until resumed. Permanent payload-free request and completion identities prevent automatic re-execution. Started-but-uncertain node work becomes UNKNOWN; pending completion is flushed before new work. These semantics do not claim successful live crash injection.

Exec and files share pending admission limits of 64 per project, two per node and one per current incarnation under shared transaction locks. Each operation family retains a separate 1,024-record permanent project quota. The helper independently serializes actual exec/file activity. Limits do not imply simultaneous execution capacity.

CLI upload uses bounded regular-file reads. Named retry state stores only identity and an input digest, requiring identical bytes on retry. Download validates size/digest and creates a new private file without overwriting or following symlinks; file and parent directory are synced. CLI output contains metadata, never file bytes or base64. Failed output writes preserve the newly created partial file and report failure; the operator must inspect it and select a new destination for retry. Concurrent guest or local file changes are not an application-consistent filesystem snapshot. Kernel file I/O and fsync do not have a hard cancellation guarantee.

## Validation

Initial real-PostgreSQL/race suites passed: machines 66.327 seconds, migrations 10.181 seconds, HTTP 16.108 seconds, node client 9.338 seconds, user client 4.618 seconds, CLI 1.070 seconds and node-agent command 1.015 seconds. After the node ordering fix, the affected node suite passed again in 9.059 seconds. Vet, four Linux builds and the Darwin CLI build passed. Formatted source is frozen for actual acceptance.

The opt-in Ubuntu fixture is prepared but has not completed actual acceptance. Required evidence includes authenticated CLI binary put/get across two guests, replay/conflicts, authorization negatives, guest isolation, cold-restart persistence and cleanup with exact source hashes. Live crash/lost-response injection must be reported separately if not exercised. No complete M3, streaming, PTY, desktop or full M0–M7 closure is claimed.
