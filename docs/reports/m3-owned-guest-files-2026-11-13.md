# Owned guest-file transport — 13 November 2026

The shared file foundation is merged in PR #50 (`92d46a4`). The current branch, `codex/owned-guest-file-transport`, connects that foundation to a typed guest wire operation and the owned runtime/helper boundary. Source and fixture are frozen before actual jailed-guest acceptance. No public file API, CLI or complete M3 acceptance is claimed.

## Implemented scope

The dedicated signed file grant binds the canonical file command. The helper independently checks the live start operation ID, start command hash and helper generation. Project, machine, assignment and scalar generation fields are bound by that signed command hash and attested by the trusted issuer; the host manager stores the start digest rather than the full start payload, so it does not independently compare those fields against stored start-command fields. Historical grant encoding remains unchanged. The helper exposes a typed file operation without caller-selected host paths. The runtime resolves the existing owned guest, requires `file-v1`, and shares the activity fence with exec so stop/delete/shutdown cannot silently replace its target. File put/get remain limited to a single regular file of at most 32 KiB under `/data/workspace`; put is create-only.

Host and guest journals record intent before mutation or dispatch and cache results before acknowledging them. Missing results remain UNKNOWN without automatic redispatch. Download bytes expire for retrieval 15 minutes after command expiry; permanent payload-free identities prevent reuse. Physical removal occurs on access or periodic sweeps of running components; offline components can retain bytes until resumed access. Host journals are bounded to 1,024 identities; guest journals to 4,096.

Review found that partial result JSON could block privacy cleanup indefinitely. Expiry now uses validated durable intent and a valid durable expiry marker before unlinking the exact private result inode, without requiring result JSON to decode. An interrupted malformed expiry marker can be repaired only after validating the matching expired intent and private inode. Foreign or incorrectly bound objects fail closed. Regression coverage includes partial result plus partial marker recovery and no redispatch.

Cancellation is checked between journal operations. Host periodic file sweeps use a bounded context; guest periodic sweep deadlines do not permanently terminate future sweeps. The guest's shared file-operation gate serializes file handling and sweeping. Regular-file reads and fsync cannot be forcibly canceled in kernel, so these contexts do not guarantee a hard wall-clock filesystem deadline; transport ambiguity remains UNKNOWN. Guest-root attackers are outside the guest journal trust boundary.

## Validation

The root integrator reported Linux race checks passing: execution grants 1.035 seconds, shared file contract 1.019 seconds, guest protocol 4.013 seconds, host runtime 5.468 seconds and local helper 6.420 seconds. Vet, four Linux binary builds and the Darwin CLI build passed. These are source-level checks; the actual jailed-guest fixture is pending.

The current live fixture targets binary put/get, exact replay, create conflicts, peer isolation, dedicated-grant negatives, stale-incarnation rejection through a changed start binding, cold-restart persistence and verified cleanup with source-bound evidence. Live crash and lost-response injection remain separate open qualification: the fixture explicitly reports `lost_reply_crash_verified_live=false`. Current fault handling is covered by unit tests, not claimed as a live fault experiment. The next vertical slice adds project-authorized control-plane storage/delivery and HTTP/CLI access. Larger streaming, PTYs, desktop access and all broader M0–M7 exit gates remain open.

The fixture does not claim rejection of a newly signed command solely because a scalar generation field differs; that would require an independent stored identity comparison which this helper slice does not implement.
