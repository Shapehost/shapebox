# Managed checkpoint ownership and integration plan

## Current managed integration boundary

Manager-level real RAM continuation passed at `dcfa6131` in 47.47s; see the [runtime report](reports/m5-managed-checkpoint-2026-11-14.md). This connects the runtime library to Firecracker, but does not qualify CP dispatch, signed helper routes, CLI, fleet accounting or full managed lifecycle. Final verification matched all 771 source files, confirmed source/successor runtime absence and unchanged current parent state; checkpoint artifacts remain retained.

## Historical ownership foundation boundary

Work began from `80693c5`. The current increment implements an `internal/checkpoint` foundation: a full checkpoint manifest, durable storage of memory, device state, root disk and data disk, and a single-use ownership journal. Product source `4873b3a` passed native combined race checks in 4.011s and vet. Process tests use synthetic artifacts and real SIGKILL at durable-claim and partial-stage boundaries; they do not run a VMM. Final source `010d006e5e90443ee76c7d0338f250b336941dbd` passed actual Linux/amd64 Go 1.27.3 race tests on XFS in 4.309s and vet; all 13 delivered source hashes matched before and after. See the [validation report](reports/m5-checkpoint-ownership-2026-11-14.md). It does not enable managed suspend/resume, connect the helper to Firecracker, prove guest continuation, or qualify remote durability.

The next vertical increment must connect this foundation to CP admission, node delivery, signed helper operations and explicit CLI suspend/resume. Its acceptance must demonstrate real RAM continuity; an offline disk snapshot followed by cold boot is insufficient. Existing snapshot and restart wire formats and hashes remain unchanged.

## Implemented foundation API

`Manifest` contains `Source`, `Compatibility`, `Resources` and `Artifacts` (Root, Data, Memory, State). `Source` binds source and suspend command hashes, machine/assignment/node generations, disk owner, profiles, boot ID and artifact/binary digests. Compatibility includes exact host ID and host boot ID: this foundation therefore restricts claims to the same host boot, not merely the same physical host after reboot. Trusted runtime observation of those fields remains future integration work.

The store exposes `Publish` and `Verify`, then `Ownership`, `RecordSourceExit`, `ClaimResume`, `RecordResumeRunning`, `RecordResumeExit` and `Retire`. `ResumeIdentity` requires machine generation exactly source+1, a distinct assignment ID with epoch 1, and the unchanged node generation. Exact claim replay is distinct from permission to launch again; a claimed but uncertain execution remains held.

`ExitProof` is a trusted-caller reference containing runtime operation/hash, host boot ID, PID/start ticks, cgroup device/inode, receipt hash and exit time. The store validates identity and ordering; it does **not** observe process death or verify the referenced executor receipt. The future privileged helper must supply that proof after actual exit/drain verification. `Retire` is a logical tombstone that blocks reuse; artifact garbage collection is not implemented. Reader cancellation is cooperative: context is checked between reads, but an arbitrary blocked `io.Reader.Read` is not forcibly interrupted. The future executor must own cancellable/bounded input I/O and join it before releasing lifecycle locks.

## Immutable identity and artifacts

The integrated suspend command must bind project/machine/checkpoint/operation IDs, source machine generation, assignment and epoch, node and node generation, source start operation/hash, disk owner operation, runtime shape/hash, artifact policy, kernel/initrd/image digests, compatibility fingerprint and issue time. These are integration requirements; the foundation's final exported API must be checked against them before wiring.

The full manifest binds that command identity and the exact length and SHA256 of four artifacts: full memory, device state, root disk and data disk. It also identifies fixed disk order/device layout, guest boot identity, runtime resources, Firecracker/jailer versions and executable digests, and consistency/durability classes. Local ownership records separately bind device/inode identity and process/cgroup fencing evidence. No application-consistency claim follows without application hooks.

Compatibility initially means the original host on the unchanged qualified stack: architecture, CPU vendor/model/features/template, host kernel and qualified microcode information, Firecracker format/version, guest kernel, vCPU/RAM and device layout. A CPU template alone is insufficient. The memory artifact must remain immutable and referenced for the entire restored VMM lifetime.

## Suspend transaction

1. Serialize against stop, resize, snapshot, fork and delete. CP changes running to suspending, prevents fresh tenant attachments and reserves checkpoint storage.
2. Helper persists exact intent before side effects. Cancel and join exec/file/desktop/preview activity; block new operations. Verify source process, disk ownership, generation and capacity.
3. Pause the pinned Firecracker runtime, confirm paused state and create a full memory/device snapshot. Verify the pinned release's in-flight disk-I/O behavior through source qualification and active-I/O tests.
4. While still paused, clone all writable disks. No external writer may modify them. Full-hash and fsync artifacts, then atomically commit the manifest and local ownership record.
5. Terminate and reap the exact original VMM; verify its owned cgroup is empty. Persist the exit receipt before releasing CPU/RAM or permitting resume.
6. Mark suspended with local-only durability. Disk and checkpoint reservations remain held. Remote upload is a separate later transaction with manifest-last publication.

Before commit, rollback may resume only the exact original runtime after safely disposing of owned staging. After commit, recovery reconciles durable records and runtime facts before completing fencing. Unknown state retains holds and prohibits a second instance. A missing RPC acknowledgement is never proof that no side effect occurred.

## Resume transaction

1. CP claims one immutable successor command for the exact checkpoint manifest and reserves CPU, RAM and writable-clone storage. Exact retries retain that command; a different successor conflicts.
2. Verify original-runtime absence, compatibility and every artifact byte. Create new owned writable disk clones with durable allocation identity; reconstruct jailed network/vsock paths.
3. Persist launch intent before spawning, load the snapshot while paused, then resume. Track launch ambiguity rather than silently restarting from the checkpoint.
4. Recover guest clock/control/vsock and prove readiness before reporting running. Issue fresh access authority bound to the new execution generation and start operation.
5. Persist the successor receipt. A lost acknowledgement replays that receipt, not execution. Consume the checkpoint logically while retaining its memory backing reference until the successor exits.

Guest boot ID and in-memory agent epochs may survive RAM restore. New CP execution generation/start identity must fence old access; a new guest boot ID is not required and is not proof of memory continuation. Existing arbitrary TCP connections are not guaranteed to survive.

## Accounting and lifecycle

Checkpoint staging and committed artifacts need explicit disk reservations beyond runtime disks. Suspend releases CPU/RAM only after verified source exit. Resume reserves them before launch. Unknown journals or missing exit evidence retain charges. The existing fleet rule that treats every non-stopped runtime as active must gain explicit checkpoint receipts; do not fabricate stopped/cold-restart records.

Delete must serialize with ownership claims and preserve memory backing while mapped. Helper shutdown must cancel and join checkpoint operations before releasing fleet locks. New journal families require strict recovery/drain validation rather than generic filename exemptions. Suspended resize and incompatible upgrades are rejected; explicit cold recovery is a separate operation with disclosed loss of RAM state.

## Required validation

Foundation checks must cover strict manifest validation, artifact corruption/truncation/substitution, protected ownership, atomic publication, fsync failures where injectable, exact replay, conflicting successor claims, process interruption at durable boundaries, and held state on uncertainty. These tests do not establish Firecracker lifecycle behavior.

The next managed vertical acceptance requires a RAM-only counter/process continuation marker plus matching disk markers, original exit before successor launch, lost-reply and duplicate-delivery safety, lifecycle/access races, capacity refusal, corrupt/incompatible prelaunch denial, helper/node interruption around pause/commit/exit/launch/readiness, and mapped-memory retention through final deletion. Run active disk I/O and verify recovery rather than inferring consistency from idle success.

M5 remains in progress. Idle policies/wake coalescing follow the working lifecycle. Independent-host recovery, remote durable suspend, public preview wake, Android, broader fault qualification and the remaining M0–M7 obligations remain open. The previously accepted local storage fixture is already delivered; it is not a substitute for independent storage/host qualification.


## Managed integration in progress

The follow-on worktree adds a temporary cold-lifecycle fence: any nonempty protected `persistent-checkpoints` directory blocks ordinary Start, Restart, Stop, authorized shutdown, Delete and stopped recovery. Missing or empty owned private directories are allowed; unsafe or unknown state fails closed. Internal `stopLocked` and service Close remain able to terminate owned children. This is deliberately conservative: even a completed checkpoint/resume cannot use legacy stop/delete until checkpoint-aware lifecycle handling is implemented. It is not a substitute for that required integration or actual RAM-continuity acceptance.

## Process-death boundary matrix (M5-05, source level)

`internal/checkpoint/fault_boundary_test.go` re-executes the test binary, performs one durable store step and SIGKILLs the child at a named boundary (no deferred cleanup runs). Boundaries: publication after artifact fsync, after manifest fsync, after stage-directory fsync, around each provenance temp/link/unlink, after provenance and after the publish rename; ownership temp-fsynced and renamed for source exit, claim, running, resume exit and retirement; collection-intent and receipt temp/link/unlink. After reopen the parent asserts: the ownership record is exactly the previous or the next revision; replay converges; a committed claim replays as lookup (`fresh=false`) and refuses another successor; a second runtime identity is refused; payload and memory stay verifiable until retirement and a durable collection intent; an unpublished stage is never adopted, owned or collected; and an adjacent generation in the same store is never verified under the other's pin or changed.

The matrix found that a writer killed between linking a metadata record (provenance, collection intent or receipt) and unlinking its random temporary left the record with two links. Every reader requires one link, so collection stayed in `ErrRecoveryRequired` indefinitely. Owner/metadata temporaries also survived crashes and would fail the node's exact `checkpoint-artifacts` inventory during drain. Lock acquisition now sweeps only regular, owner-owned `.checkpoint-owner-<32hex>` and `.checkpoint-collection-<32hex>` names; every writer holds the exclusive store lock for its whole write, so such a name is always an orphan. An owner temporary must have one link; a metadata temporary may have a second link only when that link is a `<id>.provenance|collection-intent|collected.json` record in the store root, which must have exactly one link after the sweep. Anything else with these names (non-regular, foreign owner, group/other permission bits, a hard link to a payload file or a file outside the store) fails closed without being unlinked. Partial publication stages are deliberately not swept and still require recovery.

This models abrupt process death on a live kernel only. Power loss (unsynced page-cache loss), fsync error injection, helper/VMM-level boundaries under disk and network activity, and transition-ownership/host journals in `internal/hostruntime` remain lab or separate gates.

## I/O error and power-loss matrix (M5-05, source level)

`internal/checkpoint/durable.go` is a test-only seam: every write, file fsync, directory fsync, rename, link, unlink, mkdir and rmdir at the store's durable boundaries goes through a wrapper that performs exactly the original system call while `durableHook` is nil (always, in production; a parser test refuses any non-test assignment). `durable_model_linux_test.go` installs a recorder that snapshots the volatile tree before each operation and keeps a durable model that changes only at successful barriers: a file fsync makes that inode's bytes durable, a directory fsync makes that directory's listing durable, and a failed fsync makes nothing durable (Linux may already have dropped the dirty page). Each recorded point is expanded into the power-loss states it allows (each directory's durable listing plus any subset of its unsynced name changes, a rename being atomic; unsynced data lost, torn or complete), materialised as a real tree and reopened with the real store.

`durable_fault_linux_test.go` runs publication, source exit, claim, running, resume exit, retirement and collection, plus the transition ownership-transfer steps (claim, running, exit, retire), against an adjacent sibling generation. It checks power loss at every operation; process death at every operation followed by a restarted replay and power loss at any point of that replay; and EIO/ENOSPC injected before every write, fsync, directory fsync and namespace change (plus EIO after each namespace change already happened), followed by a same-handle retry. In every state: the sibling verifies unchanged and pins never cross; an ownership record is exactly the prior or the next revision; a step that reported success is durable; a committed claim replays as lookup only and a second successor or runtime is refused; payload files are missing only when a collection intent is durable; replay converges or fails closed with `ErrRecoveryRequired`.

The matrix found that every replay path reported success for a record visible only in the page cache: publication, the five ordinary ownership steps and a collection receipt returned success without any barrier after a writer died (or its directory fsync failed) between the rename/link and the directory fsync, and a replayed collection intent was acted on—payload unlinked and the checkpoint directory fsynced—while the intent itself was not yet durable, so a power loss could leave the memory file deleted with no intent. These replays now issue a directory fsync of the store root before reporting success or before any payload unlink, as transition ownership already did. File data is always fsynced before the rename or link that publishes it, so the directory is the only barrier a replay can be missing; a failed barrier is returned, never retried in the same call.

Review extended this to the remaining writers: ordinary-terminal and transition collection replays had the same intent defect, and `RetireAfterResumeDisposals` and `RetireDamaged` replays the same missing barrier. All four now fsync the store root first. Both collectors run through the seam and are rows of both matrices.

Remaining: hostruntime journals around ownership transfer, helper/VMM boundaries under disk and network load, and filesystems that silently discard dirty directory metadata after a reported error yet let a later directory fsync succeed (the replay barrier relies on the journal-abort behaviour of ext4/XFS/btrfs). Lab power cuts remain the hardware acceptance.
