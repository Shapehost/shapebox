# Persistent build execution

Updated6November2026. The user requested a subagent swarm to build the documented project through a working solution, with a coordinator keeping progress and gates explicit. This queue complements the [milestone tracker](implementation-tracker.md); it does not replace the source plan or declare the product ready.

## Current verified state

The isolated nested Ubuntu24.04 lab `agents-cloud-m0-01` runs on the nominated LAN host. Linux jailed boot/vsock/block, restricted networking,100counted same-host checkpoint cycles, offline storage-clone tests and separate post-restore clock correction passed. The first full Android14 boot/Binder/pressure/LMKD/loopback-ADB/software-screenshot smoke also passed and the rendered home UI was visually reviewed. Android input interaction and Android checkpoint/cycle qualification remain open.

M1 durable operation admission, scoped idempotency, transactional outbox leasing/acknowledgement and the checksum-verified migration runner are merged. Their combined Go1.27.3 unit, real-PostgreSQL16.15, race and vet checks passed. These packages are a foundation, not an authenticated control-plane API, node enrollment or runtime reconciler.

Current branch: `feat/m1-operation-transitions`. The next increment implements durable operation-state transitions, compare-and-swap/version conflict behavior, idempotent replay and atomic transition events, with a coordinated second migration. Its combined unit/realPG/race/vet checks passed after gofmt; exact committed-source review and PR remain pending. Root owns lab execution and final test/review/PR integration. After focused PR8, the immediate runtime follow-up is Android input/app-persistence, then authentication/bootstrap work.

**The original M0 exit gate remains open.** No second independent dedicated test host or off-host object store is qualified. Android100cycles, broader active-I/O/crash/compatibility evidence and complete product milestones remain outstanding. Nested evidence does not substitute for independent hardware qualification. Parent preservation checks retained8baseline containers,55services and normalized firewall rules.

## Ownership

| Role | Current responsibility | Boundary |
|---|---|---|
| Root integrator | Runtime work, module/integration changes, actual lab tests, code review and PR/merge workflow | Sole coordinator of remote mutations; preserve existing applications |
| Guest/protocol worker | Operation-state transitions, CAS/idempotency and atomic events | Own assigned operation files; coordinate schema contract |
| VMM/migration worker | Migration2, upgrade/replay/drift tests and integration with transition schema | Own assigned migration files; no competing lifecycle orchestrator |
| Progress coordinator | Current queue, tracker/prerequisite/report updates and acceptance gaps | No remote mutations or Git state changes; no false milestone closure |

Root owns the active durable goal. The coordinator responds to observed outcomes and proposes concrete unblocked work. This is active-session work, not a separate background daemon or scheduled automation. Future agent assignments may change as increments complete.

## Dependency-aware execution queue

| Order | Work package | Acceptance before credit |
|---|---|---|
| 1 — active | M1 operation transitions and migration2 | Real PostgreSQL proof of allowed/forbidden transitions, CAS races, idempotent replay/conflict, atomic state/event rollback, upgrade from existing migration1, restart/retry behavior; final-source tests/review/PR |
| 2 | M1 configuration and control-plane service boundary | Validated configuration, owned migration invocation, bounded lifecycle/shutdown, durable operation API semantics; no unauthenticated project scope |
| 3 | M1 authentication/bootstrap and enrollment | Single-use bootstrap/recovery, project authorization, one-use pool enrollment, pinned CA, outbound mTLS, rotation/revocation and constrained helper peer checks |
| 4 | M1 host inventory/reconciliation and installer | Durable restart/rediscovery, actual enroll/revoke/restart tests, preflight/plan/apply journal and repeatability; preserve unrelated host configuration |
| Parallel qualification | Android input/app persistence, full checkpoint and100cycles | Real input effect and persistent app data, matching root/data/RAM/device generations, clock/ADB/display recovery, every attempt counted and failures retained |
| Parallel qualification | Active-writer/checkpoint and network failure matrix | Explicit cache mode, application quiesce/all writable FS freeze, checked fsync, fault injection, corruption rejection, IPv6/spoofing/restore-network tests |
| Resource gate | Original independent-host/off-host qualification | Verified authorized host/storage resources, exact compatibility matrix and representative repeated evidence; no purchase/deployment inferred |
| After M0/M1 acceptance | M2–M3 useful Linux product | Two-node reservations/scheduling/lifecycle, authenticated UI/CLI/events, terminal/files/desktop/private previews and persistence; cross-project negative tests |
| After earlier gates | M4–M6 durable recovery and Android product | Verified remote snapshots/forks, publication/GC races, single-use fenced resume, qualified Android workflows and failure handling |
| Final gate | M7 hardening/release decision | Reviewed isolation, power/partition/storage/cert/drain drills, bounded multi-day soak, provenance/docs and resolved blockers |

Independent bounded preparation may overlap. It must not bypass exit gates or present a scaffold as the finished product. If a hardware gate is unavailable, record the concrete missing resource and progress independent work. Do not repeatedly call the whole task blocked while useful authorized work remains.

## Next transition-increment checks

Root reviewed the transition contract: pending may move to running, failed or canceled; running may move to succeeded or failed; terminal states are immutable. Running cancellation is rejected until a safe runtime boundary exists. Request identity uses exact observed-state JSON bytes; nil preserves the prior value while explicit JSON null is an update. Replays return their original immutable receipt even if the operation later advances. CAS fences database state only. The new schema and operation API must agree on state/version ownership before integration. Admission and transition-event insertion must each be transactional. Concurrent transitions must yield one defined winner or replay result; stale versions and incompatible same-key requests must fail explicitly. A transport or commit error may leave the outcome unknown, so retry must preserve the idempotency key and reconcile durable state.

Migration2 must upgrade a database already carrying migration1 without changing its recorded identity, reject drift/unknown future versions, and remain atomic under failure/concurrency. Integration tests must use the existing disposable lab database and owned temporary schemas. Preserve the original migration1 checksum. Outbox lease tokens fence acknowledgement only; they must not be described as generation fencing for remote machine commands.

Root then runs proportional combined unit/realPG/race/vet checks on the final module, reviews the exact revision and creates a focused PR. Record commands, results, commit and limitations in the increment report. No hosted CI expansion, public deployment or release is implied.

## Evidence and completed increments

| Increment | Reviewed/merged state | Evidence pointers |
|---|---|---|
| Guest protocol and typed Firecracker adapter | [PR5](https://github.com/ccycv/agents-cloud/pull/5), merged `fd1d648` | [Protocol/live-vsock report](reports/m0-guest-protocol-2026-11-06.md), [adapter decision](architecture/firecracker-adapter.md) |
| M0 checkpoint/network/storage/clock and Android candidate | [PR6](https://github.com/ccycv/agents-cloud/pull/6), reviewed head `ffb87a4`, merged `f16f4b437f4394e11e895a782c2e63662211d2b9` | [100Linux cycles/phase metrics](reports/m0-idle-checkpoint-2026-11-06.md), [network](reports/m0-restricted-network-2026-11-06.md), [storage/clock](reports/m0-storage-clock-2026-11-06.md), [Android pipeline/attempt history/render proof](architecture/android-kernel-candidate.md) |
| M1 admission/outbox/migrations | [PR7](https://github.com/ccycv/agents-cloud/pull/7), merged `ab9b2ea` | [M1 operations report](reports/m1-operations-2026-11-06.md), [development checks](development.md) |

Important immutable evidence: Linux cycle run `cycles-3757170da2f6` passed100/100 in280.657642s with empty owned cleanup inventories; final clock/checkpoint revision `ck-379e7994ac4b` passed separately; Android run `android-7411828a221f` passed in141.431707s with a separately hash-bound visual review. These used different source/binary revisions where documented; do not relabel one run as testing another revision. The reports preserve earlier failed attempts and measured limitations.

## Safety and unresolved technical gates

Runtime mutations stay inside `agents-cloud-m0-01`; parent access is scoped VM management and read-only preservation checks. No parent reboot, physical-disk formatting, unrelated application change, provider purchase or production deployment is inferred. Recheck the shared-host resource budget before adding another VM or larger workload. Two nested VMs do not count as independent physical-host evidence.

The [pinned Firecracker I/O review](architecture/checkpoint-io-drain.md) explains why pausing vCPUs alone is not an application/disk-drain acknowledgement. Snapshot preparation can log drain/flush errors without propagating them. Existing idle/synced-disk/tmpfs-process cycles therefore remain scoped; active-writer qualification needs explicit quiescence/freeze/checked durability boundaries and failure tests.

Authenticated artifact manifests, remote transfer/fencing, long-duration growth/leak observations, clock/session behavior across varied workloads and production image provenance remain separate gates. Named agent ownership is execution responsibility, not human production sign-off. The complete build goal remains active through M7.

Latest resource check before transition integration: no Firecracker processes remained, approximately15GiB RAM and43GiB data disk were available, and the isolated PostgreSQL service was active. These are point-in-time admission observations; recheck before the next Android workload.

Transition increment verification passed `go test -p 2 ./...`, `go test -p 2 -race -tags integration -count=1 ./...`, `go vet -tags integration ./...` after gofmt; operation race4.587s/migration race2.915s. [Coverage report](reports/m1-operation-transitions-2026-11-06.md). Documentation frozen for root commit and exact-revision review; milestone gates remain open.
