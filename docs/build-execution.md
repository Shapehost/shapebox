# Persistent build execution

Updated 6 November 2026. The user requested a subagent swarm to build the documented project through a working solution, with a coordinator keeping progress and gates explicit. This queue complements the [milestone tracker](implementation-tracker.md); it does not replace the source plan or declare the product ready.

## Current verified state

The isolated nested Ubuntu 24.04 lab `agents-cloud-m0-01` runs on the nominated LAN host. Linux jailed boot/vsock/block, restricted networking,100 counted same-host checkpoint cycles, offline storage-clone tests and separate post-restore clock correction passed. The first full Android 14 boot/Binder/pressure/LMKD/loopback-ADB/software-screenshot smoke also passed and the rendered home UI was visually reviewed. Android input and selected synced values across same-container restart also passed automated and visual acceptance; full-VM Android checkpoint/cycle qualification remains open.

M1 durable operation admission, scoped idempotency, transactional outbox leasing/acknowledgement and the checksum-verified migration runner are merged. Their combined Go 1.27.3 unit, real-PostgreSQL 16.15, race and vet checks passed. These packages are a foundation, not an authenticated control-plane API, node enrollment or runtime reconciler.

Current branch: `feat/m0-android-input-persistence`. Operation transitions/migration 2 merged in PR #8 after final-source tests/review. The next runtime increment adds actual Android input and app-state persistence across a container restart within the same microVM; it is not a full VM cold-start or RAM-checkpoint proof. Root owns lab execution and final integration. Authentication/bootstrap design proceeds read-only, then becomes the next implementation slice.

**The original M0 exit gate remains open.** No second independent dedicated test host or off-host object store is qualified. 100 Android cycles, broader active-I/O/crash/compatibility evidence and complete product milestones remain outstanding. Nested evidence does not substitute for independent hardware qualification. Parent preservation checks retained8 baseline containers,55 services and normalized firewall rules.

## Ownership

| Role | Current responsibility | Boundary |
|---|---|---|
| Root integrator | Runtime work, module/integration changes, actual lab tests, code review and PR/merge workflow | Sole coordinator of remote mutations; preserve existing applications |
| Guest/protocol worker | Review Android input/persistence and design next auth/bootstrap slice read-only | No competing runtime mutation or premature auth implementation |
| VMM/migration worker | Android harness input/container-persistence mode | Own assigned harness changes; root performs runtime execution |
| Progress coordinator | Current queue, tracker/prerequisite/report updates and acceptance gaps | No remote mutations or Git state changes; no false milestone closure |

Root owns the active durable goal. The coordinator responds to observed outcomes and proposes concrete unblocked work. This is active-session work, not a separate background daemon or scheduled automation. Future agent assignments may change as increments complete.

## Dependency-aware execution queue

| Order | Work package | Acceptance before credit |
|---|---|---|
| 1 — active | Android input/app persistence | Real input effect, app/data assertions before and after container restart, precise boot/container identity, valid screenshot, scoped cleanup and preserved failures; distinguish from full VM restart/checkpoint |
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

## Next runtime and authentication checks

Android input must produce an observable result, not merely an `adb input` exit code. Capture stable before/after assertions and screenshot evidence where useful. Persist a known application/data value, restart only the intended container, reconnect ADB and verify both the value and relevant identities. Keep the original writable data and runtime-state paths explicit. Passing this test does not qualify full microVM cold restart, RAM/device restoration or 100 Android cycles.

Then implement a runnable bounded control-plane/bootstrap slice with validated configuration, protected secret inputs, atomic single-use bootstrap, local authenticated session handling, project-scoped authorization and negative tests. OIDC, recovery, enrollment and remote-effect fencing remain independently tracked. Do not treat the database CAS/outbox acknowledgement token as node-command generation fencing.

Root runs proportional tests on the final revision, records actual lab receipts, reviews the exact commit and creates a focused PR. Failed attempts stay in the report. No hosted CI expansion, public deployment or release is implied.

## Evidence and completed increments

| Increment | Reviewed/merged state | Evidence pointers |
|---|---|---|
| Guest protocol and typed Firecracker adapter | [PR #5](https://github.com/ccycv/agents-cloud/pull/5), merged `fd1d648` | [Protocol/live-vsock report](reports/m0-guest-protocol-2026-11-06.md), [adapter decision](architecture/firecracker-adapter.md) |
| M0 checkpoint/network/storage/clock and Android candidate | [PR #6](https://github.com/ccycv/agents-cloud/pull/6), reviewed head `ffb87a4`, merged `f16f4b437f4394e11e895a782c2e63662211d2b9` | [100 Linux cycles/phase metrics](reports/m0-idle-checkpoint-2026-11-06.md), [network](reports/m0-restricted-network-2026-11-06.md), [storage/clock](reports/m0-storage-clock-2026-11-06.md), [Android pipeline/attempt history/render proof](architecture/android-kernel-candidate.md) |
| M1 admission/outbox/migrations | [PR #7](https://github.com/ccycv/agents-cloud/pull/7), merged `ab9b2ea` | [M1 operations report](reports/m1-operations-2026-11-06.md), [development checks](development.md) |
| M1 operation transitions/migration 2 | [PR #8](https://github.com/ccycv/agents-cloud/pull/8), reviewed `3117d285d329bae7b035a95d8abebd689b266ad6`, merged `0d56292` | [Transition/CAS/replay/upgrade report](reports/m1-operation-transitions-2026-11-06.md) |

Important immutable evidence: Linux cycle run `cycles-3757170da2f6` passed100/100 in 280.657642 seconds with empty owned cleanup inventories; final clock/checkpoint revision `ck-379e7994ac4b` passed separately; Android run `android-7411828a221f` passed in 141.431707 seconds with a separately hash-bound visual review. These used different source/binary revisions where documented; do not relabel one run as testing another revision. The reports preserve earlier failed attempts and measured limitations.

## Safety and unresolved technical gates

Runtime mutations stay inside `agents-cloud-m0-01`; parent access is scoped VM management and read-only preservation checks. No parent reboot, physical-disk formatting, unrelated application change, provider purchase or production deployment is inferred. Recheck the shared-host resource budget before adding another VM or larger workload. Two nested VMs do not count as independent physical-host evidence.

The [pinned Firecracker I/O review](architecture/checkpoint-io-drain.md) explains why pausing vCPUs alone is not an application/disk-drain acknowledgement. Snapshot preparation can log drain/flush errors without propagating them. Existing idle, synced-disk and tmpfs-process cycles therefore remain scoped; active-writer qualification needs explicit quiescence/freeze/checked durability boundaries and failure tests.

Authenticated artifact manifests, remote transfer/fencing, long-duration growth/leak observations, clock/session behavior across varied workloads and production image provenance remain separate gates. Named agent ownership is execution responsibility, not human production sign-off. The complete build goal remains active through M7.

Latest resource check before transition integration: no Firecracker processes remained, approximately 15 GiB RAM and 43 GiB data disk were available, and the isolated PostgreSQL service was active. These are point-in-time admission observations; recheck before the next Android workload.

The first input/persistence attempt, [`android-3bb6909c2fc5`](reports/evidence/m0-android/android-3bb6909c2fc5.json), failed after 148.457508 seconds while waiting for Settings to become the focused activity; cleanup passed. Boot, ADB and PNG checks passed, but input and persistence were not proven. That harness did not retain individual focus-probe outputs. The worker is correcting Android 14 `topResumedActivity` parsing and retaining diagnostics for the next attempt. Preserve this failure rather than treating it as a successful interaction test.

Android input/container-persistence passed in [`android-e49327013fcb`](reports/m0-android-input-persistence-2026-11-06.md), 219.67045 seconds with cleanup. Observable HOME effect and exact synced marker/setting survived same-container restart; exit 137 after the stop deadline is recorded, not described as graceful shutdown. Root visual review found unsettled Settings/post-HOME frames, so visual input acceptance requires a render-settle fix and rerun before final-source review/PR. The automated pass and original images remain preserved. Full VM/RAM restoration and Android 100-cycle gates remain open.

Render-settle attempt `android-1fb8f4459f1f` failed before input at a bounded post-boot command timeout (202.521128 seconds, cleanup true). [Attempt history](reports/m0-android-input-persistence-2026-11-06.md). Exact command attribution remains uncertain; bounded readiness retries and argument diagnostics are being added. Auth files have been prepared in separate staging areas, but no shared integration/test result is claimed. Android visual input remains the current runtime gate.

Auth/bootstrap preparation is active in separate staging areas while Android run `android-27e65b204143` is pending. Root owns HTTP/browser handlers and tests, the guest worker owns auth/database code/tests, and the VMM worker owns migration/config/local bootstrap commands. These are design/implementation preparations, not integrated passing evidence. The agreed design includes a local expired-bootstrap renewal command restricted to the same hash, unconsumed bootstrap and no existing administrator; it addresses first-admin lockout without permitting remote renewal. Sessions are capped at ten per user with expired-session pruning. Root will pin the verified x/crypto dependency during integration. Android visual input remains unresolved until the runtime receipt and frame review pass.

Final Android input/container-persistence run `android-27e65b204143` passed in 266.48441 seconds with cleanup. Settled Settings, HOME launcher and restart launcher were visually reviewed in a separate hash-bound record. [Scoped report](reports/m0-android-input-persistence-2026-11-06.md). Earlier failures/visual limitations remain historical; current input/container acceptance is complete. Stop exit 137 remains explicit. Documentation frozen for PR #9 final review; auth staging integrates next, broader VM/RAM/100-cycle gates remain open.
